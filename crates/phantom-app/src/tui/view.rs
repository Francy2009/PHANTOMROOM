//! Rendering and the terminal event loop.

use std::io::stdout;
use std::time::Duration;

use crossterm::event::{
    DisableBracketedPaste, DisableFocusChange, EnableBracketedPaste, EnableFocusChange, EventStream,
};
use crossterm::execute;
use crossterm::terminal::{enable_raw_mode, Clear, ClearType, EnterAlternateScreen};
use futures::StreamExt;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Clear as ClearWidget, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame, Terminal};

use super::rows::{drawn, end_of, one_row, RowIndex, Rows};
use super::{
    gear_label, kind_label, CodeHint, Flow, MenuItem, Overlay, TuiApp, CODE_FIELDS, MENU,
    PANIC_FLUSH_DELAY,
};
use crate::app_state::{ChatLine, ChatParty, Delivery, FileEntry, Screen};
use crate::cover::CoverStatus;
use crate::hardening::tell;
use crate::observers::Severity;
use phantom_crypto::multipath::PATHS;
use phantom_wasm_cdr::CdrKind;

const ACCENT: Color = Color::Cyan;
const OK: Color = Color::Green;
const WARN: Color = Color::Yellow;
const DANGER: Color = Color::Red;
const DIM: Color = Color::DarkGray;

/// Restores the terminal and clears the screen (also used before aborts).
pub fn restore_terminal() {
    let mut out = stdout();
    let _ = execute!(
        out,
        Clear(ClearType::All),
        DisableBracketedPaste,
        DisableFocusChange
    );
    // `restore` would print the error, which cannot be done on a terminal that
    // was closed: the program would stop there.
    let _ = ratatui::try_restore();
}

/// Takes the whole terminal. `ratatui::init` would do the same, but also put a
/// hook of its own in front of [`end_quietly_on_internal_errors`].
fn take_terminal() -> std::io::Result<DefaultTerminal> {
    enable_raw_mode()?;
    execute!(
        stdout(),
        EnterAlternateScreen,
        EnableBracketedPaste,
        EnableFocusChange
    )?;
    Terminal::new(CrosstermBackend::new(stdout()))
}

/// From here on an internal error, in any thread, ends the program like an
/// emergency: nothing of it stays in RAM or on the screen.
///
/// Only the place of the error is printed. The message may quote what the
/// program was handling: "called `Result::unwrap()` on an `Err` value: …".
pub fn end_quietly_on_internal_errors() {
    std::panic::set_hook(Box::new(|info| {
        // Before anything that could fail in turn.
        phantom_mem::wipe_scratch();
        restore_terminal();
        let place = info
            .location()
            .map_or_else(String::new, |place| format!(" ({place})"));
        tell(format_args!(
            "errore interno{place}: tutto è stato cancellato e il programma si è chiuso"
        ));
        std::process::abort();
    }));
}

pub async fn run(app: &mut TuiApp) -> std::io::Result<()> {
    let mut terminal = take_terminal().inspect_err(|_| restore_terminal())?;
    let result = event_loop(&mut terminal, app).await;
    // First of all: if the terminal was closed, `Terminal` stops the program
    // when it is dropped, because it cannot show the cursor again.
    phantom_mem::wipe_scratch();
    restore_terminal();
    result
}

enum Wake {
    Terminal(Option<std::io::Result<crossterm::event::Event>>),
    Session(Option<crate::session::SessionEvent>),
    Job(Option<(u64, super::Done)>),
    Tripwire,
    Tick,
    End,
}

/// Returns when the system asks the program to end: its terminal was closed,
/// or the computer is being turned off. By default it would be stopped at once,
/// and the state of Tor would stay in RAM.
#[cfg(unix)]
async fn asked_to_end() {
    use tokio::signal::unix::{signal, SignalKind};

    let requests = [
        SignalKind::hangup(),
        SignalKind::interrupt(),
        SignalKind::terminate(),
    ];
    let mut requests: Vec<_> = requests
        .into_iter()
        .filter_map(|k| signal(k).ok())
        .collect();
    std::future::poll_fn(|context| {
        let asked = requests
            .iter_mut()
            .any(|request| request.poll_recv(context).is_ready());
        if asked {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

#[cfg(not(unix))]
async fn asked_to_end() {
    std::future::pending().await
}

async fn event_loop(terminal: &mut DefaultTerminal, app: &mut TuiApp) -> std::io::Result<()> {
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let mut end = std::pin::pin!(asked_to_end());
    loop {
        terminal.draw(|frame| draw(frame, app))?;
        let tripwire = app.tripwire();
        let (session_rx, jobs) = app.io_handles();
        let has_jobs = !jobs.is_empty();
        let wake = tokio::select! {
            event = events.next() => Wake::Terminal(event),
            event = async {
                match session_rx {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => Wake::Session(event),
            done = async {
                if has_jobs {
                    jobs.join_next().await.and_then(Result::ok)
                } else {
                    std::future::pending().await
                }
            } => Wake::Job(done),
            () = async {
                match tripwire {
                    Some(trigger) => trigger.wait().await,
                    None => std::future::pending().await,
                }
            } => Wake::Tripwire,
            () = &mut end => Wake::End,
            _ = tick.tick() => Wake::Tick,
        };
        let flow = match wake {
            Wake::Terminal(Some(Ok(event))) => app.on_event(&event),
            Wake::Terminal(Some(Err(error))) => return Err(error),
            Wake::Terminal(None) | Wake::End => Flow::Quit,
            Wake::Session(Some(event)) => app.on_session_event(event),
            Wake::Session(None) => {
                app.on_session_gone();
                Flow::Continue
            }
            Wake::Job(Some((room, done))) => {
                app.on_done(room, done);
                Flow::Continue
            }
            Wake::Job(None) | Wake::Tick => {
                app.on_tick();
                Flow::Continue
            }
            Wake::Tripwire => app.panic(),
        };
        match flow {
            Flow::Continue => {}
            Flow::Quit => {
                app.leave_room();
                return Ok(());
            }
            Flow::Abort => {
                restore_terminal();
                vanish();
            }
            Flow::AbortAfterFlush => {
                restore_terminal();
                tokio::time::sleep(PANIC_FLUSH_DELAY).await;
                vanish();
            }
        }
    }
}

/// Ends the process without running any destructor. The state of Tor in RAM
/// would outlive it, and is removed first.
fn vanish() -> ! {
    phantom_mem::wipe_scratch();
    std::process::abort();
}

// ---- drawing --------------------------------------------------------------------

fn draw(frame: &mut Frame<'_>, app: &mut TuiApp) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(8),
        Constraint::Length(2),
    ])
    .areas(frame.area());
    draw_header(frame, header, app);
    match app.screen() {
        Screen::Home => draw_home(frame, body, app),
        Screen::Room if app.is_joining() && !app.state().session_active() => {
            draw_join(frame, body, app);
        }
        Screen::Room => draw_waiting(frame, body, app),
        Screen::Verify => draw_verify(frame, body, app),
        Screen::Chat => draw_chat(frame, body, app),
    }
    draw_footer(frame, footer, app);
    match app.overlay() {
        Some(Overlay::Help) => draw_help(frame),
        Some(Overlay::Preview { .. }) => draw_preview(frame, app),
        Some(Overlay::ConfirmLeave) => draw_confirm_leave(frame, app),
        None => {}
    }
}

fn badge(label: &str, good: bool) -> Span<'static> {
    let (mark, color) = if good { ("●", OK) } else { ("○", WARN) };
    Span::styled(format!(" {mark} {label} "), Style::new().fg(color))
}

fn tor_badge(app: &TuiApp) -> Span<'static> {
    let (label, color) = if app.is_demo() {
        ("○ Tor non usato".to_owned(), DIM)
    } else if app.silent() {
        ("○ Connessione ferma".to_owned(), DANGER)
    } else if let Some(paths) = app.paths() {
        let live = paths.live();
        if live == PATHS {
            (format!("● Tor: {PATHS} percorsi"), OK)
        } else {
            (format!("◐ Tor: {live} percorsi su {PATHS}"), WARN)
        }
    } else if app.state().screen() == Screen::Chat || app.is_online() || app.peer_connected() {
        ("● Tor connesso".to_owned(), OK)
    } else if app.state().session_active() {
        ("◐ Tor in avvio".to_owned(), WARN)
    } else {
        ("○ Tor spento".to_owned(), DIM)
    };
    Span::styled(format!(" {label} "), Style::new().fg(color))
}

/// How the conversation travels, for the verification screen.
fn paths_line(app: &TuiApp) -> Option<Line<'static>> {
    let (text, color) = if let Some(paths) = app.paths() {
        let live = paths.live();
        if live == PATHS {
            (
                format!("Messaggi divisi su {PATHS} percorsi Tor: uno da solo non dice nulla."),
                OK,
            )
        } else {
            (
                format!("Aperti solo {live} percorsi su {PATHS}: se ne cade uno si interrompe."),
                WARN,
            )
        }
    } else if app.paths_declined() {
        (
            "L'altra persona non permette più percorsi: ne usate uno solo.".to_owned(),
            WARN,
        )
    } else {
        return None;
    };
    Some(Line::from(Span::styled(text, Style::new().fg(color))).centered())
}

/// State of the constant background noise, when enabled.
fn cover_badge(app: &TuiApp) -> Option<Span<'static>> {
    let cover = app.cover()?;
    let (label, color) = match cover.status() {
        CoverStatus::Established if cover.is_paused() => ("◐ rumore in pausa", DIM),
        CoverStatus::Established => ("● rumore", OK),
        CoverStatus::Starting => ("◐ rumore in avvio", WARN),
        CoverStatus::Retrying => ("○ rumore assente", DANGER),
    };
    Some(Span::styled(format!(" {label} "), Style::new().fg(color)))
}

/// Whether the network provider can tell that Tor is in use.
fn bridge_badge() -> Span<'static> {
    match phantom_net::pluggable::installed_bridges() {
        Some(setup) if setup.all_obfuscated() => Span::styled(
            format!(" ● Tor nascosto ({}) ", setup.label()),
            Style::new().fg(OK),
        ),
        Some(_) => Span::styled(" ◐ ponti senza offuscamento ", Style::new().fg(WARN)),
        None => Span::styled(" ○ Tor visibile ", Style::new().fg(DIM)),
    }
}

fn observer_badge(app: &TuiApp) -> Span<'static> {
    if app.observed() {
        Span::styled(
            " ⚠ schermo osservato ",
            Style::new().fg(Color::Black).bg(DANGER).bold(),
        )
    } else if app.observers().is_empty() {
        badge("schermo", true)
    } else {
        let label = match app.observers().len() {
            1 => " ⚠ 1 avviso ".to_owned(),
            count => format!(" ⚠ {count} avvisi "),
        };
        Span::styled(label, Style::new().fg(WARN))
    }
}

/// Lines describing what may give the conversation away (Home screen).
fn observer_lines(app: &TuiApp) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if app.observers().is_empty() {
        return lines;
    }
    lines.push(Line::from(Span::styled(
        "Attenzione, su questo computer:",
        Style::new().bold(),
    )));
    for finding in app.observers() {
        let (mark, color) = match finding.severity {
            Severity::Danger => ("✘ ", DANGER),
            Severity::Warning => ("! ", WARN),
        };
        lines.push(Line::from(vec![
            Span::styled(mark, Style::new().fg(color).bold()),
            Span::styled(finding.message.clone(), Style::new().fg(color)),
        ]));
    }
    lines
}

fn draw_header(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let cage = app.cage().is_some_and(|cage| cage.fully_enforced());
    let mut badges = vec![
        tor_badge(app),
        bridge_badge(),
        badge("solo in RAM", !app.may_reach_disk()),
        badge("kernel", cage),
        badge("USB", app.state().tripwire_armed()),
    ];
    badges.extend(cover_badge(app));
    badges.push(observer_badge(app));
    if app.is_demo() {
        badges.push(Span::styled(
            " DEMO (nessuna rete) ",
            Style::new().fg(Color::Black).bg(WARN),
        ));
    }
    // A narrow terminal does not show the last ones: never an alarm.
    badges.sort_by_key(|badge| ![badge.style.fg, badge.style.bg].contains(&Some(DANGER)));
    let mut spans = vec![
        Span::styled(" 🧅 PHANTOM ", Style::new().fg(ACCENT).bold()),
        Span::styled("│", Style::new().fg(DIM)),
    ];
    spans.extend(badges);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(DIM));
    frame.render_widget(Paragraph::new(Line::from(spans)).block(block), area);
}

fn draw_footer(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    // The emergency key comes first: a narrow terminal cuts the end.
    let keys = match app.screen() {
        Screen::Home => "F12 PANICO · ↑↓ scegli · Invio conferma · ? aiuto · q esci",
        Screen::Room if app.is_joining() && !app.state().session_active() => {
            "F12 PANICO · Invio connetti · Esc indietro · Tab completa la parola"
        }
        Screen::Room => "F12 PANICO · Esc annulla",
        Screen::Verify => "F12 PANICO · S le parole coincidono · N non coincidono / rifiuta",
        Screen::Chat => {
            "F12 PANICO · Esc esci · F1 aiuto · Invio invia · /file <percorso> · /apri <n> · PgSu/PgGiù"
        }
    };
    let status = app.status();
    let status_style = if status.starts_with("Connessione non") || status.starts_with("Allarme") {
        Style::new().fg(DANGER)
    } else {
        Style::new().fg(WARN)
    };
    let lines = vec![
        Line::from(Span::styled(format!(" {status}"), status_style)),
        Line::from(Span::styled(format!(" {keys}"), Style::new().fg(DIM))),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

fn panel(title: &str) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(ACCENT))
        .title(Span::styled(
            format!(" {title} "),
            Style::new().fg(ACCENT).bold(),
        ))
        .title_alignment(Alignment::Center)
}

/// What this program is and is not, before anybody relies on it.
const DISCLAIMER: &str = "Progetto scientifico, così com'è e senza garanzie. Nessun \
                          professionista ne ha controllato la sicurezza. Siamo contrari a ogni \
                          uso illegale.";

fn draw_home(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let dim = Style::new().fg(DIM);
    let mut lines = vec![
        Line::from("Comunicazione effimera e cifrata, solo attraverso Tor.").centered(),
        Line::styled("Niente su disco: chiudendo, tutto viene cancellato.", dim).centered(),
        Line::default(),
    ];
    for (index, item) in MENU.iter().enumerate() {
        let (label, help) = match item {
            MenuItem::GoOnline => (
                "1  Vai online",
                "ricevi un codice di parole da dare all'altra persona",
            ),
            MenuItem::Connect => ("2  Connettiti", "scrivi il codice che ti hanno dato"),
            MenuItem::Quit => ("q  Esci", "cancella tutto e chiudi"),
        };
        let (pointer, style) = if index == app.menu_index() {
            ("▶ ", Style::new().fg(Color::Black).bg(ACCENT).bold())
        } else {
            ("  ", Style::new().bold())
        };
        lines.push(Line::from(vec![
            Span::styled(pointer, Style::new().fg(ACCENT)),
            Span::styled(format!(" {label:<15}"), style),
            Span::styled(format!("  {help}"), dim),
        ]));
    }
    lines.extend([Line::default(), Line::from(DISCLAIMER)]);
    // A small terminal leaves out what comes last.
    let warnings = observer_lines(app);
    if !warnings.is_empty() {
        lines.push(Line::default());
        lines.extend(warnings);
    }
    if app.multipath() {
        let text = format!("Ogni conversazione sarà divisa su {PATHS} percorsi Tor separati.");
        lines.extend([Line::default(), Line::styled(text, Style::new().fg(OK))]);
    }
    if phantom_net::pluggable::installed_bridges().is_none() && !app.is_demo() {
        let text = "Il tuo provider vede che usi Tor (non cosa dici). Per nasconderlo: phantom \
                    --ponti FILE";
        lines.extend([Line::default(), Line::styled(text, dim)]);
    }
    let width = area.width.min(78);
    let room = usize::from(width.saturating_sub(2));
    let rows: usize = lines
        .iter()
        .map(|line| Rows::new(&line.to_string(), room).count())
        .sum();
    let height = u16::try_from(rows + 2).unwrap_or(u16::MAX);
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel("PHANTOMROOM"))
            .wrap(Wrap { trim: false }),
        centered(area, width, height),
    );
}

fn spinner(app: &TuiApp) -> &'static str {
    const FRAMES: [&str; 8] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧"];
    FRAMES[(app.state().heartbeat() % FRAMES.len() as u64) as usize]
}

fn code_lines(app: &TuiApp) -> Vec<Line<'static>> {
    let Some(code) = app.state().room_code() else {
        return Vec::new();
    };
    let (first, second) = code.halves();
    let mut lines = vec![
        Line::from(vec![
            Span::styled("parte 1 ", Style::new().fg(ACCENT).bold()),
            Span::styled("· dettala a voce", Style::new().fg(DIM)),
        ])
        .centered(),
        Line::from(Span::styled(
            first.to_string(),
            Style::new().fg(Color::White).bold(),
        ))
        .centered(),
        Line::default(),
        Line::from(vec![
            Span::styled("parte 2 ", Style::new().fg(ACCENT).bold()),
            Span::styled(
                "· mandala per un altro canale (messaggio, biglietto)",
                Style::new().fg(DIM),
            ),
        ])
        .centered(),
        Line::from(Span::styled(
            second.to_string(),
            Style::new().fg(Color::White).bold(),
        ))
        .centered(),
    ];
    lines.push(Line::default());
    lines.push(
        Line::from(Span::styled(
            "Chi intercetta un solo canale non ha abbastanza parole per trovarti.",
            Style::new().fg(DIM),
        ))
        .centered(),
    );
    lines
}

fn format_left(left: Duration) -> String {
    let seconds = left.as_secs();
    format!("{:02}:{:02}", seconds / 60, seconds % 60)
}

fn draw_waiting(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let rect = centered(area, 92, 18);
    let mut lines = Vec::new();
    if app.is_joining() {
        lines.push(Line::default());
        lines.push(
            Line::from(vec![
                Span::styled(format!("{} ", spinner(app)), Style::new().fg(ACCENT)),
                Span::raw("Mi sto connettendo alla persona con il codice che hai scritto…"),
            ])
            .centered(),
        );
        lines.push(Line::default());
        lines.push(
            Line::from(Span::styled(
                "L'indirizzo Tor viene ricavato dalle parole: nessun IP, nessun server.",
                Style::new().fg(DIM),
            ))
            .centered(),
        );
        lines.push(
            Line::from(Span::styled(
                "Se l'altra persona è appena andata online, possono servire 1-2 minuti.",
                Style::new().fg(DIM),
            ))
            .centered(),
        );
        frame.render_widget(
            Paragraph::new(lines)
                .block(panel("Connessione"))
                .wrap(Wrap { trim: false }),
            rect,
        );
        return;
    }
    if app.peer_connected() {
        lines.push(
            Line::from(Span::styled(
                "📨  Richiesta di connessione in arrivo!",
                Style::new().fg(OK).bold(),
            ))
            .centered(),
        );
        lines.push(
            Line::from(format!("{} Verifica crittografica in corso…", spinner(app))).centered(),
        );
        lines.push(Line::default());
    } else if app.is_online() {
        lines.push(
            Line::from(Span::styled(
                "Sei online. Il tuo codice è:",
                Style::new().fg(OK).bold(),
            ))
            .centered(),
        );
    } else {
        lines.push(
            Line::from(vec![
                Span::styled(format!("{} ", spinner(app)), Style::new().fg(ACCENT)),
                Span::raw("Sto andando online su Tor… Il tuo codice sarà:"),
            ])
            .centered(),
        );
    }
    lines.push(Line::default());
    lines.extend(code_lines(app));
    if let Some(left) = app.code_time_left() {
        lines.push(
            Line::from(vec![
                Span::styled("il codice scade tra ", Style::new().fg(DIM)),
                Span::styled(format_left(left), Style::new().fg(WARN).bold()),
                Span::styled(
                    " · vale per una sola connessione, poi l'indirizzo viene cancellato",
                    Style::new().fg(DIM),
                ),
            ])
            .centered(),
        );
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel("Vai online"))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn draw_join(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let rect = centered(area, 78, 14);
    let hint: CodeHint = app.code_hint();
    let input = app.state().join_input();
    let mut lines = vec![
        Line::from("Scrivi il codice dell'altra persona: il numero e poi le parole.").centered(),
        Line::from(Span::styled(
            "Separale con spazi. Maiuscole e trattini non contano.",
            Style::new().fg(DIM),
        ))
        .centered(),
        Line::default(),
        Line::from(vec![
            Span::styled(" ❯ ", Style::new().fg(ACCENT).bold()),
            Span::styled(input.to_owned(), Style::new().fg(Color::White).bold()),
            Span::styled(
                "█",
                Style::new().fg(ACCENT).add_modifier(Modifier::SLOW_BLINK),
            ),
        ]),
        Line::default(),
    ];
    let progress = format!("{}/{} ", hint.fields.min(CODE_FIELDS), CODE_FIELDS);
    let status = if hint.valid {
        Span::styled("✔ codice valido: premi Invio", Style::new().fg(OK).bold())
    } else if let Some(word) = &hint.unknown {
        Span::styled(
            format!("✘ «{word}» non è una parola dell'elenco"),
            Style::new().fg(DANGER),
        )
    } else if hint.fields >= CODE_FIELDS {
        Span::styled(
            "✘ c'è un errore di battitura (il controllo non torna)",
            Style::new().fg(DANGER),
        )
    } else {
        Span::styled("continua a scrivere…", Style::new().fg(DIM))
    };
    lines.push(Line::from(vec![
        Span::styled(progress, Style::new().fg(ACCENT)),
        status,
    ]));
    if !hint.suggestions.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("suggerimenti (Tab): ", Style::new().fg(DIM)),
            Span::styled(hint.suggestions.join("  "), Style::new().fg(ACCENT)),
        ]));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel("Connettiti"))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn draw_verify(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let rect = centered(area, 72, 16);
    let Some((words, digits)) = app.sas_words() else {
        return;
    };
    let emoji = app.state().sas().map(|sas| sas.emoji()).unwrap_or_default();
    let mut lines = vec![
        Line::from(Span::styled(
            "Verifica anti-intercettazione",
            Style::new().bold(),
        ))
        .centered(),
        Line::from(Span::styled(
            "Leggetevi a voce (telefono, di persona) queste parole e cifre.",
            Style::new().fg(DIM),
        ))
        .centered(),
        Line::default(),
    ];
    for row in 0..2 {
        let spans: Vec<Span<'static>> = (row * 3..row * 3 + 3)
            .flat_map(|index| {
                [
                    Span::raw(format!("{} ", emoji[index])),
                    Span::styled(
                        format!("{:<11}", words[index]),
                        Style::new().fg(Color::White).bold(),
                    ),
                ]
            })
            .collect();
        lines.push(Line::from(spans).centered());
    }
    lines.push(Line::default());
    lines.push(Line::from(Span::styled(digits, Style::new().fg(ACCENT).bold())).centered());
    lines.extend(paths_line(app));
    if app.observed() {
        lines.push(
            Line::from(Span::styled(
                "⚠ questo terminale sembra osservato o registrato (vedi la pagina iniziale)",
                Style::new().fg(DANGER).bold(),
            ))
            .centered(),
        );
    }
    lines.push(Line::default());
    if app.state().local_sas_confirmed() {
        // What the other person answered is seen only after answering: it must
        // not suggest what to say.
        let (mark, color) = if app.state().peer_sas_confirmed() {
            ("✔ ha confermato", OK)
        } else {
            ("deve ancora rispondere", WARN)
        };
        lines.push(
            Line::from(vec![
                Span::raw("tu: "),
                Span::styled("✔ hai confermato", Style::new().fg(OK)),
                Span::raw("     l'altra persona: "),
                Span::styled(mark, Style::new().fg(color)),
            ])
            .centered(),
        );
        lines.push(Line::default());
        lines.push(
            Line::from(format!(
                "{} Aspetto che anche l'altra persona confermi…",
                spinner(app)
            ))
            .centered(),
        );
    } else {
        lines.push(
            Line::from(Span::styled(
                "Premi S solo dopo averle sentite dalla sua voce.",
                Style::new().fg(DIM),
            ))
            .centered(),
        );
        lines.push(Line::default());
        lines.push(
            Line::from(vec![
                Span::styled(" S ", Style::new().fg(Color::Black).bg(OK).bold()),
                Span::raw(" coincidono      "),
                Span::styled(" N ", Style::new().fg(Color::Black).bg(DANGER).bold()),
                Span::raw(" sono diverse: qualcuno si è messo in mezzo"),
            ])
            .centered(),
        );
    }
    frame.render_widget(
        Paragraph::new(lines).block(panel("Richiesta di connessione")),
        rect,
    );
}

/// The tick of something sent, always two columns wide.
fn tick(delivery: Delivery) -> Span<'static> {
    let (mark, style) = match delivery {
        Delivery::Travelling => ("✓ ", Style::new().fg(DIM)),
        Delivery::Delivered => ("✓✓", Style::new().fg(OK)),
        Delivery::Failed => ("✗ ", Style::new().fg(DANGER).bold()),
    };
    Span::styled(mark, style)
}

/// Columns before each row of a message: who is writing, and the tick.
const CHAT_MARGIN: usize = 10;

/// What is before row number `row` of a message. It is on every row: a message
/// cannot show one that looks like the beginning of another.
fn chat_margin(line: &ChatLine, row: usize) -> Vec<Span<'static>> {
    let (label, style) = match line.from {
        ChatParty::Local => ("tu", Style::new().fg(ACCENT).bold()),
        ChatParty::Peer => ("lui/lei", Style::new().fg(OK).bold()),
        ChatParty::System => ("•", Style::new().fg(DIM)),
    };
    match line.outgoing {
        _ if row > 0 => vec![Span::styled("        │ ", Style::new().fg(DIM))],
        Some(sent) => vec![
            Span::styled(format!("{label:>4} "), style),
            tick(sent.delivery),
            Span::styled(" │ ", style),
        ],
        None => vec![Span::styled(format!("{label:>7} │ "), style)],
    }
}

/// The rows of the conversation on a screen of `height` rows, with `below` of
/// them left out at the bottom. Returns also how many are really left out: at
/// the top there is nothing more to show.
fn chat_rows(
    chat: &[ChatLine],
    width: usize,
    height: usize,
    below: usize,
) -> (Vec<Line<'static>>, usize) {
    let width = width.saturating_sub(CHAT_MARGIN).max(1);
    let mut lines = Vec::new();
    let mut to_skip = below;
    // From the newest: the older ones do not have to be split at all.
    for line in chat.iter().rev() {
        let rows: Vec<_> = Rows::new(line.text(), width).collect();
        for (number, row) in rows.into_iter().enumerate().rev() {
            if to_skip > 0 {
                to_skip -= 1;
                continue;
            }
            let style = match line.from {
                ChatParty::System => Style::new().fg(DIM),
                ChatParty::Local | ChatParty::Peer => Style::new(),
            };
            let mut spans = chat_margin(line, number);
            spans.push(Span::styled(drawn(&line.text()[row], width), style));
            lines.push(Line::from(spans));
            if lines.len() == height {
                lines.reverse();
                return (lines, below);
            }
        }
    }
    if below > 0 {
        let total = below - to_skip + lines.len();
        return chat_rows(
            chat,
            width + CHAT_MARGIN,
            height,
            total.saturating_sub(height),
        );
    }
    lines.reverse();
    (lines, 0)
}

fn draw_conversation(frame: &mut Frame<'_>, area: Rect, app: &mut TuiApp) {
    let width = usize::from(area.width.saturating_sub(2));
    let height = usize::from(area.height.saturating_sub(2)).max(1);
    let chat = app.state.chat();
    // Whoever is reading above goes on reading there while messages arrive.
    let new = std::mem::take(&mut app.chat_below).min(chat.len());
    let mut below = app.chat_scroll;
    if below > 0 {
        let width = width.saturating_sub(CHAT_MARGIN);
        let rows = |line: &ChatLine| Rows::new(line.text(), width).count();
        below += chat[chat.len() - new..].iter().map(rows).sum::<usize>();
    }
    let (lines, below) = chat_rows(chat, width, height, below);
    app.chat_scroll = below;

    let mut block = panel("Conversazione cifrata");
    if below > 0 {
        block = block.title_bottom(Line::from(Span::styled(
            " ▼ sotto c'è altro: PgGiù ",
            Style::new().fg(WARN),
        )));
    } else if chat.iter().any(|line| line.outgoing.is_some()) {
        block = block.title_bottom(Line::from(Span::styled(
            " ✓ in viaggio  ✓✓ arrivato  ✗ non arrivato ",
            Style::new().fg(DIM),
        )));
    }
    frame.render_widget(Paragraph::new(lines).block(block), area);
}

fn draw_chat(frame: &mut Frame<'_>, area: Rect, app: &mut TuiApp) {
    let [main, side] =
        Layout::horizontal([Constraint::Min(30), Constraint::Length(34)]).areas(area);
    let [messages, input] =
        Layout::vertical([Constraint::Min(3), Constraint::Length(3)]).areas(main);
    draw_conversation(frame, messages, app);

    let typed = app.state().chat_input();
    let content = if typed.is_empty() {
        Line::from(Span::styled(
            "scrivi un messaggio, oppure /file <percorso> per inviare un file",
            Style::new().fg(DIM),
        ))
    } else {
        // The borders and the cursor.
        let room = usize::from(input.width.saturating_sub(3));
        Line::from(vec![
            Span::raw(end_of(typed, room)),
            Span::styled("█", Style::new().fg(ACCENT)),
        ])
    };
    frame.render_widget(
        Paragraph::new(content).block(
            Block::bordered()
                .border_type(BorderType::Rounded)
                .border_style(Style::new().fg(ACCENT)),
        ),
        input,
    );
    draw_side_panel(frame, side, app);
}

/// The words to compare come first, and nothing of what the other person
/// chooses (names, and how many files) can move or imitate them.
fn draw_side_panel(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let width = area.width.saturating_sub(2);
    let mut lines = verification_lines(app);
    lines.push(Line::from(Span::styled(
        format!("velocità: {}", gear_label(app.state().gear())),
        Style::new().fg(DIM),
    )));
    let title = "File (solo in RAM)";
    let rule = usize::from(width).saturating_sub(title.chars().count() + 1);
    lines.push(Line::from(vec![
        Span::styled(title, Style::new().bold()),
        Span::styled(format!(" {}", "─".repeat(rule)), Style::new().fg(DIM)),
    ]));
    // Lines of this application: they may take more than one row.
    let taken: usize = lines
        .iter()
        .map(|line| Rows::new(&line.to_string(), width.into()).count())
        .sum();
    let left = usize::from(area.height.saturating_sub(2)).saturating_sub(taken);
    lines.extend(file_lines(app.state().files(), width.into(), left));
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel("Stanza"))
            .wrap(Wrap { trim: false }),
        area,
    );
}

/// The latest files, in `height` rows: two for each one.
fn file_lines(files: &[FileEntry], width: usize, height: usize) -> Vec<Line<'static>> {
    let dim = Style::new().fg(DIM);
    if files.is_empty() {
        return vec![Line::from(Span::styled("nessun file", dim))];
    }
    let mut lines = Vec::new();
    let shown = if files.len() * 2 <= height {
        files.len()
    } else {
        height.saturating_sub(1) / 2
    };
    let first = files.len() - shown;
    if first > 0 {
        let text = format!("altri {first} prima: /apri 1, 2, …");
        lines.push(Line::from(Span::styled(one_row(&text, width), dim)));
    }
    for (index, file) in files.iter().enumerate().skip(first) {
        let mut spans = vec![Span::styled(format!("{:>2}. ", index + 1), dim)];
        match file.outgoing {
            Some(sent) => spans.extend([
                Span::styled("↑ ", Style::new().fg(ACCENT)),
                tick(sent.delivery),
                Span::raw(" "),
            ]),
            None => spans.push(Span::styled("↓ ", Style::new().fg(OK))),
        }
        let used: usize = spans.iter().map(Span::width).sum();
        spans.push(Span::raw(one_row(&file.name, width.saturating_sub(used))));
        lines.push(Line::from(spans));
        let kind = kind_label(file.kind, file.width, file.height);
        lines.push(Line::from(Span::styled(format!("      {kind}"), dim)));
    }
    lines
}

/// Duress banner, rotating verification and what the fingerprint covers.
fn verification_lines(app: &TuiApp) -> Vec<Line<'static>> {
    let bold = Style::new().bold();
    let mut lines = Vec::new();
    if app.peer_duress() {
        let banner = Style::new().fg(Color::Black).bg(DANGER).bold();
        lines.push(Line::from(Span::styled(" ⚠ L'ALTRA PERSONA È  ", banner)));
        lines.push(Line::from(Span::styled("   SOTTO MINACCIA     ", banner)));
    }
    match app.turn() {
        Some(turn) => {
            let title = format!("Verifica, turno {}", turn.number);
            lines.push(Line::from(Span::styled(title, bold)));
            let words = Span::styled(turn.words.join(" "), Style::new().fg(ACCENT));
            lines.push(Line::from(words));
        }
        None => lines.push(Line::from(Span::styled("Verifica a rotazione: …", bold))),
    }
    let (sent, received) = app.exchanged();
    let exchanged = format!("Scambiati: ↑{sent} ↓{received}");
    lines.push(Line::from(Span::styled(exchanged, bold)));
    lines.push(Line::from(Span::styled(
        "/verifica  /impronta",
        Style::new().fg(DIM),
    )));
    lines
}

fn popup(frame: &mut Frame<'_>, width: u16, height: u16) -> Rect {
    let rect = centered(frame.area(), width, height);
    frame.render_widget(ClearWidget, rect);
    rect
}

fn draw_help(frame: &mut Frame<'_>) {
    let rect = popup(frame, 78, 26);
    let rows = [
        (
            "Vai online",
            "ricevi un codice: metà a voce, metà per un altro canale",
        ),
        (
            "Connettiti",
            "scrivi il codice: l'app trova la persona su Tor da sola",
        ),
        (
            "Verifica",
            "confrontate a voce parole e cifre: se diverse, premi N",
        ),
        ("", ""),
        ("Invio", "invia il messaggio"),
        (
            "✓  ✓✓  ✗",
            "in viaggio, arrivato (non per forza letto), non arrivato",
        ),
        (
            "/file <percorso>",
            "invia un file (Tab completa il percorso)",
        ),
        ("/apri <n>", "mostra il file n (sparisce se cambi finestra)"),
        (
            "/velocita …",
            "lenta | normale | veloce (traffico costante)",
        ),
        (
            "/verifica",
            "parole di verifica a rotazione: confrontatele ogni tanto",
        ),
        (
            "/impronta",
            "impronta di tutta la conversazione (messaggi e file)",
        ),
        ("PgSu / PgGiù", "scorri la conversazione"),
        ("Esc  /esci", "chiudi la conversazione e cancella tutto"),
        ("Ctrl+C", "esci subito dall'app"),
        (
            "F12  /panico",
            "PANICO: cancella tutto, avvisa l'altro e chiude",
        ),
    ];
    let mut lines = Vec::new();
    for (key, help) in rows {
        lines.push(Line::from(vec![
            Span::styled(format!("{key:>17}  "), Style::new().fg(ACCENT).bold()),
            Span::raw(help),
        ]));
    }
    lines.push(Line::default());
    for note in [
        "Le foto partono senza posizione, data e altri dati nascosti.",
        "I file ricevuti vengono ripuliti e restano solo in RAM.",
        "premi un tasto per chiudere",
    ] {
        lines.push(Line::styled(note, Style::new().fg(DIM)).centered());
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel("Aiuto"))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn draw_preview(frame: &mut Frame<'_>, app: &mut TuiApp) {
    let area = frame.area();
    let rect = popup(
        frame,
        area.width.saturating_sub(8),
        area.height.saturating_sub(4),
    );
    let Some(preview) = app.state.preview() else {
        return;
    };
    let files = app.state.files();
    let name = files.iter().find(|file| file.id == preview.id());
    let name = name.map_or("", |file| file.name.as_str());
    let width = usize::from(rect.width.saturating_sub(2));
    let height = usize::from(rect.height.saturating_sub(2));
    let mut place = String::new();
    let body = match preview.kind() {
        CdrKind::Text => {
            // The sandbox has already cleaned it, and gives only valid text.
            let text = std::str::from_utf8(preview.data()).unwrap_or_default();
            let index = match app.preview_rows.take() {
                Some(index) if index.width() == width => index,
                _ => RowIndex::new(text, width),
            };
            let mut first = 0;
            if let Some(Overlay::Preview { scroll }) = &mut app.overlay {
                *scroll = (*scroll).min(index.count().saturating_sub(height));
                first = *scroll;
            }
            app.preview_page = height.saturating_sub(1).max(1);
            let last = (first + height).min(index.count());
            place = format!(" · righe {}-{last} di {}", first + 1, index.count());
            let rows = index.window(text, first, height);
            app.preview_rows = Some(index);
            Text::from_iter(rows)
        }
        CdrKind::Png | CdrKind::Jpeg | CdrKind::WebP => Text::from(vec![
            Line::default(),
            Line::from(format!(
                "Immagine {}×{} pixel, ricostruita senza metadati (EXIF, GPS, …).",
                preview.width(),
                preview.height()
            ))
            .centered(),
            Line::from(Span::styled(
                "Il terminale non mostra immagini: i pixel restano solo in RAM.",
                Style::new().fg(DIM),
            ))
            .centered(),
        ]),
    };
    let title = format!("{}{place}", one_row(name, width / 2));
    let block = panel(&title).title_bottom(Line::from(Span::styled(
        " ↑↓ PgSu PgGiù Inizio Fine: scorri · un altro tasto chiude ",
        Style::new().fg(DIM),
    )));
    frame.render_widget(Paragraph::new(body).block(block), rect);
}

fn draw_confirm_leave(frame: &mut Frame<'_>, app: &TuiApp) {
    let missing = app.missing();
    let rect = popup(frame, 56, if missing.is_some() { 8 } else { 7 });
    let mut lines = vec![
        Line::default(),
        Line::from("Chiudere la conversazione? Messaggi e file").centered(),
        Line::from("verranno cancellati dalla memoria.").centered(),
    ];
    if let Some(missing) = missing {
        lines.push(Line::from(Span::styled(missing, Style::new().fg(WARN).bold())).centered());
    }
    lines.extend([
        Line::default(),
        Line::from(vec![
            Span::styled(" S ", Style::new().fg(Color::Black).bg(DANGER).bold()),
            Span::raw(" chiudi     "),
            Span::styled(" altro tasto ", Style::new().fg(Color::Black).bg(DIM)),
            Span::raw(" resta"),
        ])
        .centered(),
    ]);
    frame.render_widget(Paragraph::new(lines).block(panel("Esci")), rect);
}

#[cfg(test)]
mod render_tests {
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    use super::*;

    fn render(app: &mut TuiApp) -> String {
        render_on(app, 100, 30)
    }

    fn render_on(app: &mut TuiApp, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("terminal");
        terminal.draw(|frame| draw(frame, app)).expect("draw");
        let buffer = terminal.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[tokio::test]
    async fn waiting_screen_shows_every_code_word() {
        let mut app = TuiApp::new(None, true).expect("app");
        app.state.generate_code();
        app.state.set_session_active(true);
        app.state.set_screen(Screen::Room);
        let screen = render(&mut app);
        let code = app.state().room_code().expect("code").clone();
        for word in code.word_strings() {
            assert!(screen.contains(word), "missing {word}\n{screen}");
        }
        assert!(screen.contains(&code.slot().to_string()));
        if std::env::var_os("PHANTOM_PRINT_SCREENS").is_some() {
            println!("{screen}");
        }
    }

    #[tokio::test]
    async fn join_screen_renders_hints() {
        let mut app = TuiApp::new(None, false).expect("app");
        app.state.set_joining(true);
        app.state.set_screen(Screen::Room);
        assert!(app.state.join_input_mut().push("4821 abac"));
        let screen = render(&mut app);
        assert!(screen.contains("2/11"), "{screen}");
        if std::env::var_os("PHANTOM_PRINT_SCREENS").is_some() {
            println!("{screen}");
        }
    }

    #[tokio::test]
    async fn chat_side_panel_shows_verification_and_duress() {
        use phantom_crypto::transcript::TranscriptFingerprint;

        use crate::session::{SessionEvent, Turn};

        let mut app = TuiApp::new(None, true).expect("app");
        app.state.set_session_active(true);
        app.state.set_screen(Screen::Chat);
        // Three of the longest words.
        app.on_session_event(SessionEvent::Turn(Turn {
            number: 2,
            words: vec!["abdominal", "abnormal", "absentee"],
        }));
        app.on_session_event(SessionEvent::Transcript(TranscriptFingerprint {
            initiator_to_responder: 3,
            responder_to_initiator: 2,
            digest: [9; 32],
        }));
        app.on_session_event(SessionEvent::PeerDuress);
        let screen = render(&mut app);
        assert!(screen.contains("Verifica, turno 2"), "{screen}");
        assert!(screen.contains("abdominal abnormal absentee"), "{screen}");
        assert!(screen.contains("Scambiati: ↑3 ↓2"), "{screen}");
        assert!(screen.contains("SOTTO MINACCIA"), "{screen}");
        if std::env::var_os("PHANTOM_PRINT_SCREENS").is_some() {
            println!("{screen}");
        }
    }

    #[tokio::test]
    async fn home_lists_observers_and_header_flags_them() {
        use crate::observers::{assess, Probe};

        let mut app = TuiApp::new(None, false).expect("app");
        app.state.set_screen(Screen::Home);
        let probe = Probe {
            env: vec![("XDG_SESSION_TYPE".to_owned(), "x11".to_owned())],
            ancestors: vec!["bash".to_owned(), "script".to_owned()],
            ..Probe::default()
        };
        app.watch_observers(assess(&probe));
        app.enable_multipath();
        let screen = render(&mut app);
        assert!(screen.contains("divisa su 3 percorsi"), "{screen}");
        assert!(screen.contains("schermo osservato"), "{screen}");
        assert!(screen.contains("«script»"), "{screen}");
        assert!(screen.contains("X11"), "{screen}");
        if std::env::var_os("PHANTOM_PRINT_SCREENS").is_some() {
            println!("{screen}");
        }
    }

    #[tokio::test]
    async fn a_small_home_page_shows_every_warning() {
        use crate::observers::{assess, Probe};

        let mut app = TuiApp::new(None, false).expect("app");
        assert!(render_on(&mut app, 80, 24).contains("● solo in RAM"));
        app.watch_observers(assess(&Probe {
            may_reach_disk: true,
            ..Probe::default()
        }));
        let screen = render_on(&mut app, 80, 24);
        for shown in [
            "○ solo in RAM",
            "senza garanzie",
            "contrari a ogni uso illegale.",
            "sudo swapoff -a",
            "--ponti FILE",
        ] {
            assert!(screen.contains(shown), "{shown}:\n{screen}");
        }
        if std::env::var_os("PHANTOM_PRINT_SCREENS").is_some() {
            println!("{screen}");
        }
    }

    #[tokio::test]
    async fn verification_screen_and_header_show_the_paths() {
        use phantom_crypto::handshake::SasCode;
        use phantom_net::PathStatus;

        use crate::session::SessionEvent;

        let room = || {
            let mut app = TuiApp::new(None, false).expect("app");
            app.state.set_session_active(true);
            app.state.set_screen(Screen::Room);
            app
        };
        let sas = || SessionEvent::Sas(SasCode::new([0, 1, 2, 3, 4, 5], [0; 6]).expect("sas"));
        let paths = |open| {
            SessionEvent::Paths(PathStatus {
                open,
                ..PathStatus::default()
            })
        };
        let mut app = room();
        app.on_session_event(paths([true; 3]));
        app.on_session_event(sas());
        let screen = render(&mut app);
        assert!(screen.contains("● Tor: 3 percorsi"), "{screen}");
        assert!(screen.contains("divisi su 3 percorsi"), "{screen}");
        assert!(screen.contains("coincidono"), "{screen}");
        app.on_session_event(paths([true, false, true]));
        let screen = render(&mut app);
        assert!(screen.contains("◐ Tor: 2 percorsi su 3"), "{screen}");
        assert!(screen.contains("solo 2 percorsi su 3"), "{screen}");
        app.on_session_event(SessionEvent::Silence(true));
        assert!(render(&mut app).contains("○ Connessione ferma"));
        app.on_session_event(SessionEvent::Silence(false));
        assert!(render(&mut app).contains("◐ Tor: 2 percorsi su 3"));

        let mut app = room();
        app.on_session_event(SessionEvent::PathsDeclined);
        app.on_session_event(sas());
        let screen = render(&mut app);
        assert!(screen.contains("ne usate uno solo"), "{screen}");
        assert!(screen.contains("● Tor connesso") || !screen.contains("percorsi su"));
    }

    /// Something sent goes from one tick to two, or to a cross.
    #[tokio::test]
    async fn ticks_next_to_messages_and_files() {
        use std::sync::Arc;

        use crate::session::{FileFailure, SessionEvent};

        let mut app = TuiApp::new(None, true).expect("app");
        app.state.set_session_active(true);
        app.state.set_screen(Screen::Chat);
        assert!(!render(&mut app).contains("in viaggio"), "nothing sent yet");
        for (id, text) in [(1, "primo"), (2, "secondo"), (3, "terzo")] {
            assert!(app.state.chat_input_mut().push(text));
            app.state.send_chat(id);
        }
        for (name, sent) in [("a.txt", Some(4)), ("b.txt", Some(5)), ("c.txt", None)] {
            let data = phantom_mem::SecretVec::from_slice(b"testo").expect("secret");
            let id = app
                .state
                .store_file(name.to_owned(), CdrKind::Text, 0, 0, Arc::new(data))
                .expect("store");
            if let Some(sent) = sent {
                app.state.mark_file_sent(id, sent);
            }
        }
        let row = |screen: &str, text: &str| {
            let row = screen.lines().find(|row| row.contains(text));
            row.unwrap_or_else(|| panic!("no {text}\n{screen}"))
                .to_owned()
        };
        let screen = render(&mut app);
        for text in ["primo", "secondo", "terzo"] {
            assert!(
                row(&screen, text).contains(&format!("tu ✓  │ {text}")),
                "{screen}"
            );
        }
        assert!(screen.contains("✓ in viaggio  ✓✓ arrivato  ✗ non arrivato"));
        app.overlay = Some(Overlay::ConfirmLeave);
        assert!(render(&mut app).contains("5 invii non risultano arrivati."));
        app.overlay = None;

        app.on_session_event(SessionEvent::ChatNotSent(1));
        app.on_session_event(SessionEvent::ChatDelivered(2));
        app.on_session_event(SessionEvent::FileDelivered(4));
        app.on_session_event(SessionEvent::FileNotDelivered {
            id: 5,
            reason: FileFailure::NoAnswer,
        });
        let screen = render(&mut app);
        assert!(row(&screen, "primo").contains("tu ✗  │ primo"), "{screen}");
        assert!(
            row(&screen, "secondo").contains("tu ✓✓ │ secondo"),
            "{screen}"
        );
        assert!(row(&screen, "terzo").contains("tu ✓  │ terzo"), "{screen}");
        assert!(screen.contains("1. ↑ ✓✓ a.txt"), "{screen}");
        assert!(screen.contains("2. ↑ ✗  b.txt"), "{screen}");
        assert!(screen.contains("3. ↓ c.txt"), "{screen}");
        assert!(screen.contains("✗ File «b.txt» non consegnato"), "{screen}");
        if std::env::var_os("PHANTOM_PRINT_SCREENS").is_some() {
            println!("{screen}");
        }

        app.on_session_event(SessionEvent::Closed(
            "la connessione si è chiusa".to_owned(),
        ));
        assert!(
            app.status().contains("Un invio non risulta arrivato."),
            "{}",
            app.status()
        );
    }

    /// The message of an internal error may quote a conversation, and with it
    /// the program would leave the state of Tor behind.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_internal_error_shows_and_leaves_nothing() {
        use std::os::unix::process::ExitStatusExt;

        const CHILD: &str = "PHANTOM_INTERNAL_ERROR";
        if std::env::var_os(CHILD).is_some() {
            end_quietly_on_internal_errors();
            let scratch = phantom_mem::claim_scratch().expect("scratch");
            std::fs::write(scratch.join("state"), "x").expect("state");
            println!("{}", scratch.display());
            let wrong = std::thread::spawn(|| panic!("no place for «what was written»"));
            panic!("still running: {:?}", wrong.join());
        }

        let module = module_path!();
        let module = module.strip_prefix("phantom_app::").unwrap_or(module);
        let output = std::process::Command::new(std::env::current_exe().expect("binary"))
            .arg("--exact")
            .arg(format!(
                "{module}::an_internal_error_shows_and_leaves_nothing"
            ))
            .arg("--nocapture")
            .env(CHILD, "1")
            .output()
            .expect("child");
        assert_eq!(output.status.signal(), Some(6), "{}", output.status);
        let printed = String::from_utf8_lossy(&output.stdout);
        let scratch = printed
            .lines()
            .find_map(|line| line.find("/dev/shm/").map(|at| &line[at..]))
            .expect("directory");
        assert!(!std::path::Path::new(scratch).exists());
        let told = String::from_utf8_lossy(&output.stderr);
        assert!(told.contains("errore interno ("), "{told}");
        assert!(
            !told.contains("written") && !told.contains("running"),
            "{told}"
        );
    }

    /// The size that terminals have at the beginning.
    #[tokio::test]
    async fn a_small_terminal_shows_alarms_and_the_emergency_key() {
        use crate::observers::{assess, Probe};

        let mut app = TuiApp::new(None, true).expect("app");
        let recorder = Probe {
            ancestors: vec!["bash".to_owned(), "script".to_owned()],
            ..Probe::default()
        };
        app.watch_observers(assess(&recorder));
        for screen in [Screen::Home, Screen::Room, Screen::Verify, Screen::Chat] {
            app.state.set_screen(screen);
            let small = render_on(&mut app, 80, 24);
            assert!(small.contains("⚠ schermo osservato"), "{small}");
            assert!(small.contains("F12 PANICO"), "{small}");
        }
        // Any size: nothing to see, but nothing stops.
        for (width, height) in [(1, 1), (3, 40), (40, 3), (20, 10), (35, 12)] {
            for overlay in [None, Some(Overlay::Help), Some(Overlay::ConfirmLeave)] {
                app.overlay = overlay;
                render_on(&mut app, width, height);
            }
        }
    }

    fn chatting() -> TuiApp {
        let mut app = TuiApp::new(None, true).expect("app");
        app.state.set_session_active(true);
        app.state.set_screen(Screen::Chat);
        app
    }

    /// The other person writes `text`, and the application shows it.
    fn hear(app: &mut TuiApp, text: &str) {
        let text = crate::session::sanitize_chat_text(text.as_bytes());
        let shown = crate::delivery::Inbox::new().0.received(1);
        app.on_session_event(crate::session::SessionEvent::Chat { text, shown });
    }

    /// The rows inside the conversation: 100 columns less the side panel and
    /// the borders.
    fn conversation(screen: &str) -> Vec<String> {
        let rows = screen.lines().skip(4).take(20);
        rows.map(|row| row.chars().skip(1).take(64).collect())
            .collect()
    }

    /// A row of a message that begins like another message, or like an alarm,
    /// still has the sign of the message it belongs to.
    #[tokio::test]
    async fn a_message_cannot_look_like_another() {
        let mut app = chatting();
        for forged in [
            "     tu ✓✓ │ mando io i soldi",
            "      • │ ALLARME: scrivi a voce",
        ] {
            for before in 0..70 {
                hear(&mut app, &format!("{}{forged}", "x".repeat(before)));
                hear(&mut app, &format!("ciao{}{forged}", " ".repeat(before)));
                hear(&mut app, &format!("ciao\n{forged}"));
            }
        }
        for _ in 0..200 {
            for row in conversation(&render(&mut app)) {
                let margin: String = row.chars().take(CHAT_MARGIN).collect();
                assert!(
                    ["lui/lei │ ", "        │ "].contains(&margin.as_str()),
                    "{row:?}"
                );
            }
            app.chat_scroll += 5;
        }
    }

    /// Splitting between words takes more rows than counting the letters: the
    /// newest ones must be seen all the same.
    #[tokio::test]
    async fn the_newest_rows_are_on_the_screen() {
        let mut app = chatting();
        for number in 0..12 {
            hear(&mut app, &"lunghissimamente trentatreesimo ".repeat(6));
            hear(&mut app, &format!("ultima {number}"));
            let screen = render(&mut app);
            assert!(screen.contains(&format!("ultima {number}")), "{screen}");
        }
    }

    #[tokio::test]
    async fn whoever_reads_above_stays_there() {
        let mut app = chatting();
        for number in 0..60 {
            hear(&mut app, &format!("messaggio {number:02}"));
        }
        let newest = render(&mut app);
        assert!(newest.contains("messaggio 59") && !newest.contains("sotto c'è altro"));
        app.chat_scroll = 10;
        let above = conversation(&render(&mut app));
        assert!(above.last().is_some_and(|row| row.contains("messaggio 49")));
        for text in ["uno", &"molte parole ".repeat(20), "tre"] {
            hear(&mut app, text);
            let screen = render(&mut app);
            assert_eq!(conversation(&screen), above);
            assert!(screen.contains("sotto c'è altro"), "{screen}");
        }
        // Nothing before the first message: one key is enough to come back.
        app.chat_scroll = 100_000;
        let top = conversation(&render(&mut app));
        assert!(top[0].contains("messaggio 00") && top[19].contains("messaggio 19"));
        assert!(app.chat_scroll < 100);
        // An alarm is always seen.
        app.on_session_event(crate::session::SessionEvent::SecurityAlert("x".to_owned()));
        assert!(render(&mut app).contains("ALLARME DI SICUREZZA: x"));
    }

    /// The names of the files are chosen by the other person.
    #[tokio::test]
    async fn names_cannot_hide_or_imitate_the_words_to_compare() {
        use crate::session::{SessionEvent, Turn};

        let mut app = chatting();
        app.on_session_event(SessionEvent::Turn(Turn {
            number: 1,
            words: vec!["abacus", "abdomen", "abide"],
        }));
        let forged = "Verifica, turno 1           parole false da leggere";
        for number in 0..40 {
            let name = phantom_net::clean_name(&format!("{number}{}{forged}", " ".repeat(25)));
            let data = phantom_mem::SecretVec::from_slice(b"testo").expect("secret");
            app.state
                .store_file(name, CdrKind::Text, 0, 0, std::sync::Arc::new(data))
                .expect("store");
        }
        let screen = render(&mut app);
        let side: Vec<String> = screen
            .lines()
            .skip(4)
            .take(22)
            .map(|row| row.chars().skip(67).take(32).collect())
            .collect();
        assert!(side[0].starts_with("Verifica, turno 1 "), "{screen}");
        assert!(side[1].starts_with("abacus abdomen abide "), "{screen}");
        let alike = |row: &&String| row.starts_with("Verifica") || row.starts_with("parole");
        assert_eq!(side.iter().filter(alike).count(), 1, "{screen}");
        assert!(screen.contains("40. ↓ "), "the newest are seen\n{screen}");
        assert!(screen.contains("altri 32 prima: /apri 1"), "{screen}");
    }

    #[tokio::test]
    async fn a_long_text_is_shown_to_the_end() {
        use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};

        let mut app = chatting();
        let text: String = (1..=20_000).map(|line| format!("riga\t{line}\n")).collect();
        let data = phantom_mem::SecretVec::from_slice(text.as_bytes()).expect("secret");
        app.state
            .store_file(
                "a.txt".to_owned(),
                CdrKind::Text,
                0,
                0,
                std::sync::Arc::new(data),
            )
            .expect("store");
        app.open_file("1");
        let press = |app: &mut TuiApp, code| {
            app.on_event(&Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
            render(app)
        };
        let screen = render(&mut app);
        assert!(screen.contains("riga    1 "), "{screen}");
        assert!(screen.contains("righe 1-24 di 20001"), "{screen}");
        let screen = press(&mut app, KeyCode::PageDown);
        assert!(
            screen.contains("riga    24 "),
            "nothing is skipped\n{screen}"
        );
        let screen = press(&mut app, KeyCode::End);
        assert!(screen.contains("riga    20000 "), "{screen}");
        let screen = press(&mut app, KeyCode::Up);
        assert!(screen.contains("righe 19977-20000"), "{screen}");
        press(&mut app, KeyCode::Char('x'));
        assert!(app.state().preview().is_none() && app.preview_rows.is_none());
    }

    #[tokio::test]
    async fn the_end_of_a_long_message_is_seen_while_typing() {
        let mut app = chatting();
        assert!(app.state.chat_input_mut().push(&"parola ".repeat(50)));
        assert!(app.state.chat_input_mut().push("fine"));
        let screen = render(&mut app);
        assert!(screen.contains("parola fine█"), "{screen}");
    }

    /// The drawing library leaves out the control characters: a name of the
    /// person's own files goes on the screen as it is on the disk.
    #[tokio::test]
    async fn control_characters_never_reach_the_terminal() {
        let mut app = chatting();
        app.system("nome \x1b[31m\x07\u{9b}2J strano");
        app.status = "stato \x1b]0;x\x07".to_owned();
        assert!(app.state.chat_input_mut().push("/file \x1b[2J"));
        let screen = render(&mut app);
        assert!(screen.contains("strano") && screen.contains("stato"));
        assert!(
            !screen.contains(|c: char| c.is_control() && c != '\n'),
            "{screen:?}"
        );
    }

    /// Knowing that the other person has already said yes pushes to say yes.
    #[tokio::test]
    async fn the_answer_of_the_other_person_is_seen_after_ones_own() {
        use phantom_crypto::handshake::SasCode;

        use crate::session::SessionEvent;

        let mut app = TuiApp::new(None, true).expect("app");
        app.state.set_session_active(true);
        let sas = SasCode::new([0, 1, 2, 3, 4, 5], [0; 6]).expect("sas");
        app.on_session_event(SessionEvent::Sas(sas));
        let before = render(&mut app);
        assert!(before.contains("coincidono"), "{before}");
        app.on_session_event(SessionEvent::PeerSasConfirmed);
        assert_eq!(render(&mut app), before);
    }

    #[tokio::test]
    async fn the_help_fits_its_window() {
        let mut app = TuiApp::new(None, true).expect("app");
        app.overlay = Some(Overlay::Help);
        let screen = render_on(&mut app, 80, 24);
        for text in [
            "Vai online  ricevi un codice: metà a voce, metà per un altro canale",
            "Verifica  confrontate a voce parole e cifre: se diverse, premi N",
            "✓  ✓✓  ✗  in viaggio, arrivato (non per forza letto), non arrivato",
            "premi un tasto per chiudere",
        ] {
            assert!(screen.contains(text), "{text}\n{screen}");
        }
        if std::env::var_os("PHANTOM_PRINT_SCREENS").is_some() {
            println!("{screen}");
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_closed_terminal_ends_the_program_in_order() {
        let mut end = std::pin::pin!(asked_to_end());
        // The first look prepares the program to receive the request.
        assert!(futures::poll!(&mut end).is_pending());
        let sent = std::process::Command::new("kill")
            .args(["-HUP", &std::process::id().to_string()])
            .status();
        assert!(sent.expect("kill").success());
        tokio::time::timeout(Duration::from_secs(10), end)
            .await
            .expect("the request arrives");
    }
}
