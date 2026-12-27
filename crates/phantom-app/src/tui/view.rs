//! Rendering and the terminal event loop.

use std::io::stdout;
use std::time::{Duration, Instant};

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

use super::cards::{card_rows, incoming_rows, is_new, CARD_ROWS, INCOMING_ROWS};
use super::rows::{drawn, end_of, one_row, RowIndex, Rows};
use super::{
    gear_label, kind_label, CodeHint, Flow, MenuItem, Overlay, TuiApp, CODE_FIELDS, MENU,
    PANIC_FLUSH_DELAY,
};
use crate::app_state::{ChatParty, Delivery, FileEntry, Screen};
use crate::chat_log::{ChatLine, ChatLog};
use crate::cover::CoverStatus;
use crate::hardening::tell;
use crate::observers::Severity;
use phantom_crypto::multipath::PATHS;
use phantom_wasm_cdr::{CdrKind, DocumentKind};

pub(super) const ACCENT: Color = Color::Cyan;
pub(super) const OK: Color = Color::Green;
const WARN: Color = Color::Yellow;
pub(super) const DANGER: Color = Color::Red;
pub(super) const DIM: Color = Color::DarkGray;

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
        end_anyway();
        // Before anything that could fail in turn.
        phantom_mem::wipe_scratch();
        restore_terminal();
        let place = info
            .location()
            .map_or_else(String::new, |place| format!(" ({place})"));
        tell(format_args!(
            "errore interno{place}: tutto è stato cancellato e il programma si è chiuso"
        ));
        phantom_mem::vanish(1);
    }));
}

/// Longest time that an emergency may take.
const EMERGENCY_PATIENCE: Duration = Duration::from_secs(2);

/// Ends the program even if the terminal takes nothing more, and whoever writes
/// to it waits for ever.
fn end_anyway() {
    // Without another thread the emergency goes on as it can.
    let _ = std::thread::Builder::new().spawn(|| {
        std::thread::sleep(EMERGENCY_PATIENCE);
        vanish();
    });
}

/// Ends the program at once. The files of Tor in RAM would outlive it, and are
/// removed first.
///
/// To the shell, and to the logs of the system, it is a program that ended as
/// usual: one that is aborted is noted down there, with its name and the time.
fn vanish() -> ! {
    phantom_mem::wipe_scratch();
    phantom_mem::vanish(0)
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
                end_anyway();
                restore_terminal();
                vanish();
            }
            Flow::AbortAfterFlush => {
                end_anyway();
                restore_terminal();
                tokio::time::sleep(PANIC_FLUSH_DELAY).await;
                vanish();
            }
        }
    }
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
        Some(Overlay::ConfirmDocument { .. }) => draw_confirm_document(frame, app),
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

/// Shown when the text of the conversation is not in `memfd_secret`. Either
/// the kernel does not have it, or the limit on locked memory is too low.
const WEAKER_MEMORY: &str = "! Manca la memoria protetta: la chat è in quella normale. Serve \
                             Linux 6.5 o più recente, e che il sistema ne conceda abbastanza.";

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
        Span::styled(" 🧅 PHANTOMROOM ", Style::new().fg(ACCENT).bold()),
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
        _ if matches!(app.overlay(), Some(Overlay::ConfirmDocument { .. })) => {
            "F12 PANICO · S invia il testo · N o Esc non inviare · ↑↓ PgSu/PgGiù scorri"
        }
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
    lines.extend([Line::default(), Line::from(crate::DISCLAIMER.join(" "))]);
    // A small terminal leaves out what comes last.
    let mut warnings = observer_lines(app);
    if !app.state().text_is_protected() {
        warnings.push(Line::styled(WEAKER_MEMORY, Style::new().fg(WARN)));
    }
    if !warnings.is_empty() {
        lines.push(Line::default());
        lines.extend(warnings);
    }
    if app.multipath() {
        let text = format!("Ogni conversazione sarà divisa su {PATHS} percorsi Tor separati.");
        lines.extend([Line::default(), Line::styled(text, Style::new().fg(OK))]);
    }
    if phantom_net::pluggable::installed_bridges().is_none() && !app.is_demo() {
        let text =
            "Il tuo provider vede che usi Tor (non cosa dici). Per nasconderlo: phantomroom \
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
fn chat_margin(line: ChatLine<'_>, row: usize) -> Vec<Span<'static>> {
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

/// Rows that a line of the conversation takes, `width` columns wide.
fn rows_of(line: ChatLine<'_>, width: usize) -> usize {
    match line.file {
        Some(_) => CARD_ROWS,
        None => Rows::new(line.text(), width).count(),
    }
}

/// The rows of a line of the conversation, `width` columns wide, without what
/// is before them.
fn line_rows(line: ChatLine<'_>, files: &[FileEntry], width: usize) -> Vec<Line<'static>> {
    if let Some(card) = line.file {
        return card_rows(card, line.text(), files, width).into();
    }
    let style = match line.from {
        ChatParty::System => Style::new().fg(DIM),
        ChatParty::Local | ChatParty::Peer => Style::new(),
    };
    Rows::new(line.text(), width)
        .map(|row| Line::from(Span::styled(drawn(&line.text()[row], width), style)))
        .collect()
}

/// The rows of the conversation on a screen of `height` rows, with `below` of
/// them left out at the bottom. Returns also how many are really left out: at
/// the top there is nothing more to show.
fn chat_rows(
    chat: &ChatLog,
    files: &[FileEntry],
    width: usize,
    height: usize,
    below: usize,
) -> (Vec<Line<'static>>, usize) {
    let width = width.saturating_sub(CHAT_MARGIN).max(1);
    let mut lines = Vec::new();
    let mut to_skip = below;
    // From the newest: the older ones do not have to be split at all.
    for line in chat.iter().rev() {
        if to_skip > 0 {
            let rows = rows_of(line, width);
            if rows <= to_skip {
                to_skip -= rows;
                continue;
            }
        }
        let rows = line_rows(line, files, width);
        for (number, row) in rows.into_iter().enumerate().rev() {
            if to_skip > 0 {
                to_skip -= 1;
                continue;
            }
            let mut spans = chat_margin(line, number);
            spans.extend(row.spans);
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
            files,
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
    let files = app.state.files();
    // Whoever is reading above goes on reading there while messages arrive.
    let new = std::mem::take(&mut app.chat_below).min(chat.len());
    let mut below = app.chat_scroll;
    let rows = |line: ChatLine<'_>| rows_of(line, width.saturating_sub(CHAT_MARGIN).max(1));
    if below > 0 {
        below += chat.iter().rev().take(new).map(rows).sum::<usize>();
    }
    let (lines, below) = chat_rows(chat, files, width, height, below);
    app.chat_scroll = below;
    let mut left = below;
    let new_file_below = files.iter().any(FileEntry::is_new)
        && chat
            .iter()
            .rev()
            .take_while(|line| {
                let is_below = left > 0;
                left = left.saturating_sub(rows(*line));
                is_below
            })
            .any(|line| line.file.is_some_and(|card| is_new(card, files)));

    let mut block = panel("Conversazione cifrata");
    if new_file_below {
        block = block.title_bottom(Line::from(Span::styled(
            " ▼ sotto c'è un nuovo file: PgGiù ",
            Style::new().fg(Color::Black).bg(OK).bold(),
        )));
    } else if below > 0 {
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
    let arriving = app.state().incoming().map_or(0, |_| INCOMING_ROWS);
    let [messages, incoming, input] = Layout::vertical([
        Constraint::Min(3),
        Constraint::Length(arriving as u16),
        Constraint::Length(3),
    ])
    .areas(main);
    draw_conversation(frame, messages, app);
    if let Some(file) = app.state().incoming() {
        let rows = incoming_rows(file, spinner(app), incoming.width.into());
        frame.render_widget(Paragraph::new(rows.to_vec()), incoming);
    }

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
        let mut about = vec![Span::styled(format!("      {kind}"), dim)];
        if file.is_new() {
            about.push(Span::styled(" · nuovo", Style::new().fg(OK).bold()));
        }
        lines.push(Line::from(about));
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
            "invia testo, PDF, DOCX o immagini (Tab completa)",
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
        "Dei PDF e DOCX parte solo il testo, e solo dopo la tua conferma.",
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

/// The rows of a text from the sandbox that fit a window of `width` columns and
/// `height` rows, and which ones they are. `scroll` stops at the last one.
fn text_window(
    text: &[u8],
    (width, height): (usize, usize),
    scroll: &mut usize,
    known: &mut Option<RowIndex>,
) -> (Vec<String>, String) {
    // The sandbox has already cleaned it, and gives only valid text.
    let text = std::str::from_utf8(text).unwrap_or_default();
    let index = match known.take() {
        Some(index) if index.width() == width => index,
        _ => RowIndex::new(text, width),
    };
    *scroll = (*scroll).min(index.count().saturating_sub(height));
    let last = (*scroll + height).min(index.count());
    let place = format!(" · righe {}-{last} di {}", *scroll + 1, index.count());
    let rows = index.window(text, *scroll, height);
    *known = Some(index);
    (rows, place)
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
            let Some(Overlay::Preview { scroll }) = &mut app.overlay else {
                return;
            };
            app.preview_page = height.saturating_sub(1).max(1);
            let rows;
            (rows, place) = text_window(
                preview.data(),
                (width, height),
                scroll,
                &mut app.preview_rows,
            );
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

/// What would leave of a document, before it does.
fn draw_confirm_document(frame: &mut Frame<'_>, app: &mut TuiApp) {
    let area = frame.area();
    let rect = popup(
        frame,
        area.width.saturating_sub(8),
        area.height.saturating_sub(4),
    );
    let Some(file) = app.documents.front() else {
        return;
    };
    let Some(Overlay::ConfirmDocument { scroll, ready_at }) = &mut app.overlay else {
        return;
    };
    let inside = Block::bordered().inner(rect);
    let width = usize::from(inside.width);
    let notice = format!(
        "Del {} parte solo questo testo, anche quello che nella pagina è coperto o non si vede. \
         Impaginazione e immagini no.",
        file.document.map_or("documento", DocumentKind::label)
    );
    let notice: Vec<Line<'_>> = Rows::new(&notice, width)
        .map(|row| Line::styled(drawn(&notice[row], width), Style::new().fg(WARN)))
        .collect();
    let above = u16::try_from(notice.len() + 1).unwrap_or(u16::MAX);
    let [top, middle, bottom] = Layout::vertical([
        Constraint::Length(above),
        Constraint::Min(1),
        Constraint::Length(2),
    ])
    .areas(inside);

    // Whoever wrote the document could make its text look like the question:
    // each of its rows has a sign before it.
    let height = usize::from(middle.height);
    app.preview_page = height.saturating_sub(1).max(1);
    let (rows, place) = text_window(
        file.sent.as_slice(),
        (width.saturating_sub(2), height),
        scroll,
        &mut app.preview_rows,
    );
    let rows = rows.into_iter().map(|row| {
        Line::from(vec![
            Span::styled("│ ", Style::new().fg(DIM)),
            Span::raw(row),
        ])
    });
    // It takes no answer yet: see `ANSWER_DELAY`.
    let color = if Instant::now() < *ready_at { DIM } else { OK };
    let question = Line::from(vec![
        Span::styled(" S ", Style::new().fg(Color::Black).bg(color).bold()),
        Span::raw(" invia     "),
        Span::styled(" N ", Style::new().fg(Color::Black).bg(color).bold()),
        Span::raw(" non inviare"),
    ])
    .centered();

    let title = format!("Inviare {}?{place}", one_row(&file.name, width / 2));
    let block = panel(&title).title_bottom(Line::from(Span::styled(
        " ↑↓ PgSu PgGiù Inizio Fine: scorri ",
        Style::new().fg(DIM),
    )));
    frame.render_widget(block, rect);
    frame.render_widget(Paragraph::new(notice), top);
    frame.render_widget(Paragraph::new(Text::from_iter(rows)), middle);
    frame.render_widget(Paragraph::new(vec![Line::default(), question]), bottom);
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
#[path = "view_tests.rs"]
mod render_tests;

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
