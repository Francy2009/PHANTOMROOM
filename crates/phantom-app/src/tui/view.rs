//! Rendering and the terminal event loop.

use std::io::stdout;
use std::time::Duration;

use crossterm::event::{
    DisableBracketedPaste, DisableFocusChange, EnableBracketedPaste, EnableFocusChange, EventStream,
};
use crossterm::execute;
use crossterm::terminal::{Clear, ClearType};
use futures::StreamExt;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Clear as ClearWidget, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};

use super::{
    gear_label, kind_label, CodeHint, Flow, MenuItem, Overlay, TuiApp, CODE_FIELDS, MENU,
    PANIC_FLUSH_DELAY,
};
use crate::app_state::{ChatParty, Delivery, Screen};
use crate::cover::CoverStatus;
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

pub async fn run(app: &mut TuiApp) -> std::io::Result<()> {
    let mut terminal = ratatui::init();
    let _ = execute!(stdout(), EnableBracketedPaste, EnableFocusChange);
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
    FileLoaded(
        Option<(
            u64,
            Result<std::sync::Arc<crate::outgoing_file::LoadedFile>, String>,
        )>,
    ),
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
        let (session_rx, file_loads) = app.io_handles();
        let has_loads = !file_loads.is_empty();
        let wake = tokio::select! {
            event = events.next() => Wake::Terminal(event),
            event = async {
                match session_rx {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => Wake::Session(event),
            loaded = async {
                if has_loads {
                    file_loads.join_next().await.and_then(Result::ok)
                } else {
                    std::future::pending().await
                }
            } => Wake::FileLoaded(loaded),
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
            Wake::FileLoaded(Some((epoch, result))) => {
                app.on_file_loaded(epoch, result);
                Flow::Continue
            }
            Wake::FileLoaded(None) | Wake::Tick => {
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

fn draw(frame: &mut Frame<'_>, app: &TuiApp) {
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
        Some(Overlay::Preview { scroll }) => draw_preview(frame, app, *scroll),
        Some(Overlay::ConfirmLeave) => draw_confirm_leave(frame, app),
        None => {}
    }
}

fn badge(label: &str, good: bool) -> Span<'static> {
    let (mark, color) = if good { ("●", OK) } else { ("○", WARN) };
    Span::styled(format!(" {mark} {label} "), Style::new().fg(color))
}

fn tor_badge(app: &TuiApp) -> Span<'static> {
    let (label, color) = if app.silent() {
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
        Span::styled(
            format!(" ⚠ {} avvisi ", app.observers().len()),
            Style::new().fg(WARN),
        )
    }
}

/// Lines describing what may watch this terminal (Home screen).
fn observer_lines(app: &TuiApp) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if app.observers().is_empty() {
        return lines;
    }
    lines.push(Line::from(Span::styled(
        "Chi potrebbe vedere questo schermo:",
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
    let ram = app
        .state()
        .memory_tier()
        .at_least(phantom_mem::MemorySecurityTier::MlockedGuarded);
    let mut spans = vec![
        Span::styled(" 🧅 PHANTOM ", Style::new().fg(ACCENT).bold()),
        Span::styled("│", Style::new().fg(DIM)),
        tor_badge(app),
        bridge_badge(),
        badge("RAM protetta", ram),
        badge("kernel", cage),
        badge("USB", app.state().tripwire_armed()),
    ];
    spans.extend(cover_badge(app));
    spans.push(observer_badge(app));
    if app.is_demo() {
        spans.push(Span::styled(
            " DEMO (nessuna rete) ",
            Style::new().fg(Color::Black).bg(WARN),
        ));
    }
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(DIM));
    frame.render_widget(Paragraph::new(Line::from(spans)).block(block), area);
}

fn draw_footer(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let keys = match app.screen() {
        Screen::Home => "↑↓ scegli · Invio conferma · ? aiuto · q esci · F12 PANICO",
        Screen::Room if app.is_joining() && !app.state().session_active() => {
            "scrivi il codice · Tab completa la parola · Invio connetti · Esc indietro"
        }
        Screen::Room => "Esc annulla · F12 PANICO",
        Screen::Verify => "S le parole coincidono · N non coincidono / rifiuta · F12 PANICO",
        Screen::Chat => {
            "Invio invia · /file <percorso> · /apri <n> · PgSu/PgGiù scorri · F1 aiuto · Esc esci · F12 PANICO"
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
    let warnings = observer_lines(app);
    // Each finding wraps to at most three lines in the 62-column panel.
    let extra = u16::try_from(warnings.len().saturating_mul(3))
        .unwrap_or(u16::MAX)
        .saturating_add(if app.multipath() { 3 } else { 0 });
    let rect = centered(area, 64, 18u16.saturating_add(extra));
    let mut lines = vec![
        Line::from("Comunicazione effimera e cifrata, solo attraverso Tor.").centered(),
        Line::from(Span::styled(
            "Niente su disco: chiudendo, tutto viene cancellato.",
            Style::new().fg(DIM),
        ))
        .centered(),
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
        let selected = index == app.menu_index();
        let style = if selected {
            Style::new().fg(Color::Black).bg(ACCENT).bold()
        } else {
            Style::new().bold()
        };
        let pointer = if selected { "▶ " } else { "  " };
        lines.push(Line::from(vec![
            Span::styled(pointer, Style::new().fg(ACCENT)),
            Span::styled(format!(" {label:<16}"), style),
        ]));
        lines.push(Line::from(Span::styled(
            format!("      {help}"),
            Style::new().fg(DIM),
        )));
        lines.push(Line::default());
    }
    if phantom_net::pluggable::installed_bridges().is_none() && !app.is_demo() {
        lines.push(Line::from(Span::styled(
            "Il tuo provider vede che usi Tor (non cosa dici). Per nasconderlo: phantom --ponti FILE",
            Style::new().fg(DIM),
        )));
        lines.push(Line::default());
    }
    if app.multipath() {
        lines.push(Line::from(Span::styled(
            format!("Ogni conversazione sarà divisa su {PATHS} percorsi Tor separati."),
            Style::new().fg(OK),
        )));
        lines.push(Line::default());
    }
    lines.extend(warnings);
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel("PHANTOMROOM"))
            .wrap(Wrap { trim: false }),
        rect,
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
    let local = app.state().local_sas_confirmed();
    let peer = app.state().peer_sas_confirmed();
    lines.push(
        Line::from(vec![
            Span::raw("tu: "),
            if local {
                Span::styled("✔ confermato", Style::new().fg(OK))
            } else {
                Span::styled("in attesa", Style::new().fg(WARN))
            },
            Span::raw("     l'altra persona: "),
            if peer {
                Span::styled("✔ confermato", Style::new().fg(OK))
            } else {
                Span::styled("in attesa", Style::new().fg(WARN))
            },
        ])
        .centered(),
    );
    lines.push(Line::default());
    if local {
        lines.push(
            Line::from(format!(
                "{} Aspetto che anche l'altra persona confermi…",
                spinner(app)
            ))
            .centered(),
        );
    } else {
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

fn draw_chat(frame: &mut Frame<'_>, area: Rect, app: &TuiApp) {
    let [main, side] =
        Layout::horizontal([Constraint::Min(30), Constraint::Length(34)]).areas(area);
    let [messages, input] =
        Layout::vertical([Constraint::Min(3), Constraint::Length(3)]).areas(main);

    let mut lines: Vec<Line<'static>> = Vec::new();
    for line in app.state().chat() {
        let (label, style) = match line.from {
            ChatParty::Local => ("tu", Style::new().fg(ACCENT).bold()),
            ChatParty::Peer => ("lui/lei", Style::new().fg(OK).bold()),
            ChatParty::System => ("•", Style::new().fg(DIM)),
        };
        let text_style = if line.from == ChatParty::System {
            Style::new().fg(DIM)
        } else {
            Style::new()
        };
        let mut first = true;
        for part in line.text().split('\n') {
            let mut spans = match line.outgoing {
                Some(sent) if first => vec![
                    Span::styled(format!("{label:>4} "), style),
                    tick(sent.delivery),
                    Span::styled(" │ ", style),
                ],
                _ if first => vec![Span::styled(format!("{label:>7} │ "), style)],
                _ => vec![Span::styled("        │ ", Style::new().fg(DIM))],
            };
            first = false;
            spans.push(Span::styled(part.to_owned(), text_style));
            lines.push(Line::from(spans));
        }
    }
    let inner_height = messages.height.saturating_sub(2);
    let inner_width = usize::from(messages.width.saturating_sub(2)).max(1);
    let total = lines
        .iter()
        .map(|line| line.width().div_ceil(inner_width).max(1))
        .sum::<usize>();
    let total = u16::try_from(total).unwrap_or(u16::MAX);
    let paragraph = Paragraph::new(Text::from(lines)).wrap(Wrap { trim: false });
    let bottom = total.saturating_sub(inner_height);
    let scroll = bottom.saturating_sub(app.chat_scroll());
    let mut block = panel("Conversazione cifrata");
    if app
        .state()
        .chat()
        .iter()
        .any(|line| line.outgoing.is_some())
    {
        block = block.title_bottom(Line::from(Span::styled(
            " ✓ in viaggio  ✓✓ arrivato  ✗ non arrivato ",
            Style::new().fg(DIM),
        )));
    }
    frame.render_widget(paragraph.block(block).scroll((scroll, 0)), messages);

    let input_text = app.state().chat_input();
    let placeholder = input_text.is_empty();
    let content = if placeholder {
        Line::from(Span::styled(
            "scrivi un messaggio, oppure /file <percorso> per inviare un file",
            Style::new().fg(DIM),
        ))
    } else {
        Line::from(vec![
            Span::raw(input_text.to_owned()),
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

    let mut side_lines = vec![
        Line::from(Span::styled("File (solo in RAM)", Style::new().bold())),
        Line::default(),
    ];
    if app.state().files().is_empty() {
        side_lines.push(Line::from(Span::styled(
            "nessun file",
            Style::new().fg(DIM),
        )));
    }
    for (index, file) in app.state().files().iter().enumerate() {
        let mut spans = vec![Span::styled(
            format!("{:>2}. ", index + 1),
            Style::new().fg(DIM),
        )];
        match file.outgoing {
            Some(sent) => spans.extend([
                Span::styled("↑ ", Style::new().fg(ACCENT)),
                tick(sent.delivery),
                Span::raw(" "),
            ]),
            None => spans.push(Span::styled("↓ ", Style::new().fg(OK))),
        }
        spans.push(Span::raw(file.name.clone()));
        side_lines.push(Line::from(spans));
        side_lines.push(Line::from(Span::styled(
            format!("      {}", kind_label(file.kind, file.width, file.height)),
            Style::new().fg(DIM),
        )));
    }
    side_lines.push(Line::default());
    side_lines.push(Line::from(Span::styled(
        format!("velocità: {}", gear_label(app.state().gear())),
        Style::new().fg(DIM),
    )));
    side_lines.extend(verification_lines(app));
    frame.render_widget(
        Paragraph::new(side_lines)
            .block(panel("Stanza"))
            .wrap(Wrap { trim: false }),
        side,
    );
}

/// Duress banner, rotating verification and conversation fingerprint.
fn verification_lines(app: &TuiApp) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if app.peer_duress() {
        lines.push(Line::default());
        let banner = Style::new().fg(Color::Black).bg(DANGER).bold();
        lines.push(Line::from(Span::styled(" ⚠ L'ALTRA PERSONA È  ", banner)));
        lines.push(Line::from(Span::styled("   SOTTO MINACCIA     ", banner)));
    }
    lines.push(Line::default());
    lines.push(Line::from(Span::styled(
        "Verifica a rotazione",
        Style::new().bold(),
    )));
    match app.checkpoint_words() {
        Some((turn, words)) => {
            lines.push(Line::from(Span::styled(
                format!("turno {turn}"),
                Style::new().fg(DIM),
            )));
            lines.push(Line::from(Span::styled(
                words.join(" "),
                Style::new().fg(ACCENT),
            )));
        }
        None => lines.push(Line::from(Span::styled("…", Style::new().fg(DIM)))),
    }
    lines.push(Line::default());
    lines.push(Line::from(Span::styled(
        "Impronta conversazione",
        Style::new().bold(),
    )));
    match app.fingerprint_words() {
        Some((sent, received, words)) => {
            lines.push(Line::from(Span::styled(
                format!("↑{sent} ↓{received}"),
                Style::new().fg(DIM),
            )));
            lines.push(Line::from(Span::styled(
                words.join(" "),
                Style::new().fg(ACCENT),
            )));
        }
        None => lines.push(Line::from(Span::styled(
            "nessuno scambio",
            Style::new().fg(DIM),
        ))),
    }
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
            "ricevi un codice in 2 parti: una a voce, una per un altro canale",
        ),
        (
            "Connettiti",
            "scrivi il codice: l'app trova la persona su Tor da sola",
        ),
        (
            "Verifica",
            "confrontate a voce le 6 parole e le 6 cifre: se diverse, premi N",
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
    lines.push(
        Line::from(Span::styled(
            "I file ricevuti vengono ripuliti (metadati, EXIF, codici nascosti) e restano solo in RAM.",
            Style::new().fg(DIM),
        ))
        .centered(),
    );
    lines.push(
        Line::from(Span::styled(
            "premi un tasto per chiudere",
            Style::new().fg(DIM),
        ))
        .centered(),
    );
    frame.render_widget(
        Paragraph::new(lines)
            .block(panel("Aiuto"))
            .wrap(Wrap { trim: false }),
        rect,
    );
}

fn draw_preview(frame: &mut Frame<'_>, app: &TuiApp, scroll: u16) {
    let area = frame.area();
    let rect = popup(
        frame,
        area.width.saturating_sub(8),
        area.height.saturating_sub(4),
    );
    let Some(preview) = app.state().preview() else {
        return;
    };
    let name = app
        .state()
        .files()
        .iter()
        .find(|file| file.id == preview.id())
        .map_or_else(String::new, |file| file.name.clone());
    let body = match preview.kind() {
        CdrKind::Text => {
            let text = crate::session::sanitize_chat_text(preview.data());
            Text::from(text)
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
    frame.render_widget(
        Paragraph::new(body)
            .block(panel(&format!(
                "{name} · ↑↓ scorri · un altro tasto chiude"
            )))
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        rect,
    );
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

    fn render(app: &TuiApp) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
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
        let screen = render(&app);
        let code = *app.state().room_code().expect("code");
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
        app.state.set_join_input("4821 abac".to_owned());
        let screen = render(&app);
        assert!(screen.contains("2/11"), "{screen}");
        if std::env::var_os("PHANTOM_PRINT_SCREENS").is_some() {
            println!("{screen}");
        }
    }

    #[tokio::test]
    async fn chat_side_panel_shows_verification_and_duress() {
        use phantom_crypto::transcript::TranscriptFingerprint;
        use phantom_crypto::RatchetCheckpoint;

        use crate::session::SessionEvent;

        let mut app = TuiApp::new(None, true).expect("app");
        app.state.set_session_active(true);
        app.state.set_screen(Screen::Chat);
        app.on_session_event(SessionEvent::Checkpoint(RatchetCheckpoint {
            generation: 16,
            fingerprint: [7; 32],
        }));
        app.on_session_event(SessionEvent::Transcript(TranscriptFingerprint {
            initiator_to_responder: 3,
            responder_to_initiator: 2,
            digest: [9; 32],
        }));
        app.on_session_event(SessionEvent::PeerDuress);
        let screen = render(&app);
        let (turn, checkpoint) = app.checkpoint_words().expect("checkpoint");
        assert_eq!(turn, 2);
        assert!(screen.contains(&checkpoint.join(" ")), "{screen}");
        let (_, _, fingerprint) = app.fingerprint_words().expect("fingerprint");
        assert!(screen.contains(&fingerprint.join(" ")), "{screen}");
        assert!(screen.contains("↑3 ↓2"), "{screen}");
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
        let screen = render(&app);
        assert!(screen.contains("divisa su 3 percorsi"), "{screen}");
        assert!(screen.contains("schermo osservato"), "{screen}");
        assert!(screen.contains("«script»"), "{screen}");
        assert!(screen.contains("X11"), "{screen}");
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
        let screen = render(&app);
        assert!(screen.contains("● Tor: 3 percorsi"), "{screen}");
        assert!(screen.contains("divisi su 3 percorsi"), "{screen}");
        assert!(screen.contains("coincidono"), "{screen}");
        app.on_session_event(paths([true, false, true]));
        let screen = render(&app);
        assert!(screen.contains("◐ Tor: 2 percorsi su 3"), "{screen}");
        assert!(screen.contains("solo 2 percorsi su 3"), "{screen}");
        app.on_session_event(SessionEvent::Silence(true));
        assert!(render(&app).contains("○ Connessione ferma"));
        app.on_session_event(SessionEvent::Silence(false));
        assert!(render(&app).contains("◐ Tor: 2 percorsi su 3"));

        let mut app = room();
        app.on_session_event(SessionEvent::PathsDeclined);
        app.on_session_event(sas());
        let screen = render(&app);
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
        assert!(!render(&app).contains("in viaggio"), "nothing sent yet");
        for (id, text) in [(1, "primo"), (2, "secondo"), (3, "terzo")] {
            app.state.set_chat_input(text.to_owned());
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
        let screen = render(&app);
        for text in ["primo", "secondo", "terzo"] {
            assert!(
                row(&screen, text).contains(&format!("tu ✓  │ {text}")),
                "{screen}"
            );
        }
        assert!(screen.contains("✓ in viaggio  ✓✓ arrivato  ✗ non arrivato"));
        app.overlay = Some(Overlay::ConfirmLeave);
        assert!(render(&app).contains("5 invii non risultano arrivati."));
        app.overlay = None;

        app.on_session_event(SessionEvent::ChatNotSent(1));
        app.on_session_event(SessionEvent::ChatDelivered(2));
        app.on_session_event(SessionEvent::FileDelivered(4));
        app.on_session_event(SessionEvent::FileNotDelivered {
            id: 5,
            reason: FileFailure::NoAnswer,
        });
        let screen = render(&app);
        assert!(row(&screen, "primo").contains("tu ✗  │ primo"), "{screen}");
        assert!(
            row(&screen, "secondo").contains("tu ✓✓ │ secondo"),
            "{screen}"
        );
        assert!(row(&screen, "terzo").contains("tu ✓  │ terzo"), "{screen}");
        assert!(screen.contains("1. ↑ ✓✓ a.txt"), "{screen}");
        assert!(screen.contains("2. ↑ ✗  b.txt"), "{screen}");
        assert!(screen.contains("3. ↓ c.txt"), "{screen}");
        assert!(screen.contains("✗ File b.txt non consegnato"), "{screen}");
        if std::env::var_os("PHANTOM_PRINT_SCREENS").is_some() {
            println!("{screen}");
        }

        app.on_session_event(SessionEvent::Closed("tunnel closed".to_owned()));
        assert!(
            app.status().contains("Un invio non risulta arrivato."),
            "{}",
            app.status()
        );
    }

    #[tokio::test]
    async fn the_help_fits_its_window() {
        let mut app = TuiApp::new(None, true).expect("app");
        app.overlay = Some(Overlay::Help);
        let screen = render(&app);
        assert!(
            screen.contains("✓  ✓✓  ✗  in viaggio, arrivato"),
            "{screen}"
        );
        assert!(screen.contains("premi un tasto per chiudere"), "{screen}");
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
