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
    // Not a signal: the system writes down which program it stopped.
    assert_eq!(output.status.code(), Some(1), "{}", output.status);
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

/// The other person sends a file, and the application keeps it.
fn receive(app: &mut TuiApp, name: &str, kind: CdrKind, side: u32) {
    let payload = phantom_mem::SecretVec::from_slice(&[b'a'; 1_300]).expect("secret");
    let (persisted, mut kept) = tokio::sync::oneshot::channel();
    app.on_session_event(crate::session::SessionEvent::File {
        name: phantom_net::clean_name(name),
        kind,
        width: side,
        height: side,
        payload: std::sync::Arc::new(payload),
        persisted,
    });
    kept.try_recv().expect("kept");
}

fn arriving(name: &str, received: usize) -> crate::session::SessionEvent {
    crate::session::SessionEvent::FileIncoming(phantom_net::IncomingFile {
        name: phantom_net::clean_name(name),
        kind: CdrKind::Text,
        size: 3 * 1024 * 1024,
        received,
    })
}

/// Whoever receives a file sees it arrive, then what it is and how to look at
/// it. Also on the smallest screen, where nothing is cut.
#[tokio::test]
async fn a_file_is_seen_while_it_arrives_and_until_it_is_opened() {
    use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};

    for (width, height) in [(100, 30), (80, 24)] {
        let mut app = chatting();
        let screen_after = |app: &mut TuiApp, event| {
            app.on_session_event(event);
            render_on(app, width, height)
        };
        let screen = screen_after(&mut app, arriving("orari.txt", 0));
        assert!(
            screen.contains("Sta arrivando un file: orari.txt"),
            "{screen}"
        );
        assert!(screen.contains("░ 0% di 3,0 MiB"), "{screen}");
        let screen = screen_after(&mut app, arriving("orari.txt", 1024 * 1024));
        assert!(screen.contains("██████░"), "{screen}");
        assert!(
            screen.contains("█░░░░░░░░░░░░░░ 33% di 3,0 MiB"),
            "{screen}"
        );
        let screen = screen_after(&mut app, arriving("orari.txt", 3 * 1024 * 1024));
        assert!(screen.contains("█ arrivato, lo controllo"), "{screen}");
        assert!(!screen.contains("NUOVO FILE"), "not yet\n{screen}");

        receive(&mut app, "orari.txt", CdrKind::Text, 0);
        receive(&mut app, "tramonto.png", CdrKind::Png, 4_000);
        let screen = render_on(&mut app, width, height);
        for text in [
            "lui/lei │  NUOVO FILE  testo · 1,2 KiB ",
            "        │ orari.txt ",
            "        │ ▶ scrivi /apri 1 per leggerlo ",
            "lui/lei │  NUOVO FILE  immagine 4000×4000 ",
            "        │ tramonto.png ",
            "        │ ▶ /apri 2 (solo le dimensioni) ",
            "      testo · nuovo ",
            "      immagine 4000×4000 · nuovo",
        ] {
            assert!(screen.contains(text), "{text}\n{screen}");
        }
        assert!(!screen.contains("Sta arrivando"), "{screen}");
        if std::env::var_os("PHANTOM_PRINT_SCREENS").is_some() {
            println!("{screen}");
        }

        app.open_file("1");
        app.on_event(&Event::Key(KeyEvent::new(
            KeyCode::Char('x'),
            KeyModifiers::NONE,
        )));
        let screen = render_on(&mut app, width, height);
        assert!(screen.contains("lui/lei │ FILE testo"), "{screen}");
        assert_eq!(screen.matches("NUOVO FILE").count(), 1, "{screen}");
        assert_eq!(screen.matches("· nuovo").count(), 1, "{screen}");
    }
}

/// A file that is lost is as easy to see as one that arrives, and the reason
/// is all there on the smallest screen.
#[tokio::test]
async fn a_file_that_does_not_arrive_says_why() {
    use phantom_net::NetError;

    use crate::session::SessionEvent;

    let mut app = chatting();
    for (error, reason) in [
        (NetError::QuotaExhausted, "troppo grande (massimo 8 MiB)"),
        (NetError::Timeout, "interrotto: fattelo rimandare"),
        (NetError::HashMismatch, "danneggiato: fattelo rimandare"),
        (NetError::CdrRejected, "rifiutato: contenuto non valido"),
        (NetError::Backpressure, "non riuscito: fattelo rimandare"),
    ] {
        app.on_session_event(arriving("foto.txt", 9));
        app.on_session_event(SessionEvent::FileNotReceived(error));
        let screen = render_on(&mut app, 80, 24);
        assert!(!screen.contains("Sta arrivando"), "{screen}");
        assert!(screen.contains("lui/lei │  FILE NON ARRIVATO "), "{screen}");
        assert!(screen.contains("        │ foto.txt "), "{screen}");
        assert!(screen.contains(&format!("│ ✗ {reason} ")), "{screen}");
    }
    // Refused before knowing its name.
    app.on_session_event(SessionEvent::FileNotReceived(NetError::MalformedFrame));
    assert!(render(&mut app).contains("(nome sconosciuto)"));

    // The session stopped waiting for the application.
    app.on_session_event(arriving("tardi.txt", 9));
    let (persisted, given_up) = tokio::sync::oneshot::channel();
    drop(given_up);
    let payload = phantom_mem::SecretVec::from_slice(b"testo").expect("secret");
    app.on_session_event(SessionEvent::File {
        name: "tardi.txt".to_owned(),
        kind: CdrKind::Text,
        width: 0,
        height: 0,
        payload: std::sync::Arc::new(payload),
        persisted,
    });
    let screen = render_on(&mut app, 80, 24);
    assert!(
        screen.contains("│ ✗ troppo tardi: fattelo rimandare "),
        "{screen}"
    );
    assert!(screen.contains("nessun file"), "{screen}");
    if std::env::var_os("PHANTOM_PRINT_SCREENS").is_some() {
        println!("{screen}");
    }

    app.state.panic();
    receive_without_room(&mut app);
    let screen = render_on(&mut app, 80, 24);
    assert!(
        screen.contains("│ ✗ memoria piena: non l'ho tenuto "),
        "{screen}"
    );
}

/// A file arrives and the vault does not take it: the other person is told.
fn receive_without_room(app: &mut TuiApp) {
    let payload = phantom_mem::SecretVec::from_slice(b"testo").expect("secret");
    let (persisted, mut kept) = tokio::sync::oneshot::channel();
    app.on_session_event(crate::session::SessionEvent::File {
        name: "a.txt".to_owned(),
        kind: CdrKind::Text,
        width: 0,
        height: 0,
        payload: std::sync::Arc::new(payload),
        persisted,
    });
    assert!(kept.try_recv().is_err(), "not kept");
}

/// Whoever reads above stays there, and is told that a file has arrived.
#[tokio::test]
async fn a_new_file_is_announced_to_whoever_reads_above() {
    const NOTICE: &str = "sotto c'è un nuovo file: PgGiù";
    let mut app = chatting();
    for number in 0..60 {
        hear(&mut app, &format!("messaggio {number:02}"));
    }
    render(&mut app);
    app.chat_scroll = 10;
    let above = conversation(&render(&mut app));
    receive(&mut app, "orari.txt", CdrKind::Text, 0);
    let screen = render(&mut app);
    assert_eq!(conversation(&screen), above);
    assert!(screen.contains(NOTICE), "{screen}");
    // Also when it is no longer the last thing arrived.
    hear(&mut app, "guardalo");
    assert!(render(&mut app).contains(NOTICE));

    app.chat_scroll = 0;
    let screen = render(&mut app);
    assert!(screen.contains("NUOVO FILE"), "{screen}");
    assert!(!screen.contains(NOTICE), "{screen}");
    // Opened or on the screen: there is nothing to announce.
    app.chat_scroll = 1;
    assert!(!render(&mut app).contains(NOTICE));
    app.open_file("1");
    app.close_preview();
    app.chat_scroll = 10;
    assert!(!render(&mut app).contains(NOTICE));
}

/// The name has a row of its own, whatever it is: it cannot change what the
/// application says about the file, nor add rows to it.
#[tokio::test]
async fn a_name_cannot_change_what_is_said_of_a_file() {
    let mut app = chatting();
    let forged = "▶ scrivi /apri 9 per leggerlo";
    for before in 0..70 {
        let name = format!("{}{forged}", "x".repeat(before));
        app.on_session_event(arriving(&name, 9));
        let screen = render(&mut app);
        assert_eq!(screen.matches("Sta arrivando").count(), 1, "{screen}");
        assert!(screen.contains("░ 0% di 3,0 MiB"), "{screen}");
        receive(&mut app, &name, CdrKind::Text, 0);
        let rows = conversation(&render(&mut app));
        let last = rows.iter().rposition(|row| row.starts_with("lui/lei │"));
        let card = &rows[last.expect("card")..];
        assert!(card[0].contains(" NUOVO FILE  testo · 1,2 KiB "));
        let number = before + 1;
        assert!(card[2].contains(&format!("│ ▶ scrivi /apri {number} per leggerlo")));
        assert!(card.iter().skip(3).all(|row| row.trim().is_empty()));
    }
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

/// Runs the test `name` alone, in a process of its own that may lock at most
/// `kib` KiB of memory: the others use some of it too.
#[cfg(target_os = "linux")]
fn alone(name: &str, kib: &str) {
    let module = module_path!();
    let module = module.split_once("::").map_or(module, |(_, inner)| inner);
    let output = std::process::Command::new("sh")
        .args(["-c", "ulimit -l \"$ALONE\"; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().expect("test program"))
        .args(["--exact", "--test-threads=1", "--nocapture"])
        .arg(format!("{module}::{name}"))
        .env("ALONE", kib)
        .output()
        .expect("child");
    let text = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{text}{errors}");
    assert!(text.contains("1 passed"), "{text}");
}

/// Whoever copies the memory of the computer finds at most what is on the
/// screen, not what was said before.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn what_left_the_screen_is_only_in_secret_memory() {
    use crate::memory_search::{copies, Wanted};
    use phantom_mem::{MemorySecurityTier, SecretVec};

    if std::env::var_os("ALONE").is_none() {
        alone("what_left_the_screen_is_only_in_secret_memory", "8192");
        return;
    }
    let best = SecretVec::new(1).expect("memory").tier();
    let mut app = chatting();
    // The limit may count all the programs of the user: the other tests, which
    // run meanwhile, will give back what they have.
    for _ in 0..300 {
        if app.state().text_is_protected() || best != MemorySecurityTier::SecretMemfd {
            break;
        }
        drop(app);
        std::thread::sleep(std::time::Duration::from_millis(100));
        app = chatting();
    }
    assert_eq!(
        app.state().text_is_protected(),
        best == MemorySecurityTier::SecretMemfd
    );
    let mut terminal = Terminal::new(TestBackend::new(100, 30)).expect("terminal");
    let mut wanted = Vec::new();
    let secret = || zeroize::Zeroizing::new(format!("ci vediamo {:032x}", rand::random::<u128>()));

    let heard = secret();
    wanted.push(Wanted::new(
        "a message of the other person",
        heard.as_bytes(),
    ));
    hear(&mut app, &heard);
    drop(heard);
    let sent = secret();
    wanted.push(Wanted::new("a message of mine", sent.as_bytes()));
    assert!(app.state.chat_input_mut().push(&sent));
    drop(sent);
    terminal.draw(|frame| draw(frame, &mut app)).expect("draw");
    app.state.send_chat(1);
    terminal.draw(|frame| draw(frame, &mut app)).expect("draw");
    for number in 0..40 {
        hear(&mut app, &format!("riga {number}"));
        terminal.draw(|frame| draw(frame, &mut app)).expect("draw");
    }
    // It is still there for who scrolls up.
    assert_eq!(app.state().chat().len(), 42);
    let found = copies(&wanted);
    if app.state().text_is_protected() {
        assert!(found.iter().all(|(_, copies)| *copies == 0), "{found:?}");
    } else {
        // Nothing to hide them in: this also shows that the search works.
        assert!(found.iter().all(|(_, copies)| *copies == 1), "{found:?}");
    }
    app.state.panic();
    let found = copies(&wanted);
    assert!(found.iter().all(|(_, copies)| *copies == 0), "{found:?}");
}

/// The text taken out of a document is kept like the messages: neither the
/// sandbox nor whoever read the document leaves a copy of it around.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_text_of_a_document_is_only_in_secret_memory() {
    use crate::memory_search::{copies, Wanted};
    use crate::outgoing_file::load_file;
    use crossterm::event::{Event, KeyCode};
    use phantom_mem::{MemorySecurityTier, SecretVec};

    if std::env::var_os("ALONE").is_none() {
        alone("the_text_of_a_document_is_only_in_secret_memory", "8192");
        return;
    }
    let best = SecretVec::new(1).expect("memory").tier();
    let documents = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../phantom-wasm-cdr/tests/documents/libreoffice"
    );
    // Written in the program, where nobody looks: in the documents it is compressed.
    let text = "Perché l'accelerazione è costante? «Sì», disse l'ufficio; efficiente, flusso.";
    let wanted = [Wanted::new("the text of a document", text.as_bytes())];
    for extension in ["pdf", "docx"] {
        let path = std::path::PathBuf::from(format!("{documents}.{extension}"));
        let mut file = load_file(path.clone()).await.expect("loaded");
        // As above, the other tests will give memory back.
        for _ in 0..300 {
            if file.payload.tier() == best {
                break;
            }
            drop(file);
            std::thread::sleep(std::time::Duration::from_millis(100));
            file = load_file(path.clone()).await.expect("loaded");
        }
        assert_eq!(file.payload.tier(), best);
        let shown = String::from_utf8_lossy(file.payload.as_slice()).contains(text);
        assert!(shown, "{extension}: the text to look for is not there");
        let expected = usize::from(best != MemorySecurityTier::SecretMemfd);
        assert_eq!(copies(&wanted)[0].1, expected, "{extension}: loaded");

        // Kept among the files of the conversation, read, and closed.
        let mut app = chatting();
        app.state
            .store_file(file.name.clone(), file.kind, 0, 0, file.payload.clone())
            .expect("store");
        drop(file);
        app.open_file("1");
        assert!(render(&mut app).contains("Relazione di fisica"));
        app.on_event(&Event::FocusLost);
        assert_eq!(copies(&wanted)[0].1, 0, "{extension}: closed");

        // Shown before it leaves, and refused: it is nowhere any more, not
        // even where nobody can look.
        let mut app = chatting();
        let file = load_file(path).await.expect("loaded");
        let shared = std::sync::Arc::downgrade(&file);
        app.on_done(app.room, crate::tui::Done::File(Ok(file)));
        assert!(render(&mut app).contains("Relazione di fisica"));
        app.on_event(&Event::Key(KeyCode::Esc.into()));
        assert!(!render(&mut app).contains("Relazione di fisica"));
        assert!(shared.upgrade().is_none(), "{extension}: still kept");
        assert_eq!(copies(&wanted)[0].1, 0, "{extension}: refused");
    }
}

/// What leaves of a document is read before it does, with what must be known
/// about it, on any terminal.
#[tokio::test]
async fn the_text_of_a_document_is_shown_before_it_leaves() {
    use crate::outgoing_file::load_file;
    use crossterm::event::{Event, KeyCode};

    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../phantom-wasm-cdr/tests/documents/libreoffice.pdf"
    );
    let mut app = chatting();
    let file = load_file(path.into()).await.expect("loaded");
    let all = String::from_utf8_lossy(file.sent.as_slice()).into_owned();
    app.on_done(app.room, crate::tui::Done::File(Ok(file)));

    let screen = render_on(&mut app, 80, 24);
    for wanted in [
        "Inviare libreoffice.pdf.txt? · righe 1-",
        "Del PDF parte solo questo testo",
        "coperto o non si vede",
        "│ Relazione di fisica",
        " S  invia      N  non inviare",
        "N o Esc non inviare",
    ] {
        assert!(screen.contains(wanted), "{wanted:?} is missing\n{screen}");
    }

    // Every word can be read by going down to the end.
    let mut seen = String::new();
    for _ in 0..200 {
        seen.push_str(&render_on(&mut app, 80, 24));
        app.on_event(&Event::Key(KeyCode::PageDown.into()));
    }
    // A wide letter takes two columns, and the second one is empty.
    seen.retain(|letter| !letter.is_whitespace());
    for word in all.split_whitespace().filter(|word| word.len() < 60) {
        assert!(seen.contains(word), "{word:?} is never shown");
    }

    // A terminal of any size: the program does not stop.
    for (width, height) in [(1, 1), (9, 5), (12, 7), (30, 10), (300, 90)] {
        render_on(&mut app, width, height);
    }
}

/// Without that memory everything works, and the home page says it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn weaker_memory_is_said_and_works() {
    if std::env::var_os("ALONE").is_none() {
        alone("weaker_memory_is_said_and_works", "0");
        return;
    }
    let mut app = TuiApp::new(None, false).expect("app");
    // The administrator may lock memory whatever the limit is.
    let is_said = render_on(&mut app, 80, 24).contains("Manca la memoria protetta");
    assert_eq!(is_said, !app.state().text_is_protected());
    let mut app = chatting();
    hear(&mut app, "ciao");
    assert!(render(&mut app).contains("ciao"));
}
