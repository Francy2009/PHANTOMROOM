use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use phantom_crypto::handshake::SasCode;
use phantom_crypto::transcript::FINGERPRINT_WORDS;
use phantom_crypto::RoomCode;
use phantom_tripwire::UsbDeviceKey;

use super::*;
use crate::app_state::Delivery;
use crate::session::{SessionError, MAX_CHAT_BYTES};

fn key(code: KeyCode) -> Event {
    Event::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

fn type_text(app: &mut TuiApp, text: &str) {
    for character in text.chars() {
        app.on_event(&key(KeyCode::Char(character)));
    }
}

fn last_line(app: &TuiApp) -> &str {
    app.state().chat().last().expect("a line").text()
}

#[test]
fn code_hint_tracks_progress_and_validity() {
    let code = RoomCode::generate();
    let spaced = code.as_string().replace('-', " ");
    let hint = code_hint(&spaced);
    assert!(hint.valid);
    assert_eq!(hint.fields, CODE_FIELDS);
    assert!(hint.unknown.is_none());

    let hint = code_hint("1234 zzzzqq ");
    assert_eq!(hint.unknown.as_deref(), Some("zzzzqq"));
    assert!(!hint.valid);
}

#[test]
fn tab_completes_an_unambiguous_word() {
    let word = phantom_crypto::code::word_at(42).expect("word");
    // Find the shortest unambiguous prefix of this word.
    let prefix = (1..=word.len())
        .map(|len| &word[..len])
        .find(|prefix| words_with_prefix(prefix, 2).len() == 1)
        .unwrap_or(word);
    assert_eq!(
        complete_last_word(&format!("12 {prefix}")),
        format!("12 {word} ")
    );
    assert_eq!(complete_last_word("12"), "12");
    // Spaces that chat programs put in place of the ordinary one: they take
    // more than a byte.
    for space in ['\u{A0}', '\u{2000}', '\u{3000}'] {
        assert_eq!(
            complete_last_word(&format!("12{space}{prefix}")),
            format!("12{space}{word} ")
        );
        assert_eq!(
            complete_last_word(&format!("12{space}")),
            format!("12{space}")
        );
    }
}

#[test]
fn sas_words_cover_every_emoji() {
    assert_eq!(SAS_WORDS.len(), phantom_crypto::handshake::SAS_EMOJI.len());
    let sas = SasCode::new([0, 1, 2, 3, 4, 15], [1, 2, 3, 4, 5, 6]).expect("sas");
    let (words, digits) = sas_words(&sas);
    assert_eq!(
        words,
        ["volpe", "panda", "gufo", "polpo", "leone", "delfino"]
    );
    assert_eq!(digits, "123 456");
}

#[tokio::test]
async fn home_menu_and_join_screen_flow() {
    let mut app = TuiApp::new(None, false).expect("app");
    assert_eq!(app.screen(), Screen::Home);
    app.on_event(&key(KeyCode::Down));
    assert_eq!(app.menu_index(), 1);
    app.on_event(&key(KeyCode::Enter));
    assert_eq!(app.screen(), Screen::Room);
    assert!(app.is_joining());

    type_text(&mut app, "12 not valid");
    app.on_event(&key(KeyCode::Enter));
    // Invalid code: still on the join screen, with an explanation.
    assert_eq!(app.screen(), Screen::Room);
    assert!(!app.status().is_empty());
    assert!(app.session_rx().is_none());

    app.on_event(&key(KeyCode::Esc));
    assert_eq!(app.screen(), Screen::Home);
    assert!(app.state().join_input().is_empty());
}

#[tokio::test]
async fn sessions_are_refused_without_the_kernel_cage() {
    let mut app = TuiApp::new(None, false).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    if cfg!(target_os = "linux") {
        assert!(app.session_rx().is_none());
        assert_eq!(app.screen(), Screen::Home);
        assert!(app.status().contains("kernel"), "{}", app.status());
    }
}

#[tokio::test]
async fn demo_room_reaches_chat_after_both_confirmations() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    assert_eq!(app.screen(), Screen::Room);
    assert!(app.state().room_code().is_some());

    // Drive session events until the other person has compared the SAS.
    loop {
        let event = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            app.session_rx().expect("rx").recv(),
        )
        .await
        .expect("timeout")
        .expect("event");
        app.on_session_event(event);
        if app.screen() == Screen::Verify && app.state().peer_sas_confirmed() {
            break;
        }
    }
    // This one takes longer: what is written meanwhile would be lost.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(app.sas_words().is_some());
    app.on_event(&key(KeyCode::Char('s')));
    assert!(app.state().local_sas_confirmed());
    assert_eq!(app.screen(), Screen::Chat);

    type_text(&mut app, "ciao");
    app.on_event(&key(KeyCode::Enter));
    assert!(app
        .state()
        .chat()
        .iter()
        .any(|line| line.from == ChatParty::Local && line.text() == "ciao"));
    let answered = |app: &TuiApp| {
        let mut lines = app.state().chat().iter();
        lines.any(|line| line.from == ChatParty::Peer && line.text() == "ack")
    };
    while !answered(&app) {
        let event = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            app.session_rx().expect("rx").recv(),
        )
        .await
        .expect("timeout")
        .expect("event");
        assert!(
            !matches!(event, SessionEvent::SecurityAlert(_)),
            "no message is missing"
        );
        app.on_session_event(event);
    }

    // Esc asks for confirmation; "s" leaves and wipes.
    app.on_event(&key(KeyCode::Esc));
    assert_eq!(app.overlay(), Some(&Overlay::ConfirmLeave));
    app.on_event(&key(KeyCode::Char('s')));
    assert_eq!(app.screen(), Screen::Home);
    assert!(app.state().chat().is_empty());
    assert!(app.state().room_code().is_none());
}

/// Once the two people have met the code is of no use, except to tell which
/// address they met at.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_code_is_forgotten_once_used() {
    use crate::memory_search::{copies, Wanted};

    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    let code = app.state().room_code().expect("code");
    let numbers: Zeroizing<Vec<u8>> = code
        .word_strings()
        .iter()
        .flat_map(|word| (word_index(word).expect("word") as u16).to_le_bytes())
        .collect::<Vec<_>>()
        .into();
    let (first, second) = code.halves();
    let wanted = [
        Wanted::new("the numbers of the words", &numbers),
        Wanted::new("the words with dashes", code.as_string().as_bytes()),
        Wanted::new("the first half", first.as_bytes()),
        Wanted::new("the second half", second.as_bytes()),
    ];
    drop((numbers, first, second));
    // As someone who joins would have typed it.
    let typed = code.as_string();
    assert!(app.state.join_input_mut().replace(&typed));
    drop(typed);
    assert_ne!(copies(&wanted)[0].1, 0, "it is still needed");

    while app.screen() != Screen::Verify {
        let wait = std::time::Duration::from_secs(10);
        let event = tokio::time::timeout(wait, app.session_rx().expect("rx").recv()).await;
        app.on_session_event(event.expect("timeout").expect("event"));
    }
    let found = copies(&wanted);
    assert!(found.iter().all(|(_, copies)| *copies == 0), "{found:?}");
}

#[tokio::test]
async fn verify_refusal_wipes_the_room() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    app.on_session_event(SessionEvent::Sas(
        SasCode::new([0, 1, 2, 3, 4, 5], [0, 0, 0, 0, 0, 0]).expect("sas"),
    ));
    assert_eq!(app.screen(), Screen::Verify);
    app.on_event(&key(KeyCode::Char('n')));
    assert_eq!(app.screen(), Screen::Home);
    assert!(app.state().sas().is_none());
    assert!(app.session_rx().is_none());
}

/// Enter is pressed without looking, at the end of whatever was being typed.
#[tokio::test]
async fn enter_never_answers_an_important_question() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    app.on_session_event(sas());
    app.on_event(&key(KeyCode::Enter));
    assert!(!app.state().local_sas_confirmed());
    assert_eq!(app.screen(), Screen::Verify);

    app.state.set_screen(Screen::Chat);
    app.on_event(&key(KeyCode::Esc));
    assert_eq!(app.overlay(), Some(&Overlay::ConfirmLeave));
    app.on_event(&key(KeyCode::Enter));
    assert_eq!(app.screen(), Screen::Chat, "the conversation goes on");
    assert!(app.overlay().is_none());
}

/// The second half comes in a message, and may be copied with its line ends.
#[tokio::test]
async fn a_code_pasted_on_several_lines_is_understood() {
    let mut app = TuiApp::new(None, false).expect("app");
    app.on_event(&key(KeyCode::Char('2')));
    let code = RoomCode::generate();
    let (first, second) = code.halves();
    app.on_event(&Event::Paste(format!("{}\r\n", *first)));
    app.on_event(&Event::Paste(second.replace(' ', "\n")));
    assert!(app.code_hint().valid, "{}", app.state().join_input());

    // Something else, by mistake: it does not get in.
    let before = app.state().join_input().to_owned();
    app.on_event(&Event::Paste("testo ".repeat(100)));
    assert_eq!(app.state().join_input(), before);
    assert!(app.status().contains("troppo lungo"), "{}", app.status());
}

#[tokio::test]
async fn focus_loss_closes_a_preview() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.state
        .store_file(
            "nota.txt".to_owned(),
            CdrKind::Text,
            0,
            0,
            Arc::new(phantom_mem::SecretVec::from_slice(b"segreto").expect("secret")),
        )
        .expect("store");
    app.state.set_screen(Screen::Chat);
    app.open_file("1");
    assert!(matches!(app.overlay(), Some(Overlay::Preview { .. })));
    assert!(app.state().preview().is_some());
    app.on_event(&Event::FocusLost);
    assert!(app.overlay().is_none());
    assert!(app.state().preview().is_none());
}

#[test]
fn path_completion_extends_a_unique_prefix() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let completed = complete_path(&format!("{dir}/Cargo.to"));
    assert_eq!(completed, format!("{dir}/Cargo.toml"));
}

/// Tab after a path that ends with a dot stopped the program.
#[test]
fn any_path_can_be_completed() {
    let dir = env!("CARGO_MANIFEST_DIR");
    assert_eq!(
        complete_path(&format!("{dir}/src/../s")),
        format!("{dir}/src/../src/")
    );
    for path in [
        "",
        ".",
        "..",
        "/",
        "/.",
        "/..",
        "~",
        "~/",
        "~/.",
        "~/..",
        "è/.",
        "xè/.",
        "xè/..",
        "//",
        "/tmp/.",
        "/tmp/./.",
        "/non esiste/è",
        "./.",
        "\0",
        "/\0/.",
    ] {
        assert!(complete_path(path).starts_with(path), "{path:?}");
    }
}

async fn pump_until(app: &mut TuiApp, mut done: impl FnMut(&TuiApp) -> bool) {
    while !done(app) {
        let event = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            app.session_rx().expect("rx").recv(),
        )
        .await
        .expect("timeout")
        .expect("event");
        app.on_session_event(event);
    }
}

#[tokio::test]
async fn hidden_duress_key_confirms_like_a_normal_key() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    pump_until(&mut app, |app| app.screen() == Screen::Verify).await;
    // `C` is the covert duress confirmation: locally it must be
    // indistinguishable from `S`.
    app.on_event(&key(KeyCode::Char('C')));
    assert!(app.state().local_sas_confirmed());
    pump_until(&mut app, |app| app.screen() == Screen::Chat).await;
    assert!(!app.peer_duress(), "the decoy peer confirms normally");

    // `/ok` re-sends the duress flag mid-conversation; the local echo is a
    // bare tick and nothing else.
    let before = app.state().chat().len();
    type_text(&mut app, "/ok");
    app.on_event(&key(KeyCode::Enter));
    let added: Vec<_> = app
        .state()
        .chat()
        .iter()
        .skip(before)
        .map(|line| line.text().to_owned())
        .collect();
    assert_eq!(added, ["✓"]);
    app.leave_room();
}

#[tokio::test]
async fn words_to_compare_are_ready_when_asked_for() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    app.show_fingerprint();
    assert!(last_line(&app).contains("nessun messaggio"));
    pump_until(&mut app, |app| app.screen() == Screen::Verify).await;
    app.on_event(&key(KeyCode::Char('s')));
    pump_until(&mut app, |app| app.turn().is_some()).await;
    assert_eq!(app.turn().expect("words").number, 0);
    pump_until(&mut app, |app| app.screen() == Screen::Chat).await;

    type_text(&mut app, "ciao");
    app.on_event(&key(KeyCode::Enter));
    pump_until(&mut app, |app| app.exchanged().0 == 1).await;
    let (sent, received) = app.exchanged();
    let words = app.fingerprint.expect("fingerprint").words();
    assert_eq!(words.len(), FINGERPRINT_WORDS);
    type_text(&mut app, "/impronta");
    app.on_event(&key(KeyCode::Enter));
    let (room, done) = app.jobs.join_next().await.expect("job").expect("done");
    app.on_done(room, done);
    let shown = last_line(&app).to_owned();
    assert!(shown.contains(&words.join(" ")), "{shown}");
    let numbers = format!("(inviati {sent}, ricevuti {received})");
    assert!(shown.contains(&numbers), "{shown}");

    // What belongs to a room that was left does not reach the next one.
    app.show_fingerprint();
    let (room, done) = app.jobs.join_next().await.expect("job").expect("done");
    app.leave_room();
    app.on_done(room, done);
    assert!(app.state().chat().is_empty());
}

/// What the session could not take is not shown as sent.
#[tokio::test]
async fn a_confirmation_that_does_not_leave_is_not_given() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    pump_until(&mut app, |app| app.screen() == Screen::Verify).await;
    let session = app.session.clone().expect("session");
    session.abort();
    let ended = async {
        while !matches!(
            session.set_gear(MetronomeGear::Burst),
            Err(SessionError::Closed)
        ) {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), ended)
        .await
        .expect("the session ends");

    app.on_event(&key(KeyCode::Char('s')));
    assert!(!app.state().local_sas_confirmed());

    app.state.set_screen(Screen::Chat);
    type_text(&mut app, "/ok");
    app.on_event(&key(KeyCode::Enter));
    assert!(last_line(&app).contains("Invio non riuscito"));

    let before = app.state().gear();
    app.set_gear("veloce");
    assert!(last_line(&app).contains("Velocità non cambiata"));
    assert_eq!(app.state().gear(), before);
}

#[tokio::test]
async fn peer_duress_is_shown_and_cleared_with_the_room() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    app.on_session_event(SessionEvent::PeerDuress);
    assert!(app.peer_duress());
    assert!(app
        .state()
        .chat()
        .iter()
        .any(|line| line.text().contains("SOTTO MINACCIA")));
    app.leave_room();
    assert!(!app.peer_duress());
}

#[tokio::test]
async fn turn_history_is_bounded_and_deduplicated() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    for number in 0..20 {
        let turn = Turn {
            number,
            words: vec!["abacus", "abdomen", "abide"],
        };
        app.on_session_event(SessionEvent::Turn(turn.clone()));
        app.on_session_event(SessionEvent::Turn(turn));
    }
    assert_eq!(app.turns.len(), TURN_HISTORY);
    assert_eq!(app.turn().expect("latest").number, 19);
    assert_eq!(app.turns.front().expect("oldest").number, 12);
}

#[tokio::test]
async fn rejected_attempt_and_expiry_are_reported() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    app.on_session_event(SessionEvent::PeerConnected);
    assert!(app.peer_connected());
    app.on_session_event(SessionEvent::PeerRejected("handshake".to_owned()));
    assert!(!app.peer_connected());
    assert_eq!(app.screen(), Screen::Room);

    app.on_session_event(SessionEvent::CodeExpired);
    assert_eq!(app.screen(), Screen::Home);
    assert!(app.state().room_code().is_none());
    assert!(app.status().contains("scaduto"));
}

#[tokio::test]
async fn a_new_observer_raises_an_alarm_once() {
    use crate::observers::{Finding, Severity};

    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    app.watch_observers(Vec::new());
    assert!(!app.observed());
    let tracer = Finding {
        key: "tracer:99".to_owned(),
        severity: Severity::Danger,
        message: "tracciato".to_owned(),
    };
    let x11 = Finding {
        key: "display:x11".to_owned(),
        severity: Severity::Warning,
        message: "x11".to_owned(),
    };
    app.update_observers(vec![x11.clone()]);
    assert!(
        app.state().chat().is_empty(),
        "warnings do not raise alarms"
    );
    app.update_observers(vec![tracer.clone(), x11.clone()]);
    assert!(app.observed());
    assert!(app.status().starts_with("Allarme"));
    let alarms = |app: &TuiApp| {
        app.state()
            .chat()
            .iter()
            .filter(|line| line.text().starts_with("ALLARME"))
            .count()
    };
    assert_eq!(alarms(&app), 1);
    // The same tracer on the next scan is not reported again.
    app.update_observers(vec![tracer, x11]);
    assert_eq!(alarms(&app), 1);
    app.leave_room();
}

fn paths(open: [bool; 3], altered: [bool; 3]) -> SessionEvent {
    SessionEvent::Paths(phantom_net::PathStatus { open, altered })
}

fn sas() -> SessionEvent {
    SessionEvent::Sas(SasCode::new([0, 1, 2, 3, 4, 5], [0; 6]).expect("sas"))
}

fn said(app: &TuiApp, text: &str) -> usize {
    app.state()
        .chat()
        .iter()
        .filter(|line| line.text().contains(text))
        .count()
}

#[tokio::test]
async fn lost_and_altered_paths_are_reported() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    app.on_session_event(SessionEvent::Progress(ProgressStep::OpeningPaths {
        open: 2,
        of: 3,
    }));
    assert!(app.status().contains("2 di 3"), "{}", app.status());
    app.on_session_event(paths([true; 3], [false; 3]));
    app.on_session_event(sas());
    assert_eq!(app.paths().map(|paths| paths.live()), Some(3));
    assert_eq!(said(&app, "percorso"), 0);

    app.on_session_event(paths([true, false, true], [false; 3]));
    assert_eq!(said(&app, "Un percorso Tor è caduto"), 1);
    assert!(app.status().contains("2 percorsi attivi su 3"));
    app.leave_room();
    assert!(app.paths().is_none());

    app.on_event(&key(KeyCode::Char('1')));
    app.on_session_event(paths([true; 3], [false; 3]));
    app.on_session_event(sas());
    app.on_session_event(paths([true, true, false], [false, false, true]));
    assert_eq!(said(&app, "ALLARME DI SICUREZZA"), 1);
    assert!(app.status().starts_with("Allarme"));
}

#[tokio::test]
async fn a_connection_that_stops_is_reported() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    app.on_session_event(sas());
    app.on_session_event(SessionEvent::Silence(true));
    assert!(app.silent());
    assert_eq!(said(&app, "Da 20 secondi non arriva più niente"), 1);
    app.on_session_event(SessionEvent::Silence(false));
    assert!(!app.silent());
    assert_eq!(said(&app, "ripartita"), 1);
    // The next conversation does not start with the old warning.
    app.on_session_event(SessionEvent::Silence(true));
    app.leave_room();
    assert!(!app.silent());
}

#[tokio::test]
async fn path_policy_follows_the_options() {
    use phantom_crypto::multipath::PathPolicy;

    let mut app = TuiApp::new(None, false).expect("app");
    assert_eq!(app.path_policy(), PathPolicy::Allow);
    app.cover = Some(CoverTraffic::detached(MetronomeGear::Stealth, 1));
    assert_eq!(app.path_policy(), PathPolicy::Decline);
    app.enable_multipath();
    assert_eq!(app.path_policy(), PathPolicy::Request);

    let mut demo = TuiApp::new(None, true).expect("app");
    demo.enable_multipath();
    assert_eq!(demo.path_policy(), PathPolicy::Allow);
}

/// Also when it is still starting: see [`CoverTraffic::provider`].
#[tokio::test]
async fn a_conversation_uses_the_tor_client_of_the_noise() {
    let mut app = TuiApp::new(None, false).expect("app");
    assert!(app.online_options().shared.is_none());
    app.cover = Some(CoverTraffic::detached(MetronomeGear::Stealth, 1));
    let shared = app.online_options().shared.expect("the one of the noise");
    assert!(shared.borrow().is_none(), "not ready yet");
}

/// Conversation and noise together always send three cells per tick.
#[tokio::test]
async fn the_noise_complements_the_session() {
    use MetronomeGear::{Balanced, Stealth};

    let mut app = TuiApp::new(None, true).expect("app");
    app.state.set_gear(Stealth);
    app.cover = Some(CoverTraffic::detached(Stealth, 3));
    let rhythm = |app: &TuiApp| app.cover().expect("cover").rhythm();

    // Three paths: the session sends everything.
    app.on_event(&key(KeyCode::Char('1')));
    app.on_session_event(paths([true; 3], [false; 3]));
    assert_eq!(rhythm(&app), Some((Stealth, 3)), "not before the tunnel");
    app.on_session_event(sas());
    assert_eq!(rhythm(&app), None);
    // One is lost: the noise takes its place, also at another speed.
    app.on_session_event(paths([true, true, false], [false; 3]));
    assert_eq!(rhythm(&app), Some((Stealth, 1)));
    app.set_gear("normale");
    assert_eq!(rhythm(&app), Some((Balanced, 1)));
    app.leave_room();
    assert_eq!(rhythm(&app), Some((Balanced, 3)));

    // The peer allows a single path.
    app.on_event(&key(KeyCode::Char('1')));
    app.on_session_event(SessionEvent::PathsDeclined);
    app.on_session_event(sas());
    assert_eq!(rhythm(&app), Some((Balanced, 2)));
    app.leave_room();
    assert_eq!(rhythm(&app), Some((Balanced, 3)));
}

struct FakeBus(Vec<UsbDeviceKey>);

impl UsbDeviceSource for FakeBus {
    fn snapshot(&self) -> Result<Vec<UsbDeviceKey>, phantom_tripwire::UsbGuardError> {
        Ok(self.0.clone())
    }
}

fn usb_token() -> Arc<FakeBus> {
    let token = UsbDeviceKey::new("1", 1, 0x1234, 0x5678, Some("chiave".to_owned()));
    Arc::new(FakeBus(vec![token]))
}

#[tokio::test]
async fn without_a_usb_baseline_no_session_starts() {
    let mut app = TuiApp::new(None, false).expect("app");
    assert!(!app.arm_tripwire(Arc::new(FakeBus(Vec::new()))));
    assert!(!app.state().tripwire_armed());
    assert!(app.tripwire().is_none());
    assert!(app.status().contains("USB"), "{}", app.status());

    assert!(app.arm_tripwire(usb_token()));
    assert!(app.state().tripwire_armed());
    app.leave_room();
    assert!(!app.state().tripwire_armed());
}

#[tokio::test]
async fn a_tripwire_that_fired_is_not_replaced() {
    let mut app = TuiApp::new(None, false).expect("app");
    assert!(app.arm_tripwire(usb_token()));
    let fired = app.tripwire().expect("armed");
    fired.fire();
    assert!(!app.ensure_tripwire_armed());
    assert!(Arc::ptr_eq(&app.tripwire().expect("still there"), &fired));
}

/// The next session event, handled as the main loop does.
async fn next_event(app: &mut TuiApp) {
    let rx = app.session_rx().expect("rx");
    let event = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("timeout")
        .expect("event");
    app.on_session_event(event);
}

fn deliveries(app: &TuiApp) -> Vec<Delivery> {
    let lines = app.state().chat().iter();
    lines
        .filter_map(|line| Some(line.outgoing?.delivery))
        .collect()
}

/// From the keyboard to the second tick, with the peer of the practice room.
#[tokio::test(start_paused = true)]
async fn what_is_written_gets_its_ticks() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    while app.screen() != Screen::Verify {
        next_event(&mut app).await;
    }
    app.on_event(&key(KeyCode::Char('s')));
    while app.screen() != Screen::Chat {
        next_event(&mut app).await;
    }
    for text in ["ciao", "come va?"] {
        type_text(&mut app, text);
        app.on_event(&key(KeyCode::Enter));
    }
    assert_eq!(deliveries(&app), [Delivery::Travelling; 2]);
    while deliveries(&app) != [Delivery::Delivered; 2] {
        next_event(&mut app).await;
    }
    assert_eq!(app.missing(), None);
}

/// A message that does not fit used to disappear without a word.
#[tokio::test]
async fn a_message_that_does_not_fit_is_never_lost() {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    app.state.set_screen(Screen::Chat);

    app.on_event(&Event::Paste("è".repeat(MAX_CHAT_BYTES / 2 + 1)));
    assert_eq!(app.state().chat_input(), "");
    assert!(app.status().contains("troppo lungo"), "{}", app.status());

    let full = "è".repeat(MAX_CHAT_BYTES / 2);
    app.on_event(&Event::Paste(full.clone()));
    app.status.clear();
    app.on_event(&key(KeyCode::Char('è')));
    assert_eq!(
        app.state().chat_input(),
        full,
        "one byte is left, it takes two"
    );
    assert!(
        app.status().contains("limite di lunghezza"),
        "{}",
        app.status()
    );
    app.on_event(&key(KeyCode::Char('.')));
    assert_eq!(app.state().chat_input().len(), MAX_CHAT_BYTES);

    app.on_event(&key(KeyCode::Enter));
    assert_eq!(app.state().chat_input(), "");
    let first = app.state().chat().iter().next().expect("a line");
    assert_eq!(first.text().len(), MAX_CHAT_BYTES);
    assert_eq!(deliveries(&app), [Delivery::Travelling]);
}

/// In a conversation with the other person of `--demo`.
async fn talking() -> TuiApp {
    let mut app = TuiApp::new(None, true).expect("app");
    app.on_event(&key(KeyCode::Char('1')));
    pump_until(&mut app, |app| app.screen() == Screen::Verify).await;
    app.on_event(&key(KeyCode::Char('s')));
    pump_until(&mut app, |app| app.screen() == Screen::Chat).await;
    app
}

/// Writes `/file` with one of the documents of the tests.
fn ask_to_send(app: &mut TuiApp, name: &str) {
    let documents = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../phantom-wasm-cdr/tests/documents/"
    );
    type_text(app, &format!("/file {documents}{name}"));
    app.on_event(&key(KeyCode::Enter));
}

/// The sandbox has read the file.
async fn file_is_ready(app: &mut TuiApp) {
    let (room, done) = app.jobs.join_next().await.expect("job").expect("done");
    app.on_done(room, done);
}

fn asks_about_a_document(app: &TuiApp) -> bool {
    matches!(app.overlay(), Some(Overlay::ConfirmDocument { .. }))
}

/// As if the person had been looking at the question for a while.
fn after_a_while(app: &mut TuiApp) {
    let Some(Overlay::ConfirmDocument { ready_at, .. }) = &mut app.overlay else {
        panic!("no question on the screen");
    };
    *ready_at = Instant::now();
}

/// The question can open while somebody is writing: neither a letter typed by
/// chance nor Enter sends anything.
#[tokio::test]
async fn a_document_leaves_only_with_a_deliberate_yes() {
    let mut app = talking().await;
    ask_to_send(&mut app, "libreoffice.docx");
    file_is_ready(&mut app).await;
    assert!(asks_about_a_document(&app));

    type_text(&mut app, "sono sicuro: sì");
    after_a_while(&mut app);
    // The "s" after another letter is part of a word.
    type_text(&mut app, "ossa");
    after_a_while(&mut app);
    app.on_event(&key(KeyCode::Enter));
    app.on_event(&key(KeyCode::Char('s')));
    after_a_while(&mut app);
    app.on_event(&Event::Key(KeyEvent::new(
        KeyCode::Char('s'),
        KeyModifiers::CONTROL,
    )));
    app.on_event(&Event::Paste("s".to_owned()));
    assert!(asks_about_a_document(&app));
    assert!(app.state().files().is_empty());
    assert_eq!(said(&app, "File in invio"), 0);

    after_a_while(&mut app);
    // Reading does not make the answer wait.
    app.on_event(&key(KeyCode::PageDown));
    app.on_event(&key(KeyCode::Char('s')));
    assert!(app.overlay().is_none() && app.documents.is_empty());
    assert_eq!(app.state().files().len(), 1);
    assert_eq!(said(&app, "File in invio: «libreoffice.docx.txt»"), 1);
    let sent = app.state().files()[0].outgoing;
    assert!(sent.is_some(), "the session has taken it");
    app.leave_room();
}

#[tokio::test]
async fn a_document_can_be_refused() {
    let mut app = talking().await;
    for answer in [KeyCode::Char('n'), KeyCode::Esc] {
        ask_to_send(&mut app, "libreoffice.pdf");
        file_is_ready(&mut app).await;
        if answer != KeyCode::Esc {
            after_a_while(&mut app);
        }
        app.on_event(&key(answer));
        assert!(app.overlay().is_none() && app.documents.is_empty());
        assert!(last_line(&app).starts_with("Non inviato: «libreoffice.pdf.txt»"));
    }
    assert!(app.state().files().is_empty());
    assert_eq!(said(&app, "File in invio"), 0);

    // What is not a document leaves at once, as before.
    let text = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    type_text(&mut app, &format!("/file {text}"));
    app.on_event(&key(KeyCode::Enter));
    file_is_ready(&mut app).await;
    assert!(app.overlay().is_none());
    assert_eq!(said(&app, "File in invio: «Cargo.toml»"), 1);
    app.leave_room();
}

/// The question waits for a message, another question and another window, and
/// one document waits for the other.
#[tokio::test]
async fn the_question_about_a_document_does_not_interrupt() {
    let mut app = talking().await;
    ask_to_send(&mut app, "libreoffice.docx");
    ask_to_send(&mut app, "libreoffice.pdf");
    type_text(&mut app, "ciao");
    file_is_ready(&mut app).await;
    assert!(app.overlay().is_none());
    assert!(last_line(&app).contains("non parte senza la tua conferma"));
    type_text(&mut app, " a tutti");
    assert_eq!(app.state().chat_input(), "ciao a tutti");
    app.on_event(&key(KeyCode::Esc));
    app.on_event(&key(KeyCode::Char('n')));
    assert!(app.overlay().is_none());
    app.on_event(&key(KeyCode::Enter));
    assert_eq!(said(&app, "ciao a tutti"), 1);
    assert!(asks_about_a_document(&app));

    // Never on the screen behind another window, and still there afterwards.
    after_a_while(&mut app);
    app.on_event(&Event::FocusLost);
    assert!(app.overlay().is_none());
    file_is_ready(&mut app).await;
    assert!(app.overlay().is_none());
    app.on_event(&Event::FocusGained);
    app.on_event(&key(KeyCode::Char('s')));
    assert!(asks_about_a_document(&app), "it waits again for an answer");

    after_a_while(&mut app);
    app.on_event(&key(KeyCode::Char('s')));
    assert_eq!(app.state().files().len(), 1);
    assert!(asks_about_a_document(&app), "the other one");
    app.on_event(&key(KeyCode::Char('s')));
    assert_eq!(app.state().files().len(), 1, "it takes its own answer");
    app.on_event(&key(KeyCode::Esc));
    assert!(app.overlay().is_none() && app.documents.is_empty());
    app.leave_room();
}

#[tokio::test]
async fn a_document_does_not_outlive_the_conversation() {
    let mut app = talking().await;
    ask_to_send(&mut app, "libreoffice.docx");
    file_is_ready(&mut app).await;
    app.on_session_event(SessionEvent::Closed("rete".to_owned()));
    assert!(app.overlay().is_none() && app.documents.is_empty());
    assert!(
        app.status().contains("da confermare non è partito"),
        "{}",
        app.status()
    );

    let mut app = talking().await;
    ask_to_send(&mut app, "libreoffice.docx");
    file_is_ready(&mut app).await;
    assert!(asks_about_a_document(&app));
    assert_eq!(app.on_event(&key(KeyCode::F(12))), Flow::AbortAfterFlush);
    assert!(app.documents.is_empty());
    assert!(app.state().panic_triggered());
}
