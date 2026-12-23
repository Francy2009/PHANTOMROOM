//! Text that comes from somebody else: chat lines, room codes typed or pasted
//! by the person, bridge lines, the output of a pluggable transport, `/proc`
//! files of other programs. The first byte picks which.
#![no_main]

use libfuzzer_sys::fuzz_target;
use phantom_app::observers::{parse_stat_ppid, parse_tracer_pid};
use phantom_app::session::{sanitize_chat_text, MAX_CHAT_CHARS};
use phantom_app::tui::{code_hint, complete_last_word};
use phantom_crypto::RoomCode;
use phantom_net::pluggable::{parse_bridge_lines, read_pt_handshake, MAX_BRIDGES};
use phantom_text::is_deceptive;

/// Nothing the peer writes may move the cursor, change colours, hide or
/// reverse a part of the text, or look like more than one message.
fn chat(bytes: &[u8]) {
    let clean = sanitize_chat_text(bytes);
    assert!(clean.chars().count() <= MAX_CHAT_CHARS);
    assert!(
        !clean.contains(|c: char| c.is_control() || is_deceptive(c)),
        "{clean:?}"
    );
    assert_eq!(sanitize_chat_text(clean.as_bytes()), clean);
}

fn code(text: &str) {
    if let Ok(code) = RoomCode::parse_lenient(text) {
        assert_eq!(RoomCode::parse(&code.as_string()), Ok(code.clone()));
        let (first, second) = code.halves();
        let typed = format!("{}\n{}", *first, *second);
        assert_eq!(RoomCode::parse_lenient(&typed), Ok(code));
    }
    if let Ok(code) = RoomCode::parse(text) {
        assert_eq!(*code.as_string(), text, "one way only to write a code");
    }
    // What the screen says while a code is being typed.
    let _ = code_hint(text);
    let _ = complete_last_word(text);
}

fn transport(text: &str) {
    if let Ok(bridges) = parse_bridge_lines(text) {
        assert!((1..=MAX_BRIDGES).contains(&bridges.len()));
    }
    let wanted = ["obfs4".to_owned()];
    if let Ok(methods) = read_pt_handshake(&mut text.as_bytes(), &wanted) {
        assert!(methods.contains_key("obfs4"));
        assert!(methods.values().all(|address| address.ip().is_loopback()));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((which, data)) = data.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(data);
    match which % 5 {
        0 => chat(data),
        1 => code(&text),
        3 => transport(&text),
        // 2 as well: the numbers of the saved inputs do not change.
        _ => {
            let _ = parse_stat_ppid(&text);
            assert_ne!(parse_tracer_pid(&text), Some(0));
        }
    }
});
