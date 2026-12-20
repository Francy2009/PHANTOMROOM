//! Peer chat sanitiser: whatever the peer sends, nothing that can move the
//! cursor, change colours or reorder text reaches the terminal.
#![no_main]
use libfuzzer_sys::fuzz_target;
use phantom_app::session::sanitize_chat_text;

fuzz_target!(|data: &[u8]| {
    let clean = sanitize_chat_text(data);
    for character in clean.chars() {
        assert!(
            !character.is_control() || character == '\n' || character == '\t',
            "control character {character:?} survived"
        );
        assert!(
            !matches!(character, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'),
            "bidi/zero-width control {character:?} survived"
        );
    }
});
