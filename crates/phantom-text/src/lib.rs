//! What a terminal may show of a text written by somebody else.
//!
//! Messages and file names (`phantom-app`, `phantom-net`) and the text files
//! that are received (the guest of `phantom-wasm-cdr`, inside the sandbox) all
//! go through this filter: with a copy of it in each place, what one of them
//! forgets would be a way through.
#![no_std]
#![forbid(unsafe_code)]

/// Whether `character` cannot be seen, or moves the text around it: what is
/// read would not be what was written. `photo<U+202E>gnp.exe` shows
/// `photoexe.png`, and a zero-width character makes two words that look equal
/// differ.
///
/// These are the code points that Unicode asks to ignore when they cannot be
/// drawn (`Default_Ignorable_Code_Point`: the controls of the writing
/// direction, the joiners, the fillers, the variation selectors, the tags),
/// the separators of lines and paragraphs, and the annotation marks.
#[must_use]
pub const fn is_deceptive(character: char) -> bool {
    matches!(
        character,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// The characters of `text` that can be shown: without the commands for the
/// terminal (escape sequences), the control characters and those that
/// [`is_deceptive`] names. Line ends (`\n`, `\r`) and tabs stay.
pub fn visible(text: &str) -> impl Iterator<Item = char> + '_ {
    let mut rest = text.chars().peekable();
    core::iter::from_fn(move || loop {
        match rest.next()? {
            '\x1b' => skip_escape_sequence(&mut rest),
            character @ ('\n' | '\r' | '\t') => return Some(character),
            character if character.is_control() || is_deceptive(character) => {}
            character => return Some(character),
        }
    })
}

/// Skips what follows an escape character and belongs to it.
fn skip_escape_sequence(rest: &mut core::iter::Peekable<core::str::Chars<'_>>) {
    match rest.next() {
        // `ESC [ … letter`: colours, movements of the cursor.
        Some('[') => {
            rest.find(|next| ('\x40'..='\x7e').contains(next));
        }
        // `ESC ] … BEL` or `ESC ] … ESC \`: title of the window, clipboard.
        Some(']') => {
            while let Some(next) = rest.next() {
                if next == '\x07' || (next == '\x1b' && rest.next_if_eq(&'\\').is_some()) {
                    return;
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::String;

    use super::*;

    fn shown(text: &str) -> String {
        visible(text).collect()
    }

    #[test]
    fn ordinary_text_stays_as_it_is() {
        for text in [
            "",
            "Perché no? «Sì», disse.\r\n\tfine",
            "Ελληνικά, русский, 日本語, العربية, हिन्दी, ไทย",
            "🦊 👍🏽 e\u{301}",
        ] {
            assert_eq!(shown(text), text);
        }
    }

    #[test]
    fn commands_for_the_terminal_disappear() {
        for (text, expected) in [
            ("a\x1b[31mb\x1b[0mc", "abc"),
            ("a\x1b]0;title\x07b", "ab"),
            ("a\x1b]52;c;aGk=\x1b\\b", "ab"),
            ("a\x1b]0;x\x1b[31m\x07b", "ab"),
            ("a\x1bcb", "ab"),
            ("a\x1b", "a"),
            ("a\x1b[", "a"),
            ("a\u{9b}31mb\u{7f}\0\x08", "a31mb"),
        ] {
            assert_eq!(shown(text), expected, "{text:?}");
        }
    }

    #[test]
    fn what_cannot_be_seen_disappears() {
        assert_eq!(shown("photo\u{202E}gnp.exe"), "photognp.exe");
        // One for each group, and the first and the last of the long ones.
        for hidden in [
            '\u{AD}',
            '\u{34F}',
            '\u{61C}',
            '\u{115F}',
            '\u{1160}',
            '\u{17B4}',
            '\u{17B5}',
            '\u{180B}',
            '\u{180E}',
            '\u{180F}',
            '\u{200B}',
            '\u{200D}',
            '\u{200F}',
            '\u{2028}',
            '\u{2029}',
            '\u{202A}',
            '\u{202E}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{206F}',
            '\u{3164}',
            '\u{FE00}',
            '\u{FE0F}',
            '\u{FEFF}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{1BCA0}',
            '\u{1D173}',
            '\u{E0001}',
            '\u{E0041}',
            '\u{E007F}',
            '\u{E0100}',
            '\u{E0FFF}',
        ] {
            assert!(is_deceptive(hidden), "{hidden:?}");
            let text: String = ['a', hidden, 'b'].iter().collect();
            assert_eq!(shown(&text), "ab", "{hidden:?}");
        }
        for seen in [
            '\u{AC}', '\u{AE}', '\u{2010}', '\u{2030}', '\u{3131}', '\u{FFFC}', '\u{FFFD}',
        ] {
            assert!(!is_deceptive(seen), "{seen:?}");
        }
    }

    /// A second pass finds nothing left: removing a character never puts
    /// together something that should have been removed.
    #[test]
    fn once_is_enough() {
        let pieces = [
            "\x1b", "[", "]", "3", "m", "\x07", "\\", "\u{202E}", "\n", "è", "\u{9b}",
        ];
        let mut text = String::new();
        for seed in 0..20_000u32 {
            text.clear();
            let mut number = seed.wrapping_mul(2_654_435_761);
            for _ in 0..12 {
                text.push_str(pieces[(number % 11) as usize]);
                number = (number / 11).wrapping_mul(1_664_525).wrapping_add(seed);
            }
            let once = shown(&text);
            assert_eq!(shown(&once), once, "{text:?}");
            assert!(!once.contains(|c: char| c == '\x1b' || is_deceptive(c)));
        }
    }
}
