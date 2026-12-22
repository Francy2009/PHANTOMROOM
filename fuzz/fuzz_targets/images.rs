//! The decoders that rebuild received files. In the application they run
//! inside the WebAssembly sandbox; here they run natively, which is much
//! faster, and one input in 32 also goes through the sandbox: it must give
//! the same result or refuse.
#![no_main]

use libfuzzer_sys::fuzz_target;
use phantom_wasm_cdr::{CdrEngine, CdrKind};

const HEADER: usize = 13;

fn check(kind: CdrKind, output: &[u8]) {
    assert_eq!(&output[..4], b"CDR1");
    let word = |at: usize| u32::from_le_bytes(output[at..at + 4].try_into().expect("word"));
    let (width, height) = (word(5) as usize, word(9) as usize);
    let payload = &output[HEADER..];
    if matches!(kind, CdrKind::Text) {
        assert_eq!((output[4], width, height), (0, 0, 0));
        let text = std::str::from_utf8(payload).expect("UTF-8");
        assert!(!text.contains(|c: char| {
            (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                || matches!(c, '\u{61C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
        }));
    } else {
        assert_eq!(output[4], 1);
        assert!((1..=4096).contains(&width) && (1..=4096).contains(&height));
        assert_eq!(payload.len(), width * height * 4);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    let code = u32::from(kind % 4);
    let kind = CdrKind::from_code(code).expect("kind");
    let native = cdr_guest::process(data, code);
    if let Some(output) = &native {
        check(kind, output);
    }
    if blake3::hash(data).as_bytes()[0] < 8 {
        if let Ok(output) = CdrEngine::sanitize(data, kind) {
            let native = native.expect("the sandbox accepts what the decoder refuses");
            assert_eq!(output.payload.as_slice(), &native[HEADER..]);
        }
    }
});
