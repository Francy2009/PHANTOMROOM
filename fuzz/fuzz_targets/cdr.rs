//! Content Disarm and Reconstruction sandbox: arbitrary files never crash
//! the host, text output carries no terminal escapes, and image output is
//! exactly width x height RGBA pixels.
#![no_main]
use libfuzzer_sys::fuzz_target;
use phantom_wasm_cdr::{CdrEngine, CdrKind};

fuzz_target!(|data: &[u8]| {
    let kind = CdrKind::detect(data);
    let Ok(output) = CdrEngine::sanitize(data, kind) else {
        return;
    };
    match output.kind {
        CdrKind::Text => {
            let text = std::str::from_utf8(output.payload.as_slice()).expect("text is UTF-8");
            assert!(!text.contains('\x1b'), "escape survived CDR");
        }
        _ => {
            let pixels = u64::from(output.width) * u64::from(output.height) * 4;
            assert_eq!(
                output.payload.len() as u64,
                pixels,
                "pixel buffer size mismatch"
            );
        }
    }
});
