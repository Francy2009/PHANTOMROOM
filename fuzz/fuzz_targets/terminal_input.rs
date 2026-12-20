//! Interactive command parser: any typed line is handled without panicking.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(line) = std::str::from_utf8(data) {
        let _ = phantom_app::terminal::parse_input(line);
    }
});
