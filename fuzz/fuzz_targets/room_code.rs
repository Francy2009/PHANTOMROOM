//! Room-code parser: never panics; accepted codes print and re-parse to the
//! same code.
#![no_main]
use libfuzzer_sys::fuzz_target;
use phantom_crypto::RoomCode;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(code) = RoomCode::parse(text) {
        let printed = code.as_string();
        let again = RoomCode::parse(&printed).expect("printed code parses");
        assert_eq!(again.as_string(), printed);
    }
});
