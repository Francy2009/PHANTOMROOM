//! PHANTOM1 join-bundle parser: never panics; accepted bundles round-trip.
#![no_main]
use libfuzzer_sys::fuzz_target;
use phantom_app::TorJoinInfo;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(info) = text.parse::<TorJoinInfo>() {
        let printed = info.to_string();
        let again: TorJoinInfo = printed.parse().expect("printed bundle parses");
        assert_eq!(again.to_string(), printed);
    }
});
