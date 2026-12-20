//! Mailbox response decoder (parsed by clients from untrusted relays).
#![no_main]
use libfuzzer_sys::fuzz_target;
use phantom_mailboxd::WireResponse;

fuzz_target!(|data: &[u8]| {
    if let Some(response) = WireResponse::decode(data) {
        let encoded = response.encode();
        assert!(WireResponse::decode(&encoded).is_some());
    }
});
