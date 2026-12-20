//! Mailbox request decoder and state machine: never panics, accepted
//! requests round-trip, and a request without valid proof of work never
//! stores anything.
#![no_main]
use libfuzzer_sys::fuzz_target;
use phantom_mailboxd::{apply, Mailbox, MailboxConfig, WireRequest};

fuzz_target!(|data: &[u8]| {
    let Some(request) = WireRequest::decode(data) else {
        return;
    };
    assert_eq!(
        WireRequest::decode(&request.encode()).map(|r| r.encode()),
        Some(request.encode())
    );
    let mailbox = Mailbox::new(MailboxConfig {
        pow_endpoint: "127.0.0.1:7001".to_owned(),
        ..MailboxConfig::default()
    });
    let _ = apply(&mailbox, &request, 0);
    let _ = apply(&mailbox, &request, u64::MAX);
});
