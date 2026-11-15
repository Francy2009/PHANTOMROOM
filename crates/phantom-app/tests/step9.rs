//! Phase B join-string tests.

use std::str::FromStr;

use phantom_app::session::TorJoinInfo;
use phantom_crypto::RoomCode;
use phantom_net::MailboxEndpoint;

fn mailboxes() -> [MailboxEndpoint; 3] {
    [
        MailboxEndpoint {
            onion: "127.0.0.1".to_owned(),
            port: 7001,
        },
        MailboxEndpoint {
            onion: "127.0.0.1".to_owned(),
            port: 7002,
        },
        MailboxEndpoint {
            onion: "127.0.0.1".to_owned(),
            port: 7003,
        },
    ]
}

#[test]
fn tor_join_string_roundtrip() {
    let info = TorJoinInfo::new(RoomCode::generate(), mailboxes());
    let encoded = info.to_string();
    assert!(encoded.starts_with("PHANTOM1|"));
    let decoded = TorJoinInfo::from_str(&encoded).expect("parse join string");
    assert_eq!(decoded, info);
}

#[test]
fn tor_join_string_rejects_bad_input() {
    assert!(TorJoinInfo::from_str("nope").is_err());
    assert!(TorJoinInfo::from_str("PHANTOM1|bad|127.0.0.1:1|127.0.0.1:2|127.0.0.1:3").is_err());
    assert!(
        TorJoinInfo::from_str("PHANTOM1|1-word-word-word-word|127.0.0.1:1|127.0.0.1:2").is_err()
    );
}

#[test]
fn tor_join_string_rejects_non_onion_hosts() {
    let code = RoomCode::generate().as_string();

    // Arbitrary hostnames would trigger a cleartext TCP/DNS connection.
    let evil = format!("PHANTOM1|{code}|evil.example.com:1|127.0.0.1:2|127.0.0.1:3");
    assert!(TorJoinInfo::from_str(&evil).is_err());

    // A syntactically invalid onion address is rejected too.
    let short = format!("PHANTOM1|{code}|short.onion:1|127.0.0.1:2|127.0.0.1:3");
    assert!(TorJoinInfo::from_str(&short).is_err());

    // A valid v3 onion address is accepted.
    let onion = format!("{}.onion", "a".repeat(56));
    let good = format!("PHANTOM1|{code}|{onion}:1|127.0.0.1:2|127.0.0.1:3");
    assert!(TorJoinInfo::from_str(&good).is_ok());
}
