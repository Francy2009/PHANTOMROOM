//! Phase A: real TCP loopback session with PQ handshake, SAS, chat, file and
//! panic cells.

use std::sync::Arc;
use std::time::Duration;

use phantom_app::session::{SessionEvent, SessionHandle};
use phantom_crypto::handshake::SasCode;
use phantom_crypto::RoomCode;
use phantom_mem::SecretVec;
use phantom_net::MetronomeGear;
use phantom_wasm_cdr::CdrKind;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;

const EVENT_TIMEOUT: Duration = Duration::from_secs(10);

async fn next_event(rx: &mut mpsc::Receiver<SessionEvent>) -> SessionEvent {
    timeout(EVENT_TIMEOUT, rx.recv())
        .await
        .expect("session event timeout")
        .expect("session event channel closed")
}

async fn wait_for_sas(rx: &mut mpsc::Receiver<SessionEvent>) -> SasCode {
    loop {
        match next_event(rx).await {
            SessionEvent::Sas(sas) => return sas,
            SessionEvent::Closed(reason) => panic!("session closed: {reason}"),
            _ => {}
        }
    }
}

async fn wait_for_peer_sas(rx: &mut mpsc::Receiver<SessionEvent>) {
    loop {
        match next_event(rx).await {
            SessionEvent::PeerSasConfirmed => return,
            SessionEvent::Closed(reason) => panic!("session closed: {reason}"),
            _ => {}
        }
    }
}

async fn wait_for_chat(rx: &mut mpsc::Receiver<SessionEvent>) -> String {
    loop {
        match next_event(rx).await {
            SessionEvent::Chat(text) => return text,
            SessionEvent::Closed(reason) => panic!("session closed: {reason}"),
            _ => {}
        }
    }
}

async fn wait_for_file(rx: &mut mpsc::Receiver<SessionEvent>) -> (String, CdrKind, SecretVec) {
    loop {
        match next_event(rx).await {
            SessionEvent::File {
                name,
                kind,
                payload,
                persisted,
                ..
            } => {
                persisted.send(()).expect("persist file");
                return (
                    name,
                    kind,
                    Arc::try_unwrap(payload).expect("unique payload"),
                );
            }
            SessionEvent::Closed(reason) => panic!("session closed: {reason}"),
            _ => {}
        }
    }
}

async fn wait_for_peer_panic(rx: &mut mpsc::Receiver<SessionEvent>) {
    loop {
        match next_event(rx).await {
            SessionEvent::PeerPanic => return,
            SessionEvent::Closed(reason) => panic!("session closed: {reason}"),
            _ => {}
        }
    }
}

#[tokio::test]
async fn local_session_handshake_chat_file_and_panic() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local addr");
    let code = RoomCode::generate();

    let (host_tx, mut host_rx) = mpsc::channel(64);
    let (joiner_tx, mut joiner_rx) = mpsc::channel(64);

    let host = SessionHandle::host_on(listener, code, MetronomeGear::Burst, host_tx);
    let joiner = SessionHandle::join(address, code, MetronomeGear::Burst, joiner_tx);

    let host_sas = wait_for_sas(&mut host_rx).await;
    let joiner_sas = wait_for_sas(&mut joiner_rx).await;
    assert!(host_sas.ct_eq(&joiner_sas), "SAS must match on both peers");

    // Peer data is gated until both humans confirm the SAS.
    host.confirm_sas().expect("host confirm sas");
    joiner.confirm_sas().expect("joiner confirm sas");
    wait_for_peer_sas(&mut host_rx).await;
    wait_for_peer_sas(&mut joiner_rx).await;

    host.send_chat("hello from host").expect("send host chat");
    assert_eq!(wait_for_chat(&mut joiner_rx).await, "hello from host");

    joiner
        .send_chat("hello from joiner")
        .expect("send joiner chat");
    assert_eq!(wait_for_chat(&mut host_rx).await, "hello from joiner");

    let payload = Arc::new(SecretVec::from_slice(b"phantomroom file payload").expect("secret"));
    host.send_file("note.txt", CdrKind::Text, payload)
        .expect("send file");
    let (name, kind, data) = wait_for_file(&mut joiner_rx).await;
    assert_eq!(name, "note.txt");
    assert_eq!(kind, CdrKind::Text);
    assert_eq!(data.as_slice(), b"phantomroom file payload");

    host.panic().expect("panic command");
    wait_for_peer_panic(&mut joiner_rx).await;

    host.abort();
    joiner.abort();
}

#[tokio::test]
async fn local_session_rejects_wrong_room_code() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local addr");

    let (host_tx, mut host_rx) = mpsc::channel(64);
    let (joiner_tx, mut joiner_rx) = mpsc::channel(64);

    let host = SessionHandle::host_on(
        listener,
        RoomCode::generate(),
        MetronomeGear::Stealth,
        host_tx,
    );
    let joiner = SessionHandle::join(
        address,
        RoomCode::generate(),
        MetronomeGear::Stealth,
        joiner_tx,
    );

    let host_closed = timeout(EVENT_TIMEOUT, async {
        loop {
            if matches!(next_event(&mut host_rx).await, SessionEvent::Closed(_)) {
                return;
            }
        }
    })
    .await;
    assert!(host_closed.is_ok(), "host must report a closed session");

    let joiner_closed = timeout(EVENT_TIMEOUT, async {
        loop {
            if matches!(next_event(&mut joiner_rx).await, SessionEvent::Closed(_)) {
                return;
            }
        }
    })
    .await;
    assert!(joiner_closed.is_ok(), "joiner must report a closed session");

    host.abort();
    joiner.abort();
}
