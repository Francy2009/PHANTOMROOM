//! Duress confirmation, conversation fingerprint and rotating verification
//! over a real loopback session (same code path as the Tor transport after
//! the handshake).

use std::sync::Arc;
use std::time::Duration;

use phantom_app::session::{SessionEvent, SessionHandle};
use phantom_crypto::transcript::TranscriptFingerprint;
use phantom_crypto::{RatchetCheckpoint, RoomCode};
use phantom_mem::SecretVec;
use phantom_net::MetronomeGear;
use phantom_wasm_cdr::CdrKind;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;

const EVENT_TIMEOUT: Duration = Duration::from_secs(10);

/// One peer's event stream plus the last security values it reported.
struct Peer {
    rx: mpsc::Receiver<SessionEvent>,
    duress: bool,
    peer_confirmed: bool,
    fingerprint: Option<TranscriptFingerprint>,
    checkpoint: Option<RatchetCheckpoint>,
    chats: Vec<String>,
    files: Vec<String>,
    /// Order of the SAS-related events (`duress` / `confirm`).
    sas_events: Vec<&'static str>,
}

impl Peer {
    fn new(rx: mpsc::Receiver<SessionEvent>) -> Self {
        Self {
            rx,
            duress: false,
            peer_confirmed: false,
            fingerprint: None,
            checkpoint: None,
            chats: Vec::new(),
            files: Vec::new(),
            sas_events: Vec::new(),
        }
    }

    async fn step(&mut self) {
        let event = timeout(EVENT_TIMEOUT, self.rx.recv())
            .await
            .expect("session event timeout")
            .expect("session event channel closed");
        match event {
            SessionEvent::PeerDuress => {
                self.duress = true;
                self.sas_events.push("duress");
            }
            SessionEvent::PeerSasConfirmed => {
                self.peer_confirmed = true;
                self.sas_events.push("confirm");
            }
            SessionEvent::Transcript(fingerprint) => self.fingerprint = Some(fingerprint),
            SessionEvent::Checkpoint(checkpoint) => self.checkpoint = Some(checkpoint),
            SessionEvent::Chat(text) => self.chats.push(text),
            SessionEvent::File {
                name, persisted, ..
            } => {
                persisted.send(()).expect("persist file");
                self.files.push(name);
            }
            SessionEvent::Closed(reason) => panic!("session closed: {reason}"),
            _ => {}
        }
    }

    async fn until(&mut self, mut done: impl FnMut(&Self) -> bool) {
        while !done(self) {
            self.step().await;
        }
    }
}

fn fingerprint_with(peer: &Peer, i2r: u64, r2i: u64) -> bool {
    peer.fingerprint.is_some_and(|fingerprint| {
        fingerprint.initiator_to_responder == i2r && fingerprint.responder_to_initiator == r2i
    })
}

async fn connected_pair(gear: MetronomeGear) -> (SessionHandle, Peer, SessionHandle, Peer) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local addr");
    let code = RoomCode::generate();
    let (host_tx, host_rx) = mpsc::channel(256);
    let (joiner_tx, joiner_rx) = mpsc::channel(256);
    let host = SessionHandle::host_on(listener, code, gear, host_tx);
    let joiner = SessionHandle::join(address, code, gear, joiner_tx);
    (host, Peer::new(host_rx), joiner, Peer::new(joiner_rx))
}

#[tokio::test]
async fn duress_flag_reaches_only_the_other_peer() {
    let (host, mut host_events, joiner, mut joiner_events) =
        connected_pair(MetronomeGear::Burst).await;

    joiner
        .confirm_sas_under_duress()
        .expect("joiner duress confirm");
    host.confirm_sas().expect("host confirm");

    host_events.until(|peer| peer.peer_confirmed).await;
    joiner_events.until(|peer| peer.peer_confirmed).await;
    assert!(
        host_events.duress,
        "host must learn the joiner is under duress"
    );
    assert_eq!(
        host_events.sas_events,
        ["duress", "confirm"],
        "the duress signal must arrive before the confirmation it rides on"
    );
    assert!(
        !joiner_events.duress,
        "a normal confirmation carries no duress"
    );
    assert_eq!(joiner_events.sas_events, ["confirm"]);

    // A duress signal can also be raised later, during the conversation.
    joiner_events.duress = false;
    host.confirm_sas_under_duress().expect("late duress");
    joiner_events.until(|peer| peer.sas_events.len() == 3).await;
    assert_eq!(joiner_events.sas_events, ["confirm", "duress", "confirm"]);

    host.abort();
    joiner.abort();
}

#[tokio::test]
async fn both_peers_agree_on_fingerprint_and_checkpoint() {
    let (host, mut host_events, joiner, mut joiner_events) =
        connected_pair(MetronomeGear::Burst).await;
    host.confirm_sas().expect("host confirm");
    joiner.confirm_sas().expect("joiner confirm");
    host_events.until(|peer| peer.peer_confirmed).await;
    joiner_events.until(|peer| peer.peer_confirmed).await;

    // The initial checkpoint (generation 0) is identical on both ends.
    host_events.until(|peer| peer.checkpoint.is_some()).await;
    joiner_events.until(|peer| peer.checkpoint.is_some()).await;
    let host_first = host_events.checkpoint.expect("host checkpoint");
    let joiner_first = joiner_events.checkpoint.expect("joiner checkpoint");
    assert_eq!(host_first.generation, 0);
    assert_eq!(host_first, joiner_first);

    host.send_chat("primo").expect("host chat");
    joiner.send_chat("secondo").expect("joiner chat");
    host.send_chat("terzo").expect("host chat");
    let payload = Arc::new(SecretVec::from_slice(b"contenuto del file").expect("secret"));
    joiner
        .send_file("nota.txt", CdrKind::Text, payload)
        .expect("joiner file");

    // Host sent 2 items, joiner 2 (one chat, one file).
    host_events.until(|peer| fingerprint_with(peer, 2, 2)).await;
    joiner_events
        .until(|peer| fingerprint_with(peer, 2, 2))
        .await;
    assert_eq!(host_events.chats, ["secondo"]);
    assert_eq!(joiner_events.chats, ["primo", "terzo"]);
    assert_eq!(host_events.files, ["nota.txt"]);
    assert_eq!(
        host_events.fingerprint.expect("host").digest,
        joiner_events.fingerprint.expect("joiner").digest,
        "honest peers must end with the same conversation fingerprint"
    );

    host.abort();
    joiner.abort();
}

#[tokio::test]
async fn different_sessions_have_different_fingerprints() {
    let mut digests = Vec::new();
    for _ in 0..2 {
        let (host, mut host_events, joiner, mut joiner_events) =
            connected_pair(MetronomeGear::Burst).await;
        host.confirm_sas().expect("host confirm");
        joiner.confirm_sas().expect("joiner confirm");
        host_events.until(|peer| peer.peer_confirmed).await;
        joiner_events.until(|peer| peer.peer_confirmed).await;
        host.send_chat("stesso testo").expect("host chat");
        joiner_events
            .until(|peer| fingerprint_with(peer, 1, 0))
            .await;
        digests.push(joiner_events.fingerprint.expect("fingerprint").digest);
        host.abort();
        joiner.abort();
    }
    assert_ne!(
        digests[0], digests[1],
        "fingerprints are bound to the session"
    );
}
