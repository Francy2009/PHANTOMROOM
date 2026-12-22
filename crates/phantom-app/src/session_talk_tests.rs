//! What two people do in a conversation: confirm, write, send files, compare
//! words, panic. Same path as over Tor, from the handshake on, with circuits
//! in memory.

use super::paths_tests::{room, room_with_keys, until, Room};
use super::*;

const EVENT_TIMEOUT: Duration = Duration::from_secs(60);

/// One peer's event stream plus the last security values it reported.
struct Peer {
    rx: mpsc::Receiver<SessionEvent>,
    duress: bool,
    peer_confirmed: bool,
    fingerprint: Option<TranscriptFingerprint>,
    checkpoint: Option<RatchetCheckpoint>,
    chats: Vec<String>,
    files: Vec<(String, CdrKind, Arc<SecretVec>)>,
    panicked: bool,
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
            panicked: false,
            sas_events: Vec::new(),
        }
    }

    async fn step(&mut self) {
        let event = tokio::time::timeout(EVENT_TIMEOUT, self.rx.recv())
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
                name,
                kind,
                payload,
                persisted,
                ..
            } => {
                persisted.send(()).expect("persist file");
                self.files.push((name, kind, payload));
            }
            SessionEvent::PeerPanic => self.panicked = true,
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

fn connected_pair() -> (SessionHandle, Peer, SessionHandle, Peer) {
    let Room {
        host,
        host_rx,
        joiner,
        joiner_rx,
        ..
    } = room(PathPolicy::Allow, PathPolicy::Allow, true);
    (host, Peer::new(host_rx), joiner, Peer::new(joiner_rx))
}

#[tokio::test(start_paused = true)]
async fn duress_flag_reaches_only_the_other_peer() {
    let (host, mut host_events, joiner, mut joiner_events) = connected_pair();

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

#[tokio::test(start_paused = true)]
async fn both_peers_agree_on_fingerprint_and_checkpoint() {
    let (host, mut host_events, joiner, mut joiner_events) = connected_pair();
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
    let (name, kind, contents) = &host_events.files[0];
    assert_eq!((name.as_str(), *kind), ("nota.txt", CdrKind::Text));
    assert_eq!(contents.as_slice(), b"contenuto del file");
    assert_eq!(
        host_events.fingerprint.expect("host").digest,
        joiner_events.fingerprint.expect("joiner").digest,
        "honest peers must end with the same conversation fingerprint"
    );

    host.abort();
    joiner.abort();
}

#[tokio::test(start_paused = true)]
async fn different_sessions_have_different_fingerprints() {
    let mut digests = Vec::new();
    for _ in 0..2 {
        let (host, mut host_events, joiner, mut joiner_events) = connected_pair();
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

#[tokio::test(start_paused = true)]
async fn the_emergency_wipe_reaches_the_other_person() {
    let (host, mut host_events, joiner, mut joiner_events) = connected_pair();
    host.confirm_sas().expect("host confirm");
    joiner.confirm_sas().expect("joiner confirm");
    host_events.until(|peer| peer.peer_confirmed).await;
    joiner_events.until(|peer| peer.peer_confirmed).await;
    host.panic().expect("panic");
    joiner_events.until(|peer| peer.panicked).await;
}

/// A code with one wrong word: the host refuses and goes on waiting, the
/// other person is told, and nobody ever sees words to compare.
#[tokio::test(start_paused = true)]
async fn a_wrong_code_never_reaches_the_verification_words() {
    let mut room = room_with_keys([0x21; 32], [0x22; 32]);
    let seen = until(&mut room.joiner_rx, |event| {
        matches!(event, SessionEvent::Closed(_))
    })
    .await;
    assert!(!seen
        .iter()
        .any(|event| matches!(event, SessionEvent::Sas(_))));
    let seen = until(&mut room.host_rx, |event| {
        matches!(event, SessionEvent::PeerRejected(_))
    })
    .await;
    assert!(!seen
        .iter()
        .any(|event| matches!(event, SessionEvent::Sas(_))));
    assert!(
        !room.stopped.load(Ordering::Acquire),
        "the code stays valid"
    );
}
