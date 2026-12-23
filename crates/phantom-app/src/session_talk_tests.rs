//! What two people do in a conversation: confirm, write, send files, compare
//! words, panic. Same path as over Tor, from the handshake on, with circuits
//! in memory.

use phantom_crypto::pq_ratchet::CHECKPOINT_WORDS;

use super::paths_tests::{room, room_with_keys, until, Room};
use super::*;

const EVENT_TIMEOUT: Duration = Duration::from_secs(60);

/// One peer's event stream plus the last security values it reported.
struct Peer {
    rx: mpsc::Receiver<SessionEvent>,
    duress: bool,
    peer_confirmed: bool,
    fingerprint: Option<TranscriptFingerprint>,
    turn: Option<Turn>,
    chats: Vec<String>,
    /// Confirmations not given yet, when `reads` is off.
    unread: Vec<Shown>,
    /// Whether the app shows the messages as they arrive.
    reads: bool,
    chat_delivered: Vec<u64>,
    chat_not_sent: Vec<u64>,
    file_delivered: Vec<u64>,
    file_failed: Vec<(u64, FileFailure)>,
    /// Whether received files find room.
    stores: bool,
    silent: bool,
    files: Vec<(String, CdrKind, Arc<SecretVec>)>,
    /// What was said of each file while it was arriving.
    incoming: Vec<(String, u8)>,
    not_received: Vec<NetError>,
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
            turn: None,
            chats: Vec::new(),
            unread: Vec::new(),
            reads: true,
            chat_delivered: Vec::new(),
            chat_not_sent: Vec::new(),
            file_delivered: Vec::new(),
            file_failed: Vec::new(),
            stores: true,
            silent: false,
            files: Vec::new(),
            incoming: Vec::new(),
            not_received: Vec::new(),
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
            SessionEvent::Turn(turn) => self.turn = Some(turn),
            SessionEvent::Chat { text, shown } => {
                self.chats.push(text);
                if self.reads {
                    shown.confirm();
                } else {
                    self.unread.push(shown);
                }
            }
            SessionEvent::ChatDelivered(last) => self.chat_delivered.push(last),
            SessionEvent::ChatNotSent(id) => self.chat_not_sent.push(id),
            SessionEvent::FileDelivered(id) => self.file_delivered.push(id),
            SessionEvent::FileNotDelivered { id, reason } => self.file_failed.push((id, reason)),
            SessionEvent::Silence(now) => self.silent = now,
            SessionEvent::FileIncoming(file) => {
                let percent = file.percent();
                self.incoming.push((file.name, percent));
            }
            SessionEvent::FileNotReceived(error) => self.not_received.push(error),
            SessionEvent::File {
                name,
                kind,
                payload,
                persisted,
                ..
            } => {
                if self.stores {
                    persisted.send(()).expect("persist file");
                    self.files.push((name, kind, payload));
                }
            }
            SessionEvent::PeerPanic => self.panicked = true,
            SessionEvent::Closed(reason) => panic!("session closed: {reason}"),
            _ => {}
        }
    }

    /// Handles the events that are already there.
    async fn drain(&mut self) {
        while !self.rx.is_empty() {
            self.step().await;
        }
    }

    /// Waits at most [`EVENT_TIMEOUT`]: a session at rest still has events.
    async fn until(&mut self, mut done: impl FnMut(&Self) -> bool) {
        let all = async {
            while !done(self) {
                self.step().await;
            }
        };
        tokio::time::timeout(EVENT_TIMEOUT, all)
            .await
            .expect("deadline");
    }
}

fn fingerprint_with(peer: &Peer, i2r: u64, r2i: u64) -> bool {
    peer.fingerprint.is_some_and(|fingerprint| {
        fingerprint.initiator_to_responder == i2r && fingerprint.responder_to_initiator == r2i
    })
}

/// Two people who have compared the words.
async fn verified_pair() -> (SessionHandle, Peer, SessionHandle, Peer) {
    let (host, mut host_events, joiner, mut joiner_events) = connected_pair();
    host.confirm_sas().expect("host confirm");
    joiner.confirm_sas().expect("joiner confirm");
    host_events.until(|peer| peer.peer_confirmed).await;
    joiner_events.until(|peer| peer.peer_confirmed).await;
    (host, host_events, joiner, joiner_events)
}

/// Lets both sessions work without looking at their events.
async fn a_while() {
    tokio::time::sleep(Duration::from_secs(3)).await;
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
async fn both_peers_agree_on_fingerprint_and_words() {
    let (host, mut host_events, joiner, mut joiner_events) = connected_pair();
    host.confirm_sas().expect("host confirm");
    joiner.confirm_sas().expect("joiner confirm");
    host_events.until(|peer| peer.peer_confirmed).await;
    joiner_events.until(|peer| peer.peer_confirmed).await;

    // The words of the first turn are the same on both ends.
    host_events.until(|peer| peer.turn.is_some()).await;
    joiner_events.until(|peer| peer.turn.is_some()).await;
    let first = host_events.turn.take().expect("host words");
    assert_eq!((first.number, first.words.len()), (0, CHECKPOINT_WORDS));
    assert_eq!(Some(first), joiner_events.turn);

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

#[tokio::test(start_paused = true)]
async fn a_message_is_delivered_when_it_is_shown_not_when_it_arrives() {
    let (host, mut host_events, joiner, mut joiner_events) = verified_pair().await;
    joiner_events.reads = false;
    let ids: Vec<u64> = ["uno", "due", "tre"]
        .map(|text| host.send_chat(text).expect("send"))
        .to_vec();
    joiner_events.until(|peer| peer.chats.len() == 3).await;
    a_while().await;
    host_events.drain().await;
    assert!(host_events.chat_delivered.is_empty(), "arrived, not shown");

    // One confirmation is enough for the previous ones too.
    let third = joiner_events.unread.pop().expect("third");
    let second = joiner_events.unread.pop().expect("second");
    second.confirm();
    host_events
        .until(|peer| !peer.chat_delivered.is_empty())
        .await;
    assert_eq!(host_events.chat_delivered, [ids[1]]);
    third.confirm();
    host_events
        .until(|peer| peer.chat_delivered.len() == 2)
        .await;
    assert_eq!(host_events.chat_delivered[1], ids[2]);
    drop(joiner);
}

/// Receipts do not count as messages: the fingerprints stay equal, and the two
/// directions do not disturb each other.
#[tokio::test(start_paused = true)]
async fn both_sides_get_their_ticks_and_the_fingerprints_agree() {
    let (host, mut host_events, joiner, mut joiner_events) = verified_pair().await;
    let (mut from_host, mut from_joiner) = (0, 0);
    for round in 0..40 {
        from_host = host.send_chat(format!("a{round}")).expect("send");
        from_joiner = joiner.send_chat(format!("b{round}")).expect("send");
    }
    let complete =
        |peer: &Peer, last| peer.chats.len() == 40 && peer.chat_delivered.last() == Some(&last);
    tokio::join!(
        host_events.until(|peer| complete(peer, from_host)),
        joiner_events.until(|peer| complete(peer, from_joiner)),
    );
    a_while().await;
    host_events.drain().await;
    joiner_events.drain().await;
    let mine = host_events.fingerprint.expect("fingerprint");
    assert_eq!(mine.initiator_to_responder, 40);
    assert_eq!(Some(mine), joiner_events.fingerprint);
}

#[tokio::test(start_paused = true)]
async fn what_cannot_leave_is_reported() {
    let (host, mut host_events, _joiner, _joiner_events) = connected_pair();
    assert!(host.send_chat("è".repeat(MAX_CHAT_BYTES / 2)).is_ok());
    let too_long = host.send_chat("è".repeat(MAX_CHAT_BYTES / 2 + 1));
    assert!(matches!(too_long, Err(SessionError::TooLong)));

    // Nobody has compared the words yet.
    let chat = host.send_chat("troppo presto").expect("queued");
    let payload = Arc::new(SecretVec::from_slice(b"testo").expect("secret"));
    let file = host
        .send_file("a.txt", CdrKind::Text, payload)
        .expect("queued");
    host_events
        .until(|peer| peer.chat_not_sent.contains(&chat) && !peer.file_failed.is_empty())
        .await;
    assert_eq!(host_events.file_failed, [(file, FileFailure::NotVerified)]);
}

/// The longest message arrives whole.
#[tokio::test(start_paused = true)]
async fn the_longest_message_arrives_whole() {
    let (host, mut host_events, _joiner, mut joiner_events) = verified_pair().await;
    let text = format!("{}.", "è".repeat(MAX_CHAT_BYTES / 2));
    assert_eq!(text.len(), MAX_CHAT_BYTES);
    let id = host.send_chat(text.clone()).expect("send");
    joiner_events.until(|peer| !peer.chats.is_empty()).await;
    assert_eq!(joiner_events.chats, [text]);
    host_events.until(|peer| peer.chat_delivered == [id]).await;
}

/// While a file travels, in both directions what is written arrives, is shown
/// and is confirmed at once.
#[tokio::test(start_paused = true)]
async fn talking_goes_on_while_a_file_travels() {
    let (host, mut host_events, joiner, mut joiner_events) = verified_pair().await;
    host.set_gear(MetronomeGear::Stealth).expect("gear");
    a_while().await;
    // Ten seconds at this speed, four cells each.
    let text = "riga\n".repeat(40 * MAX_CHAT_BYTES / 5);
    let payload = Arc::new(SecretVec::from_slice(text.as_bytes()).expect("secret"));
    let file = host
        .send_file("lungo.txt", CdrKind::Text, payload)
        .expect("file");
    a_while().await;
    // More than the cells that a transfer puts aside.
    let mut from_joiner = 0;
    for index in 0..80 {
        from_joiner = joiner.send_chat(format!("{index}")).expect("chat");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let from_host = host.send_chat("durante").expect("chat");
    let written = tokio::time::Instant::now();
    tokio::join!(
        host_events.until(|peer| peer.chats.len() == 80 && peer.chat_delivered == [from_host]),
        joiner_events
            .until(|peer| peer.chats == ["durante"]
                && peer.chat_delivered.last() == Some(&from_joiner)),
    );
    assert!(
        written.elapsed() < Duration::from_secs(2),
        "{:?}",
        written.elapsed()
    );
    assert!(joiner_events.files.is_empty(), "the file still travels");
    assert!(host_events.file_delivered.is_empty());

    tokio::join!(
        host_events.until(|peer| fingerprint_with(peer, 2, 80)),
        joiner_events.until(|peer| fingerprint_with(peer, 2, 80)),
    );
    assert_eq!(host_events.file_delivered, [file]);
    assert_eq!(joiner_events.files[0].2.as_slice(), text.as_bytes());
    // Who receives has seen it arrive, without a word more than needed.
    let steps: Vec<u8> = joiner_events.incoming.iter().map(|step| step.1).collect();
    assert_eq!((steps.first(), steps.last()), (Some(&0), Some(&100)));
    assert!(steps.is_sorted_by(|before, after| before < after));
    assert!(steps.len() > 10, "{steps:?}");
    assert!(joiner_events.incoming.iter().all(|s| s.0 == "lungo.txt"));
    assert!(
        host_events.incoming.is_empty(),
        "nothing arrives to who sends"
    );
    assert_eq!(host_events.fingerprint, joiner_events.fingerprint);
}

#[tokio::test(start_paused = true)]
async fn a_file_that_is_not_kept_is_not_delivered() {
    let (host, mut host_events, _joiner, mut joiner_events) = verified_pair().await;
    let send = |name: &str, kind, bytes: &[u8]| {
        let payload = Arc::new(SecretVec::from_slice(bytes).expect("secret"));
        host.send_file(name, kind, payload).expect("queued")
    };
    // No room for it.
    joiner_events.stores = false;
    let full = send("a.txt", CdrKind::Text, b"testo");
    // Not a picture.
    let fake = send("b.png", CdrKind::Png, b"testo");
    let started = tokio::time::Instant::now();
    tokio::select! {
        () = host_events.until(|peer| peer.file_failed.len() == 2) => {}
        () = joiner_events.until(|_| false) => {}
    }
    let refused = FileFailure::Refused;
    assert_eq!(host_events.file_failed, [(full, refused), (fake, refused)]);
    assert!(started.elapsed() < Duration::from_secs(10), "said at once");
    // Of the first one the app itself knows that there is no room.
    assert!(matches!(
        joiner_events.not_received[..],
        [NetError::CdrRejected]
    ));

    joiner_events.stores = true;
    let kept = send("c.txt", CdrKind::Text, b"testo");
    tokio::select! {
        () = host_events.until(|peer| !peer.file_delivered.is_empty()) => {}
        () = joiner_events.until(|_| false) => {}
    }
    assert_eq!(host_events.file_delivered, [kept]);
    assert_eq!(host_events.file_failed.len(), 2);
}

/// Whoever is receiving a file sends one back, and does not wait for the first
/// to end: both arrive, and nobody is told otherwise.
#[tokio::test(start_paused = true)]
async fn a_file_sent_back_at_once_does_not_undo_the_first() {
    for gear in [MetronomeGear::Stealth, MetronomeGear::Balanced] {
        let (host, mut host_events, joiner, mut joiner_events) = verified_pair().await;
        for session in [&host, &joiner] {
            session.set_gear(gear).expect("gear");
        }
        a_while().await;
        let send = |session: &SessionHandle, name: &str, text: &str| {
            let payload = SecretVec::from_slice(text.as_bytes()).expect("secret");
            session
                .send_file(name, CdrKind::Text, Arc::new(payload))
                .expect("queued")
        };
        let first = send(&host, "domanda.txt", &"riga\n".repeat(8_000));
        tokio::time::sleep(Duration::from_secs(1)).await;
        let second = send(&joiner, "risposta.txt", "eccola");
        tokio::join!(
            host_events.until(|peer| peer.files.len() == 1 && fingerprint_with(peer, 1, 1)),
            joiner_events.until(|peer| peer.files.len() == 1 && fingerprint_with(peer, 1, 1)),
        );
        assert_eq!(host_events.file_delivered, [first]);
        assert_eq!(joiner_events.file_delivered, [second]);
        assert_eq!(host_events.file_failed, []);
        assert_eq!(joiner_events.file_failed, []);
        assert_eq!(host_events.fingerprint, joiner_events.fingerprint);
    }
}

/// Somebody makes one message out of three disappear.
#[tokio::test(start_paused = true)]
async fn a_missing_message_raises_an_alarm() {
    let gate = SasGate::default();
    gate.confirm_local();
    gate.confirm_peer();
    let (event_tx, mut events) = mpsc::channel(16);
    let (mut inbox, shown) = Inbox::new();
    let mut seen = Vec::new();
    for number in [1, 3, 4] {
        let cell = RatchetCell::new(CELL_CHAT_MSG, number, b"testo".to_vec()).expect("cell");
        handle_message(&cell, &event_tx, &gate, &mut inbox).await;
        while let Ok(event) = events.try_recv() {
            seen.push(match event {
                SessionEvent::Chat { shown, .. } => {
                    shown.confirm();
                    "chat"
                }
                SessionEvent::SecurityAlert(_) => "alarm",
                _ => "other",
            });
        }
    }
    assert_eq!(seen, ["chat", "alarm", "chat", "chat"]);
    assert_eq!(*shown.borrow(), 1);
}
