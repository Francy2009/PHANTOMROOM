//! What is left in the memory of the process while two people talk.

use zeroize::Zeroize;

use super::*;
use crate::memory_search::{copies, Wanted};

/// Events of one person, read until `wanted` accepts one.
async fn event(
    rx: &mut mpsc::Receiver<SessionEvent>,
    mut wanted: impl FnMut(&SessionEvent) -> bool,
) -> SessionEvent {
    let all = async {
        loop {
            let event = rx.recv().await.expect("the session goes on");
            if wanted(&event) {
                return event;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(30), all)
        .await
        .expect("no event")
}

fn person(
    stream: tokio::io::DuplexStream,
    secrets: HandshakeSecrets,
    role: TunnelRole,
) -> (SessionHandle, mpsc::Receiver<SessionEvent>) {
    let (event_tx, event_rx) = mpsc::channel(256);
    let (command_tx, control_tx, panic_tx, mut channels) = session_channels();
    let task = tokio::spawn(async move {
        let link = Link::single(stream);
        let gear = MetronomeGear::Burst;
        let _ = run_authenticated(link, secrets, gear, role, &event_tx, &mut channels).await;
    });
    let handle = SessionHandle {
        command_tx,
        control_tx,
        panic_tx,
        next_id: Arc::default(),
        tasks: Arc::new(SessionTasks {
            handles: vec![task],
        }),
    };
    (handle, event_rx)
}

/// Whoever copies the memory of a computer during a conversation, or finds
/// what is left of it, must not read what was said before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keys_and_messages_do_not_stay_in_memory() {
    let k_pake = Key::random();
    let (mut near, mut far) = tokio::io::duplex(1 << 16);
    let (host, joiner) = tokio::join!(
        authenticate(&mut near, &k_pake, TunnelRole::Initiator),
        authenticate(&mut far, &k_pake, TunnelRole::Responder),
    );
    let (host, joiner) = (host.expect("host"), joiner.expect("joiner"));
    let mut wanted = vec![
        Wanted::new("the key of the code", &k_pake[..]),
        Wanted::new("the first key", &host.root_key[..]),
    ];
    drop(k_pake);
    let mut people = [
        person(near, host, TunnelRole::Initiator),
        person(far, joiner, TunnelRole::Responder),
    ];
    for (person, _) in &people {
        person.confirm_sas().expect("confirm");
    }
    for (_, rx) in &mut people {
        event(rx, |event| matches!(event, SessionEvent::PeerSasConfirmed)).await;
    }

    for what in ["the message of the host", "the message of the joiner"] {
        let [(from, from_rx), (_, to_rx)] = &mut people;
        let line = Zeroizing::new(format!("ci vediamo {:032x}", rand::random::<u128>()));
        wanted.push(Wanted::new(what, line.as_bytes()));
        from.send_chat(line.as_str()).expect("send");
        let received = event(to_rx, |event| matches!(event, SessionEvent::Chat { .. })).await;
        let SessionEvent::Chat { mut text, shown } = received else {
            unreachable!();
        };
        assert_eq!(text, *line);
        text.zeroize();
        shown.confirm();
        // Before the answer: `event` drops everything that it does not look for.
        event(from_rx, |event| {
            matches!(event, SessionEvent::ChatDelivered(_))
        })
        .await;
        people.reverse();
    }
    let found = copies(&wanted);
    assert!(found.iter().all(|(_, copies)| *copies == 0), "{found:?}");
}
