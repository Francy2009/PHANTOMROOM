//! Property-based tests of the continuous PQ double ratchet.
//!
//! Each property runs hundreds of randomly generated conversations through
//! the public API only: payloads, directions, interleavings, re-keys,
//! bounded reordering, deletions, bit flips and replays.

use std::collections::VecDeque;

use phantom_crypto::pq_ratchet::{
    PqDoubleRatchet, RatchetCell, RatchetError, CELL_CHAT_MSG, CELL_DATA_LEN,
    CELL_RATCHET_KEM_INIT, CELL_RATCHET_KEM_RESP, CELL_WIRE_LEN, REKEY_INTERVAL_CELLS,
    REORDER_GRACE_CELLS,
};
use proptest::prelude::*;

/// One data message: payload and stream id.
#[derive(Debug, Clone)]
struct Message {
    stream_id: u32,
    payload: Vec<u8>,
}

fn message() -> impl Strategy<Value = Message> {
    (
        any::<u32>(),
        prop::collection::vec(any::<u8>(), 0..=64),
        // Occasionally a completely full cell.
        prop::bool::weighted(0.05),
    )
        .prop_map(|(stream_id, payload, full)| Message {
            stream_id,
            payload: if full {
                vec![0xA5; CELL_DATA_LEN]
            } else {
                payload
            },
        })
}

fn is_control(cell_type: u8) -> bool {
    cell_type == CELL_RATCHET_KEM_INIT || cell_type == CELL_RATCHET_KEM_RESP
}

fn pair(root: [u8; 32]) -> (PqDoubleRatchet, PqDoubleRatchet) {
    (
        PqDoubleRatchet::new_initiator(root),
        PqDoubleRatchet::new_responder(root),
    )
}

fn encrypt_one(side: &mut PqDoubleRatchet, message: &Message) -> Vec<Vec<u8>> {
    let cell =
        RatchetCell::new(CELL_CHAT_MSG, message.stream_id, message.payload.clone()).expect("cell");
    side.encrypt(&cell).expect("encrypt")
}

/// Receives one wire cell the way the session does: data is returned, re-key
/// responses are queued for the peer and committed after "sending".
fn receive(
    side: &mut PqDoubleRatchet,
    wire: &[u8],
    to_peer: &mut VecDeque<Vec<u8>>,
) -> Result<Option<Message>, RatchetError> {
    let outcome = side.decrypt(wire)?;
    for control in outcome.outgoing {
        to_peer.push_back(control.clone());
        assert!(side.control_sent(&control), "response must commit");
    }
    if is_control(outcome.cell.cell_type) {
        return Ok(None);
    }
    Ok(Some(Message {
        stream_id: outcome.cell.stream_id,
        payload: outcome.cell.payload,
    }))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, ..ProptestConfig::default() })]

    /// Two people talk in both directions with arbitrary interleaving, long
    /// enough to cross several re-keys: every message arrives exactly once,
    /// in order, unchanged, and both sides advance their generation.
    ///
    /// Fewer cases than the other properties: every case runs several
    /// ML-KEM re-keys, which is slow in unoptimised test builds.
    #[test]
    fn bidirectional_conversation_survives_rekeys(
        root in any::<[u8; 32]>(),
        script in prop::collection::vec((any::<bool>(), message(), 0u8..4), 600..900),
    ) {
        let (mut host, mut joiner) = pair(root);
        let mut to_joiner: VecDeque<Vec<u8>> = VecDeque::new();
        let mut to_host: VecDeque<Vec<u8>> = VecDeque::new();
        let mut expected_at_joiner = VecDeque::new();
        let mut expected_at_host = VecDeque::new();

        for (from_host, msg, deliver) in &script {
            if *from_host {
                to_joiner.extend(encrypt_one(&mut host, msg));
                expected_at_joiner.push_back(msg.clone());
            } else {
                to_host.extend(encrypt_one(&mut joiner, msg));
                expected_at_host.push_back(msg.clone());
            }
            // Deliver a random number of queued cells in each direction.
            for _ in 0..*deliver {
                if let Some(wire) = to_joiner.pop_front() {
                    if let Some(got) = receive(&mut joiner, &wire, &mut to_host).expect("joiner") {
                        let want = expected_at_joiner.pop_front().expect("expected");
                        prop_assert_eq!(got.payload, want.payload);
                        prop_assert_eq!(got.stream_id, want.stream_id);
                    }
                }
                if let Some(wire) = to_host.pop_front() {
                    if let Some(got) = receive(&mut host, &wire, &mut to_joiner).expect("host") {
                        let want = expected_at_host.pop_front().expect("expected");
                        prop_assert_eq!(got.payload, want.payload);
                        prop_assert_eq!(got.stream_id, want.stream_id);
                    }
                }
            }
        }
        // Drain both directions.
        while !to_joiner.is_empty() || !to_host.is_empty() {
            if let Some(wire) = to_joiner.pop_front() {
                if let Some(got) = receive(&mut joiner, &wire, &mut to_host).expect("joiner") {
                    prop_assert_eq!(got.payload, expected_at_joiner.pop_front().expect("e").payload);
                }
            }
            if let Some(wire) = to_host.pop_front() {
                if let Some(got) = receive(&mut host, &wire, &mut to_joiner).expect("host") {
                    prop_assert_eq!(got.payload, expected_at_host.pop_front().expect("e").payload);
                }
            }
        }
        prop_assert!(expected_at_joiner.is_empty() && expected_at_host.is_empty());
        let host_sent = script.iter().filter(|(from_host, _, _)| *from_host).count() as u64;
        if host_sent > 2 * REKEY_INTERVAL_CELLS {
            prop_assert!(host.generation() >= 1, "no re-key happened");
            prop_assert_eq!(host.generation(), joiner.generation());
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// The scheduler may swap neighbouring cells. Any such reordering
    /// delivers every message exactly once and never looks like an attack.
    #[test]
    fn neighbour_swaps_lose_nothing(
        root in any::<[u8; 32]>(),
        messages in prop::collection::vec(message(), 2..120),
        swaps in prop::collection::vec(any::<bool>(), 120),
    ) {
        let (mut host, mut joiner) = pair(root);
        let mut wires: Vec<Vec<u8>> = messages
            .iter()
            .flat_map(|msg| encrypt_one(&mut host, msg))
            .collect();
        let mut index = 0;
        while index + 1 < wires.len() {
            if swaps[index % swaps.len()] {
                wires.swap(index, index + 1);
                index += 2;
            } else {
                index += 1;
            }
        }
        let mut sink = VecDeque::new();
        let mut received: Vec<Vec<u8>> = wires
            .iter()
            .filter_map(|wire| receive(&mut joiner, wire, &mut sink).expect("decrypt"))
            .map(|msg| msg.payload)
            .collect();
        let mut sent: Vec<Vec<u8>> = messages.into_iter().map(|msg| msg.payload).collect();
        received.sort();
        sent.sort();
        prop_assert_eq!(received, sent);
    }

    /// An attacker deletes one cell from the middle of the stream: the
    /// receiver notices within the reorder grace, and the failure is sticky.
    #[test]
    fn a_deleted_cell_is_always_detected(
        root in any::<[u8; 32]>(),
        deleted in 0usize..40,
    ) {
        let total = deleted + 2 + REORDER_GRACE_CELLS as usize + 2;
        let (mut host, mut joiner) = pair(root);
        let msg = Message { stream_id: 1, payload: b"x".to_vec() };
        let wires: Vec<Vec<u8>> = (0..total).flat_map(|_| encrypt_one(&mut host, &msg)).collect();
        let mut sink = VecDeque::new();
        let mut detected_after = None;
        for (position, wire) in wires.iter().enumerate() {
            if position == deleted {
                continue;
            }
            match receive(&mut joiner, wire, &mut sink) {
                Ok(_) => {}
                Err(RatchetError::CellLossDetected) => {
                    detected_after = Some(position - deleted);
                    break;
                }
                Err(other) => prop_assert!(false, "unexpected error {:?}", other),
            }
        }
        let distance = detected_after.expect("deletion went unnoticed");
        prop_assert!(distance <= REORDER_GRACE_CELLS as usize + 1, "detected too late: {}", distance);
        let last = wires.last().expect("wire");
        prop_assert_eq!(joiner.decrypt(last).map(|_| ()), Err(RatchetError::CellLossDetected));
    }

    /// Flipping any bit of a cell makes it unauthenticated, does not disturb
    /// the receiver, and the genuine cell is still accepted afterwards.
    #[test]
    fn any_bit_flip_is_rejected_without_side_effects(
        root in any::<[u8; 32]>(),
        msg in message(),
        bit in 0usize..(CELL_WIRE_LEN * 8),
    ) {
        let (mut host, mut joiner) = pair(root);
        let wire = encrypt_one(&mut host, &msg).remove(0);
        let mut tampered = wire.clone();
        tampered[bit / 8] ^= 1 << (bit % 8);
        prop_assert_eq!(joiner.decrypt(&tampered).map(|_| ()), Err(RatchetError::AuthenticationFailed));
        let mut sink = VecDeque::new();
        let got = receive(&mut joiner, &wire, &mut sink).expect("genuine").expect("data");
        prop_assert_eq!(got.payload, msg.payload);
    }

    /// Replaying an already delivered cell is refused (not fatal) and the
    /// conversation continues normally.
    #[test]
    fn replays_are_refused_and_harmless(
        root in any::<[u8; 32]>(),
        messages in prop::collection::vec(message(), 2..20),
        replay in any::<prop::sample::Index>(),
    ) {
        let (mut host, mut joiner) = pair(root);
        let wires: Vec<Vec<u8>> = messages.iter().flat_map(|m| encrypt_one(&mut host, m)).collect();
        let replayed = replay.index(wires.len() - 1);
        let mut sink = VecDeque::new();
        for (position, wire) in wires.iter().enumerate() {
            receive(&mut joiner, wire, &mut sink).expect("in order");
            if position == replayed {
                let again = joiner.decrypt(&wires[replayed]).map(|_| ());
                prop_assert_eq!(again, Err(RatchetError::AuthenticationFailed));
            }
        }
    }

    /// Cells from another session (different handshake root) never decrypt.
    #[test]
    fn cells_from_another_session_never_decrypt(
        root in any::<[u8; 32]>(),
        other in any::<[u8; 32]>(),
        msg in message(),
    ) {
        prop_assume!(root != other);
        let (mut host, _) = pair(root);
        let (_, mut stranger) = pair(other);
        let wire = encrypt_one(&mut host, &msg).remove(0);
        prop_assert_eq!(stranger.decrypt(&wire).map(|_| ()), Err(RatchetError::AuthenticationFailed));
    }
}
