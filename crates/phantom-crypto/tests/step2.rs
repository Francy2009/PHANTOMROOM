//! Step 2 acceptance tests: full rendezvous/handshake simulation, MITM
//! rejection and the continuous post-quantum ratchet.

use std::collections::HashSet;

use phantom_crypto::handshake::{
    handshake_initiator_finish, handshake_initiator_start, handshake_responder_finish,
    handshake_responder_respond, pake_finish, pake_start_a, pake_start_b, HandshakeError,
};
use phantom_crypto::pq_ratchet::{
    PqDoubleRatchet, RatchetCell, RatchetError, CELL_CHAT_MSG, CELL_RATCHET_KEM_INIT,
    CELL_RATCHET_KEM_RESP, CELL_WIRE_LEN,
};
use phantom_crypto::shamir::{self, ShamirError};
use phantom_crypto::RoomCode;

const HOST_ID: &[u8] = b"phantomroom-host";
const JOINER_ID: &[u8] = b"phantomroom-joiner";

fn pake_pair(
    code_a: &RoomCode,
    code_b: &RoomCode,
) -> (zeroize::Zeroizing<[u8; 32]>, zeroize::Zeroizing<[u8; 32]>) {
    let pake_a = code_a.pake_secret();
    let pake_b = code_b.pake_secret();
    let (state_a, message_a) = pake_start_a(&pake_a, HOST_ID, JOINER_ID);
    let (state_b, message_b) = pake_start_b(&pake_b, HOST_ID, JOINER_ID);
    let key_a = pake_finish(state_a, &message_b).expect("SPAKE2 A");
    let key_b = pake_finish(state_b, &message_a).expect("SPAKE2 B");
    (key_a, key_b)
}

#[test]
fn full_host_joiner_simulation() {
    let code = RoomCode::generate();
    let parsed = RoomCode::parse(&code.to_string()).expect("parse generated code");
    assert_eq!(parsed, code);
    assert!((1..=9999).contains(&code.slot()));
    assert_eq!(code.slot_tag().len(), 32);

    let (key_a, key_b) = pake_pair(&code, &code);
    assert_eq!(&*key_a, &*key_b, "SPAKE2 keys must match");

    // Descriptor split into three shares, one intentionally corrupted.
    let descriptor = b"phantomroomtestroomtestroomtestroomtestroom.onion";
    let shares = shamir::split(descriptor, &key_a).expect("shamir split");
    assert_eq!(shares.len(), 3);

    let mut corrupted = shares.clone();
    corrupted[1][3] ^= 0x01;

    let recovered = shamir::recover(&corrupted, &key_b).expect("two good shares survive");
    assert_eq!(recovered.as_slice(), descriptor);

    let two_good = vec![shares[0].clone(), shares[2].clone()];
    assert_eq!(
        shamir::recover(&two_good, &key_b)
            .expect("two shares are enough")
            .as_slice(),
        descriptor
    );

    assert!(matches!(
        shamir::recover(&[shares[0].clone()], &key_b),
        Err(ShamirError::NotEnoughShares { need: 2, got: 1 })
    ));
    assert!(matches!(
        shamir::recover(&[shares[0].clone(), corrupted[1].clone()], &key_b),
        Err(ShamirError::AuthenticationFailed)
    ));

    // Hybrid PQ handshake.
    let (initiator, init) = handshake_initiator_start(&key_a);
    let (responder, response) =
        handshake_responder_respond(&key_b, &init).expect("responder handshake");
    let (secrets_a, reveal) =
        handshake_initiator_finish(initiator, &response).expect("initiator handshake");
    let secrets_b = handshake_responder_finish(responder, &reveal).expect("open commitment");

    assert_eq!(&*secrets_a.root_key, &*secrets_b.root_key);
    assert!(secrets_a.sas.ct_eq(&secrets_b.sas));
    assert_eq!(secrets_a.sas.emoji(), secrets_b.sas.emoji());
    assert_eq!(secrets_a.sas.digits_string(), secrets_b.sas.digits_string());
    assert_eq!(
        secrets_a.tor_client_auth.public,
        secrets_b.tor_client_auth.public
    );

    let emoji = secrets_a.sas.emoji();
    let unique: HashSet<&str> = emoji.iter().copied().collect();
    assert_eq!(unique.len(), 6, "SAS emoji must be distinct");
    assert_eq!(secrets_a.sas.digits_string().len(), 6);
}

#[test]
fn mitm_with_different_pake_secret_fails_closed() {
    let code_a = RoomCode::generate();
    let code_b = RoomCode::generate();
    assert_ne!(code_a.slot_tag(), code_b.slot_tag());

    let (key_a, key_b) = pake_pair(&code_a, &code_b);
    assert_ne!(
        &*key_a, &*key_b,
        "different codes must yield different keys"
    );

    // The responder with a different PAKE secret rejects the init MAC.
    let (initiator, init) = handshake_initiator_start(&key_a);
    assert!(matches!(
        handshake_responder_respond(&key_b, &init),
        Err(HandshakeError::MacMismatch)
    ));
    drop(initiator);

    // SPAKE2 itself rejects a malformed peer message without panicking.
    let pake = code_a.pake_secret();
    let (state, _) = pake_start_a(&pake, HOST_ID, JOINER_ID);
    assert!(matches!(
        pake_finish(state, b"not-a-spake2-message"),
        Err(HandshakeError::PakeFailed)
    ));

    // An initiator holding a different key rejects a valid response from the
    // other session.
    let (_, init_a) = handshake_initiator_start(&key_a);
    let (_, response_a) = handshake_responder_respond(&key_a, &init_a).expect("valid session A");
    let (initiator_b, _) = handshake_initiator_start(&key_b);
    assert!(matches!(
        handshake_initiator_finish(initiator_b, &response_a),
        Err(HandshakeError::MacMismatch)
    ));

    // SAS from two independent valid sessions differs under constant-time
    // comparison and never panics.
    let (initiator_a, init_a2) = handshake_initiator_start(&key_a);
    let (_, response_a2) = handshake_responder_respond(&key_a, &init_a2).expect("valid session A2");
    let (secrets_a, _) = handshake_initiator_finish(initiator_a, &response_a2).expect("finish A2");

    let (initiator_b2, init_b2) = handshake_initiator_start(&key_b);
    let (_, response_b2) = handshake_responder_respond(&key_b, &init_b2).expect("valid session B2");
    let (secrets_b, _) = handshake_initiator_finish(initiator_b2, &response_b2).expect("finish B2");

    assert!(!secrets_a.sas.ct_eq(&secrets_b.sas));
}

#[test]
fn continuous_pq_ratchet_1000_cells_with_three_rekeys() {
    let root_key = [0x42u8; 32];
    let mut host = PqDoubleRatchet::new_initiator(root_key);
    let mut joiner = PqDoubleRatchet::new_responder(root_key);

    let mut host_cells = 0usize;
    let mut joiner_cells = 0usize;

    for index in 0..1000u32 {
        let payload = format!("host-cell-{index}").into_bytes();
        let cell = RatchetCell::new(CELL_CHAT_MSG, 1, payload.clone()).expect("cell");
        let wires = host.encrypt(&cell).expect("host encrypt");

        let mut responses = Vec::new();
        for wire in wires {
            assert_eq!(wire.len(), CELL_WIRE_LEN);
            let outcome = joiner.decrypt(&wire).expect("joiner decrypt");
            if outcome.cell.cell_type == CELL_RATCHET_KEM_INIT {
                assert_eq!(outcome.cell.payload.len(), 1216);
            }
            if outcome.cell.cell_type == CELL_CHAT_MSG {
                assert_eq!(outcome.cell.payload, payload);
                host_cells += 1;
            }
            responses.extend(outcome.outgoing);
        }

        for response in responses {
            assert_eq!(response.len(), CELL_WIRE_LEN);
            assert!(joiner.control_sent(&response));
            let outcome = host.decrypt(&response).expect("host decrypt response");
            assert_eq!(outcome.cell.cell_type, CELL_RATCHET_KEM_RESP);
            assert_eq!(outcome.cell.payload.len(), 1120);
            assert!(outcome.outgoing.is_empty());
        }

        let reverse_payload = format!("joiner-cell-{index}").into_bytes();
        let reverse_cell =
            RatchetCell::new(CELL_CHAT_MSG, 2, reverse_payload.clone()).expect("reverse cell");
        let reverse_wires = joiner.encrypt(&reverse_cell).expect("joiner encrypt");
        assert_eq!(reverse_wires.len(), 1);
        let outcome = host
            .decrypt(&reverse_wires[0])
            .expect("host decrypt reverse");
        assert_eq!(outcome.cell.payload, reverse_payload);
        assert!(outcome.outgoing.is_empty());
        joiner_cells += 1;
    }

    assert_eq!(host_cells, 1000);
    assert_eq!(joiner_cells, 1000);
    assert_eq!(host.generation(), joiner.generation());
    assert!(
        host.generation() >= 3,
        "expected at least 3 re-key cycles, got {}",
        host.generation()
    );

    // One-bit tampering is rejected and does not advance the receive chain.
    let cell = RatchetCell::new(CELL_CHAT_MSG, 9, b"tamper".to_vec()).expect("cell");
    let wires = host.encrypt(&cell).expect("encrypt");
    assert_eq!(wires.len(), 1);
    let original = wires[0].clone();
    let mut tampered = original.clone();
    tampered[100] ^= 0x01;
    assert!(matches!(
        joiner.decrypt(&tampered),
        Err(RatchetError::AuthenticationFailed)
    ));
    let outcome = joiner.decrypt(&original).expect("original still valid");
    assert_eq!(outcome.cell.payload, b"tamper");

    assert!(matches!(
        joiner.decrypt(&original[..CELL_WIRE_LEN - 1]),
        Err(RatchetError::InvalidCellLength { .. })
    ));
}
