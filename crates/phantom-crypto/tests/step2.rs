//! Step 2 acceptance tests: full handshake simulation, MITM rejection and the
//! continuous post-quantum ratchet.

use std::collections::HashSet;

use phantom_crypto::handshake::{
    handshake_initiator_finish, handshake_initiator_start, handshake_responder_finish,
    handshake_responder_respond, HandshakeError,
};
use phantom_crypto::pq_ratchet::{
    PqDoubleRatchet, RatchetCell, RatchetError, CELL_CHAT_MSG, CELL_RATCHET_KEM_INIT,
    CELL_RATCHET_KEM_RESP, CELL_WIRE_LEN,
};
use phantom_crypto::RoomCode;

#[test]
fn full_host_joiner_simulation() {
    let code = RoomCode::generate();
    let parsed = RoomCode::parse(&code.to_string()).expect("parse generated code");
    assert_eq!(parsed, code);
    assert!((1..=9999).contains(&code.slot()));

    let key_a = code.stretch().expect("stretch").pake_secret();
    let key_b = parsed.stretch().expect("stretch").pake_secret();
    assert_eq!(&*key_a, &*key_b, "the same code gives the same key");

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
    let key_a = code_a.stretch().expect("stretch").pake_secret();
    let key_b = code_b.stretch().expect("stretch").pake_secret();
    assert_ne!(
        &*key_a, &*key_b,
        "different codes must yield different keys"
    );

    // A responder with a different key rejects the init MAC.
    let (initiator, init) = handshake_initiator_start(&key_a);
    assert!(matches!(
        handshake_responder_respond(&key_b, &init),
        Err(HandshakeError::MacMismatch)
    ));
    drop(initiator);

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
    let mut host = PqDoubleRatchet::new_initiator(&root_key);
    let mut joiner = PqDoubleRatchet::new_responder(&root_key);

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
