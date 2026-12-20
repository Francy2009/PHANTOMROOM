//! Arbitrary wire bytes against a live ratchet: forged cells are rejected,
//! nothing panics, and a genuine cell is still accepted afterwards.
#![no_main]
use libfuzzer_sys::fuzz_target;
use phantom_crypto::pq_ratchet::{
    PqDoubleRatchet, RatchetCell, RatchetError, CELL_CHAT_MSG, CELL_WIRE_LEN,
};

fuzz_target!(|data: &[u8]| {
    let root = [0x5au8; 32];
    let mut host = PqDoubleRatchet::new_initiator(root);
    let mut joiner = PqDoubleRatchet::new_responder(root);
    let genuine = host
        .encrypt(&RatchetCell::new(CELL_CHAT_MSG, 1, b"genuine".to_vec()).expect("cell"))
        .expect("encrypt")
        .remove(0);

    let mut wire = vec![0u8; CELL_WIRE_LEN];
    let len = data.len().min(CELL_WIRE_LEN);
    wire[..len].copy_from_slice(&data[..len]);
    for forged in [data, &wire[..]] {
        if forged == genuine.as_slice() {
            return;
        }
        match joiner.decrypt(forged) {
            Err(RatchetError::AuthenticationFailed | RatchetError::InvalidCellLength { .. }) => {}
            other => panic!("forged cell not rejected: {other:?}"),
        }
    }
    let ok = joiner
        .decrypt(&genuine)
        .expect("genuine cell after forgeries");
    assert_eq!(ok.cell.payload, b"genuine");
});
