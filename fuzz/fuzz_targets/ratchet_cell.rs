//! Ratchet plaintext cell parser: never panics, and every accepted cell
//! re-encodes to an equivalent cell.
#![no_main]
use libfuzzer_sys::fuzz_target;
use phantom_crypto::pq_ratchet::{RatchetCell, CELL_CIPHERTEXT_LEN};

fuzz_target!(|data: &[u8]| {
    let mut body = [0u8; CELL_CIPHERTEXT_LEN];
    let len = data.len().min(CELL_CIPHERTEXT_LEN);
    body[..len].copy_from_slice(&data[..len]);
    for input in [data, &body[..]] {
        if let Ok(cell) = RatchetCell::decode_plaintext(input) {
            let encoded = cell.encode_plaintext().expect("accepted cell re-encodes");
            let again = RatchetCell::decode_plaintext(&encoded).expect("round trip");
            assert_eq!(again, cell);
        }
    }
});
