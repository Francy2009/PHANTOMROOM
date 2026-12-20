//! Tunnel cell parser (phantom-net): never panics, accepted cells round-trip.
#![no_main]
use libfuzzer_sys::fuzz_target;
use phantom_crypto::pq_ratchet::CELL_CIPHERTEXT_LEN;
use phantom_net::cell::Cell;

fuzz_target!(|data: &[u8]| {
    let mut body = [0u8; CELL_CIPHERTEXT_LEN];
    let len = data.len().min(CELL_CIPHERTEXT_LEN);
    body[..len].copy_from_slice(&data[..len]);
    for input in [data, &body[..]] {
        if let Ok(cell) = Cell::decode_plaintext(input) {
            let encoded = cell.encode_plaintext().expect("accepted cell re-encodes");
            let again = Cell::decode_plaintext(&encoded).expect("round trip");
            assert_eq!(again.encode_plaintext().expect("encode"), encoded);
        }
    }
});
