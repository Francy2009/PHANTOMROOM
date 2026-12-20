//! Shamir share recovery from untrusted mailbox replies: never panics and
//! never "recovers" a descriptor from forged shares.
#![no_main]
use libfuzzer_sys::fuzz_target;
use phantom_crypto::shamir;

fuzz_target!(|data: &[u8]| {
    let shares: Vec<Vec<u8>> = data
        .split(|&b| b == 0xff)
        .take(3)
        .map(<[u8]>::to_vec)
        .collect();
    let key = [0x42u8; 32];
    assert!(
        shamir::recover(&shares, &key).is_err(),
        "forged shares were accepted"
    );

    // Two genuine shares plus the fuzzed bytes as a third (Byzantine) one.
    let genuine = shamir::split(b"example.onion", &key).expect("split");
    let mixed = vec![genuine[0].clone(), data.to_vec(), genuine[2].clone()];
    let recovered = shamir::recover(&mixed, &key).expect("two good shares suffice");
    assert_eq!(&recovered[..], b"example.onion");
});
