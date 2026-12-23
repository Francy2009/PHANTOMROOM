//! Internal X25519 + ML-KEM-768 hybrid helpers.

use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::key::Key;

/// Boxed for the same reason as [`Key`].
pub(crate) type MlKemSecret = Box<DecapsulationKey<MlKem768>>;

pub(crate) fn generate_keypair() -> (MlKemSecret, Vec<u8>) {
    let (dk, ek) = MlKem768::generate_keypair();
    (Box::new(dk), ek.to_bytes().as_slice().to_vec())
}

pub(crate) fn parse_encapsulation_key(bytes: &[u8]) -> Option<EncapsulationKey<MlKem768>> {
    let key = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(bytes).ok()?;
    EncapsulationKey::<MlKem768>::new(&key).ok()
}

pub(crate) fn encapsulate(ek: &EncapsulationKey<MlKem768>) -> (Vec<u8>, Key) {
    let (ct, mut shared) = ek.encapsulate();
    let key = Key::new(shared.as_ref());
    shared.as_mut_slice().zeroize();
    (ct.as_slice().to_vec(), key)
}

pub(crate) fn decapsulate(dk: &DecapsulationKey<MlKem768>, ct: &[u8]) -> Option<Key> {
    let mut shared = dk.decapsulate_slice(ct).ok()?;
    let key = Key::new(shared.as_ref());
    shared.as_mut_slice().zeroize();
    Some(key)
}

/// A new secret and its public key.
pub(crate) fn x25519_keypair() -> (Key, [u8; 32]) {
    let secret = Key::random();
    let public = x25519_public(&secret);
    (secret, public)
}

pub(crate) fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

/// `None` if the other person chose the result instead of contributing to it.
pub(crate) fn x25519_shared(secret: &[u8; 32], public: [u8; 32]) -> Option<Key> {
    let shared = StaticSecret::from(*secret).diffie_hellman(&PublicKey::from(public));
    shared
        .was_contributory()
        .then(|| Key::new(shared.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> [u8; 32] {
        std::array::from_fn(|index| {
            u8::from_str_radix(&text[2 * index..2 * index + 2], 16).expect("hexadecimal")
        })
    }

    /// RFC 7748, section 5.2, first example.
    #[test]
    fn x25519_gives_the_example_of_the_rfc() {
        let scalar = hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let point = hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let shared = hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(*x25519_shared(&scalar, point).expect("shared"), shared);
    }

    /// The points of small order, in every encoding: whoever sends one would
    /// know the "shared" secret. (RFC 7748, section 6.1.)
    #[test]
    fn points_of_small_order_are_refused() {
        let ff = "ff".repeat(30);
        for point in [
            "00".repeat(32),
            format!("01{}", "00".repeat(31)),
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800".to_owned(),
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157".to_owned(),
            // p - 1, p and p + 1.
            format!("ec{ff}7f"),
            format!("ed{ff}7f"),
            format!("ee{ff}7f"),
        ] {
            let mut point = hex(&point);
            for _ in 0..2 {
                assert!(x25519_shared(&[0x42; 32], point).is_none());
                assert!(x25519_shared(&Key::random(), point).is_none());
                // The unused top bit does not make it another point.
                point[31] ^= 0x80;
            }
        }
    }

    /// FIPS 203, section 7.2: keys of the wrong length or with coefficients
    /// that are not reduced must not be used.
    #[test]
    fn malformed_encapsulation_keys_are_refused() {
        let (_, key) = generate_keypair();
        assert!(parse_encapsulation_key(&key).is_some());
        assert!(parse_encapsulation_key(&key[1..]).is_none());
        assert!(parse_encapsulation_key(&[&key[..], &[0]].concat()).is_none());
        for coefficient in [0, 255, 511, 767] {
            // Twelve bits each, two in three bytes: set one to exactly q.
            let mut bad = key.clone();
            let at = coefficient / 2 * 3;
            if coefficient % 2 == 0 {
                bad[at] = 0x01;
                bad[at + 1] = bad[at + 1] & 0xf0 | 0x0d;
            } else {
                bad[at + 1] = bad[at + 1] & 0x0f | 0x10;
                bad[at + 2] = 0xd0;
            }
            assert!(parse_encapsulation_key(&bad).is_none(), "{coefficient}");
        }
    }

    /// An altered ciphertext gives another secret, never an error that tells
    /// something about the key.
    #[test]
    fn altered_ciphertexts_are_rejected_implicitly() {
        let (secret, public) = generate_keypair();
        let key = parse_encapsulation_key(&public).expect("key");
        let (mut ciphertext, shared) = encapsulate(&key);
        let open = |ciphertext: &[u8]| decapsulate(&secret, ciphertext).map(|key| *key);
        assert_eq!(open(&ciphertext), Some(*shared));
        ciphertext[17] ^= 1;
        let other = open(&ciphertext).expect("a secret");
        assert_ne!(other, *shared);
        assert_eq!(open(&ciphertext), Some(other));
        assert_eq!(open(&ciphertext[1..]), None);
    }
}
