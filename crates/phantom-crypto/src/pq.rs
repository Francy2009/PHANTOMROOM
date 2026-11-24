//! Internal X25519 + ML-KEM-768 hybrid helpers.

use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::Zeroize;

pub(crate) fn generate_keypair() -> (DecapsulationKey<MlKem768>, Vec<u8>) {
    let (dk, ek) = MlKem768::generate_keypair();
    (dk, ek.to_bytes().as_slice().to_vec())
}

pub(crate) fn parse_encapsulation_key(bytes: &[u8]) -> Option<EncapsulationKey<MlKem768>> {
    let key = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(bytes).ok()?;
    EncapsulationKey::<MlKem768>::new(&key).ok()
}

pub(crate) fn encapsulate(ek: &EncapsulationKey<MlKem768>) -> (Vec<u8>, [u8; 32]) {
    let (ct, mut shared) = ek.encapsulate();
    let mut shared_bytes = [0u8; 32];
    shared_bytes.copy_from_slice(shared.as_slice());
    shared.as_mut_slice().zeroize();
    (ct.as_slice().to_vec(), shared_bytes)
}

pub(crate) fn decapsulate(dk: &DecapsulationKey<MlKem768>, ct: &[u8]) -> Option<[u8; 32]> {
    let mut shared = dk.decapsulate_slice(ct).ok()?;
    let mut shared_bytes = [0u8; 32];
    shared_bytes.copy_from_slice(shared.as_slice());
    shared.as_mut_slice().zeroize();
    Some(shared_bytes)
}

pub(crate) fn x25519_shared(secret: EphemeralSecret, public: [u8; 32]) -> Option<[u8; 32]> {
    let shared = secret.diffie_hellman(&PublicKey::from(public));
    let bytes = shared.to_bytes();
    if bytes.iter().all(|byte| *byte == 0) {
        None
    } else {
        Some(bytes)
    }
}

pub(crate) fn x25519_shared_bytes(
    secret: &[u8; 32],
    public: [u8; 32],
) -> Option<[u8; 32]> {
    let secret = StaticSecret::from(*secret);
    let shared = secret.diffie_hellman(&PublicKey::from(public));
    let bytes = shared.to_bytes();
    if bytes.iter().all(|byte| *byte == 0) {
        None
    } else {
        Some(bytes)
    }
}
