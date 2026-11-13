//! Authenticated Shamir secret sharing (2-of-3).
//!
//! The `.onion` connection descriptor is first encrypted with
//! `XChaCha20Poly1305` under a key derived from the SPAKE2 secret, then split
//! into three shares. Reconstruction tries all three `(2 of 3)` combinations
//! and accepts the first share pair whose AEAD tag verifies, discarding shares
//! corrupted by a malicious mailbox.

use sharks::{Share, Sharks};
use zeroize::{Zeroize, Zeroizing};

use crate::aead;

/// Total number of shares published to the rendezvous quorum.
pub const SHARE_COUNT: usize = 3;

/// Minimum number of shares required for reconstruction.
pub const THRESHOLD: usize = 2;

/// Maximum accepted size of an encoded share (2 KiB mailbox limit).
pub const MAX_SHARE_BYTES: usize = 2048;

/// Domain separation context for the descriptor encryption key.
pub const KDF_CONTEXT_DESCRIPTOR: &str = "phantomroom 2026 onion descriptor v1";

const AAD_DESCRIPTOR: &[u8] = b"phantomroom-descriptor-v1";

/// Splits an encrypted descriptor into three authenticated Shamir shares.
pub fn split(descriptor: &[u8], pake_secret: &[u8; 32]) -> Result<Vec<Vec<u8>>, ShamirError> {
    let mut key = blake3::derive_key(KDF_CONTEXT_DESCRIPTOR, pake_secret);
    let mut payload =
        aead::seal(&key, descriptor, AAD_DESCRIPTOR).ok_or(ShamirError::MalformedShare)?;
    key.zeroize();

    let sharks = Sharks(THRESHOLD as u8);
    let mut shares = Vec::with_capacity(SHARE_COUNT);
    for share in sharks.dealer(&payload).take(SHARE_COUNT) {
        let bytes = Vec::from(&share);
        if bytes.len() > MAX_SHARE_BYTES {
            payload.zeroize();
            return Err(ShamirError::ShareTooLarge);
        }
        shares.push(bytes);
    }
    payload.zeroize();
    Ok(shares)
}

/// Reconstructs and authenticates the descriptor from any two valid shares.
///
/// All `(2 of 3)` combinations are tried. A corrupted share simply fails the
/// AEAD check and the next combination is attempted.
pub fn recover(
    shares: &[Vec<u8>],
    pake_secret: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, ShamirError> {
    let usable: Vec<&Vec<u8>> = shares
        .iter()
        .filter(|share| share.len() <= MAX_SHARE_BYTES)
        .collect();
    if usable.len() < THRESHOLD {
        return Err(ShamirError::NotEnoughShares {
            need: THRESHOLD,
            got: usable.len(),
        });
    }

    let mut key = blake3::derive_key(KDF_CONTEXT_DESCRIPTOR, pake_secret);
    let sharks = Sharks(THRESHOLD as u8);

    for first in 0..usable.len() {
        for second in (first + 1)..usable.len() {
            let Ok(share_a) = Share::try_from(usable[first].as_slice()) else {
                continue;
            };
            let Ok(share_b) = Share::try_from(usable[second].as_slice()) else {
                continue;
            };
            let Ok(mut payload) = sharks.recover(&[share_a, share_b]) else {
                continue;
            };
            if let Some(plaintext) = aead::open(&key, &payload, AAD_DESCRIPTOR) {
                payload.zeroize();
                key.zeroize();
                return Ok(Zeroizing::new(plaintext));
            }
            payload.zeroize();
        }
    }

    key.zeroize();
    Err(ShamirError::AuthenticationFailed)
}

/// Reconstructs a UTF-8 `.onion` descriptor from any two valid shares.
pub fn recover_descriptor(
    shares: &[Vec<u8>],
    pake_secret: &[u8; 32],
) -> Result<Zeroizing<String>, ShamirError> {
    let bytes = recover(shares, pake_secret)?;
    let text = String::from_utf8(bytes.to_vec()).map_err(|_| ShamirError::InvalidDescriptor)?;
    Ok(Zeroizing::new(text))
}

/// Shamir failures.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ShamirError {
    #[error("not enough shares: need {need}, got {got}")]
    NotEnoughShares { need: usize, got: usize },
    #[error("all share combinations failed authentication")]
    AuthenticationFailed,
    #[error("malformed share encoding")]
    MalformedShare,
    #[error("share exceeds the 2 KiB mailbox limit")]
    ShareTooLarge,
    #[error("reconstructed descriptor is not valid UTF-8")]
    InvalidDescriptor,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret() -> [u8; 32] {
        [0x33u8; 32]
    }

    #[test]
    fn split_and_recover_with_corruption_and_missing_share() {
        let descriptor = b"phantomroomtestroomtestroomtestroomtestroom.onion";
        let shares = split(descriptor, &secret()).expect("split");
        assert_eq!(shares.len(), SHARE_COUNT);
        assert!(shares.iter().all(|share| share.len() <= MAX_SHARE_BYTES));

        let mut corrupted = shares.clone();
        corrupted[1][3] ^= 0x01;

        let recovered = recover(&corrupted, &secret()).expect("two good shares survive");
        assert_eq!(recovered.as_slice(), descriptor);

        let two_good = vec![shares[0].clone(), shares[2].clone()];
        let recovered = recover(&two_good, &secret()).expect("two shares are sufficient");
        assert_eq!(recovered.as_slice(), descriptor);

        assert!(matches!(
            recover(&[shares[0].clone()], &secret()),
            Err(ShamirError::NotEnoughShares { need: 2, got: 1 })
        ));
        assert!(matches!(
            recover(&[shares[0].clone(), corrupted[1].clone()], &secret()),
            Err(ShamirError::AuthenticationFailed)
        ));
        assert!(matches!(
            recover(&shares, &[0x44u8; 32]),
            Err(ShamirError::AuthenticationFailed)
        ));
    }

    #[test]
    fn descriptor_recovery_validates_utf8() {
        let descriptor = b"phantomroomdescriptor.onion";
        let shares = split(descriptor, &secret()).expect("split");
        let text = recover_descriptor(&shares, &secret()).expect("descriptor");
        assert_eq!(text.as_str(), "phantomroomdescriptor.onion");

        let invalid = split(&[0xFF, 0xFE, 0xFD], &secret()).expect("split invalid utf8");
        assert!(matches!(
            recover_descriptor(&invalid, &secret()),
            Err(ShamirError::InvalidDescriptor)
        ));
    }
}
