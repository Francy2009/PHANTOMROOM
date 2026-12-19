//! Authenticated Shamir secret sharing (2-of-3) over GF(256).
//!
//! The `.onion` connection descriptor is first encrypted with
//! `XChaCha20Poly1305` under a key derived from the SPAKE2 secret, then split
//! into three shares. Reconstruction tries all three `(2 of 3)` combinations
//! and accepts the first share pair whose AEAD tag verifies, discarding shares
//! corrupted by a malicious mailbox.
//!
//! # Why not the `sharks` crate
//!
//! `sharks` is unmaintained and affected by RUSTSEC-2024-0398: its random
//! polynomial coefficients were drawn from `1..=255`, so a coefficient could
//! never be zero. Re-sharing the same secret many times then leaks it by
//! exclusion. This module draws **every** coefficient uniformly from
//! `0..=255`, including the leading one, so the shares are a true uniform
//! sample and no value can be excluded.
//!
//! # Share format
//!
//! `[x, f(x) for each secret byte]`, where `x` is the evaluation point
//! (`1..=SHARE_COUNT`). The first byte is the x coordinate, the rest is the
//! share value; the secret is the polynomial evaluated at zero.

use rand::RngExt;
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

/// Reduction polynomial of GF(256): `x^8 + x^4 + x^3 + x + 1` (0x11B), the AES
/// polynomial, which is irreducible.
const GF_POLY: u8 = 0x1b;

/// Multiplies two GF(256) elements in constant time.
///
/// Eight fixed rounds with mask arithmetic instead of data-dependent
/// branches: both operands can be secret (share bytes, polynomial slopes), so
/// branching on their bits would leak them through timing and branch
/// prediction.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        product ^= a & 0u8.wrapping_sub(b & 1);
        let carry = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (GF_POLY & carry);
        b >>= 1;
    }
    product
}

/// Multiplicative inverse in GF(256); `0` has no inverse.
fn gf_inv(value: u8) -> Option<u8> {
    if value == 0 {
        return None;
    }
    // a^254 == a^-1 in GF(256)* (Fermat), computed by square-and-multiply.
    let mut result = 1u8;
    let mut base = value;
    let mut exponent = 254u8;
    while exponent > 0 {
        if exponent & 1 != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exponent >>= 1;
    }
    Some(result)
}

/// Lagrange interpolation at `x = 0` from two points.
fn interpolate_at_zero(x_a: u8, y_a: u8, x_b: u8, y_b: u8) -> Option<u8> {
    if x_a == x_b {
        return None;
    }
    // l_a(0) = x_b / (x_b - x_a), l_b(0) = x_a / (x_a - x_b); in GF(2^n)
    // subtraction is XOR.
    let denominator = gf_inv(x_a ^ x_b)?;
    let weight_a = gf_mul(x_b, denominator);
    let weight_b = gf_mul(x_a, denominator);
    Some(gf_mul(y_a, weight_a) ^ gf_mul(y_b, weight_b))
}

/// Splits an encrypted descriptor into three authenticated Shamir shares.
pub fn split(descriptor: &[u8], pake_secret: &[u8; 32]) -> Result<Vec<Vec<u8>>, ShamirError> {
    let mut key = blake3::derive_key(KDF_CONTEXT_DESCRIPTOR, pake_secret);
    let mut payload =
        aead::seal(&key, descriptor, AAD_DESCRIPTOR).ok_or(ShamirError::MalformedShare)?;
    key.zeroize();

    if payload.len() + 1 > MAX_SHARE_BYTES {
        payload.zeroize();
        return Err(ShamirError::ShareTooLarge);
    }

    // Degree-(THRESHOLD-1) polynomial per byte: the secret is the constant term
    // and every other coefficient is uniform over the whole field, including
    // zero (RUSTSEC-2024-0398).
    let mut coefficients = vec![0u8; payload.len()];
    let mut shares = vec![vec![0u8; payload.len() + 1]; SHARE_COUNT];
    let mut rng = rand::rng();
    for (index, share) in shares.iter_mut().enumerate() {
        // x coordinates start at 1: x = 0 would reveal the secret itself.
        share[0] = u8::try_from(index + 1).map_err(|_| ShamirError::MalformedShare)?;
    }

    for (offset, secret_byte) in payload.iter().copied().enumerate() {
        rng.fill(&mut coefficients[..]);
        // Leading coefficient may legitimately be zero; that is the fix.
        let slope = coefficients[0];
        for share in &mut shares {
            let x = share[0];
            share[offset + 1] = secret_byte ^ gf_mul(slope, x);
        }
    }

    payload.zeroize();
    coefficients.zeroize();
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
        .filter(|share| share.len() <= MAX_SHARE_BYTES && share.len() > 1)
        .collect();
    if usable.len() < THRESHOLD {
        return Err(ShamirError::NotEnoughShares {
            need: THRESHOLD,
            got: usable.len(),
        });
    }

    let mut key = blake3::derive_key(KDF_CONTEXT_DESCRIPTOR, pake_secret);

    for first in 0..usable.len() {
        for second in (first + 1)..usable.len() {
            let share_a = usable[first];
            let share_b = usable[second];
            if share_a.len() != share_b.len() {
                continue;
            }
            let Some(mut payload) = combine(share_a, share_b) else {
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

/// Interpolates one payload byte-by-byte from two encoded shares.
fn combine(share_a: &[u8], share_b: &[u8]) -> Option<Vec<u8>> {
    let (x_a, values_a) = share_a.split_first()?;
    let (x_b, values_b) = share_b.split_first()?;
    if x_a == x_b || values_a.len() != values_b.len() {
        return None;
    }
    let mut payload = Vec::with_capacity(values_a.len());
    for (byte_a, byte_b) in values_a.iter().zip(values_b) {
        payload.push(interpolate_at_zero(*x_a, *byte_a, *x_b, *byte_b)?);
    }
    Some(payload)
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
        let mut xs: Vec<u8> = shares.iter().map(|share| share[0]).collect();
        xs.sort_unstable();
        xs.dedup();
        assert_eq!(xs.len(), SHARE_COUNT, "x coordinates must be distinct");
        assert!(!xs.contains(&0), "x = 0 would reveal the secret");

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

    /// RUSTSEC-2024-0398: coefficients must be uniform over the whole field, so
    /// a zero slope must occur. With the biased `sharks` dealer it never could.
    #[test]
    fn slope_is_uniform_including_zero() {
        let descriptor = b"x";
        let mut zero_slopes = 0usize;
        for _ in 0..4096 {
            let shares = split(descriptor, &secret()).expect("split");
            // Recover the slope from two shares: slope = (y1 ^ y2) / (x1 ^ x2).
            let x_a = shares[0][0];
            let x_b = shares[1][0];
            let denominator = gf_inv(x_a ^ x_b).expect("invertible");
            let slope = gf_mul(shares[0][1] ^ shares[1][1], denominator);
            if slope == 0 {
                zero_slopes += 1;
            }
        }
        // P(zero slope) = 1/256, so 4096 samples give ~16 zeros and a
        // probability below 1e-7 of observing none by chance.
        assert!(
            zero_slopes > 0,
            "zero coefficients must be possible (unbiased dealer)"
        );
    }

    #[test]
    fn shares_are_fresh_on_every_split() {
        let descriptor = b"same-descriptor.onion";
        let first = split(descriptor, &secret()).expect("first");
        let second = split(descriptor, &secret()).expect("second");
        assert_ne!(first, second, "each split must use fresh coefficients");
        // Both must still recover the same descriptor.
        assert_eq!(
            recover(&first, &secret()).expect("first").as_slice(),
            descriptor
        );
        assert_eq!(
            recover(&second, &secret()).expect("second").as_slice(),
            descriptor
        );
    }

    #[test]
    fn gf_arithmetic_matches_known_values() {
        // AES field: 0x57 * 0x83 == 0xc1 (FIPS-197 example).
        assert_eq!(gf_mul(0x57, 0x83), 0xc1);
        assert_eq!(gf_mul(1, 0x42), 0x42);
        assert_eq!(gf_mul(0, 0x42), 0);
        for value in 1..=255u8 {
            let inverse = gf_inv(value).expect("invertible");
            assert_eq!(gf_mul(value, inverse), 1, "value {value:#04x}");
        }
        assert!(gf_inv(0).is_none());
        // Interpolating the line f(x) = s ^ 3x through x=1,2 must give f(0) = s.
        let s = 0x5Au8;
        let y_a = s ^ gf_mul(3, 1);
        let y_b = s ^ gf_mul(3, 2);
        assert_eq!(interpolate_at_zero(1, y_a, 2, y_b), Some(s));
        assert_eq!(interpolate_at_zero(1, y_a, 1, y_b), None);
    }
}
