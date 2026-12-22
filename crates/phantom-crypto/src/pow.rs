//! Adaptive BLAKE3 proof-of-work.
//!
//! A solution is valid when
//! `BLAKE3("phantomroom-pow-v2" || context || unix_minute || nonce)` has at
//! least `difficulty` leading zero bits. The context binds the operation, slot
//! tag, destination endpoint and complete payload so work cannot be replayed
//! across mailboxes or reused for a different write.

use std::time::{SystemTime, UNIX_EPOCH};

/// Default difficulty in leading zero bits (18–20 is the design range).
pub const DEFAULT_DIFFICULTY_BITS: u32 = 20;

/// Minimum accepted difficulty.
pub const MIN_DIFFICULTY_BITS: u32 = 8;

/// Maximum accepted difficulty (defensive upper bound for the solver).
pub const MAX_DIFFICULTY_BITS: u32 = 32;

/// Domain separation prefix for the PoW hash.
pub const POW_DOMAIN: &[u8] = b"phantomroom-pow-v2";

/// Domain separation prefix for the write context.
pub const POW_CONTEXT_DOMAIN: &[u8] = b"phantomroom-pow-context-v2";

/// Proof-of-work solution bound to a Unix minute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowProof {
    /// Minute the proof was mined for.
    pub minute: u64,
    /// Satisfying nonce.
    pub nonce: u64,
}

/// Returns the current Unix minute.
#[must_use]
pub fn current_unix_minute() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() / 60)
        .unwrap_or_default()
}

/// Builds the context committed to by a proof-of-work.
#[must_use]
pub fn context(operation: u8, slot_tag: &[u8; 32], endpoint: &str, payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(POW_CONTEXT_DOMAIN);
    hasher.update(&[operation]);
    hasher.update(slot_tag);
    hasher.update(&(endpoint.len() as u64).to_le_bytes());
    hasher.update(endpoint.as_bytes());
    hasher.update(&(payload.len() as u64).to_le_bytes());
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Finds a nonce satisfying `difficulty_bits` for the given context and minute.
pub fn solve(context: &[u8; 32], unix_minute: u64, difficulty_bits: u32) -> Result<u64, PowError> {
    validate_difficulty(difficulty_bits)?;
    let mut nonce = 0u64;
    loop {
        if meets_target(context, unix_minute, nonce, difficulty_bits) {
            return Ok(nonce);
        }
        nonce = nonce.checked_add(1).ok_or(PowError::SolverExhausted)?;
    }
}

/// Verifies a solution against the exact context and minute it was mined for.
pub fn verify(
    context: &[u8; 32],
    unix_minute: u64,
    difficulty_bits: u32,
    nonce: u64,
) -> Result<(), PowError> {
    validate_difficulty(difficulty_bits)?;
    if meets_target(context, unix_minute, nonce, difficulty_bits) {
        Ok(())
    } else {
        Err(PowError::TargetNotMet)
    }
}

/// Verifies a solution and rejects stale minutes outside the accepted skew.
pub fn verify_fresh(
    context: &[u8; 32],
    solution_minute: u64,
    now_minute: u64,
    max_skew_minutes: u64,
    difficulty_bits: u32,
    nonce: u64,
) -> Result<(), PowError> {
    if solution_minute.abs_diff(now_minute) > max_skew_minutes {
        return Err(PowError::StaleMinute);
    }
    verify(context, solution_minute, difficulty_bits, nonce)
}

fn validate_difficulty(difficulty_bits: u32) -> Result<(), PowError> {
    if (MIN_DIFFICULTY_BITS..=MAX_DIFFICULTY_BITS).contains(&difficulty_bits) {
        Ok(())
    } else {
        Err(PowError::InvalidDifficulty(difficulty_bits))
    }
}

fn meets_target(context: &[u8; 32], unix_minute: u64, nonce: u64, difficulty_bits: u32) -> bool {
    let hash = pow_hash(context, unix_minute, nonce);
    leading_zero_bits(hash.as_bytes()) >= difficulty_bits
}

fn pow_hash(context: &[u8; 32], unix_minute: u64, nonce: u64) -> blake3::Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(POW_DOMAIN);
    hasher.update(context);
    hasher.update(&unix_minute.to_le_bytes());
    hasher.update(&nonce.to_le_bytes());
    hasher.finalize()
}

fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for byte in hash {
        if *byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// Proof-of-work failures.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PowError {
    #[error("difficulty {0} is outside the accepted range")]
    InvalidDifficulty(u32),
    #[error("proof-of-work target not met")]
    TargetNotMet,
    #[error("proof-of-work minute is stale")]
    StaleMinute,
    #[error("proof-of-work solver exhausted its nonce space")]
    SolverExhausted,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solve_and_verify_roundtrip() {
        let slot_tag = [0x5Au8; 32];
        let minute = 12_345u64;
        let context = context(0, &slot_tag, "mailbox.onion:7001", b"payload");
        let nonce = solve(&context, minute, 8).expect("solution");
        verify(&context, minute, 8, nonce).expect("valid solution");

        assert_eq!(
            verify(&context, minute, 8, nonce ^ 1),
            Err(PowError::TargetNotMet)
        );
        assert_eq!(
            verify(&context, minute + 1, 8, nonce),
            Err(PowError::TargetNotMet)
        );
        assert_eq!(
            verify_fresh(&context, minute, minute + 5, 1, 8, nonce),
            Err(PowError::StaleMinute)
        );
        verify_fresh(&context, minute, minute + 1, 1, 8, nonce).expect("fresh solution");
        assert_ne!(
            context,
            super::context(1, &slot_tag, "mailbox.onion:7001", b"payload")
        );
        assert_ne!(
            context,
            super::context(0, &slot_tag, "mailbox.onion:7002", b"payload")
        );
        assert_ne!(
            context,
            super::context(0, &slot_tag, "mailbox.onion:7001", b"other")
        );

        assert_eq!(
            solve(&context, minute, 0),
            Err(PowError::InvalidDifficulty(0))
        );
        assert_eq!(
            solve(&context, minute, MAX_DIFFICULTY_BITS + 1),
            Err(PowError::InvalidDifficulty(MAX_DIFFICULTY_BITS + 1))
        );
    }

    #[test]
    fn leading_zero_count_is_exact() {
        assert_eq!(leading_zero_bits(&[0u8; 32]), 256);
        let mut hash = [0u8; 32];
        hash[0] = 0b0000_1111;
        assert_eq!(leading_zero_bits(&hash), 4);
        hash[0] = 0b1000_0000;
        assert_eq!(leading_zero_bits(&hash), 0);
    }

    #[test]
    fn matches_the_independent_reference() {
        use crate::vectors;

        let context = context(
            0,
            &vectors::array("code.slot_tag"),
            "mailbox.onion:7001",
            &vectors::bytes("shamir.share_1"),
        );
        assert_eq!(context, vectors::array("mailbox.pow_context"));
        let nonce = vectors::text("mailbox.pow_nonce").parse().expect("nonce");
        // The first nonce that works, so both agree on all the smaller ones.
        assert_eq!(solve(&context, 29_000_000, 10), Ok(nonce));
    }
}
