//! High-entropy room codes.
//!
//! Wire format: `<slot: 1..=9999>` followed by ten words.
//!
//! The embedded EFF large wordlist contains 7776 distinct words (~12.9 bits
//! each). Nine random words plus the slot provide ~129.61 bits of entropy; the
//! tenth word is a BLAKE3 checksum over the slot and the random words, so a typo
//! is rejected before any network operation.
//!
//! Two independent keys are derived with BLAKE3's KDF mode:
//!
//! * `mailbox_slot_tag` — public routing tag sent to the blind mailboxes;
//! * `pake_secret` — secret input to SPAKE2, never transmitted.

use std::fmt;

use rand::RngExt;
use zeroize::Zeroizing;

/// Number of words in a code.
pub const WORDS_PER_CODE: usize = 10;

/// Number of random (non-checksum) words.
pub const RANDOM_WORDS: usize = 9;

/// Number of words in the embedded EFF large wordlist.
pub const WORDLIST_SIZE: usize = 7776;

/// Minimum wordlist size required by the design (11 bits per word).
pub const MIN_WORDLIST_SIZE: usize = 2048;

/// Inclusive lower bound of the room slot.
pub const SLOT_MIN: u16 = 1;

/// Inclusive upper bound of the room slot.
pub const SLOT_MAX: u16 = 9999;

/// Minimum entropy of a complete code, in bits.
///
/// Nine random words from a 7776-word list plus the 9999-value slot give
/// ~129.61 bits. The tenth word is checksum redundancy, not entropy.
pub const MIN_CODE_ENTROPY_BITS: u32 = 128;

/// Domain separation context for `mailbox_slot_tag` derivation.
pub const KDF_CONTEXT_SLOT_TAG: &str = "phantomroom 2026 mailbox slot tag v1";

/// Domain separation context for `pake_secret` derivation.
pub const KDF_CONTEXT_PAKE_SECRET: &str = "phantomroom 2026 spake2 secret v1";

/// Domain separation context for the checksum word.
pub const KDF_CONTEXT_CHECKSUM: &str = "phantomroom 2026 code checksum v1";

/// Embedded newline-separated wordlist.
pub static WORDLIST_TEXT: &str = include_str!("../wordlist.txt");

/// Returns the word at `index`, if the index is inside the wordlist.
#[must_use]
pub fn word_at(index: usize) -> Option<&'static str> {
    WORDLIST_TEXT.lines().nth(index)
}

/// Returns the wordlist index of `word`, if present.
#[must_use]
pub fn word_index(word: &str) -> Option<usize> {
    WORDLIST_TEXT
        .lines()
        .position(|candidate| candidate == word)
}

/// A validated room code.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RoomCode {
    slot: u16,
    words: [u16; WORDS_PER_CODE],
}

impl RoomCode {
    /// Generates a fresh code from the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut rng = rand::rng();
        let slot = rng.random_range(SLOT_MIN..=SLOT_MAX);
        let mut words = [0u16; WORDS_PER_CODE];
        for word in &mut words[..RANDOM_WORDS] {
            *word = rng.random_range(0..WORDLIST_SIZE as u16);
        }
        words[RANDOM_WORDS] = checksum_word(slot, &words[..RANDOM_WORDS]);
        Self { slot, words }
    }

    /// Parses and validates a canonical code.
    pub fn parse(input: &str) -> Result<Self, CodeError> {
        if input != input.trim() {
            return Err(CodeError::NonCanonical);
        }
        let fields: Vec<&str> = input.split('-').collect();
        if fields.len() != WORDS_PER_CODE + 1 {
            return Err(CodeError::WrongFieldCount);
        }

        let slot: u16 = fields[0].parse().map_err(|_| CodeError::InvalidSlot)?;
        if !(SLOT_MIN..=SLOT_MAX).contains(&slot) {
            return Err(CodeError::InvalidSlot);
        }
        if slot.to_string() != fields[0] {
            return Err(CodeError::NonCanonical);
        }

        let mut words = [0u16; WORDS_PER_CODE];
        for (position, field) in fields[1..].iter().enumerate() {
            let index = word_index(field).ok_or(CodeError::UnknownWord(position))?;
            words[position] = u16::try_from(index).map_err(|_| CodeError::UnknownWord(position))?;
        }

        if words[RANDOM_WORDS] != checksum_word(slot, &words[..RANDOM_WORDS]) {
            return Err(CodeError::ChecksumMismatch);
        }
        Ok(Self { slot, words })
    }

    /// Room slot in `1..=9999`.
    #[must_use]
    pub const fn slot(&self) -> u16 {
        self.slot
    }

    /// Human-readable words, checksum word included.
    #[must_use]
    pub fn word_strings(&self) -> [&'static str; WORDS_PER_CODE] {
        self.words
            .map(|index| word_at(usize::from(index)).unwrap_or("?"))
    }

    /// Canonical textual representation.
    #[must_use]
    pub fn as_string(&self) -> String {
        let mut output = self.slot.to_string();
        for word in self.word_strings() {
            output.push('-');
            output.push_str(word);
        }
        output
    }

    /// Public 256-bit mailbox routing tag.
    #[must_use]
    pub fn slot_tag(&self) -> [u8; 32] {
        let canonical = Zeroizing::new(self.as_string());
        blake3::derive_key(KDF_CONTEXT_SLOT_TAG, canonical.as_bytes())
    }

    /// Secret 256-bit SPAKE2 input. Zeroized on drop.
    #[must_use]
    pub fn pake_secret(&self) -> Zeroizing<[u8; 32]> {
        let canonical = Zeroizing::new(self.as_string());
        Zeroizing::new(blake3::derive_key(
            KDF_CONTEXT_PAKE_SECRET,
            canonical.as_bytes(),
        ))
    }
}

impl fmt::Display for RoomCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_string())
    }
}

/// Redacted debug output: never print the code words.
impl fmt::Debug for RoomCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoomCode(<redacted>)")
    }
}

fn checksum_word(slot: u16, words: &[u16]) -> u16 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(KDF_CONTEXT_CHECKSUM.as_bytes());
    hasher.update(&slot.to_le_bytes());
    for word in words {
        hasher.update(&word.to_le_bytes());
    }
    // Computed in u64 so the bound does not overflow on 32-bit targets.
    let limit = (1u64 << 32) / WORDLIST_SIZE as u64 * WORDLIST_SIZE as u64;
    loop {
        let hash = hasher.finalize();
        let value = u32::from_le_bytes([
            hash.as_bytes()[0],
            hash.as_bytes()[1],
            hash.as_bytes()[2],
            hash.as_bytes()[3],
        ]);
        if u64::from(value) < limit {
            return (value as usize % WORDLIST_SIZE) as u16;
        }
        hasher.update(b"rejection");
    }
}

/// Parsing/validation failures for room codes.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CodeError {
    #[error("room code must have a slot and ten words")]
    WrongFieldCount,
    #[error("room code slot is out of range")]
    InvalidSlot,
    #[error("unknown word at position {0}")]
    UnknownWord(usize),
    #[error("room code checksum mismatch")]
    ChecksumMismatch,
    #[error("room code is not canonical")]
    NonCanonical,
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn wordlist_is_valid_and_large_enough() {
        let words: Vec<&str> = WORDLIST_TEXT.lines().collect();
        assert_eq!(words.len(), WORDLIST_SIZE);
        const { assert!(WORDLIST_SIZE >= MIN_WORDLIST_SIZE) };
        let unique: HashSet<&str> = words.iter().copied().collect();
        assert_eq!(unique.len(), WORDLIST_SIZE);
        assert!(words
            .iter()
            .all(|word| word.chars().all(|character| character.is_ascii_lowercase())));

        let entropy =
            RANDOM_WORDS as f64 * (WORDLIST_SIZE as f64).log2() + (SLOT_MAX as f64).log2();
        assert!(
            entropy >= f64::from(MIN_CODE_ENTROPY_BITS),
            "code entropy {entropy} bits is below the {MIN_CODE_ENTROPY_BITS}-bit floor"
        );
    }

    #[test]
    fn code_roundtrip_and_checksum_rejection() {
        for _ in 0..32 {
            let code = RoomCode::generate();
            let text = code.to_string();
            assert_eq!(RoomCode::parse(&text).expect("parse"), code);
        }

        let code = RoomCode::generate();
        let mut fields: Vec<String> = code.to_string().split('-').map(str::to_owned).collect();
        let checksum_position = WORDS_PER_CODE;
        let original_checksum = fields[checksum_position].clone();
        let replacement = WORDLIST_TEXT
            .lines()
            .find(|word| *word != original_checksum)
            .expect("non-empty wordlist")
            .to_owned();
        fields[checksum_position] = replacement;
        assert_eq!(
            RoomCode::parse(&fields.join("-")),
            Err(CodeError::ChecksumMismatch)
        );

        fields[checksum_position] = "notaword".to_owned();
        assert_eq!(
            RoomCode::parse(&fields.join("-")),
            Err(CodeError::UnknownWord(RANDOM_WORDS))
        );

        assert_eq!(RoomCode::parse("1-a-b"), Err(CodeError::WrongFieldCount));
        let invalid_slot = code.as_string().replacen(&code.slot.to_string(), "0", 1);
        assert_eq!(RoomCode::parse(&invalid_slot), Err(CodeError::InvalidSlot));
        let non_canonical = format!(" {code}");
        assert_eq!(
            RoomCode::parse(&non_canonical),
            Err(CodeError::NonCanonical)
        );
    }

    #[test]
    fn debug_output_does_not_reveal_room_secrets() {
        let code = RoomCode::generate();
        let debug = format!("{code:?}");
        assert_eq!(debug, "RoomCode(<redacted>)");
        assert!(!debug.contains(&code.slot.to_string()));
    }

    #[test]
    fn derived_keys_are_separated_and_deterministic() {
        let first = RoomCode::generate();
        let second = RoomCode::generate();
        assert_ne!(first.slot_tag(), second.slot_tag());
        assert_ne!(&*first.pake_secret(), &*second.pake_secret());
        assert_eq!(first.slot_tag(), first.slot_tag());
        assert_eq!(&*first.pake_secret(), &*first.pake_secret());
    }
}
