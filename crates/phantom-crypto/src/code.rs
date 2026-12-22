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

/// Domain separation context for the tunnel onion-service identity seed,
/// derived from the Argon2id-stretched code (see [`RoomCode::stretch`]).
///
/// The host derives its Tor onion identity (ed25519) from the room code, so
/// the joiner can compute the same `.onion` address from the words alone: no
/// IP address, mailbox or join string has to be exchanged.
pub const KDF_CONTEXT_ONION_IDENTITY: &str = "phantomroom 2026 onion identity v2";

/// Domain separation context for the tunnel PAKE secret derived from the
/// Argon2id-stretched code.
pub const KDF_CONTEXT_STRETCHED_PAKE: &str = "phantomroom 2026 stretched pake secret v1";

/// Argon2id salt for code stretching.
///
/// A fixed, domain-separating salt is sound here: every code is a fresh
/// uniformly random ~129-bit secret, so there is nothing to precompute across
/// users; the salt only separates this KDF from any other Argon2id use.
pub const STRETCH_SALT: &[u8] = b"phantomroom 2026 code stretch v1";

/// Argon2id memory cost in KiB (64 MiB).
pub const STRETCH_MEMORY_KIB: u32 = 64 * 1024;

/// Argon2id passes.
pub const STRETCH_ITERATIONS: u32 = 3;

/// Argon2id lanes.
pub const STRETCH_PARALLELISM: u32 = 1;

/// Number of code words carried by the first half (after the slot).
///
/// The halves are balanced by *entropy*, not by word count: the first half is
/// the slot (~13.3 bits) plus four random words (~51.7 bits) = ~65.0 bits; the
/// second half is the remaining five random words (~64.6 bits) plus the
/// checksum word, which adds no entropy. Whoever intercepts one half still
/// has to search ≥ 2^64 codes, each costing one Argon2id evaluation.
pub const FIRST_HALF_WORDS: usize = 4;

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

    /// Lenient parser for codes typed by a person.
    ///
    /// Accepts spaces, dashes, commas, dots or newlines as separators, any
    /// letter case and surrounding whitespace, then validates the canonical
    /// form with [`RoomCode::parse`] (checksum included).
    pub fn parse_lenient(input: &str) -> Result<Self, CodeError> {
        let canonical = Zeroizing::new(
            input
                .split(|character: char| {
                    character.is_whitespace() || matches!(character, '-' | ',' | '.' | ';' | '_')
                })
                .filter(|field| !field.is_empty())
                .map(str::to_ascii_lowercase)
                .collect::<Vec<_>>()
                .join("-"),
        );
        Self::parse(&canonical)
    }

    /// Stretches the code with Argon2id and derives the code-only Tor secrets.
    ///
    /// Memory-hard stretching (64 MiB, 3 passes) multiplies the cost of every
    /// offline guess, e.g. an adversary holding one half of the code (see
    /// [`RoomCode::halves`]) or matching guesses against published onion
    /// descriptors. Run it on a blocking worker: it takes a fraction of a
    /// second in release builds.
    pub fn stretch(&self) -> Result<StretchedCode, CodeError> {
        use argon2::{Algorithm, Argon2, Params, Version};

        let params = Params::new(
            STRETCH_MEMORY_KIB,
            STRETCH_ITERATIONS,
            STRETCH_PARALLELISM,
            Some(32),
        )
        .map_err(|_| CodeError::Stretch)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let canonical = Zeroizing::new(self.as_string());
        let mut master = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(canonical.as_bytes(), STRETCH_SALT, &mut master[..])
            .map_err(|_| CodeError::Stretch)?;
        Ok(StretchedCode {
            onion_seed: Zeroizing::new(blake3::derive_key(KDF_CONTEXT_ONION_IDENTITY, &master[..])),
            pake_secret: Zeroizing::new(blake3::derive_key(
                KDF_CONTEXT_STRETCHED_PAKE,
                &master[..],
            )),
        })
    }

    /// The code split in two halves, to be sent over two different channels.
    ///
    /// The first half is `slot` + [`FIRST_HALF_WORDS`] words, the second half
    /// the remaining words (checksum included). Typing both halves one after
    /// the other in [`RoomCode::parse_lenient`] restores the code.
    #[must_use]
    pub fn halves(&self) -> (Zeroizing<String>, Zeroizing<String>) {
        let words = self.word_strings();
        let mut first = Zeroizing::new(self.slot.to_string());
        for word in &words[..FIRST_HALF_WORDS] {
            first.push(' ');
            first.push_str(word);
        }
        let second = Zeroizing::new(words[FIRST_HALF_WORDS..].join(" "));
        (first, second)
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
    let limit = (u32::MAX as usize + 1) / WORDLIST_SIZE * WORDLIST_SIZE;
    loop {
        let hash = hasher.finalize();
        let value = u32::from_le_bytes([
            hash.as_bytes()[0],
            hash.as_bytes()[1],
            hash.as_bytes()[2],
            hash.as_bytes()[3],
        ]) as usize;
        if value < limit {
            return (value % WORDLIST_SIZE) as u16;
        }
        hasher.update(b"rejection");
    }
}

/// Secrets of a code-only Tor session, derived from the stretched code.
///
/// Both fields are zeroized on drop.
pub struct StretchedCode {
    onion_seed: Zeroizing<[u8; 32]>,
    pake_secret: Zeroizing<[u8; 32]>,
}

impl StretchedCode {
    /// Seed of the host's onion-service identity (ed25519).
    #[must_use]
    pub fn onion_seed(&self) -> &[u8; 32] {
        &self.onion_seed
    }

    /// Tunnel PAKE secret (`K_pake` of the handshake and of Tor client auth).
    #[must_use]
    pub fn pake_secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.pake_secret)
    }
}

impl fmt::Debug for StretchedCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StretchedCode(<redacted>)")
    }
}

/// Words of the embedded list that start with `prefix` (at most `limit`).
///
/// Used by the terminal UI for typing hints and Tab completion.
#[must_use]
pub fn words_with_prefix(prefix: &str, limit: usize) -> Vec<&'static str> {
    if prefix.is_empty() {
        return Vec::new();
    }
    WORDLIST_TEXT
        .lines()
        .filter(|word| word.starts_with(prefix))
        .take(limit)
        .collect()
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
    #[error("room code stretching failed")]
    Stretch,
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
    fn lenient_parse_accepts_spaces_and_case() {
        let code = RoomCode::generate();
        let typed = format!("  {}  ", code.as_string().replace('-', "  ").to_uppercase());
        assert_eq!(RoomCode::parse_lenient(&typed).expect("lenient"), code);
        assert!(RoomCode::parse_lenient("1234 not a code").is_err());
    }

    #[test]
    fn stretched_secrets_are_deterministic_and_separated() {
        let code = RoomCode::generate();
        let other = RoomCode::generate();
        let first = code.stretch().expect("stretch");
        let again = code.stretch().expect("stretch");
        let different = other.stretch().expect("stretch");
        assert_eq!(first.onion_seed(), again.onion_seed());
        assert_eq!(*first.pake_secret(), *again.pake_secret());
        assert_ne!(first.onion_seed(), different.onion_seed());
        assert_ne!(first.onion_seed(), &*first.pake_secret());
        // Independent from the unstretched derivations.
        assert_ne!(*first.pake_secret(), *code.pake_secret());
        assert_ne!(first.onion_seed(), &code.slot_tag());
    }

    #[test]
    fn stretch_matches_reference_argon2id() {
        use argon2::{Algorithm, Argon2, Params, Version};
        let code = RoomCode::generate();
        let mut master = [0u8; 32];
        Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(65536, 3, 1, Some(32)).expect("params"),
        )
        .hash_password_into(code.as_string().as_bytes(), STRETCH_SALT, &mut master)
        .expect("argon2");
        let stretched = code.stretch().expect("stretch");
        assert_eq!(
            stretched.onion_seed(),
            &blake3::derive_key(KDF_CONTEXT_ONION_IDENTITY, &master)
        );
    }

    #[test]
    fn halves_rejoin_and_each_carry_at_least_64_bits() {
        let code = RoomCode::generate();
        let (first, second) = code.halves();
        let joined = format!("{} {}", first.as_str(), second.as_str());
        assert_eq!(RoomCode::parse_lenient(&joined).expect("rejoin"), code);
        assert_eq!(first.split(' ').count(), 1 + FIRST_HALF_WORDS);
        assert_eq!(second.split(' ').count(), WORDS_PER_CODE - FIRST_HALF_WORDS);

        let word_bits = (WORDLIST_SIZE as f64).log2();
        let first_bits = (SLOT_MAX as f64).log2() + FIRST_HALF_WORDS as f64 * word_bits;
        // The checksum word of the second half adds no entropy.
        let second_bits = (RANDOM_WORDS - FIRST_HALF_WORDS) as f64 * word_bits;
        assert!(first_bits >= 64.0, "first half: {first_bits} bits");
        assert!(second_bits >= 64.0, "second half: {second_bits} bits");
    }

    #[test]
    fn prefix_lookup_finds_words() {
        let word = word_at(100).expect("word");
        let hits = words_with_prefix(word, 8);
        assert!(hits.contains(&word));
        assert!(words_with_prefix("", 8).is_empty());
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

    #[test]
    fn matches_the_independent_reference() {
        use crate::vectors;

        let code = RoomCode::parse(vectors::text("code")).expect("code");
        assert_eq!(code.slot_tag(), vectors::array("code.slot_tag"));
        assert_eq!(*code.pake_secret(), vectors::array("code.pake_secret"));
        let stretched = code.stretch().expect("stretch");
        assert_eq!(*stretched.onion_seed(), vectors::array("code.onion_seed"));
        assert_eq!(
            *stretched.pake_secret(),
            vectors::array("code.stretched_pake_secret")
        );
    }
}
