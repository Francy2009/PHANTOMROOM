//! The words that two people read to each other to find out whether somebody is
//! between them.
//!
//! A person reads three words, or six, not the 32 bytes that they stand for.
//! Whoever is in the middle, with keys stolen from one of the two, could try
//! keys and messages until both see the same words. With an ordinary hash that
//! is a matter of seconds: a common computer finds two different conversations
//! with the same four words in half a minute.
//!
//! So each attempt has the price of a guess of the room code: one Argon2id
//! with 64 MiB of memory ([`Key::stretch`]).

use crate::code::{word_at, WORDLIST_SIZE};
use crate::key::{without_traces, Key};

/// Argon2id salt for the spoken words. What is stretched is different in every
/// conversation: the salt only separates this use from the others.
pub const SPOKEN_SALT: &[u8] = b"phantomroom 2026 spoken words v1";

/// `count` words that stand for `digest`, 12.8 bits each; at most 16.
///
/// It takes a fraction of a second: run it on a blocking worker.
#[must_use]
pub fn spoken_words(digest: &[u8; 32], count: usize) -> Vec<&'static str> {
    let stretched = without_traces(|| Key::stretch(digest, SPOKEN_SALT));
    let numbers = stretched.as_chunks::<2>().0;
    numbers
        .iter()
        .take(count)
        .map(|pair| {
            let index = usize::from(u16::from_le_bytes(*pair)) % WORDLIST_SIZE;
            word_at(index).expect("inside the list")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code::word_index;

    #[test]
    fn words_depend_on_every_byte_and_are_in_the_list() {
        let words = spoken_words(&[0; 32], 6);
        assert_eq!(words.len(), 6);
        assert!(words.iter().all(|word| word_index(word).is_some()));
        assert_eq!(words[..3], spoken_words(&[0; 32], 3));
        for at in [0, 31] {
            let mut other = [0; 32];
            other[at] = 1;
            assert_ne!(words, spoken_words(&other, 6));
        }
    }
}
