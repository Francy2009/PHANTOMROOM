//! Conversation transcript fingerprint.
//!
//! Each peer keeps four BLAKE3 hash chains: chat lines and files, each in
//! both directions (initiator→responder, responder→initiator). Within one
//! chain items are always recorded in the same order on both sides (chat
//! lines are FIFO on the tunnel, files are transferred one at a time), so
//! after the same items have been exchanged both peers hold identical chains,
//! even when messages crossed in flight or a chat line overtook a file
//! transfer. A summary of both chains plus their lengths is rendered as a few
//! words that the two people can compare at any time: a message that was
//! dropped, reordered, injected or altered anywhere makes the fingerprints
//! differ.
//!
//! Chat lines are hashed as the exact bytes on the wire (before the
//! receiver's display sanitisation); files as the verified BLAKE3 digest of
//! the original bytes, which both the sender and the receiver know.
//!
//! The chains are seeded from the session root key, so a fingerprint is bound
//! to one authenticated session and reveals nothing about the messages.

use zeroize::{Zeroize, Zeroizing};

/// Domain separation context for the chain seed.
pub const KDF_CONTEXT_TRANSCRIPT_SEED: &str = "phantomroom 2026 transcript seed v1";

/// Domain separation context for chain links.
pub const KDF_CONTEXT_TRANSCRIPT_LINK: &str = "phantomroom 2026 transcript link v1";

/// Domain separation context for the displayed summary.
pub const KDF_CONTEXT_TRANSCRIPT_SUMMARY: &str = "phantomroom 2026 transcript summary v1";

const TAG_CHAT: u8 = 0x01;
const TAG_FILE: u8 = 0x02;
const TAG_I2R: u8 = 0x10;
const TAG_R2I: u8 = 0x20;

/// Chain slots: `[i2r chat, i2r file, r2i chat, r2i file]`.
const CHAINS: usize = 4;

/// Direction of an exchanged item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Sent by the handshake initiator (host).
    InitiatorToResponder,
    /// Sent by the handshake responder (joiner).
    ResponderToInitiator,
}

/// An item appended to the transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TranscriptItem<'a> {
    /// Chat line, exactly as carried by the cell payload.
    Chat(&'a [u8]),
    /// File, identified by the BLAKE3 digest of its original bytes.
    File([u8; 32]),
}

/// Displayable summary of a transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranscriptFingerprint {
    /// Items (chat lines + files) sent initiator→responder.
    pub initiator_to_responder: u64,
    /// Items (chat lines + files) sent responder→initiator.
    pub responder_to_initiator: u64,
    /// Summary digest of the four chains and their lengths.
    pub digest: [u8; 32],
}

/// Per-session transcript state (four hash chains). Zeroized on drop.
#[derive(Clone)]
pub struct Transcript {
    chains: [Zeroizing<[u8; 32]>; CHAINS],
    counts: [u64; CHAINS],
}

impl std::fmt::Debug for Transcript {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transcript")
            .field("counts", &self.counts)
            .finish_non_exhaustive()
    }
}

const fn slot(direction: Direction, tag: u8) -> usize {
    let base = match direction {
        Direction::InitiatorToResponder => 0,
        Direction::ResponderToInitiator => 2,
    };
    if tag == TAG_FILE {
        base + 1
    } else {
        base
    }
}

impl Transcript {
    /// Starts an empty transcript bound to the session root key.
    #[must_use]
    pub fn new(root_key: &[u8; 32]) -> Self {
        let mut seed = blake3::derive_key(KDF_CONTEXT_TRANSCRIPT_SEED, root_key);
        let start = |direction: u8, kind: u8| Zeroizing::new(link(&seed, direction | kind, 0, &[]));
        let chains = [
            start(TAG_I2R, TAG_CHAT),
            start(TAG_I2R, TAG_FILE),
            start(TAG_R2I, TAG_CHAT),
            start(TAG_R2I, TAG_FILE),
        ];
        seed.zeroize();
        Self {
            chains,
            counts: [0; CHAINS],
        }
    }

    /// Appends one item in `direction`.
    pub fn append(&mut self, direction: Direction, item: TranscriptItem<'_>) {
        let (tag, bytes): (u8, &[u8]) = match &item {
            TranscriptItem::Chat(bytes) => (TAG_CHAT, bytes),
            TranscriptItem::File(digest) => (TAG_FILE, digest.as_slice()),
        };
        let index = slot(direction, tag);
        let next = link(&self.chains[index], tag, bytes.len() as u64, bytes);
        *self.chains[index] = next;
        self.counts[index] = self.counts[index].wrapping_add(1);
    }

    /// Current fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> TranscriptFingerprint {
        let mut material = Zeroizing::new([0u8; CHAINS * 40]);
        for index in 0..CHAINS {
            material[index * 32..index * 32 + 32].copy_from_slice(&self.chains[index][..]);
            let offset = CHAINS * 32 + index * 8;
            material[offset..offset + 8].copy_from_slice(&self.counts[index].to_le_bytes());
        }
        TranscriptFingerprint {
            initiator_to_responder: self.counts[0].wrapping_add(self.counts[1]),
            responder_to_initiator: self.counts[2].wrapping_add(self.counts[3]),
            digest: blake3::derive_key(KDF_CONTEXT_TRANSCRIPT_SUMMARY, &material[..]),
        }
    }
}

/// `link(prev, tag, len, bytes) = KDF(prev || tag || len_le || bytes)`.
fn link(previous: &[u8; 32], tag: u8, length: u64, bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(KDF_CONTEXT_TRANSCRIPT_LINK);
    hasher.update(previous);
    hasher.update(&[tag]);
    hasher.update(&length.to_le_bytes());
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

/// Renders a digest as `count` words of the embedded code wordlist.
///
/// Each word carries ~12.9 bits (two bytes reduced modulo the list size; the
/// tiny modulo bias is irrelevant for human comparison).
#[must_use]
pub fn digest_words(digest: &[u8; 32], count: usize) -> Vec<&'static str> {
    digest
        .as_chunks::<2>()
        .0
        .iter()
        .take(count)
        .map(|pair| {
            let index = usize::from(u16::from_le_bytes(*pair)) % crate::code::WORDLIST_SIZE;
            crate::code::word_at(index).unwrap_or("?")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: [u8; 32] = [7u8; 32];

    #[test]
    fn crossing_messages_give_identical_fingerprints() {
        // Host view: sends A, receives X, sends B.
        let mut host = Transcript::new(&ROOT);
        host.append(Direction::InitiatorToResponder, TranscriptItem::Chat(b"A"));
        host.append(Direction::ResponderToInitiator, TranscriptItem::Chat(b"X"));
        host.append(Direction::InitiatorToResponder, TranscriptItem::Chat(b"B"));
        // Joiner view: receives A, B only after sending X (messages crossed).
        let mut joiner = Transcript::new(&ROOT);
        joiner.append(Direction::ResponderToInitiator, TranscriptItem::Chat(b"X"));
        joiner.append(Direction::InitiatorToResponder, TranscriptItem::Chat(b"A"));
        joiner.append(Direction::InitiatorToResponder, TranscriptItem::Chat(b"B"));
        assert_eq!(host.fingerprint(), joiner.fingerprint());
        assert_eq!(host.fingerprint().initiator_to_responder, 2);
        assert_eq!(host.fingerprint().responder_to_initiator, 1);
    }

    #[test]
    fn any_tampering_changes_the_fingerprint() {
        let honest = {
            let mut t = Transcript::new(&ROOT);
            t.append(
                Direction::InitiatorToResponder,
                TranscriptItem::Chat(b"one"),
            );
            t.append(
                Direction::InitiatorToResponder,
                TranscriptItem::Chat(b"two"),
            );
            t.fingerprint()
        };
        let reordered = {
            let mut t = Transcript::new(&ROOT);
            t.append(
                Direction::InitiatorToResponder,
                TranscriptItem::Chat(b"two"),
            );
            t.append(
                Direction::InitiatorToResponder,
                TranscriptItem::Chat(b"one"),
            );
            t.fingerprint()
        };
        let dropped = {
            let mut t = Transcript::new(&ROOT);
            t.append(
                Direction::InitiatorToResponder,
                TranscriptItem::Chat(b"one"),
            );
            t.fingerprint()
        };
        let altered = {
            let mut t = Transcript::new(&ROOT);
            t.append(
                Direction::InitiatorToResponder,
                TranscriptItem::Chat(b"one"),
            );
            t.append(
                Direction::InitiatorToResponder,
                TranscriptItem::Chat(b"twO"),
            );
            t.fingerprint()
        };
        let wrong_direction = {
            let mut t = Transcript::new(&ROOT);
            t.append(
                Direction::InitiatorToResponder,
                TranscriptItem::Chat(b"one"),
            );
            t.append(
                Direction::ResponderToInitiator,
                TranscriptItem::Chat(b"two"),
            );
            t.fingerprint()
        };
        let other_session = {
            let mut t = Transcript::new(&[8u8; 32]);
            t.append(
                Direction::InitiatorToResponder,
                TranscriptItem::Chat(b"one"),
            );
            t.append(
                Direction::InitiatorToResponder,
                TranscriptItem::Chat(b"two"),
            );
            t.fingerprint()
        };
        for tampered in [reordered, dropped, altered, wrong_direction, other_session] {
            assert_ne!(honest.digest, tampered.digest);
        }
    }

    #[test]
    fn a_chat_line_overtaking_a_file_does_not_cause_a_mismatch() {
        let digest = [9u8; 32];
        // Sender records the chat when queued, the file when acknowledged.
        let mut sender = Transcript::new(&ROOT);
        sender.append(Direction::InitiatorToResponder, TranscriptItem::Chat(b"hi"));
        sender.append(
            Direction::InitiatorToResponder,
            TranscriptItem::File(digest),
        );
        // Receiver persisted the file before the chat line arrived.
        let mut receiver = Transcript::new(&ROOT);
        receiver.append(
            Direction::InitiatorToResponder,
            TranscriptItem::File(digest),
        );
        receiver.append(Direction::InitiatorToResponder, TranscriptItem::Chat(b"hi"));
        assert_eq!(sender.fingerprint(), receiver.fingerprint());
    }

    #[test]
    fn chat_and_file_items_are_domain_separated() {
        let digest = [3u8; 32];
        let mut chat = Transcript::new(&ROOT);
        chat.append(
            Direction::InitiatorToResponder,
            TranscriptItem::Chat(&digest),
        );
        let mut file = Transcript::new(&ROOT);
        file.append(
            Direction::InitiatorToResponder,
            TranscriptItem::File(digest),
        );
        assert_ne!(chat.fingerprint().digest, file.fingerprint().digest);
    }

    #[test]
    fn digest_words_are_stable_list_words() {
        let words = digest_words(&[0u8; 32], 3);
        assert_eq!(words.len(), 3);
        assert!(words
            .iter()
            .all(|word| crate::code::word_index(word).is_some()));
        assert_eq!(words, digest_words(&[0u8; 32], 3));
    }

    #[test]
    fn matches_the_independent_reference() {
        use crate::vectors;

        let mut transcript = Transcript::new(&vectors::array("handshake.root_key"));
        let host = Direction::InitiatorToResponder;
        let joiner = Direction::ResponderToInitiator;
        transcript.append(host, TranscriptItem::Chat(b"ciao"));
        transcript.append(joiner, TranscriptItem::Chat("sì".as_bytes()));
        transcript.append(host, TranscriptItem::Chat(b""));
        transcript.append(
            host,
            TranscriptItem::File(*blake3::hash(b"a file").as_bytes()),
        );
        transcript.append(joiner, TranscriptItem::Chat(&[b'x'; 4049]));
        let digest = transcript.fingerprint().digest;
        assert_eq!(digest, vectors::array("transcript.digest"));
        assert_eq!(
            digest_words(&digest, 4).join(" "),
            vectors::text("transcript.words")
        );
    }
}
