//! # phantom-mailboxd
//!
//! Stateless blind rendezvous mailbox. The relay keeps at most
//! [`MAX_SLOTS`] slots of [`MAX_SLOT_BYTES`] in RAM, evicts them after
//! [`SLOT_TTL`] and accepts a write only when the BLAKE3 proof-of-work bound to
//! the slot tag and current minute verifies.
//!
//! The daemon never touches disk, never logs IP addresses or payloads and
//! never stores plaintext metadata.

use std::time::Duration;

/// Maximum number of concurrently active slots.
pub const MAX_SLOTS: usize = 10_000;

/// Maximum payload stored in one slot (2 KiB).
pub const MAX_SLOT_BYTES: usize = 2048;

/// Slot time-to-live.
pub const SLOT_TTL: Duration = Duration::from_secs(120);

/// Interval of the background TTL sweeper.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Relay failures.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RelayError {
    /// The proof-of-work is missing or invalid.
    #[error("invalid proof-of-work")]
    InvalidPow,
    /// The payload exceeds [`MAX_SLOT_BYTES`].
    #[error("payload exceeds the 2 KiB slot limit")]
    PayloadTooLarge,
    /// No slot exists for the requested tag.
    #[error("slot not found")]
    NotFound,
    /// The relay is at capacity and cannot evict a slot.
    #[error("relay capacity exhausted")]
    CapacityExhausted,
    /// The slot tag is malformed.
    #[error("malformed slot tag")]
    MalformedTag,
}

/// Crate version as compiled into the binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
