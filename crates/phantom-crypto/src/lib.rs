//! # phantom-crypto
//!
//! Cryptographic core of PHANTOMROOM:
//!
//! * high-entropy ten-word room codes ([`code`]);
//! * Shamir 2-of-3 secret sharing ([`shamir`]);
//! * per-cell 2-of-3 sharing and authentication of the multi-path tunnel
//!   ([`multipath`]);
//! * hybrid X25519 + ML-KEM-768 handshake and SAS derivation ([`handshake`]);
//! * continuous post-quantum double ratchet for 4096-byte cells
//!   ([`pq_ratchet`]);
//! * words that two people compare by voice ([`spoken`]).
//!
//! The crate is pure computation: it performs no I/O and never persists a
//! secret. Keys are wiped as soon as they are used, stack included ([`key`]).
#![forbid(unsafe_code)]

mod aead;
mod pq;

pub mod code;
pub mod handshake;
pub mod key;
pub mod multipath;
pub mod pq_ratchet;
pub mod shamir;
pub mod spoken;
pub mod transcript;

#[cfg(test)]
#[path = "../testdata/vectors.rs"]
mod vectors;

pub use code::{CodeError, RoomCode};
pub use handshake::{
    HandshakeError, HandshakeInit, HandshakeResp, HandshakeReveal, HandshakeSecrets, SasCode,
    TorClientAuth,
};
pub use key::Key;
pub use pq_ratchet::{
    DecryptOutcome, PqDoubleRatchet, RatchetCell, RatchetCheckpoint, RatchetError,
};
