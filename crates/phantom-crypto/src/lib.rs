//! # phantom-crypto
//!
//! Cryptographic core of PHANTOMROOM:
//!
//! * high-entropy ten-word room codes ([`code`]);
//! * adaptive BLAKE3 proof-of-work ([`pow`]);
//! * authenticated Shamir 2-of-3 secret sharing ([`shamir`]);
//! * per-cell 2-of-3 sharing and authentication of the multi-path tunnel
//!   ([`multipath`]);
//! * hybrid X25519 + ML-KEM-768 handshake and SAS derivation ([`handshake`]);
//! * continuous post-quantum double ratchet for 4096-byte cells
//!   ([`pq_ratchet`]).
//!
//! The crate is pure computation: it performs no I/O and never persists a
//! secret. All secret material is wrapped in `zeroize` types by the
//! implementations.
#![forbid(unsafe_code)]

mod aead;
mod pq;

pub mod code;
pub mod handshake;
pub mod multipath;
pub mod pow;
pub mod pq_ratchet;
pub mod shamir;
pub mod transcript;

#[cfg(test)]
#[path = "../testdata/vectors.rs"]
mod vectors;

pub use code::{CodeError, RoomCode};
pub use handshake::{
    HandshakeError, HandshakeInit, HandshakeResp, HandshakeReveal, HandshakeSecrets, PakeState,
    SasCode, TorClientAuth,
};
pub use pow::{PowError, PowProof};
pub use pq_ratchet::{
    DecryptOutcome, PqDoubleRatchet, RatchetCell, RatchetCheckpoint, RatchetError,
};
pub use shamir::ShamirError;
