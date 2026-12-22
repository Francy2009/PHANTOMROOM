//! # phantom-net
//!
//! Network layer of PHANTOMROOM:
//!
//! * [`cell`] — the universal exact-4096-byte wire cell;
//! * [`tor_engine`] — ephemeral in-RAM Arti transport;
//! * [`isochronous`] — constant-rate pull-based 4096-byte tunnel;
//! * [`multipath`] — the same tunnel over three circuits, two of which are
//!   enough;
//! * [`decoy_loop`] — plausible-deniability decoy peer.
#![forbid(unsafe_code)]

pub mod cell;
pub mod decoy_loop;
pub mod file_transfer;
pub mod isochronous;
pub mod multipath;
pub mod pluggable;
#[cfg(all(feature = "test-network", target_os = "linux"))]
mod test_network;
pub mod tor_engine;
#[cfg(test)]
#[path = "../../phantom-crypto/testdata/vectors.rs"]
mod vectors;

pub use cell::{
    Cell, CellType, CELL_CIPHERTEXT_LEN, CELL_DATA_LEN, CELL_HEADER_LEN, CELL_NONCE_LEN,
    CELL_TAG_LEN, CELL_WIRE_LEN,
};
pub use decoy_loop::{DecoyPeerActor, DecoyTasks, DECOY_DOCUMENT_COUNT};
pub use file_transfer::{
    FileTransfer, ReceivedFile, FILE_PERSIST_TIMEOUT, INITIATOR_FILE_STREAM, MAX_FILE_BYTES,
    RESPONDER_FILE_STREAM,
};
pub use isochronous::{
    IsochronousTunnel, MetronomeGear, TunnelConfig, TunnelConnection, TunnelReceiver, TunnelRole,
    TunnelSender, TunnelTasks, BALANCED_BYTES_PER_SEC, BURST_BYTES_PER_SEC, FILE_CHUNK_BYTES,
    SILENCE_ALERT, STEALTH_BYTES_PER_SEC,
};
pub use multipath::{
    BoxedPath, MultipathStream, MultipathTunnel, PathAcceptor, PathDialer, PathStatus,
};
pub use tor_engine::{
    onion_address_from_seed, ArtiTorProvider, OnionEndpoint, OnionService, RENDEZVOUS_TIMEOUT_SECS,
};

/// Network-layer failures shared by the transport, tunnel and decoy.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("transport initialisation failed: {0}")]
    TransportInit(&'static str),
    #[error("transport endpoint unreachable")]
    Unreachable,
    #[error("transport request timed out")]
    Timeout,
    #[error("malformed transport frame")]
    MalformedFrame,
    #[error("ratchet failure")]
    RatchetFailed,
    #[error("CDR rejected file")]
    CdrRejected,
    #[error("vault operation failed")]
    VaultFailed,
    #[error("cell payload of {0} bytes exceeds capacity")]
    CellPayloadTooLarge(usize),
    #[error("invalid cell length: expected {expected}, got {got}")]
    CellInvalidLength { expected: usize, got: usize },
    #[error("unknown cell type 0x{0:02X}")]
    UnknownCellType(u8),
    #[error("tunnel transport closed")]
    Closed,
    #[error("tunnel backpressure deadline exceeded")]
    Backpressure,
    #[error("file transfer rejected: vault quota exhausted")]
    QuotaExhausted,
    #[error("the other side refused the file")]
    FileRefused,
    #[error("peer is busy with another file transfer")]
    TransferBusy,
    #[error("file transfer hash mismatch")]
    HashMismatch,
    #[error("a path could not be authenticated")]
    PathRejected,
    #[error("fewer than two paths could be opened")]
    TooFewPaths,
}
