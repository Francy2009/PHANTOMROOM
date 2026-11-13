//! Ephemeral in-RAM Arti transport.
//!
//! The real provider builds an `arti-client` configuration whose state and
//! cache directories are RAM-backed / ephemeral and injects
//! `KS_tor_client_auth` into the onion-service client key material. The mock
//! provider gives the test-suite a deterministic, offline, millisecond-scale
//! transport with the same trait surface.

/// Default timeout for a single rendezvous request.
pub const RENDEZVOUS_TIMEOUT_SECS: u64 = 45;

/// Number of blind mailboxes contacted by the rendezvous quorum.
pub const QUORUM_SIZE: usize = 3;

/// Number of coherent replies required to proceed.
pub const QUORUM_THRESHOLD: usize = 2;

/// Maximum mailbox payload accepted by the transport (2 KiB).
pub const MAX_MAILBOX_PAYLOAD: usize = 2048;
