//! Plausible-deniability decoy peer.
//!
//! When the user starts a session with the configured decoy code, a local
//! `DecoyPeerActor` answers the handshake, confirms the SAS, keeps the
//! isochronous 4096-byte heartbeat and exchanges plausible generic work
//! messages. Protocol-level traffic is indistinguishable from a real room.

/// Number of innocuous documents offered by the decoy peer.
pub const DECOY_DOCUMENT_COUNT: usize = 2;
