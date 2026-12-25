//! # phantom-net
//!
//! Network layer of PHANTOMROOM:
//!
//! * [`tor_engine`] — ephemeral in-RAM Arti transport;
//! * [`isochronous`] — constant-rate pull-based 4096-byte tunnel;
//! * [`multipath`] — the same tunnel over three circuits, two of which are
//!   enough;
//! * [`decoy_loop`] — the peer of the practice room (`--demo`).
#![forbid(unsafe_code)]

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

pub use decoy_loop::{DecoyPeerActor, DecoyTasks, DECOY_DOCUMENT_COUNT};
pub use file_transfer::{
    clean_name, FileTransfer, IncomingFile, ReceivedFile, FILE_PERSIST_TIMEOUT, MAX_FILE_BYTES,
    MAX_NAME_CHARS,
};
pub use isochronous::{
    IsochronousTunnel, MetronomeGear, TunnelConfig, TunnelConnection, TunnelEnd, TunnelReceiver,
    TunnelRole, TunnelSender, TunnelTasks, BALANCED_BYTES_PER_SEC, BURST_BYTES_PER_SEC,
    FILE_CHUNK_BYTES, SILENCE_ALERT, STEALTH_BYTES_PER_SEC,
};
pub use multipath::{
    BoxedPath, MultipathStream, MultipathTunnel, PathAcceptor, PathDialer, PathStatus,
};
pub use tor_engine::{
    onion_address_from_seed, ArtiTorProvider, OnionClient, OnionService, RENDEZVOUS_TIMEOUT_SECS,
};

/// Network-layer failures shared by the transport, tunnel and decoy. The
/// messages are shown to the person.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    /// Tor could not be started, or not the part of it named here.
    #[error("Tor non si è avviato ({0})")]
    TransportInit(&'static str),
    /// Nobody answers at the address that comes from the code.
    #[error(
        "nessuno risponde a questo codice: è scaduto o già usato, oppure l'altra persona non è \
         più online"
    )]
    Unreachable,
    #[error("la rete Tor non ha risposto in tempo")]
    Timeout,
    #[error("dati non validi")]
    MalformedFrame,
    #[error("cifratura non riuscita")]
    RatchetFailed,
    #[error("il contenuto non è quello dichiarato, oppure è danneggiato")]
    CdrRejected,
    #[error("memoria protetta non disponibile")]
    VaultFailed,
    #[error("la connessione si è chiusa")]
    Closed,
    #[error("la rete è troppo lenta")]
    Backpressure,
    #[error("spazio esaurito")]
    QuotaExhausted,
    #[error("rifiutato dall'altra parte")]
    FileRefused,
    #[error("è in corso il trasferimento di un altro file")]
    TransferBusy,
    #[error("è arrivato danneggiato")]
    HashMismatch,
    #[error("un percorso non è autentico")]
    PathRejected,
    #[error("non è stato possibile aprire almeno due percorsi")]
    TooFewPaths,
}
