//! Bidirectional file transfer over the isochronous tunnel.
//!
//! Flow: `FILE_OFFER` -> quota check -> `FILE_ACCEPT`/`FILE_REJECT` ->
//! `FILE_CHUNK` stream -> BLAKE3 verification -> CDR sanitisation ->
//! encrypted storage in `RamVault` -> `FILE_COMPLETE` acknowledgement.

use std::sync::Mutex;

use phantom_crypto::pq_ratchet::{
    RatchetCell, CELL_FILE_ACCEPT, CELL_FILE_CHUNK, CELL_FILE_COMPLETE, CELL_FILE_OFFER,
    CELL_FILE_REJECT,
};
use phantom_mem::{RamVault, VaultError};
use phantom_wasm_cdr::{CdrEngine, CdrKind};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::isochronous::{TunnelReceiver, TunnelSender, FILE_CHUNK_BYTES};
use crate::NetError;

/// Maximum accepted file size (matches the CDR input budget).
pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;

const STREAM_ID: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct FileOffer {
    name: String,
    size: u64,
    hash: [u8; 32],
    kind: u32,
}

/// Received and sanitised file metadata.
#[derive(Debug)]
pub struct ReceivedFile {
    /// Vault identifier.
    pub id: u64,
    /// Sanitised base name.
    pub name: String,
    /// Content class.
    pub kind: CdrKind,
    /// Image width (0 for text).
    pub width: u32,
    /// Image height (0 for text).
    pub height: u32,
    /// Verified BLAKE3 hash.
    pub hash: [u8; 32],
}

/// File transfer manager.
pub struct FileTransfer;

impl FileTransfer {
    /// Sends a file without waiting for the accept/reject round-trip.
    /// Used by the decoy peer, which must keep the conversation plausible.
    pub(crate) async fn send_unacknowledged(
        sender: &TunnelSender,
        name: &str,
        kind: CdrKind,
        bytes: &[u8],
    ) -> Result<(), NetError> {
        let hash = *blake3::hash(bytes).as_bytes();
        let offer = FileOffer {
            name: sanitize_name(name),
            size: bytes.len() as u64,
            hash,
            kind: kind.code(),
        };
        let payload = postcard::to_allocvec(&offer).map_err(|_| NetError::MalformedFrame)?;
        send_cell(sender, CELL_FILE_OFFER, payload).await?;
        for chunk in bytes.chunks(FILE_CHUNK_BYTES) {
            send_cell(sender, CELL_FILE_CHUNK, chunk.to_vec()).await?;
        }
        send_cell(sender, CELL_FILE_COMPLETE, Vec::new()).await?;
        Ok(())
    }

    /// Sends a file and returns its BLAKE3 hash.
    pub async fn send(
        sender: &TunnelSender,
        receiver: &mut TunnelReceiver,
        name: &str,
        kind: CdrKind,
        bytes: &[u8],
    ) -> Result<[u8; 32], NetError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(NetError::MalformedFrame);
        }
        let hash = *blake3::hash(bytes).as_bytes();
        let offer = FileOffer {
            name: sanitize_name(name),
            size: bytes.len() as u64,
            hash,
            kind: kind.code(),
        };
        let payload = postcard::to_allocvec(&offer).map_err(|_| NetError::MalformedFrame)?;
        send_cell(sender, CELL_FILE_OFFER, payload).await?;

        loop {
            let cell = receiver.recv().await?;
            match cell.cell_type {
                CELL_FILE_ACCEPT => break,
                CELL_FILE_REJECT => return Err(NetError::QuotaExhausted),
                _ => continue,
            }
        }

        for chunk in bytes.chunks(FILE_CHUNK_BYTES) {
            send_cell(sender, CELL_FILE_CHUNK, chunk.to_vec()).await?;
        }
        send_cell(sender, CELL_FILE_COMPLETE, Vec::new()).await?;

        loop {
            let cell = receiver.recv().await?;
            if cell.cell_type == CELL_FILE_COMPLETE {
                break;
            }
        }
        Ok(hash)
    }

    /// Receives, verifies, sanitises and stores a file in the vault.
    pub async fn receive(
        sender: &TunnelSender,
        receiver: &mut TunnelReceiver,
        vault: &Mutex<RamVault>,
        id: u64,
    ) -> Result<ReceivedFile, NetError> {
        let offer = loop {
            let cell = receiver.recv().await?;
            if cell.cell_type == CELL_FILE_OFFER {
                break postcard::from_bytes::<FileOffer>(&cell.payload)
                    .map_err(|_| NetError::MalformedFrame)?;
            }
        };
        let kind = CdrKind::from_code(offer.kind).ok_or(NetError::CdrRejected)?;
        let size = usize::try_from(offer.size).map_err(|_| NetError::MalformedFrame)?;
        if size > MAX_FILE_BYTES {
            send_cell(sender, CELL_FILE_REJECT, Vec::new()).await?;
            return Err(NetError::MalformedFrame);
        }

        let fits = {
            let vault = vault.lock().map_err(|_| NetError::VaultFailed)?;
            vault.can_fit(size)
        };
        if !fits {
            send_cell(sender, CELL_FILE_REJECT, Vec::new()).await?;
            return Err(NetError::QuotaExhausted);
        }
        send_cell(sender, CELL_FILE_ACCEPT, Vec::new()).await?;

        let mut data = Vec::with_capacity(size);
        loop {
            let cell = receiver.recv().await?;
            if cell.stream_id != STREAM_ID {
                continue;
            }
            match cell.cell_type {
                CELL_FILE_CHUNK => {
                    if data.len().saturating_add(cell.payload.len()) > MAX_FILE_BYTES {
                        data.zeroize();
                        send_cell(sender, CELL_FILE_REJECT, Vec::new()).await?;
                        return Err(NetError::MalformedFrame);
                    }
                    data.extend_from_slice(&cell.payload);
                }
                CELL_FILE_COMPLETE => break,
                CELL_FILE_REJECT => {
                    data.zeroize();
                    return Err(NetError::QuotaExhausted);
                }
                _ => continue,
            }
        }

        if data.len() != size || *blake3::hash(&data).as_bytes() != offer.hash {
            data.zeroize();
            send_cell(sender, CELL_FILE_REJECT, Vec::new()).await?;
            return Err(NetError::HashMismatch);
        }

        let output = match CdrEngine::sanitize(&data, kind) {
            Ok(output) => output,
            Err(_) => {
                data.zeroize();
                send_cell(sender, CELL_FILE_REJECT, Vec::new()).await?;
                return Err(NetError::CdrRejected);
            }
        };
        data.zeroize();

        {
            let mut vault = vault.lock().map_err(|_| NetError::VaultFailed)?;
            vault
                .insert(id, output.payload.as_slice())
                .map_err(|error| match error {
                    VaultError::QuotaExceeded { .. } => NetError::QuotaExhausted,
                    _ => NetError::VaultFailed,
                })?;
        }

        send_cell(sender, CELL_FILE_COMPLETE, Vec::new()).await?;
        Ok(ReceivedFile {
            id,
            name: sanitize_name(&offer.name),
            kind,
            width: output.width,
            height: output.height,
            hash: offer.hash,
        })
    }
}

async fn send_cell(sender: &TunnelSender, cell_type: u8, payload: Vec<u8>) -> Result<(), NetError> {
    let cell =
        RatchetCell::new(cell_type, STREAM_ID, payload).map_err(|_| NetError::RatchetFailed)?;
    sender.send(cell).await
}

fn sanitize_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("file");
    let mut out = String::with_capacity(base.len().min(128));
    for character in base
        .chars()
        .filter(|character| !character.is_control())
        .take(128)
    {
        out.push(character);
    }
    if out.is_empty() {
        "file".to_owned()
    } else {
        out
    }
}
