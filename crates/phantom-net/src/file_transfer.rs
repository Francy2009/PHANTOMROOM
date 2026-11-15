//! Bidirectional file transfer over the isochronous tunnel.
//!
//! Flow: `FILE_OFFER` -> quota check -> `FILE_ACCEPT`/`FILE_REJECT` ->
//! `FILE_CHUNK` stream -> BLAKE3 verification -> CDR sanitisation ->
//! encrypted storage in `RamVault` -> `FILE_COMPLETE` acknowledgement.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use phantom_crypto::pq_ratchet::{
    RatchetCell, CELL_FILE_ACCEPT, CELL_FILE_CHUNK, CELL_FILE_COMPLETE, CELL_FILE_OFFER,
    CELL_FILE_REJECT, CELL_PANIC_WIPE,
};
use phantom_mem::{RamVault, SecretVec, VaultError};
use phantom_wasm_cdr::{CdrEngine, CdrKind};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::isochronous::{TunnelReceiver, TunnelSender, FILE_CHUNK_BYTES};
use crate::NetError;

/// Maximum accepted file size (matches the CDR input budget).
pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum number of non-file cells buffered while a transfer is in flight.
///
/// Bounding this queue prevents a peer from exhausting memory by flooding
/// chat/control cells instead of completing the file.
pub const MAX_DEFERRED_CELLS: usize = 64;

/// Timeout for the accept/reject round-trip.
pub const FILE_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for the next file chunk or the completion acknowledgement.
pub const FILE_CHUNK_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for the initial offer while a file is expected.
pub const FILE_OFFER_TIMEOUT: Duration = Duration::from_secs(30);

const STREAM_ID: u32 = 1;

/// Buffers a non-file cell for later dispatch, enforcing a hard bound.
fn defer(deferred: &mut VecDeque<RatchetCell>, cell: RatchetCell) -> Result<(), NetError> {
    if deferred.len() >= MAX_DEFERRED_CELLS {
        return Err(NetError::Backpressure);
    }
    deferred.push_back(cell);
    Ok(())
}

/// Receives one cell with a deadline so a stalled peer cannot freeze the
/// dispatcher forever.
async fn recv_with_timeout(
    receiver: &mut TunnelReceiver,
    timeout: Duration,
) -> Result<RatchetCell, NetError> {
    tokio::time::timeout(timeout, receiver.recv())
        .await
        .map_err(|_| NetError::Timeout)?
}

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
    /// Vault identifier (assigned by the caller when the file is stored).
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
        let mut deferred = VecDeque::new();
        Self::send_with(sender, receiver, name, kind, bytes, &mut deferred).await
    }

    /// Sends a file, forwarding non-file cells to `deferred`.
    ///
    /// The caller must drain `deferred` after this function returns; this keeps
    /// chat and panic cells from being lost while a file is in flight.
    pub async fn send_with(
        sender: &TunnelSender,
        receiver: &mut TunnelReceiver,
        name: &str,
        kind: CdrKind,
        bytes: &[u8],
        deferred: &mut VecDeque<RatchetCell>,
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
            let cell = recv_with_timeout(receiver, FILE_ACCEPT_TIMEOUT).await?;
            match cell.cell_type {
                CELL_FILE_ACCEPT => break,
                CELL_FILE_REJECT => return Err(NetError::QuotaExhausted),
                _ => {
                    let panic = cell.cell_type == CELL_PANIC_WIPE;
                    defer(deferred, cell)?;
                    if panic {
                        return Err(NetError::Closed);
                    }
                }
            }
        }

        for chunk in bytes.chunks(FILE_CHUNK_BYTES) {
            send_cell(sender, CELL_FILE_CHUNK, chunk.to_vec()).await?;
        }
        send_cell(sender, CELL_FILE_COMPLETE, Vec::new()).await?;

        loop {
            let cell = recv_with_timeout(receiver, FILE_CHUNK_TIMEOUT).await?;
            match cell.cell_type {
                CELL_FILE_COMPLETE => break,
                CELL_PANIC_WIPE => {
                    defer(deferred, cell)?;
                    return Err(NetError::Closed);
                }
                _ => defer(deferred, cell)?,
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
        let mut deferred = VecDeque::new();
        let (meta, payload) = Self::receive_with(
            sender,
            receiver,
            None,
            |size| {
                vault
                    .lock()
                    .map(|vault| vault.can_fit(size))
                    .unwrap_or(false)
            },
            &mut deferred,
        )
        .await?;
        {
            let mut vault = vault.lock().map_err(|_| NetError::VaultFailed)?;
            vault
                .insert(id, payload.as_slice())
                .map_err(|error| match error {
                    VaultError::QuotaExceeded { .. } => NetError::QuotaExhausted,
                    _ => NetError::VaultFailed,
                })?;
        }
        Ok(ReceivedFile { id, ..meta })
    }

    /// Receives a file and returns its sanitised payload instead of storing it.
    ///
    /// `first` may carry a `FILE_OFFER` cell already read by the caller.
    /// Non-file cells are pushed to `deferred` for later dispatch.
    pub async fn receive_with<F>(
        sender: &TunnelSender,
        receiver: &mut TunnelReceiver,
        first: Option<RatchetCell>,
        can_fit: F,
        deferred: &mut VecDeque<RatchetCell>,
    ) -> Result<(ReceivedFile, SecretVec), NetError>
    where
        F: FnOnce(usize) -> bool,
    {
        let offer = match first {
            Some(cell) if cell.cell_type == CELL_FILE_OFFER => {
                postcard::from_bytes::<FileOffer>(&cell.payload)
                    .map_err(|_| NetError::MalformedFrame)?
            }
            Some(cell) => {
                defer(deferred, cell)?;
                read_offer(receiver, deferred).await?
            }
            None => read_offer(receiver, deferred).await?,
        };
        let kind = CdrKind::from_code(offer.kind).ok_or(NetError::CdrRejected)?;
        let size = usize::try_from(offer.size).map_err(|_| NetError::MalformedFrame)?;
        if size > MAX_FILE_BYTES || !can_fit(size) {
            send_cell(sender, CELL_FILE_REJECT, Vec::new()).await?;
            return Err(NetError::QuotaExhausted);
        }
        send_cell(sender, CELL_FILE_ACCEPT, Vec::new()).await?;

        let mut data = Vec::with_capacity(size);
        loop {
            let cell = recv_with_timeout(receiver, FILE_CHUNK_TIMEOUT).await?;
            if cell.cell_type == CELL_PANIC_WIPE {
                defer(deferred, cell)?;
                data.zeroize();
                return Err(NetError::Closed);
            }
            if cell.stream_id != STREAM_ID {
                defer(deferred, cell)?;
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
                _ => defer(deferred, cell)?,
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

        send_cell(sender, CELL_FILE_COMPLETE, Vec::new()).await?;
        Ok((
            ReceivedFile {
                id: 0,
                name: sanitize_name(&offer.name),
                kind,
                width: output.width,
                height: output.height,
                hash: offer.hash,
            },
            output.payload,
        ))
    }
}

async fn read_offer(
    receiver: &mut TunnelReceiver,
    deferred: &mut VecDeque<RatchetCell>,
) -> Result<FileOffer, NetError> {
    loop {
        let cell = recv_with_timeout(receiver, FILE_OFFER_TIMEOUT).await?;
        if cell.cell_type == CELL_FILE_OFFER {
            return postcard::from_bytes::<FileOffer>(&cell.payload)
                .map_err(|_| NetError::MalformedFrame);
        }
        defer(deferred, cell)?;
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

#[cfg(test)]
mod tests {
    use phantom_crypto::pq_ratchet::CELL_CHAT_MSG;

    use super::*;

    #[test]
    fn deferred_queue_is_bounded() {
        let mut deferred = VecDeque::new();
        for _ in 0..MAX_DEFERRED_CELLS {
            let cell = RatchetCell::new(CELL_CHAT_MSG, 0, Vec::new()).expect("cell");
            defer(&mut deferred, cell).expect("within bound");
        }
        let cell = RatchetCell::new(CELL_CHAT_MSG, 0, Vec::new()).expect("cell");
        assert!(matches!(
            defer(&mut deferred, cell),
            Err(NetError::Backpressure)
        ));
    }
}
