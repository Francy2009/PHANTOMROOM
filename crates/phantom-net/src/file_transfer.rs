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
    CELL_FILE_REJECT, CELL_PANIC_WIPE, LIVE_GAP,
};
use phantom_mem::{RamVault, SecretVec, VaultError};
use phantom_wasm_cdr::{CdrEngine, CdrKind};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::isochronous::{TunnelReceiver, TunnelRole, TunnelSender, FILE_CHUNK_BYTES};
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

/// Timeout for the receiving application to persist a sanitised file.
pub const FILE_PERSIST_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for the initial offer while a file is expected.
pub const FILE_OFFER_TIMEOUT: Duration = Duration::from_secs(30);

/// Transfer identifier used by the tunnel initiator.
pub const INITIATOR_FILE_STREAM: u32 = 1;
/// Transfer identifier used by the tunnel responder.
pub const RESPONDER_FILE_STREAM: u32 = 2;

const REJECT_BUSY: &[u8] = b"busy";

/// Returns the nonzero transfer stream owned by this tunnel role.
pub const fn local_stream(role: TunnelRole) -> u32 {
    match role {
        TunnelRole::Initiator => INITIATOR_FILE_STREAM,
        TunnelRole::Responder => RESPONDER_FILE_STREAM,
    }
}

/// Returns the nonzero transfer stream owned by the remote tunnel role.
pub const fn peer_stream(role: TunnelRole) -> u32 {
    match role {
        TunnelRole::Initiator => RESPONDER_FILE_STREAM,
        TunnelRole::Responder => INITIATOR_FILE_STREAM,
    }
}

/// Buffers a non-file cell for later dispatch, enforcing a hard bound.
fn defer(deferred: &mut VecDeque<RatchetCell>, cell: RatchetCell) -> Result<(), NetError> {
    if deferred.len() >= MAX_DEFERRED_CELLS {
        return Err(NetError::Backpressure);
    }
    deferred.push_back(cell);
    Ok(())
}

/// Preserves a panic even when the ordinary deferred-cell budget is exhausted.
fn defer_panic(deferred: &mut VecDeque<RatchetCell>, cell: RatchetCell) {
    debug_assert_eq!(cell.cell_type, CELL_PANIC_WIPE);
    deferred.push_front(cell);
}

/// Receives one cell with a deadline so a stalled peer cannot freeze the
/// dispatcher forever. The time in which the network is stopped does not
/// count.
async fn recv_with_timeout(
    receiver: &mut TunnelReceiver,
    timeout: Duration,
) -> Result<RatchetCell, NetError> {
    let start = receiver.alive();
    let mut left = timeout;
    loop {
        if let Ok(cell) = tokio::time::timeout(left, receiver.recv()).await {
            return cell;
        }
        left = timeout.saturating_sub(receiver.alive().saturating_sub(start));
        // The last cell may be a moment old.
        if left <= LIVE_GAP {
            return Err(NetError::Timeout);
        }
    }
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
        role: TunnelRole,
        name: &str,
        kind: CdrKind,
        bytes: &[u8],
    ) -> Result<(), NetError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(NetError::MalformedFrame);
        }
        let stream_id = local_stream(role);
        let hash = *blake3::hash(bytes).as_bytes();
        let offer = FileOffer {
            name: sanitize_name(name),
            size: bytes.len() as u64,
            hash,
            kind: kind.code(),
        };
        let payload = postcard::to_allocvec(&offer).map_err(|_| NetError::MalformedFrame)?;
        send_cell(sender, CELL_FILE_OFFER, stream_id, payload).await?;
        for chunk in bytes.chunks(FILE_CHUNK_BYTES) {
            send_cell(sender, CELL_FILE_CHUNK, stream_id, chunk.to_vec()).await?;
        }
        send_control(sender, CELL_FILE_COMPLETE, stream_id).await?;
        Ok(())
    }

    /// Sends a file and returns its BLAKE3 hash.
    pub async fn send(
        sender: &TunnelSender,
        receiver: &mut TunnelReceiver,
        role: TunnelRole,
        name: &str,
        kind: CdrKind,
        bytes: &[u8],
    ) -> Result<[u8; 32], NetError> {
        let mut deferred = VecDeque::new();
        Self::send_with(sender, receiver, role, name, kind, bytes, &mut deferred).await
    }

    /// Sends a file, forwarding non-file cells to `deferred`.
    ///
    /// The caller must drain `deferred` after this function returns; this keeps
    /// chat and panic cells from being lost while a file is in flight.
    pub async fn send_with(
        sender: &TunnelSender,
        receiver: &mut TunnelReceiver,
        role: TunnelRole,
        name: &str,
        kind: CdrKind,
        bytes: &[u8],
        deferred: &mut VecDeque<RatchetCell>,
    ) -> Result<[u8; 32], NetError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(NetError::MalformedFrame);
        }
        let stream_id = local_stream(role);
        let hash = *blake3::hash(bytes).as_bytes();
        let offer = FileOffer {
            name: sanitize_name(name),
            size: bytes.len() as u64,
            hash,
            kind: kind.code(),
        };
        let payload = postcard::to_allocvec(&offer).map_err(|_| NetError::MalformedFrame)?;
        send_cell(sender, CELL_FILE_OFFER, stream_id, payload).await?;

        loop {
            let cell = recv_with_timeout(receiver, FILE_ACCEPT_TIMEOUT).await?;
            match cell.cell_type {
                CELL_FILE_ACCEPT if cell.stream_id == stream_id && cell.payload.is_empty() => break,
                CELL_FILE_REJECT if cell.stream_id == stream_id && cell.payload.is_empty() => {
                    return Err(NetError::FileRefused);
                }
                CELL_FILE_REJECT if cell.stream_id == stream_id && cell.payload == REJECT_BUSY => {
                    return Err(NetError::TransferBusy);
                }
                CELL_FILE_OFFER if cell.stream_id == peer_stream(role) => {
                    send_cell(
                        sender,
                        CELL_FILE_REJECT,
                        cell.stream_id,
                        REJECT_BUSY.to_vec(),
                    )
                    .await?;
                    return Err(NetError::TransferBusy);
                }
                CELL_FILE_ACCEPT | CELL_FILE_REJECT if cell.stream_id == stream_id => {
                    return Err(NetError::MalformedFrame);
                }
                CELL_PANIC_WIPE => {
                    defer_panic(deferred, cell);
                    return Err(NetError::Closed);
                }
                _ => defer(deferred, cell)?,
            }
        }

        for chunk in bytes.chunks(FILE_CHUNK_BYTES) {
            send_cell(sender, CELL_FILE_CHUNK, stream_id, chunk.to_vec()).await?;
        }
        send_control(sender, CELL_FILE_COMPLETE, stream_id).await?;

        loop {
            let cell = recv_with_timeout(receiver, FILE_CHUNK_TIMEOUT).await?;
            match cell.cell_type {
                CELL_FILE_COMPLETE if cell.stream_id == stream_id && cell.payload.is_empty() => {
                    break;
                }
                CELL_FILE_OFFER if cell.stream_id == peer_stream(role) => {
                    send_cell(
                        sender,
                        CELL_FILE_REJECT,
                        cell.stream_id,
                        REJECT_BUSY.to_vec(),
                    )
                    .await?;
                    return Err(NetError::TransferBusy);
                }
                CELL_PANIC_WIPE => {
                    defer_panic(deferred, cell);
                    return Err(NetError::Closed);
                }
                // Refused after reading it: altered, or not what it says.
                CELL_FILE_REJECT if cell.stream_id == stream_id && cell.payload.is_empty() => {
                    return Err(NetError::FileRefused);
                }
                CELL_FILE_COMPLETE | CELL_FILE_REJECT if cell.stream_id == stream_id => {
                    return Err(NetError::MalformedFrame);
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
        role: TunnelRole,
        vault: &Mutex<RamVault>,
        id: u64,
    ) -> Result<ReceivedFile, NetError> {
        let mut deferred = VecDeque::new();
        let (meta, payload) = Self::receive_with(
            sender,
            receiver,
            role,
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
        Self::acknowledge(sender, role).await?;
        Ok(ReceivedFile { id, ..meta })
    }

    /// Rejects an offered file on the peer's transfer stream.
    pub async fn reject(sender: &TunnelSender, role: TunnelRole) -> Result<(), NetError> {
        send_control(sender, CELL_FILE_REJECT, peer_stream(role)).await
    }

    /// Acknowledges a received file after the caller has persisted its payload.
    pub async fn acknowledge(sender: &TunnelSender, role: TunnelRole) -> Result<(), NetError> {
        send_control(sender, CELL_FILE_COMPLETE, peer_stream(role)).await
    }

    /// Receives a file and returns its sanitised payload instead of storing it.
    ///
    /// `first` may carry a `FILE_OFFER` cell already read by the caller.
    /// Non-file cells are pushed to `deferred` for later dispatch. The caller
    /// must send the completion acknowledgement after persisting the payload.
    pub async fn receive_with<F>(
        sender: &TunnelSender,
        receiver: &mut TunnelReceiver,
        role: TunnelRole,
        first: Option<RatchetCell>,
        can_fit: F,
        deferred: &mut VecDeque<RatchetCell>,
    ) -> Result<(ReceivedFile, SecretVec), NetError>
    where
        F: FnOnce(usize) -> bool,
    {
        let expected_stream = peer_stream(role);
        let offer = match first {
            Some(cell)
                if cell.cell_type == CELL_FILE_OFFER && cell.stream_id == expected_stream =>
            {
                postcard::from_bytes::<FileOffer>(&cell.payload)
                    .map_err(|_| NetError::MalformedFrame)?
            }
            Some(cell) => {
                if cell.cell_type == CELL_PANIC_WIPE {
                    defer_panic(deferred, cell);
                    return Err(NetError::Closed);
                }
                defer(deferred, cell)?;
                read_offer(receiver, role, deferred).await?
            }
            None => read_offer(receiver, role, deferred).await?,
        };
        let kind = CdrKind::from_code(offer.kind).ok_or(NetError::CdrRejected)?;
        let size = usize::try_from(offer.size).map_err(|_| NetError::MalformedFrame)?;
        if size > MAX_FILE_BYTES || !can_fit(size) {
            send_control(sender, CELL_FILE_REJECT, expected_stream).await?;
            return Err(NetError::QuotaExhausted);
        }
        send_control(sender, CELL_FILE_ACCEPT, expected_stream).await?;

        let mut data = Zeroizing::new(Vec::with_capacity(size));
        loop {
            let cell = recv_with_timeout(receiver, FILE_CHUNK_TIMEOUT).await?;
            if cell.cell_type == CELL_PANIC_WIPE {
                defer_panic(deferred, cell);
                return Err(NetError::Closed);
            }
            if cell.stream_id != expected_stream {
                defer(deferred, cell)?;
                continue;
            }
            match cell.cell_type {
                CELL_FILE_CHUNK => {
                    if data.len().saturating_add(cell.payload.len()) > size {
                        send_control(sender, CELL_FILE_REJECT, expected_stream).await?;
                        return Err(NetError::MalformedFrame);
                    }
                    data.extend_from_slice(&cell.payload);
                }
                CELL_FILE_COMPLETE if cell.payload.is_empty() => break,
                CELL_FILE_COMPLETE => {
                    send_control(sender, CELL_FILE_REJECT, expected_stream).await?;
                    return Err(NetError::MalformedFrame);
                }
                CELL_FILE_REJECT if cell.payload.is_empty() => {
                    return Err(NetError::QuotaExhausted);
                }
                CELL_FILE_REJECT => {
                    send_control(sender, CELL_FILE_REJECT, expected_stream).await?;
                    return Err(NetError::MalformedFrame);
                }
                _ => defer(deferred, cell)?,
            }
        }

        if data.len() != size || *blake3::hash(&data).as_bytes() != offer.hash {
            send_control(sender, CELL_FILE_REJECT, expected_stream).await?;
            return Err(NetError::HashMismatch);
        }

        let output = match CdrEngine::sanitize(&data, kind) {
            Ok(output) => output,
            Err(_) => {
                send_control(sender, CELL_FILE_REJECT, expected_stream).await?;
                return Err(NetError::CdrRejected);
            }
        };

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
    role: TunnelRole,
    deferred: &mut VecDeque<RatchetCell>,
) -> Result<FileOffer, NetError> {
    let expected_stream = peer_stream(role);
    loop {
        let cell = recv_with_timeout(receiver, FILE_OFFER_TIMEOUT).await?;
        if cell.cell_type == CELL_PANIC_WIPE {
            defer_panic(deferred, cell);
            return Err(NetError::Closed);
        }
        if cell.cell_type == CELL_FILE_OFFER && cell.stream_id == expected_stream {
            return postcard::from_bytes::<FileOffer>(&cell.payload)
                .map_err(|_| NetError::MalformedFrame);
        }
        defer(deferred, cell)?;
    }
}

async fn send_cell(
    sender: &TunnelSender,
    cell_type: u8,
    stream_id: u32,
    payload: Vec<u8>,
) -> Result<(), NetError> {
    if stream_id == 0 {
        return Err(NetError::MalformedFrame);
    }
    let cell =
        RatchetCell::new(cell_type, stream_id, payload).map_err(|_| NetError::RatchetFailed)?;
    sender.send(cell).await
}

async fn send_control(
    sender: &TunnelSender,
    cell_type: u8,
    stream_id: u32,
) -> Result<(), NetError> {
    send_cell(sender, cell_type, stream_id, Vec::new()).await
}

/// Characters that reorder or hide the text around them: a name or a message
/// could look like another one (`photo<U+202E>gnp.exe` shows `photoexe.png`).
#[must_use]
pub const fn is_bidi_control(character: char) -> bool {
    matches!(
        character,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn sanitize_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("file");
    let mut out = String::with_capacity(base.len().min(128));
    for character in base
        .chars()
        .filter(|character| !character.is_control() && !is_bidi_control(*character))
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
    use phantom_crypto::pq_ratchet::{
        CELL_CHAT_MSG, CELL_FILE_ACCEPT, CELL_FILE_COMPLETE, CELL_FILE_OFFER, CELL_PANIC_WIPE,
    };
    use tokio::io::duplex;

    use super::*;
    use crate::isochronous::{IsochronousTunnel, MetronomeGear, TunnelConfig, TunnelTasks};
    use crate::multipath::tests::{circuit, Fault};

    fn tunnels(
        root: u8,
    ) -> (
        TunnelSender,
        TunnelReceiver,
        TunnelSender,
        TunnelReceiver,
        TunnelTasks,
        TunnelTasks,
    ) {
        let (initiator, responder) = duplex(1 << 20);
        let (initiator_connection, initiator_tasks) = IsochronousTunnel::spawn(
            initiator,
            [root; 32],
            TunnelRole::Initiator,
            TunnelConfig {
                gear: MetronomeGear::Burst,
                frame_observer: None,
            },
        );
        let (responder_connection, responder_tasks) = IsochronousTunnel::spawn(
            responder,
            [root; 32],
            TunnelRole::Responder,
            TunnelConfig {
                gear: MetronomeGear::Burst,
                frame_observer: None,
            },
        );
        let (initiator_sender, initiator_receiver) = initiator_connection.split();
        let (responder_sender, responder_receiver) = responder_connection.split();
        (
            initiator_sender,
            initiator_receiver,
            responder_sender,
            responder_receiver,
            initiator_tasks,
            responder_tasks,
        )
    }

    async fn assert_no_completion(receiver: &mut TunnelReceiver) {
        let result = tokio::time::timeout(Duration::from_millis(200), async {
            loop {
                let cell = receiver.recv().await.expect("tunnel closed");
                assert_ne!(cell.cell_type, CELL_FILE_COMPLETE, "premature completion");
            }
        })
        .await;
        assert!(result.is_err(), "completion was acknowledged early");
    }

    #[test]
    fn transfer_streams_are_nonzero_and_role_separated() {
        assert_ne!(local_stream(TunnelRole::Initiator), 0);
        assert_ne!(local_stream(TunnelRole::Responder), 0);
        assert_ne!(
            local_stream(TunnelRole::Initiator),
            local_stream(TunnelRole::Responder)
        );
        assert_eq!(
            peer_stream(TunnelRole::Initiator),
            local_stream(TunnelRole::Responder)
        );
        assert_eq!(
            peer_stream(TunnelRole::Responder),
            local_stream(TunnelRole::Initiator)
        );
    }

    #[test]
    fn panic_bypasses_a_full_deferred_queue() {
        let mut deferred = VecDeque::new();
        for _ in 0..MAX_DEFERRED_CELLS {
            deferred.push_back(RatchetCell::new(CELL_CHAT_MSG, 0, Vec::new()).expect("chat"));
        }
        let panic = RatchetCell::new(CELL_PANIC_WIPE, 0, Vec::new()).expect("panic");
        defer_panic(&mut deferred, panic);
        assert_eq!(deferred.len(), MAX_DEFERRED_CELLS + 1);
        assert_eq!(
            deferred.front().map(|cell| cell.cell_type),
            Some(CELL_PANIC_WIPE)
        );
    }

    #[tokio::test]
    async fn receive_does_not_acknowledge_before_the_caller_persists() {
        let (
            initiator_sender,
            mut initiator_receiver,
            responder_sender,
            mut responder_receiver,
            initiator_tasks,
            responder_tasks,
        ) = tunnels(31);
        let mut deferred = VecDeque::new();
        let (sent, received) = tokio::join!(
            FileTransfer::send_unacknowledged(
                &initiator_sender,
                TunnelRole::Initiator,
                "note.txt",
                CdrKind::Text,
                b"secret",
            ),
            FileTransfer::receive_with(
                &responder_sender,
                &mut responder_receiver,
                TunnelRole::Responder,
                None,
                |_| true,
                &mut deferred,
            )
        );
        sent.expect("send");
        received.expect("receive");
        assert_no_completion(&mut initiator_receiver).await;

        FileTransfer::acknowledge(&responder_sender, TunnelRole::Responder)
            .await
            .expect("acknowledge");
        let ack = tokio::time::timeout(Duration::from_secs(2), initiator_receiver.recv())
            .await
            .expect("ack timeout")
            .expect("ack");
        assert_eq!(ack.cell_type, CELL_FILE_COMPLETE);
        assert_eq!(ack.stream_id, INITIATOR_FILE_STREAM);
        initiator_tasks.abort();
        responder_tasks.abort();
    }

    #[tokio::test]
    async fn failed_vault_insert_does_not_acknowledge_the_file() {
        let (
            initiator_sender,
            mut initiator_receiver,
            responder_sender,
            mut responder_receiver,
            initiator_tasks,
            responder_tasks,
        ) = tunnels(32);
        let vault = Mutex::new(RamVault::new(1 << 20).expect("vault"));
        vault.lock().expect("vault lock").wipe();
        let (sent, received) = tokio::join!(
            FileTransfer::send_unacknowledged(
                &initiator_sender,
                TunnelRole::Initiator,
                "note.txt",
                CdrKind::Text,
                b"secret",
            ),
            FileTransfer::receive(
                &responder_sender,
                &mut responder_receiver,
                TunnelRole::Responder,
                &vault,
                7,
            )
        );
        sent.expect("send");
        assert!(matches!(received, Err(NetError::VaultFailed)));
        assert_no_completion(&mut initiator_receiver).await;
        initiator_tasks.abort();
        responder_tasks.abort();
    }

    #[tokio::test]
    async fn sender_ignores_control_cells_for_the_opposite_direction() {
        let (
            initiator_sender,
            mut initiator_receiver,
            responder_sender,
            mut responder_receiver,
            initiator_tasks,
            responder_tasks,
        ) = tunnels(33);
        let responder = tokio::spawn(async move {
            let offer = responder_receiver.recv().await.expect("offer");
            assert_eq!(offer.cell_type, CELL_FILE_OFFER);
            assert_eq!(offer.stream_id, INITIATOR_FILE_STREAM);
            send_control(&responder_sender, CELL_FILE_ACCEPT, RESPONDER_FILE_STREAM)
                .await
                .expect("wrong-direction accept");
            send_control(&responder_sender, CELL_FILE_ACCEPT, INITIATOR_FILE_STREAM)
                .await
                .expect("accept");
            loop {
                let cell = responder_receiver.recv().await.expect("file cell");
                if cell.cell_type == CELL_FILE_COMPLETE {
                    assert_eq!(cell.stream_id, INITIATOR_FILE_STREAM);
                    break;
                }
            }
            send_control(&responder_sender, CELL_FILE_COMPLETE, RESPONDER_FILE_STREAM)
                .await
                .expect("wrong-direction completion");
            send_control(&responder_sender, CELL_FILE_COMPLETE, INITIATOR_FILE_STREAM)
                .await
                .expect("completion");
        });
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            FileTransfer::send(
                &initiator_sender,
                &mut initiator_receiver,
                TunnelRole::Initiator,
                "note.txt",
                CdrKind::Text,
                b"secret",
            ),
        )
        .await
        .expect("transfer timeout")
        .expect("transfer");
        assert_eq!(result, *blake3::hash(b"secret").as_bytes());
        responder.await.expect("responder");
        initiator_tasks.abort();
        responder_tasks.abort();
    }

    #[tokio::test]
    async fn simultaneous_sends_fail_fast_instead_of_deadlocking() {
        let (
            initiator_sender,
            mut initiator_receiver,
            responder_sender,
            mut responder_receiver,
            initiator_tasks,
            responder_tasks,
        ) = tunnels(34);
        let (initiator, responder) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                FileTransfer::send(
                    &initiator_sender,
                    &mut initiator_receiver,
                    TunnelRole::Initiator,
                    "initiator.txt",
                    CdrKind::Text,
                    b"initiator",
                ),
                FileTransfer::send(
                    &responder_sender,
                    &mut responder_receiver,
                    TunnelRole::Responder,
                    "responder.txt",
                    CdrKind::Text,
                    b"responder",
                ),
            )
        })
        .await
        .expect("simultaneous transfer timeout");
        assert!(matches!(initiator, Err(NetError::TransferBusy)));
        assert!(matches!(responder, Err(NetError::TransferBusy)));
        initiator_tasks.abort();
        responder_tasks.abort();
    }

    /// The slowest speed sends four cells a second: the pieces of a file must
    /// not pile up in a queue longer than the wait for the confirmation, nor
    /// make a message wait for them.
    #[tokio::test(start_paused = true)]
    async fn a_file_at_the_slowest_speed_is_confirmed_and_lets_messages_pass() {
        const PIECES: usize = 160;
        let (sender, mut receiver, remote_sender, mut remote_receiver, _local, _remote) =
            tunnels(35);
        sender.set_gear(MetronomeGear::Stealth).await.expect("gear");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let contents = vec![7u8; PIECES * FILE_CHUNK_BYTES];
        let remote = async {
            let mut pieces = 0;
            let mut message = None;
            loop {
                let cell = remote_receiver.recv().await.expect("cell");
                match cell.cell_type {
                    CELL_FILE_OFFER => {
                        assert_eq!(pieces, 0, "the offer comes first");
                        send_control(&remote_sender, CELL_FILE_ACCEPT, cell.stream_id)
                            .await
                            .expect("accept");
                    }
                    CELL_FILE_CHUNK => pieces += 1,
                    CELL_CHAT_MSG => message = Some((pieces, tokio::time::Instant::now())),
                    CELL_FILE_COMPLETE => break,
                    other => panic!("cell {other}"),
                }
            }
            assert_eq!(pieces, PIECES);
            FileTransfer::acknowledge(&remote_sender, TunnelRole::Responder)
                .await
                .expect("acknowledge");
            message.expect("message")
        };
        let writer = sender.clone();
        let (sent, (pieces, arrived), written) = tokio::join!(
            FileTransfer::send(
                &sender,
                &mut receiver,
                TunnelRole::Initiator,
                "lungo.txt",
                CdrKind::Text,
                &contents,
            ),
            remote,
            async {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let chat = RatchetCell::new(CELL_CHAT_MSG, 0, b"ciao".to_vec()).expect("cell");
                writer.send(chat).await.expect("send");
                tokio::time::Instant::now()
            }
        );
        assert_eq!(
            sent.expect("confirmed"),
            *blake3::hash(&contents).as_bytes()
        );
        assert!(
            (40..80).contains(&pieces),
            "in the middle of the file: {pieces}"
        );
        assert!(arrived - written < Duration::from_secs(1));
    }

    /// A stop of the network counts neither for who sends nor for who
    /// receives, at the offer, in the middle and at the confirmation. A person
    /// who is there and does not answer does.
    #[tokio::test(start_paused = true)]
    async fn a_file_survives_a_stop_of_the_network() {
        let contents = vec![7u8; 100 * FILE_CHUNK_BYTES];
        // Pieces received before the stop. The other end takes some time to
        // answer, so the waits have already begun when the network stops.
        for (before, thinking) in [(0, 15), (50, 0), (100, 15)] {
            let (host, joiner, circuit) = circuit(Duration::from_millis(80));
            let tunnel = |stream, role| {
                IsochronousTunnel::spawn(stream, [37; 32], role, TunnelConfig::default())
            };
            let (host, _host_tasks) = tunnel(host, TunnelRole::Initiator);
            let (joiner, _joiner_tasks) = tunnel(joiner, TunnelRole::Responder);
            let (sender, mut receiver) = host.split();
            let (remote_sender, mut remote_receiver) = joiner.split();
            let stop = move || {
                let circuit = circuit.clone();
                async move {
                    tokio::time::sleep(Duration::from_secs(thinking)).await;
                    circuit.set(Fault::Frozen);
                    tokio::time::sleep(Duration::from_secs(45)).await;
                    circuit.set(Fault::None);
                }
            };
            let remote = async {
                let mut pieces = 0;
                loop {
                    let cell = recv_with_timeout(&mut remote_receiver, FILE_CHUNK_TIMEOUT)
                        .await
                        .expect("the person who receives keeps waiting");
                    match cell.cell_type {
                        CELL_FILE_OFFER => {
                            if before == 0 {
                                stop().await;
                            }
                            send_control(&remote_sender, CELL_FILE_ACCEPT, cell.stream_id)
                                .await
                                .expect("accept");
                        }
                        CELL_FILE_CHUNK => {
                            pieces += 1;
                            if pieces == before && before < 100 {
                                tokio::spawn(stop());
                            }
                        }
                        CELL_FILE_COMPLETE => break,
                        other => panic!("cell {other}"),
                    }
                }
                if before == 100 {
                    stop().await;
                }
                FileTransfer::acknowledge(&remote_sender, TunnelRole::Responder)
                    .await
                    .expect("acknowledge");
            };
            let (sent, ()) = tokio::join!(
                FileTransfer::send(
                    &sender,
                    &mut receiver,
                    TunnelRole::Initiator,
                    "lungo.txt",
                    CdrKind::Text,
                    &contents,
                ),
                remote
            );
            sent.unwrap_or_else(|error| panic!("stopped after {before} pieces: {error}"));

            // Nobody answers, although the network works.
            let asked = tokio::time::Instant::now();
            let unanswered = FileTransfer::send(
                &sender,
                &mut receiver,
                TunnelRole::Initiator,
                "ignorato.txt",
                CdrKind::Text,
                b"ciao",
            )
            .await;
            assert!(matches!(unanswered, Err(NetError::Timeout)));
            assert_eq!(asked.elapsed().as_secs(), FILE_ACCEPT_TIMEOUT.as_secs());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_file_refused_after_reading_it_is_reported_at_once() {
        let (sender, mut receiver, remote_sender, mut remote_receiver, _local, _remote) =
            tunnels(36);
        let mut deferred = VecDeque::new();
        let before = tokio::time::Instant::now();
        let (sent, received) = tokio::join!(
            FileTransfer::send(
                &sender,
                &mut receiver,
                TunnelRole::Initiator,
                "foto.png",
                CdrKind::Png,
                b"not a picture",
            ),
            FileTransfer::receive_with(
                &remote_sender,
                &mut remote_receiver,
                TunnelRole::Responder,
                None,
                |_| true,
                &mut deferred,
            )
        );
        assert!(matches!(received, Err(NetError::CdrRejected)));
        assert!(matches!(sent, Err(NetError::FileRefused)), "{sent:?}");
        assert!(before.elapsed() < Duration::from_secs(5));
    }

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

    #[test]
    fn a_received_name_shows_what_it_is() {
        assert_eq!(sanitize_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_name("C:\\Users\\a\\b.txt"), "b.txt");
        assert_eq!(sanitize_name("a\x1b[2J\n\u{9b}b"), "a[2Jb");
        // Would show as "photoexe.png".
        assert_eq!(sanitize_name("photo\u{202E}gnp.exe"), "photognp.exe");
        assert_eq!(sanitize_name("a\u{200B}\u{2066}b\u{FEFF}"), "ab");
        assert_eq!(sanitize_name("\u{202E}"), "file");
        assert_eq!(sanitize_name("dir/"), "file");
        assert_eq!(sanitize_name(&"è".repeat(500)).chars().count(), 128);
    }
}
