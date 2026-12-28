//! Bidirectional file transfer over the isochronous tunnel.
//!
//! Flow: `FILE_OFFER` -> quota check -> `FILE_ACCEPT`/`FILE_REJECT` ->
//! `FILE_CHUNK` stream -> BLAKE3 verification -> CDR sanitisation ->
//! encrypted storage in `RamVault` -> `FILE_COMPLETE` acknowledgement.
//!
//! Every file has a number ([`TunnelRole::is_peer_transfer`]), carried by all
//! the cells about it: an answer that comes late, about a file nobody waits for
//! any more, cannot be taken for the answer about the next one.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use phantom_crypto::pq_ratchet::{
    RatchetCell, CELL_FILE_ACCEPT, CELL_FILE_CHUNK, CELL_FILE_COMPLETE, CELL_FILE_OFFER,
    CELL_FILE_REJECT, CELL_PANIC_WIPE, LIVE_GAP,
};
use phantom_mem::{RamVault, SecretVec, VaultError};
use phantom_wasm_cdr::{CdrEngine, CdrError, CdrKind, CdrOutput};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::isochronous::{TunnelReceiver, TunnelSender, FILE_CHUNK_BYTES, STEALTH_BYTES_PER_SEC};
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

/// Timeout for the next file chunk.
pub const FILE_CHUNK_TIMEOUT: Duration = Duration::from_secs(30);

/// Bytes per second below which a file is given up, a quarter of the slowest
/// gear. Without a limit, whoever sends an empty piece now and then would keep
/// both people from exchanging files for as long as they like.
pub const MIN_FILE_BYTES_PER_SEC: u64 = STEALTH_BYTES_PER_SEC / 4;

/// Timeout for the receiving application to persist a sanitised file.
pub const FILE_PERSIST_TIMEOUT: Duration = Duration::from_secs(20);

/// Timeout for the completion acknowledgement. Whoever receives has to clean
/// the file and to store it first: giving up before them would leave the two
/// people with different ideas of what arrived.
pub const FILE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(60);

/// Timeout for the initial offer while a file is expected.
pub const FILE_OFFER_TIMEOUT: Duration = Duration::from_secs(30);

const REJECT_BUSY: &[u8] = b"busy";

/// Buffers a non-file cell for later dispatch, enforcing a hard bound.
fn defer(deferred: &mut VecDeque<RatchetCell>, cell: RatchetCell) -> Result<(), NetError> {
    if deferred.len() >= MAX_DEFERRED_CELLS {
        return Err(NetError::Backpressure);
    }
    deferred.push_back(cell);
    Ok(())
}

/// Cells of a transfer other than the current one: nobody waits for them.
fn is_leftover(cell: &RatchetCell) -> bool {
    matches!(
        cell.cell_type,
        CELL_FILE_ACCEPT | CELL_FILE_REJECT | CELL_FILE_CHUNK | CELL_FILE_COMPLETE
    )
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
    let end = receiver.alive() + timeout;
    recv_until(receiver, end).await
}

/// Like [`recv_with_timeout`], up to a moment on the clock of
/// [`TunnelReceiver::alive`]. For a wait of more than one cell: those that mean
/// nothing must not make it longer.
async fn recv_until(receiver: &mut TunnelReceiver, end: Duration) -> Result<RatchetCell, NetError> {
    loop {
        let left = end.saturating_sub(receiver.alive());
        // The last cell may be a moment old.
        if left <= LIVE_GAP {
            return Err(NetError::Timeout);
        }
        if let Ok(cell) = tokio::time::timeout(left, receiver.recv()).await {
            return cell;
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

impl FileOffer {
    /// The offer of `bytes`, encoded.
    fn encode(name: &str, kind: CdrKind, bytes: &[u8]) -> Result<([u8; 32], Vec<u8>), NetError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(NetError::MalformedFrame);
        }
        let hash = *blake3::hash(bytes).as_bytes();
        let offer = Self {
            name: clean_name(name),
            size: bytes.len() as u64,
            hash,
            kind: kind.code(),
        };
        let payload = postcard::to_allocvec(&offer).map_err(|_| NetError::MalformedFrame)?;
        Ok((hash, payload))
    }

    /// What is offered, if it makes sense.
    fn decode(payload: &[u8]) -> Result<(Self, CdrKind, usize), NetError> {
        let offer: Self = postcard::from_bytes(payload).map_err(|_| NetError::MalformedFrame)?;
        let kind = CdrKind::from_code(offer.kind).ok_or(NetError::CdrRejected)?;
        let size = usize::try_from(offer.size).map_err(|_| NetError::MalformedFrame)?;
        Ok((offer, kind, size))
    }
}

/// Received and sanitised file metadata.
#[derive(Debug)]
pub struct ReceivedFile {
    /// Number of the transfer, to answer about it (see
    /// [`FileTransfer::acknowledge`] and [`FileTransfer::reject`]).
    pub transfer: u32,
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

/// A file that is arriving, as the other person describes it: nothing of this
/// has been checked yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingFile {
    /// Sanitised base name.
    pub name: String,
    /// Content class.
    pub kind: CdrKind,
    /// Size of all of it, in bytes.
    pub size: usize,
    /// What has already arrived, in bytes.
    pub received: usize,
}

impl IncomingFile {
    /// How much has arrived, out of a hundred. Only a file that is all here
    /// has a hundred.
    #[must_use]
    pub fn percent(&self) -> u8 {
        (self.received as u64 * 100)
            .checked_div(self.size as u64)
            .and_then(|percent| u8::try_from(percent).ok())
            .map_or(100, |percent| percent.min(100))
    }
}

/// File transfer manager.
pub struct FileTransfer;

impl FileTransfer {
    /// Sends a file without waiting for the accept/reject round-trip, and
    /// returns its number. Used by the peer of the practice room, which does not
    /// wait for the person.
    pub(crate) async fn send_unacknowledged(
        sender: &TunnelSender,
        name: &str,
        kind: CdrKind,
        bytes: &[u8],
    ) -> Result<u32, NetError> {
        let transfer = sender.next_transfer();
        let (_, offer) = FileOffer::encode(name, kind, bytes)?;
        send_cell(sender, CELL_FILE_OFFER, transfer, offer).await?;
        Self::send_contents(sender, transfer, bytes).await?;
        Ok(transfer)
    }

    async fn send_contents(
        sender: &TunnelSender,
        transfer: u32,
        bytes: &[u8],
    ) -> Result<(), NetError> {
        for chunk in bytes.chunks(FILE_CHUNK_BYTES) {
            send_cell(sender, CELL_FILE_CHUNK, transfer, chunk.to_vec()).await?;
        }
        send_control(sender, CELL_FILE_COMPLETE, transfer).await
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
        let transfer = sender.next_transfer();
        let (hash, offer) = FileOffer::encode(name, kind, bytes)?;
        send_cell(sender, CELL_FILE_OFFER, transfer, offer).await?;

        let end = receiver.alive() + FILE_ACCEPT_TIMEOUT;
        loop {
            let cell = recv_until(receiver, end).await?;
            let is_current = cell.stream_id == transfer;
            match cell.cell_type {
                CELL_FILE_ACCEPT if is_current && cell.payload.is_empty() => break,
                CELL_FILE_REJECT if is_current && cell.payload.is_empty() => {
                    return Err(NetError::FileRefused);
                }
                CELL_FILE_REJECT if is_current && cell.payload == REJECT_BUSY => {
                    return Err(NetError::TransferBusy);
                }
                CELL_FILE_ACCEPT | CELL_FILE_REJECT if is_current => {
                    return Err(NetError::MalformedFrame);
                }
                // Both people offer a file at the same moment.
                CELL_FILE_OFFER if sender.role().is_peer_transfer(cell.stream_id) => {
                    let busy = REJECT_BUSY.to_vec();
                    send_cell(sender, CELL_FILE_REJECT, cell.stream_id, busy).await?;
                    return Err(NetError::TransferBusy);
                }
                CELL_PANIC_WIPE => {
                    defer_panic(deferred, cell);
                    return Err(NetError::Closed);
                }
                _ if is_leftover(&cell) => {}
                _ => defer(deferred, cell)?,
            }
        }

        Self::send_contents(sender, transfer, bytes).await?;

        let end = receiver.alive() + FILE_CONFIRM_TIMEOUT;
        loop {
            let cell = recv_until(receiver, end).await?;
            let is_current = cell.stream_id == transfer;
            match cell.cell_type {
                CELL_FILE_COMPLETE if is_current && cell.payload.is_empty() => break,
                // Refused after reading it: altered, or not what it says.
                CELL_FILE_REJECT if is_current && cell.payload.is_empty() => {
                    return Err(NetError::FileRefused);
                }
                CELL_FILE_COMPLETE | CELL_FILE_REJECT if is_current => {
                    return Err(NetError::MalformedFrame);
                }
                CELL_PANIC_WIPE => {
                    defer_panic(deferred, cell);
                    return Err(NetError::Closed);
                }
                _ if is_leftover(&cell) => {}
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
            |_| {},
            &mut deferred,
        )
        .await?;
        let stored = vault
            .lock()
            .map_err(|_| NetError::VaultFailed)
            .and_then(|mut vault| {
                vault
                    .insert(id, payload.as_slice())
                    .map_err(|error| match error {
                        VaultError::QuotaExceeded { .. } => NetError::QuotaExhausted,
                        _ => NetError::VaultFailed,
                    })
            });
        if let Err(error) = stored {
            Self::reject(sender, meta.transfer).await?;
            return Err(error);
        }
        Self::acknowledge(sender, meta.transfer).await?;
        Ok(ReceivedFile { id, ..meta })
    }

    /// Refuses the other person's file number `transfer`.
    pub async fn reject(sender: &TunnelSender, transfer: u32) -> Result<(), NetError> {
        send_control(sender, CELL_FILE_REJECT, transfer).await
    }

    /// Acknowledges the other person's file number `transfer`, once the caller
    /// has persisted its payload.
    pub async fn acknowledge(sender: &TunnelSender, transfer: u32) -> Result<(), NetError> {
        send_control(sender, CELL_FILE_COMPLETE, transfer).await
    }

    /// Receives a file and returns its sanitised payload instead of storing it.
    ///
    /// `first` may carry a `FILE_OFFER` cell already read by the caller.
    /// `progress` is told about the file when it is offered, and then each time
    /// that another hundredth of it has arrived.
    /// Non-file cells are pushed to `deferred` for later dispatch. The caller
    /// must send the completion acknowledgement after persisting the payload.
    /// If this fails, the other person has already been told.
    pub async fn receive_with<F>(
        sender: &TunnelSender,
        receiver: &mut TunnelReceiver,
        first: Option<RatchetCell>,
        can_fit: F,
        progress: impl FnMut(&IncomingFile),
        deferred: &mut VecDeque<RatchetCell>,
    ) -> Result<(ReceivedFile, SecretVec), NetError>
    where
        F: FnOnce(usize) -> bool,
    {
        let offer = read_offer(sender, receiver, first, deferred).await?;
        let transfer = offer.stream_id;
        let received =
            Self::receive_contents(sender, receiver, &offer, can_fit, progress, deferred).await;
        match &received {
            Ok(_) | Err(NetError::Closed) => {}
            Err(_) => Self::reject(sender, transfer).await?,
        }
        received
    }

    async fn receive_contents(
        sender: &TunnelSender,
        receiver: &mut TunnelReceiver,
        offer: &RatchetCell,
        can_fit: impl FnOnce(usize) -> bool,
        mut progress: impl FnMut(&IncomingFile),
        deferred: &mut VecDeque<RatchetCell>,
    ) -> Result<(ReceivedFile, SecretVec), NetError> {
        let transfer = offer.stream_id;
        let (offer, kind, size) = FileOffer::decode(&offer.payload)?;
        let mut incoming = IncomingFile {
            name: clean_name(&offer.name),
            kind,
            size,
            received: 0,
        };
        progress(&incoming);
        if size > MAX_FILE_BYTES || !can_fit(size) {
            return Err(NetError::QuotaExhausted);
        }
        send_control(sender, CELL_FILE_ACCEPT, transfer).await?;

        let mut data = Zeroizing::new(Vec::with_capacity(size));
        let start = receiver.alive();
        loop {
            let earned = Duration::from_secs(data.len() as u64 / MIN_FILE_BYTES_PER_SEC);
            let end = (start + earned).min(receiver.alive()) + FILE_CHUNK_TIMEOUT;
            let cell = recv_until(receiver, end).await?;
            let is_current = cell.stream_id == transfer;
            match cell.cell_type {
                CELL_FILE_CHUNK if is_current && cell.payload.is_empty() => {
                    return Err(NetError::MalformedFrame);
                }
                CELL_FILE_CHUNK if is_current => {
                    if data.len().saturating_add(cell.payload.len()) > size {
                        return Err(NetError::MalformedFrame);
                    }
                    data.extend_from_slice(&cell.payload);
                    let before = incoming.percent();
                    incoming.received = data.len();
                    if incoming.percent() != before {
                        progress(&incoming);
                    }
                }
                CELL_FILE_COMPLETE if is_current && cell.payload.is_empty() => break,
                CELL_FILE_ACCEPT | CELL_FILE_REJECT | CELL_FILE_COMPLETE if is_current => {
                    return Err(NetError::MalformedFrame);
                }
                CELL_PANIC_WIPE => {
                    defer_panic(deferred, cell);
                    return Err(NetError::Closed);
                }
                _ if is_leftover(&cell) => {}
                _ => defer(deferred, cell)?,
            }
        }

        if data.len() != size || *blake3::hash(&data).as_bytes() != offer.hash {
            return Err(NetError::HashMismatch);
        }
        let output = sanitize(data, kind)
            .await
            .map_err(|_| NetError::CdrRejected)?;
        Ok((
            ReceivedFile {
                transfer,
                id: 0,
                name: incoming.name,
                kind,
                width: output.width,
                height: output.height,
                hash: offer.hash,
            },
            output.payload,
        ))
    }
}

/// Cleans a file on a thread of its own: it takes seconds, in which messages
/// and the emergency wipe must go on.
async fn sanitize(data: Zeroizing<Vec<u8>>, kind: CdrKind) -> Result<CdrOutput, CdrError> {
    tokio::task::spawn_blocking(move || CdrEngine::sanitize(&data, kind))
        .await
        .unwrap_or(Err(CdrError::SandboxTrapOrQuotaExceeded))
}

/// Waits for the offer of the other person, starting from `first`.
async fn read_offer(
    sender: &TunnelSender,
    receiver: &mut TunnelReceiver,
    first: Option<RatchetCell>,
    deferred: &mut VecDeque<RatchetCell>,
) -> Result<RatchetCell, NetError> {
    let mut next = first;
    loop {
        let cell = match next.take() {
            Some(cell) => cell,
            None => recv_with_timeout(receiver, FILE_OFFER_TIMEOUT).await?,
        };
        match cell.cell_type {
            CELL_FILE_OFFER if sender.role().is_peer_transfer(cell.stream_id) => return Ok(cell),
            CELL_PANIC_WIPE => {
                defer_panic(deferred, cell);
                return Err(NetError::Closed);
            }
            _ if is_leftover(&cell) => {}
            _ => defer(deferred, cell)?,
        }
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

/// Longest file name shown, in characters.
pub const MAX_NAME_CHARS: usize = 128;

/// The name to give to a file: without folders, without what cannot be seen or
/// moves the text around it, and with single spaces, so that it cannot be
/// pushed out of sight or pass for something else on the screen.
#[must_use]
pub fn clean_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut out = String::with_capacity(base.len().min(MAX_NAME_CHARS * 4));
    let mut characters = 0;
    for character in phantom_text::visible(base) {
        let character = if character.is_whitespace() {
            if out.is_empty() || out.ends_with(' ') {
                continue;
            }
            ' '
        } else {
            character
        };
        out.push(character);
        characters += 1;
        if characters == MAX_NAME_CHARS {
            break;
        }
    }
    out.truncate(out.trim_end().len());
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
    use crate::isochronous::{
        IsochronousTunnel, MetronomeGear, TunnelConfig, TunnelRole, TunnelTasks,
    };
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
            &[root; 32],
            TunnelRole::Initiator,
            TunnelConfig {
                gear: MetronomeGear::Burst,
                frame_observer: None,
            },
        );
        let (responder_connection, responder_tasks) = IsochronousTunnel::spawn(
            responder,
            &[root; 32],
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

    #[tokio::test]
    async fn every_file_has_a_number_of_its_own() {
        let (initiator, _, responder, _, _tasks, _others) = tunnels(30);
        let numbers = |sender: &TunnelSender| [(); 3].map(|()| sender.clone().next_transfer());
        assert_eq!(numbers(&initiator), [1, 3, 5]);
        assert_eq!(numbers(&responder), [2, 4, 6]);
        for (role, peer) in [
            (TunnelRole::Initiator, [2, 4, u32::MAX - 1]),
            (TunnelRole::Responder, [1, 3, u32::MAX]),
        ] {
            assert!(peer.iter().all(|number| role.is_peer_transfer(*number)));
            assert!(!role.is_peer_transfer(role.first_transfer()));
            assert!(!role.is_peer_transfer(0));
        }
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
                "note.txt",
                CdrKind::Text,
                b"secret",
            ),
            FileTransfer::receive_with(
                &responder_sender,
                &mut responder_receiver,
                None,
                |_| true,
                |_| {},
                &mut deferred,
            )
        );
        let sent = sent.expect("send");
        let (received, _) = received.expect("receive");
        assert_eq!(received.transfer, sent);
        assert_no_completion(&mut initiator_receiver).await;

        FileTransfer::acknowledge(&responder_sender, received.transfer)
            .await
            .expect("acknowledge");
        let ack = tokio::time::timeout(Duration::from_secs(2), initiator_receiver.recv())
            .await
            .expect("ack timeout")
            .expect("ack");
        assert_eq!((ack.cell_type, ack.stream_id), (CELL_FILE_COMPLETE, sent));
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
                "note.txt",
                CdrKind::Text,
                b"secret",
            ),
            FileTransfer::receive(&responder_sender, &mut responder_receiver, &vault, 7,)
        );
        let sent = sent.expect("send");
        assert!(matches!(received, Err(NetError::VaultFailed)));
        for expected in [CELL_FILE_ACCEPT, CELL_FILE_REJECT] {
            let cell = initiator_receiver.recv().await.expect("answer");
            assert_eq!((cell.cell_type, cell.stream_id), (expected, sent));
        }
        assert_no_completion(&mut initiator_receiver).await;
        initiator_tasks.abort();
        responder_tasks.abort();
    }

    /// Answers about other files, as they arrive late or never made sense, are
    /// neither the answer about this one nor a reason to give it up.
    #[tokio::test(start_paused = true)]
    async fn only_the_answers_about_this_file_count() {
        let (sender, mut receiver, remote_sender, mut remote_receiver, _local, _remote) =
            tunnels(33);
        let previous = sender.next_transfer();
        let others = |this: u32| [previous, this + 1, this + 2, 0, u32::MAX].into_iter();
        let answer = async |cell_type, transfer, payload: &[u8]| {
            let cell = RatchetCell::new(cell_type, transfer, payload.to_vec()).expect("cell");
            remote_sender.send(cell).await.expect("open");
        };
        let mut deferred = VecDeque::new();
        let confirmed = std::cell::Cell::new(false);
        let (sent, ()) = tokio::join!(
            async {
                let sent = FileTransfer::send_with(
                    &sender,
                    &mut receiver,
                    "note.txt",
                    CdrKind::Text,
                    b"secret",
                    &mut deferred,
                )
                .await;
                assert!(confirmed.get(), "another answer was taken for this one");
                sent
            },
            async {
                let offer = remote_receiver.recv().await.expect("offer");
                assert_eq!(offer.cell_type, CELL_FILE_OFFER);
                let this = offer.stream_id;
                for other in others(this) {
                    answer(CELL_FILE_ACCEPT, other, b"").await;
                    answer(CELL_FILE_REJECT, other, b"").await;
                    answer(CELL_FILE_REJECT, other, REJECT_BUSY).await;
                    answer(CELL_FILE_COMPLETE, other, b"").await;
                }
                let early = tokio::time::timeout(Duration::from_secs(5), remote_receiver.recv());
                assert!(early.await.is_err(), "nobody has accepted this one");
                answer(CELL_FILE_ACCEPT, this, b"").await;
                let mut last = this;
                for expected in [CELL_FILE_CHUNK, CELL_FILE_COMPLETE] {
                    let cell = remote_receiver.recv().await.expect("contents");
                    assert_eq!(cell.cell_type, expected);
                    last = cell.stream_id;
                }
                assert_eq!(last, this);
                for other in others(this) {
                    answer(CELL_FILE_COMPLETE, other, b"").await;
                    answer(CELL_FILE_REJECT, other, b"").await;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
                confirmed.set(true);
                answer(CELL_FILE_COMPLETE, this, b"").await;
            }
        );
        assert_eq!(sent.expect("sent"), *blake3::hash(b"secret").as_bytes());
        assert!(deferred.is_empty(), "nobody waits for them");
    }

    /// The answer about a file leaves before what is sent after it, even if
    /// that is the offer of another file.
    #[tokio::test(start_paused = true)]
    async fn answers_keep_their_order() {
        for gear in [MetronomeGear::Stealth, MetronomeGear::Burst] {
            let (sender, mut receiver, remote_sender, _remote_receiver, _local, _remote) =
                tunnels(38);
            remote_sender.set_gear(gear).await.expect("gear");
            let first = sender.next_transfer();
            let mut expected = Vec::new();
            for round in 0..20 {
                if round % 2 == 0 {
                    FileTransfer::acknowledge(&remote_sender, first).await
                } else {
                    FileTransfer::reject(&remote_sender, first).await
                }
                .expect("answer");
                let offer = remote_sender.next_transfer();
                send_cell(&remote_sender, CELL_FILE_OFFER, offer, b"offer".to_vec())
                    .await
                    .expect("offer");
                expected.extend([first, offer]);
            }
            for number in expected {
                assert_eq!(receiver.recv().await.expect("cell").stream_id, number);
            }
        }
    }

    /// Whoever sends could keep the exchange of files busy for as long as they
    /// like, a piece of nothing at a time.
    #[tokio::test(start_paused = true)]
    async fn a_file_that_only_seems_to_arrive_is_given_up() {
        // What arrives every 25 seconds, and when it has to end.
        type Piece = fn(u32) -> (u32, &'static [u8]);
        let cases: [(&str, Piece, u64); 3] = [
            ("empty pieces", |this| (this, b""), 26),
            ("a byte at a time", |this| (this, b"a"), 31),
            ("pieces of another file", |this| (this + 2, b"a"), 31),
        ];
        for (name, piece, seconds) in cases {
            let (sender, mut receiver, remote_sender, mut remote_receiver, _local, _remote) =
                tunnels(41);
            // Fewer empty cells: the test is quicker.
            for sender in [&sender, &remote_sender] {
                sender.set_gear(MetronomeGear::Stealth).await.expect("gear");
            }
            let hostile = async {
                let transfer = sender.next_transfer();
                let offer = FileOffer {
                    name: "a.txt".to_owned(),
                    size: MAX_FILE_BYTES as u64,
                    hash: [0; 32],
                    kind: CdrKind::Text.code(),
                };
                let offer = postcard::to_allocvec(&offer).expect("encode");
                send_cell(&sender, CELL_FILE_OFFER, transfer, offer)
                    .await
                    .expect("offer");
                let answer = receiver.recv().await.expect("answer");
                assert_eq!(answer.cell_type, CELL_FILE_ACCEPT);
                loop {
                    tokio::time::sleep(Duration::from_secs(25)).await;
                    let (number, bytes) = piece(transfer);
                    send_cell(&sender, CELL_FILE_CHUNK, number, bytes.to_vec())
                        .await
                        .expect("piece");
                }
            };
            let started = tokio::time::Instant::now();
            let mut deferred = VecDeque::new();
            let received = FileTransfer::receive_with(
                &remote_sender,
                &mut remote_receiver,
                None,
                |_| true,
                |_| {},
                &mut deferred,
            );
            let received = tokio::select! {
                received = tokio::time::timeout(Duration::from_secs(120), received) => received,
                () = hostile => unreachable!(),
            };
            assert!(received.expect(name).is_err(), "{name}");
            assert!(started.elapsed().as_secs() <= seconds, "{name}");
        }
    }

    /// The slowest gear is well above the limit.
    #[tokio::test(start_paused = true)]
    async fn a_file_at_the_slowest_speed_is_received() {
        let (sender, _receiver, remote_sender, mut remote_receiver, _local, _remote) = tunnels(42);
        for sender in [&sender, &remote_sender] {
            sender.set_gear(MetronomeGear::Stealth).await.expect("gear");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let contents = vec![b'a'; 300 * FILE_CHUNK_BYTES];
        let started = tokio::time::Instant::now();
        let mut deferred = VecDeque::new();
        let (sent, received) = tokio::join!(
            FileTransfer::send_unacknowledged(&sender, "a.txt", CdrKind::Text, &contents),
            FileTransfer::receive_with(
                &remote_sender,
                &mut remote_receiver,
                None,
                |_| true,
                |_| {},
                &mut deferred,
            )
        );
        sent.expect("sent");
        received.expect("received");
        assert!(started.elapsed() > 2 * FILE_CHUNK_TIMEOUT);
    }

    /// Whoever receives could do the same to who waits for the confirmation.
    #[tokio::test(start_paused = true)]
    async fn answers_about_other_files_do_not_make_the_wait_longer() {
        for accepted in [false, true] {
            let (sender, mut receiver, remote_sender, mut remote_receiver, _local, _remote) =
                tunnels(43);
            for sender in [&sender, &remote_sender] {
                sender.set_gear(MetronomeGear::Stealth).await.expect("gear");
            }
            let hostile = async {
                let offer = remote_receiver.recv().await.expect("offer");
                if accepted {
                    send_control(&remote_sender, CELL_FILE_ACCEPT, offer.stream_id)
                        .await
                        .expect("accept");
                }
                loop {
                    tokio::time::sleep(Duration::from_secs(20)).await;
                    send_control(&remote_sender, CELL_FILE_COMPLETE, offer.stream_id + 2)
                        .await
                        .expect("answer");
                }
            };
            let sent = FileTransfer::send(&sender, &mut receiver, "a.txt", CdrKind::Text, b"ciao");
            let sent = tokio::select! {
                sent = tokio::time::timeout(Duration::from_secs(120), sent) => sent,
                () = hostile => unreachable!(),
            };
            assert!(matches!(sent, Ok(Err(NetError::Timeout))), "{sent:?}");
        }
    }

    /// Cleaning a big picture takes a while. Messages, receipts and the
    /// emergency wipe are handled by the task that receives the file: it must
    /// not stop meanwhile.
    #[tokio::test]
    async fn cleaning_a_file_stops_nothing_else() {
        // About a second of work.
        let side: u32 = if cfg!(debug_assertions) { 500 } else { 1_500 };
        let mut picture = Vec::new();
        let mut encoder = png::Encoder::new(&mut picture, side, side);
        encoder.set_color(png::ColorType::Rgba);
        let mut writer = encoder.write_header().expect("header");
        let pixels: Vec<u8> = (0..side * side * 4).map(|i| (i / 97) as u8).collect();
        writer.write_image_data(&pixels).expect("pixels");
        writer.finish().expect("picture");

        let started = std::time::Instant::now();
        CdrEngine::sanitize(&picture, CdrKind::Png).expect("a good picture");
        let alone = started.elapsed();

        let (sender, _receiver, remote_sender, mut remote_receiver, _local, _remote) = tunnels(40);
        let mut deferred = VecDeque::new();
        let receive = async {
            let received = FileTransfer::receive_with(
                &remote_sender,
                &mut remote_receiver,
                None,
                |_| true,
                |_| {},
                &mut deferred,
            );
            received.await.expect("received")
        };
        let send = FileTransfer::send_unacknowledged(&sender, "a.png", CdrKind::Png, &picture);
        let last_turn = std::cell::Cell::new(std::time::Instant::now());
        let longest = std::cell::Cell::new(Duration::ZERO);
        let turn = || {
            longest.set(longest.get().max(last_turn.get().elapsed()));
            last_turn.set(std::time::Instant::now());
        };
        let everything_else = async {
            loop {
                turn();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::select! {
            ((file, payload), sent) = async { tokio::join!(receive, send) } => {
                assert_eq!((file.width, file.transfer), (side, sent.expect("sent")));
                assert!(payload.as_slice() == pixels);
            }
            () = everything_else => {}
        }
        turn();
        assert!(
            longest.get() < alone / 2,
            "nothing else for {:?} of {alone:?}",
            longest.get()
        );
    }

    /// An offer that makes no sense is refused at once: whoever sends it does
    /// not wait for an answer that will never come.
    #[tokio::test(start_paused = true)]
    async fn an_offer_that_makes_no_sense_is_refused_at_once() {
        let (sender, mut receiver, remote_sender, mut remote_receiver, _local, _remote) =
            tunnels(39);
        let offer = |kind, size| {
            let offer = FileOffer {
                name: "a.txt".to_owned(),
                size,
                hash: [0; 32],
                kind,
            };
            postcard::to_allocvec(&offer).expect("encode")
        };
        for payload in [
            Vec::new(),
            vec![0xFF; 40],
            offer(99, 10),
            offer(0, MAX_FILE_BYTES as u64 + 1),
            offer(0, u64::MAX),
        ] {
            let started = tokio::time::Instant::now();
            let transfer = sender.next_transfer();
            send_cell(&sender, CELL_FILE_OFFER, transfer, payload)
                .await
                .expect("offer");
            let received = FileTransfer::receive_with(
                &remote_sender,
                &mut remote_receiver,
                None,
                |_| true,
                |_| {},
                &mut VecDeque::new(),
            )
            .await;
            assert!(received.is_err());
            let answer = tokio::time::timeout(Duration::from_secs(1), receiver.recv())
                .await
                .expect("no answer")
                .expect("open");
            assert_eq!(
                (answer.cell_type, answer.stream_id),
                (CELL_FILE_REJECT, transfer)
            );
            assert!(started.elapsed() < Duration::from_secs(1));
        }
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
                    "initiator.txt",
                    CdrKind::Text,
                    b"initiator",
                ),
                FileTransfer::send(
                    &responder_sender,
                    &mut responder_receiver,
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
            let mut transfer = 0;
            let mut message = None;
            loop {
                let cell = remote_receiver.recv().await.expect("cell");
                match cell.cell_type {
                    CELL_FILE_OFFER => {
                        assert_eq!(pieces, 0, "the offer comes first");
                        transfer = cell.stream_id;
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
            FileTransfer::acknowledge(&remote_sender, transfer)
                .await
                .expect("acknowledge");
            message.expect("message")
        };
        let writer = sender.clone();
        let (sent, (pieces, arrived), written) = tokio::join!(
            FileTransfer::send(
                &sender,
                &mut receiver,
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
                IsochronousTunnel::spawn(stream, &[37; 32], role, TunnelConfig::default())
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
                let mut transfer = 0;
                loop {
                    let cell = recv_with_timeout(&mut remote_receiver, FILE_CHUNK_TIMEOUT)
                        .await
                        .expect("the person who receives keeps waiting");
                    match cell.cell_type {
                        CELL_FILE_OFFER => {
                            transfer = cell.stream_id;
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
                FileTransfer::acknowledge(&remote_sender, transfer)
                    .await
                    .expect("acknowledge");
            };
            let (sent, ()) = tokio::join!(
                FileTransfer::send(
                    &sender,
                    &mut receiver,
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
                "foto.png",
                CdrKind::Png,
                b"not a picture",
            ),
            FileTransfer::receive_with(
                &remote_sender,
                &mut remote_receiver,
                None,
                |_| true,
                |_| {},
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
        assert_eq!(clean_name("../../etc/passwd"), "passwd");
        assert_eq!(clean_name("C:\\Users\\a\\b.txt"), "b.txt");
        assert_eq!(clean_name("a\x1b[2Jb\u{9b}c"), "abc");
        // Seen as `photoexe.png`.
        assert_eq!(clean_name("photo\u{202E}gnp.exe"), "photognp.exe");
        assert_eq!(clean_name("a\u{200B}\u{2066}b\u{FEFF}"), "ab");
        for nothing in ["", "dir/", "\u{202E}", " \u{A0}\t", "\x1b[2J"] {
            assert_eq!(clean_name(nothing), "file", "{nothing:?}");
        }
        assert_eq!(clean_name(&"è".repeat(500)).chars().count(), MAX_NAME_CHARS);
        // Nothing pushes the end of the name out of sight.
        let far = format!("  a.pdf{}\u{A0}\n.exe ", " ".repeat(300));
        assert_eq!(clean_name(&far), "a.pdf .exe");
    }

    /// Whoever sends cleans the name as whoever receives: they see the same.
    #[test]
    fn a_name_is_cleaned_once_and_for_all() {
        for name in [
            "a  b",
            " a",
            "b ",
            "a\u{202E}  \u{200B} b",
            &"x ".repeat(100),
        ] {
            let once = clean_name(name);
            assert_eq!(clean_name(&once), once, "{name:?}");
        }
    }
}
