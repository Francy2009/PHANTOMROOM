//! Isochronous constant-bit-rate 4096-byte tunnel.
//!
//! The metronome has three gears: Stealth (16 KiB/s), Balanced (128 KiB/s)
//! and Burst (512 KiB/s). At each tick the scheduler pops from a priority
//! queue; when every queue is empty it emits an encrypted `CHAFF` cell so the
//! wire rate never drops.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering as Atomic};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use phantom_crypto::pq_ratchet::{
    PqDoubleRatchet, RatchetCell, RatchetCheckpoint, RatchetError, CELL_CHAFF, CELL_CHAT_MSG,
    CELL_CHAT_RECEIPT, CELL_DATA_LEN, CELL_FILE_ACCEPT, CELL_FILE_CHUNK, CELL_FILE_COMPLETE,
    CELL_FILE_OFFER, CELL_FILE_REJECT, CELL_PANIC_WIPE, CELL_RATCHET_KEM_INIT,
    CELL_RATCHET_KEM_RESP, CELL_SAS_CONFIRM, CELL_WIRE_LEN, LIVE_GAP,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Mutex};

use crate::NetError;

/// Stealth gear: 16 KiB/s, i.e. four 4096-byte cells per second.
pub const STEALTH_BYTES_PER_SEC: u64 = 16 * 1024;

/// Balanced gear: 128 KiB/s.
pub const BALANCED_BYTES_PER_SEC: u64 = 128 * 1024;

/// Burst gear: 512 KiB/s.
pub const BURST_BYTES_PER_SEC: u64 = 512 * 1024;

/// The peer's metronome never stops, not even when there is nothing to say:
/// this long without a cell means that the network, or the peer, stopped.
pub const SILENCE_ALERT: Duration = Duration::from_secs(20);

/// Maximum file payload carried by one `FILE_CHUNK` cell.
pub const FILE_CHUNK_BYTES: usize = CELL_DATA_LEN;

/// Consecutive unauthenticated cells tolerated before the tunnel is closed.
///
/// A single replayed or corrupted cell must not tear down a healthy session;
/// a sustained flood of invalid cells is treated as an attack.
pub const MAX_CONSECUTIVE_INVALID_CELLS: u32 = 64;

/// Maximum number of cells buffered for the metronome.
///
/// When the heap is full the sender stops draining `outbound`, so the bounded
/// channel applies backpressure instead of letting memory grow without bound.
pub const MAX_PENDING_CELLS: usize = 256;

/// Pieces of a file waiting for their turn. Few, because each one leaves only
/// when there is nothing else to send: what is written during a file does not
/// queue behind it, and whoever sends the file knows when it has left.
const MAX_PENDING_FILE_CELLS: usize = 4;

/// Tunnel gears.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetronomeGear {
    /// 16 KiB/s.
    Stealth,
    /// 128 KiB/s.
    Balanced,
    /// 512 KiB/s.
    Burst,
}

impl MetronomeGear {
    /// Configured wire rate in bytes per second.
    #[must_use]
    pub const fn bytes_per_sec(self) -> u64 {
        match self {
            Self::Stealth => STEALTH_BYTES_PER_SEC,
            Self::Balanced => BALANCED_BYTES_PER_SEC,
            Self::Burst => BURST_BYTES_PER_SEC,
        }
    }

    /// Interval between cells, in microseconds.
    #[must_use]
    pub fn cell_interval_micros(self) -> u64 {
        let cells_per_sec = self.bytes_per_sec() / CELL_WIRE_LEN as u64;
        1_000_000u64.checked_div(cells_per_sec).unwrap_or(1_000_000)
    }

    fn cell_interval(self) -> Duration {
        Duration::from_micros(self.cell_interval_micros())
    }
}

/// Tunnel role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRole {
    /// Host/initiator.
    Initiator,
    /// Joiner/responder.
    Responder,
}

impl TunnelRole {
    /// Number of the first file sent from this end. The next ones grow by two:
    /// the initiator uses odd numbers, the responder even ones.
    #[must_use]
    pub const fn first_transfer(self) -> u32 {
        match self {
            Self::Initiator => 1,
            Self::Responder => 2,
        }
    }

    /// Whether a file with this number comes from the other end.
    #[must_use]
    pub const fn is_peer_transfer(self, number: u32) -> bool {
        number != 0 && number % 2 != self.first_transfer() % 2
    }
}

/// Tunnel configuration.
#[derive(Clone)]
pub struct TunnelConfig {
    /// Metronome gear.
    pub gear: MetronomeGear,
    /// Optional frame observer used by traffic-analysis tests.
    pub frame_observer: Option<mpsc::UnboundedSender<(Instant, usize)>>,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            gear: MetronomeGear::Balanced,
            frame_observer: None,
        }
    }
}

/// Application-side connection.
pub struct TunnelConnection {
    sender: TunnelSender,
    receiver: TunnelReceiver,
}

impl TunnelConnection {
    /// Splits the connection into a cloneable sender and a receiver.
    #[must_use]
    pub fn split(self) -> (TunnelSender, TunnelReceiver) {
        (self.sender, self.receiver)
    }
}

/// Cloneable tunnel sender.
#[derive(Clone)]
pub struct TunnelSender {
    role: TunnelRole,
    /// Number of the next file sent from this end.
    transfers: Arc<AtomicU32>,
    outbound: mpsc::Sender<RatchetCell>,
    file: mpsc::Sender<RatchetCell>,
    urgent: mpsc::Sender<RatchetCell>,
    gear: mpsc::Sender<MetronomeGear>,
}

impl TunnelSender {
    /// Queues a cell. The contents of a file wait until there is nothing else
    /// to send.
    pub async fn send(&self, cell: RatchetCell) -> Result<(), NetError> {
        self.queue_for(&cell)
            .send(cell)
            .await
            .map_err(|_| NetError::Closed)
    }

    /// The contents of the files of this end, up to their last cell, have a
    /// queue of their own. The answers about the files of the other person do
    /// not: they must arrive before whatever is sent after them.
    fn queue_for(&self, cell: &RatchetCell) -> &mpsc::Sender<RatchetCell> {
        match cell.cell_type {
            CELL_FILE_CHUNK => &self.file,
            CELL_FILE_COMPLETE if !self.role.is_peer_transfer(cell.stream_id) => &self.file,
            _ => &self.outbound,
        }
    }

    /// Which end of the tunnel this is.
    #[must_use]
    pub const fn role(&self) -> TunnelRole {
        self.role
    }

    /// A number for a new file: every cell about it carries it.
    pub(crate) fn next_transfer(&self) -> u32 {
        self.transfers.fetch_add(2, Atomic::Relaxed)
    }

    /// Queues a cell on the urgent lane, bypassing the metronome queue.
    /// Used for `PANIC_WIPE` so it is never stuck behind pending data.
    pub async fn send_urgent(&self, cell: RatchetCell) -> Result<(), NetError> {
        self.urgent.send(cell).await.map_err(|_| NetError::Closed)
    }

    /// Changes the metronome gear at runtime.
    pub async fn set_gear(&self, gear: MetronomeGear) -> Result<(), NetError> {
        self.gear.send(gear).await.map_err(|_| NetError::Closed)
    }
}

/// Why nothing more can be received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelEnd {
    /// The stream ended: the other side left or the connection was lost.
    Closed,
    /// [`MAX_CONSECUTIVE_INVALID_CELLS`] cells in a row were not from the other
    /// side.
    Forged,
    /// The other side never answered a renewal of the keys, and the old ones
    /// are not used for ever.
    KeysExpired,
}

/// Tunnel receiver.
pub struct TunnelReceiver {
    inbound: mpsc::Receiver<RatchetCell>,
    end: Arc<OnceLock<TunnelEnd>>,
    checkpoints: watch::Receiver<RatchetCheckpoint>,
    silence: watch::Receiver<bool>,
    alive: Arc<AtomicU64>,
}

impl TunnelReceiver {
    /// Receives a data cell.
    pub async fn recv(&mut self) -> Result<RatchetCell, NetError> {
        self.inbound.recv().await.ok_or(NetError::Closed)
    }

    /// Why [`TunnelReceiver::recv`] failed.
    #[must_use]
    pub fn end(&self) -> TunnelEnd {
        self.end.get().copied().unwrap_or(TunnelEnd::Closed)
    }

    /// Rotating-verification checkpoints of the ratchet (latest value).
    #[must_use]
    pub fn checkpoints(&self) -> watch::Receiver<RatchetCheckpoint> {
        self.checkpoints.clone()
    }

    /// `true` while nothing has arrived for [`SILENCE_ALERT`].
    #[must_use]
    pub fn silence(&self) -> watch::Receiver<bool> {
        self.silence.clone()
    }

    /// For how long cells have been arriving. It stands still while the
    /// network does (see [`LIVE_GAP`]).
    #[must_use]
    pub fn alive(&self) -> Duration {
        Duration::from_micros(self.alive.load(Atomic::Relaxed))
    }

    /// A second receiver, filled by hand through the returned sender. Whoever
    /// reads the tunnel can so handle some cells at once and pass the others to
    /// [`FileTransfer`](crate::FileTransfer), which wants a receiver.
    #[must_use]
    pub fn branch(&self) -> (mpsc::Sender<RatchetCell>, Self) {
        let (sender, inbound) = mpsc::channel(256);
        let branch = Self {
            inbound,
            end: Arc::clone(&self.end),
            checkpoints: self.checkpoints.clone(),
            silence: self.silence.clone(),
            alive: Arc::clone(&self.alive),
        };
        (sender, branch)
    }
}

/// Background tunnel tasks.
pub struct TunnelTasks {
    send: tokio::task::JoinHandle<()>,
    recv: tokio::task::JoinHandle<()>,
}

impl TunnelTasks {
    /// Stops both background tasks.
    pub fn abort(&self) {
        self.send.abort();
        self.recv.abort();
    }
}

impl Drop for TunnelTasks {
    fn drop(&mut self) {
        // Dropping the handle must not leave the metronome running.
        self.abort();
    }
}

/// Isochronous tunnel factory.
pub struct IsochronousTunnel;

impl IsochronousTunnel {
    /// Spawns the send/receive tasks over an authenticated duplex stream.
    pub fn spawn<S>(
        stream: S,
        root_key: &[u8; 32],
        role: TunnelRole,
        config: TunnelConfig,
    ) -> (TunnelConnection, TunnelTasks)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
        let mut ratchet = match role {
            TunnelRole::Initiator => PqDoubleRatchet::new_initiator(root_key),
            TunnelRole::Responder => PqDoubleRatchet::new_responder(root_key),
        };
        let initial = ratchet
            .take_new_checkpoint()
            .unwrap_or_else(|| ratchet.checkpoint());
        let (checkpoint_tx, checkpoint_rx) = watch::channel(initial);
        let checkpoint_tx = Arc::new(checkpoint_tx);
        let ratchet = Arc::new(Mutex::new(ratchet));

        let (outbound_tx, outbound_rx) = mpsc::channel(256);
        let (file_tx, file_rx) = mpsc::channel(MAX_PENDING_FILE_CELLS);
        let (urgent_tx, urgent_rx) = mpsc::channel(1);
        let (inbound_tx, inbound_rx) = mpsc::channel(256);
        let end = Arc::new(OnceLock::new());
        let (control_tx, control_rx) = mpsc::channel(256);
        let (gear_tx, gear_rx) = mpsc::channel(8);
        let (silence_tx, silence_rx) = watch::channel(false);
        let alive = Arc::new(AtomicU64::new(0));

        let send_task = tokio::spawn(send_loop(
            writer,
            Arc::clone(&ratchet),
            SendChannels {
                outbound: outbound_rx,
                file: file_rx,
                urgent: urgent_rx,
                control: control_rx,
                gear: gear_rx,
            },
            config.gear,
            config.frame_observer.clone(),
            Arc::clone(&checkpoint_tx),
        ));
        let recv_task = tokio::spawn(recv_loop(
            reader,
            ratchet,
            ReceiveChannels {
                inbound: inbound_tx,
                end: Arc::clone(&end),
                control: control_tx,
                checkpoints: checkpoint_tx,
                silence: silence_tx,
                alive: Arc::clone(&alive),
            },
            config.frame_observer,
        ));

        (
            TunnelConnection {
                sender: TunnelSender {
                    role,
                    transfers: Arc::new(AtomicU32::new(role.first_transfer())),
                    outbound: outbound_tx,
                    file: file_tx,
                    urgent: urgent_tx,
                    gear: gear_tx,
                },
                receiver: TunnelReceiver {
                    inbound: inbound_rx,
                    end,
                    checkpoints: checkpoint_rx,
                    silence: silence_rx,
                    alive,
                },
            },
            TunnelTasks {
                send: send_task,
                recv: recv_task,
            },
        )
    }
}

struct PrioritizedCell {
    priority: u8,
    sequence: u64,
    cell: RatchetCell,
}

impl PartialEq for PrioritizedCell {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.sequence == other.sequence
    }
}

impl Eq for PrioritizedCell {}

impl PartialOrd for PrioritizedCell {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PrioritizedCell {
    fn cmp(&self, other: &Self) -> Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.sequence.cmp(&self.sequence))
    }
}

struct SendChannels {
    outbound: mpsc::Receiver<RatchetCell>,
    file: mpsc::Receiver<RatchetCell>,
    urgent: mpsc::Receiver<RatchetCell>,
    control: mpsc::Receiver<Vec<u8>>,
    gear: mpsc::Receiver<MetronomeGear>,
}

async fn send_loop<W>(
    mut writer: W,
    ratchet: Arc<Mutex<PqDoubleRatchet>>,
    channels: SendChannels,
    gear: MetronomeGear,
    observer: Option<mpsc::UnboundedSender<(Instant, usize)>>,
    checkpoints: Arc<watch::Sender<RatchetCheckpoint>>,
) where
    W: AsyncWrite + Unpin,
{
    let SendChannels {
        mut outbound,
        mut file,
        mut urgent,
        mut control,
        gear: mut gear_rx,
    } = channels;
    let mut interval = metronome(gear, Duration::ZERO);
    let mut control_wire = VecDeque::new();
    let mut wire_queue: VecDeque<(Vec<u8>, bool)> = VecDeque::new();
    let mut cells = BinaryHeap::new();
    let mut sequence = 0u64;
    let mut outbound_open = true;
    let mut urgent_open = true;
    let mut control_open = true;
    let mut gear_open = true;

    loop {
        tokio::select! {
            _ = interval.tick() => {
                if cells.is_empty() {
                    // The offer of a file is queued before its contents: it
                    // must leave before them too.
                    if let Ok(cell) = outbound.try_recv().or_else(|_| file.try_recv()) {
                        enqueue(&mut cells, &mut sequence, cell);
                    }
                }
                let Ok((wire, is_control)) = next_wire(&ratchet, &mut control_wire, &mut wire_queue, &mut cells).await else {
                    break;
                };
                let result = if is_control {
                    write_control_wire(&mut writer, &ratchet, wire, observer.as_ref(), &checkpoints).await
                } else {
                    write_data_wire(&mut writer, wire, observer.as_ref()).await
                };
                if result.is_err() {
                    break;
                }
            }
            result = urgent.recv(), if urgent_open => {
                match result {
                    Some(cell) => {
                        while let Some(wire) = control_wire.pop_front() {
                            if write_control_wire(&mut writer, &ratchet, wire, observer.as_ref(), &checkpoints)
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        let Ok(wires) = ratchet.lock().await.encrypt(&cell) else {
                            break;
                        };
                        for wire in wires {
                            if write_data_wire(&mut writer, wire, observer.as_ref())
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                    None => urgent_open = false,
                }
            }
            result = outbound.recv(), if outbound_open && cells.len() < MAX_PENDING_CELLS => {
                match result {
                    Some(cell) if cell.cell_type == CELL_PANIC_WIPE => {
                        // Emergency wipe bypasses the metronome: transmit it as
                        // soon as the command reaches the tunnel, regardless of
                        // the current gear.
                        while let Some(wire) = control_wire.pop_front() {
                            if write_control_wire(&mut writer, &ratchet, wire, observer.as_ref(), &checkpoints)
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        let Ok(wires) = ratchet.lock().await.encrypt(&cell) else {
                            break;
                        };
                        for wire in wires {
                            if write_data_wire(&mut writer, wire, observer.as_ref())
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                    Some(cell) => enqueue(&mut cells, &mut sequence, cell),
                    None => outbound_open = false,
                }
            }
            result = control.recv(), if control_open => {
                match result {
                    Some(wire) => control_wire.push_back(wire),
                    None => control_open = false,
                }
            }
            result = gear_rx.recv(), if gear_open => {
                match result {
                    Some(new_gear) => {
                        // Not `Interval::reset_after`: it moves only the next
                        // tick and leaves the rhythm as it was.
                        interval = metronome(new_gear, new_gear.cell_interval());
                    }
                    None => gear_open = false,
                }
            }
        }
        if !outbound_open && !control_open {
            break;
        }
    }
}

/// The rhythm of `gear`, starting in a moment.
fn metronome(gear: MetronomeGear, first: Duration) -> tokio::time::Interval {
    let start = tokio::time::Instant::now() + first;
    let mut interval = tokio::time::interval_at(start, gear.cell_interval());
    // Default is `Burst`: after a stall (slow peer, blocked writer, busy app)
    // the missed ticks fire back to back and the constant-bit-rate pattern
    // collapses into a burst, which is exactly the signal the metronome exists
    // to hide. Skip the missed ticks instead: the wire rate stays constant and
    // no catch-up burst is produced.
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval
}

/// Which cell leaves first when several wait: the one with the higher number.
const fn priority(cell_type: u8) -> u8 {
    match cell_type {
        CELL_PANIC_WIPE => 255,
        CELL_RATCHET_KEM_INIT | CELL_RATCHET_KEM_RESP => 200,
        CELL_SAS_CONFIRM => 180,
        CELL_CHAT_MSG => 160,
        CELL_CHAT_RECEIPT => 150,
        // Equal, so that they arrive in the order in which they were sent.
        CELL_FILE_OFFER | CELL_FILE_ACCEPT | CELL_FILE_REJECT | CELL_FILE_COMPLETE => 120,
        CELL_FILE_CHUNK => 100,
        _ => 0,
    }
}

fn enqueue(cells: &mut BinaryHeap<PrioritizedCell>, sequence: &mut u64, cell: RatchetCell) {
    cells.push(PrioritizedCell {
        priority: priority(cell.cell_type),
        sequence: *sequence,
        cell,
    });
    *sequence = sequence.wrapping_add(1);
}

async fn next_wire(
    ratchet: &Mutex<PqDoubleRatchet>,
    control_wire: &mut VecDeque<Vec<u8>>,
    wire_queue: &mut VecDeque<(Vec<u8>, bool)>,
    cells: &mut BinaryHeap<PrioritizedCell>,
) -> Result<(Vec<u8>, bool), NetError> {
    if let Some(wire) = control_wire.pop_front() {
        return Ok((wire, true));
    }
    if let Some(wire) = wire_queue.pop_front() {
        return Ok(wire);
    }
    let cell = cells.pop().map_or_else(
        || RatchetCell::new(CELL_CHAFF, 0, Vec::new()).map_err(|_| NetError::RatchetFailed),
        |prioritized| Ok(prioritized.cell),
    )?;
    let wires = ratchet
        .lock()
        .await
        .encrypt(&cell)
        .map_err(|_| NetError::RatchetFailed)?;
    for wire in wires {
        wire_queue.push_back((wire, false));
    }
    wire_queue.pop_front().ok_or(NetError::RatchetFailed)
}

async fn write_data_wire<W>(
    writer: &mut W,
    wire: Vec<u8>,
    observer: Option<&mpsc::UnboundedSender<(Instant, usize)>>,
) -> Result<(), NetError>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(&wire)
        .await
        .map_err(|_| NetError::Closed)?;
    // Tor sends relay cells of about 500 bytes and keeps an incomplete one
    // until it is flushed: without this the last piece of every cell, the
    // emergency wipe included, would leave at the next tick.
    writer.flush().await.map_err(|_| NetError::Closed)?;
    if let Some(observer) = observer {
        let _ = observer.send((Instant::now(), wire.len()));
    }
    Ok(())
}

async fn write_control_wire<W>(
    writer: &mut W,
    ratchet: &Mutex<PqDoubleRatchet>,
    wire: Vec<u8>,
    observer: Option<&mpsc::UnboundedSender<(Instant, usize)>>,
    checkpoints: &watch::Sender<RatchetCheckpoint>,
) -> Result<(), NetError>
where
    W: AsyncWrite + Unpin,
{
    write_data_wire(writer, wire.clone(), observer).await?;
    let fresh = {
        let mut ratchet = ratchet.lock().await;
        if !ratchet.control_sent(&wire) {
            return Err(NetError::RatchetFailed);
        }
        ratchet.take_new_checkpoint()
    };
    if let Some(checkpoint) = fresh {
        checkpoints.send_replace(checkpoint);
    }
    Ok(())
}

/// Reads one cell, reporting on `silence` when it takes too long.
///
/// Only waiting for the network counts: while this end is busy with what it
/// already received, nobody is calling.
async fn read_cell<R>(
    reader: &mut R,
    wire: &mut [u8],
    silence: &watch::Sender<bool>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let read = reader.read_exact(wire);
    tokio::pin!(read);
    if let Ok(arrived) = tokio::time::timeout(SILENCE_ALERT, &mut read).await {
        return arrived.map(|_| ());
    }
    silence.send_replace(true);
    read.await?;
    silence.send_replace(false);
    Ok(())
}

struct ReceiveChannels {
    inbound: mpsc::Sender<RatchetCell>,
    end: Arc<OnceLock<TunnelEnd>>,
    control: mpsc::Sender<Vec<u8>>,
    checkpoints: Arc<watch::Sender<RatchetCheckpoint>>,
    silence: watch::Sender<bool>,
    alive: Arc<AtomicU64>,
}

async fn recv_loop<R>(
    mut reader: R,
    ratchet: Arc<Mutex<PqDoubleRatchet>>,
    channels: ReceiveChannels,
    observer: Option<mpsc::UnboundedSender<(Instant, usize)>>,
) where
    R: AsyncRead + Unpin,
{
    let ReceiveChannels {
        inbound,
        end,
        control,
        checkpoints,
        silence,
        alive,
    } = channels;
    let mut wire = vec![0u8; CELL_WIRE_LEN];
    let mut consecutive_invalid = 0u32;
    let mut heard = tokio::time::Instant::now();
    loop {
        if read_cell(&mut reader, &mut wire, &silence).await.is_err() {
            break;
        }
        let gap = heard.elapsed().min(LIVE_GAP);
        heard = tokio::time::Instant::now();
        alive.fetch_add(gap.as_micros() as u64, Atomic::Relaxed);
        if let Some(observer) = &observer {
            let _ = observer.send((Instant::now(), wire.len()));
        }
        // The ratchet lock is released before any channel send below: holding a
        // MutexGuard across `.await` lets a full `inbound`/`control` queue block
        // the sender task, which then never drains the queues nor transmits the
        // urgent PANIC_WIPE lane.
        let (outcome, fresh) = {
            let mut ratchet = ratchet.lock().await;
            let outcome = ratchet.decrypt(&wire);
            (outcome, ratchet.take_new_checkpoint())
        };
        if let Some(checkpoint) = fresh {
            checkpoints.send_replace(checkpoint);
        }
        match outcome {
            Ok(outcome) => {
                consecutive_invalid = 0;
                for response in outcome.outgoing {
                    if control.send(response).await.is_err() {
                        return;
                    }
                }
                if !is_control_cell(outcome.cell.cell_type)
                    && inbound.send(outcome.cell).await.is_err()
                {
                    return;
                }
            }
            Err(error) => {
                if let Some(why) = end_after(&error, &mut consecutive_invalid) {
                    let _ = end.set(why);
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
    }
}

/// Whether a cell that could not be read ends the tunnel.
fn end_after(error: &RatchetError, consecutive_invalid: &mut u32) -> Option<TunnelEnd> {
    if *error == RatchetError::RekeyTimeout {
        // Nothing can be read any more, from whoever it comes.
        return Some(TunnelEnd::KeysExpired);
    }
    // Replayed, corrupted or unauthenticated: the cell is dropped and the
    // session goes on, but an attacker cannot keep the receiver busy forever.
    *consecutive_invalid = consecutive_invalid.saturating_add(1);
    (*consecutive_invalid >= MAX_CONSECUTIVE_INVALID_CELLS).then_some(TunnelEnd::Forged)
}

fn is_control_cell(cell_type: u8) -> bool {
    matches!(
        cell_type,
        CELL_CHAFF | CELL_RATCHET_KEM_INIT | CELL_RATCHET_KEM_RESP
    )
}

#[cfg(test)]
mod tests {
    use phantom_crypto::pq_ratchet::{
        PqDoubleRatchet, RatchetCell, CELL_CHAT_MSG, CELL_PANIC_WIPE,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn invalid_cells_are_dropped_without_closing_the_tunnel() {
        let root = [7u8; 32];
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (connection, tasks) = IsochronousTunnel::spawn(
            client,
            &root,
            TunnelRole::Initiator,
            TunnelConfig::default(),
        );
        let (_sender, mut receiver) = connection.split();

        let (mut server_read, mut server_write) = tokio::io::split(server);
        let drain = tokio::spawn(async move {
            let mut buffer = [0u8; CELL_WIRE_LEN];
            while server_read.read_exact(&mut buffer).await.is_ok() {}
        });

        // Inject a replayed/corrupted cell, then a valid authenticated chat.
        server_write
            .write_all(&[0xA5u8; CELL_WIRE_LEN])
            .await
            .expect("write invalid cell");
        let mut responder = PqDoubleRatchet::new_responder(&root);
        let chat = RatchetCell::new(CELL_CHAT_MSG, 0, b"still-alive".to_vec()).expect("cell");
        for wire in responder.encrypt(&chat).expect("encrypt") {
            server_write.write_all(&wire).await.expect("write chat");
        }
        server_write.flush().await.expect("flush");

        let received = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .expect("chat must arrive after an invalid cell")
            .expect("chat cell");
        assert_eq!(received.cell_type, CELL_CHAT_MSG);
        assert_eq!(received.payload, b"still-alive");

        tasks.abort();
        drain.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_speed_lasts() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (observer, mut sent) = mpsc::unbounded_channel();
        let (connection, _tasks) = IsochronousTunnel::spawn(
            client,
            &[9u8; 32],
            TunnelRole::Initiator,
            TunnelConfig {
                gear: MetronomeGear::Balanced,
                frame_observer: Some(observer),
            },
        );
        let (sender, _receiver) = connection.split();
        let (mut server_read, _server_write) = tokio::io::split(server);
        tokio::spawn(async move {
            let mut buffer = [0u8; CELL_WIRE_LEN];
            while server_read.read_exact(&mut buffer).await.is_ok() {}
        });
        for (gear, per_second) in [
            (MetronomeGear::Stealth, 4),
            (MetronomeGear::Burst, 128),
            (MetronomeGear::Balanced, 32),
        ] {
            sender.set_gear(gear).await.expect("gear");
            tokio::time::sleep(Duration::from_secs(1)).await;
            while sent.try_recv().is_ok() {}
            tokio::time::sleep(Duration::from_secs(10)).await;
            let mut cells = 0u32;
            while sent.try_recv().is_ok() {
                cells += 1;
            }
            assert!(cells.abs_diff(10 * per_second) <= 1, "{gear:?}: {cells}");
        }
    }

    #[tokio::test]
    async fn a_flood_of_invalid_cells_ends_the_tunnel_and_says_so() {
        let root = [8u8; 32];
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (connection, tasks) = IsochronousTunnel::spawn(
            client,
            &root,
            TunnelRole::Initiator,
            TunnelConfig::default(),
        );
        let (_sender, mut receiver) = connection.split();
        let (_server_read, mut server_write) = tokio::io::split(server);

        for _ in 0..MAX_CONSECUTIVE_INVALID_CELLS {
            server_write
                .write_all(&[0xA5u8; CELL_WIRE_LEN])
                .await
                .expect("write invalid cell");
        }
        server_write.flush().await.expect("flush");

        let end = tokio::time::timeout(Duration::from_secs(2), receiver.recv()).await;
        assert!(matches!(end, Ok(Err(NetError::Closed))));
        assert_eq!(receiver.end(), TunnelEnd::Forged);
        tasks.abort();
    }

    /// Keys that expire are not an attack.
    #[test]
    fn the_end_of_the_tunnel_has_the_right_reason() {
        let mut invalid = 0;
        for _ in 1..MAX_CONSECUTIVE_INVALID_CELLS {
            let end = end_after(&RatchetError::AuthenticationFailed, &mut invalid);
            assert_eq!(end, None);
        }
        let mut untouched = invalid;
        assert_eq!(
            end_after(&RatchetError::RekeyTimeout, &mut untouched),
            Some(TunnelEnd::KeysExpired)
        );
        assert_eq!(untouched, invalid);
        assert_eq!(
            end_after(&RatchetError::AuthenticationFailed, &mut invalid),
            Some(TunnelEnd::Forged)
        );
    }

    #[tokio::test]
    async fn both_ends_publish_the_same_checkpoint() {
        let (local, remote) = tokio::io::duplex(1 << 20);
        let root = [0x42u8; 32];
        let config = || TunnelConfig {
            gear: MetronomeGear::Burst,
            frame_observer: None,
        };
        let (host, host_tasks) =
            IsochronousTunnel::spawn(local, &root, TunnelRole::Initiator, config());
        let (joiner, joiner_tasks) =
            IsochronousTunnel::spawn(remote, &root, TunnelRole::Responder, config());
        let (_hs, host_rx) = host.split();
        let (_js, joiner_rx) = joiner.split();
        let host_checkpoint = *host_rx.checkpoints().borrow();
        let joiner_checkpoint = *joiner_rx.checkpoints().borrow();
        assert_eq!(host_checkpoint.generation, 0);
        assert_eq!(host_checkpoint, joiner_checkpoint);

        let (other, other_tasks) = IsochronousTunnel::spawn(
            tokio::io::duplex(1024).0,
            &[0x43u8; 32],
            TunnelRole::Responder,
            config(),
        );
        let (_os, other_rx) = other.split();
        assert_ne!(
            other_rx.checkpoints().borrow().fingerprint,
            host_checkpoint.fingerprint
        );
        host_tasks.abort();
        joiner_tasks.abort();
        other_tasks.abort();
    }

    #[tokio::test]
    async fn panic_cell_is_delivered() {
        let root = [9u8; 32];
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (connection, tasks) = IsochronousTunnel::spawn(
            client,
            &root,
            TunnelRole::Initiator,
            TunnelConfig {
                gear: MetronomeGear::Stealth,
                frame_observer: None,
            },
        );
        let (sender, _receiver) = connection.split();
        sender
            .send_urgent(RatchetCell::new(CELL_PANIC_WIPE, 0, Vec::new()).expect("cell"))
            .await
            .expect("send panic");

        let (mut server_read, _server_write) = tokio::io::split(server);
        let mut responder = PqDoubleRatchet::new_responder(&root);
        let mut buffer = [0u8; CELL_WIRE_LEN];
        let delivered = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                server_read
                    .read_exact(&mut buffer)
                    .await
                    .expect("read frame");
                let outcome = responder.decrypt(&buffer).expect("decrypt frame");
                if outcome.cell.cell_type == CELL_PANIC_WIPE {
                    return;
                }
            }
        })
        .await;
        assert!(delivered.is_ok(), "panic cell was not delivered");

        tasks.abort();
    }

    /// Tor buffers an incomplete relay cell until it is flushed: a cell must
    /// not wait for the next tick to leave completely.
    #[tokio::test(start_paused = true)]
    async fn every_cell_is_flushed_when_it_is_written() {
        let root = [10u8; 32];
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let (connection, tasks) = IsochronousTunnel::spawn(
            tokio::io::BufStream::with_capacity(16 * 1024, 16 * 1024, client),
            &root,
            TunnelRole::Initiator,
            TunnelConfig {
                gear: MetronomeGear::Stealth,
                frame_observer: None,
            },
        );
        let (sender, _receiver) = connection.split();
        // Between two ticks of 250 ms.
        tokio::time::sleep(Duration::from_millis(100)).await;
        sender
            .send_urgent(RatchetCell::new(CELL_PANIC_WIPE, 0, Vec::new()).expect("cell"))
            .await
            .expect("send panic");
        let sent = tokio::time::Instant::now();
        let mut responder = PqDoubleRatchet::new_responder(&root);
        let mut buffer = [0u8; CELL_WIRE_LEN];
        loop {
            server.read_exact(&mut buffer).await.expect("frame");
            let outcome = responder.decrypt(&buffer).expect("decrypt frame");
            if outcome.cell.cell_type == CELL_PANIC_WIPE {
                break;
            }
        }
        assert_eq!(sent.elapsed(), Duration::ZERO);
        tasks.abort();
    }

    /// The peer always sends: when nothing arrives the person must know, and
    /// know again when it is over.
    #[tokio::test(start_paused = true)]
    async fn silence_is_reported_until_it_ends() {
        let root = [11u8; 32];
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let (connection, tasks) = IsochronousTunnel::spawn(
            client,
            &root,
            TunnelRole::Initiator,
            TunnelConfig::default(),
        );
        let (_sender, mut receiver) = connection.split();
        let mut silence = receiver.silence();
        let mut peer = PqDoubleRatchet::new_responder(&root);
        let mut next_cell = move || {
            peer.encrypt(&RatchetCell::new(CELL_CHAT_MSG, 0, b"ok".to_vec()).expect("cell"))
                .expect("encrypt")
                .concat()
        };

        // Slow, but never silent for long enough.
        for _ in 0..10 {
            tokio::time::sleep(SILENCE_ALERT - Duration::from_millis(1)).await;
            server.write_all(&next_cell()).await.expect("write");
            receiver.recv().await.expect("cell");
        }
        assert!(!silence.has_changed().expect("running"));

        // The limits (on the simulated clock) turn a missing report into a
        // failure instead of a test that never ends.
        let limit = SILENCE_ALERT * 2;
        let last = tokio::time::Instant::now();
        tokio::time::timeout(limit, silence.changed())
            .await
            .expect("the silence is reported")
            .expect("running");
        assert!(*silence.borrow_and_update());
        assert_eq!(last.elapsed().as_secs(), SILENCE_ALERT.as_secs());
        // Half a cell is not a cell, and nothing of it is lost.
        let wire = next_cell();
        server.write_all(&wire[..100]).await.expect("write");
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(!silence.has_changed().expect("running"));
        server.write_all(&wire[100..]).await.expect("write");
        tokio::time::timeout(limit, silence.changed())
            .await
            .expect("the end of the silence is reported")
            .expect("running");
        assert!(!*silence.borrow_and_update());
        receiver.recv().await.expect("the same cell");
        tasks.abort();
    }

    /// A full inbound queue must never freeze the sender: otherwise the urgent
    /// `PANIC_WIPE` lane never reaches the peer, which keeps its copy.
    #[tokio::test]
    async fn panic_is_delivered_while_inbound_queue_is_saturated() {
        let root = [0x2Bu8; 32];
        let (client, server) = tokio::io::duplex(4 * 1024 * 1024);
        let (connection, tasks) = IsochronousTunnel::spawn(
            client,
            &root,
            TunnelRole::Responder,
            TunnelConfig::default(),
        );
        // The application never reads: `inbound` saturates after 256 cells.
        let (sender, receiver) = connection.split();
        std::mem::forget(receiver);

        let (server_read, server_write) = tokio::io::split(server);
        // One ratchet for both directions: the peer encrypts the flood and
        // decrypts our frames, so a re-key triggered mid-flood stays in sync.
        // The write half is returned to stay alive: dropping it closes the
        // duplex and would make our writes fail for the wrong reason.
        let peer = tokio::spawn(async move {
            let mut server_write = server_write;
            let mut peer = PqDoubleRatchet::new_initiator(&root);
            for index in 0..300u32 {
                let cell =
                    RatchetCell::new(CELL_CHAT_MSG, 0, index.to_le_bytes().to_vec()).expect("cell");
                for wire in peer.encrypt(&cell).expect("encrypt") {
                    if server_write.write_all(&wire).await.is_err() {
                        return (server_write, peer);
                    }
                }
            }
            (server_write, peer)
        });

        let (mut server_write, mut peer) = peer.await.expect("flood");
        // Give the receiver time to fill `inbound` and block on it.
        tokio::time::sleep(Duration::from_secs(1)).await;
        sender
            .send_urgent(RatchetCell::new(CELL_PANIC_WIPE, 0, Vec::new()).expect("cell"))
            .await
            .expect("send panic");

        let mut server_read = server_read;
        let mut buffer = [0u8; CELL_WIRE_LEN];
        let delivered = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                server_read
                    .read_exact(&mut buffer)
                    .await
                    .expect("read frame");
                let Ok(outcome) = peer.decrypt(&buffer) else {
                    continue;
                };
                if outcome.cell.cell_type == CELL_PANIC_WIPE {
                    return;
                }
            }
        })
        .await;
        assert!(
            delivered.is_ok(),
            "panic must bypass a saturated inbound queue"
        );

        let _ = server_write.write_all(&[]).await;
        tasks.abort();
    }
}
