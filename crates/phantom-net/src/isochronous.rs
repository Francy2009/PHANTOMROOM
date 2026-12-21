//! Isochronous constant-bit-rate 4096-byte tunnel.
//!
//! The metronome has three gears: Stealth (16 KiB/s), Balanced (128 KiB/s)
//! and Burst (512 KiB/s). At each tick the scheduler pops from a priority
//! queue; when every queue is empty it emits an encrypted `CHAFF` cell so the
//! wire rate never drops.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use phantom_crypto::pq_ratchet::{
    PqDoubleRatchet, RatchetCell, RatchetCheckpoint, CELL_CHAFF, CELL_DATA_LEN, CELL_PANIC_WIPE,
    CELL_RATCHET_KEM_INIT, CELL_RATCHET_KEM_RESP, CELL_WIRE_LEN,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Mutex};

use crate::cell::CellType;
use crate::NetError;

/// Stealth gear: 16 KiB/s, i.e. four 4096-byte cells per second.
pub const STEALTH_BYTES_PER_SEC: u64 = 16 * 1024;

/// Balanced gear: 128 KiB/s.
pub const BALANCED_BYTES_PER_SEC: u64 = 128 * 1024;

/// Burst gear: 512 KiB/s.
pub const BURST_BYTES_PER_SEC: u64 = 512 * 1024;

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
}

/// Tunnel role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRole {
    /// Host/initiator.
    Initiator,
    /// Joiner/responder.
    Responder,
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
    outbound: mpsc::Sender<RatchetCell>,
    urgent: mpsc::Sender<RatchetCell>,
    inbound: mpsc::Receiver<RatchetCell>,
    security: mpsc::UnboundedReceiver<()>,
    gear: mpsc::Sender<MetronomeGear>,
    checkpoints: watch::Receiver<RatchetCheckpoint>,
}

impl TunnelConnection {
    /// Splits the connection into a cloneable sender and a receiver.
    #[must_use]
    pub fn split(self) -> (TunnelSender, TunnelReceiver) {
        (
            TunnelSender {
                outbound: self.outbound,
                urgent: self.urgent,
                gear: self.gear,
            },
            TunnelReceiver {
                inbound: self.inbound,
                security: self.security,
                checkpoints: self.checkpoints,
            },
        )
    }

    /// Queues a cell.
    pub async fn send(&self, cell: RatchetCell) -> Result<(), NetError> {
        self.outbound.send(cell).await.map_err(|_| NetError::Closed)
    }

    /// Receives a data cell.
    pub async fn recv(&mut self) -> Result<RatchetCell, NetError> {
        self.inbound.recv().await.ok_or(NetError::Closed)
    }
}

/// Cloneable tunnel sender.
#[derive(Clone)]
pub struct TunnelSender {
    outbound: mpsc::Sender<RatchetCell>,
    urgent: mpsc::Sender<RatchetCell>,
    gear: mpsc::Sender<MetronomeGear>,
}

impl TunnelSender {
    /// Queues a cell.
    pub async fn send(&self, cell: RatchetCell) -> Result<(), NetError> {
        self.outbound.send(cell).await.map_err(|_| NetError::Closed)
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

/// Tunnel receiver.
pub struct TunnelReceiver {
    inbound: mpsc::Receiver<RatchetCell>,
    security: mpsc::UnboundedReceiver<()>,
    checkpoints: watch::Receiver<RatchetCheckpoint>,
}

impl TunnelReceiver {
    /// Receives a data cell.
    pub async fn recv(&mut self) -> Result<RatchetCell, NetError> {
        self.inbound.recv().await.ok_or(NetError::Closed)
    }

    /// Receives an immediate tunnel security alert.
    pub async fn recv_security(&mut self) -> Result<(), NetError> {
        self.security.recv().await.ok_or(NetError::Closed)
    }

    /// Rotating-verification checkpoints of the ratchet (latest value).
    #[must_use]
    pub fn checkpoints(&self) -> watch::Receiver<RatchetCheckpoint> {
        self.checkpoints.clone()
    }

    /// Returns and clears a pending security alert.
    pub fn take_security_alert(&mut self) -> bool {
        self.security.try_recv().is_ok()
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
        root_key: [u8; 32],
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
        let (urgent_tx, urgent_rx) = mpsc::channel(1);
        let (inbound_tx, inbound_rx) = mpsc::channel(256);
        let (security_tx, security_rx) = mpsc::unbounded_channel();
        let (control_tx, control_rx) = mpsc::channel(256);
        let (gear_tx, gear_rx) = mpsc::channel(8);

        let send_task = tokio::spawn(send_loop(
            writer,
            Arc::clone(&ratchet),
            SendChannels {
                outbound: outbound_rx,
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
            inbound_tx,
            security_tx,
            control_tx,
            config.frame_observer,
            checkpoint_tx,
        ));

        (
            TunnelConnection {
                outbound: outbound_tx,
                urgent: urgent_tx,
                inbound: inbound_rx,
                security: security_rx,
                gear: gear_tx,
                checkpoints: checkpoint_rx,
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
        mut urgent,
        mut control,
        gear: mut gear_rx,
    } = channels;
    let mut interval = tokio::time::interval(Duration::from_micros(gear.cell_interval_micros()));
    // Default is `Burst`: after a stall (slow peer, blocked writer, busy app)
    // the missed ticks fire back to back and the constant-bit-rate pattern
    // collapses into a burst, which is exactly the signal the metronome exists
    // to hide. Skip the missed ticks instead: the wire rate stays constant and
    // no catch-up burst is produced.
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
                    Some(cell) => {
                        let priority = CellType::from_u8(cell.cell_type)
                            .map_or(0, CellType::priority);
                        cells.push(PrioritizedCell { priority, sequence, cell });
                        sequence = sequence.wrapping_add(1);
                    }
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
                        interval.reset_after(Duration::from_micros(new_gear.cell_interval_micros()));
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

async fn recv_loop<R>(
    mut reader: R,
    ratchet: Arc<Mutex<PqDoubleRatchet>>,
    inbound: mpsc::Sender<RatchetCell>,
    security: mpsc::UnboundedSender<()>,
    control: mpsc::Sender<Vec<u8>>,
    observer: Option<mpsc::UnboundedSender<(Instant, usize)>>,
    checkpoints: Arc<watch::Sender<RatchetCheckpoint>>,
) where
    R: AsyncRead + Unpin,
{
    let mut wire = vec![0u8; CELL_WIRE_LEN];
    let mut consecutive_invalid = 0u32;
    loop {
        if reader.read_exact(&mut wire).await.is_err() {
            break;
        }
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
            Err(_) => {
                // Replayed, corrupted or unauthenticated cell: drop it and keep
                // the session alive, but bound the flood so an attacker cannot
                // keep the receiver busy forever.
                consecutive_invalid = consecutive_invalid.saturating_add(1);
                if consecutive_invalid >= MAX_CONSECUTIVE_INVALID_CELLS {
                    let _ = security.send(());
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
    }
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
        let (connection, tasks) =
            IsochronousTunnel::spawn(client, root, TunnelRole::Initiator, TunnelConfig::default());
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
        let mut responder = PqDoubleRatchet::new_responder(root);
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

    #[tokio::test]
    async fn invalid_cell_flood_emits_a_specific_alert() {
        let root = [8u8; 32];
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (connection, tasks) =
            IsochronousTunnel::spawn(client, root, TunnelRole::Initiator, TunnelConfig::default());
        let (_sender, mut receiver) = connection.split();
        let (_server_read, mut server_write) = tokio::io::split(server);

        for _ in 0..MAX_CONSECUTIVE_INVALID_CELLS {
            server_write
                .write_all(&[0xA5u8; CELL_WIRE_LEN])
                .await
                .expect("write invalid cell");
        }
        server_write.flush().await.expect("flush");

        tokio::time::timeout(Duration::from_secs(2), receiver.recv_security())
            .await
            .expect("security alert deadline")
            .expect("security alert");
        assert!(matches!(receiver.recv().await, Err(NetError::Closed)));
        tasks.abort();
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
            IsochronousTunnel::spawn(local, root, TunnelRole::Initiator, config());
        let (joiner, joiner_tasks) =
            IsochronousTunnel::spawn(remote, root, TunnelRole::Responder, config());
        let (_hs, host_rx) = host.split();
        let (_js, joiner_rx) = joiner.split();
        let host_checkpoint = *host_rx.checkpoints().borrow();
        let joiner_checkpoint = *joiner_rx.checkpoints().borrow();
        assert_eq!(host_checkpoint.generation, 0);
        assert_eq!(host_checkpoint, joiner_checkpoint);

        let (other, other_tasks) = IsochronousTunnel::spawn(
            tokio::io::duplex(1024).0,
            [0x43u8; 32],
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
            root,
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
        let mut responder = PqDoubleRatchet::new_responder(root);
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

    /// A full inbound queue must never freeze the sender: otherwise the urgent
    /// `PANIC_WIPE` lane never reaches the peer, which keeps its copy.
    #[tokio::test]
    async fn panic_is_delivered_while_inbound_queue_is_saturated() {
        let root = [0x2Bu8; 32];
        let (client, server) = tokio::io::duplex(4 * 1024 * 1024);
        let (connection, tasks) =
            IsochronousTunnel::spawn(client, root, TunnelRole::Responder, TunnelConfig::default());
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
            let mut peer = PqDoubleRatchet::new_initiator(root);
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
