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
    PqDoubleRatchet, RatchetCell, CELL_CHAFF, CELL_DATA_LEN, CELL_RATCHET_KEM_INIT,
    CELL_RATCHET_KEM_RESP, CELL_WIRE_LEN,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};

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
    inbound: mpsc::Receiver<RatchetCell>,
    gear: mpsc::Sender<MetronomeGear>,
}

impl TunnelConnection {
    /// Splits the connection into a cloneable sender and a receiver.
    #[must_use]
    pub fn split(self) -> (TunnelSender, TunnelReceiver) {
        (
            TunnelSender {
                outbound: self.outbound,
                gear: self.gear,
            },
            TunnelReceiver {
                inbound: self.inbound,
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
    gear: mpsc::Sender<MetronomeGear>,
}

impl TunnelSender {
    /// Queues a cell.
    pub async fn send(&self, cell: RatchetCell) -> Result<(), NetError> {
        self.outbound.send(cell).await.map_err(|_| NetError::Closed)
    }

    /// Changes the metronome gear at runtime.
    pub async fn set_gear(&self, gear: MetronomeGear) -> Result<(), NetError> {
        self.gear.send(gear).await.map_err(|_| NetError::Closed)
    }
}

/// Tunnel receiver.
pub struct TunnelReceiver {
    inbound: mpsc::Receiver<RatchetCell>,
}

impl TunnelReceiver {
    /// Receives a data cell.
    pub async fn recv(&mut self) -> Result<RatchetCell, NetError> {
        self.inbound.recv().await.ok_or(NetError::Closed)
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
        let ratchet = Arc::new(Mutex::new(match role {
            TunnelRole::Initiator => PqDoubleRatchet::new_initiator(root_key),
            TunnelRole::Responder => PqDoubleRatchet::new_responder(root_key),
        }));

        let (outbound_tx, outbound_rx) = mpsc::channel(256);
        let (inbound_tx, inbound_rx) = mpsc::channel(256);
        let (control_tx, control_rx) = mpsc::channel(256);
        let (gear_tx, gear_rx) = mpsc::channel(8);

        let send_task = tokio::spawn(send_loop(
            writer,
            Arc::clone(&ratchet),
            outbound_rx,
            control_rx,
            gear_rx,
            config.gear,
            config.frame_observer.clone(),
        ));
        let recv_task = tokio::spawn(recv_loop(
            reader,
            ratchet,
            inbound_tx,
            control_tx,
            config.frame_observer,
        ));

        (
            TunnelConnection {
                outbound: outbound_tx,
                inbound: inbound_rx,
                gear: gear_tx,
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

async fn send_loop<W>(
    mut writer: W,
    ratchet: Arc<Mutex<PqDoubleRatchet>>,
    mut outbound: mpsc::Receiver<RatchetCell>,
    mut control: mpsc::Receiver<Vec<u8>>,
    mut gear_rx: mpsc::Receiver<MetronomeGear>,
    gear: MetronomeGear,
    observer: Option<mpsc::UnboundedSender<(Instant, usize)>>,
) where
    W: AsyncWrite + Unpin,
{
    let mut interval = tokio::time::interval(Duration::from_micros(gear.cell_interval_micros()));
    let mut control_wire = VecDeque::new();
    let mut wire_queue = VecDeque::new();
    let mut cells = BinaryHeap::new();
    let mut sequence = 0u64;
    let mut outbound_open = true;
    let mut control_open = true;
    let mut gear_open = true;

    loop {
        tokio::select! {
            _ = interval.tick() => {
                let Ok(wire) = next_wire(&ratchet, &mut control_wire, &mut wire_queue, &mut cells).await else {
                    break;
                };
                if writer.write_all(&wire).await.is_err() {
                    break;
                }
                if let Some(observer) = &observer {
                    let _ = observer.send((Instant::now(), wire.len()));
                }
            }
            result = outbound.recv(), if outbound_open => {
                match result {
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
    wire_queue: &mut VecDeque<Vec<u8>>,
    cells: &mut BinaryHeap<PrioritizedCell>,
) -> Result<Vec<u8>, NetError> {
    if let Some(wire) = control_wire.pop_front() {
        return Ok(wire);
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
        wire_queue.push_back(wire);
    }
    wire_queue.pop_front().ok_or(NetError::RatchetFailed)
}

async fn recv_loop<R>(
    mut reader: R,
    ratchet: Arc<Mutex<PqDoubleRatchet>>,
    inbound: mpsc::Sender<RatchetCell>,
    control: mpsc::Sender<Vec<u8>>,
    observer: Option<mpsc::UnboundedSender<(Instant, usize)>>,
) where
    R: AsyncRead + Unpin,
{
    let mut wire = vec![0u8; CELL_WIRE_LEN];
    loop {
        if reader.read_exact(&mut wire).await.is_err() {
            break;
        }
        if let Some(observer) = &observer {
            let _ = observer.send((Instant::now(), wire.len()));
        }
        let Ok(outcome) = ratchet.lock().await.decrypt(&wire) else {
            break;
        };
        for response in outcome.outgoing {
            if control.send(response).await.is_err() {
                return;
            }
        }
        if !is_control_cell(outcome.cell.cell_type) && inbound.send(outcome.cell).await.is_err() {
            return;
        }
    }
}

fn is_control_cell(cell_type: u8) -> bool {
    matches!(
        cell_type,
        CELL_CHAFF | CELL_RATCHET_KEM_INIT | CELL_RATCHET_KEM_RESP
    )
}
