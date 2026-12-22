//! One tunnel over three Tor circuits, any two of which are enough.
//!
//! [`MultipathTunnel`] sits below [`crate::IsochronousTunnel`] and looks like
//! a single byte stream to it. Every encrypted cell is split into three
//! shares (see [`phantom_crypto::multipath`]), one per path, all handed over
//! at the same tick of the same metronome: what a path carries depends on the
//! clock, never on what is being said.
//!
//! # Order and memory
//!
//! Each path is an ordered, reliable stream that carries *every* cell, so
//! shares need no visible number and complete cells never overtake each
//! other: cell `n` is recovered when the second-fastest path delivers its
//! share, and by then both have delivered everything before it.
//!
//! * The receiver keeps at most [`RECEIVE_WINDOW`] shares per path. A path
//!   that is ahead waits; the shares of a path that is behind are checked and
//!   thrown away.
//! * The sender lets the tunnel run at most [`SEND_WINDOW`] cells ahead of
//!   the second-fastest path, so the metronome feels the same backpressure as
//!   on a single stream. Up to [`MAX_PATH_LAG`] shares wait for the slowest.
//!
//! # Losing a path
//!
//! A path is closed for good when its stream ends, when a share fails its
//! MAC, when it lags too much, or when it stays silent for
//! [`PATH_SILENCE`] while the others go on: a stop of the whole network costs
//! no path. The tunnel continues with the other two; when only one is left, no more cells can be recovered and the
//! tunnel ends.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use futures::stream::FuturesUnordered;
use futures::StreamExt;
use phantom_crypto::multipath::{
    join_cell, split_cell, LinkKeys, LinkNonces, PathPolicy, ShareOpener, ShareSealer, Side,
    ACCEPT_LEN, ATTACH_LEN, CONFIRM_LEN, LINK_NONCE_LEN, OFFER_LEN, PATHS, PATH_THRESHOLD,
    SHARE_WIRE_LEN, START_LEN,
};
use phantom_crypto::pq_ratchet::CELL_WIRE_LEN;
use rand::Rng;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, Join, ReadHalf, WriteHalf,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::NetError;

/// Verified shares a path may be ahead of the cell being recovered.
pub const RECEIVE_WINDOW: usize = 64;

/// Cells the tunnel may be ahead of the second-fastest path.
pub const SEND_WINDOW: u64 = 8;

/// Shares that may wait for the slowest path before it is closed: 4 minutes at
/// the slow gear, 32 s at the normal one, 8 s at the fast one, about 4 MiB.
pub const MAX_PATH_LAG: usize = 1024;

/// A path that delivers nothing for this long while the others go on is
/// closed.
pub const PATH_SILENCE: Duration = Duration::from_secs(30);

/// Cells the others must have delivered meanwhile for a silence to count.
pub const SILENCE_MIN_LAG: u64 = 32;

/// Time allowed to open the additional paths.
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(120);

/// Time allowed for the opening messages of one path.
pub const OPEN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Pause between two attempts of the joiner to open a path.
const DIAL_RETRY_DELAY: Duration = Duration::from_secs(3);

/// Connections being authenticated at the same time by the host.
const MAX_PENDING_LINKS: usize = 8;

/// Connections that may fail authentication before the host stops listening.
const MAX_REFUSED_LINKS: u32 = 8;

/// Time given to the last queued cells once one end stops.
const LINGER: Duration = Duration::from_secs(5);

/// A bidirectional byte stream over one circuit.
pub trait PathStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> PathStream for T {}

/// Type-erased [`PathStream`].
pub type BoxedPath = Box<dyn PathStream>;

/// The host's source of additional paths.
#[async_trait]
pub trait PathAcceptor: Send {
    /// Next incoming stream, `None` when there will be no more.
    ///
    /// Must be cancel-safe: it is polled again after being dropped.
    async fn accept_path(&mut self) -> Option<BoxedPath>;
}

/// The joiner's way to open additional paths.
#[async_trait]
pub trait PathDialer: Send + Sync {
    /// Opens a stream over a circuit shared with no other path.
    async fn dial_path(&self) -> Result<BoxedPath, NetError>;
}

/// An authenticated path, ready to carry shares.
pub struct OpenPath {
    index: usize,
    stream: BoxedPath,
    sealer: ShareSealer,
    opener: ShareOpener,
}

impl OpenPath {
    fn new(link: &LinkKeys, index: u8, nonces: &LinkNonces, stream: BoxedPath) -> Self {
        let (sealer, opener) = link.path_keys(index, nonces);
        Self {
            index: usize::from(index),
            stream,
            sealer,
            opener,
        }
    }
}

// ---- opening the paths ----------------------------------------------------------

fn fresh_nonce() -> [u8; LINK_NONCE_LEN] {
    let mut nonce = [0u8; LINK_NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    nonce
}

async fn send<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> Result<(), NetError> {
    stream
        .write_all(bytes)
        .await
        .map_err(|_| NetError::Closed)?;
    stream.flush().await.map_err(|_| NetError::Closed)
}

async fn receive<const N: usize, S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<[u8; N], NetError> {
    let mut bytes = [0u8; N];
    stream
        .read_exact(&mut bytes)
        .await
        .map_err(|_| NetError::Closed)?;
    Ok(bytes)
}

/// Outcome of [`negotiate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agreement {
    /// Both ends will use several paths.
    pub multipath: bool,
    /// What the peer asked for.
    pub peer: PathPolicy,
    nonces: LinkNonces,
}

/// Agrees with the peer, on the first path, whether to use more paths.
///
/// Runs right after the handshake. The messages are authenticated with the
/// root key, so nobody on the way can turn multiple paths off unnoticed.
pub async fn negotiate<S>(
    stream: &mut S,
    link: &LinkKeys,
    policy: PathPolicy,
) -> Result<Agreement, NetError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(OPEN_HANDSHAKE_TIMEOUT, async {
        let own = fresh_nonce();
        send(stream, &link.offer(policy, &own)).await?;
        let offer = receive::<OFFER_LEN, _>(stream).await?;
        let (peer, theirs) = link.open_offer(&offer).ok_or(NetError::PathRejected)?;
        let nonces = match link.side() {
            Side::Initiator => LinkNonces {
                initiator: own,
                responder: theirs,
            },
            Side::Responder => LinkNonces {
                initiator: theirs,
                responder: own,
            },
        };
        Ok(Agreement {
            multipath: policy.agree(peer),
            peer,
            nonces,
        })
    })
    .await
    .map_err(|_| NetError::Timeout)?
}

/// Host side of the opening of one path.
async fn admit(link: &LinkKeys, mut stream: BoxedPath) -> Result<OpenPath, NetError> {
    let attach = receive::<ATTACH_LEN, _>(&mut stream).await?;
    let (path, responder) = link.open_attach(&attach).ok_or(NetError::PathRejected)?;
    let nonces = LinkNonces {
        initiator: fresh_nonce(),
        responder,
    };
    send(&mut stream, &link.accept(path, &nonces)).await?;
    let confirm = receive::<CONFIRM_LEN, _>(&mut stream).await?;
    if !link.open_confirm(path, &nonces, &confirm) {
        return Err(NetError::PathRejected);
    }
    Ok(OpenPath::new(link, path, &nonces, stream))
}

/// Joiner side of the opening of one path.
async fn attach(link: &LinkKeys, path: u8, mut stream: BoxedPath) -> Result<OpenPath, NetError> {
    let own = fresh_nonce();
    send(&mut stream, &link.attach(path, &own)).await?;
    let accept = receive::<ACCEPT_LEN, _>(&mut stream).await?;
    let nonces = link
        .open_accept(path, &own, &accept)
        .ok_or(NetError::PathRejected)?;
    send(&mut stream, &link.confirm(path, &nonces)).await?;
    Ok(OpenPath::new(link, path, &nonces, stream))
}

fn count(opened: &[Option<OpenPath>; PATHS]) -> usize {
    opened.iter().flatten().count()
}

fn collect(opened: [Option<OpenPath>; PATHS]) -> Result<Vec<OpenPath>, NetError> {
    let paths: Vec<OpenPath> = opened.into_iter().flatten().collect();
    if paths.len() < PATH_THRESHOLD {
        return Err(NetError::TooFewPaths);
    }
    Ok(paths)
}

/// Host: waits for the additional paths, then tells the joiner to start.
///
/// `progress` is called with the number of open paths. Fails when fewer than
/// two paths are open at the deadline: the people asked for several paths,
/// so the session never falls back to one.
pub async fn open_as_host(
    first: BoxedPath,
    link: &LinkKeys,
    agreement: &Agreement,
    acceptor: &mut dyn PathAcceptor,
    limit: Duration,
    mut progress: impl FnMut(usize) + Send,
) -> Result<Vec<OpenPath>, NetError> {
    let deadline = Instant::now() + limit;
    let mut first = OpenPath::new(link, 0, &agreement.nonces, first);
    let mut extra: [Option<OpenPath>; PATHS] = std::array::from_fn(|_| None);
    let mut pending = FuturesUnordered::new();
    let mut refused = 0u32;
    let mut listening = true;
    progress(1);
    while count(&extra) + 1 < PATHS {
        let mut probe = [0u8; 1];
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => break,
            // The joiner says nothing on the first path until it is told to
            // start: anything here means that it left.
            _ = first.stream.read(&mut probe) => return Err(NetError::Closed),
            stream = acceptor.accept_path(), if listening && pending.len() < MAX_PENDING_LINKS => {
                match stream {
                    Some(stream) => pending.push(tokio::time::timeout(
                        OPEN_HANDSHAKE_TIMEOUT,
                        admit(link, stream),
                    )),
                    None => listening = false,
                }
            }
            Some(outcome) = pending.next() => match outcome {
                Ok(Ok(path)) if extra[path.index].is_none() => {
                    let index = path.index;
                    extra[index] = Some(path);
                    progress(count(&extra) + 1);
                }
                _ => {
                    refused += 1;
                    listening &= refused < MAX_REFUSED_LINKS;
                }
            }
        }
        if !listening && pending.is_empty() {
            break;
        }
    }
    let opened = extra
        .iter()
        .flatten()
        .fold(1u8, |mask, path| mask | 1 << path.index);
    send(&mut first.stream, &link.start(opened)).await?;
    extra[0] = Some(first);
    collect(extra)
}

/// Joiner: opens the additional paths and waits for the host to start.
pub async fn open_as_joiner(
    first: BoxedPath,
    link: &LinkKeys,
    agreement: &Agreement,
    dialer: &dyn PathDialer,
    limit: Duration,
    mut progress: impl FnMut(usize) + Send,
) -> Result<Vec<OpenPath>, NetError> {
    // The host decides when to stop waiting; leave it room to say so.
    let deadline = Instant::now() + limit + OPEN_HANDSHAKE_TIMEOUT;
    let mut first = OpenPath::new(link, 0, &agreement.nonces, first);
    let mut opened: [Option<OpenPath>; PATHS] = std::array::from_fn(|_| None);
    let mut dialing: FuturesUnordered<_> = (1..PATHS as u8)
        .map(|path| async move {
            loop {
                if let Ok(stream) = dialer.dial_path().await {
                    let attempt = attach(link, path, stream);
                    if let Ok(Ok(open)) =
                        tokio::time::timeout(OPEN_HANDSHAKE_TIMEOUT, attempt).await
                    {
                        return open;
                    }
                }
                tokio::time::sleep(DIAL_RETRY_DELAY).await;
            }
        })
        .collect();
    progress(1);
    let started = {
        let start = receive::<START_LEN, _>(&mut first.stream);
        tokio::pin!(start);
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => return Err(NetError::Timeout),
                bytes = &mut start => break link.open_start(&bytes?).ok_or(NetError::PathRejected)?,
                Some(path) = dialing.next() => {
                    let index = path.index;
                    opened[index] = Some(path);
                    progress(count(&opened) + 1);
                }
            }
        }
    };
    // The host may see our last message before our own write returns.
    let _ = tokio::time::timeout(LINGER, async {
        while (1..PATHS).any(|path| started & 1 << path != 0 && opened[path].is_none()) {
            let Some(path) = dialing.next().await else {
                break;
            };
            let index = path.index;
            opened[index] = Some(path);
        }
    })
    .await;
    drop(dialing);
    for (index, path) in opened.iter_mut().enumerate() {
        if started & 1 << index == 0 {
            *path = None;
        }
    }
    opened[0] = Some(first);
    collect(opened)
}

// ---- running tunnel -------------------------------------------------------------

/// Which paths are in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PathStatus {
    /// Path `n` is open.
    pub open: [bool; PATHS],
    /// Path `n` was closed because it delivered altered data.
    pub altered: [bool; PATHS],
}

impl PathStatus {
    /// Number of open paths.
    #[must_use]
    pub fn live(&self) -> usize {
        self.open.iter().filter(|open| **open).count()
    }
}

/// Shared state: closes paths and publishes [`PathStatus`].
struct Board {
    tokens: [CancellationToken; PATHS],
    status: watch::Sender<PathStatus>,
}

impl Board {
    /// The path is no longer used in either direction.
    fn close(&self, path: usize, altered: bool) {
        self.mark(path, altered);
        self.tokens[path].cancel();
    }

    /// The path cannot send any more, but may still deliver.
    fn mark(&self, path: usize, altered: bool) {
        self.status.send_if_modified(|status| {
            let before = *status;
            status.open[path] = false;
            status.altered[path] |= altered;
            *status != before
        });
    }
}

/// The byte stream to run [`crate::IsochronousTunnel`] on.
pub type MultipathStream = Join<DuplexStream, DuplexStream>;

/// Factory of the multi-path stream.
pub struct MultipathTunnel;

impl MultipathTunnel {
    /// Starts moving cells over `paths`.
    ///
    /// The background task ends by itself, after delivering what was already
    /// queued, once the returned stream is dropped.
    #[must_use]
    pub fn spawn(paths: Vec<OpenPath>) -> (MultipathStream, watch::Receiver<PathStatus>) {
        // Two one-way pipes, so that each direction can end on its own.
        let (outgoing, cells) = tokio::io::duplex(CELL_WIRE_LEN);
        let (recovered, incoming) = tokio::io::duplex(4 * CELL_WIRE_LEN);
        let mut status = PathStatus::default();
        for path in &paths {
            status.open[path.index] = true;
        }
        let (status_tx, status_rx) = watch::channel(status);
        let board = Arc::new(Board {
            tokens: std::array::from_fn(|_| CancellationToken::new()),
            status: status_tx,
        });
        tokio::spawn(supervise(paths, cells, recovered, board));
        (tokio::io::join(incoming, outgoing), status_rx)
    }
}

async fn supervise(
    paths: Vec<OpenPath>,
    cells: DuplexStream,
    recovered: DuplexStream,
    board: Arc<Board>,
) {
    let mut tasks = JoinSet::new();
    let (progress_tx, progress_rx) = mpsc::unbounded_channel();
    let mut lanes: [Option<SendLane>; PATHS] = std::array::from_fn(|_| None);
    let mut feeds: [ReceiveLane; PATHS] = std::array::from_fn(|_| ReceiveLane::closed());
    for path in paths {
        let index = path.index;
        let (reader, writer) = tokio::io::split(path.stream);
        let (queue_tx, queue_rx) = mpsc::channel(MAX_PATH_LAG);
        let (share_tx, share_rx) = mpsc::channel(RECEIVE_WINDOW);
        lanes[index] = Some(SendLane {
            queue: queue_tx,
            sealer: path.sealer,
            written: 0,
        });
        feeds[index] = ReceiveLane::open(share_rx);
        tasks.spawn(write_path(
            index,
            writer,
            queue_rx,
            board.tokens[index].clone(),
            progress_tx.clone(),
        ));
        tasks.spawn(read_path(
            index,
            reader,
            path.opener,
            share_tx,
            Arc::clone(&board),
        ));
    }
    drop(progress_tx);

    let split = split_cells(cells, lanes, progress_rx, Arc::clone(&board));
    let merge = merge_shares(recovered, feeds, Arc::clone(&board));
    tokio::pin!(split, merge);
    tokio::select! {
        () = &mut split => {
            // Nothing more to send. What the peer sent last (an emergency
            // wipe, for instance) may still be on its way.
            let _ = tokio::time::timeout(LINGER, merge).await;
        }
        () = &mut merge => split.await,
    }
    for token in &board.tokens {
        token.cancel();
    }
    tasks.shutdown().await;
}

/// Sending half of a path, as seen by [`split_cells`].
struct SendLane {
    queue: mpsc::Sender<Vec<u8>>,
    sealer: ShareSealer,
    /// Shares handed over to the circuit.
    written: u64,
}

/// What a writer reports back.
enum Progress {
    Written(usize),
    Failed(usize),
}

/// Shares written by the second-fastest live lane: what the peer will be
/// able to recover. `None` when fewer than two lanes are left.
fn pace(lanes: &[Option<SendLane>; PATHS]) -> Option<u64> {
    let mut written: Vec<u64> = lanes.iter().flatten().map(|lane| lane.written).collect();
    written.sort_unstable_by(|a, b| b.cmp(a));
    written.get(PATH_THRESHOLD - 1).copied()
}

/// Reads the tunnel's cells and hands one share of each to every live path.
async fn split_cells(
    mut cells: DuplexStream,
    mut lanes: [Option<SendLane>; PATHS],
    mut progress: mpsc::UnboundedReceiver<Progress>,
    board: Arc<Board>,
) {
    let mut cell = vec![0u8; CELL_WIRE_LEN];
    let mut filled = 0usize;
    let mut produced = 0u64;
    loop {
        let Some(pace) = pace(&lanes) else {
            // One path cannot carry a cell: stop accepting them.
            return;
        };
        tokio::select! {
            biased;
            event = progress.recv() => match event {
                Some(Progress::Written(index)) => {
                    if let Some(lane) = &mut lanes[index] {
                        lane.written += 1;
                    }
                }
                Some(Progress::Failed(index)) => lanes[index] = None,
                None => return,
            },
            read = cells.read(&mut cell[filled..]), if produced - pace < SEND_WINDOW => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(bytes) => filled += bytes,
                }
                if filled < CELL_WIRE_LEN {
                    continue;
                }
                filled = 0;
                produced += 1;
                for (index, share) in split_cell(&cell).into_iter().enumerate() {
                    let Some(lane) = &mut lanes[index] else {
                        continue;
                    };
                    let frame = lane.sealer.seal(share);
                    // Full only for a third lane that lags: the two that set
                    // the pace never have more than `SEND_WINDOW` waiting.
                    if lane.queue.try_send(frame).is_err() {
                        lanes[index] = None;
                        board.close(index, false);
                    }
                }
            }
        }
    }
    // The tunnel is gone. Closing the queues lets the writers finish what
    // they have and close their streams.
    drop(lanes);
    let _ = tokio::time::timeout(LINGER, async { while progress.recv().await.is_some() {} }).await;
}

/// Writes the queued shares of one path.
async fn write_path(
    index: usize,
    mut writer: WriteHalf<BoxedPath>,
    mut queue: mpsc::Receiver<Vec<u8>>,
    closed: CancellationToken,
    progress: mpsc::UnboundedSender<Progress>,
) {
    let run = async {
        while let Some(frame) = queue.recv().await {
            writer.write_all(&frame).await?;
            // Tor keeps an incomplete relay cell until it is flushed.
            writer.flush().await?;
            let _ = progress.send(Progress::Written(index));
        }
        writer.shutdown().await
    };
    let finished = tokio::select! {
        () = closed.cancelled() => false,
        result = run => result.is_ok(),
    };
    if !finished {
        let _ = progress.send(Progress::Failed(index));
    }
}

/// Reads and verifies the shares of one path.
async fn read_path(
    index: usize,
    mut reader: ReadHalf<BoxedPath>,
    mut opener: ShareOpener,
    shares: mpsc::Sender<Vec<u8>>,
    board: Arc<Board>,
) {
    let closed = board.tokens[index].clone();
    let run = async {
        let mut frame = vec![0u8; SHARE_WIRE_LEN];
        loop {
            if reader.read_exact(&mut frame).await.is_err() {
                return Some(false);
            }
            let Some(share) = opener.open(&frame) else {
                return Some(true);
            };
            if shares.send(share).await.is_err() {
                // The local tunnel stopped: the path itself is fine and may
                // still have something to send.
                return None;
            }
        }
    };
    let failed = tokio::select! {
        () = closed.cancelled() => Some(false),
        failed = run => failed,
    };
    if let Some(altered) = failed {
        board.close(index, altered);
    }
}

/// Receiving half of a path, as seen by [`merge_shares`].
struct ReceiveLane {
    shares: Option<mpsc::Receiver<Vec<u8>>>,
    /// Share of the cell being recovered.
    head: Option<Vec<u8>>,
    /// Number of the next share `shares` will deliver.
    next: u64,
    /// When the last share arrived.
    heard: Instant,
    /// Time passed since then in which the other paths went on.
    silent: Duration,
}

impl ReceiveLane {
    fn closed() -> Self {
        Self {
            shares: None,
            head: None,
            next: 0,
            heard: Instant::now(),
            silent: Duration::ZERO,
        }
    }

    fn open(shares: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            shares: Some(shares),
            ..Self::closed()
        }
    }
}

/// Next share of any lane that has none waiting.
struct NextShare<'a>(&'a mut [ReceiveLane; PATHS]);

impl Future for NextShare<'_> {
    type Output = (usize, Option<Vec<u8>>);

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        for (index, lane) in self.0.iter_mut().enumerate() {
            if lane.head.is_some() {
                continue;
            }
            if let Some(shares) = &mut lane.shares {
                if let Poll::Ready(share) = shares.poll_recv(context) {
                    return Poll::Ready((index, share));
                }
            }
        }
        Poll::Pending
    }
}

/// Recovers the cells and writes them, in order, to the tunnel.
async fn merge_shares(
    mut tunnel: DuplexStream,
    mut lanes: [ReceiveLane; PATHS],
    board: Arc<Board>,
) {
    let mut wanted = 0u64;
    let mut ready: Option<Vec<u8>> = None;
    let mut written = 0usize;
    let mut patrol = tokio::time::interval(Duration::from_secs(1));
    patrol.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // When the patrol last passed, and the cells recovered until then.
    let mut passed = (Instant::now(), 0u64);
    loop {
        if ready.is_none() {
            let heads: Vec<usize> = (0..PATHS).filter(|i| lanes[*i].head.is_some()).collect();
            if let [a, b, ..] = heads[..] {
                if let (Some(share_a), Some(share_b)) = (&lanes[a].head, &lanes[b].head) {
                    ready = join_cell(a, share_a, b, share_b);
                }
                if ready.is_none() {
                    return;
                }
                for lane in &mut lanes {
                    lane.head = None;
                }
                wanted += 1;
                written = 0;
            } else {
                let usable = lanes
                    .iter()
                    .filter(|lane| lane.head.is_some() || lane.shares.is_some())
                    .count();
                if usable < PATH_THRESHOLD {
                    // The cell after the last complete one cannot come.
                    return;
                }
            }
        }
        tokio::select! {
            (index, share) = NextShare(&mut lanes) => {
                let lane = &mut lanes[index];
                match share {
                    Some(share) => {
                        lane.heard = Instant::now();
                        lane.silent = Duration::ZERO;
                        // Shares are numbered by position. Already recovered
                        // without this path: drop it.
                        if lane.next >= wanted {
                            lane.head = Some(share);
                        }
                        lane.next += 1;
                    }
                    None => lane.shares = None,
                }
            }
            result = async {
                match &ready {
                    Some(cell) => tunnel.write(&cell[written..]).await,
                    None => std::future::pending().await,
                }
            } => match result {
                Ok(0) | Err(_) => return,
                Ok(bytes) => {
                    written += bytes;
                    if written == CELL_WIRE_LEN {
                        ready = None;
                    }
                }
            },
            _ = patrol.tick() => {
                // No cell recovered: the whole network stopped, not one path.
                let others_went_on = wanted > passed.1;
                let since = passed.0.elapsed();
                passed = (Instant::now(), wanted);
                if !others_went_on {
                    continue;
                }
                for (index, lane) in lanes.iter_mut().enumerate() {
                    lane.silent += since.min(lane.heard.elapsed());
                    if lane.shares.is_some()
                        && wanted.saturating_sub(lane.next) >= SILENCE_MIN_LAG
                        && lane.silent >= PATH_SILENCE
                    {
                        lane.shares = None;
                        board.close(index, false);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "multipath_tests.rs"]
pub(crate) mod tests;
