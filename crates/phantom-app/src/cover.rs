//! Constant background noise ("discreet mode", `--rumore`).
//!
//! Without it, the network provider sees Tor traffic only while a
//! conversation is running, which reveals *when* people talk. With it, the
//! app keeps an encrypted loop to itself through Tor all the time:
//!
//! ```text
//! phantom ── guard ── … rendezvous … ── guard ── phantom
//!   client side of the loop      service side of the loop
//! ```
//!
//! The service has a random identity and restricted discovery with a random
//! key, so nobody else can find or reach it. Both ends write random cells at
//! a fixed rate and discard what they receive.
//!
//! # Rate
//!
//! A real session sends one cell per path at each tick of its metronome, in
//! each direction. The loop crosses the local link twice (once per circuit),
//! so whatever either end writes leaves the machine once and comes back once.
//! At each tick of the same metronome the two ends therefore write, between
//! them, as many cells as a session has paths ([`cells_at_tick`]): one for a
//! normal session, three with `--percorsi`.
//!
//! While a session runs the loop only adds what is missing: nothing in the
//! usual case, the difference if the peer allowed fewer paths or one is lost.
//!
//! # Limits
//!
//! This hides the *presence* of a conversation from someone who watches the
//! local link; it is not a proof of unobservability. Circuit construction,
//! descriptor publication, a gear change during a session and the seconds
//! around a pause still leave small irregularities, and an adversary
//! watching both people can still see both of them running the app.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use phantom_crypto::handshake::derive_tor_client_auth;
use phantom_net::tor_engine::ArtiTorProvider;
use phantom_net::{MailboxEndpoint, MetronomeGear, NetError};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;
use zeroize::Zeroizing;

/// Bytes written per tick: the size of one tunnel cell.
pub const COVER_CELL: usize = 4096;

/// Pause before rebuilding a broken loop.
const RETRY_DELAY: Duration = Duration::from_secs(30);

/// Upper bound for connecting to the freshly published service.
const LOOP_CONNECT_TIMEOUT: Duration = Duration::from_secs(300);

/// Delay between two attempts to reach the freshly published service.
const LOOP_CONNECT_RETRY: Duration = Duration::from_secs(10);

/// The rhythm of the loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverPace {
    /// Metronome gear to imitate.
    pub gear: MetronomeGear,
    /// Paths to imitate: cells sent at each tick by the two ends together.
    pub lanes: u8,
    /// Tick 0, common to both ends.
    since: Instant,
}

/// What the loop should be doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverControl {
    /// Send at this rhythm.
    Run(CoverPace),
    /// Keep the circuits, send nothing (a real session is running).
    Pause,
}

impl CoverControl {
    fn new(gear: MetronomeGear, lanes: u8) -> Self {
        if lanes == 0 {
            return Self::Pause;
        }
        Self::Run(CoverPace {
            gear,
            lanes,
            since: Instant::now(),
        })
    }
}

/// The two ends of the loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopEnd {
    /// The side that connected to the service.
    Client,
    /// The service side.
    Service,
}

/// What the loop is doing, for the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverStatus {
    /// Tor is bootstrapping or the loop is being built.
    Starting,
    /// The loop exists; it sends unless paused.
    Established,
    /// The loop broke or could not be built; a retry is scheduled.
    Retrying,
}

/// Cells `end` writes at tick `tick` (from 1) when the loop imitates `lanes`
/// paths.
///
/// The cells of all ticks are dealt to the two ends in turn, so the total per
/// tick is always `lanes` and both circuits carry the same volume.
#[must_use]
pub const fn cells_at_tick(end: LoopEnd, lanes: u8, tick: u64) -> u64 {
    let lanes = lanes as u64;
    let first = tick.wrapping_mul(lanes);
    // Even positions belong to the client, odd ones to the service.
    let starts_here = matches!(
        (end, first % 2),
        (LoopEnd::Client, 0) | (LoopEnd::Service, 1)
    );
    if starts_here {
        lanes.div_ceil(2)
    } else {
        lanes / 2
    }
}

/// Drives one end of the loop until the stream or the controller goes away.
///
/// `sent` counts the bytes written.
pub async fn pump<S>(
    stream: S,
    end: LoopEnd,
    mut control: watch::Receiver<CoverControl>,
    sent: Arc<AtomicU64>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let discard = async {
        let mut buffer = vec![0u8; COVER_CELL];
        loop {
            if reader.read(&mut buffer).await? == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
            }
        }
    };
    let send = async {
        // Tor encrypts every hop, so the content only has to be unremarkable
        // to the loop itself: one random cell is reused.
        let mut cell = vec![0u8; COVER_CELL];
        rand::rng().fill_bytes(&mut cell);
        loop {
            let current = *control.borrow_and_update();
            let CoverControl::Run(pace) = current else {
                if control.changed().await.is_err() {
                    return Ok(());
                }
                continue;
            };
            let period = Duration::from_micros(pace.gear.cell_interval_micros());
            let mut tick = 0u64;
            loop {
                // Next tick of the common clock. Those missed while writing
                // was slow are skipped, never made up for with a burst.
                let elapsed = pace.since.elapsed().as_micros() / period.as_micros().max(1);
                tick = u64::try_from(elapsed)
                    .unwrap_or(u64::MAX)
                    .max(tick)
                    .saturating_add(1);
                let offset = pace.gear.cell_interval_micros().saturating_mul(tick);
                tokio::select! {
                    biased;
                    changed = control.changed() => {
                        if changed.is_err() {
                            return Ok(());
                        }
                        break;
                    }
                    () = tokio::time::sleep_until(pace.since + Duration::from_micros(offset)) => {
                        for _ in 0..cells_at_tick(end, pace.lanes, tick) {
                            writer.write_all(&cell).await?;
                            // One tunnel cell fills the same number of Tor
                            // cells, the last one partly.
                            writer.flush().await?;
                            sent.fetch_add(COVER_CELL as u64, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    };
    tokio::select! {
        result = discard => result,
        result = send => result,
    }
}

/// Removes the loop's onion service from the RAM keystore on drop.
struct LoopService {
    provider: Arc<ArtiTorProvider>,
    nickname: String,
}

impl Drop for LoopService {
    fn drop(&mut self) {
        let _ = self.provider.forget_onion_service(&self.nickname);
    }
}

/// Builds the loop once and runs it until it breaks.
async fn run_loop_once(
    provider: &Arc<ArtiTorProvider>,
    control: &watch::Receiver<CoverControl>,
    status: &watch::Sender<CoverStatus>,
) -> Result<(), NetError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    let mut auth_key = Zeroizing::new([0u8; 32]);
    let mut name = [0u8; 8];
    {
        let mut rng = rand::rng();
        rng.fill_bytes(&mut seed[..]);
        rng.fill_bytes(&mut auth_key[..]);
        rng.fill_bytes(&mut name);
    }
    let auth = derive_tor_client_auth(&auth_key);
    let nickname = format!("phantom-loop-{:016x}", u64::from_le_bytes(name));
    // Declared before the service so the service stops before its keys go.
    let _retired = LoopService {
        provider: Arc::clone(provider),
        nickname: nickname.clone(),
    };
    let mut service = provider
        .launch_onion_service_with_identity(&nickname, Some(&auth), &seed)
        .await?;
    let address = service.wait_for_address().await?;
    provider.install_client_auth(&MailboxEndpoint::new(address.as_str(), 80), &auth.secret)?;

    let connect = async {
        loop {
            match provider.connect_stream(address.as_str(), 80).await {
                Ok(stream) => return stream,
                Err(_) => tokio::time::sleep(LOOP_CONNECT_RETRY).await,
            }
        }
    };
    let (client, server) = tokio::time::timeout(LOOP_CONNECT_TIMEOUT, async {
        tokio::join!(connect, service.accept())
    })
    .await
    .map_err(|_| NetError::Timeout)?;
    let server = server.ok_or(NetError::Closed)?;
    let _ = status.send(CoverStatus::Established);
    let sent = Arc::new(AtomicU64::new(0));
    // Either end stopping means the loop is broken.
    tokio::select! {
        result = pump(client, LoopEnd::Client, control.clone(), Arc::clone(&sent)) => result,
        result = pump(server, LoopEnd::Service, control.clone(), sent) => result,
    }
    .map_err(|_| NetError::Closed)
}

/// Handle to the background noise. Dropping it stops the loop.
pub struct CoverTraffic {
    control: watch::Sender<CoverControl>,
    status: watch::Receiver<CoverStatus>,
    provider: Arc<OnceLock<Arc<ArtiTorProvider>>>,
    /// Paths of the sessions to imitate.
    lanes: u8,
    task: tokio::task::JoinHandle<()>,
}

impl CoverTraffic {
    /// Boots Tor in the background and keeps the loop alive, imitating a
    /// session at `gear` over `lanes` paths.
    #[must_use]
    pub fn start(gear: MetronomeGear, lanes: u8) -> Self {
        Self::start_on(None, gear, lanes)
    }

    /// Same as [`CoverTraffic::start`] on a client that is already running,
    /// for the end-to-end tests.
    #[cfg(feature = "test-network")]
    #[must_use]
    pub fn start_with(provider: Arc<ArtiTorProvider>, gear: MetronomeGear, lanes: u8) -> Self {
        Self::start_on(Some(provider), gear, lanes)
    }

    fn start_on(ready: Option<Arc<ArtiTorProvider>>, gear: MetronomeGear, lanes: u8) -> Self {
        let (control_tx, control_rx) = watch::channel(CoverControl::new(gear, lanes));
        let (status_tx, status_rx) = watch::channel(CoverStatus::Starting);
        let slot = Arc::new(OnceLock::new());
        let shared = Arc::clone(&slot);
        let task = tokio::spawn(async move {
            let boot = async {
                loop {
                    match ArtiTorProvider::new().await {
                        Ok(provider) => return Arc::new(provider),
                        Err(_) => {
                            let _ = status_tx.send(CoverStatus::Retrying);
                            tokio::time::sleep(RETRY_DELAY).await;
                            let _ = status_tx.send(CoverStatus::Starting);
                        }
                    }
                }
            };
            let provider = match ready {
                Some(provider) => provider,
                None => boot.await,
            };
            let _ = shared.set(Arc::clone(&provider));
            loop {
                let _ = status_tx.send(CoverStatus::Starting);
                let _ = run_loop_once(&provider, &control_rx, &status_tx).await;
                let _ = status_tx.send(CoverStatus::Retrying);
                tokio::time::sleep(RETRY_DELAY).await;
            }
        });
        Self {
            control: control_tx,
            status: status_rx,
            provider: slot,
            lanes,
            task,
        }
    }

    /// The bootstrapped Tor client, once ready: sessions reuse it, so the
    /// guard stays the same and no second bootstrap is visible.
    #[must_use]
    pub fn provider(&self) -> Option<Arc<ArtiTorProvider>> {
        self.provider.get().cloned()
    }

    /// No session is running: the loop provides all the traffic.
    pub fn idle(&self, gear: MetronomeGear) {
        self.set(CoverControl::new(gear, self.lanes));
    }

    /// A session is sending at `gear` over `live` paths: the loop adds only
    /// what is missing.
    pub fn accompany(&self, gear: MetronomeGear, live: u8) {
        self.set(CoverControl::new(gear, self.lanes.saturating_sub(live)));
    }

    /// Changes the rhythm, unless it is already the current one: restarting
    /// it would show.
    fn set(&self, wanted: CoverControl) {
        self.control
            .send_if_modified(|current| match (*current, wanted) {
                (CoverControl::Pause, CoverControl::Pause) => false,
                (CoverControl::Run(a), CoverControl::Run(b))
                    if a.gear == b.gear && a.lanes == b.lanes =>
                {
                    false
                }
                _ => {
                    *current = wanted;
                    true
                }
            });
    }

    /// A controller without a loop behind it.
    #[cfg(test)]
    pub(crate) fn detached(gear: MetronomeGear, lanes: u8) -> Self {
        Self {
            control: watch::channel(CoverControl::new(gear, lanes)).0,
            status: watch::channel(CoverStatus::Established).1,
            provider: Arc::new(OnceLock::new()),
            lanes,
            task: tokio::spawn(async {}),
        }
    }

    /// Cells per tick and gear the loop was told to send.
    #[cfg(test)]
    pub(crate) fn rhythm(&self) -> Option<(MetronomeGear, u8)> {
        match *self.control.borrow() {
            CoverControl::Run(pace) => Some((pace.gear, pace.lanes)),
            CoverControl::Pause => None,
        }
    }

    /// The loop is told not to send.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        *self.control.borrow() == CoverControl::Pause
    }

    /// Current state of the loop.
    #[must_use]
    pub fn status(&self) -> CoverStatus {
        *self.status.borrow()
    }
}

impl Drop for CoverTraffic {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_ends_together_send_one_cell_per_path_at_each_tick() {
        for lanes in 1..=4u8 {
            let mut totals = [0u64; 2];
            for tick in 1..=1_000 {
                let client = cells_at_tick(LoopEnd::Client, lanes, tick);
                let service = cells_at_tick(LoopEnd::Service, lanes, tick);
                assert_eq!(client + service, u64::from(lanes), "tick {tick}");
                assert!(client.abs_diff(service) <= 1);
                totals[0] += client;
                totals[1] += service;
            }
            assert_eq!(totals[0], totals[1], "both circuits carry the same volume");
        }
    }

    /// Runs both ends for `ticks` ticks and returns the cells each one sent.
    async fn run_for(gear: MetronomeGear, lanes: u8, ticks: u32) -> [u64; 2] {
        let (left, right) = tokio::io::duplex(1 << 20);
        let (_control, watch_rx) = watch::channel(CoverControl::new(gear, lanes));
        let sent = [(); 2].map(|()| Arc::new(AtomicU64::new(0)));
        let pumps = [
            tokio::spawn(pump(
                left,
                LoopEnd::Client,
                watch_rx.clone(),
                Arc::clone(&sent[0]),
            )),
            tokio::spawn(pump(
                right,
                LoopEnd::Service,
                watch_rx,
                Arc::clone(&sent[1]),
            )),
        ];
        let period = Duration::from_micros(gear.cell_interval_micros());
        tokio::time::sleep(period * ticks + period / 2).await;
        for pump in pumps {
            pump.abort();
        }
        sent.map(|sent| sent.load(Ordering::Relaxed) / COVER_CELL as u64)
    }

    #[tokio::test(start_paused = true)]
    async fn the_loop_matches_the_volume_of_a_session() {
        // A session sends 4, 32 and 128 cells per second and path.
        for (gear, per_second) in [
            (MetronomeGear::Stealth, 4),
            (MetronomeGear::Balanced, 32),
            (MetronomeGear::Burst, 128),
        ] {
            for lanes in 1..=3u8 {
                let sent = run_for(gear, lanes, 10 * per_second).await;
                let expected = u64::from(lanes) * 10 * u64::from(per_second);
                assert_eq!(sent[0] + sent[1], expected);
                assert_eq!(sent[0].abs_diff(sent[1]), 0);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pause_and_resume_never_catch_up() {
        let gear = MetronomeGear::Balanced;
        let (left, right) = tokio::io::duplex(1 << 20);
        let (control, watch_rx) = watch::channel(CoverControl::new(gear, 2));
        let sent = Arc::new(AtomicU64::new(0));
        let a = tokio::spawn(pump(
            left,
            LoopEnd::Client,
            watch_rx.clone(),
            Arc::clone(&sent),
        ));
        let b = tokio::spawn(pump(right, LoopEnd::Service, watch_rx, Arc::clone(&sent)));
        let half = Duration::from_micros(gear.cell_interval_micros() / 2);
        let cells = || sent.load(Ordering::Relaxed) / COVER_CELL as u64;

        tokio::time::sleep(Duration::from_secs(10) + half).await;
        assert_eq!(cells(), 640);
        control.send_replace(CoverControl::Pause);
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(cells(), 640, "paused");
        control.send_replace(CoverControl::new(gear, 1));
        tokio::time::sleep(Duration::from_secs(10) + half).await;
        assert_eq!(cells(), 640 + 320);

        // Dropping the controller ends both pumps cleanly.
        drop(control);
        let (first, second) = tokio::join!(a, b);
        assert!(first.is_ok() && second.is_ok(), "no pump panicked");
    }

    #[tokio::test(start_paused = true)]
    async fn a_broken_stream_ends_the_pump_with_an_error() {
        let (left, right) = tokio::io::duplex(1 << 16);
        let (_control, watch_rx) = watch::channel(CoverControl::Pause);
        drop(right);
        assert!(
            pump(left, LoopEnd::Client, watch_rx, Arc::new(AtomicU64::new(0)))
                .await
                .is_err()
        );
    }

    /// Session and loop together always show the same number of cells.
    #[tokio::test]
    async fn the_loop_fills_what_a_session_does_not_send() {
        let gear = MetronomeGear::Stealth;
        for lanes in [1u8, 3] {
            let cover = CoverTraffic::detached(gear, lanes);
            for live in 1..=lanes {
                cover.accompany(gear, live);
                let missing = lanes - live;
                assert_eq!(cover.rhythm(), (missing > 0).then_some((gear, missing)));
                assert_eq!(cover.is_paused(), live == lanes);
            }
            cover.idle(gear);
            assert_eq!(cover.rhythm(), Some((gear, lanes)));
            // Asking again for the same rhythm does not restart it.
            let before = *cover.control.borrow();
            tokio::time::sleep(Duration::from_millis(5)).await;
            cover.idle(gear);
            assert_eq!(*cover.control.borrow(), before);
        }
    }
}
