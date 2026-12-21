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
//! The loop crosses the local link twice (once per circuit), so writing at
//! `R` on each end shows `2 R` in each direction. A real session at gear `G`
//! shows `G` in each direction, hence `R = G / 2`: see [`loop_rate`]. The
//! loop is paused while a session runs, and resumed when it ends.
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
use tokio::time::{Instant, MissedTickBehavior};
use zeroize::Zeroizing;

/// Bytes written per tick: the size of one tunnel cell.
pub const COVER_CELL: usize = 4096;

/// Pause before rebuilding a broken loop.
const RETRY_DELAY: Duration = Duration::from_secs(30);

/// Upper bound for connecting to the freshly published service.
const LOOP_CONNECT_TIMEOUT: Duration = Duration::from_secs(300);

/// Delay between two attempts to reach the freshly published service.
const LOOP_CONNECT_RETRY: Duration = Duration::from_secs(10);

/// What the loop should be doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverControl {
    /// Send at this many bytes per second on each end.
    Run(u64),
    /// Keep the circuits, send nothing (a real session is running).
    Pause,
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

/// Rate of each end of the loop so the local link shows the same volume as a
/// real session at `gear`.
#[must_use]
pub const fn loop_rate(gear: MetronomeGear) -> u64 {
    gear.bytes_per_sec() / 2
}

/// Interval between two cells at `rate` bytes per second.
fn cell_interval(rate: u64) -> Duration {
    Duration::from_micros((COVER_CELL as u64).saturating_mul(1_000_000) / rate.max(1))
}

/// Drives one end of the loop until the stream or the controller goes away.
///
/// `sent` counts the bytes written.
pub async fn pump<S>(
    stream: S,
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
            let CoverControl::Run(rate) = current else {
                if control.changed().await.is_err() {
                    return Ok(());
                }
                continue;
            };
            let period = cell_interval(rate);
            let mut ticker = tokio::time::interval_at(Instant::now() + period, period);
            // Never "catch up" with a burst after a stall.
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    changed = control.changed() => {
                        if changed.is_err() {
                            return Ok(());
                        }
                        break;
                    }
                    _ = ticker.tick() => {
                        writer.write_all(&cell).await?;
                        writer.flush().await?;
                        sent.fetch_add(COVER_CELL as u64, Ordering::Relaxed);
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
        result = pump(client, control.clone(), Arc::clone(&sent)) => result,
        result = pump(server, control.clone(), sent) => result,
    }
    .map_err(|_| NetError::Closed)
}

/// Handle to the background noise. Dropping it stops the loop.
pub struct CoverTraffic {
    control: watch::Sender<CoverControl>,
    status: watch::Receiver<CoverStatus>,
    provider: Arc<OnceLock<Arc<ArtiTorProvider>>>,
    task: tokio::task::JoinHandle<()>,
}

impl CoverTraffic {
    /// Boots Tor in the background and keeps the loop alive.
    #[must_use]
    pub fn start(gear: MetronomeGear) -> Self {
        let (control_tx, control_rx) = watch::channel(CoverControl::Run(loop_rate(gear)));
        let (status_tx, status_rx) = watch::channel(CoverStatus::Starting);
        let slot = Arc::new(OnceLock::new());
        let shared = Arc::clone(&slot);
        let task = tokio::spawn(async move {
            let provider = loop {
                match ArtiTorProvider::new().await {
                    Ok(provider) => break Arc::new(provider),
                    Err(_) => {
                        let _ = status_tx.send(CoverStatus::Retrying);
                        tokio::time::sleep(RETRY_DELAY).await;
                        let _ = status_tx.send(CoverStatus::Starting);
                    }
                }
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
            task,
        }
    }

    /// The bootstrapped Tor client, once ready: sessions reuse it, so the
    /// guard stays the same and no second bootstrap is visible.
    #[must_use]
    pub fn provider(&self) -> Option<Arc<ArtiTorProvider>> {
        self.provider.get().cloned()
    }

    /// Stops sending while a real session provides the constant traffic.
    pub fn pause(&self) {
        self.control.send_replace(CoverControl::Pause);
    }

    /// Resumes at the rate matching `gear`.
    pub fn resume(&self, gear: MetronomeGear) {
        self.control
            .send_replace(CoverControl::Run(loop_rate(gear)));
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

    const RATE: u64 = 64 * 1024;

    #[test]
    fn loop_rate_matches_the_visible_volume_of_a_session() {
        for gear in [
            MetronomeGear::Stealth,
            MetronomeGear::Balanced,
            MetronomeGear::Burst,
        ] {
            assert_eq!(2 * loop_rate(gear), gear.bytes_per_sec());
        }
        assert_eq!(cell_interval(4096), Duration::from_secs(1));
        assert_eq!(cell_interval(RATE), Duration::from_micros(62_500));
    }

    #[tokio::test(start_paused = true)]
    async fn both_ends_send_at_the_exact_rate_and_obey_pause() {
        let (left, right) = tokio::io::duplex(1 << 20);
        let (control, watch_rx) = watch::channel(CoverControl::Run(RATE));
        let sent_left = Arc::new(AtomicU64::new(0));
        let sent_right = Arc::new(AtomicU64::new(0));
        let a = tokio::spawn(pump(left, watch_rx.clone(), Arc::clone(&sent_left)));
        let b = tokio::spawn(pump(right, watch_rx, Arc::clone(&sent_right)));
        let half_tick = Duration::from_micros(31_250);

        // Ten seconds at 64 KiB/s: exactly 160 cells per end.
        tokio::time::sleep(Duration::from_secs(10) + half_tick).await;
        assert_eq!(sent_left.load(Ordering::Relaxed), 10 * RATE);
        assert_eq!(sent_right.load(Ordering::Relaxed), 10 * RATE);

        control.send_replace(CoverControl::Pause);
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(sent_left.load(Ordering::Relaxed), 10 * RATE, "paused");

        // Resuming at half the rate does not catch up on the pause.
        control.send_replace(CoverControl::Run(RATE / 2));
        tokio::time::sleep(Duration::from_secs(10) + half_tick).await;
        assert_eq!(sent_left.load(Ordering::Relaxed), 15 * RATE);
        assert_eq!(sent_right.load(Ordering::Relaxed), 15 * RATE);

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
        assert!(pump(left, watch_rx, Arc::new(AtomicU64::new(0)))
            .await
            .is_err());
    }
}
