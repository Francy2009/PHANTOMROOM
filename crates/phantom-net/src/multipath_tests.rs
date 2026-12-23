//! Two complete ends joined by simulated circuits that can be slowed,
//! frozen, cut and altered. Time is simulated, so every run is repeatable.

use std::sync::Mutex;

use phantom_crypto::pq_ratchet::{RatchetCell, CELL_CHAT_MSG, CELL_PANIC_WIPE};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use super::*;
use crate::{IsochronousTunnel, MetronomeGear, TunnelConfig, TunnelReceiver, TunnelRole};

const ROOT: [u8; 32] = [0x5Au8; 32];

// ---- simulated circuits ---------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    None,
    /// Accepts bytes, delivers nothing.
    Frozen,
    /// Both directions end.
    Cut,
    /// One bit of the next chunk is inverted.
    FlipOnce,
    /// The next chunk is delivered twice.
    RepeatOnce,
}

/// When each chunk was delivered, and how many bytes it had.
type DeliveryLog = Arc<Mutex<Vec<(Instant, usize)>>>;

/// Handle on a running circuit.
#[derive(Clone)]
pub(crate) struct Circuit {
    fault: watch::Sender<Fault>,
    /// Chunks delivered towards the joiner.
    towards_joiner: DeliveryLog,
}

impl Circuit {
    pub(crate) fn set(&self, fault: Fault) {
        self.fault.send_replace(fault);
    }

    fn delivered(&self) -> Vec<(Instant, usize)> {
        self.towards_joiner.lock().expect("log").clone()
    }
}

async fn relay(
    mut from: ReadHalf<DuplexStream>,
    mut to: WriteHalf<DuplexStream>,
    latency: Duration,
    fault: watch::Sender<Fault>,
    log: Option<DeliveryLog>,
) {
    // 512 chunks of one Tor cell in flight: a round trip of buffering.
    let (tx, mut rx) = mpsc::channel::<(Instant, Vec<u8>)>(512);
    let receive = async move {
        let mut chunk = vec![0u8; 498];
        while let Ok(bytes @ 1..) = from.read(&mut chunk).await {
            let due = Instant::now() + latency;
            if tx.send((due, chunk[..bytes].to_vec())).await.is_err() {
                break;
            }
        }
    };
    let faults = fault.clone();
    let deliver = async move {
        let mut watcher = faults.subscribe();
        while let Some((due, mut bytes)) = rx.recv().await {
            tokio::time::sleep_until(due).await;
            let _ = watcher.wait_for(|fault| *fault != Fault::Frozen).await;
            let now = *watcher.borrow_and_update();
            if matches!(now, Fault::FlipOnce | Fault::RepeatOnce) {
                faults.send_replace(Fault::None);
            }
            if now == Fault::FlipOnce {
                bytes[0] ^= 0x10;
            }
            if now == Fault::RepeatOnce && to.write_all(&bytes).await.is_err() {
                return;
            }
            if let Some(log) = &log {
                log.lock().expect("log").push((Instant::now(), bytes.len()));
            }
            if to.write_all(&bytes).await.is_err() {
                return;
            }
        }
        // A frozen circuit does not even say that the other end left.
        let _ = watcher.wait_for(|fault| *fault != Fault::Frozen).await;
        let _ = to.shutdown().await;
    };
    let mut watcher = fault.subscribe();
    tokio::select! {
        _ = async { tokio::join!(receive, deliver) } => {}
        _ = watcher.wait_for(|fault| *fault == Fault::Cut) => {}
    }
}

/// A circuit between the host's end and the joiner's end.
pub(crate) fn circuit(latency: Duration) -> (BoxedPath, BoxedPath, Circuit) {
    let (host, host_far) = tokio::io::duplex(8 * 1024);
    let (joiner, joiner_far) = tokio::io::duplex(8 * 1024);
    let (fault, _) = watch::channel(Fault::None);
    let log = Arc::new(Mutex::new(Vec::new()));
    let (from_host, to_host) = tokio::io::split(host_far);
    let (from_joiner, to_joiner) = tokio::io::split(joiner_far);
    tokio::spawn(relay(
        from_host,
        to_joiner,
        latency,
        fault.clone(),
        Some(Arc::clone(&log)),
    ));
    tokio::spawn(relay(from_joiner, to_host, latency, fault.clone(), None));
    // Like Tor's streams, these keep what is written until it is flushed.
    let buffered = |end| Box::new(tokio::io::BufStream::with_capacity(8_192, 8_192, end));
    (
        buffered(host),
        buffered(joiner),
        Circuit {
            fault,
            towards_joiner: log,
        },
    )
}

fn links() -> (LinkKeys, LinkKeys) {
    (
        LinkKeys::new(&ROOT, Side::Initiator),
        LinkKeys::new(&ROOT, Side::Responder),
    )
}

/// Both ends of a session whose paths are already open.
fn open_paths(latencies: [Option<u64>; PATHS]) -> (Vec<OpenPath>, Vec<OpenPath>, Vec<Circuit>) {
    let (host_link, joiner_link) = links();
    let mut host = Vec::new();
    let mut joiner = Vec::new();
    let mut circuits = Vec::new();
    for (index, latency) in latencies.into_iter().enumerate() {
        let Some(latency) = latency else { continue };
        let (a, b, handle) = circuit(Duration::from_millis(latency));
        let nonces = LinkNonces {
            initiator: [index as u8; LINK_NONCE_LEN],
            responder: [0x80 | index as u8; LINK_NONCE_LEN],
        };
        host.push(OpenPath::new(&host_link, index as u8, &nonces, a));
        joiner.push(OpenPath::new(&joiner_link, index as u8, &nonces, b));
        circuits.push(handle);
    }
    (host, joiner, circuits)
}

fn cell(number: u64) -> Vec<u8> {
    let mut cell = vec![(number % 251) as u8; CELL_WIRE_LEN];
    cell[..8].copy_from_slice(&number.to_le_bytes());
    cell
}

/// Reads whole cells and checks that they are exactly 0, 1, 2, …
async fn expect_cells(stream: &mut (impl AsyncRead + Unpin), from: u64, to: u64) {
    let mut buffer = vec![0u8; CELL_WIRE_LEN];
    for number in from..to {
        tokio::time::timeout(Duration::from_secs(120), stream.read_exact(&mut buffer))
            .await
            .unwrap_or_else(|_| panic!("cell {number} is late"))
            .unwrap_or_else(|_| panic!("cell {number} is missing"));
        assert!(buffer == cell(number), "cell {number} is wrong");
    }
}

async fn settle(status: &mut watch::Receiver<PathStatus>, live: usize) -> PathStatus {
    *tokio::time::timeout(
        Duration::from_secs(300),
        status.wait_for(|s| s.live() == live),
    )
    .await
    .expect("path status")
    .expect("tunnel running")
}

// ---- running tunnel -------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn cells_cross_in_both_directions_over_uneven_paths() {
    let (host, joiner, _circuits) = open_paths([Some(80), Some(400), Some(150)]);
    let (mut host, host_status) = MultipathTunnel::spawn(host);
    let (mut joiner, _) = MultipathTunnel::spawn(joiner);
    assert_eq!(host_status.borrow().live(), 3);
    for number in 0..40 {
        host.write_all(&cell(number)).await.expect("write");
        joiner.write_all(&cell(number)).await.expect("write");
        expect_cells(&mut joiner, number, number + 1).await;
        expect_cells(&mut host, number, number + 1).await;
    }
    assert_eq!(host_status.borrow().live(), 3);
}

/// The delay is the one of the second-fastest path, not of the slowest.
#[tokio::test(start_paused = true)]
async fn the_slowest_path_does_not_slow_the_session() {
    let (host, joiner, _circuits) = open_paths([Some(80), Some(5_000), Some(150)]);
    let (mut host, _) = MultipathTunnel::spawn(host);
    let (mut joiner, _) = MultipathTunnel::spawn(joiner);
    for number in 0..20 {
        let sent = Instant::now();
        host.write_all(&cell(number)).await.expect("write");
        expect_cells(&mut joiner, number, number + 1).await;
        assert_eq!(sent.elapsed().as_millis(), 150);
    }
}

#[tokio::test(start_paused = true)]
async fn losing_any_one_path_loses_nothing() {
    for lost in 0..PATHS {
        let (host, joiner, circuits) = open_paths([Some(80), Some(120), Some(150)]);
        let (host, mut host_status) = MultipathTunnel::spawn(host);
        let (mut joiner, mut joiner_status) = MultipathTunnel::spawn(joiner);
        let (_host_read, mut host_write) = tokio::io::split(host);
        let writer = tokio::spawn(async move {
            for number in 0..200 {
                host_write.write_all(&cell(number)).await.expect("write");
                tokio::time::sleep(Duration::from_millis(31)).await;
            }
            host_write
        });
        expect_cells(&mut joiner, 0, 50).await;
        circuits[lost].set(Fault::Cut);
        expect_cells(&mut joiner, 50, 200).await;
        writer.await.expect("writer");
        for status in [&mut host_status, &mut joiner_status] {
            let status = settle(status, 2).await;
            assert!(!status.open[lost]);
            assert_eq!(status.altered, [false; PATHS], "a loss is not an attack");
        }
    }
}

/// A frozen path is worse than a cut one: nothing reports it.
#[tokio::test(start_paused = true)]
async fn a_frozen_path_is_closed_and_never_interrupts() {
    for gear_ms in [8u64, 250] {
        let (host, joiner, circuits) = open_paths([Some(80), Some(120), Some(150)]);
        let (host, mut host_status) = MultipathTunnel::spawn(host);
        let (mut joiner, mut joiner_status) = MultipathTunnel::spawn(joiner);
        let (_host_read, mut host_write) = tokio::io::split(host);
        let writer = tokio::spawn(async move {
            for number in 0..4_000 {
                host_write.write_all(&cell(number)).await.expect("write");
                tokio::time::sleep(Duration::from_millis(gear_ms)).await;
            }
            host_write
        });
        expect_cells(&mut joiner, 0, 10).await;
        circuits[1].set(Fault::Frozen);
        let frozen = Instant::now();
        let mut previous = Instant::now();
        let mut longest = Duration::ZERO;
        for number in 10..4_000 {
            expect_cells(&mut joiner, number, number + 1).await;
            longest = longest.max(previous.elapsed());
            previous = Instant::now();
        }
        assert!(
            longest <= Duration::from_millis(gear_ms + 80),
            "session paused for {longest:?}"
        );
        assert!(!settle(&mut joiner_status, 2).await.open[1]);
        assert!(!settle(&mut host_status, 2).await.open[1]);
        assert!(frozen.elapsed() >= PATH_SILENCE);
        writer.await.expect("writer");
    }
}

/// At the fast gear the queue fills before the silence is long enough.
#[tokio::test(start_paused = true)]
async fn a_path_that_lags_too_much_is_closed_by_the_sender() {
    let (host, joiner, circuits) = open_paths([Some(80), Some(120), Some(150)]);
    let (mut host, mut host_status) = MultipathTunnel::spawn(host);
    let (mut joiner, _) = MultipathTunnel::spawn(joiner);
    circuits[2].set(Fault::Frozen);
    let drain = tokio::spawn(async move {
        let mut sink = vec![0u8; CELL_WIRE_LEN];
        while joiner.read_exact(&mut sink).await.is_ok() {}
    });
    let mut sent = 0u64;
    while host_status.borrow_and_update().live() == 3 {
        tokio::time::timeout(PATH_SILENCE, host.write_all(&cell(sent)))
            .await
            .expect("the slowest path must not hold the sender back")
            .expect("write");
        sent += 1;
        assert!(sent < 2_000, "the queue grows without bound");
        tokio::time::sleep(Duration::from_millis(8)).await;
    }
    // What waits in the queue, plus what the circuit had already taken.
    let limit = MAX_PATH_LAG as u64;
    assert!((limit..limit + 100).contains(&sent), "after {sent} cells");
    assert!(!host_status.borrow().open[2]);
    drain.abort();
}

/// With two slow paths no cell can be recovered: the sender must wait instead
/// of filling their queues, and go on when one is back.
#[tokio::test(start_paused = true)]
async fn the_second_fastest_path_sets_the_pace() {
    let (host, joiner, circuits) = open_paths([Some(80), Some(120), Some(150)]);
    let (mut host, _) = MultipathTunnel::spawn(host);
    let (mut joiner, _) = MultipathTunnel::spawn(joiner);
    circuits[0].set(Fault::Frozen);
    circuits[1].set(Fault::Frozen);
    let mut accepted = 0u64;
    while tokio::time::timeout(Duration::from_secs(2), host.write_all(&cell(accepted)))
        .await
        .is_ok()
    {
        accepted += 1;
        assert!(accepted < 1_000, "nothing holds the sender back");
    }
    // What a frozen circuit takes by itself, the window and the pipes.
    let bound = 512 * 498 / 4112 + SEND_WINDOW + 8;
    assert!(
        accepted <= bound,
        "{accepted} cells accepted, bound {bound}"
    );
    circuits[1].set(Fault::None);
    expect_cells(&mut joiner, 0, accepted).await;
}

/// Short interruptions are normal on Tor: the path must come back.
#[tokio::test(start_paused = true)]
async fn a_short_pause_does_not_cost_the_path() {
    let (host, joiner, circuits) = open_paths([Some(80), Some(120), Some(150)]);
    let (host, host_status) = MultipathTunnel::spawn(host);
    let (mut joiner, joiner_status) = MultipathTunnel::spawn(joiner);
    let (_host_read, mut host_write) = tokio::io::split(host);
    tokio::spawn(async move {
        for number in 0..2_000 {
            host_write.write_all(&cell(number)).await.expect("write");
            tokio::time::sleep(Duration::from_millis(31)).await;
        }
        std::future::pending::<()>().await;
    });
    expect_cells(&mut joiner, 0, 10).await;
    circuits[2].set(Fault::Frozen);
    let resume = circuits[2].clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        resume.set(Fault::None);
    });
    expect_cells(&mut joiner, 10, 1_000).await;
    // Another path is lost: the one that paused must have caught up.
    circuits[0].set(Fault::Cut);
    expect_cells(&mut joiner, 1_000, 2_000).await;
    assert_eq!(host_status.borrow().open, [false, true, true]);
    assert_eq!(joiner_status.borrow().open, [false, true, true]);
}

/// A stop of the whole network is nobody's fault: however long it lasts, a
/// path that comes back after the others is not a silent one.
#[tokio::test(start_paused = true)]
async fn a_stop_of_the_whole_network_costs_no_path() {
    for stop in [45, 600] {
        for last in 0..PATHS {
            let (host, joiner, circuits) = open_paths([Some(80), Some(120), Some(150)]);
            let (host, host_status) = MultipathTunnel::spawn(host);
            let (mut joiner, joiner_status) = MultipathTunnel::spawn(joiner);
            let (_host_read, mut host_write) = tokio::io::split(host);
            tokio::spawn(async move {
                for number in 0..2_000 {
                    host_write.write_all(&cell(number)).await.expect("write");
                    tokio::time::sleep(Duration::from_millis(31)).await;
                }
                std::future::pending::<()>().await;
            });
            expect_cells(&mut joiner, 0, 10).await;
            for circuit in &circuits {
                circuit.set(Fault::Frozen);
            }
            tokio::time::sleep(Duration::from_secs(stop)).await;
            for (path, circuit) in circuits.iter().enumerate() {
                if path != last {
                    circuit.set(Fault::None);
                }
            }
            let resume = circuits[last].clone();
            tokio::spawn(async move {
                tokio::time::sleep(PATH_SILENCE - Duration::from_secs(5)).await;
                resume.set(Fault::None);
            });
            expect_cells(&mut joiner, 10, 2_000).await;
            for status in [&host_status, &joiner_status] {
                assert_eq!(status.borrow().open, [true; PATHS], "{stop} s, path {last}");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn an_altered_path_is_closed_and_reported() {
    for fault in [Fault::FlipOnce, Fault::RepeatOnce] {
        let (host, joiner, circuits) = open_paths([Some(80), Some(120), Some(150)]);
        let (mut host, mut host_status) = MultipathTunnel::spawn(host);
        let (mut joiner, mut joiner_status) = MultipathTunnel::spawn(joiner);
        for number in 0..30 {
            if number == 10 {
                circuits[0].set(fault);
            }
            host.write_all(&cell(number)).await.expect("write");
            expect_cells(&mut joiner, number, number + 1).await;
        }
        let status = settle(&mut joiner_status, 2).await;
        assert_eq!(status.altered, [true, false, false], "{fault:?}");
        assert!(!settle(&mut host_status, 2).await.open[0]);
    }
}

/// One share says nothing: with one path left the session must stop.
#[tokio::test(start_paused = true)]
async fn one_path_is_not_enough() {
    // Whether or not the last path still works.
    for last in [Fault::None, Fault::Frozen] {
        let (host, joiner, circuits) = open_paths([Some(80), Some(120), Some(150)]);
        let (mut host, _) = MultipathTunnel::spawn(host);
        let (mut joiner, _) = MultipathTunnel::spawn(joiner);
        host.write_all(&cell(0)).await.expect("write");
        expect_cells(&mut joiner, 0, 1).await;
        circuits[0].set(Fault::Cut);
        host.write_all(&cell(1)).await.expect("write");
        expect_cells(&mut joiner, 1, 2).await;
        circuits[1].set(last);
        circuits[2].set(Fault::Cut);
        let cut = Instant::now();
        for end in [&mut host, &mut joiner] {
            let mut rest = Vec::new();
            tokio::time::timeout(Duration::from_secs(30), end.read_to_end(&mut rest))
                .await
                .expect("the tunnel must end")
                .expect("clean end");
            assert!(rest.is_empty());
            assert!(cut.elapsed() < Duration::from_secs(1), "at once");
            assert!(end.write_all(&cell(2)).await.is_err());
        }
    }
}

/// A session opened with two paths works, and cannot lose any.
#[tokio::test(start_paused = true)]
async fn two_paths_are_enough_to_run() {
    for missing in 0..PATHS {
        let mut latencies = [Some(80), Some(120), Some(150)];
        latencies[missing] = None;
        let (host, joiner, circuits) = open_paths(latencies);
        let (mut host, status) = MultipathTunnel::spawn(host);
        let (mut joiner, _) = MultipathTunnel::spawn(joiner);
        assert_eq!(status.borrow().live(), 2);
        for number in 0..10 {
            host.write_all(&cell(number)).await.expect("write");
            expect_cells(&mut joiner, number, number + 1).await;
        }
        circuits[1].set(Fault::Cut);
        assert_eq!(joiner.read(&mut [0u8; 1]).await.expect("clean end"), 0);
    }
}

/// Nobody reads: the writer must stop after a fixed amount of data instead of
/// filling the memory.
#[tokio::test(start_paused = true)]
async fn a_receiver_that_does_not_read_blocks_the_sender() {
    let (host, joiner, circuits) = open_paths([Some(80), Some(120), Some(150)]);
    let (mut host, _) = MultipathTunnel::spawn(host);
    let (mut joiner, joiner_status) = MultipathTunnel::spawn(joiner);
    circuits[1].set(Fault::Frozen);
    let mut accepted = 0u64;
    while tokio::time::timeout(Duration::from_secs(5), host.write_all(&cell(accepted)))
        .await
        .is_ok()
    {
        accepted += 1;
        assert!(accepted < 1_000, "nothing holds the sender back");
    }
    // Both windows, the circuit's own buffers and the cells in the pipes.
    let bound = RECEIVE_WINDOW as u64 + SEND_WINDOW + 512 * 498 / 4112 + 12;
    assert!(
        accepted <= bound,
        "{accepted} cells accepted, bound {bound}"
    );
    // The interrupted write left part of cell `accepted` behind; everything
    // before it is still delivered, in order.
    expect_cells(&mut joiner, 0, accepted).await;
    // A receiver that is slow to read is not a silent path.
    assert_eq!(joiner_status.borrow().live(), 3);
}

/// Whatever was accepted before closing is delivered: the emergency wipe is
/// the last cell of a session.
#[tokio::test(start_paused = true)]
async fn cells_written_before_closing_are_delivered() {
    let (host, joiner, _circuits) = open_paths([Some(80), Some(900), Some(700)]);
    let (mut host, _) = MultipathTunnel::spawn(host);
    let (mut joiner, _) = MultipathTunnel::spawn(joiner);
    for number in 0..6 {
        host.write_all(&cell(number)).await.expect("write");
    }
    drop(host);
    expect_cells(&mut joiner, 0, 6).await;
    let mut rest = Vec::new();
    joiner.read_to_end(&mut rest).await.expect("clean end");
    assert!(rest.is_empty());
}

fn gear(gear: MetronomeGear) -> TunnelConfig {
    TunnelConfig {
        gear,
        frame_observer: None,
    }
}

async fn next_chat(receiver: &mut TunnelReceiver) -> Vec<u8> {
    loop {
        let cell = tokio::time::timeout(Duration::from_secs(30), receiver.recv())
            .await
            .expect("cell deadline")
            .expect("tunnel open");
        if cell.cell_type == CELL_CHAT_MSG {
            return cell.payload;
        }
    }
}

/// The real tunnel on top: ratchet, metronome, chat and emergency wipe.
#[tokio::test(start_paused = true)]
async fn the_encrypted_tunnel_survives_the_loss_of_a_path() {
    let (host, joiner, circuits) = open_paths([Some(80), Some(120), Some(150)]);
    let (host, _) = MultipathTunnel::spawn(host);
    let (joiner, _) = MultipathTunnel::spawn(joiner);
    let (host, host_tasks) = IsochronousTunnel::spawn(
        host,
        &ROOT,
        TunnelRole::Initiator,
        gear(MetronomeGear::Balanced),
    );
    let (joiner, _joiner_tasks) = IsochronousTunnel::spawn(
        joiner,
        &ROOT,
        TunnelRole::Responder,
        gear(MetronomeGear::Balanced),
    );
    let (host_tx, mut host_rx) = host.split();
    let (joiner_tx, mut joiner_rx) = joiner.split();
    for round in 0..40u8 {
        if round == 15 {
            circuits[2].set(Fault::Cut);
        }
        let chat = |text: Vec<u8>| RatchetCell::new(CELL_CHAT_MSG, 0, text).expect("cell");
        host_tx.send(chat(vec![round, 1])).await.expect("send");
        assert_eq!(next_chat(&mut joiner_rx).await, [round, 1]);
        joiner_tx.send(chat(vec![round, 2])).await.expect("send");
        assert_eq!(next_chat(&mut host_rx).await, [round, 2]);
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    host_tx
        .send_urgent(RatchetCell::new(CELL_PANIC_WIPE, 0, Vec::new()).expect("cell"))
        .await
        .expect("send");
    // The host's process may end right after: give it the same 400 ms the
    // session gives, then drop everything.
    tokio::time::sleep(Duration::from_millis(400)).await;
    drop(host_tasks);
    drop((host_tx, host_rx));
    loop {
        if joiner_rx
            .recv()
            .await
            .expect("wipe before the end")
            .cell_type
            == CELL_PANIC_WIPE
        {
            break;
        }
    }
}

/// What a path carries must not depend on what is being said.
#[tokio::test(start_paused = true)]
async fn paths_carry_the_same_shape_whatever_is_said() {
    let mut shapes = Vec::new();
    for talkative in [false, true] {
        let (host, joiner, circuits) = open_paths([Some(80), Some(120), Some(150)]);
        let (host, _) = MultipathTunnel::spawn(host);
        let (mut joiner, _) = MultipathTunnel::spawn(joiner);
        let start = Instant::now();
        let (host, host_tasks) = IsochronousTunnel::spawn(
            host,
            &ROOT,
            TunnelRole::Initiator,
            gear(MetronomeGear::Balanced),
        );
        let (host_tx, _host_rx) = host.split();
        tokio::spawn(async move {
            let mut sink = vec![0u8; CELL_WIRE_LEN];
            while joiner.read_exact(&mut sink).await.is_ok() {}
        });
        for _ in 0..50u8 {
            if talkative {
                let chat = RatchetCell::new(CELL_CHAT_MSG, 0, b"parole".to_vec()).expect("cell");
                host_tx.send(chat).await.expect("send");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        drop(host_tasks);
        let shape: Vec<Vec<(u128, usize)>> = circuits
            .iter()
            .map(|circuit| {
                circuit
                    .delivered()
                    .into_iter()
                    .map(|(at, bytes)| ((at - start).as_millis(), bytes))
                    .filter(|(at, _)| *at < 4_500)
                    .collect()
            })
            .collect();
        assert!(shape[0].len() > 1_000);
        // Same size and same rate on each path: a single path shows the whole
        // shape of the session, which is why the metronome is still needed.
        let volume = |path: &Vec<(u128, usize)>| path.iter().map(|(_, bytes)| bytes).sum::<usize>();
        assert!(volume(&shape[0]).abs_diff(volume(&shape[2])) <= 4 * SHARE_WIRE_LEN);
        shapes.push(shape);
    }
    assert!(shapes[0] == shapes[1], "talking changes the traffic");
}

/// Random delays, one random fault at a random moment, both directions.
#[tokio::test(start_paused = true)]
async fn random_faults_never_corrupt_or_lose_a_cell() {
    // Unoptimised cryptography is slow: the long run is for release builds.
    let runs = if cfg!(debug_assertions) { 8 } else { 400 };
    for seed in 0..runs {
        let mut rng = StdRng::seed_from_u64(seed);
        let latencies = std::array::from_fn(|_| Some(rng.random_range(20..1_500)));
        let (host, joiner, circuits) = open_paths(latencies);
        let (host, mut host_status) = MultipathTunnel::spawn(host);
        let (joiner, mut joiner_status) = MultipathTunnel::spawn(joiner);
        let total = rng.random_range(200..1_500u64);
        let pause = rng.random_range(1..40u64);
        let mut ends = Vec::new();
        for end in [host, joiner] {
            let (mut read, mut write) = tokio::io::split(end);
            ends.push(tokio::spawn(async move {
                let send = async {
                    for number in 0..total {
                        write.write_all(&cell(number)).await.expect("write");
                        tokio::time::sleep(Duration::from_millis(pause)).await;
                    }
                };
                tokio::join!(send, expect_cells(&mut read, 0, total));
                (read, write)
            }));
        }
        let victim = rng.random_range(0..PATHS);
        let fault = [
            Fault::Cut,
            Fault::Frozen,
            Fault::FlipOnce,
            Fault::RepeatOnce,
        ][rng.random_range(0..4)];
        let when = rng.random_range(0..total * pause);
        tokio::time::sleep(Duration::from_millis(when)).await;
        circuits[victim].set(fault);
        let mut open = Vec::new();
        for end in ends {
            open.push(end.await.unwrap_or_else(|_| {
                panic!("seed {seed}: {fault:?} on path {victim} after {when} ms")
            }));
        }
        for status in [&mut host_status, &mut joiner_status] {
            let status = *status.borrow_and_update();
            for path in (0..PATHS).filter(|path| *path != victim) {
                assert!(status.open[path], "seed {seed}: healthy path {path} closed");
                assert!(!status.altered[path], "seed {seed}");
            }
        }
    }
}

// ---- opening the paths ----------------------------------------------------------

struct Listener(mpsc::UnboundedReceiver<BoxedPath>);

#[async_trait]
impl PathAcceptor for Listener {
    async fn accept_path(&mut self) -> Option<BoxedPath> {
        self.0.recv().await
    }
}

struct Dialer {
    listener: mpsc::UnboundedSender<BoxedPath>,
    circuits: Mutex<Vec<Circuit>>,
    /// Attempts that fail before the first one that works.
    unreachable: Mutex<usize>,
}

#[async_trait]
impl PathDialer for Dialer {
    async fn dial_path(&self) -> Result<BoxedPath, NetError> {
        tokio::time::sleep(Duration::from_millis(700)).await;
        {
            let mut left = self.unreachable.lock().expect("lock");
            if *left > 0 {
                *left -= 1;
                return Err(NetError::Unreachable);
            }
        }
        let (host, joiner, handle) = circuit(Duration::from_millis(100));
        self.circuits.lock().expect("lock").push(handle);
        self.listener
            .send(host)
            .map_err(|_| NetError::Unreachable)?;
        Ok(joiner)
    }
}

fn meeting_point(unreachable: usize) -> (Listener, Dialer) {
    let (tx, rx) = mpsc::unbounded_channel();
    (
        Listener(rx),
        Dialer {
            listener: tx,
            circuits: Mutex::new(Vec::new()),
            unreachable: Mutex::new(unreachable),
        },
    )
}

type Opened = Result<Vec<OpenPath>, NetError>;

/// Negotiates and opens with the given keys and policies.
async fn meet(
    host_link: &LinkKeys,
    joiner_link: &LinkKeys,
    listener: &mut Listener,
    dialer: &Dialer,
) -> (Opened, Opened) {
    let (mut host, mut joiner, _circuit) = circuit(Duration::from_millis(100));
    let (a, b) = tokio::join!(
        negotiate(&mut host, host_link, PathPolicy::Request),
        negotiate(&mut joiner, joiner_link, PathPolicy::Allow),
    );
    let (a, b) = match (a, b) {
        (Ok(a), Ok(b)) => (a, b),
        (a, b) => {
            return (
                Err(a.err().unwrap_or(NetError::Closed)),
                Err(b.err().unwrap_or(NetError::Closed)),
            )
        }
    };
    assert!(a.multipath && b.multipath);
    tokio::join!(
        open_as_host(host, host_link, &a, listener, OPEN_TIMEOUT, |_| {}),
        open_as_joiner(joiner, joiner_link, &b, dialer, OPEN_TIMEOUT, |_| {}),
    )
}

fn indexes(paths: &Opened) -> Vec<usize> {
    paths
        .as_ref()
        .map(|paths| paths.iter().map(|path| path.index).collect())
        .unwrap_or_default()
}

#[tokio::test(start_paused = true)]
async fn three_paths_open_and_carry_the_session() {
    let (host_link, joiner_link) = links();
    let (mut listener, dialer) = meeting_point(3);
    let started = Instant::now();
    let (host, joiner) = meet(&host_link, &joiner_link, &mut listener, &dialer).await;
    assert_eq!(indexes(&host), [0, 1, 2]);
    assert_eq!(indexes(&joiner), [0, 1, 2]);
    assert!(started.elapsed() < Duration::from_secs(15));
    let (mut host, _) = MultipathTunnel::spawn(host.expect("host"));
    let (mut joiner, _) = MultipathTunnel::spawn(joiner.expect("joiner"));
    for number in 0..5 {
        host.write_all(&cell(number)).await.expect("write");
        expect_cells(&mut joiner, number, number + 1).await;
        joiner.write_all(&cell(number)).await.expect("write");
        expect_cells(&mut host, number, number + 1).await;
    }
}

/// Every combination of preferences leads both ends to the same decision.
#[tokio::test(start_paused = true)]
async fn both_ends_take_the_same_decision() {
    use PathPolicy::{Allow, Decline, Request};
    let (host_link, joiner_link) = links();
    for host_policy in [Decline, Allow, Request] {
        for joiner_policy in [Decline, Allow, Request] {
            let (mut host, mut joiner, _circuit) = circuit(Duration::from_millis(100));
            let (a, b) = tokio::join!(
                negotiate(&mut host, &host_link, host_policy),
                negotiate(&mut joiner, &joiner_link, joiner_policy),
            );
            let (a, b) = (a.expect("host"), b.expect("joiner"));
            let expected = (host_policy == Request && joiner_policy != Decline)
                || (joiner_policy == Request && host_policy != Decline);
            assert_eq!((a.multipath, b.multipath), (expected, expected));
            assert_eq!((a.peer, b.peer), (joiner_policy, host_policy));
        }
    }
}

/// Changing one byte of the offer must stop the session, not turn multiple
/// paths off.
#[tokio::test(start_paused = true)]
async fn an_altered_offer_is_refused() {
    let (host_link, joiner_link) = links();
    let (mut host, mut joiner, middle) = circuit(Duration::from_millis(100));
    middle.set(Fault::FlipOnce);
    let (a, b) = tokio::join!(
        negotiate(&mut host, &host_link, PathPolicy::Request),
        negotiate(&mut joiner, &joiner_link, PathPolicy::Request),
    );
    assert!(
        matches!(a, Err(NetError::PathRejected)) || matches!(b, Err(NetError::PathRejected)),
        "{a:?} {b:?}"
    );
}

/// Someone who found the onion address, without the session key.
#[tokio::test(start_paused = true)]
async fn strangers_cannot_become_a_path() {
    let (host_link, joiner_link) = links();
    let (mut listener, dialer) = meeting_point(0);
    let stranger_link = LinkKeys::new(&[0x5Bu8; 32], Side::Responder);
    let mut strangers = tokio::task::JoinSet::new();
    for path in [1u8, 2] {
        let (theirs, mut stranger, handle) = circuit(Duration::from_millis(10));
        dialer.circuits.lock().expect("lock").push(handle);
        dialer.listener.send(theirs).expect("listener");
        let hello = stranger_link.attach(path, &[9u8; LINK_NONCE_LEN]);
        strangers.spawn(async move {
            let _ = send(&mut stranger, &hello).await;
            // Refused: the host closes without a word.
            assert!(receive::<1, _>(&mut stranger).await.is_err());
        });
    }
    // One repeats the joiner's own request without being able to complete it.
    let (theirs, mut stranger, handle) = circuit(Duration::from_millis(10));
    dialer.circuits.lock().expect("lock").push(handle);
    dialer.listener.send(theirs).expect("listener");
    let copied = joiner_link.attach(1, &[9u8; LINK_NONCE_LEN]);
    strangers.spawn(async move {
        let _ = send(&mut stranger, &copied).await;
        let _ = receive::<ACCEPT_LEN, _>(&mut stranger).await;
        let _ = send(&mut stranger, &[0u8; CONFIRM_LEN]).await;
        assert!(receive::<1, _>(&mut stranger).await.is_err());
    });
    // And one that connects and says nothing.
    let (silent, _their_end, _handle) = circuit(Duration::from_millis(10));
    dialer.listener.send(silent).expect("listener");
    let (host, joiner) = meet(&host_link, &joiner_link, &mut listener, &dialer).await;
    assert_eq!(indexes(&host), [0, 1, 2]);
    assert_eq!(indexes(&joiner), [0, 1, 2]);
    while let Some(refused) = tokio::time::timeout(Duration::from_secs(60), strangers.join_next())
        .await
        .expect("a stranger is still connected")
    {
        refused.expect("every stranger is refused");
    }
    // The three paths lead to each other, not to a stranger.
    let (mut host, host_status) = MultipathTunnel::spawn(host.expect("host"));
    let (mut joiner, joiner_status) = MultipathTunnel::spawn(joiner.expect("joiner"));
    for number in 0..4 {
        host.write_all(&cell(number)).await.expect("write");
        joiner.write_all(&cell(number)).await.expect("write");
    }
    expect_cells(&mut joiner, 0, 4).await;
    expect_cells(&mut host, 0, 4).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(host_status.borrow().live(), 3);
    assert_eq!(joiner_status.borrow().live(), 3);
}

/// The host stops listening after a few refusals, and fails closed.
#[tokio::test(start_paused = true)]
async fn a_flood_of_strangers_ends_the_opening() {
    let (host_link, joiner_link) = links();
    let (mut listener, dialer) = meeting_point(usize::MAX);
    for _ in 0..200 {
        let (theirs, mut stranger, handle) = circuit(Duration::from_millis(10));
        dialer.circuits.lock().expect("lock").push(handle);
        dialer.listener.send(theirs).expect("listener");
        tokio::spawn(async move {
            let _ = send(&mut stranger, &[1u8; ATTACH_LEN]).await;
            let _ = stranger.read(&mut [0u8; 1]).await;
        });
    }
    let started = Instant::now();
    let (host, joiner) = meet(&host_link, &joiner_link, &mut listener, &dialer).await;
    assert!(matches!(host, Err(NetError::TooFewPaths)));
    assert!(matches!(joiner, Err(NetError::TooFewPaths)));
    assert!(started.elapsed() < Duration::from_secs(60));
    assert!(listener.0.try_recv().is_ok(), "the host stopped accepting");
}

/// Asked for several paths, got one: no silent fallback.
#[tokio::test(start_paused = true)]
async fn too_few_paths_is_an_error_on_both_sides() {
    let (host_link, joiner_link) = links();
    let (mut listener, dialer) = meeting_point(usize::MAX);
    let started = Instant::now();
    let (host, joiner) = meet(&host_link, &joiner_link, &mut listener, &dialer).await;
    assert!(matches!(host, Err(NetError::TooFewPaths)));
    assert!(matches!(joiner, Err(NetError::TooFewPaths)));
    assert!(started.elapsed() <= OPEN_TIMEOUT + Duration::from_secs(5));
}

/// One path cannot be opened: both ends start with the same two.
#[tokio::test(start_paused = true)]
async fn the_session_starts_with_two_paths_when_one_is_unreachable() {
    struct OnlyOnce(Dialer, Mutex<bool>);
    #[async_trait]
    impl PathDialer for OnlyOnce {
        async fn dial_path(&self) -> Result<BoxedPath, NetError> {
            if std::mem::replace(&mut *self.1.lock().expect("lock"), true) {
                return Err(NetError::Unreachable);
            }
            self.0.dial_path().await
        }
    }
    let (host_link, joiner_link) = links();
    let (mut listener, dialer) = meeting_point(0);
    let dialer = OnlyOnce(dialer, Mutex::new(false));
    let (mut host, mut joiner, _circuit) = circuit(Duration::from_millis(100));
    let (a, b) = tokio::join!(
        negotiate(&mut host, &host_link, PathPolicy::Request),
        negotiate(&mut joiner, &joiner_link, PathPolicy::Allow),
    );
    let (a, b) = (a.expect("host"), b.expect("joiner"));
    let (host, joiner) = tokio::join!(
        open_as_host(host, &host_link, &a, &mut listener, OPEN_TIMEOUT, |_| {}),
        open_as_joiner(joiner, &joiner_link, &b, &dialer, OPEN_TIMEOUT, |_| {}),
    );
    assert_eq!(indexes(&host).len(), 2);
    assert_eq!(indexes(&host), indexes(&joiner));
}

/// The last message of the opening of a path is lost: only the joiner thinks
/// that it is open, and the list of the host decides.
#[tokio::test(start_paused = true)]
async fn the_host_decides_which_paths_are_open() {
    let (host_link, joiner_link) = links();
    let (mut listener, dialer) = meeting_point(0);
    let dialer = Arc::new(dialer);
    let watched = Arc::clone(&dialer);
    tokio::spawn(async move {
        // Freeze the second circuit as soon as the host's answer is through.
        loop {
            let circuit = watched.circuits.lock().expect("lock").get(1).cloned();
            if let Some(circuit) = circuit {
                let bytes: usize = circuit.delivered().iter().map(|(_, bytes)| bytes).sum();
                if bytes >= ACCEPT_LEN {
                    circuit.set(Fault::Frozen);
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    let (host, joiner) = meet(&host_link, &joiner_link, &mut listener, &dialer).await;
    assert_eq!(indexes(&host).len(), 2);
    assert_eq!(indexes(&host), indexes(&joiner));
}

/// The other person leaves while the paths are being opened.
#[tokio::test(start_paused = true)]
async fn a_peer_that_leaves_ends_the_opening() {
    let (host_link, joiner_link) = links();
    let (mut listener, _dialer) = meeting_point(0);
    let (mut host, mut joiner, _circuit) = circuit(Duration::from_millis(100));
    let (a, _) = tokio::join!(
        negotiate(&mut host, &host_link, PathPolicy::Request),
        negotiate(&mut joiner, &joiner_link, PathPolicy::Allow),
    );
    drop(joiner);
    let started = Instant::now();
    let host = open_as_host(
        host,
        &host_link,
        &a.expect("host"),
        &mut listener,
        OPEN_TIMEOUT,
        |_| {},
    )
    .await;
    assert!(matches!(host, Err(NetError::Closed)));
    assert!(started.elapsed() < Duration::from_secs(2));
}
