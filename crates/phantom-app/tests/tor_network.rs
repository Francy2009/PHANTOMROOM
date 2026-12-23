//! End-to-end sessions over *real* Tor circuits and onion services.
//!
//! They need the private Tor network of `scripts/tor-testnet.sh`:
//!
//! ```text
//! scripts/tor-testnet.sh start /some/dir
//! PHANTOM_TESTNET=/some/dir cargo test --release -p phantom-app \
//!     --features test-network --test tor_network -- --test-threads=1 --nocapture
//! ```
//!
//! Some of them stop, kill and restart relays of that network. Without the
//! `test-network` feature this file is empty.
#![cfg(all(feature = "test-network", target_os = "linux"))]

use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use phantom_app::cover::{CoverStatus, CoverTraffic};
use phantom_app::hardening::engage_kernel_cage;
use phantom_app::outgoing_file::load_file;
use phantom_app::session::{OnlineOptions, SessionEvent, SessionHandle};
use phantom_crypto::multipath::PathPolicy;
use phantom_crypto::RoomCode;
use phantom_mem::SecretVec;
use phantom_net::pluggable::{default_search_dirs, installed_bridges, setup_bridges, BridgeSetup};
use phantom_net::{ArtiTorProvider, MetronomeGear, PathStatus};
use phantom_wasm_cdr::CdrKind;
use tokio::sync::mpsc;

/// First OR port of the network; relay `n` listens on `OR_BASE + n`.
const OR_BASE: u16 = 27000;

fn network() -> PathBuf {
    PathBuf::from(std::env::var("PHANTOM_TESTNET").expect("PHANTOM_TESTNET=<network directory>"))
}

async fn provider() -> Arc<ArtiTorProvider> {
    let description =
        std::fs::read_to_string(network().join("network.txt")).expect("network description");
    let provider = tokio::time::timeout(
        Duration::from_secs(120),
        ArtiTorProvider::new_on_test_network(&description),
    )
    .await
    .expect("bootstrap timeout")
    .expect("bootstrap");
    Arc::new(provider)
}

// ---- relays ---------------------------------------------------------------------

/// Number of a relay from the description Arti gives of a hop.
fn relay_number(hop: &str) -> usize {
    let port = hop
        .split("127.0.0.1:")
        .nth(1)
        .map(|rest| {
            rest.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
        })
        .and_then(|port| port.parse::<u16>().ok())
        .expect("relay address");
    usize::from(port - OR_BASE)
}

/// A relay that is broken for as long as this value lives.
struct Broken {
    relay: usize,
    frozen: bool,
}

fn relay_dir(relay: usize) -> PathBuf {
    network().join(format!("node{relay:02}"))
}

fn signal(relay: usize, signal: &str) {
    let pid = std::fs::read_to_string(relay_dir(relay).join("pid")).expect("pid");
    let status = Command::new("kill").args([signal, pid.trim()]).status();
    assert!(status.expect("kill").success());
}

impl Broken {
    fn killed(relay: usize) -> Self {
        signal(relay, "-KILL");
        Self {
            relay,
            frozen: false,
        }
    }

    fn frozen(relay: usize) -> Self {
        signal(relay, "-STOP");
        Self {
            relay,
            frozen: true,
        }
    }
}

impl Drop for Broken {
    fn drop(&mut self) {
        if self.frozen {
            signal(self.relay, "-CONT");
        } else {
            let torrc = relay_dir(self.relay).join("torrc");
            let _ = Command::new("tor")
                .arg("-f")
                .arg(torrc)
                .arg("--quiet")
                .status();
        }
    }
}

// ---- sessions -------------------------------------------------------------------

struct Person {
    name: &'static str,
    tor: Arc<ArtiTorProvider>,
    session: SessionHandle,
    events: mpsc::Receiver<SessionEvent>,
    paths: Option<PathStatus>,
    /// Told that nothing is arriving.
    silent: bool,
    /// Last message with two ticks.
    delivered: Option<u64>,
    start: Instant,
}

fn describe(event: &SessionEvent) -> String {
    match event {
        SessionEvent::Progress(step) => format!("{step:?}"),
        SessionEvent::Online => "online".into(),
        SessionEvent::PeerConnected => "peer connected".into(),
        SessionEvent::ServiceRetired => "service retired".into(),
        SessionEvent::Paths(paths) => format!("{paths:?}"),
        SessionEvent::PathsDeclined => "paths declined".into(),
        SessionEvent::Silence(silent) => format!("silence: {silent}"),
        SessionEvent::Sas(_) => "SAS".into(),
        SessionEvent::PeerSasConfirmed => "peer confirmed the SAS".into(),
        SessionEvent::PeerPanic => "peer panic".into(),
        SessionEvent::File { name, .. } => format!("file {name:?}"),
        SessionEvent::FileDelivered(_) => "the file was delivered".into(),
        SessionEvent::FileNotDelivered { reason, .. } => format!("file not delivered: {reason:?}"),
        SessionEvent::Closed(reason) => format!("closed: {reason}"),
        _ => String::new(),
    }
}

impl Person {
    /// First value picked from the events, or the reason of the closure.
    async fn next<T>(
        &mut self,
        limit: Duration,
        mut pick: impl FnMut(SessionEvent) -> Option<T>,
    ) -> Result<T, String> {
        tokio::time::timeout(limit, async {
            loop {
                let Some(event) = self.events.recv().await else {
                    return Err("session gone".to_owned());
                };
                let text = describe(&event);
                if !text.is_empty() {
                    let at = self.start.elapsed().as_secs_f64();
                    println!("{at:7.2}s {:>6}: {text}", self.name);
                }
                match &event {
                    SessionEvent::Closed(reason) => return Err(reason.clone()),
                    SessionEvent::Paths(paths) => self.paths = Some(*paths),
                    SessionEvent::Silence(silent) => self.silent = *silent,
                    SessionEvent::ChatDelivered(last) => self.delivered = Some(*last),
                    _ => {}
                }
                if let Some(value) = pick(event) {
                    return Ok(value);
                }
            }
        })
        .await
        .unwrap_or_else(|_| Err("event timeout".to_owned()))
    }

    async fn hears(&mut self, text: &str) -> Result<(), String> {
        self.next(Duration::from_secs(60), |event| match event {
            SessionEvent::Chat { text: line, shown } if line == text => {
                shown.confirm();
                Some(())
            }
            _ => None,
        })
        .await
    }

    /// Waits for the second tick of message `id`.
    async fn sees_delivered(&mut self, id: u64) -> Result<(), String> {
        while self.delivered < Some(id) {
            self.next(Duration::from_secs(60), |event| {
                matches!(event, SessionEvent::ChatDelivered(_)).then_some(())
            })
            .await?;
        }
        Ok(())
    }
}

const MINUTES: Duration = Duration::from_secs(300);

/// Two people meet with a code and confirm the verification words.
async fn meet(gear: MetronomeGear, paths: PathPolicy) -> (Person, Person) {
    let start = Instant::now();
    let (host_tor, joiner_tor) = tokio::join!(provider(), provider());
    println!("{:7.2}s both bootstrapped", start.elapsed().as_secs_f64());
    let code = RoomCode::generate();
    let person = |name, tor: Arc<ArtiTorProvider>, paths, host: bool| {
        let (event_tx, events) = mpsc::channel(256);
        let options = OnlineOptions {
            gear,
            shared: Some(tokio::sync::watch::channel(Some(Arc::clone(&tor))).1),
            paths,
        };
        let session = if host {
            SessionHandle::go_online(code.clone(), options, event_tx)
        } else {
            SessionHandle::connect_with_code(code.clone(), options, event_tx)
        };
        Person {
            name,
            tor,
            session,
            events,
            paths: None,
            silent: false,
            delivered: None,
            start,
        }
    };
    let mut host = person("host", host_tor, PathPolicy::Allow, true);
    // The joiner does not wait for the host to be announced.
    let mut joiner = person("joiner", joiner_tor, paths, false);
    let sas = |event| match event {
        SessionEvent::Sas(sas) => Some(sas),
        _ => None,
    };
    let (a, b) = tokio::join!(host.next(MINUTES, sas), joiner.next(MINUTES, sas));
    assert!(a.expect("host SAS").ct_eq(&b.expect("joiner SAS")));
    let confirmed = |event| matches!(event, SessionEvent::PeerSasConfirmed).then_some(());
    host.session.confirm_sas().expect("confirm");
    joiner.session.confirm_sas().expect("confirm");
    let (a, b) = tokio::join!(
        host.next(MINUTES, confirmed),
        joiner.next(MINUTES, confirmed)
    );
    a.and(b).expect("confirmations");
    (host, joiner)
}

/// `count` messages each way, all with their second tick; returns the
/// round-trip times.
async fn talk(
    host: &mut Person,
    joiner: &mut Person,
    topic: &str,
    count: u32,
) -> Result<Vec<Duration>, String> {
    let mut times = Vec::new();
    for turn in 0..count {
        let text = format!("{topic} {turn}");
        let sent = Instant::now();
        let from_host = host
            .session
            .send_chat(text.as_str())
            .map_err(|e| e.to_string())?;
        joiner.hears(&text).await?;
        let from_joiner = joiner
            .session
            .send_chat(text.as_str())
            .map_err(|e| e.to_string())?;
        host.hears(&text).await?;
        times.push(sent.elapsed());
        host.sees_delivered(from_host).await?;
        joiner.sees_delivered(from_joiner).await?;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(times)
}

/// Sends a file from `host` to `joiner`, both of whom must see it arrive.
async fn hand_over(host: &mut Person, joiner: &mut Person, name: &str, payload: Arc<SecretVec>) {
    let started = Instant::now();
    let file = host
        .session
        .send_file(name, CdrKind::Text, Arc::clone(&payload))
        .expect("send");
    let received = joiner
        .next(MINUTES, |event| match event {
            SessionEvent::File {
                payload, persisted, ..
            } => {
                let _ = persisted.send(());
                Some(payload)
            }
            _ => None,
        })
        .await
        .expect("file");
    assert!(received.as_slice() == payload.as_slice());
    println!("    {} bytes in {:.1?}", payload.len(), started.elapsed());
    host.next(MINUTES, |event| match event {
        SessionEvent::FileDelivered(id) => Some(id == file),
        _ => None,
    })
    .await
    .expect("confirmation")
    .then_some(())
    .expect("of this file");
}

fn report(what: &str, times: &mut [Duration]) {
    times.sort_unstable();
    println!(
        "    {what}: round trip median {:.0} ms, worst {:.0} ms ({} samples)",
        times[times.len() / 2].as_secs_f64() * 1e3,
        times[times.len() - 1].as_secs_f64() * 1e3,
        times.len()
    );
}

/// Relays of each circuit the joiner opened towards the host.
fn circuits(joiner: &Person) -> Vec<Vec<usize>> {
    joiner
        .tor
        .circuits()
        .iter()
        .map(|(_, relays)| relays.iter().map(|hop| relay_number(hop)).collect())
        .collect()
}

/// Bytes sent so far by this process to the relays.
fn bytes_sent() -> u64 {
    let output = Command::new("ss")
        .args(["-tinpHO", "state", "established"])
        .output();
    let text = String::from_utf8(output.expect("ss").stdout).expect("text");
    let own = format!("pid={},", std::process::id());
    text.lines()
        .filter(|line| line.contains(&own))
        .filter_map(|line| line.split("bytes_sent:").nth(1))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(|number| number.parse::<u64>().expect("bytes"))
        .sum()
}

/// Average bytes per second sent to the relays during `seconds`.
async fn rate_over(seconds: u64) -> f64 {
    let before = bytes_sent();
    let started = Instant::now();
    tokio::time::sleep(Duration::from_secs(seconds)).await;
    (bytes_sent() - before) as f64 / started.elapsed().as_secs_f64()
}

// ---- tests ----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn code_only_session_over_a_single_circuit() {
    let (mut host, mut joiner) = meet(MetronomeGear::Balanced, PathPolicy::Allow).await;
    assert!(host.paths.is_none() && joiner.paths.is_none());
    let mut times = talk(&mut host, &mut joiner, "ciao", 20)
        .await
        .expect("chat");
    report("one path", &mut times);
    // The onion service has been stopped long before: the conversation must
    // survive for a while without it.
    tokio::time::sleep(Duration::from_secs(20)).await;
    talk(&mut host, &mut joiner, "ancora qui", 1)
        .await
        .expect("chat");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_over_three_circuits() {
    let (mut host, mut joiner) = meet(MetronomeGear::Balanced, PathPolicy::Request).await;
    for person in [&host, &joiner] {
        assert_eq!(person.paths.map(|paths| paths.live()), Some(3));
    }
    let circuits = circuits(&joiner);
    println!("    relays of the joiner's circuits: {circuits:?}");
    assert!(circuits.len() >= 3);
    let guards: BTreeSet<_> = circuits.iter().map(|circuit| circuit[0]).collect();
    assert_eq!(guards.len(), 1, "one guard sees all the paths");
    // By name: among so few relays, two circuits may choose the same ones.
    let every = joiner.tor.circuits();
    let names: BTreeSet<_> = every.iter().map(|(name, _)| name).collect();
    assert_eq!(names.len(), circuits.len(), "the circuits are different");
    let mut times = talk(&mut host, &mut joiner, "ciao", 20)
        .await
        .expect("chat");
    report("three paths", &mut times);
    tokio::time::sleep(Duration::from_secs(20)).await;
    talk(&mut host, &mut joiner, "ancora qui", 1)
        .await
        .expect("chat");
    assert_eq!(host.paths.map(|paths| paths.live()), Some(3));

    let text = "Una riga di testo che viaggia in tre pezzi.\n".repeat(6_000);
    let payload = Arc::new(SecretVec::from_slice(text.as_bytes()).expect("memory"));
    hand_over(&mut host, &mut joiner, "nota.txt", payload).await;

    host.session.panic().expect("panic");
    tokio::time::sleep(phantom_app::tui::PANIC_FLUSH_DELAY).await;
    host.session.abort();
    joiner
        .next(Duration::from_secs(20), |event| {
            matches!(event, SessionEvent::PeerPanic).then_some(())
        })
        .await
        .expect("emergency wipe");
}

#[test]
fn a_conversation_inside_the_kernel_cage() {
    talk_in_the_cage("a_conversation_inside_the_kernel_cage", None);
}

/// As with `--ponti`, through a real obfs4 bridge: of everything that listens
/// on this computer, the relays included, the cage lets the program reach only
/// the client of the bridge.
#[test]
fn a_conversation_through_a_bridge() {
    let bridge = std::fs::read_to_string(network().join("bridge.txt")).expect("bridge");
    talk_in_the_cage("a_conversation_through_a_bridge", Some(&bridge));
}

/// The kernel cage is for the whole process, so the conversation takes place in
/// another one, which runs only `test` and gets here again: started, closed in
/// and cleaned up like the application.
fn talk_in_the_cage(test: &str, bridge: Option<&str>) {
    const DOCUMENT: &str = "PHANTOM_CAGE_DOCUMENT";
    let text = "Letto da un programma che non può scrivere.\n".repeat(1_000);
    let Some(document) = std::env::var_os(DOCUMENT).map(PathBuf::from) else {
        let document = std::env::temp_dir().join(format!("nota-{}.txt", std::process::id()));
        std::fs::write(&document, &text).expect("document");
        let status = Command::new(std::env::current_exe().expect("test program"))
            .args(["--exact", test, "--nocapture"])
            .env(DOCUMENT, &document)
            .status();
        std::fs::remove_file(&document).expect("still there");
        assert!(status.expect("caged process").success());
        return;
    };
    phantom_mem::apply_early_hardening().expect("early hardening");
    let scratch = phantom_mem::claim_scratch().expect("scratch");
    let mut transport =
        bridge.map(|lines| setup_bridges(lines, None, &default_search_dirs()).expect("transport"));
    let ports = installed_bridges().map(BridgeSetup::ports);
    assert_eq!(ports.as_ref().map(Vec::len), bridge.map(|_| 1));
    let processes = transport.as_ref().map(|t| t.process_ids());
    let cage = engage_kernel_cage(ports, processes.unwrap_or_default()).expect("kernel cage");
    assert!(cage.is_some_and(|cage| cage.fully_enforced()));
    if let Some(transport) = &mut transport {
        transport.start_draining();
        TcpStream::connect(("127.0.0.1", OR_BASE)).expect_err("only through the bridge");
    }
    std::fs::remove_file(&document).expect_err("the cage is closed");

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let (mut host, mut joiner) = meet(MetronomeGear::Balanced, PathPolicy::Request).await;
        assert_eq!(joiner.paths.map(|paths| paths.live()), Some(3));
        // One for each client of Tor, and that of the transport.
        let folders = 2 + usize::from(bridge.is_some());
        assert_eq!(
            std::fs::read_dir(scratch).expect("scratch").count(),
            folders
        );
        let mut times = talk(&mut host, &mut joiner, "ciao", 10)
            .await
            .expect("chat");
        report("in the cage", &mut times);
        let file = load_file(document).await.expect("readable document");
        assert!(file.sent.as_slice() == text.as_bytes());
        hand_over(&mut host, &mut joiner, "nota.txt", Arc::clone(&file.sent)).await;
    });
    drop(runtime);
    phantom_mem::wipe_scratch();
    assert!(!scratch.exists(), "nothing of Tor stays in RAM");
}

/// The slow gear, where the last piece of a cell used to wait for the next
/// tick: the emergency wipe must leave before the process ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_emergency_wipe_leaves_at_once_at_the_slow_gear() {
    let (mut host, mut joiner) = meet(MetronomeGear::Stealth, PathPolicy::Allow).await;
    let mut times = talk(&mut host, &mut joiner, "piano", 10)
        .await
        .expect("chat");
    report("one path, slow gear", &mut times);
    let started = Instant::now();
    host.session.panic().expect("panic");
    joiner
        .next(Duration::from_secs(20), |event| {
            matches!(event, SessionEvent::PeerPanic).then_some(())
        })
        .await
        .expect("emergency wipe");
    println!("    wipe delivered in {:.0?}", started.elapsed());
}

/// Breaks a relay of one path only. Which relays the host's half of the
/// other circuits uses is unknown, so a session may lose two paths: then it
/// must end, or say that nothing arrives, and the test tries again.
async fn break_one_path(how: fn(usize) -> Broken) {
    for attempt in 1..=6 {
        println!("--- attempt {attempt}");
        let (mut host, mut joiner) = meet(MetronomeGear::Balanced, PathPolicy::Request).await;
        let mut times = talk(&mut host, &mut joiner, "prima", 5)
            .await
            .expect("chat");
        report("before", &mut times);
        let circuits = circuits(&joiner);
        let mut uses: BTreeMap<usize, u32> = BTreeMap::new();
        for relay in circuits.iter().flatten() {
            *uses.entry(*relay).or_default() += 1;
        }
        // The rendezvous point if possible: it is the last relay.
        let Some(victim) = circuits
            .iter()
            .flat_map(|circuit| circuit.iter().rev())
            .find(|relay| uses[relay] == 1)
            .copied()
        else {
            continue;
        };
        println!("    circuits {circuits:?}: breaking relay {victim}");
        let broken = how(victim);
        let result = async {
            // Talk without pausing while the path is being lost.
            let started = Instant::now();
            let mut times = Vec::new();
            while joiner.paths.map(|p| p.live()) == Some(3)
                || host.paths.map(|p| p.live()) == Some(3)
            {
                times.extend(talk(&mut host, &mut joiner, "durante", 5).await?);
                if started.elapsed() > Duration::from_secs(150) {
                    return Err("the loss was never noticed".to_owned());
                }
            }
            println!("    loss reported after {:.1?}", started.elapsed());
            report("while losing a path", &mut times);
            let mut times = talk(&mut host, &mut joiner, "dopo", 20).await?;
            report("on two paths", &mut times);
            Ok::<_, String>(())
        }
        .await;
        if result
            .as_ref()
            .is_err_and(|reason| reason == "event timeout")
        {
            for person in [&mut host, &mut joiner] {
                if !person.silent {
                    person
                        .next(Duration::from_secs(60), |event| {
                            matches!(event, SessionEvent::Silence(true)).then_some(())
                        })
                        .await
                        .expect("a conversation that stops must be reported");
                }
            }
            println!("    both people know that the connection stopped");
        }
        drop(broken);
        match result {
            Ok(()) => {
                for person in [&host, &joiner] {
                    let paths = person.paths.expect("paths");
                    assert_eq!((paths.live(), paths.altered), (2, [false; 3]));
                }
                return;
            }
            Err(reason) => {
                println!("    the relay served more than one path: {reason}");
                assert_ne!(reason, "the loss was never noticed");
            }
        }
    }
    panic!("no attempt broke exactly one path");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_dies_and_the_conversation_goes_on() {
    break_one_path(Broken::killed).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_freezes_and_the_conversation_goes_on() {
    break_one_path(Broken::frozen).await;
}

/// All the paths of the joiner enter Tor through one guard. When it stops
/// without falling nobody can talk: both people are told, and the
/// conversation goes on when it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guard_that_freezes_is_reported_and_the_conversation_restarts() {
    for policy in [PathPolicy::Allow, PathPolicy::Request] {
        let (mut host, mut joiner) = meet(MetronomeGear::Balanced, policy).await;
        talk(&mut host, &mut joiner, "prima", 5)
            .await
            .expect("chat");
        let guard = circuits(&joiner)[0][0];
        let before = joiner.paths;
        let frozen = Broken::frozen(guard);
        let started = Instant::now();
        let mut into_the_void = 0;
        for (broken, wanted) in [(Some(frozen), true), (None, false)] {
            for person in [&mut host, &mut joiner] {
                person
                    .next(Duration::from_secs(60), |event| match event {
                        SessionEvent::Silence(now) => (now == wanted).then_some(()),
                        _ => None,
                    })
                    .await
                    .expect("the person must be told");
            }
            println!("    silence {wanted} after {:.1?}", started.elapsed());
            if wanted {
                into_the_void = host.session.send_chat("nel vuoto").expect("queued");
                let early = host.next(Duration::from_secs(1), |event| {
                    matches!(event, SessionEvent::ChatDelivered(_)).then_some(())
                });
                early.await.expect_err("nothing can have arrived");
            }
            drop(broken);
        }
        joiner.hears("nel vuoto").await.expect("late, not lost");
        host.sees_delivered(into_the_void).await.expect("tick");
        let mut times = talk(&mut host, &mut joiner, "dopo", 10)
            .await
            .expect("chat");
        report("after the stop", &mut times);
        assert_eq!(joiner.paths, before, "no path was given up");
    }
}

/// The whole network stops, for longer than anybody has to answer, and goes on.
/// Conversations renew their keys every few seconds: these are at different
/// points when it happens, and none may take the stop for a missing answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_of_the_whole_network_ends_no_conversation() {
    const STOP: Duration = Duration::from_secs(50);
    let mut people = futures::future::join_all((0..6).map(|number| async move {
        tokio::time::sleep(Duration::from_millis(1300) * number).await;
        let policy = if number % 2 == 0 {
            PathPolicy::Allow
        } else {
            PathPolicy::Request
        };
        meet(MetronomeGear::Balanced, policy).await
    }))
    .await;
    for (host, joiner) in &mut people {
        talk(host, joiner, "prima", 1).await.expect("chat");
    }
    let before: Vec<_> = people.iter().map(|(_, joiner)| joiner.paths).collect();
    let relays = (0..).take_while(|relay| relay_dir(*relay).exists());
    let network: Vec<Broken> = relays.map(Broken::frozen).collect();
    println!("    {} relays stopped", network.len());
    tokio::time::sleep(STOP).await;
    drop(network);
    let ended: Vec<String> =
        futures::future::join_all(people.iter_mut().map(|(host, joiner)| async {
            let times = talk(host, joiner, "dopo", 10).await;
            times.map(|mut times| report("after the stop", &mut times))
        }))
        .await
        .into_iter()
        .filter_map(Result::err)
        .collect();
    assert!(ended.is_empty(), "{ended:#?}");
    let after: Vec<_> = people.iter().map(|(_, joiner)| joiner.paths).collect();
    assert_eq!(after, before, "no path was given up");
}

/// What the local network sees: session and background noise must weigh the
/// same, with one path and with three.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn noise_and_session_have_the_same_volume() {
    let gear = MetronomeGear::Balanced;
    let mut rates = Vec::new();
    for (policy, lanes) in [(PathPolicy::Allow, 1u8), (PathPolicy::Request, 3)] {
        let (host, joiner) = meet(gear, policy).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        // Both people are in this process.
        let session = rate_over(30).await / 2.0;
        drop((host, joiner));
        tokio::time::sleep(Duration::from_secs(8)).await;

        let cover = CoverTraffic::start_with(provider().await, gear, lanes);
        let started = Instant::now();
        while cover.status() != CoverStatus::Established {
            assert!(started.elapsed() < MINUTES, "no loop");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let noise = rate_over(30).await;
        println!(
            "    {lanes} path(s): session {:.1} KiB/s, noise {:.1} KiB/s, difference {:+.2}%",
            session / 1024.0,
            noise / 1024.0,
            (noise / session - 1.0) * 100.0
        );
        rates.push((session, noise));
        drop(cover);
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    for (session, noise) in &rates {
        assert!((noise / session - 1.0).abs() < 0.03, "{rates:?}");
    }
    let ratio = rates[1].0 / rates[0].0;
    println!("    three paths cost {ratio:.2} times one");
    assert!((ratio - 3.0).abs() < 0.1);
}
