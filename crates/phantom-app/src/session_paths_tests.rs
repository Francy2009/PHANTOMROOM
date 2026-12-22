//! Code-only sessions over several paths, without Tor: the host's service and
//! the joiner's circuits are replaced by in-memory streams.

use std::sync::Mutex;

use async_trait::async_trait;
use tokio::io::DuplexStream;
use tokio::time::Instant;

use super::*;

const K_PAKE: [u8; 32] = [0x21; 32];

/// The host's service: whatever is sent to it is a new connection.
struct Service {
    incoming: mpsc::UnboundedReceiver<BoxedPath>,
    reachable: Arc<AtomicBool>,
    /// Set when the service is dropped.
    stopped: Arc<AtomicBool>,
}

#[async_trait]
impl PathAcceptor for Service {
    async fn accept_path(&mut self) -> Option<BoxedPath> {
        self.incoming.recv().await
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
    }
}

/// One direction of a circuit; delivers nothing while it is frozen.
async fn relay(
    mut from: tokio::io::ReadHalf<DuplexStream>,
    mut to: tokio::io::WriteHalf<DuplexStream>,
    mut frozen: watch::Receiver<bool>,
) {
    let mut chunk = vec![0u8; 4096];
    while let Ok(bytes @ 1..) = from.read(&mut chunk).await {
        let _ = frozen.wait_for(|frozen| !*frozen).await;
        if to.write_all(&chunk[..bytes]).await.is_err() {
            return;
        }
    }
}

struct Circuit {
    task: tokio::task::AbortHandle,
    frozen: watch::Sender<bool>,
}

/// Connects to the service through circuits that the test can break.
struct Circuits {
    service: mpsc::UnboundedSender<BoxedPath>,
    open: Mutex<Vec<Circuit>>,
    reachable: bool,
}

impl Circuits {
    fn connect(&self) -> DuplexStream {
        let (host, host_far) = tokio::io::duplex(64 * 1024);
        let (joiner, joiner_far) = tokio::io::duplex(64 * 1024);
        let (from_host, to_host) = tokio::io::split(host_far);
        let (from_joiner, to_joiner) = tokio::io::split(joiner_far);
        let (frozen, watcher) = watch::channel(false);
        let circuit = tokio::spawn(async move {
            tokio::select! {
                () = relay(from_host, to_joiner, watcher.clone()) => {}
                () = relay(from_joiner, to_host, watcher.clone()) => {}
            }
        });
        self.open.lock().expect("lock").push(Circuit {
            task: circuit.abort_handle(),
            frozen,
        });
        self.service.send(Box::new(host)).expect("service");
        joiner
    }

    fn cut(&self, index: usize) {
        self.open.lock().expect("lock")[index].task.abort();
    }

    fn freeze(&self, index: usize, frozen: bool) {
        self.open.lock().expect("lock")[index]
            .frozen
            .send_replace(frozen);
    }
}

#[async_trait]
impl PathDialer for Circuits {
    async fn dial_path(&self) -> Result<BoxedPath, NetError> {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if !self.reachable {
            return Err(NetError::Unreachable);
        }
        Ok(Box::new(self.connect()))
    }
}

/// What the joiner reaches the service with, until it drops it.
struct WayIn(Arc<Circuits>, Arc<AtomicBool>);

#[async_trait]
impl PathDialer for WayIn {
    async fn dial_path(&self) -> Result<BoxedPath, NetError> {
        self.0.dial_path().await
    }
}

impl Drop for WayIn {
    fn drop(&mut self) {
        self.1.store(true, Ordering::Release);
    }
}

pub(super) struct Room {
    pub(super) host: SessionHandle,
    pub(super) host_rx: mpsc::Receiver<SessionEvent>,
    pub(super) joiner: SessionHandle,
    pub(super) joiner_rx: mpsc::Receiver<SessionEvent>,
    circuits: Arc<Circuits>,
    pub(super) stopped: Arc<AtomicBool>,
    /// The joiner has given up the way to the service.
    left: Arc<AtomicBool>,
}

fn handle(run: impl FnOnce(SessionChannels) -> JoinHandle<()>) -> SessionHandle {
    let (command_tx, control_tx, panic_tx, channels) = session_channels();
    SessionHandle {
        command_tx,
        control_tx,
        panic_tx,
        next_id: Arc::default(),
        tasks: Arc::new(SessionTasks {
            handles: vec![run(channels)],
        }),
    }
}

pub(super) fn room(
    host_policy: PathPolicy,
    joiner_policy: PathPolicy,
    circuits_work: bool,
) -> Room {
    build(host_policy, joiner_policy, circuits_work, [K_PAKE; 2])
}

/// Two people whose codes may differ, over one path.
pub(super) fn room_with_keys(host: [u8; 32], joiner: [u8; 32]) -> Room {
    build(PathPolicy::Allow, PathPolicy::Allow, true, [host, joiner])
}

fn build(
    host_policy: PathPolicy,
    joiner_policy: PathPolicy,
    circuits_work: bool,
    [host_key, joiner_key]: [[u8; 32]; 2],
) -> Room {
    let (service_tx, incoming) = mpsc::unbounded_channel();
    let stopped = Arc::new(AtomicBool::new(false));
    let left = Arc::new(AtomicBool::new(false));
    let service = Service {
        incoming,
        reachable: Arc::new(AtomicBool::new(true)),
        stopped: Arc::clone(&stopped),
    };
    let circuits = Arc::new(Circuits {
        service: service_tx,
        open: Mutex::new(Vec::new()),
        reachable: circuits_work,
    });
    let (host_tx, host_rx) = mpsc::channel(256);
    let (joiner_tx, joiner_rx) = mpsc::channel(256);
    let host = handle(|channels| {
        tokio::spawn(async move {
            let host = OnlineHost {
                k_pake: Key::new(&host_key),
                gear: MetronomeGear::Burst,
                paths: host_policy,
                deadline: Instant::now() + CODE_TTL,
            };
            let result = host
                .run(
                    service,
                    |service| service.reachable.load(Ordering::Acquire),
                    host_tx.clone(),
                    channels,
                )
                .await;
            if let Err(error) = result {
                let _ = host_tx.send(SessionEvent::Closed(error.to_string())).await;
            }
        })
    });
    let first = circuits.connect();
    let way = WayIn(Arc::clone(&circuits), Arc::clone(&left));
    let joiner = handle(|channels| {
        tokio::spawn(async move {
            let result = join_over(
                Box::new(first),
                way,
                Key::new(&joiner_key),
                MetronomeGear::Burst,
                joiner_policy,
                joiner_tx.clone(),
                channels,
            )
            .await;
            if let Err(error) = result {
                let _ = joiner_tx
                    .send(SessionEvent::Closed(error.to_string()))
                    .await;
            }
        })
    });
    Room {
        host,
        host_rx,
        joiner,
        joiner_rx,
        circuits,
        stopped,
        left,
    }
}

/// Collects events until one satisfies `last`, that one included.
pub(super) async fn until(
    events: &mut mpsc::Receiver<SessionEvent>,
    last: impl Fn(&SessionEvent) -> bool,
) -> Vec<SessionEvent> {
    let mut seen = Vec::new();
    loop {
        let event = tokio::time::timeout(Duration::from_secs(300), events.recv())
            .await
            .expect("event deadline")
            .expect("session running");
        let done = last(&event);
        seen.push(event);
        if done {
            return seen;
        }
    }
}

fn is_sas(event: &SessionEvent) -> bool {
    matches!(event, SessionEvent::Sas(_))
}

fn is_closed(event: &SessionEvent) -> bool {
    matches!(event, SessionEvent::Closed(_))
}

fn position(events: &[SessionEvent], wanted: impl Fn(&SessionEvent) -> bool) -> Option<usize> {
    events.iter().position(wanted)
}

fn sas_of(events: &[SessionEvent]) -> String {
    events
        .iter()
        .find_map(|event| match event {
            SessionEvent::Sas(sas) => Some(format!("{:?}{}", sas.emoji(), sas.digits_string())),
            _ => None,
        })
        .expect("sas")
}

impl Room {
    /// Waits for the verification words on both sides and confirms them.
    async fn verify(&mut self) -> [Vec<SessionEvent>; 2] {
        let seen = [
            until(&mut self.host_rx, is_sas).await,
            until(&mut self.joiner_rx, is_sas).await,
        ];
        assert_eq!(sas_of(&seen[0]), sas_of(&seen[1]));
        self.host.confirm_sas().expect("confirm");
        self.joiner.confirm_sas().expect("confirm");
        let confirmed = |event: &SessionEvent| matches!(event, SessionEvent::PeerSasConfirmed);
        until(&mut self.host_rx, confirmed).await;
        until(&mut self.joiner_rx, confirmed).await;
        seen
    }

    async fn talk(&mut self, text: &str) {
        let same = |event: &SessionEvent| matches!(event, SessionEvent::Chat { text: line, .. } if line == text);
        self.host.send_chat(text).expect("send");
        until(&mut self.joiner_rx, same).await;
        self.joiner.send_chat(text).expect("send");
        until(&mut self.host_rx, same).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_session_runs_over_three_paths_and_survives_a_loss() {
    let mut room = room(PathPolicy::Allow, PathPolicy::Request, true);
    let seen = room.verify().await;
    for events in &seen {
        // First the paths, then the words to compare.
        let status = events
            .iter()
            .find_map(|event| match event {
                SessionEvent::Paths(paths) => Some(*paths),
                _ => None,
            })
            .expect("path status before the SAS");
        assert_eq!(status.live(), PATHS);
        assert!(position(events, |event| {
            matches!(
                event,
                SessionEvent::Progress(ProgressStep::OpeningPaths { open: 3, of: 3 })
            )
        })
        .is_some());
    }
    // The service stays up only as long as it is needed to open the paths.
    assert!(position(&seen[0], |event| matches!(
        event,
        SessionEvent::ServiceRetired
    ))
    .is_some());
    assert!(room.stopped.load(Ordering::Acquire));
    assert!(room.left.load(Ordering::Acquire));

    room.talk("prima").await;
    room.circuits.cut(0);
    let lost = |event: &SessionEvent| matches!(event, SessionEvent::Paths(p) if p.live() == 2);
    until(&mut room.host_rx, lost).await;
    until(&mut room.joiner_rx, lost).await;
    room.talk("dopo").await;

    // Without a second path nothing can be read any more: the session ends,
    // and only the end is reported.
    room.circuits.cut(2);
    for events in [&mut room.host_rx, &mut room.joiner_rx] {
        let seen = until(events, is_closed).await;
        assert!(position(&seen, |event| matches!(event, SessionEvent::Paths(_))).is_none());
    }
}

/// Two paths stop without falling: nothing can be read, and nothing says
/// that they will not come back. Both people are told, and it goes on if they
/// do.
#[tokio::test(start_paused = true)]
async fn a_conversation_that_stops_is_reported_and_can_restart() {
    let mut room = room(PathPolicy::Request, PathPolicy::Allow, true);
    room.verify().await;
    let is = |wanted: bool| move |event: &SessionEvent| matches!(event, SessionEvent::Silence(now) if *now == wanted);
    room.circuits.freeze(1, true);
    room.talk("con due").await;
    room.circuits.freeze(2, true);
    let stopped = Instant::now();
    until(&mut room.host_rx, is(true)).await;
    until(&mut room.joiner_rx, is(true)).await;
    assert!(stopped.elapsed() < phantom_net::SILENCE_ALERT + Duration::from_secs(1));
    room.circuits.freeze(2, false);
    until(&mut room.host_rx, is(false)).await;
    until(&mut room.joiner_rx, is(false)).await;
    room.talk("di nuovo").await;
}

#[tokio::test(start_paused = true)]
async fn the_emergency_wipe_crosses_several_paths() {
    let mut room = room(PathPolicy::Request, PathPolicy::Request, true);
    room.verify().await;
    room.circuits.cut(1);
    room.host.panic().expect("panic");
    // The app aborts right after the grace period.
    tokio::time::sleep(crate::tui::PANIC_FLUSH_DELAY).await;
    room.host.abort();
    until(&mut room.joiner_rx, |event| {
        matches!(event, SessionEvent::PeerPanic)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn a_peer_can_decline_several_paths() {
    for (host, joiner) in [
        (PathPolicy::Request, PathPolicy::Decline),
        (PathPolicy::Decline, PathPolicy::Request),
    ] {
        let mut room = room(host, joiner, true);
        let seen = room.verify().await;
        for (events, policy) in seen.iter().zip([host, joiner]) {
            assert!(position(events, |event| matches!(event, SessionEvent::Paths(_))).is_none());
            let told = position(events, |event| matches!(event, SessionEvent::PathsDeclined));
            assert_eq!(told.is_some(), policy == PathPolicy::Request);
        }
        room.talk("un solo percorso").await;
        assert_eq!(room.circuits.open.lock().expect("lock").len(), 1);
    }
}

/// Nobody asked: exactly the session of before.
#[tokio::test(start_paused = true)]
async fn several_paths_are_never_used_unless_requested() {
    let mut room = room(PathPolicy::Allow, PathPolicy::Allow, true);
    let seen = room.verify().await;
    for events in &seen {
        assert!(position(events, |event| {
            matches!(event, SessionEvent::Paths(_) | SessionEvent::PathsDeclined)
        })
        .is_none());
    }
    room.talk("ciao").await;
    assert_eq!(room.circuits.open.lock().expect("lock").len(), 1);
}

/// The requested protection is not available: no words are ever shown.
#[tokio::test(start_paused = true)]
async fn no_silent_fallback_to_one_path() {
    let mut room = room(PathPolicy::Request, PathPolicy::Allow, false);
    for events in [&mut room.host_rx, &mut room.joiner_rx] {
        let seen = until(events, is_closed).await;
        assert!(position(&seen, is_sas).is_none());
    }
    assert!(room.stopped.load(Ordering::Acquire));
    assert!(room.left.load(Ordering::Acquire));
}

/// The code expires, wrong codes are refused, and a peer that arrives before
/// Tor reports the service as published is welcome.
#[tokio::test(start_paused = true)]
async fn the_host_welcomes_early_peers_and_expires() {
    let (service_tx, incoming) = mpsc::unbounded_channel();
    let mut service = Service {
        incoming,
        reachable: Arc::new(AtomicBool::new(false)),
        stopped: Arc::new(AtomicBool::new(false)),
    };
    let circuits = Circuits {
        service: service_tx,
        open: Mutex::new(Vec::new()),
        reachable: true,
    };
    let host = |ttl| OnlineHost {
        k_pake: Key::new(&K_PAKE),
        gear: MetronomeGear::Burst,
        paths: PathPolicy::Allow,
        deadline: Instant::now() + ttl,
    };
    let reachable = |service: &Service| service.reachable.load(Ordering::Acquire);
    let (event_tx, mut events) = mpsc::channel(64);

    // Not published yet: a stranger is refused, the right person gets in.
    let mut stranger = circuits.connect();
    let stranger = tokio::spawn(async move {
        authenticate(&mut stranger, &[0x22; 32], TunnelRole::Responder)
            .await
            .is_err()
    });
    let mut friend = circuits.connect();
    let friend = tokio::spawn(async move {
        authenticate(&mut friend, &K_PAKE, TunnelRole::Responder)
            .await
            .is_ok()
    });
    let started = Instant::now();
    let welcomed = host(CODE_TTL)
        .welcome(&mut service, reachable, &event_tx)
        .await
        .expect("running");
    assert!(welcomed.is_some());
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(stranger.await.expect("stranger") && friend.await.expect("friend"));

    // Nobody comes: announced late, then expired.
    let expired = host(CODE_TTL)
        .welcome(&mut service, reachable, &event_tx)
        .await
        .expect("running");
    assert!(expired.is_none());
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        seen.push(event);
    }
    let slow = position(&seen, |event| {
        matches!(event, SessionEvent::Progress(ProgressStep::PublishingSlow))
    });
    let online = position(&seen, |event| matches!(event, SessionEvent::Online));
    assert!(slow.is_some() && online > slow);
    let count = |wanted: fn(&SessionEvent) -> bool| seen.iter().filter(|e| wanted(e)).count();
    assert_eq!(count(|e| matches!(e, SessionEvent::Online)), 1);
    assert_eq!(count(|e| matches!(e, SessionEvent::PeerRejected(_))), 1);
}
