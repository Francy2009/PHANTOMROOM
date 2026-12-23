//! Peer sessions: from the code to the end of the conversation.
//!
//! Two people meet on Tor with nothing but a code ([`SessionHandle::go_online`]
//! and [`SessionHandle::connect_with_code`]). After the authenticated handshake
//! everything runs in one actor: verification words, chat, files, emergency
//! wipe. The practice room ([`SessionHandle::decoy`]) uses the same actor with
//! a peer inside the process. There is no way to connect to an IP address.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use phantom_crypto::code::StretchedCode;
use phantom_crypto::handshake::{
    derive_tor_client_key, handshake_initiator_finish, handshake_initiator_start,
    handshake_responder_finish, handshake_responder_respond, HandshakeError, HandshakeInit,
    HandshakeResp, HandshakeReveal, HandshakeSecrets, SasCode,
};
use phantom_crypto::multipath::{LinkKeys, PathPolicy, Side, PATHS, PATH_THRESHOLD};
use phantom_crypto::pq_ratchet::{
    RatchetCell, CELL_CHAT_MSG, CELL_CHAT_RECEIPT, CELL_DATA_LEN, CELL_FILE_ACCEPT,
    CELL_FILE_CHUNK, CELL_FILE_COMPLETE, CELL_FILE_OFFER, CELL_FILE_REJECT, CELL_PANIC_WIPE,
    CELL_SAS_CONFIRM,
};
use phantom_crypto::transcript::{Direction, Transcript, TranscriptFingerprint, TranscriptItem};
use phantom_crypto::RatchetCheckpoint;
use phantom_crypto::{Key, RoomCode};
use phantom_mem::SecretVec;
use phantom_net::multipath::{negotiate, open_as_host, open_as_joiner, OPEN_TIMEOUT};
use phantom_net::{
    onion_address_from_seed, ArtiTorProvider, BoxedPath, DecoyPeerActor, FileTransfer,
    IncomingFile, IsochronousTunnel, MetronomeGear, MultipathTunnel, NetError, PathAcceptor,
    PathDialer, PathStatus, TunnelConfig, TunnelEnd, TunnelReceiver, TunnelRole, TunnelSender,
    FILE_PERSIST_TIMEOUT, MAX_FILE_BYTES,
};
use phantom_wasm_cdr::CdrKind;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::cover::SharedTor;
use crate::delivery::{decode_receipt, encode_receipt, Inbox, Outbox, Shown};

/// Maximum accepted handshake frame (init is ~1.3 KiB).
pub const MAX_HANDSHAKE_FRAME: usize = 8 * 1024;

/// Maximum time allowed for the cryptographic handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum file offers accepted (and therefore CDR runs) in one session.
///
/// Each offer can cost a 32 MiB thread, a 64 MiB wasm instance and all the fuel
/// of a run (`FUEL_BUDGET`, some seconds of one processor), even if the vault
/// later rejects the result. Bounding the count caps the amplification a
/// malicious peer can obtain.
pub const MAX_FILES_PER_SESSION: u32 = 32;

/// SAS confirmation payload: normal confirmation.
pub const SAS_CONFIRM_NORMAL: u8 = 0x00;

/// SAS confirmation payload: confirmation under duress.
pub const SAS_CONFIRM_DURESS: u8 = 0x01;

/// Maximum rejected connections before the host gives up.
pub const MAX_REJECTED_CONNECTIONS: u32 = 8;

/// Session-side events delivered to the UI.
pub enum SessionEvent {
    /// Handshake finished and the SAS is ready.
    Sas(SasCode),
    /// Remote chat line.
    Chat {
        /// Text, without what could deceive the reader.
        text: String,
        /// To be confirmed once the line is on screen: the other person then
        /// sees it as delivered.
        shown: Shown,
    },
    /// The other person's app has shown every chat line up to this one,
    /// included (see [`SessionHandle::send_chat`]).
    ChatDelivered(u64),
    /// This chat line did not leave and never will.
    ChatNotSent(u64),
    /// The other person's app has checked and stored this file (see
    /// [`SessionHandle::send_file`]).
    FileDelivered(u64),
    /// This file was not delivered.
    FileNotDelivered {
        /// Which one.
        id: u64,
        /// Why.
        reason: FileFailure,
    },
    /// A file of the other person is arriving: told when it is offered, and
    /// again as it goes on. The end is [`SessionEvent::File`] or
    /// [`SessionEvent::FileNotReceived`].
    FileIncoming(IncomingFile),
    /// The file that was arriving is lost, or was refused by this side.
    FileNotReceived(NetError),
    /// Remote file received, verified and CDR-sanitised.
    File {
        /// Sanitised base name.
        name: String,
        /// Content class.
        kind: CdrKind,
        /// Image width (0 for text).
        width: u32,
        /// Image height (0 for text).
        height: u32,
        /// Sanitised payload.
        payload: Arc<SecretVec>,
        /// Signals that the UI persisted the payload in its vault.
        persisted: oneshot::Sender<()>,
    },
    /// Remote peer confirmed the SAS.
    PeerSasConfirmed,
    /// An incoming connection failed authentication and was dropped (wrong
    /// code, a scanner, or an attack); the code stays valid.
    PeerRejected(String),
    /// The peer confirmed under duress (covert signal). Always delivered
    /// before the corresponding [`SessionEvent::PeerSasConfirmed`].
    PeerDuress,
    /// Updated conversation fingerprint (after every chat line or file).
    Transcript(TranscriptFingerprint),
    /// New turn of the rotating verification.
    Turn(Turn),
    /// Progress of a code-only Tor session (see [`SessionHandle::go_online`]).
    Progress(ProgressStep),
    /// The host's onion service is published: the code can be shared now.
    Online,
    /// A peer opened the tunnel; the authenticated handshake starts.
    PeerConnected,
    /// A peer authenticated: the one-shot onion service was stopped and its
    /// identity removed from the keystore.
    ServiceRetired,
    /// Nobody authenticated within [`CODE_TTL`]: the code is no longer valid.
    CodeExpired,
    /// The session runs over several paths: sent before [`SessionEvent::Sas`]
    /// and again whenever a path is lost.
    Paths(PathStatus),
    /// This side asked for several paths and the peer does not allow it: the
    /// session goes on over a single one.
    PathsDeclined,
    /// `true`: nothing has arrived for [`phantom_net::SILENCE_ALERT`], so what is written
    /// may not be arriving either. `false`: the connection is back.
    Silence(bool),
    /// Remote peer requested an emergency wipe.
    PeerPanic,
    /// Non-fatal session notice.
    Notice(String),
    /// Immediate tunnel security alert.
    SecurityAlert(String),
    /// Session closed.
    Closed(String),
}

/// Words that depend on the current keys and change with them: the same for
/// both people, unless somebody is between them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Turn {
    /// The two people compare the words of the same turn.
    pub number: u64,
    /// To be read aloud.
    pub words: Vec<&'static str>,
}

/// Why a file was not delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFailure {
    /// The verification words are not confirmed on both sides.
    NotVerified,
    /// The other app refused it: no room left, too many files, or contents
    /// that are not what they claim to be.
    Refused,
    /// Both people were sending a file at the same moment.
    Busy,
    /// No confirmation in time. The file may have arrived all the same.
    NoAnswer,
    /// Anything else.
    Failed,
}

impl From<NetError> for FileFailure {
    fn from(error: NetError) -> Self {
        match error {
            NetError::FileRefused => Self::Refused,
            NetError::TransferBusy => Self::Busy,
            NetError::Timeout => Self::NoAnswer,
            _ => Self::Failed,
        }
    }
}

/// Steps of a code-only Tor session, reported to the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressStep {
    /// Arti is bootstrapping (RAM-only state).
    BootstrappingTor,
    /// Arti has not reached the network yet; it goes on trying.
    TorSlow,
    /// The host is publishing its code-derived onion service.
    Publishing,
    /// Publication takes longer than usual; the host keeps waiting.
    PublishingSlow,
    /// The joiner is looking up the host's onion service.
    LookingForPeer {
        /// Attempt number, starting at 1.
        attempt: u32,
        /// Maximum number of attempts.
        of: u32,
    },
    /// The peer is authenticated; the additional paths are being opened.
    OpeningPaths {
        /// Paths open so far, the first one included.
        open: usize,
        /// Paths wanted.
        of: usize,
    },
}

/// Options of a code-only Tor session.
#[derive(Clone)]
pub struct OnlineOptions {
    /// Metronome gear.
    pub gear: MetronomeGear,
    /// The Tor client of the background noise, to be waited for if it is still
    /// starting (see [`crate::cover::CoverTraffic::provider`]). `None` starts
    /// one for this session only.
    pub shared: Option<SharedTor>,
    /// Whether to run over several paths (see [`phantom_net::multipath`]).
    pub paths: PathPolicy,
}

/// Maximum time the host waits for its descriptor before announcing anyway.
pub const ONLINE_PUBLISH_TIMEOUT: Duration = Duration::from_secs(180);

/// How long Tor may take to start before the person is told that something is
/// in the way.
pub const TOR_START_PATIENCE: Duration = Duration::from_secs(60);

/// Lifetime of a code-only host code without an authenticated peer.
pub const CODE_TTL: Duration = Duration::from_secs(15 * 60);

/// Lookup attempts made by a code-only joiner.
pub const JOIN_ATTEMPTS: u32 = 8;

/// Pause between two lookup attempts of a code-only joiner.
pub const JOIN_RETRY_DELAY: Duration = Duration::from_secs(10);

/// Delay before a lost path is reported: when a conversation ends all the
/// paths close within moments, and that is not worth a warning.
const PATH_REPORT_DELAY: Duration = Duration::from_secs(1);

/// Commands sent from the UI to the session actor.
pub enum SessionCommand {
    /// Send a chat line.
    SendChat {
        /// Returned by [`SessionHandle::send_chat`].
        id: u64,
        /// At most [`MAX_CHAT_BYTES`].
        text: String,
    },
    /// Send a sanitised file.
    SendFile {
        /// Returned by [`SessionHandle::send_file`].
        id: u64,
        /// Base name.
        name: String,
        /// Content class.
        kind: CdrKind,
        /// Sanitised payload.
        payload: Arc<SecretVec>,
    },
    /// Change the metronome gear.
    SetGear(MetronomeGear),
    /// Send the SAS confirmation.
    ConfirmSas {
        /// Covert "I am under duress" flag, encrypted inside the cell.
        duress: bool,
    },
}

/// Session failures. The messages are shown to the person.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// I/O on the stream failed.
    #[error("la connessione si è interrotta")]
    Io(#[from] std::io::Error),
    /// Framing/serialisation failed.
    #[error("dati non validi: forse le due persone usano versioni diverse del programma")]
    Codec,
    /// Handshake failed. Without the right code nobody gets this far: a
    /// different version of the application has other keys for its messages.
    #[error(
        "verifica non superata: le due persone usano versioni diverse del programma, oppure \
         qualcuno si è messo in mezzo"
    )]
    Handshake(#[from] HandshakeError),
    /// Handshake did not complete within [`HANDSHAKE_TIMEOUT`].
    #[error("l'altra parte non ha risposto in tempo")]
    HandshakeTimeout,
    /// Tunnel failed.
    #[error(transparent)]
    Net(#[from] NetError),
    /// A chat line longer than [`MAX_CHAT_BYTES`].
    #[error("il messaggio è troppo lungo")]
    TooLong,
    /// Command queue is full.
    #[error("ci sono già troppi invii in attesa")]
    Backpressure,
    /// More than [`MAX_REJECTED_CONNECTIONS`] attempts failed.
    #[error("troppi tentativi non riusciti")]
    TooManyRejected,
    /// Session is closed.
    #[error("la conversazione è chiusa")]
    Closed,
}

struct SessionChannels {
    commands: mpsc::Receiver<SessionCommand>,
    control: mpsc::Receiver<SessionCommand>,
    panic: mpsc::Receiver<()>,
}

fn session_channels() -> (
    mpsc::Sender<SessionCommand>,
    mpsc::Sender<SessionCommand>,
    mpsc::Sender<()>,
    SessionChannels,
) {
    let (command_tx, commands) = mpsc::channel(64);
    let (control_tx, control) = mpsc::channel(64);
    let (panic_tx, panic) = mpsc::channel(1);
    (
        command_tx,
        control_tx,
        panic_tx,
        SessionChannels {
            commands,
            control,
            panic,
        },
    )
}

struct SessionTasks {
    handles: Vec<JoinHandle<()>>,
}

impl SessionTasks {
    fn abort(&self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

impl Drop for SessionTasks {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Cloneable handle used by the UI to talk to the session actor.
#[derive(Clone)]
pub struct SessionHandle {
    command_tx: mpsc::Sender<SessionCommand>,
    control_tx: mpsc::Sender<SessionCommand>,
    panic_tx: mpsc::Sender<()>,
    next_id: Arc<AtomicU64>,
    tasks: Arc<SessionTasks>,
}

impl SessionHandle {
    /// Opens the practice room of `--demo`.
    ///
    /// The session is a real one: the same handshake, the same SAS gate, the
    /// same isochronous tunnel and the same chat/file flow. Only the peer is
    /// local (`DecoyPeerActor`), so no packet leaves the machine.
    #[must_use]
    pub fn decoy(
        code: RoomCode,
        gear: MetronomeGear,
        event_tx: mpsc::Sender<SessionEvent>,
    ) -> Self {
        let (command_tx, control_tx, panic_tx, channels) = session_channels();
        let handle = tokio::spawn(async move {
            if let Err(error) = decoy_task(code, gear, event_tx.clone(), channels).await {
                let _ = event_tx.send(SessionEvent::Closed(error.to_string())).await;
            }
        });
        Self {
            command_tx,
            control_tx,
            panic_tx,
            next_id: Arc::default(),
            tasks: Arc::new(SessionTasks {
                handles: vec![handle],
            }),
        }
    }

    /// Goes online on Tor with nothing but `code`.
    ///
    /// The code is stretched with Argon2id ([`RoomCode::stretch`]); the
    /// onion-service identity and the tunnel PAKE secret are derived from it,
    /// and the service runs in restricted discovery mode with the derived
    /// client-auth key. Whoever types the same code can compute the address
    /// and reach the service; nobody else can even fetch its descriptor. No IP
    /// address or server is exchanged.
    ///
    /// The code expires after [`CODE_TTL`] without an authenticated peer, and
    /// the service is one-shot: it is stopped and its identity removed from
    /// the RAM keystore as soon as one peer completes the handshake and, if
    /// both sides want several paths, those are open.
    #[must_use]
    pub fn go_online(
        code: RoomCode,
        options: OnlineOptions,
        event_tx: mpsc::Sender<SessionEvent>,
    ) -> Self {
        let (command_tx, control_tx, panic_tx, channels) = session_channels();
        let handle = tokio::spawn(async move {
            if let Err(error) = online_host_task(code, options, event_tx.clone(), channels).await {
                let _ = event_tx.send(SessionEvent::Closed(error.to_string())).await;
            }
        });
        Self {
            command_tx,
            control_tx,
            panic_tx,
            next_id: Arc::default(),
            tasks: Arc::new(SessionTasks {
                handles: vec![handle],
            }),
        }
    }

    /// Connects on Tor to the person who went online with `code`.
    #[must_use]
    pub fn connect_with_code(
        code: RoomCode,
        options: OnlineOptions,
        event_tx: mpsc::Sender<SessionEvent>,
    ) -> Self {
        let (command_tx, control_tx, panic_tx, channels) = session_channels();
        let handle = tokio::spawn(async move {
            if let Err(error) = online_join_task(code, options, event_tx.clone(), channels).await {
                let _ = event_tx.send(SessionEvent::Closed(error.to_string())).await;
            }
        });
        Self {
            command_tx,
            control_tx,
            panic_tx,
            next_id: Arc::default(),
            tasks: Arc::new(SessionTasks {
                handles: vec![handle],
            }),
        }
    }

    /// Sends a chat line and returns its number: what became of it comes later,
    /// with [`SessionEvent::ChatDelivered`] or [`SessionEvent::ChatNotSent`].
    pub fn send_chat(&self, text: impl Into<String>) -> Result<u64, SessionError> {
        let text = text.into();
        if text.len() > MAX_CHAT_BYTES {
            return Err(SessionError::TooLong);
        }
        let id = self.next_id();
        self.try_send_control(SessionCommand::SendChat { id, text })?;
        Ok(id)
    }

    /// Sends a sanitised file and returns its number: what became of it comes
    /// later, with [`SessionEvent::FileDelivered`] or
    /// [`SessionEvent::FileNotDelivered`].
    pub fn send_file(
        &self,
        name: impl Into<String>,
        kind: CdrKind,
        payload: Arc<SecretVec>,
    ) -> Result<u64, SessionError> {
        let id = self.next_id();
        self.try_send(SessionCommand::SendFile {
            id,
            name: name.into(),
            kind,
            payload,
        })?;
        Ok(id)
    }

    /// Numbers grow in the order of sending.
    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Changes the tunnel gear.
    pub fn set_gear(&self, gear: MetronomeGear) -> Result<(), SessionError> {
        self.try_send_control(SessionCommand::SetGear(gear))
    }

    /// Sends the SAS confirmation.
    pub fn confirm_sas(&self) -> Result<(), SessionError> {
        self.try_send_control(SessionCommand::ConfirmSas { duress: false })
    }

    /// Sends a SAS confirmation that covertly tells the peer "I am under
    /// duress".
    ///
    /// On the wire it is the same padded, encrypted 4096-byte cell as a normal
    /// confirmation; locally it has exactly the same effect (the gate opens).
    /// It may also be sent again later in the conversation.
    pub fn confirm_sas_under_duress(&self) -> Result<(), SessionError> {
        self.try_send_control(SessionCommand::ConfirmSas { duress: true })
    }

    /// Queues the idempotent emergency wipe signal.
    pub fn panic(&self) -> Result<(), SessionError> {
        match self.panic_tx.try_send(()) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(())) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(())) => Err(SessionError::Closed),
        }
    }

    /// Aborts every session task.
    pub fn abort(&self) {
        self.tasks.abort();
    }

    fn try_send_control(&self, command: SessionCommand) -> Result<(), SessionError> {
        match self.control_tx.try_send(command) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(SessionError::Backpressure),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(SessionError::Closed),
        }
    }

    fn try_send(&self, command: SessionCommand) -> Result<(), SessionError> {
        match self.command_tx.try_send(command) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(SessionError::Backpressure),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(SessionError::Closed),
        }
    }
}

/// The shared Tor client as soon as it has started, or a new one in RAM.
async fn tor_provider(
    shared: Option<SharedTor>,
    event_tx: &mpsc::Sender<SessionEvent>,
) -> Result<Arc<ArtiTorProvider>, SessionError> {
    if let Some(ready) = shared.as_ref().and_then(|shared| shared.borrow().clone()) {
        return Ok(ready);
    }
    let _ = event_tx
        .send(SessionEvent::Progress(ProgressStep::BootstrappingTor))
        .await;
    let start = async {
        let Some(mut shared) = shared else {
            return Ok(Arc::new(ArtiTorProvider::new().await?));
        };
        let ready = shared.wait_for(Option::is_some).await.ok();
        ready
            .and_then(|ready| ready.clone())
            .ok_or(SessionError::Closed)
    };
    or_say_it_is_slow(start, event_tx).await
}

/// Waits for Tor to start. Where it is blocked Arti goes on trying for hours:
/// after [`TOR_START_PATIENCE`] the person is told, and can decide.
async fn or_say_it_is_slow<T>(
    start: impl Future<Output = T>,
    event_tx: &mpsc::Sender<SessionEvent>,
) -> T {
    let mut start = std::pin::pin!(start);
    if let Ok(started) = tokio::time::timeout(TOR_START_PATIENCE, &mut start).await {
        return started;
    }
    let _ = event_tx
        .send(SessionEvent::Progress(ProgressStep::TorSlow))
        .await;
    start.await
}

/// Stretches the code with Argon2id on a blocking worker.
async fn stretch_code(code: RoomCode) -> Result<StretchedCode, SessionError> {
    tokio::task::spawn_blocking(move || code.stretch())
        .await
        .map_err(|_| SessionError::Closed)
}

/// Reports the words of each checkpoint until the session stops. They take a
/// while to compute: if checkpoints come faster, only the last one counts.
async fn report_turns(
    mut checkpoints: watch::Receiver<RatchetCheckpoint>,
    mut stop: watch::Receiver<()>,
    event_tx: &mpsc::Sender<SessionEvent>,
) {
    loop {
        let checkpoint = *checkpoints.borrow_and_update();
        let words = tokio::task::spawn_blocking(move || checkpoint.words());
        if let Ok(words) = words.await {
            let number = checkpoint.turn();
            let turn = Turn { number, words };
            let _ = event_tx.send(SessionEvent::Turn(turn)).await;
        }
        tokio::select! {
            changed = checkpoints.changed() => if changed.is_err() { return },
            _ = stop.changed() => return,
        }
    }
}

async fn online_host_task(
    code: RoomCode,
    options: OnlineOptions,
    event_tx: mpsc::Sender<SessionEvent>,
    channels: SessionChannels,
) -> Result<(), SessionError> {
    // The code is valid for `CODE_TTL` from the moment it was created,
    // Tor bootstrap and publication included.
    let deadline = tokio::time::Instant::now() + CODE_TTL;
    let stretched = stretch_code(code).await?;
    let provider = tor_provider(options.shared, &event_tx).await?;
    let _ = event_tx
        .send(SessionEvent::Progress(ProgressStep::Publishing))
        .await;
    let k_pake = stretched.pake_secret();
    let mut service =
        provider.launch_onion_service(stretched.onion_seed(), &derive_tor_client_key(&k_pake))?;
    drop(stretched);
    service.wait_for_address().await?;
    let host = OnlineHost {
        k_pake,
        gear: options.gear,
        paths: options.paths,
        deadline,
    };
    host.run(
        service,
        phantom_net::tor_engine::OnionService::is_reachable,
        event_tx,
        channels,
    )
    .await
}

/// A code-only host whose service exists: everything after Tor.
struct OnlineHost {
    k_pake: Key,
    gear: MetronomeGear,
    paths: PathPolicy,
    /// When the code expires.
    deadline: tokio::time::Instant,
}

impl OnlineHost {
    /// Waits for the peer, opens the paths, retires the service and runs the
    /// session.
    async fn run<S: PathAcceptor>(
        self,
        mut service: S,
        reachable: impl Fn(&S) -> bool,
        event_tx: mpsc::Sender<SessionEvent>,
        mut channels: SessionChannels,
    ) -> Result<(), SessionError> {
        let Some((stream, secrets)) = self.welcome(&mut service, reachable, &event_tx).await?
        else {
            let _ = event_tx.send(SessionEvent::CodeExpired).await;
            return Ok(());
        };
        // The key of the code has done its job.
        drop(self.k_pake);
        let link = open_link(
            stream,
            &secrets,
            self.paths,
            PathSource::Accept(&mut service),
            &event_tx,
        )
        .await;
        // One-shot: once a peer is authenticated nobody else may even find the
        // service. This stops it and wipes its identity before the
        // conversation starts (or if it cannot start).
        drop(service);
        let _ = event_tx.send(SessionEvent::ServiceRetired).await;
        run_authenticated(
            link?,
            secrets,
            self.gear,
            TunnelRole::Initiator,
            &event_tx,
            &mut channels,
        )
        .await
    }

    /// Accepts until one peer completes the authenticated handshake, the code
    /// expires (`None`) or too many unauthenticated attempts were rejected.
    ///
    /// Whoever already has the code may arrive before Tor reports the
    /// service as published: connections are accepted from the first moment.
    async fn welcome<S: PathAcceptor>(
        &self,
        service: &mut S,
        reachable: impl Fn(&S) -> bool,
        event_tx: &mpsc::Sender<SessionEvent>,
    ) -> Result<Option<(BoxedPath, HandshakeSecrets)>, SessionError> {
        let published_by = tokio::time::Instant::now() + ONLINE_PUBLISH_TIMEOUT;
        let mut poll = tokio::time::interval(Duration::from_millis(500));
        let mut announced = false;
        let mut rejected = 0u32;
        loop {
            let next = tokio::select! {
                () = tokio::time::sleep_until(self.deadline) => return Ok(None),
                now = poll.tick(), if !announced => {
                    let late = now >= published_by;
                    if late {
                        let _ = event_tx
                            .send(SessionEvent::Progress(ProgressStep::PublishingSlow))
                            .await;
                    }
                    if late || reachable(service) {
                        announced = true;
                        let _ = event_tx.send(SessionEvent::Online).await;
                    }
                    continue;
                }
                next = service.accept_path() => next,
            };
            let Some(mut stream) = next else {
                return Err(SessionError::Closed);
            };
            let _ = event_tx.send(SessionEvent::PeerConnected).await;
            match authenticate(&mut stream, &self.k_pake, TunnelRole::Initiator).await {
                Ok(secrets) => return Ok(Some((stream, secrets))),
                Err(
                    error @ (SessionError::Handshake(_)
                    | SessionError::HandshakeTimeout
                    | SessionError::Codec
                    | SessionError::Io(_)),
                ) => {
                    rejected = rejected.saturating_add(1);
                    let _ = event_tx
                        .send(SessionEvent::PeerRejected(error.to_string()))
                        .await;
                    if rejected >= MAX_REJECTED_CONNECTIONS {
                        return Err(SessionError::TooManyRejected);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Where the additional paths of a session come from.
enum PathSource<'a> {
    /// The host's onion service.
    Accept(&'a mut dyn PathAcceptor),
    /// The joiner's connections to it.
    Dial(&'a dyn PathDialer),
}

/// What the encrypted tunnel runs on.
struct Link {
    stream: BoxedPath,
    /// Present when the session runs over several paths.
    paths: Option<watch::Receiver<PathStatus>>,
}

impl Link {
    fn single(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
        Self {
            stream: Box::new(stream),
            paths: None,
        }
    }
}

/// Agrees with the authenticated peer on the number of paths and opens them.
///
/// Runs before the tunnel starts, so not a single cell of the conversation
/// ever travels whole over one path. The paths are bound to `secrets`: the
/// verification words, compared later, vouch for them too.
async fn open_link(
    mut first: BoxedPath,
    secrets: &HandshakeSecrets,
    policy: PathPolicy,
    source: PathSource<'_>,
    event_tx: &mpsc::Sender<SessionEvent>,
) -> Result<Link, SessionError> {
    let side = match source {
        PathSource::Accept(_) => Side::Initiator,
        PathSource::Dial(_) => Side::Responder,
    };
    let keys = LinkKeys::new(&secrets.root_key, side);
    let agreement = negotiate(&mut first, &keys, policy).await?;
    if !agreement.multipath {
        if policy == PathPolicy::Request {
            let _ = event_tx.send(SessionEvent::PathsDeclined).await;
        }
        return Ok(Link::single(first));
    }
    let progress = |open| {
        // Best effort: the interface may be busy, the opening must not wait.
        let _ = event_tx.try_send(SessionEvent::Progress(ProgressStep::OpeningPaths {
            open,
            of: PATHS,
        }));
    };
    let paths = match source {
        PathSource::Accept(acceptor) => {
            open_as_host(first, &keys, &agreement, acceptor, OPEN_TIMEOUT, progress).await?
        }
        PathSource::Dial(dialer) => {
            open_as_joiner(first, &keys, &agreement, dialer, OPEN_TIMEOUT, progress).await?
        }
    };
    let (stream, status) = MultipathTunnel::spawn(paths);
    Ok(Link {
        stream: Box::new(stream),
        paths: Some(status),
    })
}

/// Reports lost paths until the session stops.
async fn report_paths(
    mut paths: watch::Receiver<PathStatus>,
    mut shown: PathStatus,
    mut stop: watch::Receiver<()>,
    event_tx: &mpsc::Sender<SessionEvent>,
) {
    loop {
        tokio::select! {
            changed = paths.changed() => if changed.is_err() { return },
            _ = stop.changed() => return,
        }
        // Altered data is reported at once, a loss only if the conversation
        // outlives it.
        if paths.borrow().altered == shown.altered {
            tokio::select! {
                () = tokio::time::sleep(PATH_REPORT_DELAY) => {}
                _ = stop.changed() => return,
            }
        }
        let now = *paths.borrow_and_update();
        let survives = now.live() >= PATH_THRESHOLD || now.altered != shown.altered;
        if now != shown && survives {
            shown = now;
            let _ = event_tx.send(SessionEvent::Paths(now)).await;
        }
    }
}

async fn online_join_task(
    code: RoomCode,
    options: OnlineOptions,
    event_tx: mpsc::Sender<SessionEvent>,
    channels: SessionChannels,
) -> Result<(), SessionError> {
    let stretched = stretch_code(code).await?;
    let provider = tor_provider(options.shared, &event_tx).await?;
    let k_pake = stretched.pake_secret();
    let onion = onion_address_from_seed(stretched.onion_seed());
    drop(stretched);
    let host = provider.visit(&onion, &derive_tor_client_key(&k_pake))?;

    // The host may still be publishing its descriptor: retry for a while.
    let mut attempt = 1u32;
    let stream = loop {
        let _ = event_tx
            .send(SessionEvent::Progress(ProgressStep::LookingForPeer {
                attempt,
                of: JOIN_ATTEMPTS,
            }))
            .await;
        match host.connect().await {
            Ok(stream) => break stream,
            Err(error) if attempt >= JOIN_ATTEMPTS => return Err(error.into()),
            Err(_) => {
                attempt += 1;
                tokio::time::sleep(JOIN_RETRY_DELAY).await;
            }
        }
    };
    let _ = event_tx.send(SessionEvent::PeerConnected).await;
    join_over(
        stream,
        host,
        k_pake,
        options.gear,
        options.paths,
        event_tx,
        channels,
    )
    .await
}

/// A code-only joiner that reached the host: everything after Tor. `host` is
/// the way to it.
async fn join_over(
    mut stream: BoxedPath,
    host: impl PathDialer,
    k_pake: Key,
    gear: MetronomeGear,
    paths: PathPolicy,
    event_tx: mpsc::Sender<SessionEvent>,
    mut channels: SessionChannels,
) -> Result<(), SessionError> {
    let secrets = authenticate(&mut stream, &k_pake, TunnelRole::Responder).await?;
    // The key of the code has done its job.
    drop(k_pake);
    let link = open_link(stream, &secrets, paths, PathSource::Dial(&host), &event_tx).await;
    // Nobody will look for the service again: this forgets how to.
    drop(host);
    run_authenticated(
        link?,
        secrets,
        gear,
        TunnelRole::Responder,
        &event_tx,
        &mut channels,
    )
    .await
}

/// Runs a full session against a local decoy peer over an in-memory duplex.
async fn decoy_task(
    code: RoomCode,
    gear: MetronomeGear,
    event_tx: mpsc::Sender<SessionEvent>,
    mut channels: SessionChannels,
) -> Result<(), SessionError> {
    let (mut local, mut peer) = tokio::io::duplex(256 * 1024);
    let k_pake = code.pake_secret();
    drop(code);

    // The peer inside the process answers the same handshake a real one would.
    // Its tasks stop when the handle is dropped (see `DecoyTasks::drop`).
    let peer_k_pake = k_pake.clone();
    let peer_task = tokio::spawn(async move {
        let secrets = handshake_responder(&mut peer, &peer_k_pake).await.ok()?;
        // Keep the handle alive for the whole session: aborting the task drops
        // it, and `DecoyTasks::drop` stops the decoy tunnel and actor.
        let _decoy = DecoyPeerActor::spawn(peer, &secrets.root_key, gear);
        drop((secrets, peer_k_pake));
        std::future::pending::<()>().await;
        Some(())
    });

    let role = TunnelRole::Initiator;
    let result = async {
        let secrets = authenticate(&mut local, &k_pake, role).await?;
        drop(k_pake);
        let link = Link::single(local);
        run_authenticated(link, secrets, gear, role, &event_tx, &mut channels).await
    }
    .await;
    peer_task.abort();
    result
}

/// Runs the bounded hybrid handshake on `stream`.
///
/// Bounded so a silent or malicious peer cannot hold the session slot open
/// indefinitely.
async fn authenticate<S>(
    stream: &mut S,
    k_pake: &[u8; 32],
    role: TunnelRole,
) -> Result<HandshakeSecrets, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        match role {
            TunnelRole::Initiator => handshake_initiator(stream, k_pake).await,
            TunnelRole::Responder => handshake_responder(stream, k_pake).await,
        }
    })
    .await
    .map_err(|_| SessionError::HandshakeTimeout)?
}

/// Runs the SAS gate, tunnel and dispatcher after a successful handshake.
async fn run_authenticated(
    link: Link,
    secrets: HandshakeSecrets,
    gear: MetronomeGear,
    role: TunnelRole,
    event_tx: &mpsc::Sender<SessionEvent>,
    channels: &mut SessionChannels,
) -> Result<(), SessionError> {
    let (connection, tunnel_tasks) = IsochronousTunnel::spawn(
        link.stream,
        &secrets.root_key,
        role,
        TunnelConfig {
            gear,
            frame_observer: None,
        },
    );
    let (sender, receiver) = connection.split();
    let checkpoints = receiver.checkpoints();
    let mut silence = receiver.silence();
    let paths = link.paths.map(|paths| {
        let now = *paths.borrow();
        (paths, now)
    });
    if let Some((_, now)) = &paths {
        let _ = event_tx.send(SessionEvent::Paths(*now)).await;
    }
    let gate = SasGate::with_ledger(&secrets.root_key, role);
    let _ = event_tx.send(SessionEvent::Sas(secrets.sas)).await;
    // This key opens the first minute of the conversation: from here on each
    // part keeps only what it still needs.
    drop(secrets.root_key);
    let control_gate = gate.clone();
    let file_gate = gate.clone();
    let file_sender = sender.clone();
    let receipt_sender = sender.clone();
    // Files take minutes: their cells go to a task of their own, so that what
    // is written meanwhile is shown, and confirmed, when it arrives.
    let (file_cells, file_receiver) = receiver.branch();
    let (inbox, mut shown) = Inbox::new();
    let panic_sender = sender.clone();
    let control_sender = sender.clone();
    let (stop_tx, stop_rx) = watch::channel(());
    let mut panic_stop = stop_rx.clone();
    let turns_stop = stop_rx.clone();
    let paths_stop = stop_rx.clone();
    let mut silence_stop = stop_rx.clone();
    let mut receipt_stop = stop_rx.clone();
    let mut control_stop = stop_rx;
    tokio::join!(
        async {
            tokio::select! {
                () = conversation(sender, receiver, event_tx, gate, inbox, file_cells) => {}
                () = files(
                    file_sender,
                    file_receiver,
                    event_tx,
                    &mut channels.commands,
                    file_gate,
                ) => {}
            }
            let _ = stop_tx.send(());
        },
        async {
            loop {
                tokio::select! {
                    signal = channels.panic.recv() => {
                        if signal.is_none() {
                            break;
                        }
                        if let Ok(cell) = RatchetCell::new(CELL_PANIC_WIPE, 0, Vec::new()) {
                            let _ = panic_sender.send_urgent(cell).await;
                        }
                    }
                    _ = panic_stop.changed() => break,
                }
            }
        },
        async {
            loop {
                tokio::select! {
                    command = channels.control.recv() => {
                        let Some(command) = command else { break };
                        handle_control_command(
                            command,
                            &control_sender,
                            &control_gate,
                            event_tx,
                        )
                        .await;
                    }
                    _ = control_stop.changed() => break,
                }
            }
        },
        report_turns(checkpoints, turns_stop, event_tx),
        async {
            if let Some((paths, now)) = paths {
                report_paths(paths, now, paths_stop, event_tx).await;
            }
        },
        async {
            loop {
                tokio::select! {
                    changed = silence.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        let now = *silence.borrow_and_update();
                        let _ = event_tx.send(SessionEvent::Silence(now)).await;
                    }
                    _ = silence_stop.changed() => break,
                }
            }
        },
        async {
            loop {
                tokio::select! {
                    changed = shown.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        // Only the latest number: it covers the previous ones.
                        let receipt = encode_receipt(*shown.borrow_and_update());
                        let Ok(cell) = RatchetCell::new(CELL_CHAT_RECEIPT, 0, receipt) else {
                            break;
                        };
                        if receipt_sender.send(cell).await.is_err() {
                            break;
                        }
                    }
                    _ = receipt_stop.changed() => break,
                }
            }
        }
    );
    tunnel_tasks.abort();
    Ok(())
}

async fn handshake_initiator<S>(
    stream: &mut S,
    k_pake: &[u8; 32],
) -> Result<HandshakeSecrets, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (state, init) = handshake_initiator_start(k_pake);
    let bytes = postcard::to_allocvec(&init).map_err(|_| SessionError::Codec)?;
    write_frame(stream, &bytes).await?;
    let resp_bytes = read_frame(stream).await?;
    let resp: HandshakeResp = postcard::from_bytes(&resp_bytes).map_err(|_| SessionError::Codec)?;
    let (secrets, reveal) = handshake_initiator_finish(state, &resp)?;
    let bytes = postcard::to_allocvec(&reveal).map_err(|_| SessionError::Codec)?;
    write_frame(stream, &bytes).await?;
    Ok(secrets)
}

async fn handshake_responder<S>(
    stream: &mut S,
    k_pake: &[u8; 32],
) -> Result<HandshakeSecrets, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let init_bytes = read_frame(stream).await?;
    let init: HandshakeInit = postcard::from_bytes(&init_bytes).map_err(|_| SessionError::Codec)?;
    let (state, resp) = handshake_responder_respond(k_pake, &init)?;
    let bytes = postcard::to_allocvec(&resp).map_err(|_| SessionError::Codec)?;
    write_frame(stream, &bytes).await?;
    let reveal_bytes = read_frame(stream).await?;
    let reveal: HandshakeReveal =
        postcard::from_bytes(&reveal_bytes).map_err(|_| SessionError::Codec)?;
    Ok(handshake_responder_finish(state, &reveal)?)
}

async fn write_frame<W>(writer: &mut W, bytes: &[u8]) -> Result<(), SessionError>
where
    W: AsyncWrite + Unpin,
{
    let length = u32::try_from(bytes.len()).map_err(|_| SessionError::Codec)?;
    writer.write_all(&length.to_le_bytes()).await?;
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_frame<R>(reader: &mut R) -> Result<Vec<u8>, SessionError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let length = u32::from_le_bytes(header) as usize;
    if length == 0 || length > MAX_HANDSHAKE_FRAME {
        return Err(SessionError::Codec);
    }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

/// Protocol-level SAS gate.
///
/// Peer chat and files are withheld until *both* sides have confirmed the
/// human-verified SAS. Panic cells are always honoured.
#[derive(Clone, Default)]
struct SasGate {
    local: Arc<AtomicBool>,
    peer: Arc<AtomicBool>,
    files_accepted: u32,
    ledger: Option<Arc<std::sync::Mutex<Ledger>>>,
    outbox: Arc<std::sync::Mutex<Outbox>>,
}

/// Conversation transcript plus the direction of locally sent items.
struct Ledger {
    transcript: Transcript,
    outgoing: Direction,
}

impl SasGate {
    fn with_ledger(root_key: &[u8; 32], role: TunnelRole) -> Self {
        let outgoing = match role {
            TunnelRole::Initiator => Direction::InitiatorToResponder,
            TunnelRole::Responder => Direction::ResponderToInitiator,
        };
        Self {
            ledger: Some(Arc::new(std::sync::Mutex::new(Ledger {
                transcript: Transcript::new(root_key),
                outgoing,
            }))),
            ..Self::default()
        }
    }

    /// Records an item and returns the new fingerprint.
    fn record(&self, sent: bool, item: TranscriptItem<'_>) -> Option<TranscriptFingerprint> {
        let ledger = self.ledger.as_ref()?;
        let mut ledger = ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let direction = match (sent, ledger.outgoing) {
            (true, outgoing) => outgoing,
            (false, Direction::InitiatorToResponder) => Direction::ResponderToInitiator,
            (false, Direction::ResponderToInitiator) => Direction::InitiatorToResponder,
        };
        ledger.transcript.append(direction, item);
        Some(ledger.transcript.fingerprint())
    }

    /// Chat lines sent and not yet confirmed.
    fn outbox(&self) -> std::sync::MutexGuard<'_, Outbox> {
        self.outbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn open(&self) -> bool {
        self.local.load(Ordering::Acquire) && self.peer.load(Ordering::Acquire)
    }

    fn confirm_local(&self) {
        self.local.store(true, Ordering::Release);
    }

    fn confirm_peer(&self) {
        self.peer.store(true, Ordering::Release);
    }
}

/// Reads the tunnel until it closes. Everything is handled as soon as it
/// arrives, except the cells of files, which go to [`files`].
async fn conversation(
    sender: TunnelSender,
    mut receiver: TunnelReceiver,
    event_tx: &mpsc::Sender<SessionEvent>,
    gate: SasGate,
    mut inbox: Inbox,
    file_cells: mpsc::Sender<RatchetCell>,
) {
    while let Ok(cell) = receiver.recv().await {
        match cell.cell_type {
            CELL_FILE_OFFER if sender.role().is_peer_transfer(cell.stream_id) && !gate.open() => {
                // Never run CDR or touch the vault before the SAS gate opens.
                let _ = FileTransfer::reject(&sender, cell.stream_id).await;
            }
            CELL_FILE_OFFER | CELL_FILE_ACCEPT | CELL_FILE_REJECT | CELL_FILE_CHUNK
            | CELL_FILE_COMPLETE => {
                let _ = file_cells.send(cell).await;
            }
            _ => handle_message(&cell, event_tx, &gate, &mut inbox).await,
        }
    }
    let reason = match receiver.end() {
        TunnelEnd::Closed => NetError::Closed.to_string(),
        TunnelEnd::Forged => {
            "sono arrivati troppi dati falsi: qualcuno ha disturbato la connessione".to_owned()
        }
        TunnelEnd::KeysExpired => {
            "l'altra parte non ha risposto al rinnovo delle chiavi".to_owned()
        }
    };
    let _ = event_tx.send(SessionEvent::Closed(reason)).await;
}

/// A cell that is not part of a file.
async fn handle_message(
    cell: &RatchetCell,
    event_tx: &mpsc::Sender<SessionEvent>,
    gate: &SasGate,
    inbox: &mut Inbox,
) {
    match cell.cell_type {
        CELL_CHAT_MSG => {
            if !gate.open() {
                return;
            }
            // Fingerprint the exact wire bytes, before display sanitisation,
            // so both peers hash the same thing.
            let fingerprint = gate.record(false, TranscriptItem::Chat(&cell.payload));
            let text = sanitize_chat_text(&cell.payload);
            let was_complete = inbox.is_complete();
            let shown = inbox.received(cell.stream_id);
            if was_complete && !inbox.is_complete() {
                let _ = event_tx
                    .send(SessionEvent::SecurityAlert(
                        "manca un messaggio dell'altra persona. Confrontate l'impronta della \
                         conversazione (/impronta)"
                            .to_owned(),
                    ))
                    .await;
            }
            let _ = event_tx.send(SessionEvent::Chat { text, shown }).await;
            if let Some(fingerprint) = fingerprint {
                let _ = event_tx.send(SessionEvent::Transcript(fingerprint)).await;
            }
        }
        CELL_CHAT_RECEIPT => {
            let confirmed =
                decode_receipt(&cell.payload).and_then(|shown| gate.outbox().confirm(shown));
            if let Some(last) = confirmed {
                let _ = event_tx.send(SessionEvent::ChatDelivered(last)).await;
            }
        }
        CELL_SAS_CONFIRM => {
            // Anything else is a normal confirmation.
            if cell.payload.first() == Some(&SAS_CONFIRM_DURESS) {
                let _ = event_tx.send(SessionEvent::PeerDuress).await;
            }
            gate.confirm_peer();
            let _ = event_tx.send(SessionEvent::PeerSasConfirmed).await;
        }
        CELL_PANIC_WIPE => {
            let _ = event_tx.send(SessionEvent::PeerPanic).await;
        }
        _ => {}
    }
}

/// Sends and receives files, one at a time, until the interface goes away.
async fn files(
    sender: TunnelSender,
    mut receiver: TunnelReceiver,
    event_tx: &mpsc::Sender<SessionEvent>,
    commands: &mut mpsc::Receiver<SessionCommand>,
    mut gate: SasGate,
) {
    let mut deferred = VecDeque::new();
    loop {
        tokio::select! {
            incoming = receiver.recv() => {
                let Ok(cell) = incoming else { return };
                deferred.push_back(cell);
            }
            command = commands.recv() => {
                let Some(command) = command else { return };
                handle_file_command(
                    command,
                    &sender,
                    &mut receiver,
                    event_tx,
                    &mut deferred,
                    &mut gate,
                )
                .await;
            }
        }
        while let Some(cell) = deferred.pop_front() {
            handle_file_offer(
                cell,
                &sender,
                &mut receiver,
                event_tx,
                &mut deferred,
                &mut gate,
            )
            .await;
        }
    }
}

/// Receives the offered file. Outside a transfer any other cell means nothing.
async fn handle_file_offer(
    cell: RatchetCell,
    sender: &TunnelSender,
    receiver: &mut TunnelReceiver,
    event_tx: &mpsc::Sender<SessionEvent>,
    deferred: &mut VecDeque<RatchetCell>,
    gate: &mut SasGate,
) {
    let transfer = cell.stream_id;
    if cell.cell_type != CELL_FILE_OFFER || !sender.role().is_peer_transfer(transfer) {
        return;
    }
    if gate.files_accepted >= MAX_FILES_PER_SESSION {
        let _ = FileTransfer::reject(sender, transfer).await;
        let _ = event_tx
            .send(SessionEvent::Notice(format!(
                "File rifiutato: in una conversazione se ne possono ricevere al massimo \
                 {MAX_FILES_PER_SESSION}."
            )))
            .await;
        return;
    }
    // Charge the offer before running CDR so malformed/bomb files
    // cannot bypass the budget.
    gate.files_accepted = gate.files_accepted.saturating_add(1);
    let received = FileTransfer::receive_with(
        sender,
        receiver,
        Some(cell),
        |size| size <= MAX_FILE_BYTES,
        |incoming| {
            // One step less is not seen, and the file must not wait.
            let _ = event_tx.try_send(SessionEvent::FileIncoming(incoming.clone()));
        },
        deferred,
    )
    .await;
    let (meta, payload) = match received {
        Ok(received) => received,
        Err(NetError::Closed) => return,
        Err(error) => {
            let _ = event_tx.send(SessionEvent::FileNotReceived(error)).await;
            return;
        }
    };
    let (persisted_tx, persisted_rx) = oneshot::channel();
    let event = SessionEvent::File {
        name: meta.name,
        kind: meta.kind,
        width: meta.width,
        height: meta.height,
        payload: Arc::new(payload),
        persisted: persisted_tx,
    };
    if event_tx.send(event).await.is_err() {
        return;
    }
    if !was_kept(persisted_rx).await {
        let _ = FileTransfer::reject(sender, transfer).await;
        return;
    }
    if let Some(fingerprint) = gate.record(false, TranscriptItem::File(meta.hash)) {
        let _ = event_tx.send(SessionEvent::Transcript(fingerprint)).await;
    }
    // It fails only if the connection has closed: that is told to the person.
    let _ = FileTransfer::acknowledge(sender, transfer).await;
}

/// Whether the interface kept the file. After the answer it can no longer say
/// that it did: both people must have the same idea of what arrived.
async fn was_kept(mut persisted: oneshot::Receiver<()>) -> bool {
    match tokio::time::timeout(FILE_PERSIST_TIMEOUT, &mut persisted).await {
        Ok(answer) => answer.is_ok(),
        Err(_) => {
            persisted.close();
            persisted.try_recv().is_ok()
        }
    }
}

async fn handle_control_command(
    command: SessionCommand,
    sender: &TunnelSender,
    gate: &SasGate,
    event_tx: &mpsc::Sender<SessionEvent>,
) {
    match command {
        SessionCommand::SendChat { id, text } => {
            let bytes = Zeroizing::new(text.into_bytes());
            let cell = RatchetCell::new(CELL_CHAT_MSG, 0, bytes.to_vec());
            let (true, Ok(mut cell)) = (gate.open(), cell) else {
                let _ = event_tx.send(SessionEvent::ChatNotSent(id)).await;
                return;
            };
            // Before the message leaves: the answer must find it.
            cell.stream_id = gate.outbox().sent(id);
            if sender.send(cell).await.is_err() {
                let reason = NetError::Closed.to_string();
                let _ = event_tx.send(SessionEvent::Closed(reason)).await;
            } else if let Some(fingerprint) = gate.record(true, TranscriptItem::Chat(&bytes)) {
                let _ = event_tx.send(SessionEvent::Transcript(fingerprint)).await;
            }
        }
        SessionCommand::SetGear(gear) => {
            let _ = sender.set_gear(gear).await;
        }
        SessionCommand::ConfirmSas { duress } => {
            let flag = if duress {
                SAS_CONFIRM_DURESS
            } else {
                SAS_CONFIRM_NORMAL
            };
            if let Ok(cell) = RatchetCell::new(CELL_SAS_CONFIRM, 0, vec![flag]) {
                if sender.send(cell).await.is_ok() {
                    gate.confirm_local();
                }
            }
        }
        // Files have a queue of their own.
        SessionCommand::SendFile { id, .. } => {
            let reason = FileFailure::Busy;
            let _ = event_tx
                .send(SessionEvent::FileNotDelivered { id, reason })
                .await;
        }
    }
}

async fn handle_file_command(
    command: SessionCommand,
    sender: &TunnelSender,
    receiver: &mut TunnelReceiver,
    event_tx: &mpsc::Sender<SessionEvent>,
    deferred: &mut VecDeque<RatchetCell>,
    gate: &mut SasGate,
) {
    let SessionCommand::SendFile {
        id,
        name,
        kind,
        payload,
    } = command
    else {
        return;
    };
    if !gate.open() {
        let reason = FileFailure::NotVerified;
        let _ = event_tx
            .send(SessionEvent::FileNotDelivered { id, reason })
            .await;
        return;
    }
    match FileTransfer::send_with(sender, receiver, &name, kind, payload.as_slice(), deferred).await
    {
        Ok(hash) => {
            let _ = event_tx.send(SessionEvent::FileDelivered(id)).await;
            if let Some(fingerprint) = gate.record(true, TranscriptItem::File(hash)) {
                let _ = event_tx.send(SessionEvent::Transcript(fingerprint)).await;
            }
        }
        Err(NetError::Closed) => {}
        Err(error) => {
            let reason = FileFailure::from(error);
            let _ = event_tx
                .send(SessionEvent::FileNotDelivered { id, reason })
                .await;
        }
    }
}

/// Maximum length of a chat line, in bytes: what fits in one cell. An accented
/// letter takes two of them, an emoji four or more.
pub const MAX_CHAT_BYTES: usize = CELL_DATA_LEN;

/// Maximum number of characters retained from one peer chat cell.
pub const MAX_CHAT_CHARS: usize = 4096;

/// What to show of a message of the other person: one line, without commands
/// for the terminal and without characters that hide or move the others.
pub fn sanitize_chat_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    // Never longer than the original: nothing is left behind by growing.
    let mut out = String::with_capacity(text.len());
    let shown = phantom_text::visible(&text).take(MAX_CHAT_CHARS);
    out.extend(shown.map(|character| match character {
        // This application never sends them.
        '\n' | '\r' | '\t' => ' ',
        character => character,
    }));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Tor client of the noise may still be starting: another one would
    /// give the conversation away.
    #[tokio::test(start_paused = true)]
    async fn a_session_waits_for_the_tor_client_of_the_noise() {
        let (event_tx, mut events) = mpsc::channel(8);
        let (noise, shared) = tokio::sync::watch::channel(None);
        let mut session = std::pin::pin!(tor_provider(Some(shared), &event_tx));
        let hour = Duration::from_secs(3600);
        assert!(tokio::time::timeout(hour, &mut session).await.is_err());
        for step in [ProgressStep::BootstrappingTor, ProgressStep::TorSlow] {
            let told = events.try_recv().expect("told");
            assert!(matches!(told, SessionEvent::Progress(now) if now == step));
        }
        drop(noise);
        assert!(matches!(session.await, Err(SessionError::Closed)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_start_of_tor_is_told() {
        let (event_tx, mut events) = mpsc::channel(4);
        for (wait, told) in [
            (TOR_START_PATIENCE / 2, false),
            (TOR_START_PATIENCE * 2, true),
        ] {
            or_say_it_is_slow(tokio::time::sleep(wait), &event_tx).await;
            let slow = matches!(
                events.try_recv(),
                Ok(SessionEvent::Progress(ProgressStep::TorSlow))
            );
            assert_eq!(slow, told, "{wait:?}");
            assert!(events.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn chat_control_is_processed_while_a_file_waits_for_acceptance() {
        let (local, remote) = tokio::io::duplex(1 << 20);
        let root = [61u8; 32];
        let (local_connection, local_tasks) = IsochronousTunnel::spawn(
            local,
            &root,
            TunnelRole::Initiator,
            TunnelConfig {
                gear: MetronomeGear::Burst,
                frame_observer: None,
            },
        );
        let (remote_connection, remote_tasks) = IsochronousTunnel::spawn(
            remote,
            &root,
            TunnelRole::Responder,
            TunnelConfig {
                gear: MetronomeGear::Burst,
                frame_observer: None,
            },
        );
        let (sender, mut receiver) = local_connection.split();
        let (_remote_sender, mut remote_receiver) = remote_connection.split();
        let mut file_gate = SasGate::default();
        file_gate.confirm_local();
        file_gate.confirm_peer();
        let control_gate = file_gate.clone();
        let (event_tx, _event_rx) = mpsc::channel(8);
        let control_event_tx = event_tx.clone();
        let mut deferred = VecDeque::new();
        let file_sender = sender.clone();
        let file_task = tokio::spawn(async move {
            handle_file_command(
                SessionCommand::SendFile {
                    id: 0,
                    name: "note.txt".to_owned(),
                    kind: CdrKind::Text,
                    payload: Arc::new(SecretVec::from_slice(b"file").expect("secret")),
                },
                &file_sender,
                &mut receiver,
                &event_tx,
                &mut deferred,
                &mut file_gate,
            )
            .await;
        });
        let offer = tokio::time::timeout(Duration::from_secs(2), remote_receiver.recv())
            .await
            .expect("offer timeout")
            .expect("offer");
        assert_eq!(offer.cell_type, CELL_FILE_OFFER);

        handle_control_command(
            SessionCommand::SendChat {
                id: 1,
                text: "during transfer".to_owned(),
            },
            &sender,
            &control_gate,
            &control_event_tx,
        )
        .await;
        let chat = tokio::time::timeout(Duration::from_secs(2), remote_receiver.recv())
            .await
            .expect("chat timeout")
            .expect("chat");
        assert_eq!(chat.cell_type, CELL_CHAT_MSG);
        assert_eq!(chat.payload, b"during transfer");
        file_task.abort();
        local_tasks.abort();
        remote_tasks.abort();
    }

    #[test]
    fn panic_signals_are_bounded_and_coalesced() {
        let (_command_tx, _control_tx, panic_tx, mut channels) = session_channels();
        panic_tx.try_send(()).expect("first panic");
        assert!(matches!(
            panic_tx.try_send(()),
            Err(mpsc::error::TrySendError::Full(()))
        ));
        assert_eq!(channels.panic.try_recv(), Ok(()));
        assert!(matches!(
            channels.panic.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn chat_sanitizer_strips_ansi_and_bidi() {
        let input = "hello \x1b]0;title\x07world \x1b[31mred\x1b[0m \u{202E}trojan\u{200B}";
        let output = sanitize_chat_text(input.as_bytes());
        assert_eq!(output, "hello world red trojan");
    }

    #[test]
    fn a_message_is_one_line() {
        let input = "perché no?\nline two\ttabbed\r\n";
        let output = sanitize_chat_text(input.as_bytes());
        assert_eq!(output, "perché no? line two tabbed  ");
    }

    /// The decoy room must be a real session: same handshake, same SAS gate,
    /// same chat path. Otherwise the deniability claim is empty.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn decoy_room_runs_a_real_session() {
        let code = RoomCode::generate();
        let (event_tx, mut event_rx) = mpsc::channel(256);
        let handle = SessionHandle::decoy(code, MetronomeGear::Burst, event_tx);

        let sas = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match event_rx.recv().await {
                    Some(SessionEvent::Sas(sas)) => return sas,
                    Some(SessionEvent::Closed(reason)) => panic!("decoy closed: {reason}"),
                    Some(_) => continue,
                    None => panic!("decoy channel closed"),
                }
            }
        })
        .await
        .expect("decoy handshake must complete");

        // The peer SAS is withheld until both sides confirm.
        handle.confirm_sas().expect("confirm");

        let mut saw_chat = false;
        let mut saw_peer_sas = false;
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(event) = event_rx.recv().await {
                match event {
                    SessionEvent::Sas(other) => assert!(sas.ct_eq(&other)),
                    SessionEvent::PeerSasConfirmed => saw_peer_sas = true,
                    SessionEvent::Chat { .. } => {
                        saw_chat = true;
                        break;
                    }
                    SessionEvent::Closed(reason) => panic!("decoy closed: {reason}"),
                    _ => {}
                }
            }
        })
        .await
        .expect("decoy chat must arrive after the SAS gate opens");

        assert!(saw_peer_sas, "decoy peer must confirm the SAS");
        assert!(saw_chat, "decoy peer must send plausible chat");
        handle.abort();
    }

    #[test]
    fn chat_sanitizer_caps_length() {
        let input = "a".repeat(MAX_CHAT_CHARS + 100);
        assert_eq!(
            sanitize_chat_text(input.as_bytes()).chars().count(),
            MAX_CHAT_CHARS
        );
    }
}

#[cfg(test)]
#[path = "session_paths_tests.rs"]
mod paths_tests;

#[cfg(test)]
#[path = "session_talk_tests.rs"]
mod talk_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "session_memory_tests.rs"]
mod memory_tests;
