//! Local peer session orchestration.
//!
//! Phase A runs the real PQ handshake, SAS derivation and isochronous tunnel
//! over a plain TCP loopback connection. The same session actor is reused by
//! the Tor transport in Phase B; only the stream constructor changes.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;

use phantom_crypto::handshake::{
    handshake_initiator_finish, handshake_initiator_start, handshake_responder_respond,
    HandshakeError, HandshakeInit, HandshakeResp, HandshakeSecrets, SasCode,
};
use phantom_crypto::pq_ratchet::{
    RatchetCell, CELL_CHAT_MSG, CELL_FILE_OFFER, CELL_PANIC_WIPE, CELL_SAS_CONFIRM,
};
use phantom_crypto::RoomCode;
use phantom_mem::SecretVec;
use phantom_net::{
    FileTransfer, IsochronousTunnel, MetronomeGear, NetError, TunnelConfig, TunnelReceiver,
    TunnelRole, TunnelSender, MAX_FILE_BYTES,
};
use phantom_wasm_cdr::CdrKind;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Maximum accepted handshake frame (init is ~1.3 KiB).
pub const MAX_HANDSHAKE_FRAME: usize = 8 * 1024;

/// Session-side events delivered to the UI.
#[derive(Clone)]
pub enum SessionEvent {
    /// Host bound its listener.
    Listening(SocketAddr),
    /// TCP connection established.
    Connected(SocketAddr),
    /// Handshake finished and the SAS is ready.
    Sas(SasCode),
    /// Remote chat line.
    Chat(String),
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
    },
    /// Remote peer confirmed the SAS.
    PeerSasConfirmed,
    /// Remote peer requested an emergency wipe.
    PeerPanic,
    /// Non-fatal session notice.
    Notice(String),
    /// Session closed.
    Closed(String),
}

/// Commands sent from the UI to the session actor.
pub enum SessionCommand {
    /// Send a chat line.
    SendChat(String),
    /// Send a sanitised file.
    SendFile {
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
    ConfirmSas,
    /// Send `PANIC_WIPE`.
    Panic,
}

/// Session failures.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// TCP I/O failed.
    #[error("session I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// Framing/serialisation failed.
    #[error("session framing failed")]
    Codec,
    /// Handshake failed.
    #[error("session handshake failed: {0}")]
    Handshake(#[from] HandshakeError),
    /// Tunnel failed.
    #[error("session network failed: {0}")]
    Net(#[from] NetError),
    /// Command queue is full.
    #[error("session command queue is full")]
    Backpressure,
    /// Session is closed.
    #[error("session is closed")]
    Closed,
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
    tasks: Arc<SessionTasks>,
}

impl SessionHandle {
    /// Starts a TCP host that waits for one joiner.
    #[must_use]
    pub fn host(
        address: impl ToSocketAddrs + Send + 'static,
        code: RoomCode,
        gear: MetronomeGear,
        event_tx: mpsc::Sender<SessionEvent>,
    ) -> Self {
        let (command_tx, command_rx) = mpsc::channel(64);
        let handle = tokio::spawn(async move {
            if let Err(error) = host_task(address, code, gear, event_tx.clone(), command_rx).await {
                let _ = event_tx.send(SessionEvent::Closed(error.to_string())).await;
            }
        });
        Self {
            command_tx,
            tasks: Arc::new(SessionTasks {
                handles: vec![handle],
            }),
        }
    }

    /// Starts a host on an already-bound listener (useful for tests).
    #[must_use]
    pub fn host_on(
        listener: TcpListener,
        code: RoomCode,
        gear: MetronomeGear,
        event_tx: mpsc::Sender<SessionEvent>,
    ) -> Self {
        let (command_tx, command_rx) = mpsc::channel(64);
        let handle = tokio::spawn(async move {
            if let Err(error) =
                host_on_task(listener, code, gear, event_tx.clone(), command_rx).await
            {
                let _ = event_tx.send(SessionEvent::Closed(error.to_string())).await;
            }
        });
        Self {
            command_tx,
            tasks: Arc::new(SessionTasks {
                handles: vec![handle],
            }),
        }
    }

    /// Starts a TCP joiner.
    #[must_use]
    pub fn join(
        address: impl ToSocketAddrs + Send + 'static,
        code: RoomCode,
        gear: MetronomeGear,
        event_tx: mpsc::Sender<SessionEvent>,
    ) -> Self {
        let (command_tx, command_rx) = mpsc::channel(64);
        let handle = tokio::spawn(async move {
            if let Err(error) = join_task(address, code, gear, event_tx.clone(), command_rx).await {
                let _ = event_tx.send(SessionEvent::Closed(error.to_string())).await;
            }
        });
        Self {
            command_tx,
            tasks: Arc::new(SessionTasks {
                handles: vec![handle],
            }),
        }
    }

    /// Sends a chat line.
    pub fn send_chat(&self, text: impl Into<String>) -> Result<(), SessionError> {
        self.try_send(SessionCommand::SendChat(text.into()))
    }

    /// Sends a sanitised file.
    pub fn send_file(
        &self,
        name: impl Into<String>,
        kind: CdrKind,
        payload: Arc<SecretVec>,
    ) -> Result<(), SessionError> {
        self.try_send(SessionCommand::SendFile {
            name: name.into(),
            kind,
            payload,
        })
    }

    /// Changes the tunnel gear.
    pub fn set_gear(&self, gear: MetronomeGear) -> Result<(), SessionError> {
        self.try_send(SessionCommand::SetGear(gear))
    }

    /// Sends the SAS confirmation.
    pub fn confirm_sas(&self) -> Result<(), SessionError> {
        self.try_send(SessionCommand::ConfirmSas)
    }

    /// Sends `PANIC_WIPE`.
    pub fn panic(&self) -> Result<(), SessionError> {
        self.try_send(SessionCommand::Panic)
    }

    /// Aborts every session task.
    pub fn abort(&self) {
        self.tasks.abort();
    }

    fn try_send(&self, command: SessionCommand) -> Result<(), SessionError> {
        match self.command_tx.try_send(command) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(SessionError::Backpressure),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(SessionError::Closed),
        }
    }
}

async fn host_task<A>(
    address: A,
    code: RoomCode,
    gear: MetronomeGear,
    event_tx: mpsc::Sender<SessionEvent>,
    command_rx: mpsc::Receiver<SessionCommand>,
) -> Result<(), SessionError>
where
    A: ToSocketAddrs,
{
    let listener = TcpListener::bind(address).await?;
    host_on_task(listener, code, gear, event_tx, command_rx).await
}

async fn host_on_task(
    listener: TcpListener,
    code: RoomCode,
    gear: MetronomeGear,
    event_tx: mpsc::Sender<SessionEvent>,
    command_rx: mpsc::Receiver<SessionCommand>,
) -> Result<(), SessionError> {
    let local = listener.local_addr()?;
    let _ = event_tx.send(SessionEvent::Listening(local)).await;
    let (stream, peer) = listener.accept().await?;
    let _ = event_tx.send(SessionEvent::Connected(peer)).await;
    run_session(
        stream,
        code,
        gear,
        TunnelRole::Initiator,
        event_tx,
        command_rx,
    )
    .await
}

async fn join_task<A>(
    address: A,
    code: RoomCode,
    gear: MetronomeGear,
    event_tx: mpsc::Sender<SessionEvent>,
    command_rx: mpsc::Receiver<SessionCommand>,
) -> Result<(), SessionError>
where
    A: ToSocketAddrs,
{
    let stream = TcpStream::connect(address).await?;
    let peer = stream.peer_addr()?;
    let _ = event_tx.send(SessionEvent::Connected(peer)).await;
    run_session(
        stream,
        code,
        gear,
        TunnelRole::Responder,
        event_tx,
        command_rx,
    )
    .await
}

async fn run_session<S>(
    mut stream: S,
    code: RoomCode,
    gear: MetronomeGear,
    role: TunnelRole,
    event_tx: mpsc::Sender<SessionEvent>,
    command_rx: mpsc::Receiver<SessionCommand>,
) -> Result<(), SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let secrets = match role {
        TunnelRole::Initiator => handshake_initiator(&mut stream, &code).await?,
        TunnelRole::Responder => handshake_responder(&mut stream, &code).await?,
    };
    let sas = secrets.sas;
    let root_key = *secrets.root_key;
    let (connection, tunnel_tasks) = IsochronousTunnel::spawn(
        stream,
        root_key,
        role,
        TunnelConfig {
            gear,
            frame_observer: None,
        },
    );
    let (sender, receiver) = connection.split();
    let _ = event_tx.send(SessionEvent::Sas(sas)).await;
    let result = dispatcher(sender, receiver, event_tx, command_rx).await;
    tunnel_tasks.abort();
    result
}

async fn handshake_initiator<S>(
    stream: &mut S,
    code: &RoomCode,
) -> Result<HandshakeSecrets, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let k_pake = code.pake_secret();
    let (state, init) = handshake_initiator_start(&k_pake);
    let bytes = postcard::to_allocvec(&init).map_err(|_| SessionError::Codec)?;
    write_frame(stream, &bytes).await?;
    let resp_bytes = read_frame(stream).await?;
    let resp: HandshakeResp = postcard::from_bytes(&resp_bytes).map_err(|_| SessionError::Codec)?;
    Ok(handshake_initiator_finish(state, &resp)?)
}

async fn handshake_responder<S>(
    stream: &mut S,
    code: &RoomCode,
) -> Result<HandshakeSecrets, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let k_pake = code.pake_secret();
    let init_bytes = read_frame(stream).await?;
    let init: HandshakeInit = postcard::from_bytes(&init_bytes).map_err(|_| SessionError::Codec)?;
    let (secrets, resp) = handshake_responder_respond(&k_pake, &init)?;
    let bytes = postcard::to_allocvec(&resp).map_err(|_| SessionError::Codec)?;
    write_frame(stream, &bytes).await?;
    Ok(secrets)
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

async fn dispatcher(
    sender: TunnelSender,
    mut receiver: TunnelReceiver,
    event_tx: mpsc::Sender<SessionEvent>,
    mut commands: mpsc::Receiver<SessionCommand>,
) -> Result<(), SessionError> {
    let mut deferred = VecDeque::new();
    loop {
        tokio::select! {
            incoming = receiver.recv() => {
                match incoming {
                    Ok(cell) => handle_incoming(cell, &sender, &mut receiver, &event_tx, &mut deferred).await,
                    Err(_) => {
                        let _ = event_tx.send(SessionEvent::Closed("tunnel closed".to_owned())).await;
                        break;
                    }
                }
            }
            command = commands.recv() => {
                match command {
                    Some(command) => handle_command(command, &sender, &mut receiver, &event_tx, &mut deferred).await,
                    None => break,
                }
            }
        }
        while let Some(cell) = deferred.pop_front() {
            handle_incoming(cell, &sender, &mut receiver, &event_tx, &mut deferred).await;
        }
    }
    Ok(())
}

async fn handle_incoming(
    cell: RatchetCell,
    sender: &TunnelSender,
    receiver: &mut TunnelReceiver,
    event_tx: &mpsc::Sender<SessionEvent>,
    deferred: &mut VecDeque<RatchetCell>,
) {
    match cell.cell_type {
        CELL_CHAT_MSG => {
            let text = String::from_utf8_lossy(&cell.payload).into_owned();
            let _ = event_tx.send(SessionEvent::Chat(text)).await;
        }
        CELL_SAS_CONFIRM => {
            let _ = event_tx.send(SessionEvent::PeerSasConfirmed).await;
        }
        CELL_PANIC_WIPE => {
            let _ = event_tx.send(SessionEvent::PeerPanic).await;
        }
        CELL_FILE_OFFER => {
            match FileTransfer::receive_with(
                sender,
                receiver,
                Some(cell),
                |size| size <= MAX_FILE_BYTES,
                deferred,
            )
            .await
            {
                Ok((meta, payload)) => {
                    let _ = event_tx
                        .send(SessionEvent::File {
                            name: meta.name,
                            kind: meta.kind,
                            width: meta.width,
                            height: meta.height,
                            payload: Arc::new(payload),
                        })
                        .await;
                }
                Err(NetError::Closed) => {}
                Err(error) => {
                    let _ = event_tx
                        .send(SessionEvent::Notice(format!(
                            "file receive failed: {error}"
                        )))
                        .await;
                }
            }
        }
        _ => {}
    }
}

async fn handle_command(
    command: SessionCommand,
    sender: &TunnelSender,
    receiver: &mut TunnelReceiver,
    event_tx: &mpsc::Sender<SessionEvent>,
    deferred: &mut VecDeque<RatchetCell>,
) {
    match command {
        SessionCommand::SendChat(text) => {
            if let Ok(cell) = RatchetCell::new(CELL_CHAT_MSG, 0, text.into_bytes()) {
                if sender.send(cell).await.is_err() {
                    let _ = event_tx
                        .send(SessionEvent::Closed("tunnel closed".to_owned()))
                        .await;
                }
            }
        }
        SessionCommand::SendFile {
            name,
            kind,
            payload,
        } => {
            match FileTransfer::send_with(
                sender,
                receiver,
                &name,
                kind,
                payload.as_slice(),
                deferred,
            )
            .await
            {
                Ok(_) => {}
                Err(NetError::Closed) => {}
                Err(error) => {
                    let _ = event_tx
                        .send(SessionEvent::Notice(format!("file send failed: {error}")))
                        .await;
                }
            }
        }
        SessionCommand::SetGear(gear) => {
            let _ = sender.set_gear(gear).await;
        }
        SessionCommand::ConfirmSas => {
            if let Ok(cell) = RatchetCell::new(CELL_SAS_CONFIRM, 0, Vec::new()) {
                let _ = sender.send(cell).await;
            }
        }
        SessionCommand::Panic => {
            if let Ok(cell) = RatchetCell::new(CELL_PANIC_WIPE, 0, Vec::new()) {
                let _ = sender.send(cell).await;
            }
        }
    }
}
