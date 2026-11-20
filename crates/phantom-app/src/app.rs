//! `iced` application glue.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use iced::widget::container;
use iced::{Element, Length, Subscription, Task, Theme};
use phantom_mem::{engage_zero_disk_cage, SecretVec};
use phantom_net::{is_valid_mailbox_host, ArtiTorProvider, MailboxEndpoint, MetronomeGear};
use phantom_tripwire::{NusbDeviceSource, PanicTrigger, UsbGuard, USB_POLL_INTERVAL};
use phantom_wasm_cdr::{CdrEngine, CdrKind, MAX_INPUT_BYTES};
use zeroize::Zeroize;

use crate::app_state::{AppEvent, AppState, BootReport, ChatParty, PairingRole, Screen};
use crate::session::{SessionEvent, SessionHandle, TorJoinInfo};
use crate::views;

/// File loaded and sanitised by the blocking CDR worker.
pub struct LoadedFile {
    /// Sanitised base name.
    pub name: String,
    /// Content class.
    pub kind: CdrKind,
    /// Image width.
    pub width: u32,
    /// Image height.
    pub height: u32,
    /// Sanitised payload (used for the local preview and vault storage).
    pub payload: Arc<SecretVec>,
    /// Original file bytes, sent to the peer so *its* CDR performs the
    /// sanitisation. Kept in a zeroizing secret buffer.
    pub original: Arc<SecretVec>,
}

/// UI messages.
#[derive(Clone)]
pub enum Message {
    /// Bootstrap finished.
    BootCompleted(BootReport),
    /// Enter the pairing screen.
    EnterPairing,
    /// Switch pairing role.
    SetRole(PairingRole),
    /// Generate a room code.
    GenerateCode,
    /// Generate a decoy code.
    GenerateDecoyCode,
    /// Open a full decoy room with the decoy code (plausible deniability).
    StartDecoySession,
    /// Room code input changed.
    CodeInputChanged(String),
    /// Parse the room code input.
    ParseCode,
    /// Scrambled keypad pressed.
    KeypadPressed(u16),
    /// Scrambled word picker pressed.
    WordPressed(usize),
    /// Continue to the SAS gate.
    ContinueToSas,
    /// Confirm the SAS locally.
    ConfirmSas,
    /// Simulate the peer SAS confirmation (local demo only).
    PeerConfirmSas,
    /// Chat input changed.
    ChatInputChanged(String),
    /// Send the chat input.
    SendChat,
    /// Change the metronome gear.
    SetGear(MetronomeGear),
    /// Togle the USB tripwire.
    TripwireToggled(bool),
    /// Open a focus-locked preview.
    OpenPreview(u64),
    /// Close the focus-locked preview.
    ClosePreview,
    /// Emergency panic wipe.
    Panic,
    /// Metronome heartbeat.
    Tick,
    /// Window event.
    WindowEvent(iced::window::Id, iced::window::Event),
    /// Keyboard event.
    Keyboard(iced::keyboard::Event),
    /// A file was dropped into the window.
    FileDropped(PathBuf),
    /// The blocking file load finished.
    FileLoaded(Result<Arc<LoadedFile>, String>),
    /// Windows capture exclusion result.
    AntiScrenshotApplied(bool),
    /// Local listen address changed.
    ListenAddrChanged(String),
    /// Local connect address changed.
    ConnectAddrChanged(String),
    /// Start a local TCP host.
    StartLocalHost,
    /// Connect to a local TCP host.
    StartLocalJoiner,
    /// Tor mailbox endpoints changed.
    MailboxesInputChanged(String),
    /// Tor join string changed.
    TorJoinInputChanged(String),
    /// Start a Tor host.
    StartTorHost,
    /// Join a Tor host.
    StartTorJoin,
}

/// CLI startup mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliMode {
    Host,
    Joiner,
    TorHost,
    TorJoiner,
}

/// Minimal CLI options.
#[derive(Default)]
struct CliOptions {
    mode: Option<CliMode>,
    code: Option<String>,
    listen: Option<String>,
    connect: Option<String>,
    mailboxes: Vec<String>,
    join: Option<String>,
}

impl CliOptions {
    fn parse(args: impl Iterator<Item = String>) -> Self {
        let mut options = Self::default();
        let mut args = args;
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--listen" => {
                    options.mode = Some(CliMode::Host);
                    options.listen = args.next();
                }
                "--connect" => {
                    options.mode = Some(CliMode::Joiner);
                    options.connect = args.next();
                }
                "--code" => options.code = args.next(),
                "--tor-host" => options.mode = Some(CliMode::TorHost),
                "--tor-join" => options.mode = Some(CliMode::TorJoiner),
                "--mailbox" => {
                    if let Some(endpoint) = args.next() {
                        options.mailboxes.push(endpoint);
                    }
                }
                "--join" => options.join = args.next(),
                _ => {}
            }
        }
        options
    }
}

/// Application state.
pub struct PhantomApp {
    state: AppState,
    session: Option<SessionHandle>,
    session_rx: Option<tokio::sync::mpsc::Receiver<SessionEvent>>,
    pending_start: Option<CliMode>,
    tripwire_task: Option<tokio::task::JoinHandle<()>>,
    tripwire_rx: Option<tokio::sync::mpsc::Receiver<Result<(), String>>>,
}

impl PhantomApp {
    /// Boots the secure state and starts the async bootstrap task.
    pub fn boot() -> (Self, Task<Message>) {
        let options = CliOptions::parse(std::env::args().skip(1));
        let mut state = match AppState::new() {
            Ok(state) => state,
            // Fail-closed: without the RAM vault no secret can be held safely.
            Err(error) => {
                eprintln!("phantomroom: cannot initialise RAM vault: {error} — refusing to run");
                std::process::exit(1);
            }
        };
        if let Some(listen) = &options.listen {
            state.set_listen_addr(listen.clone());
        }
        if let Some(connect) = &options.connect {
            state.set_connect_addr(connect.clone());
        }
        if let Some(code) = &options.code {
            state.set_code_input(code.clone());
            state.parse_code();
        }
        if !options.mailboxes.is_empty() {
            state.set_mailboxes_input(options.mailboxes.join(","));
        }
        if let Some(join) = &options.join {
            state.set_tor_join_input(join.clone());
        }
        if options.mode == Some(CliMode::Host) && state.room_code().is_none() {
            state.generate_code();
        }
        (
            Self {
                state,
                session: None,
                session_rx: None,
                pending_start: options.mode,
                tripwire_task: None,
                tripwire_rx: None,
            },
            Task::perform(bootstrap(), Message::BootCompleted),
        )
    }

    /// Handles a UI message.
    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::BootCompleted(mut report) => {
                report.cage_ready = engage_zero_disk_cage()
                    .map(|cage| cage.fully_enforced())
                    .unwrap_or(false);
                report.anti_screenshot = self.state.boot_report().anti_screenshot;
                self.state.set_boot_report(report);
                self.start_pending();
                Task::none()
            }
            Message::WindowEvent(id, event) => self.handle_window_event(id, event),
            Message::Keyboard(event) => {
                if let iced::keyboard::Event::KeyPressed { key, modifiers, .. } = event {
                    if key == iced::keyboard::Key::Named(iced::keyboard::key::Named::Backspace)
                        && modifiers.control()
                        && modifiers.shift()
                    {
                        return self.panic();
                    }
                }
                Task::none()
            }
            Message::EnterPairing => {
                self.state.set_screen(Screen::ScrambledPairing);
                Task::none()
            }
            Message::SetRole(role) => {
                self.state.set_pairing_role(role);
                Task::none()
            }
            Message::GenerateCode => {
                self.state.generate_code();
                Task::none()
            }
            Message::GenerateDecoyCode => {
                self.state.generate_decoy_code();
                Task::none()
            }
            Message::StartDecoySession => {
                self.start_decoy_session();
                Task::none()
            }
            Message::CodeInputChanged(value) => {
                self.state.set_code_input(value);
                Task::none()
            }
            Message::ParseCode => {
                self.state.parse_code();
                if self.session.is_none() && self.state.room_code().is_some() {
                    self.state.begin_sas_gate();
                }
                Task::none()
            }
            Message::KeypadPressed(digit) => {
                self.state.update(AppEvent::KeypadPressed(digit));
                Task::none()
            }
            Message::WordPressed(position) => {
                self.state.update(AppEvent::WordPressed(position));
                Task::none()
            }
            Message::ContinueToSas => {
                if self.session.is_none() {
                    self.state.begin_sas_gate();
                } else {
                    self.state
                        .set_session_status("waiting for the peer handshake");
                }
                Task::none()
            }
            Message::ConfirmSas => {
                self.state.update(AppEvent::SasConfirmed);
                if let Some(session) = &self.session {
                    let _ = session.confirm_sas();
                }
                Task::none()
            }
            Message::PeerConfirmSas => {
                // Demo-only shortcut: never available in release builds.
                #[cfg(debug_assertions)]
                {
                    if !self.state.session_active() {
                        self.state.update(AppEvent::PeerSasConfirmed);
                    }
                }
                Task::none()
            }
            Message::ChatInputChanged(value) => {
                self.state.set_chat_input(value);
                Task::none()
            }
            Message::SendChat => {
                let text = self.state.chat_input().trim().to_owned();
                if text.is_empty() {
                    return Task::none();
                }
                if let Some(session) = &self.session {
                    if let Err(error) = session.send_chat(text) {
                        self.state
                            .add_chat(ChatParty::System, format!("send failed: {error}"));
                        return Task::none();
                    }
                }
                self.state.send_chat();
                Task::none()
            }
            Message::SetGear(gear) => {
                self.state.set_gear(gear);
                if let Some(session) = &self.session {
                    let _ = session.set_gear(gear);
                }
                Task::none()
            }
            Message::TripwireToggled(armed) => {
                if armed {
                    self.arm_tripwire();
                } else {
                    self.disarm_tripwire();
                }
                Task::none()
            }
            Message::OpenPreview(id) => {
                self.state.open_file_preview(id);
                Task::none()
            }
            Message::ClosePreview => {
                self.state.close_preview();
                Task::none()
            }
            Message::Panic => self.panic(),
            Message::Tick => {
                self.state.update(AppEvent::Tick);
                self.drain_session();
                self.drain_tripwire()
            }
            Message::FileDropped(path) => Task::perform(load_file(path), Message::FileLoaded),
            Message::FileLoaded(result) => {
                match result {
                    Ok(file) => {
                        match self.state.store_file(
                            file.name.clone(),
                            file.kind,
                            file.width,
                            file.height,
                            file.payload.clone(),
                        ) {
                            Ok(id) => {
                                self.state.open_file_preview(id);
                                if let Some(session) = &self.session {
                                    if let Err(error) = session.send_file(
                                        file.name.clone(),
                                        file.kind,
                                        file.original.clone(),
                                    ) {
                                        self.state.add_chat(
                                            ChatParty::System,
                                            format!("file send failed: {error}"),
                                        );
                                    }
                                }
                            }
                            Err(_) => self
                                .state
                                .add_chat(ChatParty::System, "file rejected: vault quota"),
                        }
                    }
                    Err(error) => self
                        .state
                        .add_chat(ChatParty::System, format!("file rejected: {error}")),
                }
                Task::none()
            }
            Message::AntiScrenshotApplied(applied) => {
                let mut report = self.state.boot_report();
                report.anti_screenshot = applied;
                self.state.set_boot_report(report);
                Task::none()
            }
            Message::ListenAddrChanged(value) => {
                self.state.set_listen_addr(value);
                Task::none()
            }
            Message::ConnectAddrChanged(value) => {
                self.state.set_connect_addr(value);
                Task::none()
            }
            Message::StartLocalHost => {
                self.start_host();
                Task::none()
            }
            Message::StartLocalJoiner => {
                self.start_joiner();
                Task::none()
            }
            Message::MailboxesInputChanged(value) => {
                self.state.set_mailboxes_input(value);
                Task::none()
            }
            Message::TorJoinInputChanged(value) => {
                self.state.set_tor_join_input(value);
                Task::none()
            }
            Message::StartTorHost => {
                self.start_tor_host();
                Task::none()
            }
            Message::StartTorJoin => {
                self.start_tor_join();
                Task::none()
            }
        }
    }

    /// Renders the active screen.
    pub fn view(&self) -> Element<'_, Message> {
        let content = match self.state.screen() {
            Screen::Boot => views::boot::view(&self.state),
            Screen::ScrambledPairing => views::pairing::view(&self.state),
            Screen::SasVerify => views::sas::view(&self.state),
            Screen::BunkerWorkspace => views::workspace::view(&self.state),
        };
        container(content)
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(16)
            .into()
    }

    /// Subscriptions for window, keyboard and metronome events.
    pub fn subscription(&self) -> Subscription<Message> {
        Subscription::batch([
            iced::window::events().map(|(id, event)| Message::WindowEvent(id, event)),
            iced::keyboard::listen().map(Message::Keyboard),
            iced::time::every(Duration::from_millis(250)).map(|_| Message::Tick),
        ])
    }

    fn handle_window_event(
        &mut self,
        id: iced::window::Id,
        event: iced::window::Event,
    ) -> Task<Message> {
        match event {
            iced::window::Event::Opened { .. } => {
                iced::window::run(id, |window| apply_anti_screenshot(window))
                    .map(Message::AntiScrenshotApplied)
            }
            iced::window::Event::Unfocused => {
                self.state.update(AppEvent::WindowUnfocused);
                Task::none()
            }
            iced::window::Event::Resized(size) if size.width <= 0.0 || size.height <= 0.0 => {
                self.state.update(AppEvent::WindowMinimised);
                Task::none()
            }
            iced::window::Event::FileDropped(path) => {
                Task::perform(load_file(path), Message::FileLoaded)
            }
            _ => Task::none(),
        }
    }

    fn start_pending(&mut self) {
        let Some(mode) = self.pending_start.take() else {
            return;
        };
        match mode {
            CliMode::Host => self.start_host(),
            CliMode::Joiner => self.start_joiner(),
            CliMode::TorHost => self.start_tor_host(),
            CliMode::TorJoiner => self.start_tor_join(),
        }
    }

    /// Sessions are fail-closed on Linux: if the kernel cage is not fully
    /// enforced, no peer session may start. Other platforms have no
    /// Landlock/Seccomp and keep the documented local-only mode.
    fn sessions_allowed(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.state.boot_report().cage_ready
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }

    fn start_host(&mut self) {
        if self.session.is_some() {
            return;
        }
        if !self.sessions_allowed() {
            self.state
                .set_session_status("kernel cage not fully enforced: refusing to start a session");
            return;
        }
        if self.state.room_code().is_none() {
            self.state.generate_code();
        }
        let Some(code) = self.state.room_code().copied() else {
            return;
        };
        let address = self.state.listen_addr().to_owned();
        let gear = self.state.gear();
        let (event_tx, event_rx) = tokio::sync::mpsc::channel(256);
        self.session = Some(SessionHandle::host(address, code, gear, event_tx));
        self.session_rx = Some(event_rx);
        self.state.set_session_active(true);
        self.state.set_session_status("listening...");
    }

    /// Opens a decoy room: a real session whose peer is local.
    ///
    /// The decoy code is the room code, so the UI, the SAS and the transcript
    /// look exactly like a real room while nothing leaves the machine.
    fn start_decoy_session(&mut self) {
        if self.session.is_some() {
            return;
        }
        if self.state.decoy_code().is_none() {
            self.state.generate_decoy_code();
        }
        let Some(code) = self.state.decoy_code().copied() else {
            return;
        };
        let gear = self.state.gear();
        let (event_tx, event_rx) = tokio::sync::mpsc::channel(256);
        self.session = Some(SessionHandle::decoy(code, gear, event_tx));
        self.session_rx = Some(event_rx);
        self.state.set_session_active(true);
        self.state
            .set_session_status("decoy room open (local peer)");
    }

    fn start_joiner(&mut self) {
        if self.session.is_some() {
            return;
        }
        if !self.sessions_allowed() {
            self.state
                .set_session_status("kernel cage not fully enforced: refusing to start a session");
            return;
        }
        if self.state.room_code().is_none() {
            self.state.parse_code();
        }
        let Some(code) = self.state.room_code().copied() else {
            self.state.set_session_status("invalid room code");
            return;
        };
        let address = self.state.connect_addr().to_owned();
        let gear = self.state.gear();
        let (event_tx, event_rx) = tokio::sync::mpsc::channel(256);
        self.session = Some(SessionHandle::join(address, code, gear, event_tx));
        self.session_rx = Some(event_rx);
        self.state.set_session_active(true);
        self.state.set_session_status("connecting...");
    }

    fn start_tor_host(&mut self) {
        if self.session.is_some() {
            return;
        }
        if !self.sessions_allowed() {
            self.state
                .set_session_status("kernel cage not fully enforced: refusing to start a session");
            return;
        }
        let Some(mailboxes) = parse_mailboxes(self.state.mailboxes_input()) else {
            self.state
                .set_session_status("need exactly three mailbox endpoints");
            return;
        };
        let gear = self.state.gear();
        let (event_tx, event_rx) = tokio::sync::mpsc::channel(256);
        self.session = Some(SessionHandle::tor_host(mailboxes, gear, event_tx));
        self.session_rx = Some(event_rx);
        self.state.set_session_active(true);
        self.state.set_session_status("Tor host starting...");
    }

    fn start_tor_join(&mut self) {
        if self.session.is_some() {
            return;
        }
        if !self.sessions_allowed() {
            self.state
                .set_session_status("kernel cage not fully enforced: refusing to start a session");
            return;
        }
        let Ok(join) = TorJoinInfo::from_str(self.state.tor_join_input()) else {
            self.state.set_session_status("invalid Tor join string");
            return;
        };
        self.state.set_room_code(join.code);
        let gear = self.state.gear();
        let (event_tx, event_rx) = tokio::sync::mpsc::channel(256);
        self.session = Some(SessionHandle::tor_join(join, gear, event_tx));
        self.session_rx = Some(event_rx);
        self.state.set_session_active(true);
        self.state.set_session_status("Tor joiner starting...");
    }

    fn drain_session(&mut self) {
        let Some(mut events) = self.session_rx.take() else {
            return;
        };
        let mut batch = Vec::new();
        let mut disconnected = false;
        loop {
            match events.try_recv() {
                Ok(event) => batch.push(event),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        if !disconnected {
            self.session_rx = Some(events);
        }
        for event in batch {
            self.handle_session_event(event);
        }
        if disconnected {
            self.state.set_session_active(false);
            self.session = None;
            self.state.set_session_status("session closed");
        }
    }

    fn handle_session_event(&mut self, event: SessionEvent) {
        match event {
            SessionEvent::Listening(address) => {
                self.state
                    .set_session_status(format!("listening on {address}"));
            }
            SessionEvent::Connected(peer) => {
                self.state
                    .set_session_status(format!("connected to {peer}"));
            }
            SessionEvent::Sas(sas) => {
                self.state.set_sas(sas);
                self.state.set_session_active(true);
                self.state.set_session_status("SAS ready");
            }
            SessionEvent::PeerSasConfirmed => {
                self.state.update(AppEvent::PeerSasConfirmed);
            }
            SessionEvent::Chat(text) => {
                self.state.add_chat(ChatParty::Peer, text);
            }
            SessionEvent::File {
                name,
                kind,
                width,
                height,
                payload,
            } => {
                match self
                    .state
                    .store_file(name.clone(), kind, width, height, payload)
                {
                    Ok(_) => self.state.add_chat(
                        ChatParty::System,
                        format!("file received and sanitised: {name}"),
                    ),
                    Err(_) => self
                        .state
                        .add_chat(ChatParty::System, "file rejected: vault quota"),
                }
            }
            SessionEvent::TorHostReady {
                code,
                mailboxes,
                onion: _,
            } => {
                self.state.set_room_code(code);
                let join = TorJoinInfo::new(code, mailboxes);
                self.state.set_tor_join_string(join.to_string());
                self.state
                    .set_session_status("Tor host ready; share the join string");
            }
            SessionEvent::PeerPanic => {
                self.state.panic();
                std::process::abort();
            }
            SessionEvent::Notice(text) => {
                self.state.add_chat(ChatParty::System, text);
            }
            SessionEvent::Closed(reason) => {
                self.state.set_session_active(false);
                self.session = None;
                self.state.set_session_status(format!("closed: {reason}"));
                self.state
                    .add_chat(ChatParty::System, format!("session closed: {reason}"));
            }
        }
    }

    fn arm_tripwire(&mut self) {
        self.disarm_tripwire();
        let trigger = Arc::new(PanicTrigger::new());
        match UsbGuard::from_source(&NusbDeviceSource, trigger) {
            Ok(guard) => {
                let (event_tx, event_rx) = tokio::sync::mpsc::channel(4);
                let handle = tokio::spawn(async move {
                    let result = guard
                        .run(Arc::new(NusbDeviceSource), USB_POLL_INTERVAL)
                        .await
                        .map_err(|error| error.to_string());
                    let _ = event_tx.send(result).await;
                });
                self.tripwire_task = Some(handle);
                self.tripwire_rx = Some(event_rx);
                self.state.set_tripwire_armed(true);
                self.state.set_session_status("USB tripwire armed");
            }
            Err(error) => {
                self.state.set_tripwire_armed(false);
                self.state.add_chat(
                    ChatParty::System,
                    format!("USB tripwire unavailable: {error}"),
                );
            }
        }
    }

    fn disarm_tripwire(&mut self) {
        if let Some(task) = self.tripwire_task.take() {
            task.abort();
        }
        self.tripwire_rx = None;
        self.state.set_tripwire_armed(false);
    }

    fn drain_tripwire(&mut self) -> Task<Message> {
        let Some(mut events) = self.tripwire_rx.take() else {
            return Task::none();
        };
        match events.try_recv() {
            Ok(Ok(())) => {
                self.state.set_tripwire_armed(false);
                self.state.add_chat(ChatParty::System, "USB tripwire fired");
                self.panic()
            }
            Ok(Err(error)) => {
                self.state.set_tripwire_armed(false);
                self.state
                    .add_chat(ChatParty::System, format!("USB tripwire error: {error}"));
                Task::none()
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {
                self.tripwire_rx = Some(events);
                Task::none()
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => Task::none(),
        }
    }

    fn panic(&mut self) -> Task<Message> {
        self.state.update(AppEvent::PanicRequested);
        if let Some(session) = &self.session {
            let _ = session.panic();
        }
        // The vault/UI state is already wiped synchronously above. Give the
        // session actor enough time to transmit PANIC_WIPE to the peer before
        // aborting (the tunnel sends it immediately, bypassing the metronome).
        Task::perform(
            async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                std::process::abort();
            },
            |_| Message::Tick,
        )
    }
}

fn parse_mailboxes(input: &str) -> Option<[MailboxEndpoint; 3]> {
    let parts: Vec<&str> = input
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if parts.len() != 3 {
        return None;
    }
    let parse = |part: &str| -> Option<MailboxEndpoint> {
        let (onion, port) = part.rsplit_once(':')?;
        if !is_valid_mailbox_host(onion) {
            return None;
        }
        Some(MailboxEndpoint {
            onion: onion.to_owned(),
            port: port.parse().ok()?,
        })
    };
    Some([parse(parts[0])?, parse(parts[1])?, parse(parts[2])?])
}

async fn bootstrap() -> BootReport {
    let tor_ready = ArtiTorProvider::new().await.is_ok();
    BootReport {
        tor_ready,
        cage_ready: false,
        anti_screenshot: false,
    }
}

async fn load_file(path: PathBuf) -> Result<Arc<LoadedFile>, String> {
    tokio::task::spawn_blocking(move || {
        // Check the size from metadata *before* reading, so dropping a huge
        // file cannot exhaust memory ahead of the CDR limit.
        let metadata = std::fs::metadata(&path).map_err(|error| error.to_string())?;
        if metadata.len() > MAX_INPUT_BYTES as u64 {
            return Err(format!(
                "file is larger than the {} MiB CDR limit",
                MAX_INPUT_BYTES / (1024 * 1024)
            ));
        }
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_owned());
        let mut bytes = std::fs::read(&path).map_err(|error| error.to_string())?;
        let kind = CdrKind::detect(&bytes);
        let original = SecretVec::from_slice(&bytes).map_err(|error| error.to_string())?;
        let output = CdrEngine::sanitize(&bytes, kind).map_err(|error| error.to_string())?;
        bytes.zeroize();
        Ok(Arc::new(LoadedFile {
            name,
            kind,
            width: output.width,
            height: output.height,
            payload: Arc::new(output.payload),
            original: Arc::new(original),
        }))
    })
    .await
    .map_err(|error| error.to_string())?
}

fn apply_anti_screenshot(window: &dyn iced::window::Window) -> bool {
    #[cfg(windows)]
    {
        use iced::window::raw_window_handle::{HasWindowHandle, RawWindowHandle};

        if let Ok(handle) = window.window_handle() {
            if let RawWindowHandle::Win32(win32) = handle.as_raw() {
                return phantom_mem::set_window_display_affinity(win32.hwnd.get());
            }
        }
    }
    let _ = window;
    false
}

/// Default theme.
#[must_use]
pub fn theme(_state: &PhantomApp) -> Theme {
    Theme::Dark
}
