//! `iced` application glue.

use std::fs::OpenOptions;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use iced::futures::StreamExt;
use iced::widget::container;
use iced::{Element, Length, Subscription, Task, Theme};
use phantom_mem::{engage_zero_disk_cage, SecretVec};
use phantom_net::{
    is_valid_mailbox_host, validate_mailbox_endpoints, MailboxEndpoint, MetronomeGear,
};
#[cfg(test)]
use phantom_tripwire::UsbDeviceKey;
use phantom_tripwire::{
    NusbDeviceSource, PanicTrigger, UsbDeviceSource, UsbGuard, USB_POLL_INTERVAL,
};
use phantom_wasm_cdr::{CdrEngine, CdrKind, MAX_INPUT_BYTES};
use zeroize::Zeroizing;

use crate::app_state::{AppEvent, AppState, BootReport, ChatParty, Screen};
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
    /// Leave the boot screen.
    Start,
    /// Go back to the home screen (aborts any session).
    Back,
    /// Create a room (host).
    CreateRoom,
    /// Open the join screen.
    JoinRoom,
    /// Join field changed (room code or PHANTOM1 bundle).
    JoinInputChanged(String),
    /// Submit the join field.
    SubmitJoin,
    /// Toggle Tor for the next room.
    ToggleTor(bool),
    /// Toggle the advanced options.
    ToggleAdvanced(bool),
    /// Prepare a decoy room code without starting its session.
    GenerateDecoyCode,
    /// Open a decoy room (plausible deniability).
    StartDecoySession,
    /// Confirm the SAS locally.
    ConfirmSas,
    /// Simulate the peer SAS confirmation (debug builds only).
    PeerConfirmSas,
    /// Chat input changed.
    ChatInputChanged(String),
    /// Send the chat input.
    SendChat,
    /// Change the metronome gear.
    SetGear(MetronomeGear),
    /// Toggle the USB tripwire before a session.
    ///
    /// Disarming is refused while a session is active.
    TripwireToggled(bool),
    /// The USB tripwire fired or lost bus visibility.
    TripwireFired,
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
    /// The blocking file load finished for a specific room generation.
    FileLoaded {
        /// Room generation that requested the load.
        epoch: u64,
        /// Sanitised file or load failure.
        result: Result<Arc<LoadedFile>, String>,
    },
    /// Windows capture exclusion result.
    AntiScreenshotApplied(bool),
    /// Local listen address changed (advanced).
    ListenAddrChanged(String),
    /// Local connect address changed (advanced).
    ConnectAddrChanged(String),
    /// Tor mailbox endpoints changed (advanced).
    MailboxesInputChanged(String),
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

/// Identity and event source for one direct Iced tripwire subscription.
#[derive(Clone)]
struct TripwireSubscription(Arc<PanicTrigger>);

impl Hash for TripwireSubscription {
    fn hash<H: Hasher>(&self, state: &mut H) {
        Arc::as_ptr(&self.0).hash(state);
    }
}

fn tripwire_events(
    subscription: &TripwireSubscription,
) -> impl iced::futures::Stream<Item = Message> + 'static {
    let trigger = Arc::clone(&subscription.0);
    iced::futures::stream::once(async move { trigger.wait().await })
        .map(|()| Message::TripwireFired)
}

fn tripwire_subscription(trigger: TripwireSubscription) -> Subscription<Message> {
    Subscription::run_with(trigger, tripwire_events)
}

/// Application state.
pub struct PhantomApp {
    state: AppState,
    session: Option<SessionHandle>,
    session_rx: Option<tokio::sync::mpsc::Receiver<SessionEvent>>,
    pending_start: Option<CliMode>,
    tripwire_task: Option<tokio::task::JoinHandle<()>>,
    tripwire_trigger: Option<Arc<PanicTrigger>>,
    load_epoch: u64,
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
            state.set_join_input(code.clone());
            let _ = state.submit_join();
        }
        if !options.mailboxes.is_empty() {
            state.set_mailboxes_input(options.mailboxes.join(","));
        }
        if let Some(join) = &options.join {
            state.set_join_input(join.clone());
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
                tripwire_trigger: None,
                load_epoch: 0,
            },
            Task::perform(bootstrap(), Message::BootCompleted),
        )
    }

    /// Handles a UI message.
    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::BootCompleted(mut report) => {
                report.cage = engage_zero_disk_cage().ok();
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
            Message::Start => {
                self.state.set_screen(Screen::Home);
                Task::none()
            }
            Message::Back => {
                self.reset_room();
                self.state.set_screen(Screen::Home);
                Task::none()
            }
            Message::CreateRoom => {
                self.create_room();
                Task::none()
            }
            Message::JoinRoom => {
                self.state.set_joining(true);
                self.state.set_screen(Screen::Room);
                Task::none()
            }
            Message::JoinInputChanged(value) => {
                self.state.set_join_input(value);
                Task::none()
            }
            Message::SubmitJoin => {
                self.join_room();
                Task::none()
            }
            Message::ToggleTor(use_tor) => {
                self.state.set_use_tor(use_tor);
                Task::none()
            }
            Message::ToggleAdvanced(open) => {
                self.state.set_advanced(open);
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
                if !self.state.session_active() || self.session.is_none() {
                    self.state
                        .add_chat(ChatParty::System, "no live session; message not sent");
                    return Task::none();
                }
                let Some(session) = &self.session else {
                    return Task::none();
                };
                if let Err(error) = session.send_chat(text) {
                    self.state
                        .add_chat(ChatParty::System, format!("send failed: {error}"));
                    return Task::none();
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
                    let _ = self.ensure_tripwire_armed();
                } else if self.state.session_active() {
                    self.state
                        .set_session_status("USB tripwire is required during a session");
                } else {
                    self.disarm_tripwire();
                }
                Task::none()
            }
            Message::TripwireFired => self.panic(),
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
                Task::none()
            }
            Message::FileDropped(path) => self.load_file(path),
            Message::FileLoaded { epoch, result } => {
                if epoch != self.load_epoch || self.state.panic_triggered() {
                    return Task::none();
                }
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
                                if self.state.session_active() {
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
            Message::AntiScreenshotApplied(applied) => {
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
            Message::MailboxesInputChanged(value) => {
                self.state.set_mailboxes_input(value);
                Task::none()
            }
        }
    }

    /// Renders the active screen.
    pub fn view(&self) -> Element<'_, Message> {
        let content = match self.state.screen() {
            Screen::Boot => views::boot::view(&self.state),
            Screen::Home | Screen::Room => views::pairing::view(&self.state),
            Screen::Verify => views::sas::view(&self.state),
            Screen::Chat => views::workspace::view(&self.state),
        };
        container(content)
            .width(Length::Fill)
            .height(Length::Fill)
            .padding(16)
            .into()
    }

    /// Subscriptions for window, keyboard, metronome and direct panic events.
    pub fn subscription(&self) -> Subscription<Message> {
        let mut subscriptions = vec![
            iced::window::events().map(|(id, event)| Message::WindowEvent(id, event)),
            iced::keyboard::listen().map(Message::Keyboard),
            iced::time::every(Duration::from_millis(250)).map(|_| Message::Tick),
        ];
        if let Some(trigger) = &self.tripwire_trigger {
            subscriptions.push(tripwire_subscription(TripwireSubscription(Arc::clone(
                trigger,
            ))));
        }
        Subscription::batch(subscriptions)
    }

    fn handle_window_event(
        &mut self,
        id: iced::window::Id,
        event: iced::window::Event,
    ) -> Task<Message> {
        match event {
            iced::window::Event::Opened { .. } => {
                iced::window::run(id, |window| apply_anti_screenshot(window))
                    .map(Message::AntiScreenshotApplied)
            }
            iced::window::Event::Unfocused => {
                self.state.update(AppEvent::WindowUnfocused);
                Task::none()
            }
            iced::window::Event::Resized(size) if size.width <= 0.0 || size.height <= 0.0 => {
                self.state.update(AppEvent::WindowMinimised);
                Task::none()
            }
            iced::window::Event::FileDropped(path) => self.load_file(path),
            _ => Task::none(),
        }
    }

    fn start_pending(&mut self) {
        let Some(mode) = self.pending_start.take() else {
            return;
        };
        match mode {
            CliMode::Host => {
                self.state.set_screen(Screen::Home);
                self.create_room();
            }
            CliMode::Joiner => {
                self.state.set_screen(Screen::Home);
                self.join_room();
            }
            CliMode::TorHost => {
                self.state.set_use_tor(true);
                self.state.set_screen(Screen::Home);
                self.create_room();
            }
            CliMode::TorJoiner => {
                self.state.set_use_tor(true);
                self.state.set_screen(Screen::Home);
                self.join_room();
            }
        }
    }

    /// Sessions are fail-closed on Linux: if the kernel cage is not fully
    /// enforced, no peer session may start. Other platforms have no
    /// Landlock/Seccomp and keep the documented local-only mode.
    fn sessions_allowed(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.state
                .boot_report()
                .cage
                .is_some_and(|cage| cage.fully_enforced())
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }

    fn invalidate_file_loads(&mut self) {
        self.load_epoch = self
            .load_epoch
            .checked_add(1)
            .expect("file load epoch exhausted");
    }

    fn load_file(&mut self, path: PathBuf) -> Task<Message> {
        let epoch = self.load_epoch;
        Task::perform(load_file(path), move |result| Message::FileLoaded {
            epoch,
            result,
        })
    }

    /// Aborts the session and wipes the room-scoped state.
    fn reset_room(&mut self) {
        self.invalidate_file_loads();
        if let Some(session) = self.session.take() {
            session.abort();
        }
        self.session_rx = None;
        self.disarm_tripwire();
        self.state.reset_room();
    }

    /// Creates a room and starts the host session immediately.
    ///
    /// There is no separate "start" button: entering the room screen *is* the
    /// start, so the code on screen always corresponds to a live session.
    fn create_room(&mut self) {
        if self.session.is_some() {
            return;
        }
        if !self.sessions_allowed() {
            self.state
                .set_session_status("kernel cage not fully enforced: refusing to start a session");
            return;
        }
        self.state.set_joining(false);
        let mailboxes = if self.state.use_tor() {
            let Some(mailboxes) = parse_mailboxes(self.state.mailboxes_input()) else {
                self.state
                    .set_session_status("need exactly three mailbox endpoints");
                return;
            };
            Some(mailboxes)
        } else {
            None
        };
        if !self.ensure_tripwire_armed() {
            return;
        }
        self.state.generate_code();
        let Some(code) = self.state.room_code().copied() else {
            return;
        };
        let gear = self.state.gear();
        let (event_tx, event_rx) = tokio::sync::mpsc::channel(256);
        self.invalidate_file_loads();
        if let Some(mailboxes) = mailboxes {
            self.session = Some(SessionHandle::tor_host(mailboxes, gear, event_tx));
            self.state.set_session_status("starting Tor…");
        } else {
            let address = self.state.listen_addr().to_owned();
            self.state
                .set_session_status(format!("waiting on {address}"));
            self.session = Some(SessionHandle::host(address, code, gear, event_tx));
        }
        self.session_rx = Some(event_rx);
        self.state.set_session_active(true);
        self.state.set_screen(Screen::Room);
    }

    /// Joins a room from the single join field.
    fn join_room(&mut self) {
        if self.session.is_some() {
            return;
        }
        if !self.sessions_allowed() {
            self.state
                .set_session_status("kernel cage not fully enforced: refusing to start a session");
            return;
        }
        let Some(mailboxes) = self.state.submit_join() else {
            return;
        };
        let Some(code) = self.state.room_code().copied() else {
            return;
        };
        if !self.ensure_tripwire_armed() {
            return;
        }
        let gear = self.state.gear();
        let (event_tx, event_rx) = tokio::sync::mpsc::channel(256);
        match mailboxes {
            Some(mailboxes) => {
                self.state.set_use_tor(true);
                self.invalidate_file_loads();
                self.session = Some(SessionHandle::tor_join(
                    TorJoinInfo::new(code, mailboxes),
                    gear,
                    event_tx,
                ));
                self.state.set_session_status("joining through Tor…");
            }
            None => {
                let address = self.state.connect_addr().to_owned();
                self.invalidate_file_loads();
                self.state
                    .set_session_status(format!("connecting to {address}"));
                self.session = Some(SessionHandle::join(address, code, gear, event_tx));
            }
        }
        self.session_rx = Some(event_rx);
        self.state.set_session_active(true);
        self.state.set_joining(true);
        self.state.set_screen(Screen::Room);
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
        if !self.ensure_tripwire_armed() {
            return;
        }
        let gear = self.state.gear();
        let (event_tx, event_rx) = tokio::sync::mpsc::channel(256);
        self.invalidate_file_loads();
        self.session = Some(SessionHandle::decoy(code, gear, event_tx));
        self.session_rx = Some(event_rx);
        self.state.set_room_code(code);
        self.state.set_session_active(true);
        self.state.set_joining(false);
        self.state
            .set_session_status("decoy room (local peer, nothing leaves this machine)");
        self.state.set_screen(Screen::Room);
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
            self.reset_room();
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
                persisted,
            } => {
                match self
                    .state
                    .store_file(name.clone(), kind, width, height, payload)
                {
                    Ok(_) => {
                        let _ = persisted.send(());
                        self.state.add_chat(
                            ChatParty::System,
                            format!("file received and sanitised: {name}"),
                        );
                    }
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
            SessionEvent::Progress(_)
            | SessionEvent::Online
            | SessionEvent::PeerConnected
            | SessionEvent::ServiceRetired
            | SessionEvent::CodeExpired
            | SessionEvent::Paths(_)
            | SessionEvent::PathsDeclined
            | SessionEvent::Transcript(_)
            | SessionEvent::Checkpoint(_) => {}
            SessionEvent::Silence(silent) => {
                self.state.add_chat(
                    ChatParty::System,
                    if silent {
                        "Nothing is arriving: the network or the peer stopped."
                    } else {
                        "The connection is back."
                    },
                );
            }
            SessionEvent::PeerRejected(reason) => {
                self.state.add_chat(
                    ChatParty::System,
                    format!("Rejected unauthenticated connection: {reason}"),
                );
            }
            SessionEvent::PeerDuress => {
                self.state.add_chat(
                    ChatParty::System,
                    "WARNING: the peer confirmed UNDER DURESS. Act normally.",
                );
            }
            SessionEvent::PeerPanic => {
                self.state.panic();
                std::process::abort();
            }
            SessionEvent::Notice(text) => {
                self.state.add_chat(ChatParty::System, text);
            }
            SessionEvent::SecurityAlert(text) => {
                self.state
                    .set_session_status(format!("security alert: {text}"));
            }
            SessionEvent::Closed(reason) => {
                self.reset_room();
                self.state
                    .set_session_status(format!("session closed: {reason}"));
                self.state.set_screen(Screen::Home);
            }
        }
    }

    fn arm_tripwire(&mut self) -> bool {
        self.arm_tripwire_with(Arc::new(NusbDeviceSource))
    }

    fn arm_tripwire_with(&mut self, source: Arc<dyn UsbDeviceSource>) -> bool {
        self.disarm_tripwire();
        let trigger = Arc::new(PanicTrigger::new());
        match UsbGuard::from_source(source.as_ref(), Arc::clone(&trigger)) {
            Ok(guard) => {
                let handle = tokio::spawn(async move {
                    if let Err(error) = guard.run(source, USB_POLL_INTERVAL).await {
                        // The guard has already fired the trigger. Keep a
                        // diagnostic without delaying the direct panic event.
                        eprintln!("phantomroom: USB tripwire failed closed: {error}");
                    }
                });
                self.tripwire_task = Some(handle);
                self.tripwire_trigger = Some(trigger);
                self.state.set_tripwire_armed(true);
                self.state.set_session_status("USB tripwire armed");
                true
            }
            Err(error) => {
                let message =
                    format!("USB tripwire unavailable: {error}; refusing to start a session");
                self.state.set_session_status(message.clone());
                self.state.add_chat(ChatParty::System, message);
                false
            }
        }
    }

    fn ensure_tripwire_armed(&mut self) -> bool {
        match &self.tripwire_trigger {
            Some(trigger) if !trigger.is_fired() => true,
            // Never replace a fired trigger while its panic event is pending.
            Some(_) => false,
            None => self.arm_tripwire(),
        }
    }

    fn disarm_tripwire(&mut self) {
        if let Some(task) = self.tripwire_task.take() {
            task.abort();
        }
        self.tripwire_trigger = None;
        self.state.set_tripwire_armed(false);
    }

    fn panic(&mut self) -> Task<Message> {
        if self.state.panic_triggered() {
            return Task::none();
        }
        self.invalidate_file_loads();
        self.disarm_tripwire();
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
    let endpoints = [parse(parts[0])?, parse(parts[1])?, parse(parts[2])?];
    validate_mailbox_endpoints(&endpoints).ok()?;
    Some(endpoints)
}

async fn bootstrap() -> BootReport {
    // No eager Tor bootstrap: it costs seconds and network traffic before the
    // user even asked for a Tor room, and it would create (then discard) a
    // whole Arti client. The transport is started only when a Tor room opens.
    BootReport {
        tor_ready: false,
        cage: None,
        anti_screenshot: false,
    }
}

/// Reads, size-checks and CDR-sanitises a local file on a blocking worker.
pub async fn load_file(path: PathBuf) -> Result<Arc<LoadedFile>, String> {
    tokio::task::spawn_blocking(move || {
        let mut file = OpenOptions::new()
            .read(true)
            .open(&path)
            .map_err(|error| error.to_string())?;
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        if !metadata.file_type().is_file() {
            return Err("only regular files can be loaded".to_owned());
        }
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
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            usize::try_from(metadata.len())
                .unwrap_or(MAX_INPUT_BYTES)
                .min(MAX_INPUT_BYTES),
        ));
        (&mut file)
            .take(MAX_INPUT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(format!(
                "file is larger than the {} MiB CDR limit",
                MAX_INPUT_BYTES / (1024 * 1024)
            ));
        }
        let kind = CdrKind::detect(&bytes);
        let original = SecretVec::from_slice(&bytes).map_err(|error| error.to_string())?;
        let output = CdrEngine::sanitize(&bytes, kind).map_err(|error| error.to_string())?;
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

#[cfg(test)]
#[path = "app_tests.rs"]
mod tests;
