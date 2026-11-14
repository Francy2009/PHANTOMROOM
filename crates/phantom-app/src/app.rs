//! `iced` application glue.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use iced::widget::container;
use iced::{Element, Length, Subscription, Task, Theme};
use phantom_mem::{engage_zero_disk_cage, SecretVec};
use phantom_net::{ArtiTorProvider, MetronomeGear, TunnelSender};
use phantom_wasm_cdr::{CdrEngine, CdrKind};
use zeroize::Zeroize;

use crate::app_state::{AppEvent, AppState, BootReport, ChatParty, PairingRole, Screen};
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
    /// Sanitised payload.
    pub payload: Arc<SecretVec>,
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
    /// Simulate the peer SAS confirmation.
    PeerConfirmSas,
    /// Chat input changed.
    ChatInputChanged(String),
    /// Send the chat input.
    SendChat,
    /// Change the metronome gear.
    SetGear(MetronomeGear),
    /// Toggle the USB tripwire.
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
    AntiScreenshotApplied(bool),
}

/// Application state.
pub struct PhantomApp {
    state: AppState,
    tunnel_sender: Option<TunnelSender>,
}

impl PhantomApp {
    /// Boots the secure state and starts the async bootstrap task.
    pub fn boot() -> (Self, Task<Message>) {
        let state = AppState::new().expect("RAM vault");
        (
            Self {
                state,
                tunnel_sender: None,
            },
            Task::perform(bootstrap(), Message::BootCompleted),
        )
    }

    /// Handles a UI message.
    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::BootCompleted(mut report) => {
                report.cage_ready = engage_zero_disk_cage().is_ok();
                report.anti_screenshot = self.state.boot_report().anti_screenshot;
                self.state.set_boot_report(report);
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
            Message::CodeInputChanged(value) => {
                self.state.set_code_input(value);
                Task::none()
            }
            Message::ParseCode => {
                self.state.parse_code();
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
                self.state.begin_sas_gate();
                Task::none()
            }
            Message::ConfirmSas => {
                self.state.update(AppEvent::SasConfirmed);
                Task::none()
            }
            Message::PeerConfirmSas => {
                self.state.update(AppEvent::PeerSasConfirmed);
                Task::none()
            }
            Message::ChatInputChanged(value) => {
                self.state.set_chat_input(value);
                Task::none()
            }
            Message::SendChat => {
                self.state.send_chat();
                Task::none()
            }
            Message::SetGear(gear) => {
                self.state.set_gear(gear);
                Task::none()
            }
            Message::TripwireToggled(armed) => {
                self.state.set_tripwire_armed(armed);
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
                Task::none()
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
                            Ok(id) => self.state.open_file_preview(id),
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
            iced::window::Event::FileDropped(path) => {
                Task::perform(load_file(path), Message::FileLoaded)
            }
            _ => Task::none(),
        }
    }

    fn panic(&mut self) -> Task<Message> {
        self.state.update(AppEvent::PanicRequested);
        if let Some(sender) = self.tunnel_sender.clone() {
            let cell = phantom_crypto::pq_ratchet::RatchetCell::new(
                phantom_crypto::pq_ratchet::CELL_PANIC_WIPE,
                0,
                Vec::new(),
            )
            .ok();
            Task::perform(
                async move {
                    if let Some(cell) = cell {
                        let _ = tokio::time::timeout(Duration::from_millis(50), sender.send(cell))
                            .await;
                    }
                    std::process::abort();
                },
                |_| Message::Tick,
            )
        } else {
            std::process::abort();
        }
    }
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
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_owned());
        let mut bytes = std::fs::read(&path).map_err(|error| error.to_string())?;
        let kind = CdrKind::detect(&bytes);
        let output = CdrEngine::sanitize(&bytes, kind).map_err(|error| error.to_string())?;
        bytes.zeroize();
        Ok(Arc::new(LoadedFile {
            name,
            kind,
            width: output.width,
            height: output.height,
            payload: Arc::new(output.payload),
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
