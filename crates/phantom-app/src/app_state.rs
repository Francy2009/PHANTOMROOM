//! Testable UI state machine.
//!
//! The state machine is deliberately independent from `iced` widgets so that
//! focus-loss wiping, keypad scrambling and panic wipes can be verified in
//! unit tests.

use std::sync::Arc;

use phantom_crypto::handshake::SasCode;
use phantom_crypto::RoomCode;
use phantom_mem::{
    active_memory_tier, CageReport, MemorySecurityTier, RamVault, SecretVec,
    DEFAULT_VAULT_QUOTA_BYTES,
};
use phantom_net::MetronomeGear;
use phantom_wasm_cdr::CdrKind;
use zeroize::{Zeroize, Zeroizing};

/// Maximum number of retained chat lines.
pub const MAX_CHAT_LINES: usize = 512;

/// Screens of the linear flow: boot → home → room → verify → chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Screen {
    /// Boot / transport initialisation.
    Boot,
    /// Choose "create" or "join".
    Home,
    /// Host waiting with its room code, or joiner typing it.
    Room,
    /// Blocking SAS verification gate.
    Verify,
    /// Bunker workspace.
    Chat,
}

/// Events that can affect the UI state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    /// The main window lost focus.
    WindowUnfocused,
    /// The main window was minimised.
    WindowMinimised,
    /// The local user confirmed the SAS.
    SasConfirmed,
    /// The remote peer confirmed the SAS.
    PeerSasConfirmed,
    /// The emergency panic shortcut was pressed.
    PanicRequested,
    /// Metronome heartbeat.
    Tick,
}

/// Boot progress reported by the async bootstrap task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BootReport {
    /// Arti bootstrapped successfully.
    pub tor_ready: bool,
    /// Full kernel-cage report, absent until the cage probe completes.
    pub cage: Option<CageReport>,
    /// Windows capture exclusion applied.
    pub anti_screenshot: bool,
}

/// Chat author.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChatParty {
    /// Local user.
    Local,
    /// Remote peer.
    Peer,
    /// System notice.
    System,
}

impl ChatParty {
    /// Display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "you",
            Self::Peer => "peer",
            Self::System => "system",
        }
    }
}

/// Ephemeral chat line.
#[derive(Debug)]
pub struct ChatLine {
    /// Author.
    pub from: ChatParty,
    /// Zeroizing text.
    pub text: Zeroizing<String>,
}

impl ChatLine {
    /// Creates a chat line.
    #[must_use]
    pub fn new(from: ChatParty, text: impl Into<String>) -> Self {
        Self {
            from,
            text: Zeroizing::new(text.into()),
        }
    }

    /// Text view.
    #[must_use]
    pub fn text(&self) -> &str {
        self.text.as_str()
    }
}

/// A file stored in the RAM vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Vault identifier.
    pub id: u64,
    /// Sanitised base name.
    pub name: String,
    /// Content class.
    pub kind: CdrKind,
    /// Image width (0 for text).
    pub width: u32,
    /// Image height (0 for text).
    pub height: u32,
}

/// Decrypted, focus-locked preview buffer.
pub struct PreviewBuffer {
    id: u64,
    kind: CdrKind,
    width: u32,
    height: u32,
    data: SecretVec,
}

impl PreviewBuffer {
    /// Builds a preview buffer.
    #[must_use]
    pub fn new(id: u64, kind: CdrKind, width: u32, height: u32, data: SecretVec) -> Self {
        Self {
            id,
            kind,
            width,
            height,
            data,
        }
    }

    /// Vault identifier.
    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Content class.
    #[must_use]
    pub const fn kind(&self) -> CdrKind {
        self.kind
    }

    /// Image width.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Image height.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Raw sanitised bytes.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        self.data.as_slice()
    }

    /// Zeroizes the buffer immediately.
    pub fn zeroize(&mut self) {
        self.data.zeroize();
    }
}

impl Drop for PreviewBuffer {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

/// UI state machine.
pub struct AppState {
    screen: Screen,
    memory_tier: MemorySecurityTier,
    boot_report: BootReport,
    room_code: Option<RoomCode>,
    decoy_code: Option<RoomCode>,
    join_input: String,
    pairing_error: Option<String>,
    /// Use Tor instead of the local TCP demo.
    use_tor: bool,
    /// Show the advanced (Tor mailboxes, addresses, decoy) options.
    advanced: bool,
    /// The current room is a join (true) or a host (false).
    joining: bool,
    sas: Option<SasCode>,
    local_sas_confirmed: bool,
    peer_sas_confirmed: bool,
    chat: Vec<ChatLine>,
    chat_input: String,
    files: Vec<FileEntry>,
    next_file_id: u64,
    vault: RamVault,
    preview: Option<PreviewBuffer>,
    preview_wiped: bool,
    gear: MetronomeGear,
    heartbeat: u64,
    tripwire_armed: bool,
    panic_triggered: bool,
    listen_addr: String,
    connect_addr: String,
    session_status: String,
    session_active: bool,
    mailboxes_input: String,
    tor_join_string: String,
}

impl AppState {
    /// Creates the UI state and its in-RAM vault.
    pub fn new() -> Result<Self, phantom_mem::VaultError> {
        Ok(Self {
            screen: Screen::Boot,
            memory_tier: active_memory_tier(),
            boot_report: BootReport::default(),
            room_code: None,
            decoy_code: None,
            join_input: String::new(),
            pairing_error: None,
            use_tor: false,
            advanced: false,
            joining: false,
            sas: None,
            local_sas_confirmed: false,
            peer_sas_confirmed: false,
            chat: Vec::new(),
            chat_input: String::new(),
            files: Vec::new(),
            next_file_id: 1,
            vault: RamVault::new(DEFAULT_VAULT_QUOTA_BYTES)?,
            preview: None,
            preview_wiped: false,
            gear: MetronomeGear::Balanced,
            heartbeat: 0,
            tripwire_armed: false,
            panic_triggered: false,
            listen_addr: "127.0.0.1:9000".to_owned(),
            connect_addr: "127.0.0.1:9000".to_owned(),
            session_status: "no session".to_owned(),
            session_active: false,
            mailboxes_input: "127.0.0.1:7001,127.0.0.1:7002,127.0.0.1:7003".to_owned(),
            tor_join_string: String::new(),
        })
    }

    /// Applies an event.
    pub fn update(&mut self, event: AppEvent) {
        match event {
            AppEvent::WindowUnfocused | AppEvent::WindowMinimised => self.close_preview(),
            AppEvent::SasConfirmed => self.confirm_sas(),
            AppEvent::PeerSasConfirmed => self.peer_confirm_sas(),
            AppEvent::PanicRequested => self.panic(),
            AppEvent::Tick => self.heartbeat = self.heartbeat.wrapping_add(1),
        }
    }

    /// Current screen.
    #[must_use]
    pub const fn screen(&self) -> Screen {
        self.screen
    }

    /// Switches screen.
    pub fn set_screen(&mut self, screen: Screen) {
        self.screen = screen;
    }

    /// Active memory tier.
    #[must_use]
    pub const fn memory_tier(&self) -> MemorySecurityTier {
        self.memory_tier
    }

    /// Boot report.
    #[must_use]
    pub const fn boot_report(&self) -> BootReport {
        self.boot_report
    }

    /// Updates the boot report.
    pub fn set_boot_report(&mut self, report: BootReport) {
        self.boot_report = report;
    }

    /// Generated room code.
    #[must_use]
    pub fn room_code(&self) -> Option<&RoomCode> {
        self.room_code.as_ref()
    }

    /// Optional decoy code.
    #[must_use]
    pub fn decoy_code(&self) -> Option<&RoomCode> {
        self.decoy_code.as_ref()
    }

    /// Generates a fresh room code.
    pub fn generate_code(&mut self) {
        self.room_code = Some(RoomCode::generate());
        self.pairing_error = None;
    }

    /// Generates a fresh decoy code.
    pub fn generate_decoy_code(&mut self) {
        self.decoy_code = Some(RoomCode::generate());
    }

    /// Text typed in the single "join" field: a room code or a PHANTOM1 bundle.
    #[must_use]
    pub fn join_input(&self) -> &str {
        &self.join_input
    }

    /// Updates the join field.
    pub fn set_join_input(&mut self, value: String) {
        self.join_input = value;
    }

    /// Parses the join field.
    ///
    /// Returns `None` when the input is invalid (the error is stored for the
    /// UI), `Some(None)` for a plain room code and `Some(Some(mailboxes))` when
    /// a `PHANTOM1|...` bundle was pasted, so the caller can pick the transport
    /// from the same single field.
    pub fn submit_join(&mut self) -> Option<Option<[phantom_net::MailboxEndpoint; 3]>> {
        let input = self.join_input.trim().to_owned();
        if input.starts_with(crate::session::TOR_JOIN_PREFIX) {
            match input.parse::<crate::session::TorJoinInfo>() {
                Ok(join) => {
                    self.room_code = Some(join.code);
                    self.pairing_error = None;
                    Some(Some(join.mailboxes))
                }
                Err(error) => {
                    self.pairing_error = Some(error.to_string());
                    None
                }
            }
        } else {
            match RoomCode::parse(&input) {
                Ok(code) => {
                    self.room_code = Some(code);
                    self.pairing_error = None;
                    Some(None)
                }
                Err(error) => {
                    self.pairing_error = Some(error.to_string());
                    None
                }
            }
        }
    }

    /// Whether the next room uses Tor.
    #[must_use]
    pub const fn use_tor(&self) -> bool {
        self.use_tor
    }

    /// Enables or disables Tor for the next room.
    pub fn set_use_tor(&mut self, use_tor: bool) {
        self.use_tor = use_tor;
    }

    /// Whether the current room is a join rather than a host.
    #[must_use]
    pub const fn is_joining(&self) -> bool {
        self.joining
    }

    /// Sets the host/join role of the current room.
    pub fn set_joining(&mut self, joining: bool) {
        self.joining = joining;
    }

    /// Whether the advanced options are visible.
    #[must_use]
    pub const fn advanced(&self) -> bool {
        self.advanced
    }

    /// Shows or hides the advanced options.
    pub fn set_advanced(&mut self, advanced: bool) {
        self.advanced = advanced;
    }

    /// Installs the SAS produced by the real handshake and opens the gate.
    pub fn set_sas(&mut self, sas: SasCode) {
        self.sas = Some(sas);
        self.local_sas_confirmed = false;
        self.peer_sas_confirmed = false;
        self.screen = Screen::Verify;
    }

    /// Pairing error, if any.
    #[must_use]
    pub fn pairing_error(&self) -> Option<&str> {
        self.pairing_error.as_deref()
    }

    /// SAS code.
    #[must_use]
    pub const fn sas(&self) -> Option<&SasCode> {
        self.sas.as_ref()
    }

    /// Local SAS confirmation.
    #[must_use]
    pub const fn local_sas_confirmed(&self) -> bool {
        self.local_sas_confirmed
    }

    /// Peer SAS confirmation.
    #[must_use]
    pub const fn peer_sas_confirmed(&self) -> bool {
        self.peer_sas_confirmed
    }

    /// Confirms the SAS locally.
    pub fn confirm_sas(&mut self) {
        self.local_sas_confirmed = true;
        self.maybe_enter_bunker();
    }

    /// Marks the peer SAS as confirmed.
    pub fn peer_confirm_sas(&mut self) {
        self.peer_sas_confirmed = true;
        self.maybe_enter_bunker();
    }

    fn maybe_enter_bunker(&mut self) {
        if self.local_sas_confirmed && self.peer_sas_confirmed && self.sas.is_some() {
            self.screen = Screen::Chat;
        }
    }

    /// Chat lines.
    #[must_use]
    pub fn chat(&self) -> &[ChatLine] {
        &self.chat
    }

    /// Chat input.
    #[must_use]
    pub fn chat_input(&self) -> &str {
        &self.chat_input
    }

    /// Updates the chat input.
    pub fn set_chat_input(&mut self, value: String) {
        self.chat_input = value;
    }

    /// Sends the local chat input.
    pub fn send_chat(&mut self) {
        if !self.session_active {
            return;
        }
        let text = self.chat_input.trim().to_owned();
        if text.is_empty() {
            return;
        }
        self.add_chat(ChatParty::Local, text);
        self.chat_input.clear();
    }

    /// Appends a chat line.
    pub fn add_chat(&mut self, from: ChatParty, text: impl Into<String>) {
        if self.chat.len() >= MAX_CHAT_LINES {
            self.chat.remove(0);
        }
        self.chat.push(ChatLine::new(from, text));
    }

    /// Stored files.
    #[must_use]
    pub fn files(&self) -> &[FileEntry] {
        &self.files
    }

    /// Stores a sanitised file in the vault and records its metadata.
    pub fn store_file(
        &mut self,
        name: String,
        kind: CdrKind,
        width: u32,
        height: u32,
        payload: Arc<SecretVec>,
    ) -> Result<u64, phantom_mem::VaultError> {
        let id = self.next_file_id;
        self.next_file_id = self.next_file_id.wrapping_add(1);
        self.vault.insert(id, payload.as_slice())?;
        self.files.push(FileEntry {
            id,
            name,
            kind,
            width,
            height,
        });
        Ok(id)
    }

    /// Opens a focus-locked preview for a stored file.
    pub fn open_file_preview(&mut self, id: u64) {
        let Some(entry) = self.files.iter().find(|file| file.id == id).cloned() else {
            return;
        };
        match self.vault.checkout_ephemeral_view(id) {
            Ok(view) => {
                self.preview = Some(PreviewBuffer::new(
                    id,
                    entry.kind,
                    entry.width,
                    entry.height,
                    view,
                ));
                self.preview_wiped = false;
            }
            Err(_) => self.add_chat(ChatParty::System, "preview failed"),
        }
    }

    /// Current preview.
    #[must_use]
    pub const fn preview(&self) -> Option<&PreviewBuffer> {
        self.preview.as_ref()
    }

    /// Returns `true` when the last preview was wiped by focus loss or panic.
    #[must_use]
    pub const fn preview_wiped(&self) -> bool {
        self.preview_wiped
    }

    /// Closes and zeroizes the preview.
    pub fn close_preview(&mut self) {
        if let Some(mut preview) = self.preview.take() {
            preview.zeroize();
            self.preview_wiped = true;
        }
    }

    /// Metronome gear.
    #[must_use]
    pub const fn gear(&self) -> MetronomeGear {
        self.gear
    }

    /// Sets the metronome gear.
    pub fn set_gear(&mut self, gear: MetronomeGear) {
        self.gear = gear;
    }

    /// Heartbeat counter.
    #[must_use]
    pub const fn heartbeat(&self) -> u64 {
        self.heartbeat
    }

    /// USB tripwire state.
    #[must_use]
    pub const fn tripwire_armed(&self) -> bool {
        self.tripwire_armed
    }

    /// Arms or disarms the USB tripwire.
    pub fn set_tripwire_armed(&mut self, armed: bool) {
        self.tripwire_armed = armed;
    }

    /// Local listen address.
    #[must_use]
    pub fn listen_addr(&self) -> &str {
        &self.listen_addr
    }

    /// Updates the local listen address.
    pub fn set_listen_addr(&mut self, value: String) {
        self.listen_addr = value;
    }

    /// Local connect address.
    #[must_use]
    pub fn connect_addr(&self) -> &str {
        &self.connect_addr
    }

    /// Updates the local connect address.
    pub fn set_connect_addr(&mut self, value: String) {
        self.connect_addr = value;
    }

    /// Human-readable session status.
    #[must_use]
    pub fn session_status(&self) -> &str {
        &self.session_status
    }

    /// Updates the session status.
    pub fn set_session_status(&mut self, value: impl Into<String>) {
        self.session_status = value.into();
    }

    /// Whether a real peer session is active.
    #[must_use]
    pub const fn session_active(&self) -> bool {
        self.session_active
    }

    /// Marks a real peer session as active or closed.
    pub fn set_session_active(&mut self, active: bool) {
        self.session_active = active;
    }

    /// Comma-separated mailbox endpoints for the Tor host.
    #[must_use]
    pub fn mailboxes_input(&self) -> &str {
        &self.mailboxes_input
    }

    /// Updates the mailbox endpoints input.
    pub fn set_mailboxes_input(&mut self, value: String) {
        self.mailboxes_input = value;
    }

    /// Join string produced by a Tor host.
    #[must_use]
    pub fn tor_join_string(&self) -> &str {
        &self.tor_join_string
    }

    /// Updates the host join string.
    pub fn set_tor_join_string(&mut self, value: String) {
        self.tor_join_string = value;
    }

    /// Installs a room code received from a Tor host.
    pub fn set_room_code(&mut self, code: RoomCode) {
        self.room_code = Some(code);
        self.join_input = code.as_string();
        self.pairing_error = None;
    }

    /// Returns `true` after a panic wipe.
    #[must_use]
    pub const fn panic_triggered(&self) -> bool {
        self.panic_triggered
    }

    /// Emergency wipe: seals the vault, clears chat and zeroizes the preview.
    pub fn panic(&mut self) {
        self.vault.wipe();
        self.wipe_sensitive();
        self.panic_triggered = true;
    }

    /// Leaves the current room and wipes everything room-scoped.
    ///
    /// Used by "back"/"cancel": the code, the SAS, the transcript, the files and
    /// the preview must not survive the room they belong to.
    pub fn reset_room(&mut self) {
        self.wipe_sensitive();
        if self.vault.clear().is_err() {
            self.vault.wipe();
            self.panic_triggered = true;
        }
        self.screen = Screen::Home;
        self.session_active = false;
        self.joining = false;
        self.set_session_status("no session");
    }

    /// Zeroizes every secret-bearing field except the vault (handled by the
    /// caller) so both panic and normal process exit leave no plaintext behind.
    fn wipe_sensitive(&mut self) {
        self.room_code = None;
        self.decoy_code = None;
        self.join_input.zeroize();
        if let Some(error) = self.pairing_error.as_mut() {
            error.zeroize();
        }
        self.pairing_error = None;
        self.chat_input.zeroize();
        self.session_status.zeroize();
        self.mailboxes_input.zeroize();
        self.tor_join_string.zeroize();
        self.chat.clear();
        for file in &mut self.files {
            file.name.zeroize();
        }
        self.files.clear();
        self.preview = None;
        self.preview_wiped = true;
        self.sas = None;
        self.local_sas_confirmed = false;
        self.peer_sas_confirmed = false;
    }

    /// Vault accessor (used by the workspace view and tests).
    #[must_use]
    pub const fn vault(&self) -> &RamVault {
        &self.vault
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.vault.wipe();
        self.wipe_sensitive();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_unfocused_wipes_preview() {
        let mut state = AppState::new().expect("state");
        let data = SecretVec::from_slice(b"top secret preview").expect("secret");
        state.preview = Some(PreviewBuffer::new(1, CdrKind::Text, 0, 0, data));
        state.preview_wiped = false;
        assert!(state.preview().is_some());

        state.update(AppEvent::WindowUnfocused);

        assert!(state.preview().is_none());
        assert!(state.preview_wiped());
    }

    #[test]
    fn join_accepts_a_plain_code_and_rejects_garbage() {
        let mut state = AppState::new().expect("state");
        let code = RoomCode::generate();

        state.set_join_input("not a code".to_owned());
        assert!(state.submit_join().is_none());
        assert!(state.pairing_error().is_some());
        assert!(state.room_code().is_none());

        state.set_join_input(code.as_string());
        let transport = state.submit_join().expect("valid code");
        assert!(transport.is_none(), "a plain code is a local room");
        assert_eq!(
            state.room_code().map(RoomCode::as_string),
            Some(code.as_string())
        );
        assert!(state.pairing_error().is_none());
    }

    #[test]
    fn leaving_a_room_wipes_its_state() {
        let mut state = AppState::new().expect("state");
        state.generate_code();
        state.set_join_input("leftover".to_owned());
        state.set_sas(
            SasCode::new([0, 1, 2, 3, 4, 5], [1, 2, 3, 4, 5, 6])
                .expect("valid test SAS"),
        );
        state.add_chat(ChatParty::Local, "secret line");

        state.reset_room();

        assert_eq!(state.screen(), Screen::Home);
        assert!(state.room_code().is_none());
        assert!(state.sas().is_none());
        assert!(state.chat().is_empty());
        assert!(state.join_input().is_empty());
        assert!(!state.session_active());
    }

    #[test]
    fn chat_is_not_marked_sent_without_a_live_session() {
        let mut state = AppState::new().expect("state");
        state.set_chat_input("not sent".to_owned());

        state.send_chat();

        assert!(state.chat().is_empty());
        assert_eq!(state.chat_input(), "not sent");
        state.set_session_active(true);
        state.send_chat();
        assert_eq!(state.chat().len(), 1);
        assert!(state.chat_input().is_empty());
    }

    #[test]
    fn leaving_a_room_clears_and_rekeys_the_vault() {
        let mut state = AppState::new().expect("state");
        let payload = SecretVec::from_slice(b"room file").expect("secret");
        let generation = state.vault().generation();
        let id = state
            .store_file(
                "room.txt".to_owned(),
                CdrKind::Text,
                0,
                0,
                Arc::new(payload),
            )
            .expect("store");
        assert_eq!(state.vault().len(), 1);

        state.reset_room();

        assert!(state.vault().is_empty());
        assert!(!state.vault().is_sealed());
        assert!(state.vault().generation() > generation);
        assert!(state.files().is_empty());
        assert!(matches!(
            state.vault().checkout_ephemeral_view(id),
            Err(phantom_mem::VaultError::NotFound(_))
        ));
    }

    #[test]
    fn panic_wipes_vault_chat_and_preview() {
        let mut state = AppState::new().expect("state");
        state.add_chat(ChatParty::Local, "sensitive");
        let data = SecretVec::from_slice(b"preview").expect("secret");
        state.preview = Some(PreviewBuffer::new(1, CdrKind::Text, 0, 0, data));
        state.update(AppEvent::PanicRequested);

        assert!(state.panic_triggered());
        assert!(state.chat().is_empty());
        assert!(state.preview().is_none());
        assert!(state.vault().is_sealed());
    }
}
