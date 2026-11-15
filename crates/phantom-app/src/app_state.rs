//! Testable UI state machine.
//!
//! The state machine is deliberately independent from `iced` widgets so that
//! focus-loss wiping, keypad scrambling and panic wipes can be verified in
//! unit tests.

use std::sync::Arc;

use phantom_crypto::handshake::SasCode;
use phantom_crypto::RoomCode;
use phantom_mem::{
    active_memory_tier, MemorySecurityTier, RamVault, SecretVec, DEFAULT_VAULT_QUOTA_BYTES,
};
use phantom_net::MetronomeGear;
use phantom_wasm_cdr::CdrKind;
use rand::RngExt;
use zeroize::{Zeroize, Zeroizing};

/// Maximum number of retained chat lines.
pub const MAX_CHAT_LINES: usize = 512;

/// Screens of the boot → pairing → SAS → workspace flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Screen {
    /// Boot / transport initialisation.
    Boot,
    /// Room code generation or entry.
    ScrambledPairing,
    /// Blocking SAS verification gate.
    SasVerify,
    /// Bunker workspace.
    BunkerWorkspace,
}

/// Pairing role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PairingRole {
    /// Host generating the room code.
    Host,
    /// Joiner entering the room code.
    Joiner,
}

/// Events that can affect the UI state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    /// The main window lost focus.
    WindowUnfocused,
    /// The main window was minimised.
    WindowMinimised,
    /// The user pressed a scrambled keypad button.
    KeypadPressed(u16),
    /// The user pressed a scrambled word button.
    WordPressed(usize),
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
    /// Landlock/Seccomp cage engaged.
    pub cage_ready: bool,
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

/// Keypad input failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeypadError {
    #[error("digit out of range")]
    InvalidDigit,
}

/// Scrambled numeric keypad.
pub struct ScrambledKeypad {
    order: [u8; 10],
    entered: String,
    presses: u64,
}

impl ScrambledKeypad {
    /// Creates a keypad with a fresh random order.
    #[must_use]
    pub fn new() -> Self {
        let mut keypad = Self {
            order: shuffled_digits(),
            entered: String::new(),
            presses: 0,
        };
        keypad.reshuffle();
        keypad
    }

    /// Current button order.
    #[must_use]
    pub const fn order(&self) -> &[u8; 10] {
        &self.order
    }

    /// Digits entered so far.
    #[must_use]
    pub fn entered(&self) -> &str {
        &self.entered
    }

    /// Number of presses.
    #[must_use]
    pub const fn presses(&self) -> u64 {
        self.presses
    }

    /// Records a digit and reshuffles the keypad.
    pub fn press(&mut self, digit: u16) -> Result<(), KeypadError> {
        let digit = u8::try_from(digit).map_err(|_| KeypadError::InvalidDigit)?;
        if digit > 9 {
            return Err(KeypadError::InvalidDigit);
        }
        self.entered.push(char::from(b'0' + digit));
        self.presses = self.presses.wrapping_add(1);
        self.reshuffle();
        Ok(())
    }

    /// Clears the entered digits and reshuffles.
    pub fn clear(&mut self) {
        self.entered.zeroize();
        self.reshuffle();
    }

    fn reshuffle(&mut self) {
        let mut next = shuffled_digits();
        if next == self.order {
            next.rotate_left(1);
        }
        self.order = next;
    }
}

impl Default for ScrambledKeypad {
    fn default() -> Self {
        Self::new()
    }
}

/// Scrambled word picker for the five code words.
#[derive(Default)]
pub struct ScrambledWordPicker {
    words: Vec<&'static str>,
    order: Vec<usize>,
    selected: Vec<&'static str>,
}

impl ScrambledWordPicker {
    /// Builds a picker from a room code.
    #[must_use]
    pub fn from_code(code: &RoomCode) -> Self {
        let words = code.word_strings().to_vec();
        let order = (0..words.len()).collect();
        let mut picker = Self {
            words,
            order,
            selected: Vec::new(),
        };
        picker.reshuffle();
        picker
    }

    /// Words available for selection.
    #[must_use]
    pub fn words(&self) -> &[&'static str] {
        &self.words
    }

    /// Current display order.
    #[must_use]
    pub fn order(&self) -> &[usize] {
        &self.order
    }

    /// Selected words.
    #[must_use]
    pub fn selected(&self) -> &[&'static str] {
        &self.selected
    }

    /// Selects a word by display position and reshuffles.
    pub fn press(&mut self, position: usize) -> Option<&'static str> {
        let word_index = *self.order.get(position)?;
        let word = *self.words.get(word_index)?;
        self.selected.push(word);
        self.reshuffle();
        Some(word)
    }

    /// Clears the selection and reshuffles.
    pub fn clear(&mut self) {
        self.selected.clear();
        self.reshuffle();
    }

    fn reshuffle(&mut self) {
        let len = self.order.len();
        if len < 2 {
            return;
        }
        let mut next: Vec<usize> = (0..len).collect();
        let mut rng = rand::rng();
        for index in (1..len).rev() {
            let swap = rng.random_range(0..=index);
            next.swap(index, swap);
        }
        if next == self.order {
            next.rotate_left(1);
        }
        self.order = next;
    }
}

/// UI state machine.
pub struct AppState {
    screen: Screen,
    memory_tier: MemorySecurityTier,
    boot_report: BootReport,
    pairing_role: PairingRole,
    room_code: Option<RoomCode>,
    decoy_code: Option<RoomCode>,
    code_input: String,
    pairing_error: Option<String>,
    keypad: ScrambledKeypad,
    word_picker: ScrambledWordPicker,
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
    tor_join_input: String,
    tor_join_string: String,
}

impl AppState {
    /// Creates the UI state and its in-RAM vault.
    pub fn new() -> Result<Self, phantom_mem::VaultError> {
        Ok(Self {
            screen: Screen::Boot,
            memory_tier: active_memory_tier(),
            boot_report: BootReport::default(),
            pairing_role: PairingRole::Host,
            room_code: None,
            decoy_code: None,
            code_input: String::new(),
            pairing_error: None,
            keypad: ScrambledKeypad::new(),
            word_picker: ScrambledWordPicker::default(),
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
            tor_join_input: String::new(),
            tor_join_string: String::new(),
        })
    }

    /// Applies an event.
    pub fn update(&mut self, event: AppEvent) {
        match event {
            AppEvent::WindowUnfocused | AppEvent::WindowMinimised => self.close_preview(),
            AppEvent::KeypadPressed(digit) => {
                let _ = self.keypad.press(digit);
            }
            AppEvent::WordPressed(position) => {
                if let Some(word) = self.word_picker.press(position) {
                    if !self.code_input.is_empty() {
                        self.code_input.push('-');
                    }
                    self.code_input.push_str(word);
                }
            }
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

    /// Pairing role.
    #[must_use]
    pub const fn pairing_role(&self) -> PairingRole {
        self.pairing_role
    }

    /// Sets the pairing role.
    pub fn set_pairing_role(&mut self, role: PairingRole) {
        self.pairing_role = role;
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
        let code = RoomCode::generate();
        self.word_picker = ScrambledWordPicker::from_code(&code);
        self.room_code = Some(code);
        self.keypad.clear();
        self.pairing_error = None;
    }

    /// Generates a fresh decoy code.
    pub fn generate_decoy_code(&mut self) {
        self.decoy_code = Some(RoomCode::generate());
    }

    /// Current code input.
    #[must_use]
    pub fn code_input(&self) -> &str {
        &self.code_input
    }

    /// Updates the code input.
    pub fn set_code_input(&mut self, value: String) {
        self.code_input = value;
    }

    /// Parses the entered code and advances to the SAS gate.
    pub fn parse_code(&mut self) {
        match RoomCode::parse(&self.code_input) {
            Ok(code) => {
                self.word_picker = ScrambledWordPicker::from_code(&code);
                self.room_code = Some(code);
                self.pairing_error = None;
            }
            Err(error) => self.pairing_error = Some(error.to_string()),
        }
    }

    /// Opens the blocking SAS gate for the current room code.
    pub fn begin_sas_gate(&mut self) {
        if self.room_code.is_none() {
            return;
        }
        if self.sas.is_some() {
            self.screen = Screen::SasVerify;
            return;
        }
        // A fixed demo SAS is only acceptable in debug builds. In release a
        // room without a real handshake has no SAS and cannot open the gate.
        #[cfg(debug_assertions)]
        {
            self.sas = Some(demo_sas());
            self.screen = Screen::SasVerify;
        }
        #[cfg(not(debug_assertions))]
        {
            self.pairing_error = Some("no active session: SAS is not available".to_owned());
        }
    }

    /// Installs the SAS produced by the real handshake and opens the gate.
    pub fn set_sas(&mut self, sas: SasCode) {
        self.sas = Some(sas);
        self.local_sas_confirmed = false;
        self.peer_sas_confirmed = false;
        self.screen = Screen::SasVerify;
    }

    /// Pairing error, if any.
    #[must_use]
    pub fn pairing_error(&self) -> Option<&str> {
        self.pairing_error.as_deref()
    }

    /// Scrambled keypad.
    #[must_use]
    pub const fn keypad(&self) -> &ScrambledKeypad {
        &self.keypad
    }

    /// Scrambled word picker.
    #[must_use]
    pub const fn word_picker(&self) -> &ScrambledWordPicker {
        &self.word_picker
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
            self.screen = Screen::BunkerWorkspace;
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

    /// Tor join string entered by the joiner.
    #[must_use]
    pub fn tor_join_input(&self) -> &str {
        &self.tor_join_input
    }

    /// Updates the Tor join string input.
    pub fn set_tor_join_input(&mut self, value: String) {
        self.tor_join_input = value;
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
        self.word_picker = ScrambledWordPicker::from_code(&code);
        self.room_code = Some(code);
        self.code_input = code.as_string();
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

    /// Zeroizes every secret-bearing field except the vault (handled by the
    /// caller) so both panic and normal process exit leave no plaintext behind.
    fn wipe_sensitive(&mut self) {
        self.room_code = None;
        self.decoy_code = None;
        self.code_input.zeroize();
        if let Some(error) = self.pairing_error.as_mut() {
            error.zeroize();
        }
        self.pairing_error = None;
        self.chat_input.zeroize();
        self.session_status.zeroize();
        self.mailboxes_input.zeroize();
        self.tor_join_input.zeroize();
        self.tor_join_string.zeroize();
        self.keypad.clear();
        self.word_picker.clear();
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

#[cfg(debug_assertions)]
fn demo_sas() -> SasCode {
    SasCode {
        emoji_indices: [0, 1, 2, 3, 4, 5],
        digits: [1, 2, 3, 4, 5, 6],
    }
}

fn shuffled_digits() -> [u8; 10] {
    let mut order = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let mut rng = rand::rng();
    for index in (1..order.len()).rev() {
        let swap = rng.random_range(0..=index);
        order.swap(index, swap);
    }
    order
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
    fn scrambled_keypad_order_changes_on_every_press() {
        let mut keypad = ScrambledKeypad::new();
        for digit in 0..10u16 {
            let before = *keypad.order();
            keypad.press(digit).expect("press");
            let after = *keypad.order();
            assert_ne!(before, after, "keypad order did not change");
        }
        assert_eq!(keypad.entered(), "0123456789");
        assert_eq!(keypad.presses(), 10);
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
