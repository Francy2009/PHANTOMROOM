//! Testable UI state machine.
//!
//! The state machine is deliberately independent from the terminal, so that
//! focus-loss wiping and panic wipes can be verified in unit tests.

use std::sync::Arc;

use phantom_crypto::handshake::SasCode;
use phantom_crypto::RoomCode;
use phantom_mem::{RamVault, SecretVec, DEFAULT_VAULT_QUOTA_BYTES};
use phantom_net::{IncomingFile, MetronomeGear};
use phantom_wasm_cdr::CdrKind;
use zeroize::{Zeroize, Zeroizing};

use crate::session::MAX_CHAT_BYTES;

/// Maximum number of retained chat lines.
pub const MAX_CHAT_LINES: usize = 512;

/// Longest code that can be typed, in bytes: twice what is needed.
pub const MAX_CODE_INPUT_BYTES: usize = 256;

/// Text being typed. It has its place in memory from the beginning: growing
/// would leave a copy of it behind, and nobody would wipe that one.
pub struct Typed {
    text: Zeroizing<String>,
    limit: usize,
}

impl Typed {
    fn new(limit: usize) -> Self {
        Self {
            text: Zeroizing::new(String::with_capacity(limit)),
            limit,
        }
    }

    /// Adds `text` at the end, if all of it fits. Returns whether it did.
    pub fn push(&mut self, text: &str) -> bool {
        let fits = text.len() <= self.limit - self.text.len();
        if fits {
            self.text.push_str(text);
        }
        fits
    }

    /// Removes the last character.
    pub fn pop(&mut self) {
        self.text.pop();
    }

    /// Puts `text` in place of what was there, if it fits. Returns whether it
    /// did.
    pub fn replace(&mut self, text: &str) -> bool {
        let fits = text.len() <= self.limit;
        if fits {
            self.clear();
            self.text.push_str(text);
        }
        fits
    }

    /// Wipes it.
    pub fn clear(&mut self) {
        self.text.zeroize();
    }
}

/// Screens of the linear flow: home → room → verify → chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Screen {
    /// Choose "go online" or "connect".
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
    /// The local user confirmed the SAS.
    SasConfirmed,
    /// The remote peer confirmed the SAS.
    PeerSasConfirmed,
    /// The emergency panic shortcut was pressed.
    PanicRequested,
    /// Metronome heartbeat.
    Tick,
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

/// What is known of something sent to the other person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Delivery {
    /// Sent, not confirmed yet.
    Travelling,
    /// The other person's app has shown (a message) or stored (a file) it.
    Delivered,
    /// It did not leave, or was refused, or nobody confirmed it in time.
    Failed,
}

/// Something sent to the other person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outgoing {
    /// Number given by the session.
    pub id: u64,
    /// What became of it.
    pub delivery: Delivery,
}

impl Outgoing {
    /// Just sent.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self {
            id,
            delivery: Delivery::Travelling,
        }
    }

    fn is_travelling(&self) -> bool {
        self.delivery == Delivery::Travelling
    }
}

/// What became of a file of the other person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileCard {
    /// It is among the files, with this vault identifier.
    Kept(u64),
    /// It did not arrive, for this reason.
    Missed(&'static str),
}

/// Ephemeral chat line.
#[derive(Debug)]
pub struct ChatLine {
    /// Author.
    pub from: ChatParty,
    /// Zeroizing text. For a file of the other person, its name.
    pub text: Zeroizing<String>,
    /// Present on what this side sent.
    pub outgoing: Option<Outgoing>,
    /// Present on a file of the other person.
    pub file: Option<FileCard>,
}

impl ChatLine {
    /// Creates a chat line.
    #[must_use]
    pub fn new(from: ChatParty, text: impl Into<String>) -> Self {
        Self {
            from,
            text: Zeroizing::new(text.into()),
            outgoing: None,
            file: None,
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
    /// Bytes kept: the text, or the pixels of an image.
    pub size: usize,
    /// Present on what this side sent.
    pub outgoing: Option<Outgoing>,
    /// It has been looked at.
    pub opened: bool,
}

impl FileEntry {
    /// It comes from the other person, and nobody has looked at it yet.
    #[must_use]
    pub const fn is_new(&self) -> bool {
        self.outgoing.is_none() && !self.opened
    }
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
    room_code: Option<RoomCode>,
    join_input: Typed,
    /// The current room is a join (true) or a host (false).
    joining: bool,
    sas: Option<SasCode>,
    local_sas_confirmed: bool,
    peer_sas_confirmed: bool,
    chat: Vec<ChatLine>,
    chat_input: Typed,
    files: Vec<FileEntry>,
    incoming: Option<IncomingFile>,
    next_file_id: u64,
    vault: RamVault,
    preview: Option<PreviewBuffer>,
    preview_wiped: bool,
    gear: MetronomeGear,
    heartbeat: u64,
    tripwire_armed: bool,
    panic_triggered: bool,
    session_active: bool,
}

impl AppState {
    /// Creates the UI state and its in-RAM vault.
    pub fn new() -> Result<Self, phantom_mem::VaultError> {
        Ok(Self {
            screen: Screen::Home,
            room_code: None,
            join_input: Typed::new(MAX_CODE_INPUT_BYTES),
            joining: false,
            sas: None,
            local_sas_confirmed: false,
            peer_sas_confirmed: false,
            chat: Vec::new(),
            chat_input: Typed::new(MAX_CHAT_BYTES),
            files: Vec::new(),
            incoming: None,
            next_file_id: 1,
            vault: RamVault::new(DEFAULT_VAULT_QUOTA_BYTES)?,
            preview: None,
            preview_wiped: false,
            gear: MetronomeGear::Balanced,
            heartbeat: 0,
            tripwire_armed: false,
            panic_triggered: false,
            session_active: false,
        })
    }

    /// Applies an event.
    pub fn update(&mut self, event: AppEvent) {
        match event {
            AppEvent::WindowUnfocused => self.close_preview(),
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

    /// Generated room code.
    #[must_use]
    pub fn room_code(&self) -> Option<&RoomCode> {
        self.room_code.as_ref()
    }

    /// Generates a fresh room code.
    pub fn generate_code(&mut self) {
        self.room_code = Some(RoomCode::generate());
    }

    /// Code being typed on the "connect" page.
    #[must_use]
    pub fn join_input(&self) -> &str {
        &self.join_input.text
    }

    /// Changes the code being typed.
    pub const fn join_input_mut(&mut self) -> &mut Typed {
        &mut self.join_input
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

    /// Installs the SAS produced by the real handshake and opens the gate. The
    /// code is of no use any more.
    pub fn set_sas(&mut self, sas: SasCode) {
        self.room_code = None;
        self.join_input.clear();
        self.sas = Some(sas);
        self.local_sas_confirmed = false;
        self.peer_sas_confirmed = false;
        self.screen = Screen::Verify;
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
        &self.chat_input.text
    }

    /// Changes the chat input.
    pub const fn chat_input_mut(&mut self) -> &mut Typed {
        &mut self.chat_input
    }

    /// Moves the chat input, sent by the session with number `id`, to the
    /// conversation.
    pub fn send_chat(&mut self, id: u64) {
        if !self.session_active {
            return;
        }
        let text = self.chat_input().trim().to_owned();
        if text.is_empty() {
            return;
        }
        self.add_chat(ChatParty::Local, text);
        if let Some(line) = self.chat.last_mut() {
            line.outgoing = Some(Outgoing::new(id));
        }
        self.chat_input.clear();
    }

    /// The other person has every message up to number `last`, included.
    pub fn chat_delivered(&mut self, last: u64) {
        for sent in self.chat.iter_mut().filter_map(|l| l.outgoing.as_mut()) {
            if sent.id <= last && sent.is_travelling() {
                sent.delivery = Delivery::Delivered;
            }
        }
    }

    /// Message number `id` never left.
    pub fn chat_not_sent(&mut self, id: u64) {
        for sent in self.chat.iter_mut().filter_map(|l| l.outgoing.as_mut()) {
            if sent.id == id {
                sent.delivery = Delivery::Failed;
            }
        }
    }

    /// What became of file number `id`. Returns its name, if it was kept.
    pub fn file_outcome(&mut self, id: u64, delivery: Delivery) -> Option<&str> {
        let file = self
            .files
            .iter_mut()
            .find(|file| file.outgoing.is_some_and(|sent| sent.id == id))?;
        file.outgoing = Some(Outgoing { id, delivery });
        Some(&file.name)
    }

    /// Messages and files sent and not confirmed yet.
    #[must_use]
    pub fn travelling(&self) -> usize {
        let chat = self.chat.iter().filter_map(|line| line.outgoing);
        let files = self.files.iter().filter_map(|file| file.outgoing);
        chat.chain(files).filter(Outgoing::is_travelling).count()
    }

    /// Appends a chat line.
    pub fn add_chat(&mut self, from: ChatParty, text: impl Into<String>) {
        if self.chat.len() >= MAX_CHAT_LINES {
            self.chat.remove(0);
        }
        self.chat.push(ChatLine::new(from, text));
    }

    /// Appends what became of the other person's file called `name`.
    pub fn add_file_card(&mut self, name: String, card: FileCard) {
        self.add_chat(ChatParty::Peer, name);
        if let Some(line) = self.chat.last_mut() {
            line.file = Some(card);
        }
    }

    /// The file of the other person that is arriving.
    #[must_use]
    pub const fn incoming(&self) -> Option<&IncomingFile> {
        self.incoming.as_ref()
    }

    /// Changes the file that is arriving. Returns what was known of it before.
    pub fn set_incoming(&mut self, file: Option<IncomingFile>) -> Option<IncomingFile> {
        std::mem::replace(&mut self.incoming, file)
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
            size: payload.len(),
            outgoing: None,
            opened: false,
        });
        Ok(id)
    }

    /// Forgets a file just stored.
    pub fn discard_file(&mut self, id: u64) {
        let _ = self.vault.delete(id);
        self.files.retain(|file| file.id != id);
    }

    /// Marks a stored file as sent by the session with number `sent`.
    pub fn mark_file_sent(&mut self, id: u64, sent: u64) {
        if let Some(file) = self.files.iter_mut().find(|file| file.id == id) {
            file.outgoing = Some(Outgoing::new(sent));
        }
    }

    /// Opens a focus-locked preview for a stored file.
    pub fn open_file_preview(&mut self, id: u64) {
        let Some(entry) = self.files.iter_mut().find(|file| file.id == id) else {
            return;
        };
        let (kind, width, height) = (entry.kind, entry.width, entry.height);
        match self.vault.checkout_ephemeral_view(id) {
            Ok(view) => {
                self.preview = Some(PreviewBuffer::new(id, kind, width, height, view));
                self.preview_wiped = false;
                entry.opened = true;
            }
            Err(_) => self.add_chat(ChatParty::System, "Non riesco ad aprire il file."),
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

    /// Whether a real peer session is active.
    #[must_use]
    pub const fn session_active(&self) -> bool {
        self.session_active
    }

    /// Marks a real peer session as active or closed.
    pub fn set_session_active(&mut self, active: bool) {
        self.session_active = active;
    }

    /// Installs the code that was typed.
    pub fn set_room_code(&mut self, code: RoomCode) {
        self.join_input.replace(&code.as_string());
        self.room_code = Some(code);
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
    }

    /// Zeroizes every secret-bearing field except the vault (handled by the
    /// caller) so both panic and normal process exit leave no plaintext behind.
    fn wipe_sensitive(&mut self) {
        self.room_code = None;
        self.join_input.clear();
        self.chat_input.clear();
        self.chat.clear();
        for file in &mut self.files {
            file.name.zeroize();
        }
        self.files.clear();
        if let Some(mut file) = self.incoming.take() {
            file.name.zeroize();
        }
        self.preview = None;
        self.preview_wiped = true;
        self.sas = None;
        self.local_sas_confirmed = false;
        self.peer_sas_confirmed = false;
    }

    /// Vault accessor (used by the tests).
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
    fn leaving_a_room_wipes_its_state() {
        let mut state = AppState::new().expect("state");
        state.generate_code();
        assert!(state.join_input_mut().push("leftover"));
        state
            .set_sas(SasCode::new([0, 1, 2, 3, 4, 5], [1, 2, 3, 4, 5, 6]).expect("valid test SAS"));
        state.add_chat(ChatParty::Local, "secret line");
        state.set_incoming(Some(IncomingFile {
            name: "secret.txt".to_owned(),
            kind: CdrKind::Text,
            size: 2,
            received: 1,
        }));

        state.reset_room();

        assert_eq!(state.screen(), Screen::Home);
        assert!(state.room_code().is_none());
        assert!(state.sas().is_none());
        assert!(state.chat().is_empty());
        assert!(state.incoming().is_none());
        assert!(state.join_input().is_empty());
        assert!(!state.session_active());
    }

    /// What is typed never moves in memory, and nothing of it stays behind.
    #[test]
    fn typed_text_keeps_its_place_and_is_wiped() {
        let mut typed = Typed::new(16);
        let place = typed.text.as_ptr();
        assert!(typed.push("volpe panda "));
        assert!(!typed.push("gufo!"), "one byte too many");
        assert!(typed.push("gufo"));
        typed.pop();
        assert_eq!(*typed.text, "volpe panda guf");
        assert!(!typed.replace(&"a".repeat(17)));
        assert!(typed.replace("rana"));
        assert_eq!(*typed.text, "rana");
        #[cfg(target_os = "linux")]
        assert_eq!(
            crate::memory_search::bytes_at(place, 16),
            *b"rana\0\0\0\0\0\0\0\0\0\0\0\0"
        );
        typed.clear();
        #[cfg(target_os = "linux")]
        assert_eq!(crate::memory_search::bytes_at(place, 16), [0; 16]);
        assert!(typed.push("sedici caratteri"), "the same room as before");
        assert_eq!(typed.text.as_ptr(), place);
    }

    #[test]
    fn a_discarded_file_leaves_nothing() {
        let mut state = AppState::new().expect("state");
        let mut store = |name: &str| {
            let data = SecretVec::from_slice(name.as_bytes()).expect("secret");
            state
                .store_file(name.to_owned(), CdrKind::Text, 0, 0, Arc::new(data))
                .expect("store")
        };
        let (first, second) = (store("a.txt"), store("b.txt"));
        state.discard_file(second);
        assert_eq!(state.files().len(), 1);
        assert_eq!(state.files()[0].id, first);
        assert_eq!(state.vault().len(), 1);
    }

    #[test]
    fn chat_is_not_marked_sent_without_a_live_session() {
        let mut state = AppState::new().expect("state");
        assert!(state.chat_input_mut().push("not sent"));

        state.send_chat(0);

        assert!(state.chat().is_empty());
        assert_eq!(state.chat_input(), "not sent");
        state.set_session_active(true);
        state.send_chat(0);
        assert_eq!(state.chat().len(), 1);
        assert!(state.chat_input().is_empty());
    }

    #[test]
    fn ticks_follow_what_the_session_reports() {
        let mut state = AppState::new().expect("state");
        state.set_session_active(true);
        for id in [3, 4, 6] {
            assert!(state.chat_input_mut().push(&format!("message {id}")));
            state.send_chat(id);
            state.add_chat(ChatParty::Peer, "answer");
        }
        let data = Arc::new(SecretVec::from_slice(b"file").expect("secret"));
        let file = state
            .store_file("a.txt".to_owned(), CdrKind::Text, 0, 0, data)
            .expect("store");
        assert_eq!(state.travelling(), 3, "a received file is not travelling");
        state.mark_file_sent(file, 5);
        assert_eq!(state.travelling(), 4);

        let ticks = |state: &AppState| -> Vec<Delivery> {
            let lines = state.chat().iter();
            lines.filter_map(|l| Some(l.outgoing?.delivery)).collect()
        };
        state.chat_not_sent(3);
        state.chat_delivered(4);
        assert_eq!(
            ticks(&state),
            [Delivery::Failed, Delivery::Delivered, Delivery::Travelling],
            "what never left cannot be delivered"
        );
        assert_eq!(state.travelling(), 2);
        assert_eq!(state.file_outcome(9, Delivery::Delivered), None);
        assert_eq!(state.file_outcome(5, Delivery::Delivered), Some("a.txt"));
        assert_eq!(state.travelling(), 1);
    }

    #[test]
    fn leaving_a_room_empties_the_vault() {
        let mut state = AppState::new().expect("state");
        let payload = SecretVec::from_slice(b"room file").expect("secret");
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
