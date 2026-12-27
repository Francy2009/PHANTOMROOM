//! Terminal app (`phantomroom`): a full-screen, keyboard-driven UI for
//! code-only Tor sessions.
//!
//! Flow:
//!
//! 1. **Home** — "Go online" or "Connect to someone".
//! 2. **Online** — the app boots Tor in RAM, publishes an onion service whose
//!    identity is derived from a fresh room code, and shows the code words.
//!    **Connect** — the other person types those words; the `.onion` address
//!    is derived from them, so no IP address or server is involved.
//! 3. **Verify** — a pairing request arrives; both people compare six words
//!    and six digits out of band (anti man-in-the-middle) and confirm.
//! 4. **Chat** — messages and files over the isochronous PQ tunnel.
//!
//! The state machine lives in [`TuiApp`] and has no terminal dependency, so
//! it is unit-tested without a TTY; [`run`] wires it to `crossterm`.

mod cards;
mod rows;
mod view;

pub use view::end_quietly_on_internal_errors;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use phantom_crypto::code::{word_index, words_with_prefix};
use phantom_crypto::handshake::SasCode;
use phantom_crypto::multipath::{PathPolicy, PATHS, PATH_THRESHOLD};
use phantom_crypto::transcript::TranscriptFingerprint;
use phantom_crypto::RoomCode;
use phantom_mem::CageReport;
use phantom_net::{MetronomeGear, NetError, PathStatus, SILENCE_ALERT};
use phantom_tripwire::{PanicTrigger, UsbBus, UsbDeviceSource, UsbGuard, USB_POLL_INTERVAL};
use phantom_wasm_cdr::CdrKind;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use zeroize::{Zeroize, Zeroizing};

use rows::RowIndex;

use crate::app_state::{AppEvent, AppState, ChatParty, Delivery, FileCard, Screen};
use crate::cover::CoverTraffic;
use crate::observers::{Finding, Severity, DISK_KEY};
use crate::outgoing_file::{load_file, LoadedFile};
use crate::session::{
    FileFailure, OnlineOptions, ProgressStep, SessionEvent, SessionHandle, Turn, CODE_TTL,
};

/// Ticks (250 ms each) between two scans for terminal observers.
pub const OBSERVER_RESCAN_TICKS: u64 = 40;

/// Recent turns of the rotating verification, kept so that two people find one
/// in common even when the fast gears change them every few seconds.
pub const TURN_HISTORY: usize = 8;

/// Italian names of the SAS emoji, index-aligned with
/// [`phantom_crypto::handshake::SAS_EMOJI`].
pub const SAS_WORDS: [&str; 16] = [
    "volpe",
    "panda",
    "gufo",
    "polpo",
    "leone",
    "rana",
    "unicorno",
    "ape",
    "farfalla",
    "tartaruga",
    "dinosauro",
    "balena",
    "riccio",
    "pinguino",
    "lucertola",
    "delfino",
];

/// Status of the conversation when there is nothing else to say.
const CHANNEL_READY: &str = "Canale cifrato attivo.";

/// Status when the message being written cannot grow any more.
const MESSAGE_FULL: &str = "Messaggio al limite di lunghezza (circa 4000 lettere): invialo e \
                            continua in un altro.";

/// How long the question about a document waits before it takes an answer, and
/// after any key that is not one. It may open under the fingers of somebody who
/// is writing, and there is an "s" in almost every sentence.
const ANSWER_DELAY: Duration = Duration::from_secs(1);

/// Home menu entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuItem {
    /// Go online and show a fresh code.
    GoOnline,
    /// Type someone's code.
    Connect,
    /// Quit (wipes everything).
    Quit,
}

/// Home menu, in display order.
pub const MENU: [MenuItem; 3] = [MenuItem::GoOnline, MenuItem::Connect, MenuItem::Quit];

/// Pop-up shown above the current screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Overlay {
    /// Keyboard help.
    Help,
    /// Focus-locked preview of a vault file (the buffer lives in `AppState`).
    Preview {
        /// First visible row.
        scroll: usize,
    },
    /// The text of a document, and the question whether to send it.
    ConfirmDocument {
        /// First visible row.
        scroll: usize,
        /// Before this moment nobody has answered: see [`ANSWER_DELAY`].
        ready_at: Instant,
    },
    /// "Leave the conversation?" confirmation.
    ConfirmLeave,
}

/// What the main loop must do after handling an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Keep running.
    Continue,
    /// Leave cleanly (state is wiped on drop).
    Quit,
    /// Emergency: the program ends at once, and nothing of it stays in RAM.
    Abort,
    /// The same after a moment, in which the other person is told.
    AbortAfterFlush,
}

/// What a job in the background leaves for the interface.
pub enum Done {
    /// A file to send is ready, or why it cannot be sent.
    File(Result<Arc<LoadedFile>, String>),
    /// The words of the conversation, ready to be shown.
    Fingerprint(String),
}

/// Status of a code being typed on the Connect screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeHint {
    /// Fields recognised so far (slot + words).
    pub fields: usize,
    /// Index of the first unknown word, if any.
    pub unknown: Option<String>,
    /// Completions for the word being typed.
    pub suggestions: Vec<&'static str>,
    /// The code is complete and its checksum is valid.
    pub valid: bool,
}

/// Terminal application state.
pub struct TuiApp {
    state: AppState,
    cage: Option<CageReport>,
    demo: bool,
    menu: usize,
    overlay: Option<Overlay>,
    status: String,
    online: bool,
    peer_connected: bool,
    /// Rows of the conversation below the ones on the screen.
    chat_scroll: usize,
    /// Messages arrived below the ones on the screen since the last drawing.
    chat_below: usize,
    /// Documents whose text leaves only if the person says so, oldest first.
    documents: VecDeque<Arc<LoadedFile>>,
    /// The person is looking at this window, as far as the terminal says.
    focused: bool,
    /// Rows of the open preview, for the width of the last drawing.
    preview_rows: Option<RowIndex>,
    /// Rows of the preview that were on the screen.
    preview_page: usize,
    session: Option<SessionHandle>,
    session_rx: Option<mpsc::Receiver<SessionEvent>>,
    tripwire_task: Option<tokio::task::JoinHandle<()>>,
    tripwire_trigger: Option<Arc<PanicTrigger>>,
    /// What takes long, away from the interface. Each job carries the number
    /// of the room it was started in.
    jobs: JoinSet<(u64, Done)>,
    room: u64,
    /// When the published code stops being accepted (host side only).
    code_deadline: Option<Instant>,
    /// The one-shot onion service was stopped and its keys wiped.
    service_retired: bool,
    /// The peer covertly confirmed under duress.
    peer_duress: bool,
    /// Recent turns of the rotating verification, newest last.
    turns: VecDeque<Turn>,
    /// Latest conversation fingerprint.
    fingerprint: Option<TranscriptFingerprint>,
    /// What may be watching or recording this terminal.
    observers: Vec<Finding>,
    /// Rescan the system for observers periodically.
    observer_watch: bool,
    /// Constant background noise (discreet mode).
    cover: Option<CoverTraffic>,
    /// Ask for several paths (`--percorsi`).
    multipath: bool,
    /// Paths of the current session, when it uses several.
    paths: Option<PathStatus>,
    /// Asked for several paths, but the peer only allows one.
    paths_declined: bool,
    /// Nothing is arriving from the peer.
    silent: bool,
}

impl TuiApp {
    /// Builds the app. `cage` is the kernel-cage report from boot; `demo`
    /// replaces Tor with a local decoy peer (testing only).
    pub fn new(cage: Option<CageReport>, demo: bool) -> Result<Self, phantom_mem::VaultError> {
        let state = AppState::new()?;
        Ok(Self {
            state,
            cage,
            demo,
            menu: 0,
            overlay: None,
            status: String::new(),
            online: false,
            peer_connected: false,
            chat_scroll: 0,
            chat_below: 0,
            documents: VecDeque::new(),
            focused: true,
            preview_rows: None,
            preview_page: 1,
            session: None,
            session_rx: None,
            tripwire_task: None,
            tripwire_trigger: None,
            jobs: JoinSet::new(),
            room: 0,
            code_deadline: None,
            service_retired: false,
            peer_duress: false,
            turns: VecDeque::with_capacity(TURN_HISTORY),
            fingerprint: None,
            observers: Vec::new(),
            observer_watch: false,
            cover: None,
            multipath: false,
            paths: None,
            paths_declined: false,
            silent: false,
        })
    }

    // ---- accessors used by the view ------------------------------------------

    /// Underlying UI state.
    #[must_use]
    pub const fn state(&self) -> &AppState {
        &self.state
    }

    /// Current screen.
    #[must_use]
    pub const fn screen(&self) -> Screen {
        self.state.screen()
    }

    /// Selected home menu entry.
    #[must_use]
    pub const fn menu_index(&self) -> usize {
        self.menu
    }

    /// Active pop-up.
    #[must_use]
    pub const fn overlay(&self) -> Option<&Overlay> {
        self.overlay.as_ref()
    }

    /// Status line.
    #[must_use]
    pub fn status(&self) -> &str {
        &self.status
    }

    /// The host's onion service is published.
    #[must_use]
    pub const fn is_online(&self) -> bool {
        self.online
    }

    /// A peer opened the tunnel.
    #[must_use]
    pub const fn peer_connected(&self) -> bool {
        self.peer_connected
    }

    /// The current room is a join.
    #[must_use]
    pub const fn is_joining(&self) -> bool {
        self.state.is_joining()
    }

    /// Demo mode (local decoy peer).
    #[must_use]
    pub const fn is_demo(&self) -> bool {
        self.demo
    }

    /// Kernel cage report.
    #[must_use]
    pub const fn cage(&self) -> Option<CageReport> {
        self.cage
    }

    /// Asks for conversations over several paths (`--percorsi`).
    ///
    /// Call it before [`TuiApp::enable_cover`], which imitates the volume.
    pub fn enable_multipath(&mut self) {
        self.multipath = !self.demo;
    }

    /// Conversations over several paths were requested.
    #[must_use]
    pub const fn multipath(&self) -> bool {
        self.multipath
    }

    /// Paths of the current session, when it uses several.
    #[must_use]
    pub const fn paths(&self) -> Option<PathStatus> {
        self.paths
    }

    /// Nothing is arriving from the peer.
    #[must_use]
    pub const fn silent(&self) -> bool {
        self.silent
    }

    /// The peer does not allow several paths.
    #[must_use]
    pub const fn paths_declined(&self) -> bool {
        self.paths_declined
    }

    /// What to answer to a peer that wants several paths.
    #[must_use]
    pub const fn path_policy(&self) -> PathPolicy {
        if self.multipath {
            PathPolicy::Request
        } else if self.cover.is_some() {
            // The noise imitates sessions over one path: three would stand
            // out against it.
            PathPolicy::Decline
        } else {
            PathPolicy::Allow
        }
    }

    /// Turns on constant background noise (`--rumore`).
    ///
    /// The slow gear becomes the default for both the noise and the
    /// conversations, so the two are indistinguishable by volume. Needs a
    /// running tokio runtime.
    pub fn enable_cover(&mut self) {
        if self.demo || self.cover.is_some() {
            return;
        }
        let lanes = if self.multipath { PATHS as u8 } else { 1 };
        self.state.set_gear(MetronomeGear::Stealth);
        self.cover = Some(CoverTraffic::start(MetronomeGear::Stealth, lanes));
    }

    /// Tells the noise what the current session is sending.
    fn balance_cover(&self) {
        let Some(cover) = &self.cover else { return };
        let gear = self.state.gear();
        // The tunnel exists once the verification words do.
        if self.state.sas().is_some() {
            let live = self.paths.map_or(1, |paths| paths.live());
            cover.accompany(gear, u8::try_from(live).unwrap_or(u8::MAX));
        } else {
            cover.idle(gear);
        }
    }

    /// Background noise, when enabled.
    #[must_use]
    pub const fn cover(&self) -> Option<&CoverTraffic> {
        self.cover.as_ref()
    }

    /// Findings of the last observer scan, most severe first.
    #[must_use]
    pub fn observers(&self) -> &[Finding] {
        &self.observers
    }

    /// Something very likely captures this terminal.
    #[must_use]
    pub fn observed(&self) -> bool {
        self.observers
            .iter()
            .any(|finding| finding.severity == Severity::Danger)
    }

    /// What is in RAM may end up on the disk.
    #[must_use]
    pub fn may_reach_disk(&self) -> bool {
        self.observers.iter().any(|finding| finding.key == DISK_KEY)
    }

    /// Starts watching for observers with the result of a first scan (taken
    /// at startup); the system is then rescanned every
    /// [`OBSERVER_RESCAN_TICKS`].
    pub fn watch_observers(&mut self, initial: Vec<Finding>) {
        self.observer_watch = true;
        self.observers = initial;
    }

    /// Replaces the findings; a *new* danger raises an alarm in the room.
    pub fn update_observers(&mut self, findings: Vec<Finding>) {
        let fresh: Vec<String> = findings
            .iter()
            .filter(|finding| finding.severity == Severity::Danger)
            .filter(|finding| !self.observers.iter().any(|old| old.key == finding.key))
            .map(|finding| finding.message.clone())
            .collect();
        self.observers = findings;
        for message in fresh {
            if self.state.session_active() {
                self.system(format!("ALLARME: {message}"));
            }
            self.status = format!("Allarme: {message}");
        }
    }

    /// Time left before the published code expires (host side, before a
    /// peer authenticated).
    #[must_use]
    pub fn code_time_left(&self) -> Option<Duration> {
        if self.service_retired {
            return None;
        }
        self.code_deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    /// The one-shot onion service has been retired.
    #[must_use]
    pub const fn service_retired(&self) -> bool {
        self.service_retired
    }

    /// The peer confirmed under duress.
    #[must_use]
    pub const fn peer_duress(&self) -> bool {
        self.peer_duress
    }

    /// Latest turn of the rotating verification.
    #[must_use]
    pub fn turn(&self) -> Option<&Turn> {
        self.turns.back()
    }

    /// Messages and files sent and received, as the conversation fingerprint
    /// counts them.
    #[must_use]
    pub fn exchanged(&self) -> (u64, u64) {
        let Some(fingerprint) = &self.fingerprint else {
            return (0, 0);
        };
        let host = fingerprint.initiator_to_responder;
        let joiner = fingerprint.responder_to_initiator;
        if self.state.is_joining() {
            (joiner, host)
        } else {
            (host, joiner)
        }
    }

    /// Live hint for the code being typed.
    #[must_use]
    pub fn code_hint(&self) -> CodeHint {
        code_hint(self.state.join_input())
    }

    /// SAS words and digits, if the handshake finished.
    #[must_use]
    pub fn sas_words(&self) -> Option<([&'static str; 6], String)> {
        self.state.sas().map(sas_words)
    }

    /// The session event receiver (for the main loop).
    pub fn session_rx(&mut self) -> Option<&mut mpsc::Receiver<SessionEvent>> {
        self.session_rx.as_mut()
    }

    /// Session receiver and jobs in the background, borrowed together so the
    /// main loop can wait on both.
    #[allow(clippy::type_complexity)]
    pub fn io_handles(
        &mut self,
    ) -> (
        Option<&mut mpsc::Receiver<SessionEvent>>,
        &mut JoinSet<(u64, Done)>,
    ) {
        (self.session_rx.as_mut(), &mut self.jobs)
    }

    /// The armed USB panic trigger (for the main loop).
    #[must_use]
    pub fn tripwire(&self) -> Option<Arc<PanicTrigger>> {
        self.tripwire_trigger.clone()
    }

    // ---- input ----------------------------------------------------------------

    /// Handles one terminal event.
    pub fn on_event(&mut self, event: &Event) -> Flow {
        let mut flow = Flow::Continue;
        match event {
            Event::Key(key) if key.kind != KeyEventKind::Release => {
                self.focused = true;
                flow = self.on_key(*key);
            }
            Event::Paste(text) => self.on_paste(text),
            // Focus lock: a preview never stays decrypted behind another window.
            Event::FocusLost => {
                self.focused = false;
                self.close_preview();
                self.state.update(AppEvent::WindowUnfocused);
            }
            Event::FocusGained => self.focused = true,
            _ => {}
        }
        self.ask_about_document();
        flow
    }

    fn on_paste(&mut self, text: &str) {
        // A code copied from a message may be on two lines.
        let clean: Zeroizing<String> = Zeroizing::new(
            text.chars()
                .map(|character| match character {
                    '\n' | '\r' | '\t' => ' ',
                    character => character,
                })
                .filter(|character| !character.is_control())
                .collect(),
        );
        let (taken, too_long) = match self.state.screen() {
            Screen::Room if self.state.is_joining() && self.session.is_none() => (
                self.state.join_input_mut().push(&clean),
                "Testo troppo lungo da incollare: non è un codice.",
            ),
            Screen::Chat if self.overlay.is_none() => (
                self.state.chat_input_mut().push(&clean),
                "Testo troppo lungo da incollare: un messaggio ha al massimo circa 4000 lettere. \
                 Non è stato inserito.",
            ),
            _ => return,
        };
        if !taken {
            too_long.clone_into(&mut self.status);
        }
    }

    fn on_key(&mut self, key: KeyEvent) -> Flow {
        // Global emergency key: always honoured, on every screen.
        if key.code == KeyCode::F(12) {
            return self.panic();
        }
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'q'))
        {
            self.leave_room();
            return Flow::Quit;
        }
        if let Some(overlay) = self.overlay.clone() {
            return self.on_overlay_key(&overlay, key);
        }
        match self.state.screen() {
            Screen::Home => self.on_home_key(key),
            Screen::Room => self.on_room_key(key),
            Screen::Verify => self.on_verify_key(key),
            Screen::Chat => self.on_chat_key(key),
        }
    }

    fn on_overlay_key(&mut self, overlay: &Overlay, key: KeyEvent) -> Flow {
        match overlay {
            Overlay::Help => {
                self.overlay = None;
            }
            Overlay::Preview { scroll } => match self.scrolled(*scroll, key.code) {
                Some(scroll) => self.overlay = Some(Overlay::Preview { scroll }),
                None => self.close_preview(),
            },
            Overlay::ConfirmDocument { scroll, ready_at } => {
                self.on_document_key(*scroll, *ready_at, key);
            }
            Overlay::ConfirmLeave => {
                self.overlay = None;
                if matches!(key.code, KeyCode::Char('s' | 'S' | 'y' | 'Y')) {
                    self.leave_room();
                    self.status = "Conversazione chiusa e cancellata dalla memoria.".to_owned();
                }
            }
        }
        Flow::Continue
    }

    /// Where a text that is being read goes with this key, if it is one of
    /// those that move it.
    fn scrolled(&self, scroll: usize, key: KeyCode) -> Option<usize> {
        match key {
            KeyCode::Down | KeyCode::Char('j') => Some(scroll.saturating_add(1)),
            KeyCode::Up | KeyCode::Char('k') => Some(scroll.saturating_sub(1)),
            KeyCode::PageDown | KeyCode::Char(' ') => {
                Some(scroll.saturating_add(self.preview_page))
            }
            KeyCode::PageUp => Some(scroll.saturating_sub(self.preview_page)),
            KeyCode::Home => Some(0),
            // Drawing stops at the last row.
            KeyCode::End => Some(usize::MAX),
            _ => None,
        }
    }

    /// Only a deliberate "s" sends the document. No other key does, and none
    /// closes the question by accident.
    fn on_document_key(&mut self, scroll: usize, ready_at: Instant, key: KeyEvent) {
        let now = Instant::now();
        let is_letter = !key
            .modifiers
            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        let send = match key.code {
            // Not sending is always safe.
            KeyCode::Esc => false,
            KeyCode::Char('s' | 'S' | 'y' | 'Y') if is_letter && now >= ready_at => true,
            KeyCode::Char('n' | 'N') if is_letter && now >= ready_at => false,
            KeyCode::Char('s' | 'S' | 'y' | 'Y' | 'n' | 'N') if is_letter => return,
            other => {
                let (scroll, ready_at) = match self.scrolled(scroll, other) {
                    Some(scroll) => (scroll, ready_at),
                    None => (scroll, now + ANSWER_DELAY),
                };
                self.overlay = Some(Overlay::ConfirmDocument { scroll, ready_at });
                return;
            }
        };
        self.close_preview();
        let Some(file) = self.documents.pop_front() else {
            return;
        };
        if send {
            self.send_loaded(&file);
        } else {
            let name = quoted(&file.name);
            drop(file);
            self.system(format!(
                "Non inviato: {name}. Il suo testo è stato cancellato dalla memoria."
            ));
        }
    }

    /// Shows the text of the next document and asks whether to send it, once
    /// the person has nothing else in hand.
    fn ask_about_document(&mut self) {
        if self.documents.is_empty()
            || !self.focused
            || self.overlay.is_some()
            || self.state.screen() != Screen::Chat
            || !self.state.chat_input().is_empty()
        {
            return;
        }
        self.preview_rows = None;
        self.overlay = Some(Overlay::ConfirmDocument {
            scroll: 0,
            ready_at: Instant::now() + ANSWER_DELAY,
        });
    }

    fn on_home_key(&mut self, key: KeyEvent) -> Flow {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.menu = self.menu.checked_sub(1).unwrap_or(MENU.len() - 1);
            }
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                self.menu = (self.menu + 1) % MENU.len();
            }
            KeyCode::Char('1') => return self.activate(MenuItem::GoOnline),
            KeyCode::Char('2') => return self.activate(MenuItem::Connect),
            KeyCode::Char('q' | 'Q' | '3') | KeyCode::Esc => return self.activate(MenuItem::Quit),
            KeyCode::Char('?' | 'h') => self.overlay = Some(Overlay::Help),
            KeyCode::Enter => return self.activate(MENU[self.menu]),
            _ => {}
        }
        Flow::Continue
    }

    fn activate(&mut self, item: MenuItem) -> Flow {
        match item {
            MenuItem::GoOnline => self.go_online(),
            MenuItem::Connect => {
                self.state.join_input_mut().clear();
                self.state.set_joining(true);
                self.state.set_screen(Screen::Room);
                self.status.clear();
            }
            MenuItem::Quit => return Flow::Quit,
        }
        Flow::Continue
    }

    fn on_room_key(&mut self, key: KeyEvent) -> Flow {
        if key.code == KeyCode::Esc {
            self.leave_room();
            self.status = "Annullato.".to_owned();
            return Flow::Continue;
        }
        // Host waiting, or joiner already connecting: only Esc is meaningful.
        if !self.state.is_joining() || self.session.is_some() {
            return Flow::Continue;
        }
        match key.code {
            KeyCode::Char(character) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                let mut bytes = [0; 4];
                let letter = character.encode_utf8(&mut bytes);
                self.state.join_input_mut().push(letter);
            }
            KeyCode::Backspace => self.state.join_input_mut().pop(),
            KeyCode::Tab => {
                let completed = Zeroizing::new(complete_last_word(self.state.join_input()));
                self.state.join_input_mut().replace(&completed);
            }
            KeyCode::Enter => self.connect(),
            _ => {}
        }
        Flow::Continue
    }

    fn on_verify_key(&mut self, key: KeyEvent) -> Flow {
        match key.code {
            // `C` is the covert duress confirmation. It is deliberately not
            // shown on screen: locally it behaves exactly like `S`.
            KeyCode::Char(character @ ('s' | 'S' | 'y' | 'Y' | 'c' | 'C')) => {
                self.confirm_sas(matches!(character, 'c' | 'C'));
            }
            KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                self.leave_room();
                self.status =
                    "Connessione rifiutata: le parole non coincidevano o hai annullato.".to_owned();
            }
            _ => {}
        }
        Flow::Continue
    }

    fn confirm_sas(&mut self, duress: bool) {
        if self.state.local_sas_confirmed() {
            return;
        }
        if let Some(session) = &self.session {
            let sent = if duress {
                session.confirm_sas_under_duress()
            } else {
                session.confirm_sas()
            };
            // The session has just ended, and the event that says so is on its
            // way: nobody would receive this confirmation.
            if sent.is_err() {
                return;
            }
        }
        self.state.update(AppEvent::SasConfirmed);
        self.enter_chat_if_ready();
    }

    fn on_chat_key(&mut self, key: KeyEvent) -> Flow {
        match key.code {
            KeyCode::Esc => self.overlay = Some(Overlay::ConfirmLeave),
            KeyCode::F(1) => self.overlay = Some(Overlay::Help),
            KeyCode::PageUp => self.chat_scroll = self.chat_scroll.saturating_add(5),
            KeyCode::PageDown => self.chat_scroll = self.chat_scroll.saturating_sub(5),
            KeyCode::Char(character) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                let mut bytes = [0; 4];
                let letter = character.encode_utf8(&mut bytes);
                if !self.state.chat_input_mut().push(letter) {
                    self.status = MESSAGE_FULL.to_owned();
                }
            }
            KeyCode::Backspace => self.state.chat_input_mut().pop(),
            KeyCode::Tab => {
                if let Some(rest) = self.state.chat_input().strip_prefix("/file ") {
                    let completed = format!("/file {}", complete_path(rest));
                    self.state.chat_input_mut().replace(&completed);
                }
            }
            KeyCode::Enter => return self.submit_chat(),
            _ => {}
        }
        Flow::Continue
    }

    fn submit_chat(&mut self) -> Flow {
        let line = self.state.chat_input().trim().to_owned();
        if line.is_empty() {
            return Flow::Continue;
        }
        if let Some(command) = line.strip_prefix('/') {
            self.state.chat_input_mut().clear();
            let (name, argument) = command
                .split_once(' ')
                .map_or((command, ""), |(name, rest)| (name, rest.trim()));
            return match name {
                "file" | "f" | "invia" => {
                    self.send_file(argument);
                    Flow::Continue
                }
                "apri" | "open" | "a" => {
                    self.open_file(argument);
                    Flow::Continue
                }
                "esci" | "exit" | "quit" => {
                    self.overlay = Some(Overlay::ConfirmLeave);
                    Flow::Continue
                }
                "panico" | "panic" => self.panic(),
                "velocita" | "velocità" | "speed" => {
                    self.set_gear(argument);
                    Flow::Continue
                }
                // Covert duress signal during the conversation. The local
                // echo is a bare tick, so a shoulder-surfer learns nothing.
                "ok" => {
                    let sent = self
                        .session
                        .as_ref()
                        .map(SessionHandle::confirm_sas_under_duress);
                    match sent {
                        Some(Err(error)) => self.system(format!("Invio non riuscito: {error}")),
                        _ => self.system("✓"),
                    }
                    Flow::Continue
                }
                "verifica" | "verify" => {
                    self.show_turns();
                    Flow::Continue
                }
                "impronta" | "fingerprint" => {
                    self.show_fingerprint();
                    Flow::Continue
                }
                "aiuto" | "help" | "?" => {
                    self.overlay = Some(Overlay::Help);
                    Flow::Continue
                }
                _ => {
                    self.system(format!("Comando sconosciuto: /{name}  (F1 per l'aiuto)"));
                    Flow::Continue
                }
            };
        }
        let Some(session) = &self.session else {
            self.system("Nessuna connessione attiva: messaggio non inviato.");
            return Flow::Continue;
        };
        match session.send_chat(line) {
            Ok(id) => {
                self.state.send_chat(id);
                self.show_newest();
                if self.status == MESSAGE_FULL {
                    self.status = CHANNEL_READY.to_owned();
                }
            }
            Err(error) => self.system(format!("Invio non riuscito: {error}")),
        }
        Flow::Continue
    }

    fn show_turns(&mut self) {
        if self.turns.is_empty() {
            self.system("Nessuna verifica a rotazione ancora disponibile.");
            return;
        }
        let rows: Vec<String> = self
            .turns
            .iter()
            .map(|turn| format!("turno {}: {}", turn.number, turn.words.join(" ")))
            .collect();
        self.system(format!(
            "Verifica a rotazione: leggete a voce un turno che vedete entrambi.\n{}",
            rows.join("\n")
        ));
    }

    fn show_fingerprint(&mut self) {
        let Some(fingerprint) = self.fingerprint else {
            self.system("Impronta: nessun messaggio o file scambiato finora.");
            return;
        };
        let (sent, received) = self.exchanged();
        let room = self.room;
        self.jobs.spawn_blocking(move || {
            let words = fingerprint.words().join(" ");
            let text = format!(
                "Impronta della conversazione: {words}  (inviati {sent}, ricevuti {received}). \
                 Coincide con quella dell'altra persona quando i suoi numeri sono invertiti."
            );
            (room, Done::Fingerprint(text))
        });
    }

    fn show_newest(&mut self) {
        self.chat_scroll = 0;
        self.chat_below = 0;
    }

    fn system(&mut self, text: impl AsRef<str>) {
        self.state.add_chat(ChatParty::System, text.as_ref());
        self.show_newest();
    }

    /// Shows what became of a file of the other person. As for the messages,
    /// whoever is reading above stays there: see `draw_chat`.
    fn show_card(&mut self, name: &str, card: FileCard) {
        self.state.add_file_card(name, card);
        self.chat_below = self.chat_below.saturating_add(1);
    }

    fn set_gear(&mut self, argument: &str) {
        let gear = match argument {
            "lenta" | "stealth" | "1" => MetronomeGear::Stealth,
            "normale" | "balanced" | "2" => MetronomeGear::Balanced,
            "veloce" | "burst" | "3" => MetronomeGear::Burst,
            _ => {
                self.system("Uso: /velocita lenta | normale | veloce");
                return;
            }
        };
        if let Some(Err(error)) = self.session.as_ref().map(|s| s.set_gear(gear)) {
            self.system(format!("Velocità non cambiata: {error}"));
            return;
        }
        self.state.set_gear(gear);
        self.balance_cover();
        self.system(format!("Velocità impostata: {}", gear_label(gear)));
    }

    fn send_file(&mut self, argument: &str) {
        if argument.is_empty() {
            self.system("Uso: /file <percorso>   (Tab completa il percorso)");
            return;
        }
        let path = expand_home(argument);
        self.system(format!(
            "Preparo il file {} …",
            quoted(&path.to_string_lossy())
        ));
        let room = self.room;
        self.jobs
            .spawn(async move { (room, Done::File(load_file(path).await)) });
    }

    /// Handles what a job started in `room` has done.
    pub fn on_done(&mut self, room: u64, done: Done) {
        if room != self.room || self.state.panic_triggered() {
            return;
        }
        match done {
            Done::File(result) => self.on_file_loaded(result),
            Done::Fingerprint(text) => self.system(text),
        }
        self.ask_about_document();
    }

    fn on_file_loaded(&mut self, result: Result<Arc<LoadedFile>, String>) {
        let file = match result {
            Ok(file) => file,
            Err(error) => {
                self.system(format!("File rifiutato: {error}"));
                return;
            }
        };
        if file.document.is_none() {
            self.send_loaded(&file);
            return;
        }
        if !self.state.chat_input().is_empty() {
            self.system(format!(
                "Il testo di {} è pronto, ma non parte senza la tua conferma: te lo mostro \
                 appena la riga in cui scrivi è vuota.",
                quoted(&file.name)
            ));
        }
        self.documents.push_back(file);
    }

    fn send_loaded(&mut self, file: &LoadedFile) {
        let Some(session) = &self.session else {
            self.system("Nessuna connessione attiva: file non inviato.");
            return;
        };
        let sent = match session.send_file(file.name.clone(), file.kind, file.sent.clone()) {
            Ok(sent) => sent,
            Err(error) => {
                self.system(format!("Invio del file non riuscito: {error}"));
                return;
            }
        };
        match self.state.store_file(
            file.name.clone(),
            file.kind,
            file.width,
            file.height,
            file.payload.clone(),
        ) {
            Ok(id) => {
                self.state.mark_file_sent(id, sent);
                self.system(format!(
                    "File in invio: {} ({}). /apri {} per vederlo.",
                    quoted(&file.name),
                    kind_label(file.kind, file.width, file.height),
                    self.file_number(id)
                ));
            }
            Err(_) => self.system(format!(
                "File in invio: {}. Non ne tengo una copia: spazio esaurito.",
                quoted(&file.name)
            )),
        }
    }

    fn file_number(&self, id: u64) -> usize {
        self.state
            .files()
            .iter()
            .position(|file| file.id == id)
            .map_or(0, |index| index + 1)
    }

    fn open_file(&mut self, argument: &str) {
        let files = self.state.files();
        if files.is_empty() {
            self.system("Non ci sono ancora file.");
            return;
        }
        let index = if argument.is_empty() {
            files.len()
        } else {
            match argument.parse::<usize>() {
                Ok(number) if (1..=files.len()).contains(&number) => number,
                _ => {
                    self.system(format!("Uso: /apri <numero>  (da 1 a {})", files.len()));
                    return;
                }
            }
        };
        let id = files[index - 1].id;
        self.state.open_file_preview(id);
        self.preview_rows = None;
        if self.state.preview().is_some() {
            self.overlay = Some(Overlay::Preview { scroll: 0 });
        }
    }

    /// Takes a text off the screen. A document that was not answered about
    /// waits: see [`Self::ask_about_document`].
    fn close_preview(&mut self) {
        self.state.close_preview();
        self.preview_rows = None;
        if matches!(
            self.overlay,
            Some(Overlay::Preview { .. } | Overlay::ConfirmDocument { .. })
        ) {
            self.overlay = None;
        }
    }

    fn enter_chat_if_ready(&mut self) {
        if self.state.screen() == Screen::Chat {
            self.show_newest();
            self.status = CHANNEL_READY.to_owned();
        }
    }

    // ---- sessions -------------------------------------------------------------

    fn sessions_allowed(&mut self) -> bool {
        // Demo mode never touches the network: the peer is in-process.
        if self.demo {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            if !self.cage.is_some_and(|cage| cage.fully_enforced()) {
                self.status = "Per sicurezza non avvio connessioni: protezione del kernel \
                               (Landlock/Seccomp) non attiva."
                    .to_owned();
                return false;
            }
        }
        true
    }

    /// How the next conversation uses the network.
    fn online_options(&self) -> OnlineOptions {
        OnlineOptions {
            gear: self.state.gear(),
            shared: self.cover.as_ref().map(CoverTraffic::provider),
            paths: self.path_policy(),
        }
    }

    fn start_session(&mut self, code: RoomCode, joining: bool) {
        let (event_tx, event_rx) = mpsc::channel(256);
        self.abandon_jobs();
        let options = self.online_options();
        let session = if self.demo {
            SessionHandle::decoy(code, options.gear, event_tx)
        } else if joining {
            SessionHandle::connect_with_code(code, options, event_tx)
        } else {
            SessionHandle::go_online(code, options, event_tx)
        };
        self.code_deadline = (!joining && !self.demo).then(|| Instant::now() + CODE_TTL);
        self.service_retired = false;
        self.peer_duress = false;
        self.turns.clear();
        self.fingerprint = None;
        self.paths = None;
        self.paths_declined = false;
        self.silent = false;
        self.session = Some(session);
        self.session_rx = Some(event_rx);
        self.state.set_session_active(true);
        self.state.set_joining(joining);
        self.state.set_screen(Screen::Room);
        self.online = self.demo;
        self.peer_connected = false;
    }

    fn go_online(&mut self) {
        if self.session.is_some() || !self.sessions_allowed() || !self.ensure_tripwire_armed() {
            return;
        }
        self.state.generate_code();
        let Some(code) = self.state.room_code().cloned() else {
            return;
        };
        self.status = "Avvio di Tor…".to_owned();
        self.start_session(code, false);
    }

    fn connect(&mut self) {
        if self.session.is_some() {
            return;
        }
        let code = match RoomCode::parse_lenient(self.state.join_input()) {
            Ok(code) => code,
            Err(_) => {
                let hint = self.code_hint();
                self.status = if let Some(word) = hint.unknown {
                    format!("La parola «{word}» non è nell'elenco: controlla l'ortografia.")
                } else if hint.fields < crate::tui::CODE_FIELDS {
                    format!(
                        "Codice incompleto: servono il numero e {} parole.",
                        phantom_crypto::code::WORDS_PER_CODE
                    )
                } else {
                    "Codice non valido: c'è un errore di battitura (controllo fallito).".to_owned()
                };
                return;
            }
        };
        if !self.sessions_allowed() || !self.ensure_tripwire_armed() {
            return;
        }
        self.state.set_room_code(code.clone());
        self.status = "Avvio di Tor…".to_owned();
        self.start_session(code, true);
    }

    /// Aborts the session and wipes the room-scoped state.
    pub fn leave_room(&mut self) {
        self.abandon_jobs();
        self.overlay = None;
        if let Some(session) = self.session.take() {
            session.abort();
        }
        self.session_rx = None;
        self.disarm_tripwire();
        self.state.reset_room();
        self.paths = None;
        self.paths_declined = false;
        self.silent = false;
        self.balance_cover();
        self.online = false;
        self.peer_connected = false;
        self.show_newest();
        self.preview_rows = None;
        self.status.zeroize();
        self.code_deadline = None;
        self.service_retired = false;
        self.peer_duress = false;
        self.turns.clear();
        self.fingerprint = None;
    }

    /// What was sent and does not appear to have arrived, for whoever is about
    /// to leave.
    fn missing(&self) -> Option<String> {
        match self.state.travelling() {
            0 => None,
            1 => Some("Un invio non risulta arrivato.".to_owned()),
            count => Some(format!("{count} invii non risultano arrivati.")),
        }
    }

    /// What they do belongs to a room that ends here, as the documents that
    /// they left.
    fn abandon_jobs(&mut self) {
        self.room = self.room.wrapping_add(1);
        self.jobs.abort_all();
        self.documents.clear();
    }

    /// Handles one session event.
    pub fn on_session_event(&mut self, event: SessionEvent) -> Flow {
        match event {
            SessionEvent::Progress(step) => {
                if matches!(step, ProgressStep::OpeningPaths { .. }) {
                    // The peer is authenticated: the code cannot expire now.
                    self.code_deadline = None;
                }
                self.status = progress_label(step);
            }
            SessionEvent::Online => {
                self.online = true;
                self.status = "Sei online. Comunica il codice all'altra persona.".to_owned();
            }
            SessionEvent::PeerConnected => {
                self.peer_connected = true;
                self.status = if self.state.is_joining() {
                    "Trovata l'altra persona: verifica in corso…".to_owned()
                } else {
                    "Richiesta di connessione in arrivo: verifica in corso…".to_owned()
                };
            }
            SessionEvent::PeerRejected(reason) => {
                self.peer_connected = false;
                self.status = format!(
                    "Un tentativo di connessione non è riuscito ({reason}). Il codice resta valido."
                );
            }
            SessionEvent::ServiceRetired => {
                self.service_retired = true;
                self.code_deadline = None;
            }
            SessionEvent::CodeExpired => {
                self.leave_room();
                self.status = format!(
                    "Il codice è scaduto ({} minuti senza connessioni) ed è stato cancellato. \
                     Vai online di nuovo per averne uno nuovo.",
                    CODE_TTL.as_secs() / 60
                );
            }
            SessionEvent::PeerDuress => {
                self.peer_duress = true;
                self.system(
                    "⚠ ATTENZIONE: l'altra persona ha confermato SOTTO MINACCIA. Qualcuno \
                     potrebbe controllarla o leggere il suo schermo. Comportati normalmente \
                     e non scrivere nulla di compromettente.",
                );
            }
            SessionEvent::Paths(paths) => self.on_paths(paths),
            SessionEvent::Silence(silent) => {
                self.silent = silent;
                if silent {
                    self.system(format!(
                        "⚠ Da {} secondi non arriva più niente: la rete è ferma o l'altra \
                         persona non è più collegata. Quello che scrivi ora arriverà solo se la \
                         connessione riparte: finché vedi una sola ✓ non è arrivato.",
                        SILENCE_ALERT.as_secs()
                    ));
                    self.status = "Attenzione: la connessione è ferma.".to_owned();
                } else {
                    self.system("La connessione è ripartita.");
                    self.status = "La connessione è ripartita.".to_owned();
                }
            }
            SessionEvent::PathsDeclined => {
                self.paths_declined = true;
                self.system(
                    "L'altra persona non permette più percorsi (forse usa --rumore senza \
                     --percorsi): questa conversazione ne usa uno solo.",
                );
            }
            SessionEvent::Transcript(fingerprint) => self.fingerprint = Some(fingerprint),
            SessionEvent::Turn(turn) => {
                if self.turns.back() != Some(&turn) {
                    if self.turns.len() == TURN_HISTORY {
                        self.turns.pop_front();
                    }
                    self.turns.push_back(turn);
                }
            }
            SessionEvent::Sas(sas) => {
                self.state.set_sas(sas);
                // The real tunnel now sends at its own constant rate. Not
                // earlier: while waiting for a peer the noise must go on.
                self.balance_cover();
                self.status = "Confrontate le parole di verifica.".to_owned();
            }
            SessionEvent::PeerSasConfirmed => {
                self.state.update(AppEvent::PeerSasConfirmed);
                self.enter_chat_if_ready();
            }
            SessionEvent::Chat { text, shown } => {
                self.state.add_chat(ChatParty::Peer, &text);
                // Whoever is reading above stays there: see `draw_chat`.
                self.chat_below = self.chat_below.saturating_add(1);
                shown.confirm();
            }
            SessionEvent::ChatDelivered(last) => self.state.chat_delivered(last),
            SessionEvent::ChatNotSent(id) => {
                self.state.chat_not_sent(id);
                self.system("Il messaggio segnato con ✗ non è partito: riscrivilo.");
            }
            SessionEvent::FileDelivered(id) => {
                if self.state.file_outcome(id, Delivery::Delivered).is_none() {
                    self.system("✓✓ Il file è arrivato.");
                }
            }
            SessionEvent::FileNotDelivered { id, reason } => {
                let name = self
                    .state
                    .file_outcome(id, Delivery::Failed)
                    .map_or_else(String::new, |name| format!(" {}", quoted(name)));
                self.system(format!("✗ File{name} non consegnato: {}.", why(reason)));
            }
            SessionEvent::FileIncoming(file) => {
                self.state.set_incoming(Some(file));
            }
            SessionEvent::FileNotReceived(error) => {
                let name = self
                    .state
                    .set_incoming(None)
                    .map_or_else(|| "(nome sconosciuto)".to_owned(), |file| file.name);
                self.show_card(&name, FileCard::Missed(why_missed(&error)));
            }
            SessionEvent::File {
                name,
                kind,
                width,
                height,
                payload,
                persisted,
            } => {
                self.state.set_incoming(None);
                let stored = self
                    .state
                    .store_file(name.clone(), kind, width, height, payload);
                let card = match stored {
                    // The session stopped waiting: the other person has already
                    // been told that the file did not arrive.
                    Ok(id) if persisted.send(()).is_err() => {
                        self.state.discard_file(id);
                        FileCard::Missed("troppo tardi: fattelo rimandare")
                    }
                    Ok(id) => FileCard::Kept(id),
                    Err(_) => FileCard::Missed("memoria piena: non l'ho tenuto"),
                };
                self.show_card(&name, card);
            }
            SessionEvent::PeerPanic => {
                self.state.panic();
                return Flow::Abort;
            }
            SessionEvent::Notice(text) => self.system(text),
            SessionEvent::SecurityAlert(text) => {
                self.system(format!("ALLARME DI SICUREZZA: {text}"));
                self.status = format!("Allarme: {text}");
            }
            SessionEvent::Closed(reason) => {
                let was_chatting = self.state.screen() == Screen::Chat;
                let mut missing = self.missing().map_or_else(String::new, |text| text + " ");
                if !self.documents.is_empty() {
                    missing.push_str("Il documento da confermare non è partito. ");
                }
                self.leave_room();
                self.status = if was_chatting {
                    format!(
                        "La conversazione è terminata ({reason}). {missing}Tutto è stato \
                         cancellato."
                    )
                } else {
                    format!("Connessione non riuscita: {reason}")
                };
            }
        }
        Flow::Continue
    }

    /// The session's paths are open, or one was lost.
    fn on_paths(&mut self, paths: PathStatus) {
        let before = self.paths.replace(paths);
        self.balance_cover();
        let Some(before) = before else {
            return;
        };
        let live = paths.live();
        let left = if live >= PATH_THRESHOLD {
            format!(
                "La conversazione continua sugli altri {live}, ma se ne cade un altro si \
                 interrompe: per tornare a {PATHS} chiudi e ricomincia con un nuovo codice."
            )
        } else {
            "Non ne restano abbastanza: la conversazione si interrompe.".to_owned()
        };
        if paths.altered != before.altered {
            self.system(format!(
                "ALLARME DI SICUREZZA: uno dei percorsi ha consegnato dati alterati ed è stato \
                 chiuso. Nessun messaggio è stato modificato o letto. {left}"
            ));
            self.status = "Allarme: un percorso ha alterato i dati ed è stato chiuso.".to_owned();
        } else if live < before.live() {
            self.system(format!("⚠ Un percorso Tor è caduto. {left}"));
            self.status = format!("Attenzione: {live} percorsi attivi su {PATHS}.");
        }
    }

    /// The session channel closed without a `Closed` event.
    pub fn on_session_gone(&mut self) {
        self.leave_room();
        self.status = "Sessione terminata.".to_owned();
    }

    /// Emergency wipe: local vault, UI state and (if connected) the peer.
    pub fn panic(&mut self) -> Flow {
        if self.state.panic_triggered() {
            return Flow::AbortAfterFlush;
        }
        self.abandon_jobs();
        self.disarm_tripwire();
        self.state.update(AppEvent::PanicRequested);
        match &self.session {
            Some(session) => {
                let _ = session.panic();
                Flow::AbortAfterFlush
            }
            None => Flow::Abort,
        }
    }

    // ---- USB tripwire -----------------------------------------------------------

    fn ensure_tripwire_armed(&mut self) -> bool {
        if self.demo {
            return true;
        }
        match &self.tripwire_trigger {
            Some(trigger) if !trigger.is_fired() => true,
            Some(_) => false,
            None => self.arm_tripwire(Arc::new(UsbBus)),
        }
    }

    fn arm_tripwire(&mut self, source: Arc<dyn UsbDeviceSource>) -> bool {
        self.disarm_tripwire();
        let trigger = Arc::new(PanicTrigger::new());
        match UsbGuard::from_source(source.as_ref(), Arc::clone(&trigger)) {
            Ok(guard) => {
                self.tripwire_task = Some(tokio::spawn(async move {
                    let _ = guard.run(source, USB_POLL_INTERVAL).await;
                }));
                self.tripwire_trigger = Some(trigger);
                self.state.set_tripwire_armed(true);
                true
            }
            Err(error) => {
                self.status = format!(
                    "Per sicurezza non avvio connessioni: controllo USB non disponibile ({error})."
                );
                false
            }
        }
    }

    fn disarm_tripwire(&mut self) {
        if let Some(task) = self.tripwire_task.take() {
            task.abort();
        }
        self.tripwire_trigger = None;
        self.state.set_tripwire_armed(false);
    }

    /// Heartbeat.
    pub fn on_tick(&mut self) {
        self.state.update(AppEvent::Tick);
        if self.observer_watch && self.state.heartbeat().is_multiple_of(OBSERVER_RESCAN_TICKS) {
            self.update_observers(crate::observers::inspect());
        }
    }
}

/// Columns of a file name inside a sentence.
const QUOTED_NAME_COLUMNS: usize = 40;

/// A file name inside a sentence of this application. The other person chooses
/// it, and could make it look like the rest of the sentence.
fn quoted(name: &str) -> String {
    format!("«{}»", rows::one_row(name, QUOTED_NAME_COLUMNS))
}

/// Explains why a file was not delivered.
fn why(reason: FileFailure) -> &'static str {
    match reason {
        FileFailure::NotVerified => "la verifica non è completa",
        FileFailure::Refused => {
            "l'app dell'altra persona l'ha rifiutato (memoria piena, troppi file, oppure \
             contenuto diverso da quello dichiarato)"
        }
        FileFailure::Busy => "stavate inviando un file tutti e due insieme, riprova",
        FileFailure::NoAnswer => {
            "nessuna conferma in tempo. Potrebbe essere arrivato lo stesso: chiedi all'altra \
             persona"
        }
        FileFailure::Failed => "trasferimento interrotto",
    }
}

/// Explains in a few words, for the card of the file, why it did not arrive.
fn why_missed(error: &NetError) -> &'static str {
    match error {
        NetError::QuotaExhausted => "troppo grande (massimo 8 MiB)",
        NetError::Timeout => "interrotto: fattelo rimandare",
        NetError::HashMismatch => "danneggiato: fattelo rimandare",
        NetError::CdrRejected => "rifiutato: contenuto non valido",
        _ => "non riuscito: fattelo rimandare",
    }
}

/// Number of fields of a complete code (slot + words).
pub const CODE_FIELDS: usize = phantom_crypto::code::WORDS_PER_CODE + 1;

fn split_code_fields(input: &str) -> Vec<String> {
    input
        .split(|character: char| {
            character.is_whitespace() || matches!(character, '-' | ',' | '.' | ';' | '_')
        })
        .filter(|field| !field.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Live validation of a partially typed code.
#[must_use]
pub fn code_hint(input: &str) -> CodeHint {
    let fields = split_code_fields(input);
    let typing_last = !input.ends_with(|character: char| {
        character.is_whitespace() || matches!(character, '-' | ',' | '.' | ';' | '_')
    });
    let mut unknown = None;
    for (position, field) in fields.iter().enumerate() {
        if position == 0 {
            continue;
        }
        let is_last = position + 1 == fields.len();
        if word_index(field).is_none() && !(is_last && typing_last) {
            unknown = Some(field.clone());
            break;
        }
    }
    let suggestions = match fields.last() {
        Some(last) if fields.len() > 1 && typing_last && word_index(last).is_none() => {
            words_with_prefix(last, 6)
        }
        _ => Vec::new(),
    };
    if unknown.is_none() && fields.len() > 1 && typing_last {
        if let Some(last) = fields.last() {
            if word_index(last).is_none() && suggestions.is_empty() {
                unknown = Some(last.clone());
            }
        }
    }
    CodeHint {
        fields: fields.len(),
        unknown,
        suggestions,
        valid: RoomCode::parse_lenient(input).is_ok(),
    }
}

/// Completes the last word of `input` when its prefix is unambiguous.
#[must_use]
pub fn complete_last_word(input: &str) -> String {
    let start = input
        .char_indices()
        .rfind(|(_, character)| character.is_whitespace() || *character == '-')
        .map_or(0, |(index, character)| index + character.len_utf8());
    let (head, last) = input.split_at(start);
    let last = last.to_ascii_lowercase();
    if start == 0 || last.is_empty() {
        return input.to_owned();
    }
    let hits = words_with_prefix(&last, 2);
    match hits.as_slice() {
        [only] => format!("{head}{only} "),
        _ if word_index(&last).is_some() => format!("{head}{last} "),
        _ => input.to_owned(),
    }
}

fn expand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

/// Completes a filesystem path (read-only directory listing).
#[must_use]
pub fn complete_path(partial: &str) -> String {
    // Only what is after the last `/` is completed. The rest stays as it was
    // typed: `~`, `..` and so on.
    let last = partial.rfind(std::path::is_separator);
    let (base, prefix) = partial.split_at(last.map_or(0, |separator| separator + 1));
    let dir = if base.is_empty() {
        PathBuf::from(".")
    } else {
        expand_home(base)
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return partial.to_owned();
    };
    let mut matches: Vec<(String, bool)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
            // Hidden files are not sent.
            (name.starts_with(prefix) && !name.starts_with('.')).then_some((name, is_dir))
        })
        .collect();
    matches.sort();
    let Some(first) = matches.first() else {
        return partial.to_owned();
    };
    // Longest common prefix of all matches.
    let mut common = first.0.clone();
    for (name, _) in &matches[1..] {
        while !name.starts_with(&common) {
            common.pop();
        }
    }
    let mut out = format!("{base}{common}");
    if matches.len() == 1 && first.1 {
        out.push('/');
    }
    out
}

/// SAS rendered as six Italian words and six digits.
#[must_use]
pub fn sas_words(sas: &SasCode) -> ([&'static str; 6], String) {
    let emoji = sas.emoji();
    let words = emoji.map(|symbol| {
        phantom_crypto::handshake::SAS_EMOJI
            .iter()
            .position(|candidate| *candidate == symbol)
            .map_or("?", |index| SAS_WORDS[index])
    });
    let digits = sas.digits_string();
    (words, format!("{} {}", &digits[..3], &digits[3..]))
}

fn progress_label(step: ProgressStep) -> String {
    match step {
        ProgressStep::BootstrappingTor => {
            "Connessione alla rete Tor (solo in RAM)… può richiedere fino a un minuto.".to_owned()
        }
        ProgressStep::TorSlow => "Tor non riesce ancora a collegarsi: controlla la connessione. \
                                  Se questa rete lo blocca, premi Esc e riavvia il programma con \
                                  --ponti. Intanto continuo a provare…"
            .to_owned(),
        ProgressStep::Publishing => "Pubblicazione del tuo indirizzo segreto su Tor…".to_owned(),
        ProgressStep::PublishingSlow => {
            "La pubblicazione è lenta: comunica comunque il codice, resto in attesa.".to_owned()
        }
        ProgressStep::LookingForPeer { attempt, of } => {
            format!("Cerco la persona su Tor… (tentativo {attempt} di {of})")
        }
        ProgressStep::OpeningPaths { open, of } => format!(
            "Codice corretto. Apro percorsi separati attraverso Tor: {open} di {of}… può \
             richiedere un paio di minuti."
        ),
    }
}

/// Human label of a file class.
#[must_use]
pub fn kind_label(kind: CdrKind, width: u32, height: u32) -> String {
    match kind {
        CdrKind::Text => "testo".to_owned(),
        CdrKind::Png | CdrKind::Jpeg | CdrKind::WebP => format!("immagine {width}×{height}"),
    }
}

/// Human label of a metronome gear.
#[must_use]
pub const fn gear_label(gear: MetronomeGear) -> &'static str {
    match gear {
        MetronomeGear::Stealth => "lenta (16 KiB/s, più discreta)",
        MetronomeGear::Balanced => "normale (128 KiB/s)",
        MetronomeGear::Burst => "veloce (512 KiB/s)",
    }
}

/// Runs the terminal app until the user quits.
///
/// The caller must already have applied process hardening and engaged the
/// kernel cage.
pub async fn run(mut app: TuiApp) -> std::io::Result<()> {
    view::run(&mut app).await
}

/// Delay that lets `PANIC_WIPE` leave the tunnel before the program ends.
pub const PANIC_FLUSH_DELAY: Duration = Duration::from_millis(500);

#[cfg(test)]
mod tests;
