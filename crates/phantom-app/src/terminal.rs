//! Interactive terminal session.
//!
//! The terminal front-end replaces the former GUI. It keeps every security
//! property that does not depend on a window:
//!
//! * the room code / `PHANTOM1` bundle is read from stdin with echo disabled,
//!   never from `argv`;
//! * chat and files are blocked until *both* people confirmed the SAS;
//! * everything the peer controls (chat, file names, text files) is stripped
//!   of terminal escape sequences, bidi/format controls and carriage returns
//!   before it is printed, and every peer line carries a fixed prefix so a
//!   peer cannot forge local status lines;
//! * received files live only in the encrypted [`RamVault`]; the master key
//!   rotates every 30 seconds and nothing is ever written to disk;
//! * outgoing files are sanitised by the sandboxed CDR *before* sending and
//!   images are re-encoded as clean PNG, so the sender's own EXIF/GPS never
//!   leaves the machine;
//! * Ctrl+C, SIGTERM, SIGHUP, `/panic`, a USB bus change or a peer
//!   `PANIC_WIPE` wipe the vault, notify the peer, clear the terminal
//!   scrollback and abort the process.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use phantom_crypto::handshake::{SasCode, SAS_EMOJI};
use phantom_crypto::pq_ratchet::CELL_DATA_LEN;
use phantom_crypto::RoomCode;
use phantom_mem::{
    RamVault, SecretLineReader, SecretVec, DEFAULT_VAULT_QUOTA_BYTES, MASTER_KEY_ROTATION_INTERVAL,
};
use phantom_net::{MetronomeGear, MAX_FILE_BYTES};
use phantom_tripwire::{
    NusbDeviceSource, PanicTrigger, UsbDeviceSource, UsbGuard, USB_POLL_INTERVAL,
};
use phantom_wasm_cdr::{CdrEngine, CdrKind, MAX_INPUT_BYTES};
use tokio::sync::mpsc;
use zeroize::{Zeroize, Zeroizing};

use crate::cli::{gear_name, parse_gear, Mode, RunOptions};
use crate::session::{sanitize_chat_text, SessionEvent, SessionHandle, TorJoinInfo};

/// Maximum characters of a text file printed by `/show`.
pub const MAX_SHOW_CHARS: usize = 64 * 1024;

/// Delay between the panic signal and `abort`, so the urgent `PANIC_WIPE`
/// cell can leave the machine.
pub const PANIC_FLUSH_DELAY: Duration = Duration::from_millis(500);

/// ANSI sequence clearing the screen *and* the scrollback buffer.
const CLEAR_SCREEN_AND_SCROLLBACK: &str = "\x1b[3J\x1b[H\x1b[2J";

/// ASCII names of the SAS emoji, in the order of [`SAS_EMOJI`], for terminals
/// that cannot render emoji.
pub const SAS_EMOJI_NAMES: [&str; 16] = [
    "fox",
    "panda",
    "owl",
    "octopus",
    "lion",
    "frog",
    "unicorn",
    "bee",
    "butterfly",
    "turtle",
    "dinosaur",
    "whale",
    "hedgehog",
    "penguin",
    "lizard",
    "dolphin",
];

/// A parsed input line.
#[derive(Debug, PartialEq, Eq)]
pub enum Input {
    /// Text to send as chat.
    Chat(String),
    /// Show help.
    Help,
    /// Confirm the SAS.
    Confirm,
    /// Refuse the SAS (possible MITM) and leave.
    Reject,
    /// Send a file.
    Send(PathBuf),
    /// List vault files.
    Files,
    /// Print a vault file.
    Show(u64),
    /// Delete a vault file.
    Drop(u64),
    /// Change gear.
    Gear(MetronomeGear),
    /// Print the session status.
    Status,
    /// Clear the terminal and its scrollback.
    Clear,
    /// Panic wipe.
    Panic,
    /// Leave the session.
    Quit,
    /// Empty line.
    Nothing,
    /// Unparseable command (message for the user).
    Invalid(String),
}

/// Parses one input line.
#[must_use]
pub fn parse_input(line: &str) -> Input {
    let line = line.trim_end_matches(['\n', '\r']);
    if line.trim().is_empty() {
        return Input::Nothing;
    }
    if let Some(literal) = line.strip_prefix("//") {
        return Input::Chat(format!("/{literal}"));
    }
    let Some(command) = line.strip_prefix('/') else {
        return Input::Chat(line.to_owned());
    };
    let (name, argument) = command
        .split_once(char::is_whitespace)
        .map_or((command, ""), |(name, rest)| (name, rest.trim()));
    let id = |argument: &str| argument.parse::<u64>().ok();
    match name {
        "help" | "h" | "?" => Input::Help,
        "confirm" | "ok" => Input::Confirm,
        "reject" | "mismatch" => Input::Reject,
        "send" | "file" if !argument.is_empty() => Input::Send(PathBuf::from(argument)),
        "send" | "file" => Input::Invalid("usage: /send PATH".to_owned()),
        "files" | "ls" => Input::Files,
        "show" | "cat" => {
            id(argument).map_or_else(|| Input::Invalid("usage: /show ID".to_owned()), Input::Show)
        }
        "drop" | "rm" => {
            id(argument).map_or_else(|| Input::Invalid("usage: /drop ID".to_owned()), Input::Drop)
        }
        "gear" => parse_gear(argument).map_or_else(
            || Input::Invalid("usage: /gear stealth|balanced|burst".to_owned()),
            Input::Gear,
        ),
        "status" => Input::Status,
        "clear" => Input::Clear,
        "panic" | "wipe" => Input::Panic,
        "quit" | "exit" | "q" => Input::Quit,
        _ => Input::Invalid(format!("unknown command /{name}; type /help")),
    }
}

/// Renders peer-controlled text for the terminal.
///
/// The text is sanitised with [`sanitize_chat_text`] and every line gets the
/// same prefix, so embedded newlines cannot start a line that looks like local
/// output.
#[must_use]
pub fn render_peer_text(prefix: &str, bytes: &[u8]) -> String {
    let clean = sanitize_chat_text(bytes);
    let mut out = String::with_capacity(clean.len() + prefix.len() + 8);
    for (index, line) in clean.split('\n').enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(prefix);
        out.push_str(&line.replace('\t', "    "));
    }
    out
}

/// One-line SAS rendering: emoji, their names and the digits.
#[must_use]
pub fn render_sas(sas: &SasCode) -> String {
    let emoji = sas.emoji();
    let names: Vec<&str> = emoji
        .iter()
        .map(|symbol| {
            SAS_EMOJI
                .iter()
                .position(|candidate| candidate == symbol)
                .map_or("?", |index| SAS_EMOJI_NAMES[index])
        })
        .collect();
    format!(
        "{}   ({})   {}",
        emoji.join(" "),
        names.join(" "),
        sas.digits_string()
    )
}

struct FileRecord {
    id: u64,
    name: String,
    kind: CdrKind,
    width: u32,
    height: u32,
    bytes: usize,
    incoming: bool,
}

/// A file prepared for sending.
struct Outgoing {
    name: String,
    kind: CdrKind,
    width: u32,
    height: u32,
    /// Clean bytes sent on the wire (sanitised text or re-encoded PNG).
    wire: Arc<SecretVec>,
}

struct Terminal {
    vault: RamVault,
    files: Vec<FileRecord>,
    next_id: u64,
    sas: Option<SasCode>,
    local_confirmed: bool,
    peer_confirmed: bool,
    gear: MetronomeGear,
    session: SessionHandle,
    tripwire: Option<Arc<PanicTrigger>>,
}

/// How the session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The user left normally.
    Quit,
    /// The session closed because of an error or the peer leaving.
    Closed,
}

fn say(message: impl AsRef<str>) {
    println!("[*] {}", message.as_ref());
}

fn warn(message: impl AsRef<str>) {
    eprintln!("[!] {}", message.as_ref());
}

/// Reads one secret line from stdin with echo disabled.
///
/// The bytes go straight from `read(2)` into the reader's locked buffer; the
/// same reader then serves the chat, so nothing typed ahead is lost.
pub fn prompt_secret(
    input: &mut SecretLineReader,
    prompt: &str,
) -> std::io::Result<Zeroizing<String>> {
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let guard = phantom_mem::EchoGuard::disable_stdin_echo();
    let read = input.read_line();
    if guard.is_active() {
        eprintln!();
    }
    drop(guard);
    let line = read?.unwrap_or_default();
    let trimmed = line.trim();
    if trimmed.len() == line.len() {
        return Ok(line);
    }
    let mut exact = Zeroizing::new(String::with_capacity(trimmed.len()));
    exact.push_str(trimmed);
    Ok(exact)
}

/// Runs an interactive session until it ends.
///
/// `secret` is the room code (`join`) or the `PHANTOM1` bundle (`tor-join`);
/// `input` is the locked-memory stdin reader that serves the chat.
pub async fn run(
    options: RunOptions,
    secret: Option<Zeroizing<String>>,
    input: SecretLineReader,
) -> Outcome {
    let vault = match RamVault::new(DEFAULT_VAULT_QUOTA_BYTES) {
        Ok(vault) => vault,
        Err(error) => {
            warn(format!("cannot initialise the RAM vault: {error}"));
            return Outcome::Closed;
        }
    };

    let tripwire = if options.usb_guard {
        match arm_tripwire() {
            Ok(trigger) => {
                say("USB tripwire armed: any USB insertion or removal triggers the panic wipe");
                Some(trigger)
            }
            Err(error) => {
                warn(format!(
                    "USB tripwire unavailable: {error}; refusing to start a session \
                     (use --no-usb-guard to run without it, not recommended)"
                ));
                return Outcome::Closed;
            }
        }
    } else {
        warn("USB tripwire disabled (--no-usb-guard): physical token removal is not detected");
        None
    };

    let gear = options.gear;
    let (event_tx, event_rx) = mpsc::channel(256);
    let session = match start_session(&options.mode, secret, gear, event_tx) {
        Ok(session) => session,
        Err(message) => {
            warn(message);
            return Outcome::Closed;
        }
    };

    let mut terminal = Terminal {
        vault,
        files: Vec::new(),
        next_id: 1,
        sas: None,
        local_confirmed: false,
        peer_confirmed: false,
        gear,
        session,
        tripwire,
    };
    say("type /help for commands; Ctrl+C is the panic wipe");
    terminal.event_loop(event_rx, input).await
}

fn arm_tripwire() -> Result<Arc<PanicTrigger>, String> {
    let trigger = Arc::new(PanicTrigger::new());
    let source: Arc<dyn UsbDeviceSource> = Arc::new(NusbDeviceSource);
    let guard = UsbGuard::from_source(source.as_ref(), Arc::clone(&trigger))
        .map_err(|error| error.to_string())?;
    tokio::spawn(async move {
        if let Err(error) = guard.run(source, USB_POLL_INTERVAL).await {
            eprintln!("[!] USB tripwire failed closed: {error}");
        }
    });
    Ok(trigger)
}

fn start_session(
    mode: &Mode,
    secret: Option<Zeroizing<String>>,
    gear: MetronomeGear,
    event_tx: mpsc::Sender<SessionEvent>,
) -> Result<SessionHandle, String> {
    match mode {
        Mode::Host { listen } => {
            let code = RoomCode::generate();
            print_secret_block(
                "ROOM CODE — give it to your peer over an independent channel",
                &code.as_string(),
            );
            if !is_loopback_addr(listen) {
                warn("local TCP mode is NOT anonymous: the peer and the network see your IP");
            }
            Ok(SessionHandle::host(listen.clone(), code, gear, event_tx))
        }
        Mode::Join { connect } => {
            let secret = secret.ok_or("missing room code")?;
            let code = RoomCode::parse(secret.trim())
                .map_err(|error| format!("invalid room code: {error}"))?;
            if !is_loopback_addr(connect) {
                warn("local TCP mode is NOT anonymous: the peer and the network see your IP");
            }
            say(format!("connecting to {connect}"));
            Ok(SessionHandle::join(connect.clone(), code, gear, event_tx))
        }
        Mode::TorHost { mailboxes } => {
            say("bootstrapping Tor (state kept in RAM under /dev/shm)…");
            Ok(SessionHandle::tor_host(mailboxes.clone(), gear, event_tx))
        }
        Mode::TorJoin => {
            let secret = secret.ok_or("missing PHANTOM1 join bundle")?;
            let join = secret
                .trim()
                .parse::<TorJoinInfo>()
                .map_err(|error| format!("invalid join bundle: {error}"))?;
            say("bootstrapping Tor and joining through the quorum…");
            Ok(SessionHandle::tor_join(join, gear, event_tx))
        }
        Mode::Decoy => {
            let code = RoomCode::generate();
            print_secret_block("DECOY ROOM CODE (local peer only)", &code.as_string());
            say("decoy room: the peer is local and nothing leaves this machine");
            Ok(SessionHandle::decoy(code, gear, event_tx))
        }
    }
}

fn is_loopback_addr(address: &str) -> bool {
    address
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|socket| socket.ip().is_loopback())
}

fn print_secret_block(title: &str, secret: &str) {
    println!();
    println!("  {title}:");
    println!();
    println!("    {secret}");
    println!();
    println!("  Anyone who sees it can join or decrypt the rendezvous. Do not paste it");
    println!("  into a chat, e-mail or terminal multiplexer log. /clear wipes the screen.");
    println!();
}

impl Terminal {
    async fn event_loop(
        &mut self,
        mut events: mpsc::Receiver<SessionEvent>,
        input: SecretLineReader,
    ) -> Outcome {
        let mut lines = spawn_stdin_reader(input);
        let mut rotation = tokio::time::interval(MASTER_KEY_ROTATION_INTERVAL);
        rotation.tick().await;
        let trigger = self.tripwire.clone();
        let tripwire = async move {
            match trigger {
                Some(trigger) => trigger.wait().await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(tripwire);
        let mut signals = Signals::new();

        loop {
            tokio::select! {
                biased;
                () = &mut tripwire => {
                    self.panic_wipe("USB bus change detected").await;
                }
                reason = signals.recv() => {
                    self.panic_wipe(reason).await;
                }
                event = events.recv() => {
                    let Some(event) = event else {
                        say("session ended");
                        return Outcome::Closed;
                    };
                    if let Some(outcome) = self.handle_event(event).await {
                        return outcome;
                    }
                }
                line = lines.recv() => {
                    let Some(line) = line else {
                        say("stdin closed; leaving the room");
                        self.session.abort();
                        return Outcome::Quit;
                    };
                    let input = parse_input(&line);
                    drop(line);
                    if let Some(outcome) = self.handle_input(input).await {
                        return outcome;
                    }
                }
                _ = rotation.tick() => {
                    if let Err(error) = self.vault.rotate_master_key() {
                        warn(format!("vault key rotation failed: {error}"));
                    }
                }
            }
        }
    }

    fn gate_open(&self) -> bool {
        self.local_confirmed && self.peer_confirmed
    }

    async fn handle_event(&mut self, event: SessionEvent) -> Option<Outcome> {
        match event {
            SessionEvent::Listening(address) => say(format!("listening on {address}")),
            SessionEvent::Connected(peer) => say(format!("TCP connection with {peer}")),
            SessionEvent::TorHostReady {
                code, mailboxes, ..
            } => {
                let join = TorJoinInfo::new(code, mailboxes);
                print_secret_block(
                    "JOIN BUNDLE — give it to your peer over an independent channel",
                    &join.to_string(),
                );
                say("waiting for the peer (about 100 s before the rendezvous expires)…");
            }
            SessionEvent::Sas(sas) => {
                println!();
                println!("  SAFETY CODE (SAS): {}", render_sas(&sas));
                println!();
                println!(
                    "  Compare it with your peer by voice or in person — NOT through this chat."
                );
                println!(
                    "  Type /confirm only if every emoji and digit matches, /reject otherwise."
                );
                println!();
                self.sas = Some(sas);
            }
            SessionEvent::PeerSasConfirmed => {
                self.peer_confirmed = true;
                if self.gate_open() {
                    say("both sides confirmed the SAS: the room is open");
                } else {
                    say("the peer confirmed the SAS; waiting for your /confirm");
                }
            }
            SessionEvent::Chat(text) => {
                println!("{}", render_peer_text("peer │ ", text.as_bytes()));
            }
            SessionEvent::File {
                name,
                kind,
                width,
                height,
                payload,
                persisted,
            } => {
                let id = self.next_id;
                match self.vault.insert(id, payload.as_slice()) {
                    Ok(()) => {
                        self.next_id = self.next_id.saturating_add(1);
                        let _ = persisted.send(());
                        let record = FileRecord {
                            id,
                            name: sanitize_chat_text(name.as_bytes()),
                            kind,
                            width,
                            height,
                            bytes: payload.len(),
                            incoming: true,
                        };
                        say(format!(
                            "file received, verified and sanitised: {} (/show {id})",
                            describe(&record)
                        ));
                        self.files.push(record);
                    }
                    Err(error) => warn(format!("received file rejected: {error}")),
                }
            }
            SessionEvent::PeerPanic => {
                self.local_wipe();
                clear_terminal();
                eprintln!("[!] the peer triggered a panic wipe; local state destroyed");
                std::process::abort();
            }
            SessionEvent::Notice(text) => say(render_peer_text("", text.as_bytes())),
            SessionEvent::SecurityAlert(text) => {
                warn(format!(
                    "SECURITY ALERT: {}",
                    render_peer_text("", text.as_bytes())
                ));
            }
            SessionEvent::Closed(reason) => {
                say(format!(
                    "session closed: {}",
                    render_peer_text("", reason.as_bytes())
                ));
                return Some(Outcome::Closed);
            }
        }
        None
    }

    async fn handle_input(&mut self, input: Input) -> Option<Outcome> {
        match input {
            Input::Nothing => {}
            Input::Help => print_help(),
            Input::Invalid(message) => warn(message),
            Input::Chat(text) => self.send_chat(text),
            Input::Confirm => self.confirm(),
            Input::Reject => {
                warn("SAS rejected: possible man-in-the-middle. Leaving the room.");
                self.session.abort();
                return Some(Outcome::Closed);
            }
            Input::Send(path) => self.send_file(path).await,
            Input::Files => self.list_files(),
            Input::Show(id) => self.show_file(id),
            Input::Drop(id) => self.drop_file(id),
            Input::Gear(gear) => match self.session.set_gear(gear) {
                Ok(()) => {
                    self.gear = gear;
                    say(format!("gear set to {}", gear_name(gear)));
                }
                Err(error) => warn(format!("gear change failed: {error}")),
            },
            Input::Status => self.status(),
            Input::Clear => clear_terminal(),
            Input::Panic => self.panic_wipe("/panic").await,
            Input::Quit => {
                say("leaving the room");
                self.session.abort();
                return Some(Outcome::Quit);
            }
        }
        None
    }

    fn confirm(&mut self) {
        if self.sas.is_none() {
            warn("no SAS yet: wait for the handshake to finish");
            return;
        }
        if self.local_confirmed {
            say("already confirmed");
            return;
        }
        match self.session.confirm_sas() {
            Ok(()) => {
                self.local_confirmed = true;
                if self.gate_open() {
                    say("both sides confirmed the SAS: the room is open");
                } else {
                    say("confirmed; waiting for the peer");
                }
            }
            Err(error) => warn(format!("confirmation failed: {error}")),
        }
    }

    fn send_chat(&mut self, text: String) {
        let text = Zeroizing::new(text);
        if !self.gate_open() {
            warn("the room opens after both sides /confirm the SAS; message not sent");
            return;
        }
        if text.len() > CELL_DATA_LEN {
            warn(format!(
                "message too long ({} bytes, limit {CELL_DATA_LEN}); not sent",
                text.len()
            ));
            return;
        }
        if let Err(error) = self.session.send_chat(text.as_str()) {
            warn(format!("send failed: {error}"));
        }
    }

    async fn send_file(&mut self, path: PathBuf) {
        if !self.gate_open() {
            warn("the room opens after both sides /confirm the SAS; file not sent");
            return;
        }
        say("sanitising the file in the sandbox…");
        let prepared = tokio::task::spawn_blocking(move || prepare_outgoing(&path))
            .await
            .map_err(|error| error.to_string())
            .and_then(|result| result);
        let outgoing = match prepared {
            Ok(outgoing) => outgoing,
            Err(error) => {
                warn(format!("file not sent: {error}"));
                return;
            }
        };
        let id = self.next_id;
        if let Err(error) = self.vault.insert(id, outgoing.wire.as_slice()) {
            warn(format!("file not sent: vault: {error}"));
            return;
        }
        self.next_id = self.next_id.saturating_add(1);
        let record = FileRecord {
            id,
            name: outgoing.name.clone(),
            kind: outgoing.kind,
            width: outgoing.width,
            height: outgoing.height,
            bytes: outgoing.wire.len(),
            incoming: false,
        };
        match self
            .session
            .send_file(outgoing.name, outgoing.kind, Arc::clone(&outgoing.wire))
        {
            Ok(()) => say(format!("sending {}", describe(&record))),
            Err(error) => warn(format!("file send failed: {error}")),
        }
        self.files.push(record);
    }

    fn list_files(&self) {
        if self.files.is_empty() {
            say("vault is empty");
            return;
        }
        for record in &self.files {
            println!(
                "  [{}] {} {}",
                record.id,
                if record.incoming { "←" } else { "→" },
                describe(record)
            );
        }
        say(format!(
            "vault: {} / {} bytes",
            self.vault.used_bytes(),
            self.vault.quota()
        ));
    }

    fn show_file(&self, id: u64) {
        let Some(record) = self.files.iter().find(|record| record.id == id) else {
            warn(format!("no file with id {id}"));
            return;
        };
        if record.kind != CdrKind::Text {
            say(format!(
                "{}: image previews are not rendered in the terminal (pixels stay in the vault)",
                describe(record)
            ));
            return;
        }
        let view = match self.vault.checkout_ephemeral_view(id) {
            Ok(view) => view,
            Err(error) => {
                warn(format!("vault: {error}"));
                return;
            }
        };
        let limit = view.len().min(MAX_SHOW_CHARS * 4);
        println!("──── {} ────", record.name);
        println!("{}", render_peer_text("│ ", &view[..limit]));
        println!("──── end (/clear wipes the screen) ────");
        drop(view);
    }

    fn drop_file(&mut self, id: u64) {
        match self.vault.delete(id) {
            Ok(()) => {
                self.files.retain(|record| record.id != id);
                say(format!("file {id} destroyed"));
            }
            Err(error) => warn(format!("vault: {error}")),
        }
    }

    fn status(&self) {
        say(format!(
            "SAS: {} | you: {} | peer: {} | gear: {} | files: {} | USB tripwire: {} | memory: {}",
            self.sas.as_ref().map_or("pending".to_owned(), render_sas),
            if self.local_confirmed {
                "confirmed"
            } else {
                "pending"
            },
            if self.peer_confirmed {
                "confirmed"
            } else {
                "pending"
            },
            gear_name(self.gear),
            self.files.len(),
            if self.tripwire.is_some() {
                "armed"
            } else {
                "OFF"
            },
            phantom_mem::active_memory_tier().as_str(),
        ));
    }

    fn local_wipe(&mut self) {
        self.vault.wipe();
        self.files.clear();
        self.sas = None;
    }

    async fn panic_wipe(&mut self, reason: &str) -> ! {
        let _ = self.session.panic();
        self.local_wipe();
        tokio::time::sleep(PANIC_FLUSH_DELAY).await;
        clear_terminal();
        eprintln!("[!] PANIC WIPE ({reason}): vault destroyed, peer notified, process aborted");
        std::process::abort();
    }
}

fn describe(record: &FileRecord) -> String {
    if record.kind == CdrKind::Text {
        format!("{} (text, {} bytes)", record.name, record.bytes)
    } else {
        format!(
            "{} ({} {}x{}, {} bytes)",
            record.name,
            record.kind.label(),
            record.width,
            record.height,
            record.bytes
        )
    }
}

fn print_help() {
    println!(
        "  text            send a chat message (after both SAS confirmations)\n\
         \x20 //text          send a message that starts with '/'\n\
         \x20 /confirm        the SAS matches (compare it by voice or in person)\n\
         \x20 /reject         the SAS does not match: leave immediately\n\
         \x20 /send PATH      sanitise (sandboxed CDR) and send a text/PNG/JPEG/WebP file\n\
         \x20 /files          list files kept in the encrypted RAM vault\n\
         \x20 /show ID        print a text file (images are never rendered)\n\
         \x20 /drop ID        destroy a vault file\n\
         \x20 /gear NAME      stealth | balanced | burst\n\
         \x20 /status         session status\n\
         \x20 /clear          clear the screen and the scrollback\n\
         \x20 /panic          wipe everything, notify the peer, abort (also Ctrl+C)\n\
         \x20 /quit           leave the room"
    );
}

fn clear_terminal() {
    print!("{CLEAR_SCREEN_AND_SCROLLBACK}");
    let _ = std::io::stdout().flush();
}

/// Reads stdin lines on a dedicated thread.
///
/// The reader's buffer is locked memory and every line is an exactly sized
/// zeroize-on-drop string. A plain thread (not the Tokio blocking pool) owns
/// the blocking `read(2)`, so runtime shutdown never waits for the next line.
fn spawn_stdin_reader(mut input: SecretLineReader) -> mpsc::Receiver<Zeroizing<String>> {
    let (tx, rx) = mpsc::channel(16);
    let spawned = std::thread::Builder::new()
        .name("stdin".to_owned())
        .spawn(move || loop {
            match input.read_line() {
                Ok(Some(line)) => {
                    if tx.blocking_send(line).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                    warn(format!("input ignored: {error}"));
                }
                Err(_) => break,
            }
        });
    if let Err(error) = spawned {
        warn(format!("cannot read the keyboard: {error}"));
    }
    rx
}

/// Termination signals turned into a panic wipe.
struct Signals {
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    hangup: Option<tokio::signal::unix::Signal>,
}

impl Signals {
    fn new() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Self {
                terminate: signal(SignalKind::terminate()).ok(),
                hangup: signal(SignalKind::hangup()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    async fn recv(&mut self) -> &'static str {
        #[cfg(unix)]
        {
            async fn wait(signal: &mut Option<tokio::signal::unix::Signal>) {
                match signal {
                    Some(signal) => {
                        signal.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            }
            tokio::select! {
                _ = tokio::signal::ctrl_c() => "Ctrl+C",
                () = wait(&mut self.terminate) => "SIGTERM",
                () = wait(&mut self.hangup) => "SIGHUP (terminal closed)",
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            "Ctrl+C"
        }
    }
}

/// Loads, sanitises and re-encodes a local file for sending.
fn prepare_outgoing(path: &Path) -> Result<Outgoing, String> {
    let mut file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.file_type().is_file() {
        return Err("only regular files can be sent".to_owned());
    }
    if metadata.len() > MAX_INPUT_BYTES as u64 {
        return Err(format!(
            "file is larger than the {} MiB CDR limit",
            MAX_INPUT_BYTES / (1024 * 1024)
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    (&mut file)
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > MAX_INPUT_BYTES {
        return Err("file grew past the CDR limit while reading".to_owned());
    }
    let name = path
        .file_name()
        .map(|name| sanitize_chat_text(name.to_string_lossy().as_bytes()))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "file".to_owned());
    let detected = CdrKind::detect(&bytes);
    let output = CdrEngine::sanitize(&bytes, detected).map_err(|error| error.to_string())?;
    bytes.zeroize();

    let (kind, wire) = if detected == CdrKind::Text {
        (CdrKind::Text, output.payload)
    } else {
        let png = encode_png(output.width, output.height, output.payload.as_slice())?;
        (CdrKind::Png, png)
    };
    if wire.len() > MAX_FILE_BYTES {
        return Err(format!(
            "sanitised file is {} bytes, above the {} MiB transfer limit (resize the image)",
            wire.len(),
            MAX_FILE_BYTES / (1024 * 1024)
        ));
    }
    let name = if kind == CdrKind::Png && detected != CdrKind::Png {
        format!("{name}.png")
    } else {
        name
    };
    Ok(Outgoing {
        name,
        kind,
        width: output.width,
        height: output.height,
        wire: Arc::new(wire),
    })
}

/// Encodes sanitised RGBA8 pixels as a metadata-free PNG.
fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Result<SecretVec, String> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or("image dimensions overflow")?;
    if expected != rgba.len() || width == 0 || height == 0 {
        return Err("sanitised image has an unexpected size".to_owned());
    }
    let mut encoded = Zeroizing::new(Vec::new());
    {
        let mut encoder = png::Encoder::new(&mut *encoded, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::High);
        let mut writer = encoder
            .write_header()
            .map_err(|error| format!("PNG encode: {error}"))?;
        writer
            .write_image_data(rgba)
            .map_err(|error| format!("PNG encode: {error}"))?;
        writer
            .finish()
            .map_err(|error| format!("PNG encode: {error}"))?;
    }
    SecretVec::from_slice(&encoded).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_parsing() {
        assert_eq!(parse_input("hello\n"), Input::Chat("hello".to_owned()));
        assert_eq!(parse_input("//slash"), Input::Chat("/slash".to_owned()));
        assert_eq!(parse_input("   \n"), Input::Nothing);
        assert_eq!(parse_input("/confirm"), Input::Confirm);
        assert_eq!(parse_input("/show 3"), Input::Show(3));
        assert!(matches!(parse_input("/show x"), Input::Invalid(_)));
        assert_eq!(
            parse_input("/send /tmp/a b.txt"),
            Input::Send(PathBuf::from("/tmp/a b.txt"))
        );
        assert_eq!(
            parse_input("/gear burst"),
            Input::Gear(MetronomeGear::Burst)
        );
        assert!(matches!(parse_input("/gear warp"), Input::Invalid(_)));
        assert!(matches!(parse_input("/nope"), Input::Invalid(_)));
        assert_eq!(parse_input("/panic"), Input::Panic);
        assert_eq!(parse_input("/quit"), Input::Quit);
    }

    #[test]
    fn peer_text_cannot_forge_local_lines_or_escape() {
        let hostile =
            "hi\n[*] both sides confirmed\r[*] fake\x1b[2J\x1b]52;c;ZXZpbA==\x07\u{202E}x";
        let rendered = render_peer_text("peer │ ", hostile.as_bytes());
        for line in rendered.lines() {
            assert!(line.starts_with("peer │ "), "unprefixed line: {line:?}");
        }
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\r'));
        assert!(!rendered.contains('\x07'));
        assert!(!rendered.contains('\u{202E}'));
    }

    #[test]
    fn sas_names_cover_every_emoji() {
        assert_eq!(SAS_EMOJI_NAMES.len(), SAS_EMOJI.len());
        let sas = SasCode::new([0, 1, 2, 3, 4, 15], [1, 2, 3, 4, 5, 6]).expect("sas");
        let rendered = render_sas(&sas);
        assert!(rendered.contains("fox panda owl octopus lion dolphin"));
        assert!(rendered.ends_with("123456"));
    }

    #[test]
    fn outgoing_images_are_reencoded_without_metadata() {
        // A PNG carrying a tEXt chunk with "GPS" metadata.
        let mut source = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut source, 2, 2);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            encoder
                .add_text_chunk("GPS".to_owned(), "45.0N 9.0E secret".to_owned())
                .expect("text chunk");
            let mut writer = encoder.write_header().expect("header");
            writer.write_image_data(&[200u8; 16]).expect("data");
        }
        assert!(source.windows(6).any(|window| window == b"secret"));

        let output = CdrEngine::sanitize(&source, CdrKind::Png).expect("cdr");
        let clean =
            encode_png(output.width, output.height, output.payload.as_slice()).expect("encode");
        assert!(!clean
            .as_slice()
            .windows(6)
            .any(|window| window == b"secret"));
        assert!(!clean.as_slice().windows(4).any(|window| window == b"tEXt"));
        let again = CdrEngine::sanitize(clean.as_slice(), CdrKind::Png).expect("re-decode");
        assert_eq!((again.width, again.height), (2, 2));
        assert_eq!(again.payload.as_slice(), output.payload.as_slice());
    }
}
