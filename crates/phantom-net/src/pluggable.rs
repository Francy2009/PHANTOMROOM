//! Bridges and pluggable transports: hide the fact that Tor is being used.
//!
//! A plain Tor client connects to public relays whose addresses are listed
//! in the consensus, so the network provider sees "this person uses Tor".
//! With *bridges* (unlisted entry relays) reached through a *pluggable
//! transport* such as `obfs4`, `webtunnel` or `snowflake`, the first hop
//! looks like random bytes, HTTPS or WebRTC instead.
//!
//! # Why the transport is started here and not by Arti
//!
//! The kernel cage forbids `execve`/`fork` once engaged, so a transport
//! started on demand by Arti could never run. Instead the binary is launched
//! **before** the cage with the managed-transport protocol (Tor's
//! `pt-spec.txt`, version 1), its SOCKS ports are read from its standard
//! output, and Arti is configured with *unmanaged* transports pointing at
//! those ports (`proxy_addr`). Arti itself never executes anything.
//!
//! The transport process runs outside the cage, like the transport of Tor
//! Browser; its state directory is a fresh 0700 directory on `/dev/shm`. It
//! exits when PHANTOMROOM exits (`TOR_PT_EXIT_ON_STDIN_CLOSE=1`).
//!
//! Bridge lines are never embedded: they must come from the Tor Project
//! (`bridges.torproject.org`, the `@GetBridgesBot` Telegram bot or e-mail to
//! `bridges@torproject.org`). Using bridges fails closed: if anything goes
//! wrong the program refuses to start instead of falling back to direct Tor.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{mpsc, OnceLock};
use std::time::Duration;

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BridgeConfigBuilder, TorClientConfigBuilder};

/// How long a transport may take to report its SOCKS ports.
pub const PT_LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of bridge lines accepted.
pub const MAX_BRIDGES: usize = 32;

/// Maximum length of one line of transport output.
const MAX_PT_LINE: usize = 4096;

/// Known transport client binaries and the transports they usually provide.
///
/// Only used to *choose* a binary; the binary itself reports what it really
/// supports (`CMETHOD-ERROR`), and that answer is authoritative.
pub const PT_BINARIES: [(&str, &[&str]); 3] = [
    (
        "lyrebird",
        &["obfs4", "webtunnel", "meek_lite", "scramblesuit", "obfs3"],
    ),
    (
        "obfs4proxy",
        &["obfs4", "meek_lite", "scramblesuit", "obfs3"],
    ),
    ("snowflake-client", &["snowflake"]),
];

/// Errors while setting up bridges. Messages are shown to the person.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BridgeError {
    /// A bridge line could not be parsed.
    #[error("riga {line}: ponte non valido ({reason})")]
    InvalidLine {
        /// 1-based line number.
        line: usize,
        /// Parser explanation.
        reason: String,
    },
    /// No bridge in the input.
    #[error("nessun ponte trovato (righe vuote o commenti soltanto)")]
    Empty,
    /// Too many bridge lines.
    #[error("troppi ponti (massimo {MAX_BRIDGES})")]
    TooMany,
    /// No binary provides a needed transport.
    #[error(
        "nessun programma installato fornisce il trasporto «{0}» (installa lyrebird, obfs4proxy \
         o snowflake-client, oppure indica il percorso con --trasporto)"
    )]
    NoBinary(String),
    /// The transport binary could not be started or misbehaved.
    #[error("trasporto {binary}: {reason}")]
    Launch {
        /// Binary path.
        binary: String,
        /// What went wrong.
        reason: String,
    },
    /// Arti rejected the resulting configuration.
    #[error("configurazione dei ponti rifiutata da Tor: {0}")]
    Config(String),
    /// Bridges were already installed for this process.
    #[error("i ponti sono già configurati")]
    AlreadyInstalled,
}

/// One validated bridge line.
#[derive(Clone, PartialEq, Eq)]
pub struct BridgeLine {
    line: String,
    transport: Option<String>,
}

impl std::fmt::Debug for BridgeLine {
    // Bridge addresses are secret-ish (a censor wants them): never log them.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeLine")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl BridgeLine {
    /// The pluggable transport this bridge needs (`None` for a plain bridge).
    #[must_use]
    pub fn transport(&self) -> Option<&str> {
        self.transport.as_deref()
    }

    /// Address of a plain bridge. Those with a transport are reached by it.
    fn address(&self) -> Option<SocketAddr> {
        if self.transport.is_some() {
            return None;
        }
        self.line
            .split_whitespace()
            .find_map(|word| word.parse().ok())
    }

    fn builder(&self) -> Result<BridgeConfigBuilder, BridgeError> {
        self.line
            .parse::<BridgeConfigBuilder>()
            .map_err(|error| BridgeError::Config(error.to_string()))
    }
}

/// Parses bridge lines (one per line; blank lines and `#` comments ignored;
/// an optional leading `Bridge` keyword is accepted, as in `torrc`).
pub fn parse_bridge_lines(text: &str) -> Result<Vec<BridgeLine>, BridgeError> {
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if out.len() == MAX_BRIDGES {
            return Err(BridgeError::TooMany);
        }
        let builder: BridgeConfigBuilder =
            line.parse()
                .map_err(
                    |error: tor_guardmgr_error::ParseError| BridgeError::InvalidLine {
                        line: index + 1,
                        reason: error.to_string(),
                    },
                )?;
        builder.build().map_err(|error| BridgeError::InvalidLine {
            line: index + 1,
            reason: error.to_string(),
        })?;
        let transport = builder
            .get_transport()
            .filter(|name| !name.is_empty() && *name != "-")
            .map(str::to_owned);
        out.push(BridgeLine {
            line: line.to_owned(),
            transport,
        });
    }
    if out.is_empty() {
        return Err(BridgeError::Empty);
    }
    Ok(out)
}

/// The parse error type of [`BridgeConfigBuilder`]'s `FromStr`.
mod tor_guardmgr_error {
    pub type ParseError = <arti_client::config::BridgeConfigBuilder as std::str::FromStr>::Err;
}

/// One line of managed-transport output that matters to a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtMessage {
    /// `VERSION 1`.
    Version(String),
    /// `VERSION-ERROR …` / `ENV-ERROR …`.
    Fatal(String),
    /// `CMETHOD <name> socks5 <addr>`.
    Method {
        /// Transport name.
        name: String,
        /// Local SOCKS5 address.
        addr: SocketAddr,
    },
    /// `CMETHOD-ERROR <name> <message>`.
    MethodError {
        /// Transport name.
        name: String,
        /// Explanation.
        message: String,
    },
    /// `CMETHODS DONE`.
    Done,
    /// Anything else (`LOG`, `STATUS`, unknown keywords): ignored.
    Other,
}

/// Parses one line of managed-transport output.
#[must_use]
pub fn parse_pt_line(line: &str) -> PtMessage {
    let line = line.trim_end_matches(['\r', '\n']);
    let (keyword, rest) = line.split_once(' ').unwrap_or((line, ""));
    match keyword {
        "VERSION" => PtMessage::Version(rest.trim().to_owned()),
        "VERSION-ERROR" | "ENV-ERROR" => PtMessage::Fatal(line.to_owned()),
        "CMETHODS" if rest.trim() == "DONE" => PtMessage::Done,
        "CMETHOD" => {
            let mut fields = rest.split_whitespace();
            match (fields.next(), fields.next(), fields.next()) {
                (Some(name), Some("socks5"), Some(addr)) => {
                    match addr.parse::<SocketAddr>() {
                        Ok(addr) if addr.ip().is_loopback() => PtMessage::Method {
                            name: name.to_owned(),
                            addr,
                        },
                        // A transport listening anywhere but loopback would
                        // expose an open proxy: refuse it.
                        _ => PtMessage::MethodError {
                            name: name.to_owned(),
                            message: format!("indirizzo non locale o non valido: {addr}"),
                        },
                    }
                }
                (Some(name), Some(protocol), _) => PtMessage::MethodError {
                    name: name.to_owned(),
                    message: format!("protocollo proxy non supportato: {protocol}"),
                },
                _ => PtMessage::Fatal(format!("riga CMETHOD malformata: {line}")),
            }
        }
        "CMETHOD-ERROR" => {
            let (name, message) = rest.split_once(' ').unwrap_or((rest, ""));
            PtMessage::MethodError {
                name: name.to_owned(),
                message: message.to_owned(),
            }
        }
        _ => PtMessage::Other,
    }
}

/// Reads the managed-transport handshake until `CMETHODS DONE`.
///
/// Every transport in `wanted` must be provided; any error is fatal (fail
/// closed: a missing transport would leave bridges unusable).
pub fn read_pt_handshake<R: BufRead>(
    reader: &mut R,
    wanted: &[String],
) -> Result<BTreeMap<String, SocketAddr>, String> {
    let mut methods = BTreeMap::new();
    let mut version_ok = false;
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader
            .by_ref()
            .take(MAX_PT_LINE as u64)
            .read_line(&mut line)
            .map_err(|error| format!("lettura dell'output non riuscita: {error}"))?;
        if read == 0 {
            return Err("il programma si è chiuso prima di essere pronto".to_owned());
        }
        if !line.ends_with('\n') && read == MAX_PT_LINE {
            return Err("riga di output troppo lunga".to_owned());
        }
        match parse_pt_line(&line) {
            PtMessage::Version(version) if version == "1" => version_ok = true,
            PtMessage::Version(version) => {
                return Err(format!("versione del protocollo non supportata: {version}"));
            }
            PtMessage::Fatal(message) => return Err(message),
            PtMessage::Method { name, addr } => {
                if !version_ok {
                    return Err("CMETHOD prima di VERSION".to_owned());
                }
                if wanted.contains(&name) {
                    methods.insert(name, addr);
                }
            }
            PtMessage::MethodError { name, message } => {
                if wanted.contains(&name) {
                    return Err(format!("«{name}» non disponibile: {message}"));
                }
            }
            PtMessage::Done => break,
            PtMessage::Other => {}
        }
    }
    if !version_ok {
        return Err("manca la riga VERSION".to_owned());
    }
    if let Some(missing) = wanted.iter().find(|name| !methods.contains_key(*name)) {
        return Err(format!("«{missing}» non è stato avviato"));
    }
    Ok(methods)
}

/// A running transport client.
pub struct PtProcess {
    binary: PathBuf,
    child: Child,
    /// Held open: closing it tells the transport to exit.
    _stdin: Option<ChildStdin>,
    stdout: Option<BufReader<ChildStdout>>,
    methods: BTreeMap<String, SocketAddr>,
    _state: phantom_mem::RamDir,
}

impl std::fmt::Debug for PtProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtProcess")
            .field("binary", &self.binary)
            .field("transports", &self.methods.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl PtProcess {
    /// Starts `binary` as a managed client transport for `transports`.
    ///
    /// Must run before the kernel cage, because it forks and executes. The
    /// answer of the program is read on a thread of its own, which has ended
    /// when this succeeds, so that nothing runs outside the cage. After an error
    /// it may still be there, and the application must not start.
    pub fn launch(binary: &Path, transports: &[String]) -> Result<Self, BridgeError> {
        Self::launch_with(binary, &[], transports, PT_LAUNCH_TIMEOUT)
    }

    fn launch_with(
        binary: &Path,
        args: &[&str],
        transports: &[String],
        timeout: Duration,
    ) -> Result<Self, BridgeError> {
        let fail = |reason: String| BridgeError::Launch {
            binary: binary.display().to_string(),
            reason,
        };
        if !binary.is_absolute() {
            return Err(fail("serve un percorso assoluto".to_owned()));
        }
        let state = phantom_mem::RamDir::create(phantom_mem::scratch(), "phantomroom-pt")
            .map_err(|error| fail(format!("cartella di stato in RAM: {error}")))?;
        let mut child = Command::new(binary)
            .args(args)
            .env_clear()
            .env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
            .env("TOR_PT_STATE_LOCATION", state.path())
            .env("TOR_PT_CLIENT_TRANSPORTS", transports.join(","))
            .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| fail(format!("avvio non riuscito: {error}")))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        // From here on, leaving this function stops the program.
        let mut process = Self {
            binary: binary.to_owned(),
            child,
            _stdin: stdin,
            stdout: None,
            methods: BTreeMap::new(),
            _state: state,
        };
        let stdout = stdout.ok_or_else(|| fail("pipe non disponibile".to_owned()))?;

        let wanted = transports.to_vec();
        let (answer, answered) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let methods = read_pt_handshake(&mut reader, &wanted);
            let _ = answer.send((reader, methods));
        });
        // Without an answer the thread is left where it is: if the program has
        // started others, they too hold its output open, and stopping the
        // program would not end the reading.
        let (reader, methods) = answered.recv_timeout(timeout).map_err(|_| {
            let seconds = timeout.as_secs();
            fail(format!("nessuna risposta in {seconds} secondi"))
        })?;
        process.methods = methods.map_err(fail)?;
        process.stdout = Some(reader);
        // It has nothing left to do.
        let _ = thread.join();
        Ok(process)
    }

    /// Transport name → local SOCKS5 address.
    #[must_use]
    pub fn methods(&self) -> &BTreeMap<String, SocketAddr> {
        &self.methods
    }

    /// Keeps reading the transport's log output so it never blocks on a
    /// full pipe. Call after the kernel cage: the thread is then confined.
    pub fn start_draining(&mut self) {
        if let Some(mut stdout) = self.stdout.take() {
            let _ = std::thread::Builder::new()
                .name("pt-drain".to_owned())
                .spawn(move || {
                    let mut sink = std::io::sink();
                    let _ = std::io::copy(&mut stdout, &mut sink);
                    let _ = sink.flush();
                });
        }
    }

    /// The transport process is still running.
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for PtProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Finds an installed binary providing `transport` in `search_dirs`.
#[must_use]
pub fn find_pt_binary(transport: &str, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    find_pt_binary_with(transport, search_dirs, |path| path.is_file())
}

fn find_pt_binary_with(
    transport: &str,
    search_dirs: &[PathBuf],
    exists: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    PT_BINARIES
        .iter()
        .filter(|(_, provides)| provides.contains(&transport))
        .flat_map(|(name, _)| search_dirs.iter().map(move |dir| dir.join(name)))
        .find(|path| exists(path))
}

/// Directories searched for transport binaries: `$PATH` plus the usual
/// install locations (Tor Browser ships `lyrebird` in its own folder, which
/// must then be given explicitly with `--trasporto`).
#[must_use]
pub fn default_search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    for extra in ["/usr/bin", "/usr/local/bin", "/usr/sbin"] {
        let extra = PathBuf::from(extra);
        if !dirs.contains(&extra) {
            dirs.push(extra);
        }
    }
    dirs.retain(|dir| dir.is_absolute());
    dirs
}

/// Bridges in use by this process, with the transports serving them.
#[derive(Debug)]
pub struct BridgeSetup {
    lines: Vec<BridgeLine>,
    transports: BTreeMap<String, SocketAddr>,
}

impl BridgeSetup {
    /// Combines bridge lines with the transports started for them.
    pub fn new(
        lines: Vec<BridgeLine>,
        transports: BTreeMap<String, SocketAddr>,
    ) -> Result<Self, BridgeError> {
        let setup = Self { lines, transports };
        // Validate now, so a bad combination is reported at startup.
        let mut builder = TorClientConfigBuilder::default();
        setup.apply(&mut builder)?;
        builder
            .build()
            .map_err(|error| BridgeError::Config(error.to_string()))?;
        Ok(setup)
    }

    /// Short label for the UI, e.g. `obfs4` or `obfs4+snowflake`.
    #[must_use]
    pub fn label(&self) -> String {
        let mut names: Vec<&str> = self
            .lines
            .iter()
            .map(|line| line.transport().unwrap_or("diretti"))
            .collect();
        names.sort_unstable();
        names.dedup();
        names.join("+")
    }

    /// Every bridge uses a pluggable transport (plain bridges do not hide
    /// that the traffic is Tor).
    #[must_use]
    pub fn all_obfuscated(&self) -> bool {
        self.lines.iter().all(|line| line.transport().is_some())
    }

    /// TCP ports of everything this process connects to: the transports and
    /// the plain bridges.
    #[must_use]
    pub fn ports(&self) -> Vec<u16> {
        let plain = self.lines.iter().filter_map(BridgeLine::address);
        self.transports
            .values()
            .copied()
            .chain(plain)
            .map(|address| address.port())
            .collect()
    }

    /// Adds the bridges and unmanaged transports to an Arti configuration.
    pub fn apply(&self, builder: &mut TorClientConfigBuilder) -> Result<(), BridgeError> {
        let bridges = builder.bridges();
        bridges.enabled(tor_config::BoolOrAuto::Explicit(true));
        for line in &self.lines {
            bridges.bridges().push(line.builder()?);
        }
        for (name, addr) in &self.transports {
            let mut transport = TransportConfigBuilder::default();
            transport
                .protocols(vec![name.parse().map_err(|_| {
                    BridgeError::Config(format!("nome di trasporto: {name}"))
                })?])
                .proxy_addr(*addr);
            bridges.transports().push(transport);
        }
        Ok(())
    }
}

static BRIDGES: OnceLock<BridgeSetup> = OnceLock::new();

/// Installs the bridges for every Tor client this process creates.
pub fn install_bridges(setup: BridgeSetup) -> Result<(), BridgeError> {
    BRIDGES
        .set(setup)
        .map_err(|_| BridgeError::AlreadyInstalled)
}

/// The bridges in use, if any.
#[must_use]
pub fn installed_bridges() -> Option<&'static BridgeSetup> {
    BRIDGES.get()
}

/// Everything that must stay alive while bridges are in use.
#[derive(Debug, Default)]
pub struct BridgeRuntime {
    processes: Vec<PtProcess>,
}

impl BridgeRuntime {
    /// Starts draining every transport's output (call after the cage).
    pub fn start_draining(&mut self) {
        for process in &mut self.processes {
            process.start_draining();
        }
    }

    /// Process ids of the transports, which are stopped at the end.
    #[must_use]
    pub fn process_ids(&self) -> Vec<u32> {
        self.processes
            .iter()
            .map(|process| process.child.id())
            .collect()
    }
}

/// Reads bridge lines, starts the transports they need and installs the
/// result globally. `explicit_binary` overrides the automatic search.
///
/// Must run before the kernel cage and before any Tor client is created.
pub fn setup_bridges(
    text: &str,
    explicit_binary: Option<&Path>,
    search_dirs: &[PathBuf],
) -> Result<BridgeRuntime, BridgeError> {
    let lines = parse_bridge_lines(text)?;
    // Group the needed transports by the binary that will serve them.
    let mut by_binary: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    for transport in lines.iter().filter_map(BridgeLine::transport) {
        let binary = match explicit_binary {
            Some(binary) => binary.to_owned(),
            None => find_pt_binary(transport, search_dirs)
                .ok_or_else(|| BridgeError::NoBinary(transport.to_owned()))?,
        };
        let entry = by_binary.entry(binary).or_default();
        if !entry.iter().any(|known| known == transport) {
            entry.push(transport.to_owned());
        }
    }
    let mut runtime = BridgeRuntime::default();
    let mut transports = BTreeMap::new();
    for (binary, wanted) in by_binary {
        let process = PtProcess::launch(&binary, &wanted)?;
        transports.extend(process.methods().clone());
        runtime.processes.push(process);
    }
    install_bridges(BridgeSetup::new(lines, transports)?)?;
    Ok(runtime)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    // Fictitious bridges (documentation addresses, made-up fingerprints).
    const OBFS4: &str = "Bridge obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F \
         cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";
    const PLAIN: &str = "198.51.100.7:9001 7DD62766BF2052432051D7B7E08A22F7E34A4543";

    #[test]
    fn bridge_lines_are_parsed_with_their_transport() {
        let text = format!("# my bridges\n\n{OBFS4}\n   \n{PLAIN}\n");
        let lines = parse_bridge_lines(&text).expect("valid lines");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].transport(), Some("obfs4"));
        assert_eq!(lines[1].transport(), None);
        // Debug never shows the address.
        assert!(!format!("{lines:?}").contains("192.0.2.55"));
    }

    #[test]
    fn bad_and_empty_inputs_are_rejected_with_the_line_number() {
        assert_eq!(parse_bridge_lines("# nothing\n\n"), Err(BridgeError::Empty));
        match parse_bridge_lines(&format!("{PLAIN}\nnot a bridge at all\n")) {
            Err(BridgeError::InvalidLine { line, .. }) => assert_eq!(line, 2),
            other => panic!("unexpected: {other:?}"),
        }
        let many = format!("{PLAIN}\n").repeat(MAX_BRIDGES + 1);
        assert_eq!(parse_bridge_lines(&many), Err(BridgeError::TooMany));
    }

    #[test]
    fn pt_output_lines_are_parsed() {
        assert_eq!(parse_pt_line("VERSION 1\n"), PtMessage::Version("1".into()));
        assert_eq!(
            parse_pt_line("CMETHOD obfs4 socks5 127.0.0.1:33235"),
            PtMessage::Method {
                name: "obfs4".into(),
                addr: "127.0.0.1:33235".parse().expect("addr"),
            }
        );
        assert!(matches!(
            parse_pt_line("CMETHOD obfs4 socks5 0.0.0.0:33235"),
            PtMessage::MethodError { .. }
        ));
        assert!(matches!(
            parse_pt_line("CMETHOD obfs4 socks4 127.0.0.1:1"),
            PtMessage::MethodError { .. }
        ));
        assert_eq!(
            parse_pt_line("CMETHOD-ERROR webtunnel no such transport is supported"),
            PtMessage::MethodError {
                name: "webtunnel".into(),
                message: "no such transport is supported".into(),
            }
        );
        assert_eq!(parse_pt_line("CMETHODS DONE"), PtMessage::Done);
        assert!(matches!(
            parse_pt_line("ENV-ERROR no TOR_PT_STATE_LOCATION"),
            PtMessage::Fatal(_)
        ));
        assert_eq!(
            parse_pt_line("LOG SEVERITY=notice MESSAGE=\"hi\""),
            PtMessage::Other
        );
    }

    #[test]
    fn handshake_requires_every_wanted_transport() {
        let wanted = vec!["obfs4".to_owned()];
        let ok = "VERSION 1\nCMETHOD obfs4 socks5 127.0.0.1:4000\n\
                  CMETHOD meek_lite socks5 127.0.0.1:4001\nCMETHODS DONE\n";
        let methods = read_pt_handshake(&mut Cursor::new(ok), &wanted).expect("ok");
        assert_eq!(methods.len(), 1, "only wanted transports are kept");

        let missing = "VERSION 1\nCMETHODS DONE\n";
        assert!(read_pt_handshake(&mut Cursor::new(missing), &wanted).is_err());
        let refused = "VERSION 1\nCMETHOD-ERROR obfs4 nope\nCMETHODS DONE\n";
        assert!(read_pt_handshake(&mut Cursor::new(refused), &wanted).is_err());
        let early_eof = "VERSION 1\nCMETHOD obfs4 socks5 127.0.0.1:4000\n";
        assert!(read_pt_handshake(&mut Cursor::new(early_eof), &wanted).is_err());
        let no_version = "CMETHOD obfs4 socks5 127.0.0.1:4000\nCMETHODS DONE\n";
        assert!(read_pt_handshake(&mut Cursor::new(no_version), &wanted).is_err());
        let wrong_version = "VERSION 2\n";
        assert!(read_pt_handshake(&mut Cursor::new(wrong_version), &wanted).is_err());
        let long = format!("VERSION 1\nLOG {}\n", "x".repeat(MAX_PT_LINE));
        assert!(read_pt_handshake(&mut Cursor::new(long), &wanted).is_err());
    }

    #[test]
    fn setup_builds_a_valid_arti_configuration() {
        let lines = parse_bridge_lines(OBFS4).expect("line");
        let transports =
            BTreeMap::from([("obfs4".to_owned(), "127.0.0.1:4000".parse().expect("addr"))]);
        let setup = BridgeSetup::new(lines, transports).expect("valid setup");
        assert_eq!(setup.label(), "obfs4");
        assert!(setup.all_obfuscated());
        // The transport is on this computer, and it is the one that connects.
        assert_eq!(setup.ports(), [4000]);
        let lines = parse_bridge_lines(&format!("{PLAIN}\nBridge {PLAIN}")).expect("lines");
        let setup = BridgeSetup::new(lines, BTreeMap::new()).expect("valid setup");
        assert_eq!(setup.ports(), [9001, 9001]);

        // A bridge whose transport is not running is rejected up front.
        let lines = parse_bridge_lines(OBFS4).expect("line");
        assert!(matches!(
            BridgeSetup::new(lines, BTreeMap::new()),
            Err(BridgeError::Config(_))
        ));
    }

    #[test]
    fn binaries_are_found_by_transport_in_preference_order() {
        let dirs = [PathBuf::from("/opt/a"), PathBuf::from("/opt/b")];
        let installed = |names: &'static [&'static str]| {
            move |path: &Path| names.iter().any(|name| path == Path::new(name))
        };
        assert_eq!(find_pt_binary_with("obfs4", &dirs, installed(&[])), None);
        // lyrebird is preferred over obfs4proxy, whatever the directory.
        assert_eq!(
            find_pt_binary_with(
                "obfs4",
                &dirs,
                installed(&["/opt/a/obfs4proxy", "/opt/b/lyrebird"])
            ),
            Some(PathBuf::from("/opt/b/lyrebird"))
        );
        // obfs4proxy cannot serve webtunnel.
        assert_eq!(
            find_pt_binary_with("webtunnel", &dirs, installed(&["/opt/a/obfs4proxy"])),
            None
        );
        assert_eq!(
            find_pt_binary_with("snowflake", &dirs, installed(&["/opt/b/snowflake-client"])),
            Some(PathBuf::from("/opt/b/snowflake-client"))
        );
    }

    fn sh(script: &str, timeout: Duration) -> Result<PtProcess, BridgeError> {
        PtProcess::launch_with(
            Path::new("/bin/sh"),
            &["-c", script],
            &["obfs4".to_owned()],
            timeout,
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_conforming_transport_is_started_and_stopped() {
        // Prints the handshake, then waits for stdin to close, like a real
        // transport with TOR_PT_EXIT_ON_STDIN_CLOSE=1.
        let script = "[ \"$TOR_PT_MANAGED_TRANSPORT_VER\" = 1 ] || exit 3; \
                      [ \"$TOR_PT_CLIENT_TRANSPORTS\" = obfs4 ] || exit 4; \
                      [ -d \"$TOR_PT_STATE_LOCATION\" ] || exit 5; \
                      [ -z \"$HOME\" ] || exit 6; \
                      echo 'VERSION 1'; echo 'LOG SEVERITY=notice MESSAGE=\"x\"'; \
                      echo 'CMETHOD obfs4 socks5 127.0.0.1:4000'; echo 'CMETHODS DONE'; \
                      while read -r line; do :; done";
        let mut process = sh(script, Duration::from_secs(10)).expect("fake transport");
        assert_eq!(
            process.methods().get("obfs4"),
            Some(&"127.0.0.1:4000".parse().expect("addr"))
        );
        assert!(process.is_running());
        process.start_draining();
        drop(process);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_failing_or_silent_transport_is_refused() {
        let refused = sh(
            "echo 'VERSION 1'; echo 'CMETHOD-ERROR obfs4 broken'; echo 'CMETHODS DONE'",
            Duration::from_secs(10),
        );
        assert!(
            matches!(refused, Err(BridgeError::Launch { .. })),
            "{refused:?}"
        );
        let exits = sh("exit 0", Duration::from_secs(10));
        assert!(matches!(exits, Err(BridgeError::Launch { .. })));
        // The second one has started another program, which keeps its output
        // open and is not stopped with it.
        for script in ["while read -r line; do :; done", "sleep 20 & wait"] {
            let started = std::time::Instant::now();
            let silent = sh(script, Duration::from_millis(300));
            assert!(matches!(silent, Err(BridgeError::Launch { .. })));
            assert!(started.elapsed() < Duration::from_secs(5), "{script}");
        }
        assert!(matches!(
            PtProcess::launch(Path::new("relative/lyrebird"), &["obfs4".to_owned()]),
            Err(BridgeError::Launch { .. })
        ));
    }

    /// Runs against a real obfs4 client when one is installed. The CI has one
    /// only for the conversations of `phantom-app/tests/tor_network.rs`, which
    /// go through a real bridge too.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_real_obfs4_client_reports_a_loopback_socks_port() {
        let Some(binary) = find_pt_binary("obfs4", &default_search_dirs()) else {
            eprintln!("no obfs4 client installed: real-binary check skipped");
            return;
        };
        let process = PtProcess::launch(&binary, &["obfs4".to_owned()]).expect("real transport");
        let addr = process.methods()["obfs4"];
        assert!(addr.ip().is_loopback());
        // The port really accepts connections (SOCKS5 server is up).
        std::net::TcpStream::connect(addr).expect("socks port open");
        let lines = parse_bridge_lines(OBFS4).expect("line");
        BridgeSetup::new(lines, process.methods().clone()).expect("setup");
    }
}
