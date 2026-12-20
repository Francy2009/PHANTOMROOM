//! Command-line parsing for the terminal front-end.
//!
//! Parsing is strict: an unknown argument is an error instead of being
//! silently ignored, because a mistyped safety flag (for example
//! `--require-locked-secret`) must never fall back to a weaker default.
//!
//! Secrets (room codes, `PHANTOM1` bundles) are read from standard input by
//! default. Passing them as arguments still works for scripting, but it puts
//! them in `/proc/<pid>/cmdline` and in the shell history, so the parser
//! records that and the binary prints a warning.

use std::fmt;

use phantom_net::{
    is_valid_mailbox_host, validate_mailbox_endpoints, MailboxEndpoint, MetronomeGear,
};

/// Default local TCP address for Phase A.
pub const DEFAULT_LOCAL_ADDR: &str = "127.0.0.1:9000";

/// What the binary should do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print usage and exit.
    Help,
    /// Print the version and exit.
    Version,
    /// Report which protections this machine can enforce.
    Doctor,
    /// Run an interactive session.
    Run(RunOptions),
}

/// Session mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Local TCP host (Phase A, not anonymous).
    Host {
        /// Listen address.
        listen: String,
    },
    /// Local TCP joiner (Phase A, not anonymous).
    Join {
        /// Host address.
        connect: String,
    },
    /// Tor onion-service host with quorum rendezvous (Phase B).
    TorHost {
        /// Three blind mailboxes.
        mailboxes: [MailboxEndpoint; 3],
    },
    /// Tor joiner (Phase B).
    TorJoin,
    /// Plausible-deniability decoy room with a local peer.
    Decoy,
}

impl Mode {
    /// `true` when the mode boots Arti and therefore needs `/dev/shm` writable.
    #[must_use]
    pub const fn uses_tor(&self) -> bool {
        matches!(self, Self::TorHost { .. } | Self::TorJoin)
    }
}

/// Options of an interactive session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    /// Session mode.
    pub mode: Mode,
    /// Initial metronome gear.
    pub gear: MetronomeGear,
    /// Refuse to run when secrets cannot be `mlock`ed.
    pub require_locked_secrets: bool,
    /// Arm the USB dead-man tripwire (default on).
    pub usb_guard: bool,
    /// Room code or `PHANTOM1` bundle supplied on the command line (insecure).
    pub secret_arg: Option<String>,
}

/// Command-line errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// An argument the parser does not know.
    Unknown(String),
    /// An option without its value.
    MissingValue(&'static str),
    /// An invalid value.
    Invalid(&'static str, String),
    /// Conflicting or missing mode.
    Usage(&'static str),
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(argument) => write!(formatter, "unknown argument: {argument}"),
            Self::MissingValue(option) => write!(formatter, "{option} needs a value"),
            Self::Invalid(option, value) => {
                write!(formatter, "invalid value for {option}: {value}")
            }
            Self::Usage(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for CliError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModeKind {
    Host,
    Join,
    TorHost,
    TorJoin,
    Decoy,
}

/// Parses `std::env::args().skip(1)`.
pub fn parse<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut args = args.into_iter().map(Into::into).peekable();
    if args.peek().map(String::as_str) == Some("doctor") {
        args.next();
        return match args.next() {
            None => Ok(Command::Doctor),
            Some(_) => Err(CliError::Usage("doctor takes no options")),
        };
    }
    let mut kind: Option<ModeKind> = None;
    let mut listen: Option<String> = None;
    let mut connect: Option<String> = None;
    let mut mailboxes: Vec<String> = Vec::new();
    let mut gear = MetronomeGear::Balanced;
    let mut require_locked_secrets = false;
    let mut usb_guard = true;
    let mut secret_arg: Option<String> = None;

    let set_kind = |kind_slot: &mut Option<ModeKind>, new: ModeKind| match kind_slot {
        Some(existing) if *existing != new => Err(CliError::Usage("choose exactly one mode")),
        _ => {
            *kind_slot = Some(new);
            Ok(())
        }
    };

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => return Ok(Command::Help),
            "-V" | "--version" | "version" => return Ok(Command::Version),
            "host" => set_kind(&mut kind, ModeKind::Host)?,
            "join" => set_kind(&mut kind, ModeKind::Join)?,
            "tor-host" | "--tor-host" => set_kind(&mut kind, ModeKind::TorHost)?,
            "tor-join" | "--tor-join" => set_kind(&mut kind, ModeKind::TorJoin)?,
            "decoy" => set_kind(&mut kind, ModeKind::Decoy)?,
            "--listen" => {
                listen = Some(args.next().ok_or(CliError::MissingValue("--listen"))?);
                if kind.is_none() {
                    kind = Some(ModeKind::Host);
                }
            }
            "--connect" => {
                connect = Some(args.next().ok_or(CliError::MissingValue("--connect"))?);
                if kind.is_none() {
                    kind = Some(ModeKind::Join);
                }
            }
            "--mailbox" => mailboxes.push(args.next().ok_or(CliError::MissingValue("--mailbox"))?),
            "--code" | "--join" => {
                let option = if arg == "--code" { "--code" } else { "--join" };
                secret_arg = Some(args.next().ok_or(CliError::MissingValue(option))?);
            }
            "--gear" => {
                let value = args.next().ok_or(CliError::MissingValue("--gear"))?;
                gear = parse_gear(&value).ok_or(CliError::Invalid("--gear", value))?;
            }
            "--require-locked-secrets" => require_locked_secrets = true,
            "--no-usb-guard" => usb_guard = false,
            _ => return Err(CliError::Unknown(arg)),
        }
    }

    let Some(kind) = kind else {
        return Ok(Command::Help);
    };
    let has_listen = listen.is_some();
    let has_connect = connect.is_some();
    let has_mailboxes = !mailboxes.is_empty();
    let has_secret = secret_arg.is_some();
    let mode = match kind {
        ModeKind::Host => {
            reject_unused(has_connect, "--connect is only valid with join")?;
            reject_unused(has_secret, "--code/--join are only valid when joining")?;
            Mode::Host {
                listen: listen.unwrap_or_else(|| DEFAULT_LOCAL_ADDR.to_owned()),
            }
        }
        ModeKind::Join => {
            reject_unused(has_listen, "--listen is only valid with host")?;
            Mode::Join {
                connect: connect.unwrap_or_else(|| DEFAULT_LOCAL_ADDR.to_owned()),
            }
        }
        ModeKind::TorHost => {
            reject_unused(has_listen || has_connect, "tor-host takes no TCP address")?;
            reject_unused(has_secret, "--code/--join are only valid when joining")?;
            Mode::TorHost {
                mailboxes: parse_mailboxes(&mailboxes)?,
            }
        }
        ModeKind::TorJoin => {
            reject_unused(has_listen || has_connect, "tor-join takes no TCP address")?;
            Mode::TorJoin
        }
        ModeKind::Decoy => {
            reject_unused(has_listen || has_connect, "decoy takes no TCP address")?;
            reject_unused(has_secret, "--code/--join are only valid when joining")?;
            Mode::Decoy
        }
    };
    if !matches!(mode, Mode::TorHost { .. }) {
        reject_unused(has_mailboxes, "--mailbox is only valid with tor-host")?;
    }
    Ok(Command::Run(RunOptions {
        mode,
        gear,
        require_locked_secrets,
        usb_guard,
        secret_arg,
    }))
}

fn reject_unused(condition: bool, message: &'static str) -> Result<(), CliError> {
    if condition {
        Err(CliError::Usage(message))
    } else {
        Ok(())
    }
}

/// Parses a gear name.
#[must_use]
pub fn parse_gear(value: &str) -> Option<MetronomeGear> {
    match value.to_ascii_lowercase().as_str() {
        "stealth" => Some(MetronomeGear::Stealth),
        "balanced" => Some(MetronomeGear::Balanced),
        "burst" => Some(MetronomeGear::Burst),
        _ => None,
    }
}

/// Human name of a gear.
#[must_use]
pub const fn gear_name(gear: MetronomeGear) -> &'static str {
    match gear {
        MetronomeGear::Stealth => "stealth",
        MetronomeGear::Balanced => "balanced",
        MetronomeGear::Burst => "burst",
    }
}

/// Parses three distinct `HOST:PORT` mailbox endpoints.
///
/// Hosts must be loopback IPs or Tor v3 onion addresses: arbitrary hostnames
/// would go through the system resolver in cleartext.
pub fn parse_mailboxes(inputs: &[String]) -> Result<[MailboxEndpoint; 3], CliError> {
    let parts: Vec<&str> = inputs
        .iter()
        .flat_map(|input| input.split(','))
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if parts.len() != 3 {
        return Err(CliError::Usage(
            "tor-host needs exactly three --mailbox HOST:PORT endpoints",
        ));
    }
    let parse = |part: &str| -> Result<MailboxEndpoint, CliError> {
        let invalid = || CliError::Invalid("--mailbox", part.to_owned());
        let (host, port) = part.rsplit_once(':').ok_or_else(invalid)?;
        if !is_valid_mailbox_host(host) {
            return Err(invalid());
        }
        Ok(MailboxEndpoint {
            onion: host.to_owned(),
            port: port.parse().map_err(|_| invalid())?,
        })
    };
    let endpoints = [parse(parts[0])?, parse(parts[1])?, parse(parts[2])?];
    validate_mailbox_endpoints(&endpoints)
        .map_err(|_| CliError::Usage("the three mailbox endpoints must be distinct"))?;
    Ok(endpoints)
}

/// Usage text.
#[must_use]
pub fn usage() -> String {
    format!(
        "PHANTOMROOM {version} — terminal-only ephemeral PQ chat\n\
         \n\
         Usage:\n\
         \x20 phantomroom host     [--listen ADDR]     local TCP host (not anonymous)\n\
         \x20 phantomroom join     [--connect ADDR]    local TCP joiner; code read from stdin\n\
         \x20 phantomroom tor-host --mailbox H:P --mailbox H:P --mailbox H:P\n\
         \x20 phantomroom tor-join                     Tor joiner; PHANTOM1 bundle read from stdin\n\
         \x20 phantomroom decoy                        decoy room, local peer, nothing leaves the host\n\
         \x20 phantomroom doctor                       check what this machine can protect\n\
         \n\
         Options:\n\
         \x20 --gear stealth|balanced|burst  constant-rate tunnel speed (default balanced)\n\
         \x20 --require-locked-secrets       refuse to run unless secrets are mlocked\n\
         \x20 --no-usb-guard                 run without the USB dead-man tripwire (NOT recommended)\n\
         \x20 --code CODE / --join BUNDLE    pass the secret as an argument (INSECURE: visible in\n\
         \x20                                `ps` and shell history; prefer the stdin prompt)\n\
         \x20 -h, --help                     show this help\n\
         \x20 -V, --version                  show the version\n\
         \n\
         In a session type /help for the commands. Ctrl+C triggers the panic wipe.\n\
         Default address for host/join: {DEFAULT_LOCAL_ADDR}",
        version = env!("CARGO_PKG_VERSION"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> RunOptions {
        match parse(args.iter().copied()).expect("parse") {
            Command::Run(options) => options,
            other => panic!("expected run, got {other:?}"),
        }
    }

    #[test]
    fn no_arguments_print_help() {
        assert_eq!(parse(Vec::<String>::new()), Ok(Command::Help));
        assert_eq!(parse(["--help"]), Ok(Command::Help));
        assert_eq!(parse(["-V"]), Ok(Command::Version));
    }

    #[test]
    fn doctor_takes_no_options() {
        assert_eq!(parse(["doctor"]), Ok(Command::Doctor));
        assert!(parse(["doctor", "--gear", "burst"]).is_err());
        assert!(parse(["host", "doctor"]).is_err());
    }

    #[test]
    fn subcommands_and_defaults() {
        let options = run(&["host"]);
        assert_eq!(
            options.mode,
            Mode::Host {
                listen: DEFAULT_LOCAL_ADDR.to_owned()
            }
        );
        assert!(options.usb_guard);
        assert_eq!(options.gear, MetronomeGear::Balanced);

        let options = run(&["join", "--connect", "127.0.0.1:9100", "--gear", "stealth"]);
        assert_eq!(
            options.mode,
            Mode::Join {
                connect: "127.0.0.1:9100".to_owned()
            }
        );
        assert_eq!(options.gear, MetronomeGear::Stealth);
        assert!(options.secret_arg.is_none());

        assert_eq!(run(&["decoy", "--no-usb-guard"]).mode, Mode::Decoy);
        assert!(!run(&["decoy", "--no-usb-guard"]).usb_guard);
        assert_eq!(run(&["tor-join"]).mode, Mode::TorJoin);
    }

    #[test]
    fn legacy_flags_still_select_a_mode() {
        assert!(matches!(
            run(&["--listen", "127.0.0.1:1"]).mode,
            Mode::Host { .. }
        ));
        let options = run(&["--connect", "127.0.0.1:1", "--code", "x"]);
        assert!(matches!(options.mode, Mode::Join { .. }));
        assert_eq!(options.secret_arg.as_deref(), Some("x"));
        assert_eq!(
            run(&["--tor-join", "--join", "y"]).secret_arg.as_deref(),
            Some("y")
        );
    }

    #[test]
    fn unknown_or_misspelled_flags_are_rejected() {
        assert_eq!(
            parse(["host", "--require-locked-secret"]),
            Err(CliError::Unknown("--require-locked-secret".to_owned()))
        );
        assert_eq!(
            parse(["host", "--gear"]),
            Err(CliError::MissingValue("--gear"))
        );
        assert!(matches!(
            parse(["host", "--gear", "warp"]),
            Err(CliError::Invalid("--gear", _))
        ));
        assert!(matches!(parse(["host", "join"]), Err(CliError::Usage(_))));
        assert!(matches!(
            parse(["host", "--code", "x"]),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            parse(["decoy", "--mailbox", "127.0.0.1:1"]),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn tor_host_requires_three_distinct_safe_mailboxes() {
        let options = run(&[
            "tor-host",
            "--mailbox",
            "127.0.0.1:7001",
            "--mailbox",
            "127.0.0.1:7002",
            "--mailbox",
            "127.0.0.1:7003",
        ]);
        assert!(options.mode.uses_tor());
        assert!(matches!(
            parse(["tor-host", "--mailbox", "127.0.0.1:7001"]),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            parse([
                "tor-host",
                "--mailbox",
                "127.0.0.1:7001,127.0.0.1:7001,127.0.0.1:7003"
            ]),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            parse([
                "tor-host",
                "--mailbox",
                "example.com:7001,127.0.0.1:7002,127.0.0.1:7003"
            ]),
            Err(CliError::Invalid("--mailbox", _))
        ));
    }
}
