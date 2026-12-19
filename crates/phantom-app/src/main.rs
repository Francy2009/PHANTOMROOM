//! PHANTOMROOM terminal entry point.
//!
//! Secure boot: argument parsing → early hardening (non-dumpable, no core) →
//! secret-memory tier check → Landlock/Seccomp cage → secret prompt → async
//! runtime → interactive session.

use std::process::ExitCode;
use std::time::Duration;

use phantom_app::cli::{self, Command, Mode, RunOptions};
use phantom_app::terminal::{self, Outcome};
use phantom_mem::apply_early_hardening;
use zeroize::Zeroizing;

fn main() -> ExitCode {
    let command = match cli::parse(std::env::args().skip(1)) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("phantomroom: {error}\nTry `phantomroom --help`.");
            return ExitCode::from(2);
        }
    };
    match command {
        Command::Help => {
            println!("{}", cli::usage());
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("phantomroom {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Run(options) => run(options),
    }
}

fn run(mut options: RunOptions) -> ExitCode {
    if let Err(error) = apply_early_hardening() {
        eprintln!("phantomroom: early hardening failed: {error} — refusing to run");
        return ExitCode::FAILURE;
    }
    if !memory_tier_acceptable(options.require_locked_secrets) {
        return ExitCode::FAILURE;
    }
    if !engage_kernel_cage(&options.mode) {
        return ExitCode::FAILURE;
    }
    let secret = match read_secret(&mut options) {
        Ok(secret) => secret,
        Err(message) => {
            eprintln!("phantomroom: {message}");
            return ExitCode::FAILURE;
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("phantomroom: cannot start the async runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    let outcome = runtime.block_on(terminal::run(options, secret));
    // The stdin reader blocks in a read(2) that only returns on the next line;
    // do not wait for it.
    runtime.shutdown_timeout(Duration::from_millis(200));
    match outcome {
        Outcome::Quit => ExitCode::SUCCESS,
        Outcome::Closed => ExitCode::FAILURE,
    }
}

/// Reads the room code or join bundle for the joining modes.
fn read_secret(options: &mut RunOptions) -> Result<Option<Zeroizing<String>>, String> {
    let prompt = match options.mode {
        Mode::Join { .. } => "Room code (input hidden): ",
        Mode::TorJoin => "PHANTOM1 join bundle (input hidden): ",
        _ => return Ok(None),
    };
    if let Some(argument) = options.secret_arg.take() {
        eprintln!(
            "phantomroom: WARNING — the secret was passed on the command line; it is visible \
             to other local users (ps, /proc) and may be stored in your shell history"
        );
        return Ok(Some(Zeroizing::new(argument)));
    }
    let secret = terminal::prompt_secret(prompt).map_err(|error| error.to_string())?;
    if secret.is_empty() {
        return Err("no secret entered".to_owned());
    }
    Ok(Some(secret))
}

/// Engages Landlock + Seccomp before any worker thread exists.
///
/// Every thread created later (Tokio workers, the blocking pool, CDR threads)
/// inherits the confinement. Only Tor mode keeps `/dev/shm` writable, for the
/// private RAM-backed Arti state directory; local TCP and decoy sessions run
/// with no writable path at all.
///
/// Fail-closed on Linux: a partial cage refuses to start.
fn engage_kernel_cage(mode: &Mode) -> bool {
    #[cfg(target_os = "linux")]
    {
        let shm = std::path::Path::new("/dev/shm");
        let result = if mode.uses_tor() {
            if !shm.is_dir() {
                eprintln!("phantomroom: Tor mode needs a RAM-backed /dev/shm — refusing to run");
                return false;
            }
            phantom_mem::engage_zero_disk_cage_with_allowlist(&[shm])
        } else {
            phantom_mem::engage_zero_disk_cage()
        };
        match result {
            Ok(report) if report.fully_enforced() => true,
            Ok(_) => {
                eprintln!("phantomroom: kernel cage only partially enforced — refusing to run");
                false
            }
            Err(error) => {
                eprintln!(
                    "phantomroom: kernel cage not engaged: {error} — refusing to run unconfined"
                );
                false
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = mode;
        if let Err(error) = phantom_mem::engage_zero_disk_cage() {
            eprintln!("phantomroom: WARNING — kernel cage unavailable on this platform: {error}");
        }
        true
    }
}

/// Reports (and optionally refuses) a downgraded secret-memory tier.
///
/// The probe allocates one vault quota, not a token amount: with a small
/// `RLIMIT_MEMLOCK` a tiny probe succeeds while the real vault silently
/// downgrades. `raise_memlock_limit` first lifts the soft limit to the hard one.
fn memory_tier_acceptable(require_locked: bool) -> bool {
    use phantom_mem::{MemorySecurityTier, DEFAULT_VAULT_QUOTA_BYTES};

    phantom_mem::raise_memlock_limit();
    let tier = phantom_mem::probe_memory_tier(DEFAULT_VAULT_QUOTA_BYTES);
    if tier.at_least(MemorySecurityTier::MlockedGuarded) {
        return true;
    }
    eprintln!(
        "phantomroom: WARNING — secrets cannot be locked in RAM (tier: {}); chat, keys and \
         files may be paged to swap or hibernation",
        tier.as_str()
    );
    eprintln!("phantomroom: raise RLIMIT_MEMLOCK (ulimit -l) to at least the vault quota");
    if require_locked {
        eprintln!("phantomroom: --require-locked-secrets is set — refusing to run");
        return false;
    }
    true
}
