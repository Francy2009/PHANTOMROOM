//! Process hardening of the terminal app, before anything secret exists.

use std::path::{Component, Path, PathBuf};

use phantom_mem::{CageReport, CageRules};

/// What is read while the application runs: state of the system and of the USB
/// bus, names of the programs that could be recording, user of the process.
#[cfg(target_os = "linux")]
const SYSTEM_FILES: [&str; 8] = [
    "/proc",
    "/sys",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/dev/null",
    "/dev/tty",
    "/dev/urandom",
];

/// Where files to send may be, besides the personal folder.
#[cfg(target_os = "linux")]
const SHARED_PLACES: [&str; 4] = ["/tmp", "/media", "/mnt", "/run/media"];

/// Engages the kernel cage around the directory in RAM, which is claimed if it
/// was not yet, before the async runtime spawns worker threads.
///
/// Landlock and Seccomp are per-thread at install time; applying them on the
/// main thread first means every thread created afterwards inherits the
/// confinement. `ports` and `children` are those of [`CageRules`].
///
/// Fail-closed on Linux: after an error the process must refuse to start rather
/// than run unconfined. On other platforms the cage is unavailable by design,
/// so startup continues with a warning and without a report.
///
/// # Errors
/// When the directory cannot be claimed or a layer is not fully enforced.
#[cfg(target_os = "linux")]
pub fn engage_kernel_cage(
    ports: Option<Vec<u16>>,
    children: Vec<u32>,
) -> Result<Option<CageReport>, String> {
    let scratch = phantom_mem::claim_scratch().map_err(|error| error.to_string())?;
    let mut read: Vec<PathBuf> = SYSTEM_FILES
        .iter()
        .chain(&SHARED_PLACES)
        .map(PathBuf::from)
        .collect();
    read.extend(personal_files(
        std::env::var_os("HOME").map(PathBuf::from),
        std::env::current_dir().ok(),
    ));
    phantom_mem::engage_kernel_cage(&CageRules {
        read,
        scratch: Some(scratch.to_owned()),
        ports,
        children,
    })
    .map(Some)
    .map_err(|error| error.to_string())
}

/// See the Linux version: here there is no cage to engage.
///
/// # Errors
/// Never.
#[cfg(not(target_os = "linux"))]
pub fn engage_kernel_cage(
    _ports: Option<Vec<u16>>,
    _children: Vec<u32>,
) -> Result<Option<CageReport>, String> {
    if let Err(error) = phantom_mem::engage_kernel_cage(&CageRules::default()) {
        tell(format_args!(
            "attenzione: qui il programma non è isolato dal resto del sistema ({error})"
        ));
    }
    Ok(None)
}

/// Files that the person may want to send: what is in the personal folder, and
/// the folder in which the application was started.
///
/// Hidden files and folders are left out, because that is where programs keep
/// keys, passwords and cookies (`.ssh`, `.gnupg`, `.mozilla`); `snap` holds the
/// hidden folders of the programs installed that way. Landlock can only add
/// permissions, so the entries of the personal folder are listed one by one: a
/// file created there later is not among them.
#[cfg(target_os = "linux")]
fn personal_files(home: Option<PathBuf>, current: Option<PathBuf>) -> Vec<PathBuf> {
    let home = home
        .and_then(|home| std::fs::canonicalize(home).ok())
        .filter(|home| home.parent().is_some());
    let entries = home
        .as_deref()
        .and_then(|home| std::fs::read_dir(home).ok())
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name() != "snap")
        .map(|entry| entry.path());
    entries
        .chain(current)
        // A link counts for what it points to.
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .filter(|path| may_be_sent(path, home.as_deref()))
        .collect()
}

/// `path` is not hidden, and does not contain the whole personal folder.
#[cfg(target_os = "linux")]
fn may_be_sent(path: &Path, home: Option<&Path>) -> bool {
    let hidden = |part: Component<'_>| part.as_os_str().as_encoded_bytes().starts_with(b".");
    // The personal folder itself may well be in a hidden one.
    let below = home
        .and_then(|home| path.strip_prefix(home).ok())
        .unwrap_or(path);
    path.parent().is_some()
        && !home.is_some_and(|home| home.starts_with(path))
        && !below.components().any(hidden)
}

/// Prints a line for whoever started the program. Unlike `eprintln!` it does not
/// end the program when nobody can read it.
pub fn tell(message: impl std::fmt::Display) {
    use std::io::Write;

    // It may quote the name of a file or a line of the bridge file, which can
    // hold commands for the terminal.
    let message: String = phantom_text::visible(&message.to_string())
        .filter(|character| *character != '\r')
        .collect();
    let _ = writeln!(std::io::stderr(), "phantom: {message}");
}

/// Reports, or refuses if `required`, a downgraded secret-memory tier.
///
/// `phantom-mem` degrades from `memfd_secret` to a guarded `mlock`ed mapping and
/// finally to an unlocked heap. The last tier is excluded from core dumps but
/// can still be paged to swap or written to hibernation, so chat, keys and
/// decrypted files may reach disk. That must never happen silently:
///
/// * the tier is printed on stderr and shown on the home page;
/// * `--require-locked-secrets` turns the downgrade into a hard failure for
///   high-threat users who would rather not run than run swapped.
///
/// The probe allocates one vault quota, not a token amount: with a small
/// `RLIMIT_MEMLOCK` a tiny probe succeeds while the real vault silently
/// downgrades. `raise_memlock_limit` first lifts the soft limit to the hard one.
///
/// # Errors
/// When the secrets cannot be locked and `required` is set.
pub fn check_memory_tier(required: bool) -> Result<(), String> {
    use phantom_mem::{MemorySecurityTier, DEFAULT_VAULT_QUOTA_BYTES};

    phantom_mem::raise_memlock_limit();
    let tier = phantom_mem::probe_memory_tier(DEFAULT_VAULT_QUOTA_BYTES);
    if tier.at_least(MemorySecurityTier::MlockedGuarded) {
        return Ok(());
    }
    let problem = format!(
        "la RAM non si può bloccare: messaggi, chiavi e file potrebbero finire sul disco (swap o \
         ibernazione). Il limite `ulimit -l` deve essere almeno {}",
        DEFAULT_VAULT_QUOTA_BYTES / 1024
    );
    if required {
        return Err(format!("{problem} (--require-locked-secrets)"));
    }
    tell(format_args!("attenzione: {problem}"));
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[path = "hardening_tests.rs"]
mod tests;
