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
    let home = real_home(home);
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
    path.parent().is_some()
        && !home.is_some_and(|home| home.starts_with(path))
        && !is_hidden(path, home)
}

/// The personal folder without links, unless it is the whole disk.
pub(crate) fn real_home(home: Option<PathBuf>) -> Option<PathBuf> {
    home.and_then(|home| std::fs::canonicalize(home).ok())
        .filter(|home| home.parent().is_some())
}

/// `path`, or a folder that holds it, has a name that starts with a dot. Both
/// paths are without links: a link counts for what it points to.
///
/// The cage cannot say this of what is further inside a folder that may be
/// read, because Landlock only adds permissions. So whoever took control of the
/// program could still read it: this stops mistakes, not them.
pub(crate) fn is_hidden(path: &Path, home: Option<&Path>) -> bool {
    // The personal folder itself may well be in a hidden one.
    let below = home
        .and_then(|home| path.strip_prefix(home).ok())
        .unwrap_or(path);
    below.components().any(|part| match part {
        Component::Normal(name) => name.as_encoded_bytes().starts_with(b"."),
        _ => false,
    })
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
    let _ = writeln!(std::io::stderr(), "phantomroom: {message}");
}

/// Keeps the program in RAM as far as the system allows.
///
/// If this is not enough the home page says so ([`crate::observers`]): whoever
/// would rather not run at all asks for it with `--require-locked-secrets`.
///
/// # Errors
/// When `required` and what is in RAM may still end up on the disk.
pub fn keep_in_ram(required: bool) -> Result<(), String> {
    phantom_mem::lock_memory();
    if required && phantom_mem::may_reach_disk() {
        return Err(format!(
            "{} (--require-locked-secrets)",
            crate::observers::MAY_REACH_DISK
        ));
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[path = "hardening_tests.rs"]
mod tests;
