//! Private, RAM-backed scratch directories for third-party state.
//!
//! Arti needs a state/cache directory. Writing it to disk would break the
//! zero-disk promise, so it lives in `/dev/shm`. That directory is world
//! writable and sticky, which makes a predictable name dangerous:
//!
//! * a local attacker can pre-create `/dev/shm/phantomroom-arti-<pid>` and
//!   read whatever we write into it (or symlink it elsewhere);
//! * `create_dir_all` would happily reuse such a directory, and a silently
//!   ignored `chmod` would leave it readable.
//!
//! [`RamDir::create`] validates the parent filesystem before writing anything,
//! creates a fresh directory with a random suffix and an initial `0700` mode,
//! fails closed if permissions cannot be restricted, rechecks the filesystem,
//! and removes the directory on drop.
//!
//! The application keeps all of them in one directory, claimed with
//! [`claim_scratch`] before the kernel cage: the cage then opens that directory
//! alone, and [`wipe_scratch`] leaves nothing behind when the process aborts.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rand::RngExt;

/// Number of random bytes in the directory suffix.
const SUFFIX_BYTES: usize = 8;

/// Attempts before giving up on a name collision.
const ATTEMPTS: usize = 8;

/// Failures while creating or validating a RAM directory. The messages are shown
/// to the person.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RamDirError {
    /// The parent directory does not exist or is not writable.
    #[error("impossibile creare una cartella privata in {parent}")]
    Create {
        /// Parent directory that was used.
        parent: String,
    },
    /// The directory exists but is not a RAM filesystem.
    #[error("{path} non è in RAM")]
    NotRamBacked {
        /// Path that failed the check.
        path: String,
    },
    /// The directory is not reserved to its owner.
    #[error("{path} non è riservata al proprietario")]
    Permissions {
        /// Path that failed the check.
        path: String,
    },
}

/// A private directory on a RAM filesystem, removed on drop.
#[derive(Debug)]
pub struct RamDir {
    path: PathBuf,
}

impl RamDir {
    /// Creates a fresh `0700` directory on a RAM filesystem under `parent`.
    ///
    /// The name is `<prefix>-<16 hex chars>` and is created with `create_dir`,
    /// so an existing path (including a symlink or an attacker-owned
    /// directory) is never reused.
    pub fn create(parent: &Path, prefix: &str) -> Result<Self, RamDirError> {
        if !parent.is_dir() {
            return Err(RamDirError::Create {
                parent: parent.display().to_string(),
            });
        }
        #[cfg(target_os = "linux")]
        ensure_ram_backed(parent)?;

        for _ in 0..ATTEMPTS {
            let path = parent.join(format!("{prefix}-{}", random_suffix()));
            let builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = builder;
                builder.mode(0o700);
                builder
            };
            // Exclusive creation rejects existing paths; the initial Unix mode
            // is owner-only, so there is no window in which others can read.
            match builder.create(&path) {
                Ok(()) => {
                    let dir = Self { path };
                    dir.ensure_owner_only()?;
                    dir.ensure_ram_backed()?;
                    return Ok(dir);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => {
                    return Err(RamDirError::Create {
                        parent: parent.display().to_string(),
                    });
                }
            }
        }
        Err(RamDirError::Create {
            parent: parent.display().to_string(),
        })
    }

    /// Absolute path of the directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Joins a relative path inside the directory.
    #[must_use]
    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// The mode given at creation must have been applied as it is: inside the
    /// kernel cage it could not be corrected with `chmod`.
    fn ensure_owner_only(&self) -> Result<(), RamDirError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&self.path).map(|data| data.permissions().mode());
            if !mode.is_ok_and(|mode| mode & 0o777 == 0o700) {
                return Err(RamDirError::Permissions {
                    path: self.path.display().to_string(),
                });
            }
        }
        Ok(())
    }

    /// Fails closed unless the filesystem really is RAM-backed.
    fn ensure_ram_backed(&self) -> Result<(), RamDirError> {
        #[cfg(target_os = "linux")]
        ensure_ram_backed(&self.path)?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn ensure_ram_backed(path: &Path) -> Result<(), RamDirError> {
    if !is_tmpfs(path) {
        return Err(RamDirError::NotRamBacked {
            path: path.display().to_string(),
        });
    }
    Ok(())
}

impl Drop for RamDir {
    fn drop(&mut self) {
        // Best effort: the directory only holds throwaway cache state.
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Where every [`RamDir`] of the application goes on Linux.
const SHARED_MEMORY: &str = "/dev/shm";

static SCRATCH: OnceLock<RamDir> = OnceLock::new();

/// Creates the one directory in RAM that the application writes to.
///
/// To be called before the kernel cage and before any [`RamDir`] under
/// [`scratch`]; every later call returns the same directory. Whoever calls it
/// must also call [`wipe_scratch`] before the process ends, however it ends.
pub fn claim_scratch() -> Result<&'static Path, RamDirError> {
    if let Some(dir) = SCRATCH.get() {
        return Ok(dir.path());
    }
    let dir = RamDir::create(Path::new(SHARED_MEMORY), "phantomroom")?;
    // Of two claims at the same time, one drops and so removes its directory.
    Ok(SCRATCH.get_or_init(|| dir).path())
}

/// Parent of the directories in RAM: the claimed one or, in programs that did
/// not claim any, such as the tests, the shared memory of the system.
#[must_use]
pub fn scratch() -> &'static Path {
    SCRATCH.get().map_or(Path::new(SHARED_MEMORY), RamDir::path)
}

/// Removes the claimed directory with everything in it.
///
/// Also meant for a process about to abort, where nothing is dropped and other
/// threads may still be writing.
pub fn wipe_scratch() {
    let Some(dir) = SCRATCH.get() else { return };
    for _ in 0..ATTEMPTS {
        // Whoever is still writing no longer finds the place: new files would
        // otherwise keep the directory from ever being empty.
        for entry in std::fs::read_dir(dir.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let _ = std::fs::rename(entry.path(), dir.join(&random_suffix()));
        }
        match std::fs::remove_dir_all(dir.path()) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {}
            _ => return,
        }
    }
}

fn random_suffix() -> String {
    let mut bytes = [0u8; SUFFIX_BYTES];
    rand::rng().fill(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(target_os = "linux")]
fn is_tmpfs(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    let Ok(raw) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut buffer = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `statfs` only writes into the provided buffer, and `raw` is a
    // valid NUL-terminated path.
    if unsafe { libc::statfs(raw.as_ptr(), buffer.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: `statfs` succeeded, so the buffer is fully initialised.
    let fstype = unsafe { buffer.assume_init() }.f_type;
    fstype == libc::TMPFS_MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_private_directory_and_removes_it_on_drop() {
        let parent = Path::new("/dev/shm");
        if !parent.is_dir() {
            return;
        }
        let dir = RamDir::create(parent, "phantomroom-test").expect("create");
        let path = dir.path().to_path_buf();
        assert!(path.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "directory must be owner-only");
        }

        drop(dir);
        assert!(!path.exists(), "directory must be removed on drop");
    }

    #[test]
    fn two_directories_never_share_a_name() {
        let parent = Path::new("/dev/shm");
        if !parent.is_dir() {
            return;
        }
        let first = RamDir::create(parent, "phantomroom-test").expect("first");
        let second = RamDir::create(parent, "phantomroom-test").expect("second");
        assert_ne!(first.path(), second.path());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_claimed_directory_is_wiped_while_somebody_writes_to_it() {
        use std::sync::atomic::{AtomicBool, Ordering};

        // Only this test claims it: the others use directories of their own.
        assert_eq!(scratch(), Path::new(SHARED_MEMORY));
        wipe_scratch();
        assert!(scratch().is_dir(), "nothing was claimed yet");

        let claimed = claim_scratch().expect("claim");
        assert_eq!(claim_scratch().expect("second claim"), claimed);
        assert_eq!(scratch(), claimed);
        let state = RamDir::create(scratch(), "state").expect("inside");
        assert!(state.path().starts_with(claimed));

        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut count = 0_u64;
                while !stop.load(Ordering::Relaxed) {
                    let _ = std::fs::write(state.join(&count.to_string()), "x");
                    count += 1;
                }
            });
            std::thread::sleep(std::time::Duration::from_millis(20));
            wipe_scratch();
            stop.store(true, Ordering::Relaxed);
        });
        assert!(!claimed.exists());
    }

    #[test]
    fn refuses_a_missing_parent() {
        let error = RamDir::create(Path::new("/nonexistent-phantomroom"), "x").unwrap_err();
        assert!(matches!(error, RamDirError::Create { .. }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_a_directory_that_is_not_ram_backed() {
        let Some(parent) = ["/", "/home", "/var"]
            .iter()
            .map(Path::new)
            .find(|path| path.is_dir() && !is_tmpfs(path))
        else {
            return;
        };
        let prefix = "phantomroom-nonram-check";
        let error = RamDir::create(parent, prefix).unwrap_err();
        assert!(
            matches!(error, RamDirError::NotRamBacked { .. }),
            "unexpected error: {error:?}"
        );
        assert!(
            std::fs::read_dir(parent)
                .expect("read rejected parent")
                .filter_map(Result::ok)
                .all(|entry| !entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{prefix}-"))),
            "a rejected parent must not receive even a temporary directory"
        );
    }
}
