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

use std::path::{Path, PathBuf};

use rand::RngExt;

/// Number of random bytes in the directory suffix.
const SUFFIX_BYTES: usize = 8;

/// Attempts before giving up on a name collision.
const ATTEMPTS: usize = 8;

/// Failures while creating or validating a RAM directory.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RamDirError {
    /// The parent directory does not exist or is not writable.
    #[error("cannot create a private directory in {parent}")]
    Create {
        /// Parent directory that was used.
        parent: String,
    },
    /// The directory exists but is not a RAM filesystem.
    #[error("{path} is not a RAM-backed filesystem")]
    NotRamBacked {
        /// Path that failed the check.
        path: String,
    },
    /// Permissions could not be restricted to the owner.
    #[error("cannot restrict permissions on {path}")]
    Permissions {
        /// Path whose `chmod` failed.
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
            // is owner-only so there is no readable window before `chmod`.
            match builder.create(&path) {
                Ok(()) => {
                    let dir = Self { path };
                    dir.restrict_to_owner()?;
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

    fn restrict_to_owner(&self) -> Result<(), RamDirError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o700)).map_err(
                |_| RamDirError::Permissions {
                    path: self.path.display().to_string(),
                },
            )?;
            let mode = std::fs::metadata(&self.path)
                .map_err(|_| RamDirError::Permissions {
                    path: self.path.display().to_string(),
                })?
                .permissions()
                .mode();
            if mode & 0o777 != 0o700 {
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
    // `f_type` is signed on glibc and unsigned on musl (and the libc crate's
    // TMPFS_MAGIC follows neither consistently); compare as i64, the magic
    // number fits in 32 bits.
    #[allow(clippy::unnecessary_cast, clippy::cast_possible_wrap)]
    let fstype = unsafe { buffer.assume_init() }.f_type as i64;
    #[allow(clippy::unnecessary_cast)]
    let tmpfs = libc::TMPFS_MAGIC as i64;
    fstype == tmpfs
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
