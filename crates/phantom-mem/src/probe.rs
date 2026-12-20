//! Read-only probes used by `phantomroom doctor`.
//!
//! They answer "what would this machine enforce?" without confining the
//! calling process: the kernel cage is irreversible, so [`probe_cage`] engages
//! it in a short-lived forked child and reports what the child observed.

use std::path::Path;

use crate::kernel_cage::{CageConfig, CageReport};

/// What a caged child process observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CageProbe {
    /// The cage report returned inside the child.
    pub report: CageReport,
    /// Creating a file in `/tmp` failed with `EACCES`.
    pub write_denied: bool,
    /// `execve("/bin/true")` failed with `EPERM`.
    pub exec_denied: bool,
    /// A harmless call outside the allowlist failed with `ENOSYS`.
    pub unlisted_refused: bool,
}

impl CageProbe {
    /// Every mandatory layer is enforced and behaves as expected.
    #[must_use]
    pub const fn mandatory_ok(&self) -> bool {
        self.report.fully_enforced()
            && self.write_denied
            && self.exec_denied
            && self.unlisted_refused
    }
}

/// `true` when `path` is on a RAM-backed filesystem (tmpfs or ramfs).
///
/// `None` when the filesystem type cannot be read (missing path, non-Linux).
#[must_use]
pub fn is_ram_backed(path: &Path) -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;

        const TMPFS_MAGIC: i64 = 0x0102_1994;
        const RAMFS_MAGIC: i64 = 0x8584_58f6;

        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `c_path` is NUL-terminated and `stat` has room for the
        // structure statfs(2) fills in.
        if unsafe { libc::statfs(c_path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return None;
        }
        // `f_type` is signed on glibc and unsigned on musl; the magic numbers
        // fit in 32 bits either way.
        // SAFETY: statfs succeeded and initialised the structure.
        #[allow(clippy::unnecessary_cast, clippy::cast_possible_wrap)]
        let kind = unsafe { stat.assume_init() }.f_type as i64;
        Some(kind == TMPFS_MAGIC || kind == RAMFS_MAGIC)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

/// `true` when the kernel offers `memfd_secret` (Linux 5.14+, `secretmem`
/// enabled), whose pages are removed from the kernel's direct map.
#[must_use]
pub fn memfd_secret_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: memfd_secret takes a flags word and returns a descriptor.
        let fd = unsafe { libc::syscall(libc::SYS_memfd_secret, 0) };
        if fd < 0 {
            return false;
        }
        // SAFETY: closes the descriptor just created.
        unsafe { libc::close(fd as libc::c_int) };
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Engages the cage described by `config` in a forked child and reports
/// what it enforced. The calling process is not confined.
///
/// Call this before the process starts any thread: `fork` in a
/// multi-threaded process may deadlock the child on a lock another thread
/// held. Returns `None` when the child could not be created or failed to
/// engage the cage at all.
#[must_use]
pub fn probe_cage(config: &CageConfig<'_>) -> Option<CageProbe> {
    #[cfg(target_os = "linux")]
    {
        const ENGAGE_FAILED: libc::c_int = 0x80;

        // SAFETY: fork(2); the child only issues system calls and exits with
        // `_exit`, never returning into the caller's stack frames.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return None;
        }
        if pid == 0 {
            let code = match crate::kernel_cage::engage_cage(config) {
                Ok(report) => encode(report, observe()),
                Err(_) => ENGAGE_FAILED,
            };
            // SAFETY: terminates the child immediately without running the
            // parent's destructors or atexit handlers.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        loop {
            // SAFETY: waits for the child created above.
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited == pid {
                break;
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return None;
            }
        }
        if !libc::WIFEXITED(status) {
            return None;
        }
        let code = libc::WEXITSTATUS(status);
        if code & ENGAGE_FAILED != 0 {
            return None;
        }
        Some(decode(code))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        None
    }
}

#[cfg(target_os = "linux")]
struct Observed {
    write_denied: bool,
    exec_denied: bool,
    unlisted_refused: bool,
}

/// Runs inside the caged child.
#[cfg(target_os = "linux")]
fn observe() -> Observed {
    let errno = || std::io::Error::last_os_error().raw_os_error();

    let path = c"/tmp/.phantomroom-doctor-probe";
    // SAFETY: NUL-terminated path; the descriptor is closed and the file
    // removed again if the cage (unexpectedly) allowed the creation.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o600) };
    let write_denied = fd < 0 && errno() == Some(libc::EACCES);
    if fd >= 0 {
        // SAFETY: see above.
        unsafe {
            libc::close(fd);
            libc::unlink(path.as_ptr());
        }
    }

    let program = c"/bin/true";
    let argv = [program.as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null()];
    // SAFETY: valid NUL-terminated argv/envp arrays; Seccomp refuses the call
    // before the kernel replaces the image.
    let exec = unsafe { libc::execve(program.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    let exec_denied = exec < 0 && errno() == Some(libc::EPERM);

    // SAFETY: syncfs on descriptor 0; refused by the allowlist before use.
    let syncfs = unsafe { libc::syscall(libc::SYS_syncfs, 0) };
    let unlisted_refused = syncfs < 0 && errno() == Some(libc::ENOSYS);

    Observed {
        write_denied,
        exec_denied,
        unlisted_refused,
    }
}

#[cfg(target_os = "linux")]
fn encode(report: CageReport, observed: Observed) -> libc::c_int {
    let bits = [
        report.landlock_enforced,
        report.network_restricted,
        report.ipc_scoped,
        report.fully_enforced(),
        observed.write_denied,
        observed.exec_denied,
        observed.unlisted_refused,
    ];
    bits.iter().enumerate().fold(0, |code, (bit, &set)| {
        code | (libc::c_int::from(set) << bit)
    })
}

#[cfg(target_os = "linux")]
fn decode(code: libc::c_int) -> CageProbe {
    let bit = |index: u32| code & (1 << index) != 0;
    let seccomp = bit(3);
    CageProbe {
        report: CageReport {
            landlock_enforced: bit(0),
            network_restricted: bit(1),
            ipc_scoped: bit(2),
            seccomp_installed: seccomp,
            process_wide_seccomp: seccomp,
        },
        write_denied: bit(4),
        exec_denied: bit(5),
        unlisted_refused: bit(6),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::kernel_cage::NetPolicy;

    #[test]
    fn dev_shm_is_reported_as_ram_backed_when_present() {
        if Path::new("/dev/shm").is_dir() {
            assert_eq!(is_ram_backed(Path::new("/dev/shm")), Some(true));
        }
        assert_eq!(is_ram_backed(Path::new("/definitely/missing")), None);
    }

    #[test]
    fn probe_engages_the_cage_in_a_child_only() {
        // Run in a fresh single-threaded process: fork from the multi-threaded
        // test harness is not safe.
        if std::env::var_os("PHANTOM_PROBE_CHILD").is_none() {
            let exe = std::env::current_exe().expect("test binary");
            let status = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "probe::tests::probe_engages_the_cage_in_a_child_only",
                    "--test-threads=1",
                ])
                .env("PHANTOM_PROBE_CHILD", "1")
                .status()
                .expect("spawn");
            assert!(status.success());
            return;
        }
        let probe = probe_cage(&CageConfig {
            network: NetPolicy::no_tcp(),
            ..CageConfig::zero_disk()
        })
        .expect("probe");
        assert!(probe.mandatory_ok(), "{probe:?}");
        if crate::kernel_cage::landlock_abi() >= 4 {
            assert!(probe.report.network_restricted);
        }
        // The caller is still free: it can create files.
        let path = std::env::temp_dir().join(format!("phantom-probe-{}", std::process::id()));
        std::fs::write(&path, b"x").expect("caller must stay unconfined");
        std::fs::remove_file(path).expect("cleanup");
    }
}
