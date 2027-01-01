//! Early process hardening and shared kernel-confinement errors.
//!
//! [`apply_early_hardening`] is called before any secret is allocated. On Linux
//! it clears `PR_SET_DUMPABLE` and `RLIMIT_CORE`, and closes what the program
//! that started this one left open; on macOS it uses `PT_DENY_ATTACH`; on
//! Windows it suppresses the fault dialog and WER heap collection. Plaintext
//! secret mappings are separately excluded from WER reports, but independently
//! configured OS crash dumps remain outside this guarantee.

/// Kernel hardening/confinement failures. The messages are shown to the person.
#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    #[error("non disponibile su questo sistema")]
    UnsupportedPlatform,
    #[error("{call}: errore {errno} del sistema")]
    Syscall { call: &'static str, errno: i32 },
    #[error("{0}")]
    Unavailable(&'static str),
    #[error("il sistema ha rifiutato una regola ({0})")]
    Rejected(&'static str),
    #[cfg(windows)]
    #[error("errore 0x{code:08x} di Windows Error Reporting")]
    Wer { code: i32 },
}

/// Result alias used by the kernel hardening API.
pub type KernelResult<T> = Result<T, KernelError>;

/// Applies the platform's early hardening before any secret is allocated.
///
/// On Linux every descriptor other than the standard ones is closed: to be
/// called before the program opens any that it wants to keep. Terminals and
/// launchers sometimes leave theirs open, and the kernel cage does not cover
/// what is already open: a file or a socket would be a way out of it.
///
/// It must also come before any other thread: those started later can then be
/// stopped by [`crate::vanish()`], whatever signals the launcher had blocked.
pub fn apply_early_hardening() -> KernelResult<()> {
    platform::apply_early_hardening()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn last_errno(call: &'static str) -> KernelError {
    KernelError::Syscall {
        call,
        errno: std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or_default(),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn set_core_limit_zero() -> KernelResult<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` points to a valid rlimit structure.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if rc != 0 {
        return Err(last_errno("setrlimit(RLIMIT_CORE)"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{last_errno, set_core_limit_zero, KernelResult};

    /// The first after standard input, output and error.
    const FIRST_INHERITED: libc::c_uint = 3;

    pub(super) fn apply_early_hardening() -> KernelResult<()> {
        // SAFETY: scalar arguments only. The caller has not opened anything
        // yet, so no value of this program owns what is closed.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                FIRST_INHERITED,
                libc::c_uint::MAX,
                0 as libc::c_uint,
            )
        };
        if rc != 0 {
            return Err(last_errno("close_range"));
        }
        // SAFETY: `prctl` is called with the documented PR_SET_DUMPABLE option
        // and zeroed scalar arguments.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            return Err(last_errno("prctl(PR_SET_DUMPABLE)"));
        }
        crate::vanish::let_threads_be_stopped()?;
        set_core_limit_zero()
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{last_errno, set_core_limit_zero, KernelResult};

    pub(super) fn apply_early_hardening() -> KernelResult<()> {
        // SAFETY: PT_DENY_ATTACH ignores pid/addr/data.
        let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        if rc != 0 {
            return Err(last_errno("ptrace(PT_DENY_ATTACH)"));
        }
        set_core_limit_zero()
    }
}

#[cfg(windows)]
mod platform {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
    };
    use windows_sys::Win32::System::ErrorReporting::{
        WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP,
    };

    use super::{KernelError, KernelResult};

    pub(super) fn apply_early_hardening() -> KernelResult<()> {
        // SAFETY: `WerSetFlags` configures only the current process.
        let status = unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) };
        if status < 0 {
            return Err(KernelError::Wer { code: status });
        }
        // SAFETY: `SetErrorMode` is a process-wide scalar setter.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use super::{KernelError, KernelResult};

    pub(super) fn apply_early_hardening() -> KernelResult<()> {
        Err(KernelError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn early_hardening_runs_in_isolated_child() {
        if std::env::var_os("PHANTOM_HARDENING_CHILD").is_some() {
            apply_early_hardening().expect("early hardening must succeed");
            return;
        }

        let exe = std::env::current_exe().expect("current test binary");
        let module = module_path!();
        let module = module.strip_prefix("phantom_mem::").unwrap_or(module);
        let filter = format!("{module}::early_hardening_runs_in_isolated_child");
        let status = std::process::Command::new(exe)
            .arg("--exact")
            .arg(filter)
            .arg("--nocapture")
            .env("PHANTOM_HARDENING_CHILD", "1")
            .status()
            .expect("spawn hardening child");
        assert!(status.success(), "hardening child failed: {status}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_blocked_signal_does_not_outlive_the_start() {
        const BLOCKED: &str = "PHANTOM_BLOCKED_SIGNAL";
        let is_blocked = || {
            // SAFETY: zeros are a valid value; without a new mask the call only
            // writes the current one.
            unsafe {
                let mut mask: libc::sigset_t = std::mem::zeroed();
                libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut mask);
                libc::sigismember(&raw const mask, libc::SIGUSR2) == 1
            }
        };
        if std::env::var_os(BLOCKED).is_some() {
            assert!(is_blocked(), "inherited");
            apply_early_hardening().expect("early hardening");
            assert!(!is_blocked(), "still blocked");
            let thread = std::thread::spawn(is_blocked);
            assert!(!thread.join().expect("thread"), "blocked in a new thread");
            return;
        }

        let module = module_path!();
        let module = module.strip_prefix("phantom_mem::").unwrap_or(module);
        let mut command = std::process::Command::new(std::env::current_exe().expect("binary"));
        command
            .arg("--exact")
            .arg(format!(
                "{module}::a_blocked_signal_does_not_outlive_the_start"
            ))
            .env(BLOCKED, "1");
        crate::vanish::tests::block_stop_in(&mut command);
        let status = command.status().expect("child");
        assert!(status.success(), "{status}");
    }

    /// A terminal may leave open a file, or its connection to the desktop.
    #[cfg(target_os = "linux")]
    #[test]
    fn what_the_parent_left_open_is_closed() {
        use std::os::fd::AsRawFd;

        const LEFT_OPEN: &str = "PHANTOM_LEFT_OPEN";
        // SAFETY: `F_GETFD` only reads the flags of a number, valid or not.
        let is_open = |fd: i32| unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1;
        if let Ok(fd) = std::env::var(LEFT_OPEN) {
            let fd = fd.parse().expect("number");
            assert!(is_open(fd), "inherited");
            apply_early_hardening().expect("early hardening");
            assert!(!is_open(fd), "still open");
            assert!((0..3).all(is_open), "standard ones");
            return;
        }

        let file = std::fs::File::open("/dev/null").expect("open");
        // SAFETY: clears the close-on-exec flag of a descriptor we own.
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) };
        assert_eq!(rc, 0);
        let module = module_path!();
        let module = module.strip_prefix("phantom_mem::").unwrap_or(module);
        let status = std::process::Command::new(std::env::current_exe().expect("binary"))
            .arg("--exact")
            .arg(format!("{module}::what_the_parent_left_open_is_closed"))
            .env(LEFT_OPEN, file.as_raw_fd().to_string())
            .status()
            .expect("child");
        assert!(status.success(), "{status}");
    }
}
