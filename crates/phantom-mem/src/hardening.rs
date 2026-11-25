//! Early process hardening and shared kernel-confinement errors.
//!
//! [`apply_early_hardening`] is called before any secret is allocated. On Linux
//! it clears `PR_SET_DUMPABLE` and `RLIMIT_CORE`; on macOS it uses
//! `PT_DENY_ATTACH`; on Windows it suppresses the fault dialog and WER heap
//! collection. Plaintext secret mappings are separately excluded from WER
//! reports, but independently configured OS crash dumps remain outside this
//! guarantee.

/// Kernel hardening/confinement failures.
#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    #[error("operation is not supported on this platform")]
    UnsupportedPlatform,
    #[error("{call} failed with errno {errno}")]
    Syscall { call: &'static str, errno: i32 },
    #[error("kernel facility unavailable: {0}")]
    Unavailable(&'static str),
    #[error("kernel cage rejected: {0}")]
    Rejected(&'static str),
    #[cfg(windows)]
    #[error("Windows Error Reporting failed with HRESULT 0x{code:08x}")]
    Wer { code: i32 },
}

/// Result alias used by the kernel hardening API.
pub type KernelResult<T> = Result<T, KernelError>;

/// Applies the Windows capture-exclusion flag to a raw window handle.
///
/// Returns `false` on non-Windows targets or when the OS rejects the call.
#[cfg(windows)]
pub fn set_window_display_affinity(hwnd: isize) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE,
    };
    // SAFETY: `hwnd` is a live window handle supplied by the GUI runtime.
    unsafe { SetWindowDisplayAffinity(hwnd as *mut _, WDA_EXCLUDEFROMCAPTURE) != 0 }
}

/// Applies the Windows capture-exclusion flag to a raw window handle.
#[cfg(not(windows))]
pub fn set_window_display_affinity(_hwnd: isize) -> bool {
    false
}

/// Applies the platform's early hardening before any secret is allocated.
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

    pub(super) fn apply_early_hardening() -> KernelResult<()> {
        // SAFETY: `prctl` is called with the documented PR_SET_DUMPABLE option
        // and zeroed scalar arguments.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            return Err(last_errno("prctl(PR_SET_DUMPABLE)"));
        }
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
}
