//! Post-initialisation kernel cage.
//!
//! Once Tor and the GUI surfaces are initialised, the process irreversibly
//! enters a zero-disk posture:
//!
//! * Landlock denies file creation/write/truncate/symlink/mkdir on `/`;
//! * a Seccomp-BPF denylist kills process creation, tracing, kernel loading
//!   and cross-process memory access.
//!
//! The denylist (not an allowlist) keeps already-open Wayland/X11 descriptors
//! working while removing process-creation and tracing primitives.

use crate::hardening::{KernelError, KernelResult};

/// Linux syscalls blocked by the Seccomp-BPF filter.
#[cfg(target_os = "linux")]
pub const DENIED_SYSCALL_NUMBERS: &[i64] = &[
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_fork,
    libc::SYS_vfork,
    libc::SYS_ptrace,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
];

/// Outcome of [`engage_zero_disk_cage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CageReport {
    /// Landlock is enforcing the write-deny ruleset.
    pub landlock_enforced: bool,
    /// The Seccomp-BPF filter is installed on at least the calling thread.
    pub seccomp_installed: bool,
    /// The Seccomp filter was installed on every thread (TSYNC succeeded).
    pub process_wide_seccomp: bool,
}

/// Engages the irreversible zero-disk kernel cage.
///
/// The function is idempotent: after the first successful call the cached
/// report is returned.
pub fn engage_zero_disk_cage() -> KernelResult<CageReport> {
    #[cfg(target_os = "linux")]
    {
        use std::sync::OnceLock;

        static CAGE: OnceLock<CageReport> = OnceLock::new();
        if let Some(report) = CAGE.get() {
            return Ok(*report);
        }

        let landlock_enforced = apply_landlock()?;
        let process_wide_seccomp = apply_seccomp()?;
        let report = CageReport {
            landlock_enforced,
            seccomp_installed: true,
            process_wide_seccomp,
        };
        let _ = CAGE.set(report);
        Ok(report)
    }

    #[cfg(not(target_os = "linux"))]
    {
        Err(KernelError::Unavailable(
            "Landlock and Seccomp require Linux",
        ))
    }
}

#[cfg(target_os = "linux")]
fn apply_landlock() -> KernelResult<bool> {
    use landlock::{AccessFs, Ruleset, RulesetAttr, RulesetStatus, ABI};

    let access = AccessFs::from_write(ABI::V4);
    let status = Ruleset::default()
        .handle_access(access)
        .map_err(|_| KernelError::Rejected("landlock handle_access"))?
        .create()
        .map_err(|_| KernelError::Rejected("landlock create"))?
        .restrict_self()
        .map_err(|_| KernelError::Rejected("landlock restrict_self"))?;

    match status.ruleset {
        RulesetStatus::FullyEnforced | RulesetStatus::PartiallyEnforced => Ok(true),
        RulesetStatus::NotEnforced => Err(KernelError::Unavailable("Landlock not enforced")),
    }
}

#[cfg(target_os = "linux")]
fn apply_seccomp() -> KernelResult<bool> {
    use std::collections::BTreeMap;
    use std::convert::TryInto;

    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch};

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for &syscall in DENIED_SYSCALL_NUMBERS {
        rules.insert(syscall, Vec::new());
    }

    let target_arch: TargetArch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| KernelError::Unavailable("unsupported seccomp architecture"))?;
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_arch,
    )
    .map_err(|_| KernelError::Rejected("seccomp filter"))?;
    let program: BpfProgram = filter
        .try_into()
        .map_err(|_| KernelError::Rejected("seccomp compile"))?;

    if seccompiler::apply_filter_all_threads(&program).is_ok() {
        return Ok(true);
    }
    seccompiler::apply_filter(&program).map_err(|_| KernelError::Rejected("seccomp apply"))?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_disk_cage_blocks_file_creation_and_exec() {
        if std::env::var_os("PHANTOM_CAGE_CHILD").is_some() {
            run_cage_child();
            return;
        }

        let leak = std::path::Path::new("/tmp/phantom_leak_test");
        let _ = std::fs::remove_file(leak);

        let exe = std::env::current_exe().expect("current test binary");
        let module = module_path!();
        let module = module.strip_prefix("phantom_mem::").unwrap_or(module);
        let filter = format!("{module}::zero_disk_cage_blocks_file_creation_and_exec");
        let status = std::process::Command::new(exe)
            .arg("--exact")
            .arg(filter)
            .arg("--nocapture")
            .env("PHANTOM_CAGE_CHILD", "1")
            .status()
            .expect("spawn cage child");
        assert!(status.success(), "cage child failed: {status}");
        assert!(!leak.exists(), "cage child created a file on disk");
    }

    fn run_cage_child() {
        let report = engage_zero_disk_cage().expect("kernel cage must engage");
        assert!(report.landlock_enforced, "Landlock must be enforced");
        assert!(report.seccomp_installed, "Seccomp must be installed");

        // The cage is surgical: reads must keep working.
        assert!(
            std::fs::read("/proc/self/status").is_ok(),
            "Landlock must not deny reads"
        );

        match std::fs::File::create("/tmp/phantom_leak_test") {
            Ok(_) => panic!("File::create succeeded under the zero-disk cage"),
            Err(error) => assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "expected EACCES/PermissionDenied, got {error:?}"
            ),
        }

        let spawn = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn();
        assert!(
            spawn.is_err(),
            "Seccomp allowed /bin/sh to execute under the cage"
        );
    }
}
