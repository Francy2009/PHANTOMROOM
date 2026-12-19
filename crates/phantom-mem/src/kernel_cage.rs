//! Kernel cage: irreversible zero-disk / no-exec confinement.
//!
//! The cage must be engaged **early**, before the async runtime and the GUI
//! spawn their worker threads, so that every subsequently created thread
//! inherits the Landlock domain and the Seccomp filter. It enforces:
//!
//! * Landlock denies file creation/write/truncate/symlink/mkdir everywhere
//!   except an explicit RAM-backed allowlist (e.g. `/dev/shm` for Arti and
//!   Wayland shared memory);
//! * a Seccomp-BPF denylist kills tracing, kernel loading, cross-process memory
//!   access, namespace/mount manipulation, io_uring and non-thread `clone`.
//!
//! Both layers are **fail-closed**: a partial Landlock enforcement or a
//! Seccomp filter that could not be installed on every thread is an error, not
//! a warning.
//!
//! The filter is a denylist rather than a full allowlist because the Arti/iced
//! runtime uses a large, version-dependent syscall surface. The denylist still
//! keeps already-open Wayland/X11 descriptors working.

use std::path::Path;

use crate::hardening::{KernelError, KernelResult};

/// Linux syscalls blocked by the Seccomp-BPF filter on every architecture.
#[cfg(target_os = "linux")]
pub const DENIED_SYSCALL_NUMBERS: &[i64] = &[
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_ptrace,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    // Cross-process descriptor/memory inspection.
    libc::SYS_pidfd_getfd,
    libc::SYS_process_madvise,
    libc::SYS_kcmp,
    libc::SYS_migrate_pages,
    libc::SYS_move_pages,
    // Namespace / mount manipulation, including the new mount API.
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_move_mount,
    libc::SYS_open_tree,
    libc::SYS_mount_setattr,
    // File-handle and kernel-program access.
    libc::SYS_open_by_handle_at,
    libc::SYS_name_to_handle_at,
    libc::SYS_bpf,
    // Kernel modules and machine-wide state.
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_acct,
    libc::SYS_quotactl,
    libc::SYS_sethostname,
    libc::SYS_setdomainname,
    libc::SYS_syslog,
    // Common kernel-exploitation primitive (race widening).
    libc::SYS_userfaultfd,
    // Asynchronous I/O that can bypass the intended syscall surface.
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    // Kernel keyring and performance counters.
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_perf_event_open,
];

/// Architecture-specific syscalls blocked in addition to
/// [`DENIED_SYSCALL_NUMBERS`] (they do not exist on every architecture).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub const DENIED_ARCH_SYSCALL_NUMBERS: &[i64] = &[
    libc::SYS_fork,
    libc::SYS_vfork,
    libc::SYS_iopl,
    libc::SYS_ioperm,
];

/// Architecture-specific syscalls blocked in addition to
/// [`DENIED_SYSCALL_NUMBERS`] (none on this architecture).
#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
pub const DENIED_ARCH_SYSCALL_NUMBERS: &[i64] = &[];

/// Outcome of [`engage_zero_disk_cage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CageReport {
    /// Landlock is fully enforcing the write-deny ruleset.
    pub landlock_enforced: bool,
    /// The Seccomp-BPF filter is installed on the calling thread.
    pub seccomp_installed: bool,
    /// The Seccomp filter was installed on every thread (TSYNC succeeded).
    pub process_wide_seccomp: bool,
}

impl CageReport {
    /// Returns `true` only when both layers are fully enforced on every thread.
    #[must_use]
    pub const fn fully_enforced(&self) -> bool {
        self.landlock_enforced && self.seccomp_installed && self.process_wide_seccomp
    }
}

/// Engages the irreversible zero-disk kernel cage without extra write paths.
///
/// The function is idempotent: after the first successful call the cached
/// report is returned.
pub fn engage_zero_disk_cage() -> KernelResult<CageReport> {
    engage_zero_disk_cage_with_allowlist(&[])
}

/// Engages the irreversible zero-disk kernel cage.
///
/// `allow_write` lists RAM-backed directories that must remain writable (for
/// example `/dev/shm`, used by Arti state and Wayland shared memory). Every
/// other write is denied. Both layers are fail-closed: partial enforcement is
/// reported as an error.
pub fn engage_zero_disk_cage_with_allowlist(allow_write: &[&Path]) -> KernelResult<CageReport> {
    #[cfg(target_os = "linux")]
    {
        use std::sync::OnceLock;

        static CAGE: OnceLock<CageReport> = OnceLock::new();
        if let Some(report) = CAGE.get() {
            return Ok(*report);
        }

        let landlock_enforced = apply_landlock(allow_write)?;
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
        let _ = allow_write;
        Err(KernelError::Unavailable(
            "Landlock and Seccomp require Linux",
        ))
    }
}

#[cfg(target_os = "linux")]
fn apply_landlock(allow_write: &[&Path]) -> KernelResult<bool> {
    use landlock::{
        AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, ABI,
    };

    let access = AccessFs::from_write(ABI::V4);
    let mut ruleset = Ruleset::default()
        .handle_access(access)
        .map_err(|_| KernelError::Rejected("landlock handle_access"))?
        .create()
        .map_err(|_| KernelError::Rejected("landlock create"))?;

    for path in allow_write {
        if !path.exists() {
            continue;
        }
        let fd = PathFd::new(path).map_err(|_| KernelError::Rejected("landlock allow path"))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|_| KernelError::Rejected("landlock allow rule"))?;
    }

    let status = ruleset
        .restrict_self()
        .map_err(|_| KernelError::Rejected("landlock restrict_self"))?;

    match status.ruleset {
        RulesetStatus::FullyEnforced => Ok(true),
        RulesetStatus::PartiallyEnforced => Err(KernelError::Rejected(
            "landlock only partially enforced; refusing a partial cage",
        )),
        RulesetStatus::NotEnforced => Err(KernelError::Unavailable("Landlock not enforced")),
    }
}

#[cfg(target_os = "linux")]
fn apply_seccomp() -> KernelResult<bool> {
    use std::collections::BTreeMap;
    use std::convert::TryInto;

    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };

    let target_arch: TargetArch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| KernelError::Unavailable("unsupported seccomp architecture"))?;

    // Seccomp cannot inspect flags behind the `clone3` argument pointer.
    // Returning ENOSYS makes glibc retry thread creation through `clone`, whose
    // CLONE_THREAD flag is inspected below. Install this filter first so any
    // thread created during setup is already unable to use clone3; TSYNC then
    // adds the remaining denylist to every thread.
    let clone3_filter = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_clone3, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        target_arch,
    )
    .map_err(|_| KernelError::Rejected("seccomp clone3 filter"))?;
    let clone3_program: BpfProgram = clone3_filter
        .try_into()
        .map_err(|_| KernelError::Rejected("seccomp clone3 compile"))?;
    seccompiler::apply_filter_all_threads(&clone3_program)
        .map_err(|_| KernelError::Rejected("seccomp clone3 TSYNC failed"))?;

    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for &syscall in DENIED_SYSCALL_NUMBERS
        .iter()
        .chain(DENIED_ARCH_SYSCALL_NUMBERS)
    {
        rules.insert(syscall, Vec::new());
    }

    // `clone` is required to create threads (`CLONE_THREAD`). Block only the
    // process-creating variant. `clone3` is denied with ENOSYS above so libc
    // falls back to this inspectable syscall.
    let clone_thread = u64::from(libc::CLONE_THREAD as u32);
    let non_thread_clone = SeccompRule::new(vec![SeccompCondition::new(
        0,
        SeccompCmpArgLen::Qword,
        SeccompCmpOp::MaskedEq(clone_thread),
        0,
    )
    .map_err(|_| KernelError::Rejected("seccomp clone condition"))?])
    .map_err(|_| KernelError::Rejected("seccomp clone rule"))?;
    rules.insert(libc::SYS_clone, vec![non_thread_clone]);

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

    // Fail-closed: a filter installed only on the calling thread would leave
    // the async runtime threads unconfined.
    seccompiler::apply_filter_all_threads(&program)
        .map_err(|_| KernelError::Rejected("seccomp TSYNC failed"))?;
    Ok(true)
}

#[cfg(all(test, target_os = "linux"))]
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

        let args: libc::clone_args = unsafe { std::mem::zeroed() };
        // SAFETY: the argument buffer is valid for the supplied size; Seccomp
        // rejects the syscall before the kernel reads its contents.
        let clone3 = unsafe {
            libc::syscall(
                libc::SYS_clone3,
                &args,
                std::mem::size_of::<libc::clone_args>(),
            )
        };
        assert_eq!(clone3, -1, "Seccomp allowed clone3 under the cage");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOSYS),
            "clone3 must return ENOSYS so thread creation falls back to clone"
        );
        // SAFETY: plain syscall with a flags argument; Seccomp rejects it.
        let uffd = unsafe { libc::syscall(libc::SYS_userfaultfd, 0) };
        assert_eq!(uffd, -1, "Seccomp allowed userfaultfd under the cage");
        assert_eq!(std::thread::spawn(|| 7).join().expect("thread join"), 7);
    }
}
