//! Kernel cage: irreversible zero-disk / no-exec confinement.
//!
//! The cage must be engaged **early**, before the async runtime spawns its
//! worker threads, so that every subsequently created thread inherits the
//! Landlock domains and the Seccomp filters. It enforces, in layers:
//!
//! 1. **Landlock, filesystem (mandatory):** file creation, write, truncate,
//!    rename, symlink and mkdir are denied everywhere except an explicit
//!    RAM-backed allowlist (`/dev/shm` in Tor mode only).
//! 2. **Landlock, network (best effort, ABI ≥ 4, Linux 6.7):** TCP `bind` and
//!    `connect` are limited to the ports the session mode needs. A local host
//!    may only listen on its own port, a joiner may only connect to the host's
//!    port, a decoy room has no TCP at all.
//! 3. **Landlock, scoping (best effort, ABI ≥ 6, Linux 6.12):** no connection
//!    to abstract UNIX sockets created outside the process (X11, D-Bus, …) and
//!    no signals to other processes.
//! 4. **Seccomp-BPF denylist (mandatory):** exec, tracing, process creation,
//!    kernel loading, mounts, namespaces, keyrings, `userfaultfd`, `io_uring`
//!    and the like fail with `EPERM`.
//! 5. **Seccomp-BPF allowlist (mandatory):** only the system calls a
//!    networked Tokio/Arti process actually needs are allowed; everything else
//!    fails with `ENOSYS`, so libraries take their portable fallback instead
//!    of reaching rarely used kernel code. `prctl` and `ioctl` are allowed
//!    only with harmless arguments. The allowlist is installed last: it passes
//!    the denylisted calls through, so they keep reporting `EPERM` from the
//!    older filter (for filters returning the same action the newest one's
//!    errno wins), and it refuses `seccomp(2)` itself, so no further filter
//!    can be stacked once the cage is closed.
//!
//! The mandatory layers are **fail-closed**: a partial Landlock enforcement or
//! a Seccomp filter that could not be installed on every thread is an error.
//! The best-effort layers are reported in [`CageReport`] so the caller (and
//! `phantomroom doctor`) can tell the user what the running kernel enforces.

use std::path::Path;

use crate::hardening::{KernelError, KernelResult};

/// Linux syscalls refused with `EPERM` on every architecture.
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

/// Architecture-specific syscalls refused in addition to
/// [`DENIED_SYSCALL_NUMBERS`] (they do not exist on every architecture).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub const DENIED_ARCH_SYSCALL_NUMBERS: &[i64] = &[
    libc::SYS_fork,
    libc::SYS_vfork,
    libc::SYS_iopl,
    libc::SYS_ioperm,
];

/// Architecture-specific syscalls refused in addition to
/// [`DENIED_SYSCALL_NUMBERS`] (none on this architecture).
#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
pub const DENIED_ARCH_SYSCALL_NUMBERS: &[i64] = &[];

/// System calls allowed by the Seccomp allowlist on every architecture.
///
/// The list was derived from `strace -f` of every session mode (local host and
/// joiner with chat, file transfer and panic wipe, decoy room, Tor bootstrap)
/// and completed with the calls glibc and musl use for the same operations
/// (sockets, epoll, futexes, signals, stdio, SQLite under `/dev/shm`).
/// Filesystem writes stay governed by Landlock; this list only decides which
/// kernel entry points are reachable at all.
///
/// `clone` is allowed here and narrowed to threads by the denylist; `clone3`
/// is allowed here so the earlier `ENOSYS` filter decides it. The allowlist
/// filter also passes the denylisted calls through to the denylist filter. `prctl` and
/// `ioctl` are allowed only with the arguments in [`apply_seccomp`].
#[cfg(target_os = "linux")]
pub const ALLOWED_SYSCALL_NUMBERS: &[i64] = &[
    // Memory management and secret memory.
    libc::SYS_brk,
    libc::SYS_mmap,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_mprotect,
    libc::SYS_madvise,
    libc::SYS_mlock,
    libc::SYS_mlock2,
    libc::SYS_munlock,
    libc::SYS_msync,
    libc::SYS_memfd_secret,
    libc::SYS_membarrier,
    // Threads, synchronisation, scheduling.
    libc::SYS_clone,
    libc::SYS_clone3,
    libc::SYS_futex,
    libc::SYS_futex_waitv,
    libc::SYS_set_robust_list,
    libc::SYS_get_robust_list,
    libc::SYS_rseq,
    libc::SYS_set_tid_address,
    libc::SYS_gettid,
    libc::SYS_getpid,
    libc::SYS_getppid,
    libc::SYS_tgkill,
    libc::SYS_tkill,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_getcpu,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_restart_syscall,
    // Time.
    libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep,
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_gettimeofday,
    // Signals (Ctrl+C, SIGTERM, SIGHUP, abort).
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_rt_sigtimedwait,
    libc::SYS_sigaltstack,
    // Process information and limits.
    libc::SYS_uname,
    libc::SYS_sysinfo,
    libc::SYS_prlimit64,
    libc::SYS_getrusage,
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_getresuid,
    libc::SYS_getresgid,
    libc::SYS_getgroups,
    libc::SYS_umask,
    libc::SYS_getcwd,
    // Descriptors and file I/O (writes are confined by Landlock).
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_preadv,
    libc::SYS_pwritev,
    libc::SYS_openat,
    libc::SYS_close,
    libc::SYS_close_range,
    libc::SYS_lseek,
    libc::SYS_fstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_statfs,
    libc::SYS_fstatfs,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_readlinkat,
    libc::SYS_getdents64,
    libc::SYS_fcntl,
    libc::SYS_flock,
    libc::SYS_fsync,
    libc::SYS_fdatasync,
    libc::SYS_ftruncate,
    libc::SYS_fallocate,
    libc::SYS_fadvise64,
    libc::SYS_mkdirat,
    libc::SYS_unlinkat,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_dup,
    libc::SYS_dup3,
    libc::SYS_pipe2,
    libc::SYS_eventfd2,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_pwait,
    libc::SYS_epoll_pwait2,
    libc::SYS_ppoll,
    libc::SYS_pselect6,
    libc::SYS_ioctl,
    libc::SYS_prctl,
    libc::SYS_getrandom,
    // Sockets (TCP ports are confined by Landlock where the kernel allows).
    libc::SYS_socket,
    libc::SYS_socketpair,
    libc::SYS_connect,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_shutdown,
    libc::SYS_getsockname,
    libc::SYS_getpeername,
    libc::SYS_setsockopt,
    libc::SYS_getsockopt,
    libc::SYS_sendto,
    libc::SYS_recvfrom,
    libc::SYS_sendmsg,
    libc::SYS_recvmsg,
    libc::SYS_sendmmsg,
    libc::SYS_recvmmsg,
];

/// Legacy x86_64 system calls used by glibc/musl in addition to
/// [`ALLOWED_SYSCALL_NUMBERS`] (newer architectures only have the `*at`
/// variants).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub const ALLOWED_ARCH_SYSCALL_NUMBERS: &[i64] = &[
    libc::SYS_arch_prctl,
    libc::SYS_open,
    libc::SYS_stat,
    libc::SYS_lstat,
    libc::SYS_access,
    libc::SYS_readlink,
    libc::SYS_mkdir,
    libc::SYS_unlink,
    libc::SYS_rename,
    libc::SYS_chmod,
    libc::SYS_dup2,
    libc::SYS_pipe,
    libc::SYS_poll,
    libc::SYS_select,
    libc::SYS_epoll_wait,
    libc::SYS_epoll_create,
    libc::SYS_getdents,
    libc::SYS_time,
];

/// Legacy system calls allowed in addition to [`ALLOWED_SYSCALL_NUMBERS`]
/// (none on this architecture).
#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
pub const ALLOWED_ARCH_SYSCALL_NUMBERS: &[i64] = &[];

/// `prctl` options the process may still use after the cage is engaged.
///
/// Thread naming (std, Tokio), glibc's anonymous-mapping names and read-only
/// queries. Everything else (notably `PR_SET_DUMPABLE`, which would undo the
/// early hardening, and `PR_SET_SECCOMP`) is refused.
#[cfg(target_os = "linux")]
pub const ALLOWED_PRCTL_OPTIONS: &[libc::c_int] = &[
    libc::PR_SET_NAME,
    libc::PR_GET_NAME,
    libc::PR_GET_DUMPABLE,
    libc::PR_GET_SECCOMP,
    libc::PR_SET_VMA,
    libc::PR_GET_NO_NEW_PRIVS,
];

/// `ioctl` requests refused even though `ioctl` is allowed.
///
/// `TIOCSTI` pushes bytes into the terminal's input queue (a classic sandbox
/// escape: inject a shell command for after the program exits) and
/// `TIOCLINUX` reaches the virtual-console driver.
#[cfg(target_os = "linux")]
// The request constants are `c_ulong` on glibc and `c_int` on musl.
#[allow(clippy::unnecessary_cast)]
pub const DENIED_IOCTL_REQUESTS: &[u64] = &[libc::TIOCSTI as u64, libc::TIOCLINUX as u64];

/// TCP port policy for one direction (bind or connect).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpPorts {
    /// No restriction from Landlock.
    Unrestricted,
    /// Only these ports; an empty list denies the operation entirely.
    Only(Vec<u16>),
}

impl TcpPorts {
    const fn is_restricted(&self) -> bool {
        matches!(self, Self::Only(_))
    }

    fn ports(&self) -> &[u16] {
        match self {
            Self::Unrestricted => &[],
            Self::Only(ports) => ports,
        }
    }
}

/// Landlock network policy (TCP only; UDP, used by DNS, is not covered).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetPolicy {
    /// Ports the process may `bind` (listen on).
    pub bind: TcpPorts,
    /// Ports the process may `connect` to.
    pub connect: TcpPorts,
}

impl NetPolicy {
    /// No network restriction from Landlock.
    #[must_use]
    pub const fn unrestricted() -> Self {
        Self {
            bind: TcpPorts::Unrestricted,
            connect: TcpPorts::Unrestricted,
        }
    }

    /// No TCP at all (decoy room).
    #[must_use]
    pub const fn no_tcp() -> Self {
        Self {
            bind: TcpPorts::Only(Vec::new()),
            connect: TcpPorts::Only(Vec::new()),
        }
    }

    /// Listen on `port` only, no outgoing TCP (local host).
    #[must_use]
    pub fn listen_only(port: u16) -> Self {
        Self {
            bind: TcpPorts::Only(vec![port]),
            connect: TcpPorts::Only(Vec::new()),
        }
    }

    /// Connect to `port` only, no listening (local joiner).
    #[must_use]
    pub fn connect_only(port: u16) -> Self {
        Self {
            bind: TcpPorts::Only(Vec::new()),
            connect: TcpPorts::Only(vec![port]),
        }
    }

    /// Outgoing TCP to any port, no listening (Tor client and onion service:
    /// relays use arbitrary ports, onion services never bind).
    #[must_use]
    pub const fn outgoing_only() -> Self {
        Self {
            bind: TcpPorts::Only(Vec::new()),
            connect: TcpPorts::Unrestricted,
        }
    }

    const fn is_restricted(&self) -> bool {
        self.bind.is_restricted() || self.connect.is_restricted()
    }
}

/// What to confine and how.
#[derive(Debug, Clone)]
pub struct CageConfig<'a> {
    /// RAM-backed directories that stay writable (e.g. `/dev/shm` for Arti).
    pub allow_write: &'a [&'a Path],
    /// TCP restrictions.
    pub network: NetPolicy,
    /// Also scope abstract UNIX sockets and signals (Landlock ABI ≥ 6).
    pub scope_ipc: bool,
}

impl CageConfig<'_> {
    /// No writable path, no network restriction, IPC scoping on.
    #[must_use]
    pub const fn zero_disk() -> Self {
        Self {
            allow_write: &[],
            network: NetPolicy::unrestricted(),
            scope_ipc: true,
        }
    }
}

/// Outcome of [`engage_cage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CageReport {
    /// Landlock is fully enforcing the write-deny ruleset.
    pub landlock_enforced: bool,
    /// Landlock restricts TCP bind/connect as requested (`false` when no
    /// restriction was requested or the kernel is older than Linux 6.7).
    pub network_restricted: bool,
    /// Landlock scopes abstract UNIX sockets and signals (`false` when not
    /// requested or the kernel is older than Linux 6.12).
    pub ipc_scoped: bool,
    /// The Seccomp-BPF filters are installed on the calling thread.
    pub seccomp_installed: bool,
    /// The Seccomp filters were installed on every thread (TSYNC succeeded).
    pub process_wide_seccomp: bool,
}

impl CageReport {
    /// Returns `true` when every mandatory layer is fully enforced on every
    /// thread (filesystem Landlock and both Seccomp filters).
    #[must_use]
    pub const fn fully_enforced(&self) -> bool {
        self.landlock_enforced && self.seccomp_installed && self.process_wide_seccomp
    }
}

/// Landlock ABI version supported by the running kernel (0 = unavailable).
#[must_use]
pub fn landlock_abi() -> u32 {
    #[cfg(target_os = "linux")]
    {
        const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
        // SAFETY: with a null attribute pointer, size 0 and the VERSION flag,
        // the kernel only returns the ABI version and touches no memory.
        let version = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        u32::try_from(version).unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Engages the irreversible zero-disk kernel cage without extra write paths
/// and without network restrictions.
///
/// The function is idempotent: after the first successful call the cached
/// report is returned.
pub fn engage_zero_disk_cage() -> KernelResult<CageReport> {
    engage_cage(&CageConfig::zero_disk())
}

/// Engages the irreversible zero-disk kernel cage with writable RAM paths and
/// without network restrictions.
pub fn engage_zero_disk_cage_with_allowlist(allow_write: &[&Path]) -> KernelResult<CageReport> {
    engage_cage(&CageConfig {
        allow_write,
        ..CageConfig::zero_disk()
    })
}

/// Engages the irreversible kernel cage described by `config`.
///
/// Mandatory layers are fail-closed (partial enforcement is an error);
/// network restriction and IPC scoping are best effort and reported. The
/// function is idempotent: after the first successful call the cached report
/// is returned and `config` is ignored.
pub fn engage_cage(config: &CageConfig<'_>) -> KernelResult<CageReport> {
    #[cfg(target_os = "linux")]
    {
        use std::sync::OnceLock;

        static CAGE: OnceLock<CageReport> = OnceLock::new();
        if let Some(report) = CAGE.get() {
            return Ok(*report);
        }

        let abi = landlock_abi();
        let landlock_enforced = apply_landlock_fs(config.allow_write)?;
        let network_restricted = if config.network.is_restricted() && abi >= 4 {
            apply_landlock_network(&config.network)?
        } else {
            false
        };
        let ipc_scoped = if config.scope_ipc && abi >= 6 {
            apply_landlock_scope()?
        } else {
            false
        };
        let process_wide_seccomp = apply_seccomp()?;
        let report = CageReport {
            landlock_enforced,
            network_restricted,
            ipc_scoped,
            seccomp_installed: true,
            process_wide_seccomp,
        };
        let _ = CAGE.set(report);
        Ok(report)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(KernelError::Unavailable(
            "Landlock and Seccomp require Linux",
        ))
    }
}

#[cfg(target_os = "linux")]
fn enforced(status: landlock::RulesetStatus, what: &'static str) -> KernelResult<bool> {
    use landlock::RulesetStatus;

    match status {
        RulesetStatus::FullyEnforced => Ok(true),
        RulesetStatus::PartiallyEnforced => Err(KernelError::Rejected(what)),
        RulesetStatus::NotEnforced => Err(KernelError::Unavailable("Landlock not enforced")),
    }
}

#[cfg(target_os = "linux")]
fn apply_landlock_fs(allow_write: &[&Path]) -> KernelResult<bool> {
    use landlock::{AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, ABI};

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
    enforced(
        status.ruleset,
        "landlock only partially enforced; refusing a partial cage",
    )
}

/// Restricts TCP bind/connect. Only called when the kernel has ABI ≥ 4, so a
/// failure here is a real error, not missing support.
#[cfg(target_os = "linux")]
fn apply_landlock_network(policy: &NetPolicy) -> KernelResult<bool> {
    use landlock::{
        AccessNet, BitFlags, CompatLevel, Compatible, NetPort, Ruleset, RulesetAttr,
        RulesetCreatedAttr,
    };

    let mut handled: BitFlags<AccessNet> = BitFlags::empty();
    if policy.bind.is_restricted() {
        handled |= AccessNet::BindTcp;
    }
    if policy.connect.is_restricted() {
        handled |= AccessNet::ConnectTcp;
    }

    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(handled)
        .map_err(|_| KernelError::Rejected("landlock network handle_access"))?
        .create()
        .map_err(|_| KernelError::Rejected("landlock network create"))?;
    for &port in policy.bind.ports() {
        ruleset = ruleset
            .add_rule(NetPort::new(port, AccessNet::BindTcp))
            .map_err(|_| KernelError::Rejected("landlock bind rule"))?;
    }
    for &port in policy.connect.ports() {
        ruleset = ruleset
            .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
            .map_err(|_| KernelError::Rejected("landlock connect rule"))?;
    }
    let status = ruleset
        .restrict_self()
        .map_err(|_| KernelError::Rejected("landlock network restrict_self"))?;
    enforced(
        status.ruleset,
        "landlock network rules only partially enforced",
    )
}

/// Scopes abstract UNIX sockets and signals. Only called with ABI ≥ 6.
#[cfg(target_os = "linux")]
fn apply_landlock_scope() -> KernelResult<bool> {
    use landlock::{CompatLevel, Compatible, Ruleset, RulesetAttr, Scope};

    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .scope(Scope::AbstractUnixSocket | Scope::Signal)
        .map_err(|_| KernelError::Rejected("landlock scope"))?
        .create()
        .map_err(|_| KernelError::Rejected("landlock scope create"))?
        .restrict_self()
        .map_err(|_| KernelError::Rejected("landlock scope restrict_self"))?;
    enforced(status.ruleset, "landlock scoping only partially enforced")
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

    let install = |filter: SeccompFilter, what: &'static str| -> KernelResult<()> {
        let program: BpfProgram = filter
            .try_into()
            .map_err(|_| KernelError::Rejected("seccomp compile"))?;
        // Fail-closed: a filter installed only on the calling thread would
        // leave the async runtime threads unconfined.
        seccompiler::apply_filter_all_threads(&program).map_err(|_| KernelError::Rejected(what))
    };

    // Filter 1 — `clone3`. Seccomp cannot inspect flags behind the `clone3`
    // argument pointer. Returning ENOSYS makes glibc retry thread creation
    // through `clone`, whose CLONE_THREAD flag is inspected by filter 2.
    // Installed first so any thread created during setup already lacks clone3.
    install(
        SeccompFilter::new(
            BTreeMap::from([(libc::SYS_clone3, Vec::new())]),
            SeccompAction::Allow,
            SeccompAction::Errno(libc::ENOSYS as u32),
            target_arch,
        )
        .map_err(|_| KernelError::Rejected("seccomp clone3 filter"))?,
        "seccomp clone3 TSYNC failed",
    )?;

    // Filter 2 — denylist: dangerous calls fail with EPERM.
    let mut denied: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for &syscall in DENIED_SYSCALL_NUMBERS
        .iter()
        .chain(DENIED_ARCH_SYSCALL_NUMBERS)
    {
        denied.insert(syscall, Vec::new());
    }
    // `clone` is required to create threads (`CLONE_THREAD`). Block only the
    // process-creating variant.
    let clone_thread = u64::from(libc::CLONE_THREAD as u32);
    let non_thread_clone = SeccompRule::new(vec![SeccompCondition::new(
        0,
        SeccompCmpArgLen::Qword,
        SeccompCmpOp::MaskedEq(clone_thread),
        0,
    )
    .map_err(|_| KernelError::Rejected("seccomp clone condition"))?])
    .map_err(|_| KernelError::Rejected("seccomp clone rule"))?;
    denied.insert(libc::SYS_clone, vec![non_thread_clone]);
    install(
        SeccompFilter::new(
            denied,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
            target_arch,
        )
        .map_err(|_| KernelError::Rejected("seccomp denylist filter"))?,
        "seccomp denylist TSYNC failed",
    )?;
    // Filter 3 — allowlist, installed last. Unlisted calls fail with ENOSYS
    // ("not implemented"), which libraries treat as a reason to use a portable
    // fallback. Denylisted calls are passed through so filter 2 answers them
    // with EPERM; `seccomp(2)` is not listed, so the cage cannot be extended
    // (or confused) by a later filter.
    let mut allowed: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    for &syscall in ALLOWED_SYSCALL_NUMBERS
        .iter()
        .chain(ALLOWED_ARCH_SYSCALL_NUMBERS)
        .chain(DENIED_SYSCALL_NUMBERS)
        .chain(DENIED_ARCH_SYSCALL_NUMBERS)
    {
        allowed.insert(syscall, Vec::new());
    }
    let mut prctl_rules = Vec::new();
    for &option in ALLOWED_PRCTL_OPTIONS {
        prctl_rules.push(
            SeccompRule::new(vec![SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                u64::from(option as u32),
            )
            .map_err(|_| KernelError::Rejected("seccomp prctl condition"))?])
            .map_err(|_| KernelError::Rejected("seccomp prctl rule"))?,
        );
    }
    allowed.insert(libc::SYS_prctl, prctl_rules);
    let mut ioctl_conditions = Vec::new();
    for &request in DENIED_IOCTL_REQUESTS {
        ioctl_conditions.push(
            SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, request)
                .map_err(|_| KernelError::Rejected("seccomp ioctl condition"))?,
        );
    }
    allowed.insert(
        libc::SYS_ioctl,
        vec![SeccompRule::new(ioctl_conditions)
            .map_err(|_| KernelError::Rejected("seccomp ioctl rule"))?],
    );
    install(
        SeccompFilter::new(
            allowed,
            SeccompAction::Errno(libc::ENOSYS as u32),
            SeccompAction::Allow,
            target_arch,
        )
        .map_err(|_| KernelError::Rejected("seccomp allowlist filter"))?,
        "seccomp TSYNC failed",
    )?;

    Ok(true)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// Runs `child` in a fresh copy of the test binary (the cage is
    /// irreversible, so it must never be engaged in the test runner itself).
    fn in_child(name: &str, child: fn()) {
        if std::env::var("PHANTOM_CAGE_CHILD").as_deref() == Ok(name) {
            child();
            return;
        }
        let exe = std::env::current_exe().expect("current test binary");
        let module = module_path!();
        let module = module.strip_prefix("phantom_mem::").unwrap_or(module);
        let status = std::process::Command::new(exe)
            .arg("--exact")
            .arg(format!("{module}::{name}"))
            .arg("--nocapture")
            .env("PHANTOM_CAGE_CHILD", name)
            .status()
            .expect("spawn cage child");
        assert!(status.success(), "cage child {name} failed: {status}");
    }

    fn last_errno() -> Option<i32> {
        std::io::Error::last_os_error().raw_os_error()
    }

    #[test]
    fn allowlists_have_no_duplicates_and_do_not_overlap_the_denylist() {
        let allowed: Vec<i64> = ALLOWED_SYSCALL_NUMBERS
            .iter()
            .chain(ALLOWED_ARCH_SYSCALL_NUMBERS)
            .copied()
            .collect();
        let mut unique = allowed.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), allowed.len(), "duplicate allowlist entry");
        for denied in DENIED_SYSCALL_NUMBERS
            .iter()
            .chain(DENIED_ARCH_SYSCALL_NUMBERS)
        {
            assert!(
                !allowed.contains(denied),
                "syscall {denied} is both allowed and denied"
            );
        }
    }

    #[test]
    fn zero_disk_cage_blocks_file_creation_and_exec() {
        let leak = std::path::Path::new("/tmp/phantom_leak_test");
        if std::env::var_os("PHANTOM_CAGE_CHILD").is_none() {
            let _ = std::fs::remove_file(leak);
        }
        in_child("zero_disk_cage_blocks_file_creation_and_exec", || {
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
            // SAFETY: the argument buffer is valid for the supplied size;
            // Seccomp rejects the syscall before the kernel reads it.
            let clone3 = unsafe {
                libc::syscall(
                    libc::SYS_clone3,
                    &args,
                    std::mem::size_of::<libc::clone_args>(),
                )
            };
            assert_eq!(clone3, -1, "Seccomp allowed clone3 under the cage");
            assert_eq!(
                last_errno(),
                Some(libc::ENOSYS),
                "clone3 must return ENOSYS so thread creation falls back to clone"
            );
            // SAFETY: plain syscall with a flags argument; Seccomp rejects it.
            let uffd = unsafe { libc::syscall(libc::SYS_userfaultfd, 0) };
            assert_eq!(uffd, -1, "Seccomp allowed userfaultfd under the cage");
            assert_eq!(last_errno(), Some(libc::EPERM), "denylist must say EPERM");
            assert_eq!(std::thread::spawn(|| 7).join().expect("thread join"), 7);
        });
        if std::env::var_os("PHANTOM_CAGE_CHILD").is_none() {
            assert!(!leak.exists(), "cage child created a file on disk");
        }
    }

    #[test]
    fn seccomp_allowlist_refuses_unlisted_calls_and_dangerous_arguments() {
        in_child(
            "seccomp_allowlist_refuses_unlisted_calls_and_dangerous_arguments",
            || {
                engage_zero_disk_cage().expect("kernel cage must engage");

                // An ordinary, harmless call that is simply not on the list.
                // SAFETY: syncfs on stdin's descriptor; refused before use.
                let syncfs = unsafe { libc::syscall(libc::SYS_syncfs, 0) };
                assert_eq!(syncfs, -1, "unlisted syscall was allowed");
                assert_eq!(last_errno(), Some(libc::ENOSYS));

                // prctl: thread naming works, re-enabling core dumps does not.
                let name = std::ffi::CString::new("cage-test").expect("name");
                // SAFETY: PR_SET_NAME reads a NUL-terminated string.
                let set_name = unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) };
                assert_eq!(set_name, 0, "PR_SET_NAME must stay allowed");
                // SAFETY: PR_SET_DUMPABLE takes an integer; refused by seccomp.
                let dumpable = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1) };
                assert_eq!(dumpable, -1, "PR_SET_DUMPABLE was allowed");
                assert_eq!(last_errno(), Some(libc::ENOSYS));

                // ioctl: TIOCSTI (terminal input injection) is refused.
                let byte = b'x';
                // SAFETY: TIOCSTI reads one byte; refused by seccomp.
                let sti = unsafe { libc::ioctl(0, libc::TIOCSTI, &byte) };
                assert_eq!(sti, -1, "TIOCSTI was allowed");
                assert_eq!(last_errno(), Some(libc::ENOSYS));

                // The runtime's normal work still functions.
                let (tx, rx) = std::sync::mpsc::channel();
                std::thread::spawn(move || tx.send(42).expect("send"));
                assert_eq!(rx.recv().expect("recv"), 42);
                let mut random = [0u8; 16];
                rand::RngExt::fill(&mut rand::rng(), &mut random);
            },
        );
    }

    #[test]
    fn network_policy_limits_tcp_ports() {
        if landlock_abi() < 4 {
            eprintln!("skipping: Landlock network rules need Linux 6.7");
            return;
        }
        in_child("network_policy_limits_tcp_ports", || {
            use std::net::{TcpListener, TcpStream};

            // Two listeners opened *before* the cage: one allowed, one not.
            let allowed = TcpListener::bind("127.0.0.1:0").expect("bind allowed");
            let forbidden = TcpListener::bind("127.0.0.1:0").expect("bind forbidden");
            let allowed_port = allowed.local_addr().expect("addr").port();
            let forbidden_port = forbidden.local_addr().expect("addr").port();

            let report = engage_cage(&CageConfig {
                network: NetPolicy::connect_only(allowed_port),
                ..CageConfig::zero_disk()
            })
            .expect("cage");
            assert!(report.network_restricted, "network rules not enforced");

            TcpStream::connect(("127.0.0.1", allowed_port)).expect("allowed connect");
            let refused = TcpStream::connect(("127.0.0.1", forbidden_port))
                .expect_err("connect to a forbidden port succeeded");
            assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
            let bind = TcpListener::bind("127.0.0.1:0").expect_err("bind succeeded");
            assert_eq!(bind.kind(), std::io::ErrorKind::PermissionDenied);
        });
    }
}
