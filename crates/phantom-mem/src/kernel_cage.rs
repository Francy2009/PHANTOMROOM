//! Kernel cage: what the process may still ask of the system, for good.
//!
//! The cage must be engaged **early**, before the async runtime spawns its
//! worker threads, so that every subsequently created thread inherits the
//! Landlock domain and the Seccomp filters. Whoever took control of the
//! program from outside would find that it
//!
//! * reads and writes only the files that [`CageRules`] names, and starts no
//!   other program (Landlock);
//! * talks to nobody but TCP servers: no local sockets, through which the
//!   session bus, the SSH agent or Docker would act in its place, no UDP and
//!   nothing that waits for connections (Seccomp);
//! * cannot type into the terminal it leaves to the shell, signal other
//!   programs, let them read its memory again, turn data into code, or reach the parts of the kernel that the
//!   application never uses (Seccomp).
//!
//! Both layers are **fail-closed**: a partial Landlock enforcement or a
//! Seccomp filter that could not be installed on every thread is an error, not
//! a warning. The one exception is [`CageRules::ports`], which needs a more
//! recent kernel than the rest: [`CageReport::ports_limited`] tells.
//!
//! The Seccomp filter is a denylist rather than a full allowlist because Arti
//! and the async runtime use a large, version-dependent syscall surface. Where
//! the application needs few cases of a system call (`ioctl`, `fcntl`,
//! `socket`), only those are allowed. System calls newer than the ones it needs
//! do not exist for it: a new version of Linux does not open new ways out.

use std::path::{Path, PathBuf};

use crate::hardening::{KernelError, KernelResult};

/// System calls that always fail with `EPERM`.
#[cfg(target_os = "linux")]
pub const DENIED_SYSCALL_NUMBERS: &[i64] = &[
    // Other programs: starting them, looking into them, stopping them.
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_fork,
    libc::SYS_vfork,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_process_madvise,
    libc::SYS_pidfd_open,
    libc::SYS_pidfd_getfd,
    libc::SYS_pidfd_send_signal,
    libc::SYS_kcmp,
    libc::SYS_tkill,
    libc::SYS_rt_sigqueueinfo,
    libc::SYS_rt_tgsigqueueinfo,
    libc::SYS_setpriority,
    libc::SYS_ioprio_set,
    libc::SYS_sched_setparam,
    libc::SYS_sched_setscheduler,
    libc::SYS_sched_setattr,
    libc::SYS_sched_setaffinity,
    libc::SYS_migrate_pages,
    libc::SYS_move_pages,
    // Waiting for connections. Outgoing ones choose their address by themselves.
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept,
    libc::SYS_accept4,
    // Memory and queues shared with other programs.
    libc::SYS_shmget,
    libc::SYS_shmat,
    libc::SYS_shmctl,
    libc::SYS_semget,
    libc::SYS_semop,
    libc::SYS_semtimedop,
    libc::SYS_semctl,
    libc::SYS_msgget,
    libc::SYS_msgsnd,
    libc::SYS_msgrcv,
    libc::SYS_msgctl,
    libc::SYS_mq_open,
    libc::SYS_mq_unlink,
    // Owners, permissions, times and attributes of files: Landlock does not
    // look at them.
    libc::SYS_chmod,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_chown,
    libc::SYS_fchown,
    libc::SYS_lchown,
    libc::SYS_fchownat,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_futimesat,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_fsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    libc::SYS_fremovexattr,
    // Namespaces and mounts.
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    // Files opened behind the back of Landlock, and watching what others do
    // with theirs.
    libc::SYS_open_by_handle_at,
    libc::SYS_name_to_handle_at,
    libc::SYS_fanotify_init,
    libc::SYS_inotify_init,
    libc::SYS_inotify_init1,
    libc::SYS_inotify_add_watch,
    // Asynchronous I/O that can bypass the intended syscall surface.
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    // Kernel programs, keys and counters; page faults handled by the process.
    libc::SYS_bpf,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    // Ways to run old binaries, one of which makes all readable memory
    // executable.
    libc::SYS_personality,
    libc::SYS_modify_ldt,
    libc::SYS_uselib,
    // Administration of the machine.
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_iopl,
    libc::SYS_ioperm,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_acct,
    libc::SYS_quotactl,
    libc::SYS_quotactl_fd,
    libc::SYS_syslog,
    libc::SYS_vhangup,
    libc::SYS_sethostname,
    libc::SYS_setdomainname,
    libc::SYS_settimeofday,
    libc::SYS_clock_settime,
    libc::SYS_clock_adjtime,
    libc::SYS_adjtimex,
];

/// The newest system call that the application needs. Those after it, such as
/// `fchmodat2` or `fchroot`, do not exist inside the cage.
#[cfg(target_os = "linux")]
const NEWEST_SYSCALL: i64 = libc::SYS_memfd_secret;

/// The only requests `ioctl` takes: state and size of the terminal, bytes
/// waiting to be read, blocking and inheritance of a descriptor.
///
/// Out of all the others, `TIOCSTI` and `TIOCLINUX` type into the terminal:
/// the shell would execute the text as soon as the application closes.
#[cfg(target_os = "linux")]
pub const ALLOWED_IOCTLS: &[u64] = &[
    libc::TCGETS,
    libc::TCSETS,
    libc::TCSETSW,
    libc::TCSETSF,
    libc::TCGETS2,
    libc::TCSETS2,
    libc::TCSETSW2,
    libc::TCSETSF2,
    libc::TIOCGWINSZ,
    libc::FIONREAD,
    libc::FIONBIO,
    libc::FIOCLEX,
    libc::FIONCLEX,
];

/// The only commands `fcntl` takes: copies and flags of a descriptor, and the
/// locks that SQLite puts on its own files.
///
/// Out of all the others, `F_SETOWN` has the kernel send a signal, chosen with
/// `F_SETSIG`, to any program of the same user, and `F_SETLEASE` holds up
/// whoever opens a file.
#[cfg(target_os = "linux")]
pub const ALLOWED_FCNTLS: &[u64] = &[
    libc::F_DUPFD as u64,
    libc::F_DUPFD_CLOEXEC as u64,
    libc::F_GETFD as u64,
    libc::F_SETFD as u64,
    libc::F_GETFL as u64,
    libc::F_SETFL as u64,
    libc::F_GETLK as u64,
    libc::F_SETLK as u64,
    libc::F_SETLKW as u64,
];

/// What stays possible inside the cage.
#[derive(Debug, Clone, Default)]
pub struct CageRules {
    /// Files that can be read, and directories with everything in them. What
    /// does not exist is skipped. Listing directories is always possible.
    pub read: Vec<PathBuf>,
    /// Directory in RAM, for the state of Arti, where files can also be
    /// written. It must exist, and can still be removed.
    pub scratch: Option<PathBuf>,
    /// TCP ports that can be connected to; `None` for any.
    pub ports: Option<Vec<u16>>,
    /// Processes that can be stopped, besides this one: those it started.
    pub children: Vec<u32>,
}

/// Outcome of [`engage_kernel_cage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CageReport {
    /// Landlock is fully enforcing the rules on files.
    pub landlock_enforced: bool,
    /// The Seccomp-BPF filters are installed on the calling thread.
    pub seccomp_installed: bool,
    /// The Seccomp filters were installed on every thread (TSYNC succeeded).
    pub process_wide_seccomp: bool,
    /// Only [`CageRules::ports`] can be reached. `false` when they were not
    /// given or the kernel is older than Linux 6.7.
    pub ports_limited: bool,
}

impl CageReport {
    /// Returns `true` only when both layers are fully enforced on every thread.
    #[must_use]
    pub const fn fully_enforced(&self) -> bool {
        self.landlock_enforced && self.seccomp_installed && self.process_wide_seccomp
    }
}

/// Engages the irreversible kernel cage.
///
/// The function is idempotent: after the first successful call the cached
/// report is returned and the rules are ignored.
pub fn engage_kernel_cage(rules: &CageRules) -> KernelResult<CageReport> {
    #[cfg(target_os = "linux")]
    {
        use std::sync::OnceLock;

        static CAGE: OnceLock<CageReport> = OnceLock::new();
        if let Some(report) = CAGE.get() {
            return Ok(*report);
        }

        let landlock_enforced = landlock_files(rules)?;
        let ports_limited = match &rules.ports {
            Some(ports) => landlock_ports(ports)?,
            None => false,
        };
        apply_seccomp(rules)?;
        let report = CageReport {
            landlock_enforced,
            seccomp_installed: true,
            process_wide_seccomp: true,
            ports_limited,
        };
        let _ = CAGE.set(report);
        Ok(report)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = rules;
        Err(KernelError::Unavailable("serve Linux"))
    }
}

#[cfg(target_os = "linux")]
fn landlock_files(rules: &CageRules) -> KernelResult<bool> {
    use landlock::{
        AccessFs, BitFlags, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreated,
        RulesetCreatedAttr, RulesetStatus, ABI,
    };

    fn allow(
        ruleset: RulesetCreated,
        fd: PathFd,
        access: impl Into<BitFlags<AccessFs>>,
    ) -> KernelResult<RulesetCreated> {
        ruleset
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|_| KernelError::Rejected("landlock allow rule"))
    }

    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_write(ABI::V4) | AccessFs::ReadFile | AccessFs::Execute)
        .map_err(|_| KernelError::Rejected("landlock handle_access"))?
        .create()
        .map_err(|_| KernelError::Rejected("landlock create"))?;

    for path in &rules.read {
        if let Ok(fd) = PathFd::new(path) {
            ruleset = allow(ruleset, fd, AccessFs::ReadFile)?;
        }
    }
    if let Some(scratch) = &rules.scratch {
        let open = |path: &Path| {
            PathFd::new(path).map_err(|_| KernelError::Rejected("landlock scratch path"))
        };
        let parent = scratch
            .parent()
            .ok_or(KernelError::Rejected("landlock scratch path"))?;
        // Files and directories only: no devices, sockets, pipes or links.
        let access = AccessFs::ReadFile
            | AccessFs::WriteFile
            | AccessFs::Truncate
            | AccessFs::MakeReg
            | AccessFs::MakeDir
            | AccessFs::RemoveFile
            | AccessFs::RemoveDir
            | AccessFs::Refer;
        ruleset = allow(ruleset, open(scratch)?, access)?;
        // To remove the directory itself; the kernel removes only empty ones.
        ruleset = allow(ruleset, open(parent)?, AccessFs::RemoveDir)?;
    }

    let status = ruleset
        .restrict_self()
        .map_err(|_| KernelError::Rejected("landlock restrict_self"))?;

    match status.ruleset {
        RulesetStatus::FullyEnforced => Ok(true),
        // A partial cage is refused as well.
        RulesetStatus::PartiallyEnforced | RulesetStatus::NotEnforced => Err(
            KernelError::Unavailable("serve Linux 6.2 o più recente, con Landlock attivo"),
        ),
    }
}

/// Limits outgoing connections to `ports`. `false` if the kernel cannot.
#[cfg(target_os = "linux")]
fn landlock_ports(ports: &[u16]) -> KernelResult<bool> {
    use landlock::{
        Access, AccessNet, NetPort, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, ABI,
    };

    let rejected = |_| KernelError::Rejected("landlock ports");
    let mut ruleset = Ruleset::default()
        .handle_access(AccessNet::from_all(ABI::V4))
        .map_err(rejected)?
        .create()
        .map_err(rejected)?;
    for port in ports {
        ruleset = ruleset
            .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
            .map_err(rejected)?;
    }
    let status = ruleset.restrict_self().map_err(rejected)?;
    Ok(status.ruleset == RulesetStatus::FullyEnforced)
}

#[cfg(target_os = "linux")]
fn apply_seccomp(rules: &CageRules) -> KernelResult<()> {
    use std::collections::BTreeMap;

    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch};

    let target_arch: TargetArch = std::env::consts::ARCH
        .try_into()
        .map_err(|_| KernelError::Unavailable("processore non previsto"))?;
    // Fail-closed: a filter installed only on the calling thread would leave
    // the threads of the async runtime unconfined.
    let install = |rules: BTreeMap<i64, Vec<SeccompRule>>, errno: i32| {
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(errno as u32),
            target_arch,
        )
        .map_err(|_| KernelError::Rejected("seccomp filter"))?;
        let program: BpfProgram = filter
            .try_into()
            .map_err(|_| KernelError::Rejected("seccomp compile"))?;
        seccompiler::apply_filter_all_threads(&program)
            .map_err(|_| KernelError::Rejected("seccomp TSYNC failed"))
    };

    // Seccomp cannot inspect flags behind the `clone3` argument pointer.
    // Returning ENOSYS makes glibc retry thread creation through `clone`, whose
    // CLONE_THREAD flag is inspected below. Install this filter first so any
    // thread created during setup is already unable to use clone3; TSYNC then
    // adds the others to every thread.
    install(
        BTreeMap::from([(libc::SYS_clone3, Vec::new())]),
        libc::ENOSYS,
    )?;
    seccompiler::apply_filter_all_threads(&NOTHING_NEWER)
        .map_err(|_| KernelError::Rejected("seccomp TSYNC failed"))?;

    // Changing the times of an open file succeeds and does nothing. Arti marks
    // its directories as in use this way, and gives up at an error; Seccomp
    // cannot tell them from the files of the person, whose times are not to be
    // touched. Those directories do not live long enough to need the mark.
    install(BTreeMap::from([times_of_an_open_file()?]), 0)?;

    let mut denied: BTreeMap<i64, Vec<SeccompRule>> = DENIED_SYSCALL_NUMBERS
        .iter()
        .map(|&syscall| (syscall, Vec::new()))
        .collect();
    denied.extend(argument_rules(&rules.children)?);
    install(denied, libc::EPERM)
}

/// Answers like an older kernel, which the libraries know how to do without, to
/// every system call after [`NEWEST_SYSCALL`]. That includes the ones of the x32
/// ABI, which some kernels accept from any 64-bit program: they have other
/// numbers, all of them greater, and would pass every other rule.
#[cfg(target_os = "linux")]
const NOTHING_NEWER: [seccompiler::sock_filter; 4] = {
    const fn instruction(code: u32, jt: u8, k: u32) -> seccompiler::sock_filter {
        seccompiler::sock_filter {
            code: code as u16,
            jt,
            jf: 0,
            k,
        }
    }
    [
        // The number of the system call is the first field of `seccomp_data`.
        instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, 0, 0),
        instruction(
            libc::BPF_JMP | libc::BPF_JGT | libc::BPF_K,
            1,
            NEWEST_SYSCALL as u32,
        ),
        instruction(libc::BPF_RET | libc::BPF_K, 0, libc::SECCOMP_RET_ALLOW),
        instruction(
            libc::BPF_RET | libc::BPF_K,
            0,
            libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
        ),
    ]
};

/// `utimensat` without a path: see [`apply_seccomp`].
#[cfg(target_os = "linux")]
fn times_of_an_open_file() -> KernelResult<(i64, Vec<seccompiler::SeccompRule>)> {
    use seccompiler::{SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompRule};

    let without_path = SeccompCondition::new(1, SeccompCmpArgLen::Qword, SeccompCmpOp::Eq, 0)
        .map_err(|_| KernelError::Rejected("seccomp condition"))?;
    let rule =
        SeccompRule::new(vec![without_path]).map_err(|_| KernelError::Rejected("seccomp rule"))?;
    Ok((libc::SYS_utimensat, vec![rule]))
}

/// System calls denied only with some arguments.
#[cfg(target_os = "linux")]
fn argument_rules(children: &[u32]) -> KernelResult<Vec<(i64, Vec<seccompiler::SeccompRule>)>> {
    use seccompiler::{SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompRule};

    // The kernel reads these arguments as 32-bit numbers and ignores the rest,
    // which must not be a way around the rules.
    let is = |argument: u8, operator: SeccompCmpOp, value: u64| {
        SeccompCondition::new(argument, SeccompCmpArgLen::Dword, operator, value)
            .map_err(|_| KernelError::Rejected("seccomp condition"))
    };
    let all = |conditions: Vec<SeccompCondition>| {
        SeccompRule::new(conditions).map_err(|_| KernelError::Rejected("seccomp rule"))
    };
    let none_of = |argument: u8, values: &[u64]| {
        all(values
            .iter()
            .map(|value| is(argument, SeccompCmpOp::Ne, *value))
            .collect::<KernelResult<_>>()?)
    };
    let has = |argument: u8, flag: i32| {
        let flag = flag as u32 as u64;
        all(vec![is(argument, SeccompCmpOp::MaskedEq(flag), flag)?])
    };
    let lacks = |argument: u8, flag: i32| {
        let flag = flag as u32 as u64;
        all(vec![is(argument, SeccompCmpOp::MaskedEq(flag), 0)?])
    };
    // SOCK_STREAM is 1 in the four bits of the type; the others are options.
    let not_a_stream = || -> KernelResult<Vec<SeccompRule>> {
        Ok(vec![lacks(1, 1)?, has(1, 2)?, has(1, 4)?, has(1, 8)?])
    };

    // Those of an open file have a rule of their own.
    let of_a_named_file = SeccompCondition::new(1, SeccompCmpArgLen::Qword, SeccompCmpOp::Ne, 0)
        .map_err(|_| KernelError::Rejected("seccomp condition"))?;

    let myself = u64::from(std::process::id());
    let mut stoppable = vec![myself];
    stoppable.extend(children.iter().map(|pid| u64::from(*pid)));

    // TCP, and neither its variants nor what Landlock would not see.
    let mut socket = not_a_stream()?;
    socket.push(none_of(0, &[libc::AF_INET as u64, libc::AF_INET6 as u64])?);
    socket.push(none_of(2, &[0, libc::IPPROTO_TCP as u64])?);
    // Two ends of the same process, which the async runtime uses for signals.
    // A stream is born connected; any other kind could be pointed elsewhere.
    let mut socketpair = not_a_stream()?;
    socketpair.push(none_of(0, &[libc::AF_UNIX as u64])?);

    let open_to_others = all(vec![
        is(0, SeccompCmpOp::Eq, libc::PR_SET_DUMPABLE as u64)?,
        is(1, SeccompCmpOp::Ne, 0)?,
    ])?;

    Ok(vec![
        // A thread, never a process.
        (libc::SYS_clone, vec![lacks(0, libc::CLONE_THREAD)?]),
        (libc::SYS_ioctl, vec![none_of(1, ALLOWED_IOCTLS)?]),
        (libc::SYS_fcntl, vec![none_of(1, ALLOWED_FCNTLS)?]),
        (libc::SYS_socket, socket),
        (libc::SYS_socketpair, socketpair),
        // Sending while connecting: Landlock looks only at `connect`.
        (libc::SYS_sendto, vec![has(3, libc::MSG_FASTOPEN)?]),
        (libc::SYS_sendmsg, vec![has(2, libc::MSG_FASTOPEN)?]),
        (libc::SYS_sendmmsg, vec![has(3, libc::MSG_FASTOPEN)?]),
        // Memory never becomes code.
        (libc::SYS_mmap, vec![has(2, libc::PROT_EXEC)?]),
        (libc::SYS_mprotect, vec![has(2, libc::PROT_EXEC)?]),
        (libc::SYS_pkey_mprotect, vec![has(2, libc::PROT_EXEC)?]),
        (libc::SYS_utimensat, vec![all(vec![of_a_named_file])?]),
        // Closed to the other programs of the user at the start, for good.
        (libc::SYS_prctl, vec![open_to_others]),
        (libc::SYS_kill, vec![none_of(0, &stoppable)?]),
        (libc::SYS_tgkill, vec![none_of(0, &[myself])?]),
        (libc::SYS_prlimit64, vec![none_of(0, &[0, myself])?]),
    ])
}

#[cfg(all(test, target_os = "linux"))]
#[path = "kernel_cage_tests.rs"]
mod tests;
