//! `phantomroom doctor`: what this machine can protect.
//!
//! The report is split in two steps so it can be tested without touching the
//! machine: [`gather`] collects [`Facts`] (probes, `/proc`, environment) and
//! [`evaluate`] turns them into human-readable checks. The kernel cage is
//! irreversible, so it is engaged only in short-lived forked children
//! ([`phantom_mem::probe_cage`]); `doctor` itself stays unconfined and starts
//! no thread before those probes.

use std::fmt::Write as _;
use std::io::IsTerminal;
use std::path::Path;

use phantom_mem::{
    CageConfig, CageProbe, MemorySecurityTier, NetPolicy, DEFAULT_VAULT_QUOTA_BYTES,
};
use phantom_tripwire::{NusbDeviceSource, UsbDeviceSource};

/// Outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Protection available.
    Ok,
    /// Works, but weaker than it could be.
    Warn,
    /// Missing: some or all modes will refuse to start.
    Fail,
    /// Context, no judgement.
    Info,
}

impl Status {
    const fn label(self) -> &'static str {
        match self {
            Self::Ok => "[ ok ]",
            Self::Warn => "[warn]",
            Self::Fail => "[FAIL]",
            Self::Info => "[info]",
        }
    }
}

/// One line of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Outcome.
    pub status: Status,
    /// Short name of what was checked.
    pub name: &'static str,
    /// Plain-language explanation.
    pub detail: String,
}

/// The whole report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Titled groups of checks.
    pub sections: Vec<(&'static str, Vec<Check>)>,
    /// Local TCP host/join and decoy rooms would start.
    pub local_ready: bool,
    /// Tor rooms would start.
    pub tor_ready: bool,
}

impl Report {
    /// Process exit code: 0 when at least the local modes can run.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        if self.local_ready {
            0
        } else {
            1
        }
    }
}

/// Everything `doctor` looks at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// `uname -r`.
    pub kernel: Option<String>,
    /// Landlock ABI version (0 = unavailable).
    pub landlock_abi: u32,
    /// Cage as a local/decoy session would engage it.
    pub local_cage: Option<CageProbe>,
    /// Cage as a Tor session would engage it (`/dev/shm` writable).
    pub tor_cage: Option<CageProbe>,
    /// Early hardening (non-dumpable, no core files) applied.
    pub hardening: bool,
    /// Tier the RAM vault would get.
    pub memory_tier: MemorySecurityTier,
    /// `memfd_secret` is offered by the kernel.
    pub memfd_secret: bool,
    /// Active swap devices, if `/proc/swaps` is readable.
    pub swap_devices: Option<usize>,
    /// `/dev/shm` exists and is a directory.
    pub shm_present: bool,
    /// `/dev/shm` is tmpfs/ramfs.
    pub shm_ram_backed: Option<bool>,
    /// `kernel.yama.ptrace_scope`, if Yama is present.
    pub ptrace_scope: Option<u8>,
    /// Number of USB devices in a fresh baseline, or the enumeration error.
    pub usb: Result<usize, String>,
    /// Standard input is a terminal (hidden input works).
    pub stdin_terminal: bool,
    /// Name of a terminal multiplexer detected from the environment.
    pub multiplexer: Option<&'static str>,
    /// Running inside an SSH session.
    pub ssh: bool,
}

/// Collects the facts. Cage probes run first, while the process is still
/// single-threaded.
#[must_use]
pub fn gather() -> Facts {
    let shm = Path::new("/dev/shm");
    let local_cage = phantom_mem::probe_cage(&CageConfig {
        network: NetPolicy::no_tcp(),
        ..CageConfig::zero_disk()
    });
    let shm_only = [shm];
    let tor_cage = if shm.is_dir() {
        phantom_mem::probe_cage(&CageConfig {
            allow_write: &shm_only,
            network: NetPolicy::outgoing_only(),
            scope_ipc: true,
        })
    } else {
        None
    };
    let hardening = phantom_mem::apply_early_hardening().is_ok();
    phantom_mem::raise_memlock_limit();
    let memory_tier = phantom_mem::probe_memory_tier(DEFAULT_VAULT_QUOTA_BYTES);

    let env = |name: &str| std::env::var_os(name).is_some();
    let multiplexer = if env("TMUX") {
        Some("tmux")
    } else if env("STY") {
        Some("GNU screen")
    } else if env("ZELLIJ") {
        Some("zellij")
    } else {
        None
    };

    Facts {
        kernel: read_trimmed("/proc/sys/kernel/osrelease"),
        landlock_abi: phantom_mem::landlock_abi(),
        local_cage,
        tor_cage,
        hardening,
        memory_tier,
        memfd_secret: phantom_mem::memfd_secret_supported(),
        swap_devices: std::fs::read_to_string("/proc/swaps").ok().map(|swaps| {
            swaps
                .lines()
                .skip(1)
                .filter(|l| !l.trim().is_empty())
                .count()
        }),
        shm_present: shm.is_dir(),
        shm_ram_backed: phantom_mem::is_ram_backed(shm),
        ptrace_scope: read_trimmed("/proc/sys/kernel/yama/ptrace_scope")
            .and_then(|value| value.parse().ok()),
        usb: NusbDeviceSource
            .snapshot()
            .map(|devices| devices.len())
            .map_err(|error| error.to_string()),
        stdin_terminal: std::io::stdin().is_terminal(),
        multiplexer,
        ssh: env("SSH_CONNECTION") || env("SSH_TTY"),
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
}

fn check(status: Status, name: &'static str, detail: impl Into<String>) -> Check {
    Check {
        status,
        name,
        detail: detail.into(),
    }
}

/// Turns facts into the report.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn evaluate(facts: &Facts) -> Report {
    let local_ok = facts.local_cage.is_some_and(|probe| probe.mandatory_ok());
    let tor_cage_ok = facts.tor_cage.is_some_and(|probe| probe.mandatory_ok());
    let tor_ready = tor_cage_ok && facts.shm_present && facts.shm_ram_backed != Some(false);

    let mut kernel = vec![check(
        Status::Info,
        "Kernel",
        facts.kernel.as_deref().map_or_else(
            || "unknown".to_owned(),
            |release| format!("Linux {release}"),
        ),
    )];
    kernel.push(match facts.local_cage {
        Some(probe) if probe.report.landlock_enforced && probe.write_denied => check(
            Status::Ok,
            "File writes",
            format!(
                "blocked everywhere by Landlock (ABI {}): nothing can reach the disk",
                facts.landlock_abi
            ),
        ),
        _ => check(
            Status::Fail,
            "File writes",
            "Landlock is missing or disabled: sessions refuse to start (needs Linux 6.2+ \
             with `landlock` in the lsm= boot list)",
        ),
    });
    kernel.push(match facts.local_cage {
        Some(probe) if probe.report.fully_enforced() && probe.exec_denied => check(
            Status::Ok,
            "Programs and exploits",
            "Seccomp refuses exec, debugging, mounts, kernel modules, io_uring…",
        ),
        _ => check(
            Status::Fail,
            "Programs and exploits",
            "Seccomp filters could not be installed: sessions refuse to start",
        ),
    });
    kernel.push(match facts.local_cage {
        Some(probe) if probe.unlisted_refused => check(
            Status::Ok,
            "System-call allowlist",
            "only the calls PHANTOMROOM needs reach the kernel; the rest get ENOSYS",
        ),
        _ => check(
            Status::Fail,
            "System-call allowlist",
            "the allowlist did not take effect",
        ),
    });
    kernel.push(
        if facts
            .local_cage
            .is_some_and(|p| p.report.network_restricted)
        {
            check(
                Status::Ok,
                "Network ports",
                "host may only listen on its port, joiner may only reach the host's port, \
                 decoy has no TCP",
            )
        } else {
            check(
                Status::Warn,
                "Network ports",
                "this kernel cannot limit TCP ports (Landlock network rules need Linux 6.7)",
            )
        },
    );
    kernel.push(if facts.local_cage.is_some_and(|p| p.report.ipc_scoped) {
        check(
            Status::Ok,
            "Other programs",
            "no signals to other processes, no abstract UNIX sockets (X11, D-Bus)",
        )
    } else {
        check(
            Status::Warn,
            "Other programs",
            "this kernel cannot scope signals and abstract sockets (needs Linux 6.12)",
        )
    });

    let mut memory = Vec::new();
    memory.push(match facts.memory_tier {
        MemorySecurityTier::SecretMemfd => check(
            Status::Ok,
            "Secret memory",
            "memfd_secret: keys and files are hidden even from the kernel's own mapping",
        ),
        MemorySecurityTier::MlockedGuarded => check(
            Status::Ok,
            "Secret memory",
            if facts.memfd_secret {
                "locked in RAM with guard pages (never swapped)".to_owned()
            } else {
                "locked in RAM with guard pages (never swapped); memfd_secret would be \
                 stronger: boot with secretmem.enable=1"
                    .to_owned()
            },
        ),
        MemorySecurityTier::GuardedHeap => check(
            Status::Warn,
            "Secret memory",
            "cannot be locked: secrets may be swapped to disk. Raise the limit with \
             `ulimit -l` or run with --require-locked-secrets to refuse",
        ),
    });
    memory.push(match facts.swap_devices {
        Some(0) => check(Status::Ok, "Swap", "no swap device is active"),
        Some(count) => check(
            Status::Warn,
            "Swap",
            format!(
                "{count} swap device(s) active: PHANTOMROOM's secrets are locked, but your \
                 terminal's memory may still reach disk (use encrypted swap or none)"
            ),
        ),
        None => check(Status::Info, "Swap", "/proc/swaps is not readable"),
    });
    memory.push(if facts.hardening {
        check(
            Status::Ok,
            "Crash dumps",
            "disabled; other programs of your user cannot attach a debugger",
        )
    } else {
        check(Status::Fail, "Crash dumps", "could not be disabled")
    });
    if let Some(scope) = facts.ptrace_scope {
        memory.push(check(
            Status::Info,
            "Debugger policy",
            format!("kernel.yama.ptrace_scope = {scope} (root can always inspect memory)"),
        ));
    }

    let tor = vec![
        if facts.shm_present && facts.shm_ram_backed == Some(true) {
            check(
                Status::Ok,
                "/dev/shm",
                "RAM-backed: Tor's working state never touches the disk",
            )
        } else if facts.shm_present {
            check(
                Status::Fail,
                "/dev/shm",
                "exists but is not tmpfs: Tor mode would store state on disk and refuses",
            )
        } else {
            check(
                Status::Fail,
                "/dev/shm",
                "missing: Tor mode refuses to start",
            )
        },
        if tor_cage_ok {
            check(
                Status::Ok,
                "Tor cage",
                "only /dev/shm writable, outgoing connections only, never listening",
            )
        } else {
            check(
                Status::Fail,
                "Tor cage",
                "could not be engaged with /dev/shm writable",
            )
        },
    ];

    let physical = vec![match &facts.usb {
        Ok(count) if *count > 0 => check(
            Status::Ok,
            "USB dead-man switch",
            format!("{count} device(s) in the baseline; plugging or unplugging wipes the room"),
        ),
        Ok(_) => check(
            Status::Warn,
            "USB dead-man switch",
            "no USB device found: sessions need --no-usb-guard (no physical tripwire)",
        ),
        Err(error) => check(
            Status::Warn,
            "USB dead-man switch",
            format!("bus not readable ({error}): sessions need --no-usb-guard"),
        ),
    }];

    let mut terminal = vec![if facts.stdin_terminal {
        check(
            Status::Ok,
            "Hidden input",
            "room codes and bundles are typed without being shown",
        )
    } else {
        check(
            Status::Warn,
            "Hidden input",
            "standard input is not a terminal: secrets would come from a pipe",
        )
    }];
    if let Some(name) = facts.multiplexer {
        terminal.push(check(
            Status::Warn,
            "Scrollback",
            format!(
                "{name} keeps its own scrollback, which /clear and the panic wipe cannot erase"
            ),
        ));
    }
    if facts.ssh {
        terminal.push(check(
            Status::Info,
            "SSH",
            "the SSH client's own scrollback is outside PHANTOMROOM's control",
        ));
    }

    Report {
        sections: vec![
            ("Kernel confinement", kernel),
            ("Memory", memory),
            ("Tor mode", tor),
            ("Physical", physical),
            ("Terminal", terminal),
        ],
        local_ready: local_ok,
        tor_ready,
    }
}

/// Renders the report for the terminal.
#[must_use]
pub fn render(report: &Report) -> String {
    let mut out = format!(
        "PHANTOMROOM {} — what this machine can protect\n",
        env!("CARGO_PKG_VERSION")
    );
    let width = report
        .sections
        .iter()
        .flat_map(|(_, checks)| checks.iter().map(|check| check.name.len()))
        .max()
        .unwrap_or(0);
    for (title, checks) in &report.sections {
        let _ = writeln!(out, "\n{title}");
        for check in checks {
            let _ = writeln!(
                out,
                "  {} {:width$}  {}",
                check.status.label(),
                check.name,
                check.detail
            );
        }
    }
    let ready = |yes: bool| if yes { "ready" } else { "NOT ready" };
    let _ = writeln!(
        out,
        "\nSummary\n  local rooms (host, join, decoy): {}\n  Tor rooms (tor-host, tor-join):  {}",
        ready(report.local_ready),
        ready(report.tor_ready)
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantom_mem::CageReport;

    fn good_probe(network: bool, scoped: bool) -> CageProbe {
        CageProbe {
            report: CageReport {
                landlock_enforced: true,
                network_restricted: network,
                ipc_scoped: scoped,
                seccomp_installed: true,
                process_wide_seccomp: true,
            },
            write_denied: true,
            exec_denied: true,
            unlisted_refused: true,
        }
    }

    fn facts() -> Facts {
        Facts {
            kernel: Some("6.18.0".to_owned()),
            landlock_abi: 7,
            local_cage: Some(good_probe(true, true)),
            tor_cage: Some(good_probe(true, true)),
            hardening: true,
            memory_tier: MemorySecurityTier::SecretMemfd,
            memfd_secret: true,
            swap_devices: Some(0),
            shm_present: true,
            shm_ram_backed: Some(true),
            ptrace_scope: Some(1),
            usb: Ok(3),
            stdin_terminal: true,
            multiplexer: None,
            ssh: false,
        }
    }

    fn statuses(report: &Report) -> Vec<(&'static str, Status)> {
        report
            .sections
            .iter()
            .flat_map(|(_, checks)| checks.iter().map(|check| (check.name, check.status)))
            .collect()
    }

    #[test]
    fn a_modern_machine_is_ready_for_every_mode() {
        let report = evaluate(&facts());
        assert!(report.local_ready && report.tor_ready);
        assert_eq!(report.exit_code(), 0);
        assert!(statuses(&report)
            .iter()
            .all(|(_, status)| matches!(status, Status::Ok | Status::Info)));
        let text = render(&report);
        assert!(text.contains("local rooms (host, join, decoy): ready"));
    }

    #[test]
    fn an_older_kernel_warns_about_network_and_scoping_but_still_runs() {
        let mut facts = facts();
        facts.landlock_abi = 3;
        facts.local_cage = Some(good_probe(false, false));
        let report = evaluate(&facts);
        assert!(report.local_ready);
        let statuses = statuses(&report);
        assert!(statuses.contains(&("Network ports", Status::Warn)));
        assert!(statuses.contains(&("Other programs", Status::Warn)));
    }

    #[test]
    fn a_missing_cage_is_not_ready_and_fails_the_exit_code() {
        let mut facts = facts();
        facts.local_cage = None;
        facts.tor_cage = None;
        facts.shm_ram_backed = Some(false);
        facts.usb = Err("permission denied".to_owned());
        facts.multiplexer = Some("tmux");
        facts.memory_tier = MemorySecurityTier::GuardedHeap;
        let report = evaluate(&facts);
        assert!(!report.local_ready && !report.tor_ready);
        assert_eq!(report.exit_code(), 1);
        let statuses = statuses(&report);
        assert!(statuses.contains(&("File writes", Status::Fail)));
        assert!(statuses.contains(&("/dev/shm", Status::Fail)));
        assert!(statuses.contains(&("USB dead-man switch", Status::Warn)));
        assert!(statuses.contains(&("Scrollback", Status::Warn)));
        assert!(statuses.contains(&("Secret memory", Status::Warn)));
    }
}
