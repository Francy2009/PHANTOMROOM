//! Detects what could be watching or recording this terminal.
//!
//! End-to-end encryption ends at the screen and the keyboard: anything that
//! records the terminal, traces the process or reads the display sees the
//! plaintext. This module looks for the common, *detectable* cases and
//! reports them so the person can decide before saying anything sensitive:
//!
//! * a debugger or tracer attached to the process (`TracerPid`);
//! * a library injected with `LD_PRELOAD` (a classic keylogger vector);
//! * a terminal recorder or sharing tool among the parent processes
//!   (`script`, `asciinema`, `ttyrec`, `tlog`, `tmate`, `ttyd`, …);
//! * terminal multiplexers (`tmux`, `screen`, `zellij`), whose server keeps
//!   the screen and can be attached from elsewhere;
//! * a remote login (SSH): the screen travels over the network;
//! * an X11 session, where any graphical program can read every key press
//!   and capture any window;
//! * screen recorders and remote-desktop servers running on the machine;
//! * a swap area on the disk, where the system may copy what is in RAM
//!   ([`phantom_mem::may_reach_disk`]).
//!
//! It cannot see an attacker with root privileges, a hardware keylogger, a
//! camera or a compromised kernel: an empty report is "nothing detected",
//! never "nothing there". Only `/proc` and the environment are read; nothing
//! is written.

use std::collections::BTreeSet;

/// What it means that the system has a swap area on the disk.
pub const MAY_REACH_DISK: &str = if cfg!(target_os = "linux") {
    "Il sistema può copiare la RAM sul disco (swap o ibernazione): messaggi e chiavi potrebbero \
     restarci. Per evitarlo: sudo swapoff -a"
} else {
    "Il sistema può copiare la RAM sul disco (swap o ibernazione): messaggi e chiavi potrebbero \
     restarci."
};

/// Key of the finding that says so.
pub const DISK_KEY: &str = "disk:swap";

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Exposure worth knowing about (multiplexer, SSH, X11, sharing tools).
    Warning,
    /// Something is very likely capturing what is typed or shown.
    Danger,
}

/// One detected observer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Stable identifier (used to notice *new* findings between scans).
    pub key: String,
    /// Severity.
    pub severity: Severity,
    /// Short Italian explanation for the person.
    pub message: String,
}

/// Raw facts a scan is computed from (pure input, so it is unit-tested).
#[derive(Debug, Clone, Default)]
pub struct Probe {
    /// Relevant environment variables (`name`, `value`).
    pub env: Vec<(String, String)>,
    /// `comm` of every ancestor process, nearest first.
    pub ancestors: Vec<String>,
    /// `comm` of every process visible in `/proc`.
    pub processes: Vec<String>,
    /// `(pid, comm)` of the process tracing this one, if any.
    pub tracer: Option<(u32, String)>,
    /// What is in RAM may end up on the disk.
    pub may_reach_disk: bool,
}

/// Environment variables read by [`Probe::current`].
pub const ENV_VARS: [&str; 13] = [
    "TMUX",
    "STY",
    "ZELLIJ",
    "TERM",
    "ASCIINEMA_REC",
    "SSH_CONNECTION",
    "SSH_CLIENT",
    "SSH_TTY",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_SESSION_TYPE",
    "LD_PRELOAD",
    "LD_AUDIT",
];

/// Parent processes that record or share the terminal.
pub const TERMINAL_RECORDERS: [&str; 12] = [
    "script",
    "scriptlive",
    "asciinema",
    "ttyrec",
    "termrec",
    "tlog-rec",
    "tlog-rec-session",
    "sudosh",
    "tmate",
    "ttyd",
    "gotty",
    "upterm",
];

/// Programs that record the screen.
pub const SCREEN_RECORDERS: [&str; 13] = [
    "obs",
    "simplescreenrecorder",
    "kazam",
    "vokoscreen",
    "vokoscreenNG",
    "peek",
    "gpu-screen-recorder",
    "wf-recorder",
    "wl-screenrec",
    "recordmydesktop",
    "kooha",
    "byzanz-record",
    "ffmpeg",
];

/// Remote-desktop and screen-sharing servers.
pub const SCREEN_SHARING: [&str; 9] = [
    "x11vnc",
    "Xvnc",
    "x0vncserver",
    "wayvnc",
    "krfb",
    "teamviewerd",
    "anydesk",
    "rustdesk",
    "xrdp",
];

/// Linux truncates `comm` to 15 bytes; compare names the same way.
const COMM_LEN: usize = 15;

fn comm_matches(comm: &str, name: &str) -> bool {
    let truncated = name.get(..COMM_LEN.min(name.len())).unwrap_or(name);
    comm == truncated
}

impl Probe {
    fn var(&self, name: &str) -> Option<&str> {
        self.env
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .filter(|value| !value.is_empty())
    }

    /// Reads the real environment and `/proc`.
    #[must_use]
    pub fn current() -> Self {
        let env = ENV_VARS
            .iter()
            .filter_map(|name| {
                // Also when it is not text: what matters is that it is there.
                std::env::var_os(name)
                    .map(|value| ((*name).to_owned(), value.to_string_lossy().into_owned()))
            })
            .collect();
        Self {
            env,
            ancestors: proc_fs::ancestors(),
            processes: proc_fs::all_comms(),
            tracer: proc_fs::tracer(),
            may_reach_disk: phantom_mem::may_reach_disk(),
        }
    }
}

/// Scans the real system.
#[must_use]
pub fn inspect() -> Vec<Finding> {
    assess(&Probe::current())
}

/// Turns raw facts into findings, most severe first.
#[must_use]
pub fn assess(probe: &Probe) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut push = |key: String, severity: Severity, message: String| {
        if !findings.iter().any(|finding: &Finding| finding.key == key) {
            findings.push(Finding {
                key,
                severity,
                message,
            });
        }
    };

    if let Some((pid, comm)) = &probe.tracer {
        push(
            format!("tracer:{pid}"),
            Severity::Danger,
            format!(
                "PHANTOMROOM è tracciato da «{comm}» (pid {pid}): può leggere tutto ciò che scrivi e ricevi."
            ),
        );
    }
    for name in ["LD_PRELOAD", "LD_AUDIT"] {
        if probe.var(name).is_some() {
            push(
                format!("env:{name}"),
                Severity::Danger,
                format!(
                    "{name} è impostato: una libreria esterna viene caricata dentro PHANTOMROOM \
                     (metodo tipico dei keylogger)."
                ),
            );
        }
    }

    // Terminal recorders among the ancestors (or announced by asciinema).
    let mut recorders: BTreeSet<&str> = probe
        .ancestors
        .iter()
        .filter_map(|comm| {
            TERMINAL_RECORDERS
                .iter()
                .find(|name| comm_matches(comm, name))
                .copied()
        })
        .collect();
    if probe.var("ASCIINEMA_REC").is_some() {
        recorders.insert("asciinema");
    }
    for name in recorders {
        push(
            format!("recorder:{name}"),
            Severity::Danger,
            format!("Il terminale è dentro «{name}», che registra o condivide lo schermo."),
        );
    }

    // Multiplexers.
    let term = probe.var("TERM").unwrap_or_default();
    let in_tmux = probe.var("TMUX").is_some()
        || term.starts_with("tmux")
        || probe.ancestors.iter().any(|comm| comm.starts_with("tmux"));
    let in_screen = probe.var("STY").is_some()
        || term.starts_with("screen") && !in_tmux
        || probe
            .ancestors
            .iter()
            .any(|comm| comm.eq_ignore_ascii_case("screen"));
    let in_zellij =
        probe.var("ZELLIJ").is_some() || probe.ancestors.iter().any(|comm| comm == "zellij");
    for (active, name) in [
        (in_tmux, "tmux"),
        (in_screen, "screen"),
        (in_zellij, "zellij"),
    ] {
        if active {
            push(
                format!("multiplexer:{name}"),
                Severity::Warning,
                format!(
                    "Sei dentro {name}: il suo server conserva lo schermo e qualcuno può \
                     collegarsi alla stessa sessione."
                ),
            );
        }
    }

    // Remote login.
    let ssh = ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"]
        .iter()
        .any(|name| probe.var(name).is_some())
        || probe
            .ancestors
            .iter()
            .any(|comm| comm == "sshd" || comm.starts_with("sshd-"));
    if ssh {
        push(
            "remote:ssh".to_owned(),
            Severity::Warning,
            "Sessione SSH: lo schermo viaggia in rete fino a un altro computer, che vede tutto."
                .to_owned(),
        );
    }

    // X11.
    let session_type = probe.var("XDG_SESSION_TYPE").unwrap_or_default();
    let x11 = session_type.eq_ignore_ascii_case("x11")
        || (probe.var("DISPLAY").is_some()
            && probe.var("WAYLAND_DISPLAY").is_none()
            && !session_type.eq_ignore_ascii_case("wayland"));
    if x11 {
        push(
            "display:x11".to_owned(),
            Severity::Warning,
            "Sessione grafica X11: qualsiasi programma aperto può leggere i tasti che premi e \
             catturare lo schermo. Meglio Wayland o una console testuale (Ctrl+Alt+F3)."
                .to_owned(),
        );
    }

    // Screen recorders and remote desktops running anywhere.
    let running: BTreeSet<&str> = probe.processes.iter().map(String::as_str).collect();
    for name in SCREEN_RECORDERS {
        if running.iter().any(|comm| comm_matches(comm, name)) {
            push(
                format!("process:{name}"),
                Severity::Warning,
                format!("È in esecuzione «{name}», che può registrare lo schermo."),
            );
        }
    }
    for name in SCREEN_SHARING {
        if running.iter().any(|comm| comm_matches(comm, name)) {
            push(
                format!("process:{name}"),
                Severity::Warning,
                format!("È in esecuzione «{name}» (desktop remoto / condivisione schermo)."),
            );
        }
    }

    if probe.may_reach_disk {
        push(
            DISK_KEY.to_owned(),
            Severity::Warning,
            MAY_REACH_DISK.to_owned(),
        );
    }

    findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
    findings
}

/// Parses the parent pid out of a `/proc/<pid>/stat` line.
///
/// `comm` (field 2) may contain spaces and parentheses, so the fields are
/// taken after the *last* `)`.
#[must_use]
pub fn parse_stat_ppid(stat: &str) -> Option<u32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse().ok()
}

/// Parses `TracerPid` out of `/proc/<pid>/status`.
#[must_use]
pub fn parse_tracer_pid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .and_then(|value| value.trim().parse().ok())
        .filter(|pid| *pid != 0)
}

#[cfg(target_os = "linux")]
mod proc_fs {
    use super::{parse_stat_ppid, parse_tracer_pid};

    /// Bound on the ancestor walk (pid loops cannot happen, but be safe).
    const MAX_DEPTH: usize = 64;

    fn comm(pid: u32) -> Option<String> {
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|comm| comm.trim_end_matches('\n').to_owned())
    }

    pub(super) fn ancestors() -> Vec<String> {
        let mut out = Vec::new();
        let mut pid = std::process::id();
        for _ in 0..MAX_DEPTH {
            let Some(parent) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .as_deref()
                .and_then(parse_stat_ppid)
            else {
                break;
            };
            if parent == 0 {
                break;
            }
            if let Some(name) = comm(parent) {
                out.push(name);
            }
            if parent == 1 {
                break;
            }
            pid = parent;
        }
        out
    }

    pub(super) fn all_comms() -> Vec<String> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
            .filter_map(comm)
            .collect()
    }

    pub(super) fn tracer() -> Option<(u32, String)> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let pid = parse_tracer_pid(&status)?;
        Some((pid, comm(pid).unwrap_or_else(|| "?".to_owned())))
    }
}

#[cfg(not(target_os = "linux"))]
mod proc_fs {
    pub(super) fn ancestors() -> Vec<String> {
        Vec::new()
    }

    pub(super) fn all_comms() -> Vec<String> {
        Vec::new()
    }

    pub(super) fn tracer() -> Option<(u32, String)> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(env: &[(&str, &str)], ancestors: &[&str], processes: &[&str]) -> Probe {
        Probe {
            env: env
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
            ancestors: ancestors.iter().map(|name| (*name).to_owned()).collect(),
            processes: processes.iter().map(|name| (*name).to_owned()).collect(),
            tracer: None,
            may_reach_disk: false,
        }
    }

    fn keys(findings: &[Finding]) -> Vec<&str> {
        findings
            .iter()
            .map(|finding| finding.key.as_str())
            .collect()
    }

    #[test]
    fn a_clean_wayland_desktop_reports_nothing() {
        let findings = assess(&probe(
            &[
                ("TERM", "xterm-256color"),
                ("WAYLAND_DISPLAY", "wayland-0"),
                ("DISPLAY", ":0"),
                ("XDG_SESSION_TYPE", "wayland"),
            ],
            &["bash", "gnome-terminal-", "systemd"],
            &["bash", "systemd", "pipewire"],
        ));
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn a_text_console_reports_nothing() {
        let findings = assess(&probe(&[("TERM", "linux")], &["bash", "login"], &[]));
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn x11_is_detected_from_session_type_or_display() {
        let by_type = assess(&probe(&[("XDG_SESSION_TYPE", "x11")], &[], &[]));
        assert_eq!(keys(&by_type), ["display:x11"]);
        let by_display = assess(&probe(&[("DISPLAY", ":0")], &[], &[]));
        assert_eq!(keys(&by_display), ["display:x11"]);
        // Empty variables count as unset.
        let empty = assess(&probe(&[("DISPLAY", "")], &[], &[]));
        assert!(empty.is_empty());
    }

    #[test]
    fn recorders_and_tracers_are_dangers_listed_first() {
        let mut input = probe(
            &[
                ("TMUX", "/tmp/tmux-1000/default,1,0"),
                ("LD_PRELOAD", "/x.so"),
            ],
            &["bash", "script", "bash", "tmux: server"],
            &[],
        );
        input.tracer = Some((4242, "strace".to_owned()));
        let findings = assess(&input);
        assert_eq!(
            keys(&findings),
            [
                "tracer:4242",
                "env:LD_PRELOAD",
                "recorder:script",
                "multiplexer:tmux"
            ]
        );
        assert!(findings[..3]
            .iter()
            .all(|finding| finding.severity == Severity::Danger));
        assert_eq!(findings[3].severity, Severity::Warning);
    }

    #[test]
    fn asciinema_is_detected_from_its_variable() {
        let findings = assess(&probe(&[("ASCIINEMA_REC", "1")], &[], &[]));
        assert_eq!(keys(&findings), ["recorder:asciinema"]);
    }

    #[test]
    fn ssh_and_screen_sharing_are_warnings() {
        let findings = assess(&probe(
            &[("SSH_CONNECTION", "10.0.0.2 5000 10.0.0.1 22")],
            &["bash", "sshd-session"],
            &["x11vnc", "simplescreenrec"],
        ));
        assert_eq!(
            keys(&findings),
            [
                "remote:ssh",
                "process:simplescreenrecorder",
                "process:x11vnc"
            ]
        );
        assert!(findings
            .iter()
            .all(|finding| finding.severity == Severity::Warning));
    }

    #[test]
    fn comm_names_are_compared_truncated_and_exactly() {
        assert!(comm_matches("gpu-screen-reco", "gpu-screen-recorder"));
        assert!(comm_matches("obs", "obs"));
        assert!(!comm_matches("obsidian", "obs"));
        assert!(!comm_matches("scripts", "script"));
    }

    #[test]
    fn memory_that_may_reach_the_disk_is_reported() {
        let findings = assess(&Probe {
            may_reach_disk: true,
            ..probe(&[], &[], &[])
        });
        assert_eq!(keys(&findings), [DISK_KEY]);
        assert_eq!(findings[0].severity, Severity::Warning);
        assert_eq!(findings[0].message, MAY_REACH_DISK);
    }

    #[test]
    fn screen_term_inside_tmux_is_not_reported_as_gnu_screen() {
        let findings = assess(&probe(
            &[
                ("TMUX", "/tmp/tmux-0/default,1,0"),
                ("TERM", "screen-256color"),
            ],
            &[],
            &[],
        ));
        assert_eq!(keys(&findings), ["multiplexer:tmux"]);
    }

    #[test]
    fn proc_parsers_handle_hostile_comm_names() {
        assert_eq!(parse_stat_ppid("123 (a) b) c) S 77 1 1 0"), Some(77));
        assert_eq!(parse_stat_ppid("1 (init) S 0 1 1"), Some(0));
        assert_eq!(parse_stat_ppid("garbage"), None);
        assert_eq!(
            parse_tracer_pid("Name:\tx\nTracerPid:\t0\nUid:\t0"),
            None,
            "0 means untraced"
        );
        assert_eq!(parse_tracer_pid("TracerPid:\t812\n"), Some(812));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_real_system_can_be_scanned() {
        let probe = Probe::current();
        assert!(!probe.ancestors.is_empty(), "the test runner has a parent");
        assert!(probe.processes.len() >= 2);
        let _ = assess(&probe);
    }
}
