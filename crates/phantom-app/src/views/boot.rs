//! Boot view: transport bootstrap and active isolation indicators.

/// Labels for the isolation indicators shown on the boot screen.
pub const ISOLATION_INDICATORS: &[&str] = &[
    "memfd_secret / mlock",
    "Landlock (zero-disk)",
    "Seccomp-BPF (no exec)",
    "wasmi CDR (zero-JIT)",
];
