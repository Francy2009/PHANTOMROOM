//! # phantom-mem
//!
//! Secret memory, in-RAM encryption and kernel confinement for PHANTOMROOM.
//!
//! This is the **only** crate in the workspace permitted to contain `unsafe`
//! code. It owns every OS interaction related to memory secrecy and process
//! confinement:
//!
//! * `memfd_secret` / guarded `mmap` + `mlock` allocations ([`secret_alloc`]);
//! * the at-rest-in-RAM [`ram_vault`];
//! * early process hardening ([`hardening`]);
//! * private RAM-backed scratch directories ([`ram_dir`]);
//! * Landlock + Seccomp-BPF confinement ([`kernel_cage`]) and the read-only
//!   probes behind `phantomroom doctor` ([`probe`]);
//! * terminal echo control and the locked-memory stdin reader ([`terminal`]).
//!
//! The workspace forbids `unsafe_code`; the opt-out is declared in this
//! crate's `Cargo.toml` and mirrored by the attribute below so the exception is
//! explicit and grep-able.
#![allow(unsafe_code)]

pub mod hardening;
pub mod kernel_cage;
pub mod probe;
pub mod ram_dir;
pub mod ram_vault;
pub mod secret_alloc;
pub mod terminal;

pub use hardening::{
    apply_early_hardening, set_window_display_affinity, KernelError, KernelResult,
};
pub use kernel_cage::{
    engage_cage, engage_zero_disk_cage, engage_zero_disk_cage_with_allowlist, landlock_abi,
    CageConfig, CageReport, NetPolicy, TcpPorts,
};
pub use probe::{is_ram_backed, memfd_secret_supported, probe_cage, CageProbe};
pub use ram_dir::{RamDir, RamDirError};
pub use ram_vault::{
    RamVault, VaultError, DEFAULT_VAULT_QUOTA_BYTES, MASTER_KEY_ROTATION_INTERVAL,
};
pub use secret_alloc::{
    active_memory_tier, probe_memory_tier, raise_memlock_limit, MemorySecurityTier,
    SecretAllocError, SecretVec, DEFAULT_MAX_SECRET_BYTES, PAGE_SIZE_FALLBACK,
};
pub use terminal::{EchoGuard, SecretLineReader, MAX_SECRET_LINE_BYTES};
