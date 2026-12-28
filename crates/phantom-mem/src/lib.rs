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
//! * whether the system may copy the RAM to the disk ([`swap`]);
//! * early process hardening ([`hardening`]);
//! * private RAM-backed scratch directories ([`ram_dir`]);
//! * the opening of a file that others may be moving ([`open`]);
//! * the allocator that wipes every block that is freed ([`wiping_alloc`]);
//! * the end of the program, which wipes all the rest ([`vanish`]);
//! * Landlock + Seccomp-BPF confinement ([`kernel_cage`]).
//!
//! The workspace forbids `unsafe_code`; the opt-out is declared in this
//! crate's `Cargo.toml` and mirrored by the attribute below so the exception is
//! explicit and grep-able.
#![allow(unsafe_code)]

pub mod hardening;
pub mod kernel_cage;
pub mod open;
pub mod ram_dir;
pub mod ram_vault;
pub mod secret_alloc;
pub mod swap;
pub mod vanish;
pub mod wiping_alloc;

pub use hardening::{apply_early_hardening, KernelError, KernelResult};
pub use kernel_cage::{engage_kernel_cage, CageReport, CageRules};
pub use open::open_to_read;
pub use ram_dir::{claim_scratch, scratch, wipe_scratch, RamDir, RamDirError};
pub use ram_vault::{RamVault, VaultError, DEFAULT_VAULT_QUOTA_BYTES};
pub use secret_alloc::{
    MemorySecurityTier, SecretAllocError, SecretVec, DEFAULT_MAX_SECRET_BYTES, PAGE_SIZE_FALLBACK,
};
pub use swap::{lock_memory, may_reach_disk};
pub use vanish::vanish;
pub use wiping_alloc::WipingAllocator;
