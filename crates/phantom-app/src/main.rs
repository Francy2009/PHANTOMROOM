//! PHANTOMROOM GUI entry point.
//!
//! Secure boot: early hardening → `RamVault`/`SecretVec` → `iced` CPU window
//! (tiny-skia) → Arti bootstrap → Landlock/Seccomp cage.

use phantom_app::app::{theme, PhantomApp};
use phantom_mem::apply_early_hardening;

/// Engages the kernel cage before the GUI/async runtimes spawn worker threads.
///
/// Landlock and Seccomp are per-thread at install time; applying them on the
/// main thread first means every thread created afterwards inherits the
/// confinement. `/dev/shm` stays writable because it is RAM-backed and is used
/// by Arti state and Wayland shared memory.
///
/// Fail-closed on Linux: if the cage cannot be fully enforced the process
/// refuses to start rather than running unconfined. On other platforms the
/// cage is unavailable by design, so startup continues with a warning.
fn engage_kernel_cage() {
    #[cfg(target_os = "linux")]
    let result = {
        let shm = std::path::Path::new("/dev/shm");
        if shm.exists() {
            phantom_mem::engage_zero_disk_cage_with_allowlist(&[shm])
        } else {
            phantom_mem::engage_zero_disk_cage()
        }
    };
    #[cfg(not(target_os = "linux"))]
    let result = phantom_mem::engage_zero_disk_cage();

    #[cfg(target_os = "linux")]
    if let Err(error) = result {
        eprintln!("phantomroom: kernel cage not engaged: {error} — refusing to run unconfined");
        std::process::exit(1);
    }
    #[cfg(not(target_os = "linux"))]
    if let Err(error) = result {
        eprintln!("phantomroom: kernel cage unavailable on this platform: {error}");
    }
}

fn main() -> iced::Result {
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "--help" || arg == "-h")
    {
        print_usage();
        return Ok(());
    }
    if let Err(error) = apply_early_hardening() {
        // Early hardening (dumpable flag, core dumps) must not fail silently
        // on Linux: continuing would leave secrets dumpable.
        #[cfg(target_os = "linux")]
        {
            eprintln!("phantomroom: early hardening failed: {error} — refusing to run");
            std::process::exit(1);
        }
        #[cfg(not(target_os = "linux"))]
        eprintln!("phantomroom: early hardening warning: {error}");
    }
    report_memory_tier();
    engage_kernel_cage();
    iced::application(PhantomApp::boot, PhantomApp::update, PhantomApp::view)
        .title(|_: &PhantomApp| "PHANTOMROOM".to_owned())
        .theme(theme)
        .subscription(PhantomApp::subscription)
        .window_size(iced::Size::new(1100.0, 760.0))
        .run()
}

/// Reports (and optionally refuses) a downgraded secret-memory tier.
///
/// `phantom-mem` degrades from `memfd_secret` to a guarded `mlock`ed mapping and
/// finally to an unlocked heap. The last tier is excluded from core dumps but
/// can still be paged to swap or written to hibernation, so chat, keys and
/// decrypted files may reach disk. That must never happen silently:
///
/// * the tier is printed on stderr and shown on the boot screen;
/// * `--require-locked-secrets` turns the downgrade into a hard failure for
///   high-threat users who would rather not run than run swapped.
///
/// The probe allocates one vault quota, not a token amount: with a small
/// `RLIMIT_MEMLOCK` a tiny probe succeeds while the real vault silently
/// downgrades. `raise_memlock_limit` first lifts the soft limit to the hard one.
fn report_memory_tier() {
    use phantom_mem::{MemorySecurityTier, DEFAULT_VAULT_QUOTA_BYTES};

    phantom_mem::raise_memlock_limit();
    let tier = phantom_mem::probe_memory_tier(DEFAULT_VAULT_QUOTA_BYTES);
    if tier.at_least(MemorySecurityTier::MlockedGuarded) {
        return;
    }

    eprintln!(
        "phantomroom: WARNING — secrets cannot be locked in RAM (tier: {}); \
         chat, keys and decrypted files may be paged to swap or hibernation",
        tier.as_str()
    );
    eprintln!("phantomroom: raise RLIMIT_MEMLOCK (ulimit -l) to at least the vault quota");

    if std::env::args().any(|arg| arg == "--require-locked-secrets") {
        eprintln!("phantomroom: --require-locked-secrets is set — refusing to run");
        std::process::exit(1);
    }
}

fn print_usage() {
    println!(
        "PHANTOMROOM {}\n\
         \n\
         Usage:\n\
           phantomroom                                   local demo UI\n\
           phantomroom --listen ADDR                     local TCP host\n\
           phantomroom --connect ADDR [--code CODE]      local TCP joiner\n\
           phantomroom --tor-host --mailbox HOST:PORT (x3)  Tor host\n\
           phantomroom --tor-join --join 'PHANTOM1|...'  Tor joiner\n\
         \n\
         Options:\n\
           --code CODE       room code for the local joiner\n\
           --mailbox ADDR    blind mailbox endpoint (repeat three times)\n\
           --join STRING     host join bundle (Tor joiner)\n\
         \n\
         Safety:\n\
           --require-locked-secrets  refuse to run unless secrets are mlocked\n\
           -h, --help        show this help",
        env!("CARGO_PKG_VERSION")
    );
}
