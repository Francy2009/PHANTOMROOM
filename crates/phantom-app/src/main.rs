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

    if let Err(error) = result {
        eprintln!("phantomroom: kernel cage not engaged: {error}");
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
    let _ = apply_early_hardening();
    engage_kernel_cage();
    iced::application(PhantomApp::boot, PhantomApp::update, PhantomApp::view)
        .title(|_: &PhantomApp| "PHANTOMROOM".to_owned())
        .theme(theme)
        .subscription(PhantomApp::subscription)
        .window_size(iced::Size::new(1100.0, 760.0))
        .run()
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
           -h, --help        show this help",
        env!("CARGO_PKG_VERSION")
    );
}
