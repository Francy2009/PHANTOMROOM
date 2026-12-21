//! PHANTOMROOM GUI entry point.
//!
//! Secure boot: early hardening → `RamVault`/`SecretVec` → `iced` CPU window
//! (tiny-skia) → Arti bootstrap → Landlock/Seccomp cage.

use phantom_app::app::{theme, PhantomApp};
use phantom_app::hardening::{engage_kernel_cage, report_memory_tier};
use phantom_mem::apply_early_hardening;

fn main() -> iced::Result {
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "--help" || arg == "-h")
    {
        print_usage();
        return Ok(());
    }
    if let Err(error) = apply_early_hardening() {
        eprintln!("phantomroom: early hardening failed: {error} — refusing to run");
        std::process::exit(1);
    }
    report_memory_tier();
    let _ = engage_kernel_cage();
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
         \n\
         Safety:\n\
           --require-locked-secrets  refuse to run unless secrets are mlocked\n\
           -h, --help        show this help",
        env!("CARGO_PKG_VERSION")
    );
}
