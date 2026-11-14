//! PHANTOMROOM GUI entry point.
//!
//! Secure boot: early hardening → `RamVault`/`SecretVec` → `iced` CPU window
//! (tiny-skia) → Arti bootstrap → Landlock/Seccomp cage.

use phantom_app::app::{theme, PhantomApp};
use phantom_mem::apply_early_hardening;

fn main() -> iced::Result {
    let _ = apply_early_hardening();
    iced::application(PhantomApp::boot, PhantomApp::update, PhantomApp::view)
        .title(|_: &PhantomApp| "PHANTOMROOM".to_owned())
        .theme(theme)
        .subscription(PhantomApp::subscription)
        .window_size(iced::Size::new(1100.0, 760.0))
        .run()
}
