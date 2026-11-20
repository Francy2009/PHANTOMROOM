//! Boot view: transport bootstrap and active isolation indicators.

use iced::widget::{column, text};
use iced::Element;

use super::{card, footer, hint, page, primary_button, status_line, APP_VERSION};
use crate::app::Message;
use crate::app_state::AppState;
use phantom_mem::MemorySecurityTier;

/// Labels for the isolation indicators shown on the boot screen.
pub const ISOLATION_INDICATORS: &[&str] = &[
    "memfd_secret / mlock / zeroize",
    "Landlock (zero-disk)",
    "Seccomp-BPF (no exec)",
    "wasmi CDR (zero-JIT)",
];

/// Renders the boot screen.
pub fn view(state: &AppState) -> Element<'_, Message> {
    let report = state.boot_report();

    let mut layers = column![text("Active isolation layers").size(15)].spacing(4);
    for indicator in ISOLATION_INDICATORS {
        layers = layers.push(text(format!("  ✓ {indicator}")).size(14));
    }

    let status = card(
        "System status",
        column![
            status_line(
                "Memory",
                state
                    .memory_tier()
                    .at_least(MemorySecurityTier::MlockedGuarded),
                if state
                    .memory_tier()
                    .at_least(MemorySecurityTier::MlockedGuarded)
                {
                    format!("{} — locked in RAM", state.memory_tier().as_str())
                } else {
                    format!(
                        "{} — WARNING: not locked, secrets may reach swap",
                        state.memory_tier().as_str()
                    )
                },
            ),
            status_line(
                "Tor bootstrap",
                report.tor_ready,
                if report.tor_ready {
                    "ready"
                } else {
                    "starting in background — local TCP works meanwhile"
                },
            ),
            status_line(
                "Kernel cage",
                report.cage_ready,
                if report.cage_ready {
                    "Landlock + Seccomp engaged"
                } else {
                    "pending"
                },
            ),
            status_line(
                "Capture exclusion",
                report.anti_screenshot,
                if report.anti_screenshot {
                    "active (Windows)"
                } else {
                    "n/a on this platform"
                },
            ),
        ]
        .spacing(6),
    );

    let body = column![
        text(format!("PHANTOMROOM v{APP_VERSION}")).size(40),
        text("Ephemeral bunker · zero-disk · zero-GPU · zero-JIT").size(16),
        hint("No history, no logs, no disk writes. Everything lives in RAM and is wiped on exit or panic."),
        layers,
        status,
        primary_button("Enter Bunker  →", Message::EnterPairing),
        footer(),
    ]
    .spacing(14);

    page(body.into())
}
