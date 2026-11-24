//! Boot view: transport bootstrap and active isolation indicators.

use iced::widget::{column, text};
use iced::Element;

use super::{card, footer, hint, page, primary_button, status_line, APP_VERSION};
use crate::app::Message;
use crate::app_state::AppState;
use phantom_mem::MemorySecurityTier;

/// Renders the boot screen.
pub fn view(state: &AppState) -> Element<'_, Message> {
    let report = state.boot_report();

    let memory_ready = state
        .memory_tier()
        .at_least(MemorySecurityTier::MlockedGuarded);
    let cage = report.cage;
    let mut layers = column![text("Active isolation layers").size(15)].spacing(4);
    for (indicator, ready) in [
        ("memfd_secret / mlock / zeroize", memory_ready),
        (
            "Landlock (zero-disk)",
            cage.is_some_and(|report| report.landlock_enforced),
        ),
        (
            "Seccomp-BPF (no exec)",
            cage.is_some_and(|report| report.seccomp_installed && report.process_wide_seccomp),
        ),
        ("wasmi CDR (zero-JIT)", true),
    ] {
        layers = layers.push(status_line(
            indicator,
            ready,
            if ready { "active" } else { "unavailable" },
        ));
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
                "Tor",
                report.tor_ready,
                if report.tor_ready {
                    "ready"
                } else {
                    "starts when you create a Tor room (local rooms need no Tor)"
                },
            ),
            status_line(
                "Kernel cage",
                cage.is_some_and(|report| report.fully_enforced()),
                if cage.is_some_and(|report| report.fully_enforced()) {
                    "Landlock + Seccomp engaged"
                } else {
                    "not fully enforced"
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
        primary_button("Start", Message::Start),
        footer(),
    ]
    .spacing(14);

    page(body.into())
}
