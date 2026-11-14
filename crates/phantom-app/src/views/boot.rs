//! Boot view: transport bootstrap and active isolation indicators.

use iced::widget::{button, column, text};
use iced::{Element, Length};

use crate::app::Message;
use crate::app_state::AppState;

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
    let mut layers = column![text("Isolation layers:").size(18)].spacing(4);
    for indicator in ISOLATION_INDICATORS {
        layers = layers.push(text(format!("• {indicator}")));
    }

    column![
        text("PHANTOMROOM").size(42),
        text("Ephemeral bunker · zero-disk · zero-GPU").size(16),
        text(format!(
            "Memory isolation: {}",
            state.memory_tier().as_str()
        )),
        text(format!(
            "Tor bootstrap: {}",
            if report.tor_ready { "ready" } else { "pending" }
        )),
        text(format!(
            "Kernel cage: {}",
            if report.cage_ready {
                "engaged"
            } else {
                "pending"
            }
        )),
        text(format!(
            "Capture exclusion: {}",
            if report.anti_screenshot {
                "active"
            } else {
                "n/a"
            }
        )),
        layers,
        button("Enter Bunker").on_press(Message::EnterPairing),
    ]
    .spacing(12)
    .padding(24)
    .width(Length::Fill)
    .into()
}
