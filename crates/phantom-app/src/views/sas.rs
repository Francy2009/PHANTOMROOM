//! SAS verification view: six giant emoji plus a six-digit code.

use iced::widget::{button, column, text};
use iced::Element;

use crate::app::Message;
use crate::app_state::AppState;

/// Font size used for the SAS emoji row.
pub const SAS_EMOJI_FONT_SIZE: u32 = 72;

/// Font size used for the numeric SAS.
pub const SAS_DIGITS_FONT_SIZE: u32 = 40;

/// Renders the blocking SAS gate.
pub fn view(state: &AppState) -> Element<'_, Message> {
    let Some(sas) = state.sas() else {
        return text("SAS not ready").into();
    };
    let content = column![
        text("Verify this code with the peer").size(22),
        text(sas.emoji().join("  ")).size(SAS_EMOJI_FONT_SIZE),
        text(sas.digits_string()).size(SAS_DIGITS_FONT_SIZE),
        text(format!("Local confirmed: {}", state.local_sas_confirmed())),
        text(format!("Peer confirmed: {}", state.peer_sas_confirmed())),
        text(state.session_status()),
        button("Confirm on this device").on_press(Message::ConfirmSas),
    ]
    .spacing(16)
    .padding(24);
    with_demo_button(content.into(), state)
}

/// Debug-only shortcut that simulates the peer SAS confirmation.
#[cfg(debug_assertions)]
fn with_demo_button<'a>(content: Element<'a, Message>, state: &AppState) -> Element<'a, Message> {
    if state.session_active() {
        content
    } else {
        column![
            content,
            button("Peer confirmed (demo)").on_press(Message::PeerConfirmSas)
        ]
        .into()
    }
}

/// Release builds never expose the demo shortcut.
#[cfg(not(debug_assertions))]
fn with_demo_button<'a>(content: Element<'a, Message>, _state: &AppState) -> Element<'a, Message> {
    content
}
