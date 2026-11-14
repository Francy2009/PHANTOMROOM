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
    column![
        text("Verify this code with the peer").size(22),
        text(sas.emoji().join("  ")).size(SAS_EMOJI_FONT_SIZE),
        text(sas.digits_string()).size(SAS_DIGITS_FONT_SIZE),
        text(format!("Local confirmed: {}", state.local_sas_confirmed())),
        text(format!("Peer confirmed: {}", state.peer_sas_confirmed())),
        button("Confirm on this device").on_press(Message::ConfirmSas),
        button("Peer confirmed (demo)").on_press(Message::PeerConfirmSas),
    ]
    .spacing(16)
    .padding(24)
    .into()
}
