//! SAS verification: the one screen where both people compare a code.
//!
//! Deliberately minimal — six emoji, six digits, one button. If the two screens
//! differ, the user must cancel: the workspace never opens.

use iced::widget::{column, text};
use iced::Element;

use super::{card, footer, hint, page, primary_button, secondary_button, status_line};
use crate::app::Message;
use crate::app_state::AppState;

/// Font size used for the SAS emoji row.
pub const SAS_EMOJI_FONT_SIZE: u32 = 64;

/// Font size used for the numeric SAS.
pub const SAS_DIGITS_FONT_SIZE: u32 = 34;

/// Renders the blocking SAS gate.
pub fn view(state: &AppState) -> Element<'_, Message> {
    let Some(sas) = state.sas() else {
        // Unreachable in practice: the screen is only entered from a completed
        // handshake. Offer a way out instead of a dead end.
        return page(
            column![
                text("No code yet").size(22),
                hint("The code appears as soon as the encrypted handshake finishes."),
                secondary_button("Back", Message::Back),
                footer(),
            ]
            .spacing(12)
            .into(),
        );
    };

    let code = card(
        "Read this to the other person",
        column![
            text(sas.emoji().join("  ")).size(SAS_EMOJI_FONT_SIZE),
            text(sas.digits_string()).size(SAS_DIGITS_FONT_SIZE),
        ]
        .spacing(10)
        .align_x(iced::Alignment::Center),
    );

    let body = column![
        text("Compare the codes").size(20),
        hint("Use a phone call or say them out loud — never the chat you are about to open."),
        code,
        status_line(
            "This device",
            state.local_sas_confirmed(),
            if state.local_sas_confirmed() {
                "confirmed"
            } else {
                "waiting for you"
            },
        ),
        status_line(
            "Other device",
            state.peer_sas_confirmed(),
            if state.peer_sas_confirmed() {
                "confirmed"
            } else {
                "waiting"
            },
        ),
        primary_button("They match — continue", Message::ConfirmSas),
        secondary_button("They differ — stop", Message::Back),
        footer(),
    ]
    .spacing(12);

    page(with_demo_button(body, state).into())
}

/// Debug-only shortcut that simulates the peer SAS confirmation.
#[cfg(debug_assertions)]
fn with_demo_button<'a>(
    content: iced::widget::Column<'a, Message>,
    state: &AppState,
) -> iced::widget::Column<'a, Message> {
    if state.session_active() {
        content
    } else {
        content.push(secondary_button(
            "Peer confirmed (demo, debug only)",
            Message::PeerConfirmSas,
        ))
    }
}

/// Release builds never expose the demo shortcut.
#[cfg(not(debug_assertions))]
fn with_demo_button<'a>(
    content: iced::widget::Column<'a, Message>,
    _state: &AppState,
) -> iced::widget::Column<'a, Message> {
    content
}
