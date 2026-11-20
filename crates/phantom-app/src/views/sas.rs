//! SAS verification view: six giant emoji plus a six-digit code.
//!
//! The gate is blocking: chat and files stay closed until both sides
//! confirm the same code over an independent channel (voice, in person).

use iced::widget::{column, text};
use iced::Element;

use super::{card, footer, hint, page, primary_button, status_line};
use crate::app::Message;
use crate::app_state::AppState;

/// Font size used for the SAS emoji row.
pub const SAS_EMOJI_FONT_SIZE: u32 = 72;

/// Font size used for the numeric SAS.
pub const SAS_DIGITS_FONT_SIZE: u32 = 40;

/// Renders the blocking SAS gate.
pub fn view(state: &AppState) -> Element<'_, Message> {
    let Some(sas) = state.sas() else {
        return page(
            column![
                text("Verification not ready").size(24),
                hint("Open a session first — the code appears after the encrypted handshake."),
                footer(),
            ]
            .spacing(12)
            .into(),
        );
    };

    let code = card(
        "Compare with the peer",
        column![
            text(sas.emoji().join("  ")).size(SAS_EMOJI_FONT_SIZE),
            text(sas.digits_string()).size(SAS_DIGITS_FONT_SIZE),
            hint("Read it aloud or compare in person. NEVER approve an SAS you received in the same channel. One mismatch = stop."),
        ]
        .spacing(10)
        .align_x(iced::Alignment::Center),
    );

    let checklist = card(
        "Confirmations",
        column![
            status_line(
                "This device",
                state.local_sas_confirmed(),
                if state.local_sas_confirmed() {
                    "confirmed"
                } else {
                    "not yet"
                },
            ),
            status_line(
                "Peer device",
                state.peer_sas_confirmed(),
                if state.peer_sas_confirmed() {
                    "confirmed"
                } else {
                    "waiting…"
                },
            ),
            hint(state.session_status()),
        ]
        .spacing(6),
    );

    let mut body = column![
        text("Step 4 · Verify identity").size(18),
        code,
        checklist,
        primary_button("Codes match — confirm", Message::ConfirmSas),
        hint("The workspace unlocks only after BOTH sides confirm."),
        footer(),
    ]
    .spacing(12);

    body = with_demo_button(body, state);

    page(body.into())
}

/// Debug-only shortcut that simulates the peer SAS confirmation.
#[cfg(debug_assertions)]
fn with_demo_button<'a>(
    content: iced::widget::Column<'a, Message>,
    state: &AppState,
) -> iced::widget::Column<'a, Message> {
    use iced::widget::button;

    if state.session_active() {
        content
    } else {
        content.push(button("Peer confirmed (demo, debug only)").on_press(Message::PeerConfirmSas))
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
