//! Home and room screens.
//!
//! Two screens only:
//!
//! * **Home** — create a room or join one. Everything else is hidden under
//!   "Advanced".
//! * **Room** — either the code to read out (host) or the field to paste it
//!   (joiner). Starting a room and showing its screen are the same action, so
//!   the code on screen always belongs to a live session.

use iced::widget::{checkbox, column, text, text_input};
use iced::Element;

use super::{card, footer, hint, page, primary_button, secondary_button};
use crate::app::Message;
use crate::app_state::AppState;

/// Renders the home or room screen.
pub fn view(state: &AppState) -> Element<'_, Message> {
    let body = column![
        text(if state.is_joining() || state.session_active() {
            "Room"
        } else {
            "PHANTOMROOM"
        })
        .size(24),
        hint(if state.session_active() {
            "Keep this window open. Everything is wiped when the session ends."
        } else {
            "Encrypted, ephemeral chat. Nothing is written to disk."
        }),
        if state.session_active() {
            room_body(state)
        } else {
            home_body(state)
        },
        footer(),
    ]
    .spacing(14);

    page(body.into())
}

fn home_body(state: &AppState) -> Element<'_, Message> {
    let mut body = column![
        primary_button("Create a room", Message::CreateRoom),
        secondary_button("Join a room", Message::JoinRoom),
    ]
    .spacing(10);

    if state.pairing_error().is_some() {
        body = body.push(text(format!(
            "Error: {}",
            state.pairing_error().unwrap_or_default()
        )));
    }
    if state.session_status() != "no session" {
        body = body.push(hint(state.session_status()));
    }

    body = body.push(
        checkbox(state.advanced())
            .label("Advanced options")
            .on_toggle(Message::ToggleAdvanced),
    );
    if state.advanced() {
        body = body.push(advanced_body(state));
    }
    body.into()
}

fn advanced_body(state: &AppState) -> Element<'_, Message> {
    let mut body = column![checkbox(state.use_tor())
        .label("Use Tor (slower, hides your IP)")
        .on_toggle(Message::ToggleTor),]
    .spacing(8);

    if state.use_tor() {
        body = body.push(hint("Three blind mailboxes, comma separated:"));
        body = body.push(
            text_input(
                "127.0.0.1:7001,127.0.0.1:7002,127.0.0.1:7003",
                state.mailboxes_input(),
            )
            .on_input(Message::MailboxesInputChanged)
            .secure(true),
        );
    } else {
        body = body.push(hint("Local demo address (no Tor, same machine or LAN):"));
        body = body.push(
            text_input("127.0.0.1:9000", state.listen_addr())
                .on_input(Message::ListenAddrChanged)
                .secure(true),
        );
    }

    if state.decoy_code().is_some() {
        body = body.push(primary_button(
            "Open decoy room",
            Message::StartDecoySession,
        ));
        body = body.push(hint(
            "A decoy room is a real session with a local peer: nothing leaves this machine.",
        ));
    } else {
        body = body.push(secondary_button(
            "Prepare a decoy room",
            Message::GenerateDecoyCode,
        ));
    }
    body.into()
}

fn room_body(state: &AppState) -> Element<'_, Message> {
    if state.is_joining() {
        let mut body = column![
            hint("Paste the room code, or a PHANTOM1 bundle for a Tor room."),
            text_input(
                "word-word-word-word-word-word-word-word-word-word",
                state.join_input(),
            )
            .on_input(Message::JoinInputChanged)
            .on_submit(Message::SubmitJoin)
            .secure(true),
            primary_button("Join", Message::SubmitJoin),
            hint(state.session_status()),
        ]
        .spacing(10);
        if let Some(error) = state.pairing_error() {
            body = body.push(text(format!("Error: {error}")));
        }
        body = body.push(secondary_button("Cancel", Message::Back));
        return card("Join a room", body);
    }

    let mut body = column![
        hint("Read this code to the other person out loud, or over a different channel."),
        text(
            state
                .room_code()
                .map(|code| code.as_string())
                .unwrap_or_default()
        )
        .size(24),
        hint(state.session_status()),
    ]
    .spacing(10);
    if state.use_tor() && !state.tor_join_string().is_empty() {
        body = body.push(hint(
            "Tor bundle — send it to the other person out of band:",
        ));
        body = body.push(text(state.tor_join_string().to_owned()).size(12));
    }
    body = body.push(secondary_button("Cancel", Message::Back));
    card("Waiting for the other person", body)
}
