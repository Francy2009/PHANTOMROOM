//! Pairing view: scrambled keypad and five-word room code entry.
//!
//! Classic three-step flow: 1) choose a role, 2) exchange the room code,
//! 3) open a local or Tor session. One primary action per section.

use iced::widget::{button, column, text, text_input};
use iced::Element;

use super::{
    button_row, card, fixed_button, footer, hint, page, primary_button, push_indexed_rows, section,
};
use crate::app::Message;
use crate::app_state::{AppState, PairingRole};

/// Number of buttons on the numeric keypad.
pub const KEYPAD_DIGITS: usize = 10;

/// Number of word choices displayed per row of the scrambled word picker.
pub const WORD_PICKER_COLUMNS: usize = 6;

/// Buttons per keypad row (two rows of five).
const KEYPAD_PER_ROW: usize = 5;

/// Words per picker row.
const WORDS_PER_ROW: usize = 3;

/// Role options shown as radio-style buttons.
const ROLES: [(PairingRole, &str); 2] =
    [(PairingRole::Host, "Host"), (PairingRole::Joiner, "Joiner")];

/// Renders the pairing screen.
pub fn view(state: &AppState) -> Element<'_, Message> {
    let role = card(
        "Role",
        column![
            button_row(&ROLES, |(kind, label)| {
                let mark = if state.pairing_role() == *kind {
                    "●"
                } else {
                    "○"
                };
                button(text(format!("{mark} {label}"))).on_press(Message::SetRole(*kind))
            }),
            hint("Host creates the room. Joiner types the code the host reads out."),
        ]
        .spacing(8),
    );

    let room = card(
        "Room code",
        match state.pairing_role() {
            PairingRole::Host => host_body(state),
            PairingRole::Joiner => joiner_body(state),
        },
    );

    let keypad = card("Scrambled keypad", keypad_body(state));

    let sessions = column![
        section(3, "Session"),
        card("Local TCP (no Tor needed)", local_body(state)),
        card("Tor onion service", tor_body(state)),
    ]
    .spacing(10);

    let body = column![
        section(1, "Choose role"),
        role,
        section(2, "Exchange room code"),
        room,
        keypad,
        sessions,
        footer(),
    ]
    .spacing(12);

    page(body.into())
}

/// Shared "continue" action used by both the host and the joiner branches.
fn continue_button() -> Element<'static, Message> {
    primary_button("Continue to verification →", Message::ContinueToSas).into()
}

fn host_body(state: &AppState) -> Element<'_, Message> {
    let mut body = column![
        hint("Read this code to the joiner over a separate channel (voice, paper). Never send it in the same chat."),
        primary_button("Generate room code", Message::GenerateCode),
    ]
    .spacing(8);
    if let Some(code) = state.room_code() {
        body = body.push(text(code.to_string()).size(22));
        body = body.push(continue_button());
    } else {
        body = body.push(hint("No code yet — press Generate."));
    }
    body = body.push(primary_button(
        "Generate decoy code",
        Message::GenerateDecoyCode,
    ));
    if let Some(code) = state.decoy_code() {
        body = body.push(hint(format!(
            "Decoy (plausible deniability): {code} — opens a real room with a local peer, nothing leaves this machine"
        )));
        body = body.push(primary_button(
            "Open decoy room",
            Message::StartDecoySession,
        ));
    }
    body.into()
}

fn joiner_body(state: &AppState) -> Element<'_, Message> {
    let mut body = column![
        hint("Type the code exactly: 1234-word-word-word-word-word. A typo is rejected before any network use."),
        text_input("1234-word-word-word-word-word", state.code_input())
            .on_input(Message::CodeInputChanged),
        primary_button("Check code", Message::ParseCode),
    ]
    .spacing(8);
    if let Some(error) = state.pairing_error() {
        body = body.push(text(format!("Error: {error}")).size(14));
    }
    if state.room_code().is_some() {
        body = body.push(text("Code OK — continue.").size(14));
        body = body.push(continue_button());
    }
    body.into()
}

fn keypad_body(state: &AppState) -> Element<'_, Message> {
    let order = state.keypad().order();
    let mut rows = column![
        hint("Digits are shuffled every room to defeat shoulder-surfing. Click to compose the 4-digit slot."),
        text(format!("Slot so far: {}", state.keypad().entered())).size(15),
    ]
    .spacing(8);
    rows = push_indexed_rows(rows, order.len(), KEYPAD_PER_ROW, |index| {
        let digit = order[index];
        button(text(digit.to_string()).size(17)).on_press(Message::KeypadPressed(u16::from(digit)))
    });
    if !state.word_picker().words().is_empty() {
        rows = rows.push(text("Word picker — click the words in order:").size(14));
        let picker_order = state.word_picker().order();
        let words = state.word_picker().words();
        rows = push_indexed_rows(rows, picker_order.len(), WORDS_PER_ROW, |position| {
            button(text(words[picker_order[position]]).size(14))
                .on_press(Message::WordPressed(position))
        });
        rows = rows.push(hint(format!(
            "Selected: {}",
            state.word_picker().selected().join("-")
        )));
    }
    rows.into()
}

fn local_body(state: &AppState) -> Element<'_, Message> {
    column![
        hint("Two instances on this machine or LAN. No Tor, good for trying."),
        iced::widget::row![
            text_input("127.0.0.1:9000", state.listen_addr())
                .on_input(Message::ListenAddrChanged)
                .width(iced::Length::Fill),
            fixed_button("Host", Message::StartLocalHost, 110.0),
        ]
        .spacing(8),
        iced::widget::row![
            text_input("127.0.0.1:9000", state.connect_addr())
                .on_input(Message::ConnectAddrChanged)
                .width(iced::Length::Fill),
            fixed_button("Join", Message::StartLocalJoiner, 110.0),
        ]
        .spacing(8),
        hint(state.session_status()),
    ]
    .spacing(8)
    .into()
}

fn tor_body(state: &AppState) -> Element<'_, Message> {
    let mut body = column![
        hint("Needs Linux + /dev/shm + network. Host publishes via 3 blind mailboxes; joiner pastes the PHANTOM1 bundle."),
        text_input(
            "127.0.0.1:7001,127.0.0.1:7002,127.0.0.1:7003",
            state.mailboxes_input()
        )
        .on_input(Message::MailboxesInputChanged),
        primary_button("Start Tor host", Message::StartTorHost),
    ]
    .spacing(8);
    if !state.tor_join_string().is_empty() {
        body = body.push(text("Host bundle (share out-of-band):").size(14));
        body = body.push(text(state.tor_join_string().to_owned()).size(13));
    }
    body = body.push(
        text_input(
            "PHANTOM1|room-code|host:port|host:port|host:port",
            state.tor_join_input(),
        )
        .on_input(Message::TorJoinInputChanged),
    );
    body = body.push(primary_button("Join with bundle", Message::StartTorJoin));
    body.into()
}
