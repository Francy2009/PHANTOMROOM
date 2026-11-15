//! Pairing view: scrambled keypad and five-word room code entry.

use iced::widget::{button, column, row, text, text_input, Column, Row};
use iced::Element;

use crate::app::Message;
use crate::app_state::{AppState, PairingRole};

/// Number of buttons on the numeric keypad.
pub const KEYPAD_DIGITS: usize = 10;

/// Number of word choices displayed per row of the scrambled word picker.
pub const WORD_PICKER_COLUMNS: usize = 6;

/// Renders the pairing screen.
pub fn view(state: &AppState) -> Element<'_, Message> {
    let role_row = row![
        button("Host").on_press(Message::SetRole(PairingRole::Host)),
        button("Joiner").on_press(Message::SetRole(PairingRole::Joiner)),
        text(format!("Role: {:?}", state.pairing_role())),
    ]
    .spacing(8);

    let mut content = Column::new().spacing(12).push(role_row);
    match state.pairing_role() {
        PairingRole::Host => {
            content = content.push(button("Generate room code").on_press(Message::GenerateCode));
            if let Some(code) = state.room_code() {
                content = content.push(text(code.to_string()).size(24));
            }
            content =
                content.push(button("Generate decoy code").on_press(Message::GenerateDecoyCode));
            if let Some(code) = state.decoy_code() {
                content = content.push(text(format!("Decoy: {code}")));
            }
            if state.room_code().is_some() {
                content = content.push(button("Continue to SAS").on_press(Message::ContinueToSas));
            }
        }
        PairingRole::Joiner => {
            content = content.push(
                text_input("1234-word-word-word-word-word", state.code_input())
                    .on_input(Message::CodeInputChanged),
            );
            content = content.push(button("Parse code").on_press(Message::ParseCode));
            if let Some(error) = state.pairing_error() {
                content = content.push(text(error));
            }
            if state.room_code().is_some() {
                content = content.push(button("Continue to SAS").on_press(Message::ContinueToSas));
            }
        }
    }

    let mut keypad = Row::new().spacing(6);
    for digit in state.keypad().order() {
        keypad = keypad.push(
            button(text(digit.to_string())).on_press(Message::KeypadPressed(u16::from(*digit))),
        );
    }
    content = content.push(text(format!(
        "Scrambled slot: {}",
        state.keypad().entered()
    )));
    content = content.push(keypad);

    if !state.word_picker().words().is_empty() {
        let mut words = Row::new().spacing(6);
        for position in 0..state.word_picker().order().len() {
            let index = state.word_picker().order()[position];
            let word = state.word_picker().words()[index];
            words = words.push(button(word).on_press(Message::WordPressed(position)));
        }
        content = content.push(text("Scrambled word picker"));
        content = content.push(words);
        content = content.push(text(format!(
            "Selected: {}",
            state.word_picker().selected().join("-")
        )));
    }

    let local_session = column![
        text("Local TCP session").size(18),
        row![
            text_input("127.0.0.1:9000", state.listen_addr()).on_input(Message::ListenAddrChanged),
            button("Start local host").on_press(Message::StartLocalHost),
        ]
        .spacing(8),
        row![
            text_input("127.0.0.1:9000", state.connect_addr())
                .on_input(Message::ConnectAddrChanged),
            button("Connect local peer").on_press(Message::StartLocalJoiner),
        ]
        .spacing(8),
        text(state.session_status()),
    ]
    .spacing(8);
    content = content.push(local_session);

    let mut tor_session = column![
        text("Tor session").size(18),
        text_input(
            "127.0.0.1:7001,127.0.0.1:7002,127.0.0.1:7003",
            state.mailboxes_input()
        )
        .on_input(Message::MailboxesInputChanged),
        button("Start Tor host").on_press(Message::StartTorHost),
    ]
    .spacing(8);
    if !state.tor_join_string().is_empty() {
        tor_session = tor_session.push(text("Host join string (share out-of-band):"));
        tor_session = tor_session.push(text(state.tor_join_string().to_owned()).size(14));
    }
    tor_session = tor_session.push(
        text_input(
            "PHANTOM1|room-code|host:port|host:port|host:port",
            state.tor_join_input(),
        )
        .on_input(Message::TorJoinInputChanged),
    );
    tor_session = tor_session.push(button("Join Tor session").on_press(Message::StartTorJoin));
    content = content.push(tor_session);

    content.into()
}
