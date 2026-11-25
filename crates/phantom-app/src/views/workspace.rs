//! Chat workspace: transcript, one message box, files and the panic button.
//!
//! Only four things are visible: the conversation, the message box, the file
//! list and "Panic wipe". Traffic gear lives under "Options"; the mandatory
//! USB tripwire status stays beside the panic control.

use iced::widget::{button, column, row, rule, scrollable, text, text_input};
use iced::{Element, Length};
use phantom_net::MetronomeGear;
use phantom_wasm_cdr::CdrKind;

use super::{card, fixed_button, footer, hint, primary_button, secondary_button, status_line};
use crate::app::Message;
use crate::app_state::AppState;

/// Maximum number of chat lines retained in the ephemeral transcript.
pub const MAX_CHAT_LINES: usize = 512;

/// Maximum size of a decrypted preview buffer kept in RAM (16 MiB).
pub const MAX_PREVIEW_BYTES: usize = 16 * 1024 * 1024;

/// Renders the chat workspace.
pub fn view(state: &AppState) -> Element<'_, Message> {
    let lines = state.chat().iter().map(|line| {
        row![
            text(format!("{}:", line.from.label())).size(13),
            text(line.text()).size(14),
        ]
        .spacing(6)
        .into()
    });

    let chat = card(
        "Conversation",
        column![
            scrollable(
                iced::widget::Column::with_children(lines)
                    .spacing(4)
                    .width(Length::Fill),
            )
            .height(Length::Fixed(260.0)),
            row![
                text_input("Message…", state.chat_input())
                    .on_input(Message::ChatInputChanged)
                    .on_submit(Message::SendChat)
                    .secure(true)
                    .width(Length::Fill),
                fixed_button("Send", Message::SendChat, 90.0),
            ]
            .spacing(8),
        ]
        .spacing(8),
    );

    let mut files_body = column![hint(
        "Drop a file on the window: it is sanitised before it is sent."
    )]
    .spacing(6);
    if state.files().is_empty() {
        files_body = files_body.push(hint("No files yet."));
    }
    for file in state.files() {
        files_body = files_body.push(
            row![
                text(format!("{} · {}", file.name, kind_label(file.kind)))
                    .size(13)
                    .width(Length::Fill),
                fixed_button("Open", Message::OpenPreview(file.id), 80.0),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center),
        );
    }

    let preview: Element<'_, Message> = if let Some(preview) = state.preview() {
        let body: Element<'_, Message> = if preview.kind() == CdrKind::Text {
            text(std::str::from_utf8(preview.data()).unwrap_or("<invalid text>"))
                .size(14)
                .into()
        } else {
            text(format!(
                "Image {}×{} — kept in RAM, never uploaded to the GPU.",
                preview.width(),
                preview.height()
            ))
            .size(14)
            .into()
        };
        column![
            body,
            primary_button("Close and wipe", Message::ClosePreview),
        ]
        .spacing(8)
        .into()
    } else {
        hint("Open a file to preview it. It wipes when the window loses focus.")
    };
    files_body = files_body.push(rule::horizontal(1)).push(preview);

    let panic = row![
        status_line(
            "USB tripwire",
            state.tripwire_armed(),
            if state.tripwire_armed() {
                "armed automatically before this session"
            } else {
                "unavailable — new sessions are blocked"
            },
        ),
        primary_button("PANIC WIPE", Message::Panic),
    ]
    .spacing(12)
    .align_y(iced::Alignment::Center);

    let mut body = column![
        text("Room").size(20),
        hint(state.session_status()),
        chat,
        card("Files", files_body),
        card("Emergency", panic),
    ]
    .spacing(12);

    if state.advanced() {
        body = body.push(card(
            "Options",
            column![
                gear_row(state.gear()),
                hint("Stealth is slowest and quietest.")
            ]
            .spacing(8),
        ));
    }

    body = body
        .push(secondary_button("Leave room", Message::Back))
        .push(footer());

    body.padding(16).width(Length::Fill).into()
}

fn gear_row(current: MetronomeGear) -> Element<'static, Message> {
    const GEARS: [(MetronomeGear, &str); 3] = [
        (MetronomeGear::Stealth, "Stealth"),
        (MetronomeGear::Balanced, "Balanced"),
        (MetronomeGear::Burst, "Burst"),
    ];
    let mut out = iced::widget::row![].spacing(8);
    for (gear, label) in GEARS {
        let mark = if gear == current { "● " } else { "" };
        out = out.push(
            button(text(format!("{mark}{label}")).size(13))
                .on_press(Message::SetGear(gear))
                .width(Length::Fill),
        );
    }
    out.into()
}

fn kind_label(kind: CdrKind) -> &'static str {
    kind.label()
}
