//! Bunker workspace: chat, CBR indicator, USB tripwire toggle and preview.
//!
//! Classic layout: status bar on top, then Chat, Files and Preview cards.
//! Everything is ephemeral — closing the window wipes the preview.

use iced::widget::{button, checkbox, column, row, rule, scrollable, text, text_input};
use iced::{Element, Length};
use phantom_net::MetronomeGear;
use phantom_wasm_cdr::CdrKind;

use super::{card, fixed_button, footer, hint, primary_button};
use crate::app::Message;
use crate::app_state::AppState;

/// Maximum number of chat lines retained in the ephemeral transcript.
pub const MAX_CHAT_LINES: usize = 512;

/// Maximum size of a decrypted preview buffer kept in RAM (16 MiB).
pub const MAX_PREVIEW_BYTES: usize = 16 * 1024 * 1024;

/// Renders the bunker workspace.
pub fn view(state: &AppState) -> Element<'_, Message> {
    let gear = state.gear();
    let status = card(
        "Session",
        column![
            row![
                text(format!("Memory: {}", state.memory_tier().as_str())).size(13),
                text(format!("Traffic: {}", gear_label(gear))).size(13),
            ]
            .spacing(16),
            text(format!("Status: {}", state.session_status())).size(13),
            gear_row(gear),
            row![
                checkbox(state.tripwire_armed())
                    .label("USB tripwire (wipes on device change)")
                    .on_toggle(Message::TripwireToggled),
                button(text("⚠ PANIC WIPE").size(14))
                    .on_press(Message::Panic)
                    .width(Length::Fixed(170.0)),
            ]
            .spacing(12)
            .align_y(iced::Alignment::Center),
            hint("Stealth = slowest/quietest. Panic wipes RAM now and tells the peer."),
        ]
        .spacing(8),
    );

    // Render the author label and the zeroizing chat text separately so the
    // secret is never copied into a plain, non-zeroized String.
    let chat_lines = state.chat().iter().map(|line| {
        row![
            text(format!("{}:", line.from.label())).size(13),
            text(line.text()).size(14),
        ]
        .spacing(6)
        .into()
    });
    let chat = card(
        "Chat (ephemeral)",
        column![
            scrollable(
                iced::widget::Column::with_children(chat_lines)
                    .spacing(4)
                    .width(Length::Fill),
            )
            .height(Length::Fixed(220.0)),
            row![
                text_input("Write an ephemeral message…", state.chat_input())
                    .on_input(Message::ChatInputChanged)
                    .on_submit(Message::SendChat)
                    .width(Length::Fill),
                fixed_button("Send", Message::SendChat, 90.0),
            ]
            .spacing(8),
        ]
        .spacing(8),
    );

    let mut files_body = column![hint(
        "Drag & drop a file into the window — it is sanitised (CDR) before sending."
    )]
    .spacing(6);
    if state.files().is_empty() {
        files_body = files_body.push(hint("No files yet."));
    }
    for file in state.files() {
        files_body = files_body.push(
            row![
                text(format!(
                    "{} · {} · {}×{}",
                    file.name,
                    kind_label(file.kind),
                    file.width,
                    file.height
                ))
                .size(13)
                .width(Length::Fill),
                fixed_button("Preview", Message::OpenPreview(file.id), 90.0),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center),
        );
    }
    let files = card("Files", files_body);

    let preview_body: Element<'_, Message> = if let Some(preview) = state.preview() {
        // Text previews borrow directly from the zeroizing secret buffer instead
        // of allocating a plain copy. The image branch only formats metadata.
        let body: Element<'_, Message> = if preview.kind() == CdrKind::Text {
            text(std::str::from_utf8(preview.data()).unwrap_or("<invalid text>"))
                .size(14)
                .into()
        } else {
            text(format!(
                "Image {}×{} RGBA8 — kept in CPU RAM, never uploaded to GPU. Close to wipe.",
                preview.width(),
                preview.height()
            ))
            .size(14)
            .into()
        };
        column![
            body,
            primary_button("Close & wipe preview", Message::ClosePreview),
        ]
        .spacing(8)
        .into()
    } else {
        hint("No preview open. Opening a file locks it — it wipes when the window loses focus.")
    };
    let preview = card("Preview (focus-locked)", preview_body);

    column![
        text("Bunker workspace").size(20),
        status,
        chat,
        files,
        preview,
        rule::horizontal(1),
        footer(),
    ]
    .spacing(12)
    .padding(16)
    .width(Length::Fill)
    .into()
}

/// Traffic-gear selector: same three buttons, current gear marked with ●.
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

fn gear_label(gear: MetronomeGear) -> &'static str {
    match gear {
        MetronomeGear::Stealth => "Stealth 16 KiB/s",
        MetronomeGear::Balanced => "Balanced 128 KiB/s",
        MetronomeGear::Burst => "Burst 512 KiB/s",
    }
}

fn kind_label(kind: CdrKind) -> &'static str {
    kind.label()
}
