//! Bunker workspace: chat, CBR indicator, USB tripwire toggle and preview.

use iced::widget::{button, checkbox, column, row, rule, scrollable, text, text_input, Column};
use iced::{Element, Length};
use phantom_net::MetronomeGear;
use phantom_wasm_cdr::CdrKind;

use crate::app::Message;
use crate::app_state::AppState;

/// Maximum number of chat lines retained in the ephemeral transcript.
pub const MAX_CHAT_LINES: usize = 512;

/// Maximum size of a decrypted preview buffer kept in RAM (16 MiB).
pub const MAX_PREVIEW_BYTES: usize = 16 * 1024 * 1024;

/// Renders the bunker workspace.
pub fn view(state: &AppState) -> Element<'_, Message> {
    let header = row![
        text(format!("Tier: {}", state.memory_tier().as_str())),
        text(format!("CBR: {}", gear_label(state.gear()))),
        text(format!("Session: {}", state.session_status())),
        button("Stealth").on_press(Message::SetGear(MetronomeGear::Stealth)),
        button("Balanced").on_press(Message::SetGear(MetronomeGear::Balanced)),
        button("Burst").on_press(Message::SetGear(MetronomeGear::Burst)),
        checkbox(state.tripwire_armed())
            .label("USB Bunker Tripwire")
            .on_toggle(Message::TripwireToggled),
        button("PANIC WIPE").on_press(Message::Panic),
    ]
    .spacing(8);

    // Render the author label and the zeroizing chat text separately so the
    // secret is never copied into a plain, non-zeroized String.
    let chat_lines = state.chat().iter().map(|line| {
        row![text(line.from.label()), text(line.text())]
            .spacing(4)
            .into()
    });
    let chat_view =
        scrollable(Column::with_children(chat_lines).spacing(4)).height(Length::Fixed(220.0));
    let chat_input = row![
        text_input("ephemeral message", state.chat_input()).on_input(Message::ChatInputChanged),
        button("Send").on_press(Message::SendChat),
    ]
    .spacing(8);

    let mut files = Column::new()
        .spacing(4)
        .push(text("Files (drop a file into the window)"));
    for file in state.files() {
        files = files.push(
            row![
                text(format!(
                    "{} · {} · {}x{}",
                    file.name,
                    kind_label(file.kind),
                    file.width,
                    file.height
                )),
                button("Preview").on_press(Message::OpenPreview(file.id)),
            ]
            .spacing(8),
        );
    }

    let preview = if let Some(preview) = state.preview() {
        // Text previews borrow directly from the zeroizing secret buffer instead
        // of allocating a plain copy. The image branch only formats metadata.
        let body: Element<'_, Message> = if preview.kind() == CdrKind::Text {
            text(std::str::from_utf8(preview.data()).unwrap_or("<invalid text>")).into()
        } else {
            text(format!(
                "Image {}x{} RGBA8 · focus-locked CPU buffer",
                preview.width(),
                preview.height()
            ))
            .into()
        };
        column![
            text("Focus-locked preview").size(18),
            body,
            button("Close preview").on_press(Message::ClosePreview),
        ]
        .spacing(8)
    } else {
        column![text("No preview open")]
    };

    column![
        header,
        rule::horizontal(1),
        text("Chat").size(18),
        chat_view,
        chat_input,
        rule::horizontal(1),
        files,
        rule::horizontal(1),
        preview,
    ]
    .spacing(12)
    .padding(16)
    .into()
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
