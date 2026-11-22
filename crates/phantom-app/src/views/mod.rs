//! UI views.
//!
//! Each screen is implemented in Step 7:
//!
//! * [`boot`] — bootstrap progress and active isolation tier;
//! * [`pairing`] — home (create/join) and room screens;
//! * [`sas`] — blocking six-emoji verification gate;
//! * [`workspace`] — chat, CBR metronome, file transfer and focus-locked
//!   preview.
//!
//! The style is deliberately classic and simple: numbered sections, one
//! primary action per screen, short help lines. No custom GPU widgets, no
//! web content — everything renders through the CPU `tiny-skia` backend.

use iced::widget::{button, column, container, row, rule, text, Button, Column, Row};
use iced::{Element, Length};

use crate::app::Message;

pub mod boot;
pub mod pairing;
pub mod sas;
pub mod workspace;

/// Application version shown in footers.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Classic centered page: max readable width, generous padding.
pub fn page(content: Element<'_, Message>) -> Element<'_, Message> {
    container(container(content).width(Length::Fixed(720.0)).padding(8))
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x(Length::Fill)
        .padding(16)
        .into()
}

/// Classic card: title + body separated by a thin rule.
pub fn card<'a>(
    title: impl Into<String>,
    body: impl Into<Element<'a, Message>>,
) -> Element<'a, Message> {
    container(
        column![
            text(title.into()).size(18),
            rule::horizontal(1),
            body.into(),
        ]
        .spacing(10)
        .padding(14),
    )
    .width(Length::Fill)
    .into()
}

/// Numbered section header, e.g. `1 · Room`.
pub fn section(number: u8, title: impl Into<String>) -> Element<'static, Message> {
    column![
        text(format!("{number} · {}", title.into())).size(18),
        rule::horizontal(1),
    ]
    .spacing(6)
    .into()
}

/// Small help line under a control.
pub fn hint(body: impl Into<String>) -> Element<'static, Message> {
    text(body.into()).size(13).into()
}

/// Classic status line: `label: [OK] detail` or `label: [...] detail`.
pub fn status_line(
    label: impl Into<String>,
    ready: bool,
    detail: impl Into<String>,
) -> Element<'static, Message> {
    let mark = if ready { "[OK]" } else { "[..]" };
    text(format!("{mark} {}: {}", label.into(), detail.into()))
        .size(14)
        .into()
}

/// Full-width primary action button (classic style, 15sp label).
///
/// Centralises the one pattern every screen repeats: full-width label +
/// message + full-width button. Behaviour is identical to writing the three
/// calls inline.
#[must_use]
pub fn primary_button<'a>(label: impl Into<String>, msg: Message) -> Button<'a, Message> {
    button(text(label.into()).size(15).width(Length::Fill))
        .on_press(msg)
        .width(Length::Fill)
}

/// Secondary action: outlined look, same size as the primary one.
#[must_use]
pub fn secondary_button<'a>(label: impl Into<String>, msg: Message) -> Button<'a, Message> {
    button(text(label.into()).size(15))
        .on_press(msg)
        .width(Length::Fill)
}

/// Fixed-width side button placed next to an input (Send/Preview).
#[must_use]
pub fn fixed_button<'a>(label: impl Into<String>, msg: Message, width: f32) -> Button<'a, Message> {
    button(text(label.into()).width(Length::Fill))
        .on_press(msg)
        .width(Length::Fixed(width))
}

/// Appends rows of `per_row` equal-width buttons for `count` items to `out`.
///
/// The keypad (digits) and the word picker (words) share this exact shape;
/// only the per-item rendering differs. `render` receives the item index so
/// messages like `WordPressed(position)` keep their original meaning.
#[must_use]
pub fn push_indexed_rows<'a>(
    mut out: Column<'a, Message>,
    count: usize,
    per_row: usize,
    render: impl Fn(usize) -> Button<'a, Message>,
) -> Column<'a, Message> {
    let mut start = 0;
    while start < count {
        let mut buttons = row![].spacing(8);
        for index in start..(start + per_row).min(count) {
            buttons = buttons.push(render(index).width(Length::Fill));
        }
        out = out.push(buttons);
        start += per_row;
    }
    out
}

/// One row of equal-width buttons (single-row variant of [`push_indexed_rows`]).
#[must_use]
pub fn button_row<'a, T>(
    items: &[T],
    render: impl Fn(&T) -> Button<'a, Message>,
) -> Row<'a, Message> {
    let mut out = row![].spacing(8);
    for item in items {
        out = out.push(render(item).width(Length::Fill));
    }
    out
}

/// Small footer with version and the panic shortcut reminder.
pub fn footer() -> Element<'static, Message> {
    column![
        rule::horizontal(1),
        text(format!(
            "PHANTOMROOM v{APP_VERSION} · ephemeral — nothing is saved to disk · panic: Ctrl+Shift+Backspace"
        ))
        .size(12),
    ]
    .spacing(8)
    .into()
}
