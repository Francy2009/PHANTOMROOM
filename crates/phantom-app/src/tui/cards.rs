//! How the conversation shows the files of the other person.
//!
//! A file that is arriving has a place of its own under the conversation, and
//! one that has arrived is a card among the messages. Both have a fixed number
//! of rows, and the name, which the other person chooses, has one to itself or
//! the end of one: it cannot take the place of what this application says.

use phantom_net::IncomingFile;
use phantom_wasm_cdr::CdrKind;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

use super::kind_label;
use super::rows::one_row;
use super::view::{ACCENT, DANGER, DIM, OK};
use crate::app_state::{FileCard, FileEntry};

/// Rows of a card.
pub const CARD_ROWS: usize = 3;

/// Rows of what is said about a file that is arriving.
pub const INCOMING_ROWS: usize = 2;

/// Columns of the bar that fills up while a file arrives.
const BAR: usize = 20;

/// The file `card` speaks about and its number, if it was kept.
fn kept(card: FileCard, files: &[FileEntry]) -> Option<(usize, &FileEntry)> {
    let FileCard::Kept(id) = card else {
        return None;
    };
    let index = files.iter().position(|file| file.id == id)?;
    Some((index + 1, &files[index]))
}

/// The card is about a file that nobody has looked at yet.
pub fn is_new(card: FileCard, files: &[FileEntry]) -> bool {
    kept(card, files).is_some_and(|(_, file)| file.is_new())
}

/// The rows of a card, `width` columns wide: what happened, the name of the
/// file, and what can be done.
pub fn card_rows(
    card: FileCard,
    name: &str,
    files: &[FileEntry],
    width: usize,
) -> [Line<'static>; CARD_ROWS] {
    let (badge, badge_style, about, action, action_style) = match (card, kept(card, files)) {
        (_, Some((number, file))) => {
            let (about, action) = match file.kind {
                CdrKind::Text => (
                    format!("testo · {}", size_label(file.size)),
                    format!("▶ scrivi /apri {number} per leggerlo"),
                ),
                CdrKind::Png | CdrKind::Jpeg | CdrKind::WebP => (
                    kind_label(file.kind, file.width, file.height),
                    format!("▶ /apri {number} (solo le dimensioni)"),
                ),
            };
            if file.is_new() {
                let badge = Style::new().fg(Color::Black).bg(OK).bold();
                let action_style = Style::new().fg(ACCENT).bold();
                (" NUOVO FILE ", badge, about, action, action_style)
            } else {
                let dim = Style::new().fg(DIM);
                ("FILE", Style::new().fg(OK).bold(), about, action, dim)
            }
        }
        (card, None) => {
            let reason = match card {
                FileCard::Missed(reason) => reason,
                FileCard::Kept(_) => "non c'è più",
            };
            let badge = Style::new().fg(Color::Black).bg(DANGER).bold();
            let action = format!("✗ {reason}");
            let action_style = Style::new().fg(DANGER);
            (
                " FILE NON ARRIVATO ",
                badge,
                String::new(),
                action,
                action_style,
            )
        }
    };
    let badge = one_row(badge, width);
    let left = width.saturating_sub(Span::raw(&badge).width() + 1);
    [
        Line::from(vec![
            Span::styled(badge, badge_style),
            Span::raw(" "),
            Span::raw(one_row(&about, left)),
        ]),
        Line::from(Span::styled(
            one_row(name, width),
            Style::new().add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(one_row(&action, width), action_style)),
    ]
}

/// What is said about a file while it arrives, `width` columns wide.
pub fn incoming_rows(
    file: &IncomingFile,
    spinner: &str,
    width: usize,
) -> [Line<'static>; INCOMING_ROWS] {
    const TITLE: &str = "Sta arrivando un file: ";
    let percent = file.percent();
    let filled = BAR * usize::from(percent) / 100;
    let state = if percent == 100 {
        " arrivato, lo controllo".to_owned()
    } else {
        format!(" {percent}% di {}", size_label(file.size))
    };
    let accent = Style::new().fg(ACCENT).bold();
    let start = format!(" {spinner} {TITLE}");
    let left = width.saturating_sub(Span::raw(&start).width());
    [
        Line::from(vec![
            Span::styled(start, accent),
            Span::raw(one_row(&file.name, left)),
        ]),
        Line::from(vec![
            Span::styled(format!("   {}", "█".repeat(filled)), accent),
            Span::styled("░".repeat(BAR - filled), Style::new().fg(DIM)),
            Span::raw(state),
        ]),
    ]
}

/// A size as people say it: "812 byte", "1,2 KiB".
fn size_label(bytes: usize) -> String {
    const KIB: usize = 1024;
    const MIB: usize = KIB * KIB;
    // Tenths, rounded down.
    let tenths = |unit: usize| (bytes / unit, bytes % unit * 10 / unit);
    match bytes {
        0..KIB => format!("{bytes} byte"),
        KIB..MIB => {
            let (whole, tenth) = tenths(KIB);
            format!("{whole},{tenth} KiB")
        }
        _ => {
            let (whole, tenth) = tenths(MIB);
            format!("{whole},{tenth} MiB")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_said_as_people_do() {
        for (bytes, said) in [
            (0, "0 byte"),
            (1_023, "1023 byte"),
            (1_024, "1,0 KiB"),
            (1_300, "1,2 KiB"),
            (1_048_575, "1023,9 KiB"),
            (8 * 1_048_576, "8,0 MiB"),
        ] {
            assert_eq!(size_label(bytes), said);
        }
    }

    /// Any name, on any screen: no row is wider than what there is.
    #[test]
    fn nothing_goes_out_of_its_row() {
        // The conversation of a terminal of 80 columns.
        const SMALL: usize = 46;
        let long = "foto 日本 ".repeat(20);
        for name in ["a", long.as_str()] {
            for width in 1..60 {
                let card = FileCard::Missed("interrotto: fattelo rimandare");
                for row in card_rows(card, name, &[], width) {
                    // The space after the badge may be left out of the screen.
                    assert!(row.width() <= width + 1, "{row:?} > {width}");
                }
            }
            for (received, size) in [(0, 1_023), (1_048_574, 1_048_575), (9, 9), (0, 0)] {
                let incoming = IncomingFile {
                    name: name.to_owned(),
                    kind: CdrKind::Text,
                    size,
                    received,
                };
                for row in incoming_rows(&incoming, "⠋", SMALL) {
                    assert!(row.width() <= SMALL, "{row:?}");
                }
            }
        }
    }
}
