//! The rows that a text takes on the screen.
//!
//! The drawing library can break lines by itself, but then only it knows
//! where. A message could make one of its rows look like the beginning of
//! another message, or of an alarm, and the last rows could stay out of the
//! screen. Here the rows are known: whoever draws them puts its own sign
//! before each one, and shows exactly those that fit.

use std::ops::Range;

use ratatui::buffer::CellWidth;
use unicode_segmentation::UnicodeSegmentation;

/// Longest letter shown with its accents, in bytes. Hundreds of accents on one
/// letter would cover the rows above and below.
const MAX_LETTER: usize = 32;

/// What stands for a tab.
const TAB: &str = "    ";

/// What stands for a letter wider than a whole row.
const TOO_WIDE: &str = "?";

/// What stands for the part of a text that does not fit.
const LEFT_OUT: &str = "…";

/// A letter with its accents.
struct Letter<'a> {
    /// As it is in the text.
    text: &'a str,
    /// What to draw.
    shown: &'a str,
    /// Columns it takes on the screen.
    columns: usize,
}

impl Letter<'_> {
    fn ends_line(&self) -> bool {
        matches!(self.text, "\n" | "\r" | "\r\n")
    }

    fn is_space(&self) -> bool {
        self.text.chars().all(char::is_whitespace)
    }
}

/// The first letter of `text`, for rows of `width` columns.
fn first_letter(text: &str, width: usize) -> Option<Letter<'_>> {
    let bytes = text.as_bytes();
    let first = *bytes.first()?;
    // Almost always: a letter that takes one byte, and no accents after it.
    let is_plain = first.is_ascii() && first != b'\r' && bytes.get(1).is_none_or(u8::is_ascii);
    let letter = if is_plain {
        &text[..1]
    } else {
        text.graphemes(true).next()?
    };
    let shown = if letter == "\t" {
        TAB
    } else if letter.contains(char::is_control) {
        ""
    } else {
        &letter[..letter.floor_char_boundary(MAX_LETTER)]
    };
    let columns = usize::from(shown.cell_width());
    let (shown, columns) = if columns > width {
        (TOO_WIDE, 1)
    } else {
        (shown, columns)
    };
    Some(Letter {
        text: letter,
        shown,
        columns,
    })
}

fn letters(text: &str, width: usize) -> impl Iterator<Item = Letter<'_>> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let letter = first_letter(&text[at..], width)?;
        at += letter.text.len();
        Some(letter)
    })
}

/// Splits a text into rows, between words when there are any. Each row is
/// where it is in the text: [`drawn`] makes what to show of it.
pub struct Rows<'a> {
    text: &'a str,
    /// Where the next row begins, if there is one.
    start: Option<usize>,
    width: usize,
}

impl<'a> Rows<'a> {
    /// The rows of `text`, at most `width` columns wide.
    pub fn new(text: &'a str, width: usize) -> Self {
        Self::starting_at(text, width, 0)
    }

    /// The rows of `text` from the one that begins at `start`.
    fn starting_at(text: &'a str, width: usize, start: usize) -> Self {
        Self {
            text,
            start: Some(start),
            width: width.max(1),
        }
    }
}

impl Iterator for Rows<'_> {
    type Item = Range<usize>;

    fn next(&mut self) -> Option<Range<usize>> {
        let start = self.start.take()?;
        let mut at = start;
        let mut columns = 0;
        // The last space of the row, and where the text goes on after it.
        let mut space = None;
        for letter in letters(&self.text[start..], self.width) {
            let next = at + letter.text.len();
            if letter.ends_line() {
                self.start = Some(next);
                return Some(start..at);
            }
            if columns + letter.columns > self.width {
                // A space that does not fit stays between the two rows.
                let (end, next) = if letter.is_space() {
                    (at, next)
                } else {
                    space.unwrap_or((at, at))
                };
                self.start = Some(next);
                return Some(start..end);
            }
            if letter.is_space() {
                space = Some((at, next));
            }
            columns += letter.columns;
            at = next;
        }
        Some(start..at)
    }
}

/// What to draw of `row`, a part of a text split into rows of `width` columns.
pub fn drawn(row: &str, width: usize) -> String {
    letters(row, width.max(1))
        .map(|letter| letter.shown)
        .collect()
}

/// `text` in one row. If it is too long, what is left out is in the middle:
/// the end of a file name says what the file is.
pub fn one_row(text: &str, width: usize) -> String {
    let letters: Vec<Letter<'_>> = letters(text, width.max(1)).collect();
    let columns = |letters: &[Letter<'_>]| -> usize { letters.iter().map(|l| l.columns).sum() };
    let draw = |letters: &[Letter<'_>]| -> String { letters.iter().map(|l| l.shown).collect() };
    if columns(&letters) <= width {
        return draw(&letters);
    }
    let room = width.saturating_sub(1);
    let mut end = letters.len();
    while end > 0 && columns(&letters[end - 1..]) <= room / 3 {
        end -= 1;
    }
    let room = room - columns(&letters[end..]);
    let mut start = 0;
    while start < end && columns(&letters[..=start]) <= room {
        start += 1;
    }
    format!(
        "{}{LEFT_OUT}{}",
        draw(&letters[..start]),
        draw(&letters[end..])
    )
}

/// The end of `text`, as much as fits in one row.
pub fn end_of(text: &str, width: usize) -> String {
    let letters: Vec<Letter<'_>> = letters(text, width.max(1)).collect();
    let mut room = width;
    let mut start = letters.len();
    while let Some(left) = start
        .checked_sub(1)
        .and_then(|before| room.checked_sub(letters[before].columns))
    {
        room = left;
        start -= 1;
    }
    letters[start..].iter().map(|letter| letter.shown).collect()
}

/// Where the rows of a long text are. Only one in [`RowIndex::STEP`] is kept:
/// a text of 8 MiB can have as many rows.
pub struct RowIndex {
    width: usize,
    count: usize,
    starts: Vec<usize>,
}

impl RowIndex {
    const STEP: usize = 64;

    /// Splits `text` into rows of `width` columns.
    pub fn new(text: &str, width: usize) -> Self {
        let mut starts = Vec::new();
        let mut count = 0;
        for row in Rows::new(text, width) {
            if count % Self::STEP == 0 {
                starts.push(row.start);
            }
            count += 1;
        }
        Self {
            width,
            count,
            starts,
        }
    }

    /// Columns of the rows.
    pub const fn width(&self) -> usize {
        self.width
    }

    /// Number of rows.
    pub const fn count(&self) -> usize {
        self.count
    }

    /// What to draw of `height` rows of `text` from number `first`. The text
    /// is the one given to [`RowIndex::new`].
    pub fn window(&self, text: &str, first: usize, height: usize) -> Vec<String> {
        let Some(&start) = self.starts.get(first / Self::STEP) else {
            return Vec::new();
        };
        Rows::starting_at(text, self.width, start)
            .skip(first % Self::STEP)
            .take(height)
            .map(|row| drawn(&text[row], self.width))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use ratatui::text::Span;

    use super::*;

    fn rows(text: &str, width: usize) -> Vec<String> {
        Rows::new(text, width)
            .map(|row| drawn(&text[row], width))
            .collect()
    }

    #[test]
    fn text_is_split_between_words() {
        assert_eq!(rows("", 5), [""]);
        assert_eq!(rows("uno due tre", 11), ["uno due tre"]);
        assert_eq!(rows("uno due tre", 10), ["uno due", "tre"]);
        assert_eq!(rows("uno due tre", 7), ["uno due", "tre"]);
        assert_eq!(rows("uno due tre", 3), ["uno", "due", "tre"]);
        assert_eq!(rows("lunghissima", 4), ["lung", "hiss", "ima"]);
        assert_eq!(rows("a lunghissima", 4), ["a", "lung", "hiss", "ima"]);
        assert_eq!(rows("a\nb\r\nc\rd\n", 9), ["a", "b", "c", "d", ""]);
        assert_eq!(rows("a\tb", 9), ["a    b"]);
        assert_eq!(rows("日本語", 5), ["日本", "語"]);
        assert_eq!(rows("日本", 1), ["?", "?"]);
    }

    /// Nothing is lost, no row is too wide, and splitting always ends.
    #[test]
    fn every_letter_is_in_a_row() {
        let accents = format!("e{}", "\u{301}".repeat(1_000));
        let pieces = [
            "a",
            " ",
            "  ",
            "parola",
            "\n",
            "\r\n",
            "\t",
            "è",
            "日",
            "👍🏽",
            "\u{FF76}\u{FF9E}",
            "\u{301}",
            "\x1b",
            &accents,
        ];
        for seed in 0..3_000u32 {
            let mut number = seed.wrapping_mul(2_654_435_761);
            let text: String = (0..12)
                .map(|_| {
                    number = number.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    pieces[(number >> 16) as usize % pieces.len()]
                })
                .collect();
            for width in [1, 2, 3, 7, 40] {
                let mut end = 0;
                for row in Rows::new(&text, width) {
                    let between = &text[end..row.start];
                    assert!(
                        matches!(between, "" | " " | "\t" | "\n" | "\r\n" | "\r"),
                        "{between:?} of {text:?} is lost"
                    );
                    end = row.end;
                    let drawn = drawn(&text[row], width);
                    assert!(Span::raw(&drawn).width() <= width, "{drawn:?} > {width}");
                    assert!(!drawn.contains(char::is_control));
                }
                assert_eq!(text[end..].trim_end_matches(['\n', '\r']), "", "{text:?}");
            }
        }
    }

    #[test]
    fn a_letter_has_a_few_accents() {
        let shown = rows(&format!("e{}x", "\u{301}".repeat(1_000)), 10);
        assert_eq!(shown.len(), 1);
        assert!(shown[0].len() <= MAX_LETTER + 1 && shown[0].ends_with('x'));
    }

    #[test]
    fn a_long_name_shows_both_ends() {
        assert_eq!(one_row("foto.png", 8), "foto.png");
        assert_eq!(one_row("una_foto_lunga.png", 10), "una_fo…png");
        assert_eq!(one_row("日本語日本語", 7), "日本…語");
        assert_eq!(one_row("abc", 1), "…");
        for width in 1..40 {
            let row = one_row(&"nome lungo è 日本 ".repeat(5), width);
            assert!(Span::raw(&row).width() <= width, "{row:?} > {width}");
        }
    }

    #[test]
    fn the_end_of_what_is_typed_is_seen() {
        assert_eq!(end_of("ciao", 10), "ciao");
        assert_eq!(end_of("ciao", 4), "ciao");
        assert_eq!(end_of("ciao a tutti", 5), "tutti");
        assert_eq!(end_of("日本語", 5), "本語");
        assert_eq!(end_of("", 5), "");
    }

    #[test]
    fn a_window_shows_the_same_rows() {
        let text: String = (0..500)
            .map(|line| format!("riga {line} {}\n", "parola ".repeat(line % 9)))
            .collect();
        let all = rows(&text, 20);
        let index = RowIndex::new(&text, 20);
        assert_eq!(index.count(), all.len());
        for first in (0..all.len()).step_by(37) {
            let last = (first + 15).min(all.len());
            assert_eq!(index.window(&text, first, 15), all[first..last]);
        }
        assert!(index.window(&text, all.len() + 64, 15).is_empty());
    }
}
