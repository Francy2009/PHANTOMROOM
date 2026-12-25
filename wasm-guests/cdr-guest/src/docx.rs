//! The text of a DOCX document (WordprocessingML).
//!
//! Only what is read on the page leaves: not the author, the comments, the
//! deleted text of the revisions, the hidden text, the names of the files.
//! Entities are never expanded beyond the five of XML and the numeric ones.

use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use zeroize::Zeroizing;

use crate::zip::{has, member};

/// Longest part that is read, unpacked. A page of text takes some tens of
/// kilobytes; the memory of the sandbox has to hold the archive and the text
/// too.
const MAX_PART: usize = 20 * 1024 * 1024;
const MAX_RELATIONS: usize = 64 * 1024;
const USUAL_PART: &str = "word/document.xml";
/// Deepest list whose indentation is shown.
const MAX_INDENT: usize = 8;

pub fn text(archive: &[u8]) -> Option<Zeroizing<String>> {
    let main = main_part(archive).unwrap_or_else(|| USUAL_PART.to_owned());
    let folder = main.rsplit_once('/').map_or("", |(folder, _)| folder);
    let mut out = Zeroizing::new(String::new());
    append(&member(archive, &main, MAX_PART)?, &mut out)?;
    for notes in ["footnotes.xml", "endnotes.xml"] {
        // Most documents have none; one that cannot be read is an error.
        let name = format!("{folder}/{notes}");
        if has(archive, &name) {
            out.push_str("\n\n");
            append(&member(archive, &name, MAX_PART)?, &mut out)?;
        }
    }
    Some(out)
}

/// Where the document is: nearly always in [`USUAL_PART`].
fn main_part(archive: &[u8]) -> Option<String> {
    let relations = member(archive, "_rels/.rels", MAX_RELATIONS)?;
    let mut reader = Reader::from_str(without_mark(&relations)?);
    loop {
        match reader.read_event().ok()? {
            Event::Start(tag) | Event::Empty(tag)
                if attribute(&tag, "Type")
                    .is_some_and(|kind| kind.ends_with("/officeDocument")) =>
            {
                return attribute(&tag, "Target")
                    .map(|target| target.trim_start_matches('/').to_owned());
            }
            Event::Eof => return None,
            _ => {}
        }
    }
}

fn without_mark(part: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(part).ok()?;
    Some(text.strip_prefix('\u{FEFF}').unwrap_or(text))
}

/// The value of an attribute, whatever the prefix of its name.
fn attribute(tag: &BytesStart<'_>, name: &str) -> Option<String> {
    tag.attributes()
        .flatten()
        .find(|attribute| attribute.key.local_name().as_ref() == name)
        .map(|attribute| attribute.value.to_string())
}

/// Whether a property such as `<w:vanish/>` is on.
fn is_on(tag: &BytesStart<'_>) -> bool {
    !attribute(tag, "val").is_some_and(|value| matches!(value.as_str(), "0" | "false" | "off"))
}

/// What is known of the paragraph and of the run that are being read.
#[derive(Default)]
struct Place {
    /// Elements open inside one that is skipped, that one included.
    skipped: usize,
    /// Cells open: a paragraph in a cell does not end the line.
    cells: usize,
    in_text: bool,
    /// Where the text of the run starts, to take it back if it is hidden: a
    /// box can have a paragraph with other runs inside a run.
    runs: Vec<(usize, bool)>,
    in_paragraph_properties: bool,
}

fn append(part: &[u8], out: &mut String) -> Option<()> {
    let mut reader = Reader::from_str(without_mark(part)?);
    let mut place = Place::default();
    loop {
        // An empty element is one that opens and closes at once.
        match reader.read_event().ok()? {
            Event::Start(tag) => open(&tag, &mut place, out),
            Event::Empty(tag) => {
                open(&tag, &mut place, out);
                close(tag.local_name().as_ref(), &mut place, out);
            }
            Event::End(tag) => close(tag.local_name().as_ref(), &mut place, out),
            Event::Text(text) if place.in_text && place.skipped == 0 => out.push_str(&text),
            Event::CData(text) if place.in_text && place.skipped == 0 => out.push_str(&text),
            Event::GeneralRef(name) if place.in_text && place.skipped == 0 => {
                let character = match &*name {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "quot" => '"',
                    "apos" => '\'',
                    _ => name.resolve_char_ref().ok()??,
                };
                out.push(character);
            }
            Event::Eof => return Some(()),
            _ => {}
        }
    }
}

fn open(tag: &BytesStart<'_>, place: &mut Place, out: &mut String) {
    if place.skipped > 0 {
        place.skipped += 1;
        return;
    }
    match tag.local_name().as_ref() {
        // Deleted or moved elsewhere by a revision, and the copy of a drawing
        // for old programs.
        "del" | "moveFrom" | "Fallback" => place.skipped = 1,
        // The lines that separate the notes from the page.
        "footnote" | "endnote" if attribute(tag, "type").is_some() => place.skipped = 1,
        "footnote" | "endnote" => mark(tag, out),
        "footnoteReference" | "endnoteReference" => mark(tag, out),
        "pPr" => place.in_paragraph_properties = true,
        "numPr" => out.push_str("- "),
        "ilvl" if place.in_paragraph_properties => {
            let level = attribute(tag, "val").and_then(|level| level.parse().ok());
            let indent = "  ".repeat(level.unwrap_or(0).min(MAX_INDENT));
            if out.ends_with("- ") {
                out.insert_str(out.len() - 2, &indent);
            }
        }
        "r" => place.runs.push((out.len(), false)),
        "vanish" if !place.in_paragraph_properties && is_on(tag) => {
            if let Some((_, hidden)) = place.runs.last_mut() {
                *hidden = true;
            }
        }
        "t" => place.in_text = true,
        "tab" | "ptab" if !place.in_paragraph_properties => out.push('\t'),
        "br" | "cr" => out.push(if place.cells > 0 { ' ' } else { '\n' }),
        "noBreakHyphen" => out.push('-'),
        "tc" => place.cells += 1,
        _ => {}
    }
}

/// The number of a note, where it is called and where it is written.
fn mark(tag: &BytesStart<'_>, out: &mut String) {
    if let Some(id) = attribute(tag, "id") {
        out.push('[');
        out.extend(id.chars().filter(char::is_ascii_digit).take(9));
        out.push(']');
    }
}

fn close(name: &str, place: &mut Place, out: &mut String) {
    if place.skipped > 0 {
        place.skipped -= 1;
        return;
    }
    match name {
        "pPr" => place.in_paragraph_properties = false,
        "r" => {
            if let Some((start, true)) = place.runs.pop() {
                // What a table inside the run took back may have been before it.
                out.truncate(out.floor_char_boundary(start));
            }
        }
        "t" => place.in_text = false,
        "p" => out.push(if place.cells > 0 { ' ' } else { '\n' }),
        "tc" => {
            place.cells = place.cells.saturating_sub(1);
            out.push_str("| ");
        }
        "tr" => {
            // The last cell has nothing after it.
            if out.ends_with("| ") {
                out.truncate(out.len() - 2);
            }
            out.push(if place.cells > 0 { ' ' } else { '\n' });
        }
        _ => {}
    }
}
