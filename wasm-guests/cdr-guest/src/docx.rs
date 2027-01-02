//! The text of a DOCX document (WordprocessingML).
//!
//! Only what is read on the page leaves: not the author, the comments, the
//! deleted text of the revisions, what is marked as hidden, the names of files.
//! Entities are never expanded beyond the five of XML and the numeric ones.

use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;
use zeroize::Zeroizing;

use crate::zip::{has, member};

/// Longest part that is read, unpacked. A page of text takes some tens of
/// kilobytes; the memory of the sandbox has to hold the archive and the text
/// too.
const MAX_PART: usize = 20 * 1024 * 1024;
const MAX_RELATIONS: usize = 1024 * 1024;
/// What stands for a formula.
const FORMULA: &str = "[formula]";
/// Deepest list whose indentation is shown.
const MAX_INDENT: usize = 8;

pub fn text(archive: &[u8]) -> Option<Zeroizing<String>> {
    let main = related(archive, "", "", "officeDocument", "word/document.xml");
    let (folder, file) = main.rsplit_once('/').unwrap_or(("", &main));
    let mut out = Zeroizing::new(String::new());
    let mut notes = Vec::new();
    append(
        &member(archive, &main, MAX_PART)?,
        "document",
        &mut notes,
        &mut out,
    )?;
    for root in ["footnotes", "endnotes"] {
        // Most documents have none; one that cannot be read is an error.
        let name = related(archive, folder, file, root, &format!("{root}.xml"));
        if !notes.is_empty() && has(archive, &name) {
            out.push_str("\n\n");
            append(
                &member(archive, &name, MAX_PART)?,
                root,
                &mut notes,
                &mut out,
            )?;
        }
    }
    Some(out)
}

/// The part that has this relation with `file`, which is in `folder`: some
/// programs call it `document2.xml`. If the archive does not say, the `usual`.
fn related(archive: &[u8], folder: &str, file: &str, kind: &str, usual: &str) -> String {
    let relations = in_folder(folder, &format!("_rels/{file}.rels"));
    let target = member(archive, &relations, MAX_RELATIONS)
        .and_then(|relations| target_of(&relations, kind));
    in_folder(folder, target.as_deref().unwrap_or(usual))
}

fn target_of(relations: &[u8], kind: &str) -> Option<String> {
    let mut reader = Reader::from_str(without_mark(relations)?);
    loop {
        match reader.read_event().ok()? {
            Event::Start(tag) | Event::Empty(tag)
                if attribute(&tag, "Type")
                    .is_some_and(|found| found.rsplit('/').next() == Some(kind)) =>
            {
                return attribute(&tag, "Target");
            }
            Event::Eof => return None,
            _ => {}
        }
    }
}

/// The whole name of a part, which can start from the top of the archive.
fn in_folder(folder: &str, name: &str) -> String {
    match name.strip_prefix('/') {
        Some(whole) => whole.to_owned(),
        None if folder.is_empty() => name.to_owned(),
        None => format!("{folder}/{name}"),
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

/// A run: some text with the same look.
struct Run {
    /// Where its text starts, to take it back if it is hidden.
    start: usize,
    /// Notes called before it, for the same reason.
    notes: usize,
    hidden: bool,
    /// `^` or `_` if it stands above or below the line.
    script: Option<char>,
}

/// What is known of the place that is being read.
#[derive(Default)]
struct Place {
    /// Elements open inside one that is skipped, that one included.
    skipped: usize,
    /// Cells open: a paragraph in a cell does not end the line.
    cells: usize,
    in_text: bool,
    /// Runs open: a box can have a paragraph with other runs inside a run.
    runs: Vec<Run>,
    /// How the last run stood, not to repeat the sign if it goes on.
    script: Option<char>,
    in_paragraph_properties: bool,
    /// How deep the paragraph is in a list, if it is in one.
    list: Option<usize>,
}

/// Adds the text of a part, which must have this `root`. `notes` are those
/// called so far: their place is their number.
fn append(part: &[u8], root: &str, notes: &mut Vec<String>, out: &mut String) -> Option<()> {
    let mut reader = Reader::from_str(without_mark(part)?);
    let mut place = Place::default();
    let mut root = Some(root);
    loop {
        let event = reader.read_event().ok()?;
        if let Event::Start(tag) | Event::Empty(tag) = &event {
            // A spreadsheet, or something else that is in an archive too.
            if root
                .take()
                .is_some_and(|root| tag.local_name().as_ref() != root)
            {
                return None;
            }
        }
        match event {
            Event::Start(tag) => open(&tag, &mut place, notes, out),
            // An empty element is one that opens and closes at once.
            Event::Empty(tag) => {
                open(&tag, &mut place, notes, out);
                close(tag.local_name().as_ref(), &mut place, notes, out);
            }
            Event::End(tag) => close(tag.local_name().as_ref(), &mut place, notes, out),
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

fn open(tag: &BytesStart<'_>, place: &mut Place, notes: &mut Vec<String>, out: &mut String) {
    if place.skipped > 0 {
        place.skipped = place.skipped.saturating_add(1);
        return;
    }
    match tag.local_name().as_ref() {
        // Deleted or moved elsewhere by a revision, and the copy of a drawing
        // for old programs.
        "del" | "moveFrom" | "Fallback" => place.skipped = 1,
        // How a run or a paragraph looked before a revision.
        name if name.ends_with("Change") => place.skipped = 1,
        // In a line of text a fraction would become another number.
        "oMath" => {
            out.push_str(FORMULA);
            place.skipped = 1;
        }
        name @ ("footnote" | "endnote") => {
            // Those that nobody calls are not on the page: the lines above the
            // notes, and the notes of a text that was deleted.
            match number_of(name, tag, notes) {
                Some(number) => mark(number, out),
                None => place.skipped = 1,
            }
        }
        name @ ("footnoteReference" | "endnoteReference") => {
            let kind = name.trim_end_matches("Reference");
            let number = number_of(kind, tag, notes).unwrap_or_else(|| {
                notes.push(key_of(kind, tag));
                notes.len()
            });
            mark(number, out);
        }
        "pPr" => place.in_paragraph_properties = true,
        "numPr" if place.in_paragraph_properties => place.list = Some(0),
        "ilvl" if place.list.is_some() => {
            let level = attribute(tag, "val").and_then(|level| level.parse().ok());
            place.list = Some(level.unwrap_or(0).min(MAX_INDENT));
        }
        // Taken out of the list that its style puts it in.
        "numId" if attribute(tag, "val").as_deref() == Some("0") => place.list = None,
        "r" => place.runs.push(Run {
            start: out.len(),
            notes: notes.len(),
            hidden: false,
            script: None,
        }),
        "vanish" if !place.in_paragraph_properties => {
            if let Some(run) = place.runs.last_mut() {
                run.hidden = is_on(tag);
            }
        }
        "vertAlign" if !place.in_paragraph_properties => {
            if let Some(run) = place.runs.last_mut() {
                run.script = match attribute(tag, "val").as_deref() {
                    Some("superscript") => Some('^'),
                    Some("subscript") => Some('_'),
                    _ => None,
                };
            }
        }
        "t" => place.in_text = true,
        "tab" | "ptab" if !place.in_paragraph_properties => out.push('\t'),
        "br" | "cr" => out.push(if place.cells > 0 { ' ' } else { '\n' }),
        "noBreakHyphen" => out.push('-'),
        // A drawing of a font of symbols: it could be a box with a cross.
        "sym" => out.push(char::REPLACEMENT_CHARACTER),
        "tc" => place.cells = place.cells.saturating_add(1),
        _ => {}
    }
}

/// What tells a note from the others.
fn key_of(kind: &str, tag: &BytesStart<'_>) -> String {
    format!("{kind} {}", attribute(tag, "id").unwrap_or_default())
}

/// The number of a note that was called.
fn number_of(kind: &str, tag: &BytesStart<'_>, notes: &[String]) -> Option<usize> {
    let key = key_of(kind, tag);
    notes.iter().position(|note| *note == key)?.checked_add(1)
}

/// The number of a note, where it is called and where it is written.
fn mark(number: usize, out: &mut String) {
    out.push_str(&format!("[{number}]"));
}

fn close(name: &str, place: &mut Place, notes: &mut Vec<String>, out: &mut String) {
    if place.skipped > 0 {
        place.skipped = place.skipped.saturating_sub(1);
        return;
    }
    match name {
        "pPr" => {
            place.in_paragraph_properties = false;
            if let Some(level) = place.list.take() {
                out.push_str(&"  ".repeat(level));
                out.push_str("- ");
            }
        }
        "r" => {
            if let Some(run) = place.runs.pop() {
                close_run(&run, place, notes, out);
            }
        }
        "t" => place.in_text = false,
        "p" => {
            place.script = None;
            out.push(if place.cells > 0 { ' ' } else { '\n' });
        }
        "tc" => {
            place.cells = place.cells.saturating_sub(1);
            out.push_str("| ");
        }
        "tr" => {
            // The last cell has nothing after it.
            if let Some(end) = out.strip_suffix("| ").map(str::len) {
                out.truncate(end);
            }
            out.push(if place.cells > 0 { ' ' } else { '\n' });
        }
        _ => {}
    }
}

fn close_run(run: &Run, place: &mut Place, notes: &mut Vec<String>, out: &mut String) {
    // What a table inside the run took back may have been before it.
    let start = out.floor_char_boundary(run.start);
    if run.hidden {
        out.truncate(start);
        notes.truncate(run.notes);
    } else if start < out.len() {
        let (before, text) = out.split_at(start);
        let sign = match run.script {
            same if same == place.script => None,
            // 10 with a 6 above the line is not 106. The number of a note has
            // its own sign.
            Some(sign) => (!text.starts_with('[')).then_some(sign),
            // Nor is a 1 above the line before a 10 a 110.
            None => (before.ends_with(char::is_numeric) && text.starts_with(char::is_numeric))
                .then_some(' '),
        };
        if let Some(sign) = sign {
            out.insert(start, sign);
        }
        place.script = run.script;
    }
}
