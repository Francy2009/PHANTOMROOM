//! The text of a PDF.
//!
//! A PDF does not hold lines and words, but characters with a place on the
//! page. They are read in the order in which the page draws them, which is the
//! order of reading for what the usual programs write, and the spaces come
//! from the distances. Scripts, forms to submit, attachments and links are
//! never looked at, and images are never decoded.

use hayro_cmap::BfString;
use hayro_interpret::font::{Glyph, GlyphRun, PositionedGlyph};
use hayro_interpret::{
    interpret_page, BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image,
    ImageDrawProps, InterpreterCache, InterpreterSettings, SoftMask,
};
use hayro_syntax::Pdf;
use kurbo::{Affine, BezPath, Point, Rect, Vec2};
use zeroize::Zeroizing;

use crate::MAX_DOCUMENT_TEXT;

/// Distances in parts of the height of the characters.
const SPACE: f64 = 0.15;
const SAME_LINE: f64 = 0.5;
const BACKWARDS: f64 = 0.5;
const NEXT_PARAGRAPH: f64 = 1.8;
const WIDE_GAP: f64 = 2.5;
const SAME_PLACE: f64 = 0.1;
/// An exponent is smaller than what it follows, and not on the same line.
const SMALLER: f64 = 0.85;
const OFF_THE_LINE: f64 = 0.1;
/// Forms and clippings of a document that is read outside the sandbox, as the
/// fuzzing does. A form that draws itself in a roundabout way would not end:
/// in the sandbox it is the fuel that stops it.
const MAX_CLIPS: usize = if cfg!(target_arch = "wasm32") {
    usize::MAX
} else {
    500
};
/// Units of a font in the height of a character.
const EM: f64 = 1000.0;

pub fn text(input: &[u8]) -> Option<Zeroizing<String>> {
    // A document with a password gives an error here.
    let pdf = Pdf::new(input.to_vec()).ok()?;
    let mut out = Extractor::default();
    for page in pdf.pages().iter() {
        // A cache for each page: with one for all of them the fonts of a long
        // document would fill the memory.
        let cache = InterpreterCache::new();
        let (width, height) = page.render_dimensions();
        let area = Rect::new(0.0, 0.0, width.into(), height.into());
        let start = Affine::new(page.initial_transform(true).as_coeffs());
        let settings = InterpreterSettings::default();
        let mut context = Context::new(start, area, &cache, pdf.xref(), settings);
        out.page(area);
        interpret_page(page, &mut context, &mut out);
        if out.text.len() > MAX_DOCUMENT_TEXT {
            return None;
        }
    }
    // The document does not explain its characters: what is left is not a text.
    if out.unknown > out.known / 4 {
        out.text.clear();
    }
    Some(out.text)
}

#[derive(Clone, PartialEq)]
struct Letter {
    text: String,
    at: Point,
}

/// How a character lies on the page.
#[derive(Clone, Copy)]
struct Pose {
    at: Point,
    /// Where the line goes, and where the character is high: one long.
    along: Vec2,
    up: Vec2,
    height: f64,
}

impl Pose {
    fn new(whole: Affine) -> Option<Self> {
        let at = whole * Point::ORIGIN;
        let along = whole * Point::new(EM, 0.0) - at;
        let up = whole * Point::new(0.0, EM) - at;
        let (length, height) = (along.hypot(), up.hypot());
        let good = |value: f64| value > 0.0 && value.is_finite();
        (good(length) && good(height)).then(|| Self {
            at,
            along: along / length,
            up: up / height,
            height,
        })
    }
}

/// The interpreter of the pages can only be stopped from inside like this. It
/// ends the sandbox, which then refuses the document.
fn too_long() -> ! {
    std::panic::resume_unwind(Box::new(()))
}

/// Whether it is only space: what is not known is not.
fn is_blank(text: &str) -> bool {
    !text.is_empty() && text.trim().is_empty()
}

#[derive(Default)]
struct Extractor {
    text: Zeroizing<String>,
    area: Rect,
    /// Where the last character ended, on this page.
    end: Point,
    /// The last character that is on the line and not above or below it.
    line: Option<Pose>,
    /// `^` or `_` while the characters are above or below the line.
    script: Option<char>,
    /// The last run, to recognise one that is drawn twice.
    last: Vec<Letter>,
    /// See [`MAX_CLIPS`].
    clips: usize,
    known: usize,
    unknown: usize,
}

impl Extractor {
    fn page(&mut self, area: Rect) {
        if !self.text.is_empty() {
            self.text.push_str("\n\n");
        }
        self.area = area;
        self.line = None;
        self.script = None;
        self.last.clear();
    }

    fn put(&mut self, glyph: &PositionedGlyph<'_>, whole: Affine, text: &str) {
        let Some(pose) = Pose::new(whole) else {
            return;
        };
        self.separate(&pose, text);
        let advance = match &**glyph {
            Glyph::Outline(outline) => outline.advance_width(),
            Glyph::Type3(drawn) => drawn.advance_width(),
        };
        self.end = whole * Point::new(f64::from(advance.unwrap_or(500.0)), 0.0);
        if is_blank(text) {
            self.space(' ');
        } else if text.is_empty() || text.contains(char::is_control) {
            self.unknown = self.unknown.saturating_add(1);
            self.text.push(char::REPLACEMENT_CHARACTER);
        } else {
            self.known = self.known.saturating_add(1);
            self.text.push_str(text);
        }
    }

    /// Writes what stands between the last character and this one.
    fn separate(&mut self, pose: &Pose, text: &str) {
        let Some(line) = self.line else {
            self.line = Some(*pose);
            return;
        };
        let height = line.height.max(pose.height);
        let raised = (pose.at - line.at).dot(line.up) / height;
        let forward = (pose.at - self.end).dot(pose.along) / height;
        // Written so that what is not a number is not on this line.
        let here = raised.abs() <= SAME_LINE && forward >= -BACKWARDS;
        if !here {
            let far = raised.abs() > NEXT_PARAGRAPH;
            self.text.push_str(if far { "\n\n" } else { "\n" });
        } else if forward > WIDE_GAP {
            self.space('\t');
        } else if forward > SPACE {
            self.space(' ');
        }
        let off = here && raised.abs() > OFF_THE_LINE;
        if off && pose.height < line.height * SMALLER {
            // 10 with a 6 above the line is not 106.
            let sign = if raised > 0.0 { '^' } else { '_' };
            if !is_blank(text) && self.script != Some(sign) {
                self.text.push(sign);
                self.script = Some(sign);
            }
            return;
        }
        // Nor is a 1 above the line before a 10 a 110.
        let back = self.script.is_some() || (off && line.height < pose.height * SMALLER);
        if back && self.text.ends_with(char::is_numeric) && text.starts_with(char::is_numeric) {
            self.text.push(' ');
        }
        self.script = None;
        self.line = Some(*pose);
    }

    fn space(&mut self, space: char) {
        if !self.text.ends_with(char::is_whitespace) {
            self.text.push(space);
        }
    }
}

impl<'a> Device<'a> for Extractor {
    fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, props: DrawProps<'a>, _: &DrawMode) {
        // A form that is drawn many times can write a lot from very little.
        if self.text.len() > MAX_DOCUMENT_TEXT {
            too_long();
        }
        let mut letters = Vec::with_capacity(run.glyphs().len());
        for glyph in run.glyphs() {
            let whole = props.transform * glyph.transform();
            let text = match glyph.as_unicode() {
                Some(BfString::Char(character)) => character.to_string(),
                Some(BfString::String(text)) => text,
                None => String::new(),
            };
            let at = whole * Point::ORIGIN;
            letters.push((glyph, whole, Letter { text, at }));
        }
        // The outline after the inside, or a second time to look bold.
        let size = letters.first().map_or(0.0, |(_, whole, _)| {
            (*whole * Point::new(0.0, EM) - *whole * Point::ORIGIN).hypot()
        });
        let again = letters.len() == self.last.len()
            && letters.iter().zip(&self.last).all(|((_, _, new), old)| {
                new.text == old.text && new.at.distance(old.at) <= size * SAME_PLACE
            });
        if again {
            return;
        }
        for (glyph, whole, letter) in &letters {
            // What is outside the page is not seen by whoever sends it.
            if self.area.contains(letter.at) {
                self.put(glyph, *whole, &letter.text);
            }
        }
        self.last = letters.into_iter().map(|(_, _, letter)| letter).collect();
    }

    fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {}
    fn push_clip_path(&mut self, _: &ClipPath) {
        self.clips = self.clips.saturating_add(1);
        if self.clips == MAX_CLIPS {
            too_long();
        }
    }
    fn push_transparency_group(
        &mut self,
        _: f32,
        _: Option<SoftMask<'a>>,
        _: BlendMode,
        _: bool,
        _: bool,
    ) {
    }
    fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
    fn pop_clip(&mut self) {}
    fn pop_transparency_group(&mut self) {}
}
