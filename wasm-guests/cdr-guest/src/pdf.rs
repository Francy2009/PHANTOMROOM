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
const SAME_PLACE: f64 = 0.2;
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

#[derive(Default)]
struct Extractor {
    text: Zeroizing<String>,
    area: Rect,
    /// Where the last character ended, on this page.
    end: Option<Point>,
    /// The last run, to recognise one that is drawn twice.
    last: Vec<Letter>,
    known: usize,
    unknown: usize,
}

impl Extractor {
    fn page(&mut self, area: Rect) {
        if !self.text.is_empty() {
            self.text.push_str("\n\n");
        }
        self.area = area;
        self.end = None;
        self.last.clear();
    }

    fn put(&mut self, glyph: &PositionedGlyph<'_>, whole: Affine, letter: &Letter) {
        let along = whole * Point::new(EM, 0.0) - whole * Point::ORIGIN;
        let size = (whole * Point::new(0.0, EM) - whole * Point::ORIGIN).hypot();
        let length = along.hypot();
        if !(size > 0.0 && length > 0.0 && size.is_finite() && length.is_finite()) {
            return;
        }
        if let Some(end) = self.end {
            self.separate((letter.at - end) / size, along / length);
        }
        let advance = match &**glyph {
            Glyph::Outline(outline) => outline.advance_width(),
            Glyph::Type3(drawn) => drawn.advance_width(),
        };
        self.end = Some(letter.at + along * (f64::from(advance.unwrap_or(500.0)) / EM));
        if letter.text.is_empty() {
            self.unknown += 1;
            self.text.push(char::REPLACEMENT_CHARACTER);
        } else if letter.text.trim().is_empty() {
            self.space(' ');
        } else {
            self.known += 1;
            self.text.push_str(&letter.text);
        }
    }

    /// Writes what stands between two characters at this distance.
    fn separate(&mut self, distance: Vec2, direction: Vec2) {
        let forward = distance.dot(direction);
        let across = distance.cross(direction).abs();
        if across > NEXT_PARAGRAPH {
            self.text.push_str("\n\n");
        } else if across > SAME_LINE || forward < -BACKWARDS {
            self.text.push('\n');
        } else if forward > WIDE_GAP {
            self.space('\t');
        } else if forward > SPACE {
            self.space(' ');
        }
    }

    fn space(&mut self, space: char) {
        if !self.text.ends_with(char::is_whitespace) {
            self.text.push(space);
        }
    }
}

impl<'a> Device<'a> for Extractor {
    fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, props: DrawProps<'a>, _: &DrawMode) {
        // A form that calls itself can write a lot from very little.
        if self.text.len() > MAX_DOCUMENT_TEXT {
            return;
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
                self.put(glyph, *whole, letter);
            }
        }
        self.last = letters.into_iter().map(|(_, _, letter)| letter).collect();
    }

    fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {}
    fn push_clip_path(&mut self, _: &ClipPath) {}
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
