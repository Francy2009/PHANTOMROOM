//! Leaves in a picture only the picture: no position, date, camera, preview,
//! comment, nor anything after its end.
//!
//! Whoever receives a file rebuilds it from its pixels, but a modified
//! application could read all that arrives: what the other person must not
//! know has to stay on this side.
//!
//! A PNG is written again from its pixels. Of a JPEG or WebP, which would lose
//! quality, only the parts named here are kept, as they are: the way the pixels
//! were compressed can hint at the program or at the camera model, and whoever
//! made the picture may have hidden something in there on purpose. What is in
//! the pixels themselves (a face, a street, a watermark) is out of reach.

use zeroize::Zeroizing;

use crate::cdr::{CdrError, CdrKind, MAX_INPUT_BYTES};
use crate::engine::CdrEngine;

/// The parts of `picture` needed to draw it. When its structure is not clear
/// this is an error: better not to send it than to send too much.
///
/// A PNG goes through the sandbox, which can take seconds.
pub fn strip_metadata(picture: &[u8], kind: CdrKind) -> Result<Zeroizing<Vec<u8>>, CdrError> {
    if kind == CdrKind::Png {
        return rebuild_png(picture);
    }
    // It never grows, which would leave a copy behind: at most there is the
    // last padding of a WebP, if it was missing.
    let mut out = Zeroizing::new(Vec::with_capacity(picture.len() + 1));
    let complete = match kind {
        CdrKind::Jpeg => strip_jpeg(picture, &mut out),
        CdrKind::WebP => strip_webp(picture, &mut out),
        // The sandbox makes a new text by itself, and a PNG is made again above.
        CdrKind::Text | CdrKind::Png => None,
    };
    complete.ok_or(CdrError::Malformed(kind.label()))?;
    Ok(out)
}

/// Goes on only if `condition` holds.
fn check(condition: bool) -> Option<()> {
    condition.then_some(())
}

fn strip_jpeg(mut input: &[u8], out: &mut Vec<u8>) -> Option<()> {
    const START: [u8; 2] = [0xFF, 0xD8];
    const END: [u8; 2] = [0xFF, 0xD9];
    /// How the colours are stored, as Adobe writes it. Only the last byte
    /// says something.
    const ADOBE: &[u8; 15] = b"\xFF\xEE\x00\x0EAdobe\x00\x64\x00\x00\x00\x00";

    check(input.split_off(..2)? == START)?;
    out.extend(START);
    loop {
        // A marker is 0xFF, also repeated, and a code.
        check(*input.split_off_first()? == 0xFF)?;
        let mut code = *input.split_off_first()?;
        while code == 0xFF {
            code = *input.split_off_first()?;
        }
        if [0xFF, code] == END {
            out.extend(END);
            // Here some phones put a video, or a bigger copy of the picture.
            return Some(());
        }
        // The length counts itself too.
        let length = u16::from_be_bytes(*input.first_chunk()?);
        let segment = input.split_off(..usize::from(length))?;
        let contents = segment.get(2..)?;
        match code {
            // Frame, tables, distance between restarts, start of a scan.
            0xC0..=0xC2 | 0xC4 | 0xDB | 0xDD | 0xDA => {
                out.extend([0xFF, code]);
                out.extend(segment);
            }
            0xEE if contents.starts_with(b"Adobe") => {
                out.extend(ADOBE);
                out.push(*contents.get(11)?);
            }
            // Data of the applications (EXIF, XMP, previews…) and comments.
            0xE0..=0xEF | 0xFE => {}
            _ => return None,
        }
        if code == 0xDA {
            let length = scan_length(input)?;
            out.extend(input.split_off(..length)?);
        }
    }
}

/// Length of the compressed data of a scan: up to the first marker that is not
/// a part of them.
fn scan_length(data: &[u8]) -> Option<usize> {
    let mut at = 0;
    loop {
        at += data.get(at..)?.iter().position(|byte| *byte == 0xFF)?;
        match data.get(at + 1)? {
            0x00 | 0xD0..=0xD7 => at += 2,
            0xFF => at += 1,
            _ => return Some(at),
        }
    }
}

/// A new PNG with the pixels of `picture`, as the sandbox reads them. Nothing
/// else of the old file can be in it: unused colours of the palette, data after
/// the last line, or the colour of a pixel that is wholly transparent.
fn rebuild_png(picture: &[u8]) -> Result<Zeroizing<Vec<u8>>, CdrError> {
    let drawn = CdrEngine::sanitize(picture, CdrKind::Png)?;
    let mut pixels = Zeroizing::new(drawn.payload.as_slice().to_vec());
    let mut opaque = true;
    for pixel in pixels.as_chunks_mut::<4>().0 {
        if pixel[3] == 0 {
            pixel.fill(0);
        }
        opaque &= pixel[3] == u8::MAX;
    }
    let color = if opaque {
        // It never grows, which would leave a copy behind.
        let mut rgb = Zeroizing::new(Vec::with_capacity(pixels.len() / 4 * 3));
        for pixel in pixels.as_chunks::<4>().0 {
            rgb.extend_from_slice(&pixel[..3]);
        }
        pixels = rgb;
        png::ColorType::Rgb
    } else {
        png::ColorType::Rgba
    };

    let malformed = |_| CdrError::Malformed(CdrKind::Png.label());
    let mut out = Zeroizing::new(Vec::new());
    let mut encoder = png::Encoder::new(&mut *out, drawn.width, drawn.height);
    encoder.set_color(color);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(malformed)?;
    writer.write_image_data(&pixels).map_err(malformed)?;
    writer.finish().map_err(malformed)?;
    if out.len() > MAX_INPUT_BYTES {
        return Err(CdrError::RebuiltTooLarge);
    }
    Ok(out)
}

fn strip_webp(mut input: &[u8], out: &mut Vec<u8>) -> Option<()> {
    const HEADER: usize = 12;
    /// The only flag of the extended format that is kept.
    const HAS_ALPHA: u8 = 0x10;
    const IS_ANIMATED: u8 = 0x02;

    check(input.split_off(..4)? == b"RIFF")?;
    let size = usize::try_from(u32::from_le_bytes(*input.first_chunk()?)).ok()?;
    // What comes after is not a part of the picture.
    let mut chunks = input.split_off(4..)?.split_off(..size)?;
    check(chunks.split_off(..4)? == b"WEBP")?;
    out.extend(b"RIFF\0\0\0\0WEBP");
    while !chunks.is_empty() {
        let name = chunks.split_off(..4)?;
        let length = chunks.split_off(..4)?;
        let size = usize::try_from(u32::from_le_bytes(*length.first_chunk()?)).ok()?;
        let contents = chunks.split_off(..size)?;
        let padding = size % 2;
        // Some programs forget the last one.
        chunks.split_off(..padding.min(chunks.len()))?;
        match name {
            b"VP8X" => {
                // Flags, three empty bytes, width and height.
                let mut contents: [u8; 10] = contents.try_into().ok()?;
                check(contents[0] & IS_ANIMATED == 0)?;
                contents[0] &= HAS_ALPHA;
                contents[1..4].fill(0);
                out.extend(name);
                out.extend(length);
                out.extend(contents);
            }
            b"VP8 " | b"VP8L" | b"ALPH" => {
                out.extend(name);
                out.extend(length);
                out.extend(contents);
                out.extend(std::iter::repeat_n(0, padding));
            }
            b"ANIM" | b"ANMF" => return None,
            _ => {}
        }
    }
    let size = u32::try_from(out.len() - HEADER + 4).ok()?;
    out[4..8].copy_from_slice(&size.to_le_bytes());
    Some(())
}
