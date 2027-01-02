//! PHANTOMROOM Content Disarm and Reconstruction guest.
//!
//! Compiled for `wasm32-unknown-unknown` without WASI. The module has no
//! filesystem, network, clock or environment imports. The host writes the
//! input into a guest-owned `Vec`, calls [`phantom_process`], and reads the
//! sanitised output from another guest-owned `Vec`. Sensitive wire buffers and
//! decoded byte buffers use `Zeroizing` and are wiped when dropped.
//!
//! Output envelope:
//!
//! ```text
//! "CDR1" | kind (u8: 0=text, 1=rgba8) | width u32 LE | height u32 LE | payload
//! ```
#![forbid(unsafe_code)]

mod docx;
mod pdf;
mod zip;

use std::sync::{Mutex, MutexGuard};

use zeroize::Zeroizing;

const KIND_TEXT: u32 = 0;
const KIND_PNG: u32 = 1;
const KIND_JPEG: u32 = 2;
const KIND_WEBP: u32 = 3;
const KIND_PDF: u32 = 4;
const KIND_DOCX: u32 = 5;

const MAX_INPUT: usize = 8 * 1024 * 1024;
const MAX_OUTPUT: usize = 64 * 1024 * 1024;
const MAX_IMAGE_DIMENSION: u32 = 4096;
/// The text of a document has to be sent: no longer than a file can be.
const MAX_DOCUMENT_TEXT: usize = 8 * 1024 * 1024;
const HEADER_LEN: usize = 13;
const MAGIC: &[u8; 4] = b"CDR1";

static INPUT: Mutex<Option<Zeroizing<Vec<u8>>>> = Mutex::new(None);
static OUTPUT: Mutex<Option<Zeroizing<Vec<u8>>>> = Mutex::new(None);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn ptr_u32(ptr: *const u8) -> u32 {
    u32::try_from(ptr as usize).unwrap_or(0)
}

phantom_abi::export!(phantom_abi_version() -> u32 { 1 });

phantom_abi::export!(phantom_input_alloc(len: u32) -> u32 {
    let len = len as usize;
    if len == 0 || len > MAX_INPUT {
        return 0;
    }
    let buffer = Zeroizing::new(vec![0u8; len]);
    let ptr = ptr_u32(buffer.as_ptr());
    *lock(&INPUT) = Some(buffer);
    ptr
});

phantom_abi::export!(phantom_process(kind: u32) -> u32 {
    // Taking the zeroizing input transfers its wipe-on-drop guarantee to this
    // call, including every decoder/processing error path.
    let input = lock(&INPUT).take().unwrap_or_default();
    let result = process(&input, kind);

    match result {
        Some(output) if output.len() <= MAX_OUTPUT => {
            let len = u32::try_from(output.len()).unwrap_or(u32::MAX);
            *lock(&OUTPUT) = Some(output);
            len
        }
        _ => {
            *lock(&OUTPUT) = None;
            u32::MAX
        }
    }
});

phantom_abi::export!(phantom_output_ptr() -> u32 {
    lock(&OUTPUT)
        .as_ref()
        .map_or(0, |buffer| ptr_u32(buffer.as_ptr()))
});

phantom_abi::export!(phantom_output_len() -> u32 {
    lock(&OUTPUT)
        .as_ref()
        .map_or(0, |buffer| u32::try_from(buffer.len()).unwrap_or(u32::MAX))
});

phantom_abi::export!(phantom_output_clear() {
    // Dropping a taken zeroizing buffer wipes it before its allocation is freed.
    drop(lock(&OUTPUT).take());
});

phantom_abi::export!(phantom_input_clear() {
    // Dropping a taken zeroizing buffer wipes it before its allocation is freed.
    drop(lock(&INPUT).take());
});

/// Rebuilds one file: what [`phantom_process`] runs in the sandbox. Public so
/// that `fuzz/` can run the decoders natively.
pub fn process(input: &[u8], kind: u32) -> Option<Zeroizing<Vec<u8>>> {
    match kind {
        KIND_TEXT => sanitize_text(input),
        KIND_PNG => sanitize_png(input),
        KIND_JPEG => sanitize_jpeg(input),
        KIND_WEBP => sanitize_webp(input),
        KIND_PDF => document_output(&pdf::text(input)?),
        KIND_DOCX => document_output(&docx::text(input)?),
        _ => None,
    }
}

fn text_output(text: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN.saturating_add(text.len())));
    out.extend_from_slice(MAGIC);
    out.push(0);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(text);
    out
}

fn image_output(width: u32, height: u32, rgba: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(HEADER_LEN.saturating_add(rgba.len())));
    out.extend_from_slice(MAGIC);
    out.push(1);
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(rgba);
    out
}

fn sanitize_text(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(input).ok()?;
    // Never longer than the original: nothing is left behind by growing.
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    out.extend(phantom_text::visible(text));
    Some(text_output(out.as_bytes()))
}

/// The text taken out of a document, through the same filter as any other text
/// and without the blank lines that the layout leaves. It is empty if the
/// document has none, as a scanned one.
fn document_output(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut clean = Zeroizing::new(String::with_capacity(text.len()));
    for character in phantom_text::visible(text) {
        match character {
            '\u{FB00}' => clean.push_str("ff"),
            '\u{FB01}' => clean.push_str("fi"),
            '\u{FB02}' => clean.push_str("fl"),
            '\u{FB03}' => clean.push_str("ffi"),
            '\u{FB04}' => clean.push_str("ffl"),
            // The bullets of the symbol fonts, which a terminal does not have.
            '\u{E000}'..='\u{F8FF}' => clean.push('•'),
            character => clean.push(character),
        }
    }
    // The last line may not have had its end.
    let mut out = Zeroizing::new(String::with_capacity(clean.len().saturating_add(1)));
    let mut blank = false;
    for line in clean.lines().map(str::trim_end) {
        if line.trim_start().is_empty() {
            blank = true;
            continue;
        }
        if !out.is_empty() && blank {
            out.push('\n');
        }
        blank = false;
        out.push_str(line);
        out.push('\n');
    }
    (out.len() <= MAX_DOCUMENT_TEXT).then(|| text_output(out.as_bytes()))
}

fn sanitize_png(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(input));
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info().ok()?;
    let (width, height) = (reader.info().width, reader.info().height);
    if !valid_dimensions(width, height) {
        return None;
    }
    let size = reader.output_buffer_size()?;
    let mut buffer = Zeroizing::new(vec![0u8; size]);
    let frame = reader.next_frame(&mut buffer).ok()?;
    let bytes = &buffer[..frame.buffer_size()];
    let rgba = to_rgba(frame.color_type, bytes, width, height)?;
    Some(image_output(width, height, &rgba))
}

fn to_rgba(
    color_type: png::ColorType,
    bytes: &[u8],
    width: u32,
    height: u32,
) -> Option<Zeroizing<Vec<u8>>> {
    let pixels = usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?;
    let mut out = Zeroizing::new(Vec::with_capacity(pixels.checked_mul(4)?));

    match color_type {
        png::ColorType::Rgba => {
            let expected = pixels.checked_mul(4)?;
            if bytes.len() < expected {
                return None;
            }
            out.extend_from_slice(&bytes[..expected]);
        }
        png::ColorType::Rgb => {
            let expected = pixels.checked_mul(3)?;
            if bytes.len() < expected {
                return None;
            }
            for chunk in bytes[..expected].as_chunks::<3>().0 {
                out.extend_from_slice(chunk);
                out.push(255);
            }
        }
        png::ColorType::Grayscale => {
            if bytes.len() < pixels {
                return None;
            }
            for &gray in &bytes[..pixels] {
                out.extend_from_slice(&[gray, gray, gray, 255]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            let expected = pixels.checked_mul(2)?;
            if bytes.len() < expected {
                return None;
            }
            for chunk in bytes[..expected].as_chunks::<2>().0 {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
        }
        png::ColorType::Indexed => return None,
    }
    Some(out)
}

fn sanitize_jpeg(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    use zune_jpeg::zune_core::bytestream::ZCursor;
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;

    let options = DecoderOptions::default()
        .jpeg_set_out_colorspace(ColorSpace::RGBA)
        .set_max_width(MAX_IMAGE_DIMENSION as usize)
        .set_max_height(MAX_IMAGE_DIMENSION as usize);
    let mut decoder = zune_jpeg::JpegDecoder::new_with_options(ZCursor::new(input), options);
    let pixels = Zeroizing::new(decoder.decode().ok()?);
    let info = decoder.info()?;
    let width = u32::from(info.width);
    let height = u32::from(info.height);
    if !valid_dimensions(width, height) {
        return None;
    }
    let expected = usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(4)?;
    if pixels.len() < expected {
        return None;
    }
    let rgba = Zeroizing::new(pixels[..expected].to_vec());
    Some(image_output(width, height, &rgba))
}

fn sanitize_webp(input: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut decoder = image_webp::WebPDecoder::new(std::io::Cursor::new(input)).ok()?;
    let (width, height) = decoder.dimensions();
    if !valid_dimensions(width, height) {
        return None;
    }
    let has_alpha = decoder.has_alpha();
    let size = decoder.output_buffer_size()?;
    let mut buffer = Zeroizing::new(vec![0u8; size]);
    decoder.read_image(&mut buffer).ok()?;

    let rgba = if has_alpha {
        buffer
    } else {
        let pixels = usize::try_from(width)
            .ok()?
            .checked_mul(usize::try_from(height).ok()?)?;
        let mut out = Zeroizing::new(Vec::with_capacity(pixels.checked_mul(4)?));
        for chunk in buffer.as_chunks::<3>().0 {
            out.extend_from_slice(chunk);
            out.push(255);
        }
        out
    };
    Some(image_output(width, height, &rgba))
}

fn valid_dimensions(width: u32, height: u32) -> bool {
    width > 0 && height > 0 && width <= MAX_IMAGE_DIMENSION && height <= MAX_IMAGE_DIMENSION
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn reset_buffers() {
        drop(lock(&INPUT).take());
        drop(lock(&OUTPUT).take());
    }

    #[test]
    fn input_clear_releases_a_zeroizing_wire_buffer() {
        let _serial = lock(&TEST_LOCK);
        reset_buffers();

        // Native x86_64 pointers need not fit the wasm32 ABI, so validate the
        // stored allocation rather than the pointer returned by this host build.
        phantom_input_alloc(32);
        {
            let mut input = lock(&INPUT);
            let buffer: &mut Zeroizing<Vec<u8>> = input.as_mut().expect("input buffer");
            assert_eq!(buffer.len(), 32);
            buffer.fill(0xa5);
        }

        phantom_input_clear();
        assert!(lock(&INPUT).is_none());
        reset_buffers();
    }

    #[test]
    fn process_consumes_input_and_publishes_a_zeroizing_output() {
        let _serial = lock(&TEST_LOCK);
        reset_buffers();
        let input = b"safe text";

        phantom_input_alloc(input.len() as u32);
        assert_eq!(
            lock(&INPUT).as_ref().expect("input buffer").len(),
            input.len()
        );
        lock(&INPUT)
            .as_mut()
            .expect("input buffer")
            .copy_from_slice(input);

        let produced = phantom_process(KIND_TEXT);
        assert!(produced > HEADER_LEN as u32);
        assert!(lock(&INPUT).is_none());
        {
            let output = lock(&OUTPUT);
            let buffer: &Zeroizing<Vec<u8>> = output.as_ref().expect("output buffer");
            assert_eq!(&buffer[..MAGIC.len()], MAGIC);
            assert_eq!(buffer.len(), produced as usize);
        }

        phantom_output_clear();
        assert!(lock(&OUTPUT).is_none());
        reset_buffers();
    }

    #[test]
    fn invalid_kind_consumes_input_without_publishing_output() {
        let _serial = lock(&TEST_LOCK);
        reset_buffers();

        phantom_input_alloc(8);
        assert!(lock(&INPUT).is_some());
        assert_eq!(phantom_process(u32::MAX), u32::MAX);
        assert!(lock(&INPUT).is_none());
        assert!(lock(&OUTPUT).is_none());
        reset_buffers();
    }
}
