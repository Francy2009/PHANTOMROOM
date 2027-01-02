//! The decoders that rebuild received files. In the application they run
//! inside the WebAssembly sandbox; here they run natively, which is much
//! faster, and one in 32 of the quick inputs also goes through the sandbox: it
//! must give the same result or refuse.
//!
//! Before that, the filter that takes position, camera and the rest off the
//! pictures that are sent: it must leave the same picture or refuse. A PNG is
//! made again from what the sandbox reads: only that one in 32 is.
#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use phantom_text::is_deceptive;
use phantom_wasm_cdr::{strip_metadata, CdrEngine, CdrKind};

const HEADER: usize = 13;

/// What takes longer does not go through the sandbox, which here has the checks
/// of the fuzzer inside and is about thirty times slower: two kilobytes that
/// draw sixteen million pixels would take minutes.
const QUICK: Duration = Duration::from_millis(100);

/// Two defects of the libraries, which panic: here a panic ends everything. In
/// the application it ends the sandbox and the file is refused, as the tests
/// `a_picture_that_stops_the_decoder_is_refused` and
/// `a_png_that_stops_the_decoder_is_refused` check. Each is to be removed when
/// its library is corrected.
///
/// * `image-webp` 0.2.4 and 0.2.5: an animation with transparency, when a frame
///   has not the size that it declares.
/// * `png` 0.18.1: a palette whose length is not a multiple of three.
fn known_to_panic(kind: CdrKind, data: &[u8]) -> bool {
    let has = |name: &[u8; 4]| data.windows(4).any(|bytes| bytes == name);
    match kind {
        CdrKind::WebP => has(b"ANMF") && has(b"ALPH"),
        CdrKind::Png => palette_length(data).is_some_and(|length| !length.is_multiple_of(3)),
        _ => false,
    }
}

/// Of the palette of a PNG, which comes before its pixels. The chunks are read
/// one by one: the same letters inside the pixels are not a palette.
fn palette_length(png: &[u8]) -> Option<usize> {
    let mut chunks = png.strip_prefix(b"\x89PNG\r\n\x1a\n")?;
    loop {
        let length = u32::from_be_bytes(*chunks.first_chunk()?) as usize;
        match chunks.get(4..8)? {
            b"PLTE" => return Some(length),
            b"IDAT" => return None,
            // Length, name, contents, checksum.
            _ => chunks = chunks.get(length.checked_add(12)?..)?,
        }
    }
}

fn check(kind: CdrKind, output: &[u8]) {
    assert_eq!(&output[..4], b"CDR1");
    let word = |at: usize| u32::from_le_bytes(output[at..at + 4].try_into().expect("word"));
    let (width, height) = (word(5) as usize, word(9) as usize);
    let payload = &output[HEADER..];
    if matches!(kind, CdrKind::Text) {
        assert_eq!((output[4], width, height), (0, 0, 0));
        let text = std::str::from_utf8(payload).expect("UTF-8");
        assert!(!text.contains(|c: char| {
            (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || is_deceptive(c)
        }));
    } else {
        assert_eq!(output[4], 1);
        assert!((1..=4096).contains(&width) && (1..=4096).contains(&height));
        assert_eq!(payload.len(), width * height * 4);
    }
}

fn check_filter(kind: CdrKind, picture: &[u8], native: Option<&[u8]>) {
    let Ok(sent) = strip_metadata(picture, kind) else {
        return;
    };
    // A PNG may grow: the old one may have been squeezed better.
    assert!(kind == CdrKind::Png || sent.len() <= picture.len() + 1);
    let again = strip_metadata(&sent, kind).expect("the filter refuses what it made");
    assert!(*again == *sent, "something was left");
    if let Some(native) = native {
        let sent = cdr_guest::process(&sent, kind.code()).expect("the filter broke a picture");
        assert!(
            seen(kind, &sent) == seen(kind, native),
            "the filter changed a picture"
        );
    }
}

/// What the decoder gave. In a PNG that is sent, a pixel that is wholly
/// transparent has no colour.
fn seen(kind: CdrKind, output: &[u8]) -> Vec<u8> {
    let mut output = output.to_vec();
    if kind == CdrKind::Png {
        for pixel in output[HEADER..].chunks_exact_mut(4) {
            if pixel[3] == 0 {
                pixel.fill(0);
            }
        }
    }
    output
}

fuzz_target!(|data: &[u8]| {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    let code = u32::from(kind % 4);
    let kind = CdrKind::from_code(code).expect("kind");
    if known_to_panic(kind, data) {
        return check_filter(kind, data, None);
    }
    let started = Instant::now();
    let native = cdr_guest::process(data, code);
    let quick = started.elapsed() < QUICK;
    if let Some(output) = &native {
        check(kind, output);
    }
    let in_the_sandbox = quick && blake3::hash(data).as_bytes()[0] < 8;
    if in_the_sandbox || kind != CdrKind::Png {
        check_filter(kind, data, native.as_ref().map(|output| &output[..]));
    }
    if in_the_sandbox {
        if let Ok(output) = CdrEngine::sanitize(data, kind) {
            let native = native.expect("the sandbox accepts what the decoder refuses");
            assert_eq!(output.payload.as_slice(), &native[HEADER..]);
        }
    }
});
