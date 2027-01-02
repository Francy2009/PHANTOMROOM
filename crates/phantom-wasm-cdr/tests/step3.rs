//! Step 3 acceptance tests: CDR metadata removal, text sanitisation and
//! anti-DoS fuel/memory containment.

use phantom_wasm_cdr::{CdrEngine, CdrError, CdrKind, MAX_INPUT_BYTES};

fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(
        &u32::try_from(data.len())
            .expect("chunk length")
            .to_be_bytes(),
    );
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(kind);
    hasher.update(data);
    out.extend_from_slice(&hasher.finalize().to_be_bytes());
}

fn encode_png(rgba: &[u8], width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().expect("png header");
        writer.write_image_data(rgba).expect("png pixels");
    }
    out
}

fn insert_after_ihdr(png: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    assert_eq!(&png[12..16], b"IHDR");
    let mut chunk = Vec::new();
    push_chunk(&mut chunk, kind, data);
    // 8-byte signature + 25-byte IHDR chunk.
    png.splice(33..33, chunk);
}

fn png_bomb() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&4096u32.to_be_bytes());
    ihdr.extend_from_slice(&4096u32.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.extend_from_slice(&[0, 0, 0]); // compression, filter, interlace
    push_chunk(&mut out, b"IHDR", &ihdr);

    // Valid empty zlib stream. The guest allocates the 64 MiB RGBA output
    // buffer before inflating, so the guest linear-memory limit must stop it.
    push_chunk(
        &mut out,
        b"IDAT",
        &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
    );
    push_chunk(&mut out, b"IEND", &[]);
    out
}

#[test]
fn png_exif_metadata_is_removed_and_pixels_survive() {
    let width = 2u32;
    let height = 2u32;
    let rgba = [
        255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255,
    ];
    let mut png = encode_png(&rgba, width, height);
    insert_after_ihdr(&mut png, b"eXIf", b"GPS_SECRET_LOCATION");

    let output = CdrEngine::sanitize(&png, CdrKind::Png).expect("sanitize png");
    assert_eq!(output.kind, CdrKind::Png);
    assert_eq!(output.width, width);
    assert_eq!(output.height, height);
    assert_eq!(output.payload.as_slice(), &rgba);
    assert!(
        !output
            .payload
            .windows(b"GPS_SECRET_LOCATION".len())
            .any(|window| window == b"GPS_SECRET_LOCATION"),
        "EXIF metadata leaked into the reconstructed output"
    );
}

#[test]
fn text_ansi_and_bidi_controls_are_removed() {
    let input = "hello \x1b]0;exploit\x07world \x1b[31mred\x1b[0m \u{202E}trojan";
    let output = CdrEngine::sanitize(input.as_bytes(), CdrKind::Text).expect("sanitize text");
    assert_eq!(output.kind, CdrKind::Text);
    assert_eq!(output.width, 0);
    assert_eq!(output.height, 0);

    let text = std::str::from_utf8(output.payload.as_slice()).expect("utf8 output");
    assert!(!text.contains('\x1b'));
    assert!(!text.contains('\u{202E}'));
    assert!(!text.contains("exploit"));
    assert!(text.contains("hello"));
    assert!(text.contains("world"));
    assert!(text.contains("red"));
    assert!(text.contains("trojan"));
}

#[test]
fn cdr_bomb_is_stopped_within_budget() {
    let bomb = png_bomb();
    // Warm the immutable interpreter/module cache before measuring the trap.
    CdrEngine::sanitize(b"warmup", CdrKind::Text).expect("warmup");
    let start = std::time::Instant::now();
    let result = CdrEngine::sanitize(&bomb, CdrKind::Png);
    let elapsed = start.elapsed();

    assert!(
        matches!(result, Err(CdrError::SandboxTrapOrQuotaExceeded)),
        "unexpected bomb result: {result:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "bomb containment took {elapsed:?}"
    );
}

/// The first frame says 6 by 1 pixels and has 6 by 6: `image-webp` 0.2.4 looks
/// for what is not there and panics. Found by fuzzing.
#[test]
fn a_picture_that_stops_the_decoder_is_refused() {
    let hostile = include_bytes!("pictures/mismatched.webp");
    assert!(CdrEngine::sanitize(hostile, CdrKind::WebP).is_err());
    // The next file is not affected.
    let good = include_bytes!("pictures/animated.webp");
    assert!(CdrEngine::sanitize(good, CdrKind::WebP).is_ok());
}

/// The palette has seven bytes, and a colour takes three: `png` 0.18.1 looks
/// for the rest of the last one and panics. Found by fuzzing.
#[test]
fn a_png_that_stops_the_decoder_is_refused() {
    let hostile = include_bytes!("pictures/broken-palette.png");
    assert!(CdrEngine::sanitize(hostile, CdrKind::Png).is_err());
    // The next file is not affected.
    let good = include_bytes!("pictures/palette.png");
    assert!(CdrEngine::sanitize(good, CdrKind::Png).is_ok());
}

/// The interpreter runs each instruction as a call that must not leave
/// anything on the stack. Optimised builds do it in another way than the
/// others: run this with `--release` too. If the stack grows, the whole
/// process ends here, as it would for a person who receives a picture.
#[test]
fn a_long_decoding_does_not_consume_the_stack() {
    let scale = if cfg!(debug_assertions) { 1 } else { 4 };
    let (width, height) = (160_u32 * scale, 120_u32 * scale);
    // Noise: nothing to compress, every pixel goes through the decoder.
    let mut state = 0x9E37_79B9_u32;
    let rgba: Vec<u8> = (0..width * height * 4)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        })
        .collect();
    let png = encode_png(&rgba, width, height);
    let output = CdrEngine::sanitize(&png, CdrKind::Png).expect("a real picture");
    assert_eq!((output.width, output.height), (width, height));
    assert_eq!(output.payload.as_slice(), rgba);
}

/// The longest text and the largest pictures that the application says it can
/// send. The whole sizes only with optimisations, or it takes minutes.
#[test]
fn the_largest_files_are_accepted() {
    let scale = if cfg!(debug_assertions) { 4 } else { 1 };
    let text = "perché no?\n".repeat(MAX_INPUT_BYTES / 12 / scale);
    let output = CdrEngine::sanitize(text.as_bytes(), CdrKind::Text).expect("a long text");
    assert!(output.payload.as_slice() == text.as_bytes());

    // 4 million pixels.
    let side = 2_000 / scale;
    let rgba: Vec<u8> = (0..side * side * 4).map(|at| (at / 97) as u8).collect();
    let side = u32::try_from(side).expect("side");
    let output = CdrEngine::sanitize(&encode_png(&rgba, side, side), CdrKind::Png);
    assert!(output.expect("a large picture").payload.as_slice() == rgba);
}
