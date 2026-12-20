//! Step 3 acceptance tests: CDR metadata removal, text sanitisation and
//! anti-DoS fuel/memory containment.

use phantom_wasm_cdr::{CdrEngine, CdrError, CdrKind};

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

/// Regression: with the tail-call interpreter loop, unoptimised builds pushed
/// one native frame per executed Wasm instruction and overflowed the 32 MiB
/// host stack on any realistic image. `auto-dispatch` must select the portable
/// loop in such builds.
#[test]
fn realistic_image_does_not_exhaust_the_host_stack() {
    let width = 256u32;
    let height = 256u32;
    let rgba: Vec<u8> = (0..width * height)
        .flat_map(|index| {
            let x = (index % width) as u8;
            let y = (index / width) as u8;
            [x, y, x ^ y, 255]
        })
        .collect();
    let png = encode_png(&rgba, width, height);

    let output = CdrEngine::sanitize(&png, CdrKind::Png).expect("sanitize 256x256 png");
    assert_eq!((output.width, output.height), (width, height));
    assert_eq!(output.payload.as_slice(), rgba.as_slice());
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
