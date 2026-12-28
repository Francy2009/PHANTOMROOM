//! What is sent of a picture: the picture, and nothing else.
//!
//! `pictures/` holds the same coloured gradient, made for these tests, in the
//! ways cameras and programs save it. What must disappear is added here.

use phantom_wasm_cdr::{strip_metadata, CdrEngine, CdrKind, CdrOutput};

/// What must never leave this computer.
const SECRET: &[u8] = b"N 45.4642 E 9.1900, 22/12/2026, serial 0012345";

fn picture(name: &str) -> Vec<u8> {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/pictures");
    std::fs::read(format!("{folder}/{name}")).expect(name)
}

fn contains(bytes: &[u8], what: &[u8]) -> bool {
    bytes.windows(what.len()).any(|window| window == what)
}

fn jpeg_segment(code: u8, contents: &[&[u8]]) -> Vec<u8> {
    let contents = contents.concat();
    let length = u16::try_from(contents.len() + 2).expect("length");
    [&[0xFF, code], &length.to_be_bytes()[..], &contents].concat()
}

/// A JPEG as a phone makes it.
fn jpeg(name: &str) -> Vec<u8> {
    let mut picture = picture(name);
    let added = [
        jpeg_segment(0xE1, &[b"Exif\0\0MM\0*\0\0\0\x08", SECRET]),
        jpeg_segment(0xE1, &[b"http://ns.adobe.com/xap/1.0/\0", SECRET]),
        jpeg_segment(0xE2, &[b"ICC_PROFILE\0\x01\x01", SECRET]),
        jpeg_segment(0xE2, &[b"MPF\0", SECRET]),
        jpeg_segment(0xEB, &[SECRET]),
        jpeg_segment(0xED, &[b"Photoshop 3.0\0", SECRET]),
        jpeg_segment(0xFE, &[SECRET]),
        // A marker can begin with more than one 0xFF.
        [&[0xFF; 3][..], &jpeg_segment(0xEF, &[SECRET])].concat(),
    ];
    // After the start, and between a scan and what follows it.
    let last = picture.len() - 2;
    assert_eq!(picture[last..], [0xFF, 0xD9]);
    picture.splice(last..last, added.concat());
    picture.splice(2..2, added.concat());
    // A video, or a second picture, after the end.
    picture.extend(b"\0\0\0\x18ftypmp42");
    picture.extend(SECRET);
    picture
}

fn png_chunk(name: &[u8; 4], contents: &[u8]) -> Vec<u8> {
    let named = [name, contents].concat();
    let length = u32::try_from(contents.len()).expect("length").to_be_bytes();
    let sum = crc32fast::hash(&named).to_be_bytes();
    [&length, &named[..], &sum].concat()
}

fn png() -> Vec<u8> {
    let mut picture = picture("palette.png");
    let end = picture.len() - 12;
    let mut before_the_end = Vec::new();
    for name in [b"eXIf", b"tEXt", b"iTXt", b"zTXt", b"tIME", b"prVt"] {
        before_the_end.extend(png_chunk(name, SECRET));
    }
    picture.splice(end..end, before_the_end);
    // After the header, which takes 33 bytes.
    let after_the_start = [
        png_chunk(b"iCCP", SECRET),
        png_chunk(b"tEXt", &[b"Author\0", SECRET].concat()),
    ];
    picture.splice(33..33, after_the_start.concat());
    picture.extend(SECRET);
    picture
}

/// 24 × 16 pixels of two colours, one of which is not `visible`, with something
/// `added` in each part of the file.
fn hiding(visible: u8, added: Hidden) -> Vec<u8> {
    let line = [&[0][..], &[0, 0, 0, 1, 1, 1].repeat(4)].concat();
    let lines = [&line.repeat(16)[..], added.after_the_lines].concat();
    // Not compressed, to find again what is inside.
    let mut data = miniz_oxide::deflate::compress_to_vec_zlib(&lines, 0);
    data.extend(added.after_the_data);
    let palette = [&[0, 0, 0xFF][..], added.colour, added.palette].concat();
    [
        b"\x89PNG\r\n\x1a\n".to_vec(),
        png_chunk(b"IHDR", &[0, 0, 0, 24, 0, 0, 0, 16, 8, 3, 0, 0, 0]),
        png_chunk(b"PLTE", &palette),
        png_chunk(b"tRNS", &[&[0xFF, visible], added.transparency].concat()),
        png_chunk(b"IDAT", &data),
        png_chunk(b"IEND", b""),
    ]
    .concat()
}

/// What can be in a PNG without being seen.
#[derive(Clone, Copy)]
struct Hidden {
    colour: &'static [u8; 3],
    palette: &'static [u8],
    transparency: &'static [u8],
    after_the_lines: &'static [u8],
    after_the_data: &'static [u8],
}

fn webp(name: &str) -> Vec<u8> {
    const FLAGS_OF_WHAT_IS_ADDED: u8 = 0x20 | 0x08 | 0x04;

    let chunk = |name: &[u8; 4], contents: &[u8]| {
        let length = u32::try_from(contents.len()).expect("length").to_le_bytes();
        let padding = &[0][..contents.len() % 2];
        [name, &length, contents, padding].concat()
    };
    let original = picture(name);
    let mut chunks = original[12..].to_vec();
    if !chunks.starts_with(b"VP8X") {
        // 24 × 16 pixels.
        let header = chunk(b"VP8X", &[0, 0, 0, 0, 23, 0, 0, 15, 0, 0]);
        chunks.splice(0..0, header);
    }
    chunks[8] |= FLAGS_OF_WHAT_IS_ADDED;
    chunks[9..12].copy_from_slice(b"RSV");
    chunks.splice(18..18, chunk(b"ICCP", SECRET));
    chunks.extend(chunk(b"EXIF", SECRET));
    chunks.extend(chunk(b"XMP ", SECRET));
    chunks.extend(chunk(b"????", &SECRET[1..]));
    let size = u32::try_from(chunks.len() + 4).expect("size").to_le_bytes();
    [b"RIFF", &size, b"WEBP", &chunks[..], SECRET].concat()
}

/// Every kind of picture, full of what must not be sent.
fn pictures() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("baseline.jpg", jpeg("baseline.jpg")),
        ("progressive.jpg", jpeg("progressive.jpg")),
        ("adobe.jpg", jpeg("adobe.jpg")),
        ("palette.png", png()),
        ("lossy.webp", webp("lossy.webp")),
        ("alpha.webp", webp("alpha.webp")),
        ("lossless.webp", webp("lossless.webp")),
    ]
}

/// Those of which the parts are chosen here. A PNG goes through the sandbox.
fn kept_as_they_are() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    let pictures = pictures().into_iter();
    pictures.filter(|(_, full)| CdrKind::detect(full) != CdrKind::Png)
}

fn drawn(name: &str, bytes: &[u8]) -> CdrOutput {
    CdrEngine::sanitize(bytes, CdrKind::detect(bytes))
        .unwrap_or_else(|error| panic!("{name}: {error}"))
}

/// The pixels, without the colour of those that are wholly transparent.
fn seen(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut pixels = drawn(name, bytes).payload.as_slice().to_vec();
    for pixel in pixels.as_chunks_mut::<4>().0 {
        if pixel[3] == 0 {
            pixel.fill(0);
        }
    }
    pixels
}

#[test]
fn only_the_picture_is_sent() {
    for (name, full) in pictures() {
        assert!(contains(&full, SECRET));
        let kind = CdrKind::detect(&full);
        let sent = strip_metadata(&full, kind).unwrap_or_else(|_| panic!("{name}"));
        for left in [
            &SECRET[1..],
            b"Exif",
            b"JFIF",
            b"ICC",
            b"xap",
            b"RSV",
            b"mp42",
        ] {
            assert!(!contains(&sent, left), "{name}: {left:?} is sent");
        }
        assert_eq!(CdrKind::detect(&sent), kind, "{name}");

        // It looks the same.
        let after = drawn(name, &sent);
        assert_eq!((after.width, after.height), (24, 16), "{name}");
        assert!(seen(name, &full) == seen(name, &sent), "{name}");

        // There is nothing left to remove.
        let again = strip_metadata(&sent, kind).expect("again");
        assert!(*again == *sent, "{name}");
    }
}

/// Whatever is hidden in it, the PNG that leaves is the one of its pixels.
#[test]
fn a_png_is_made_again_from_what_is_seen() {
    let nothing = Hidden {
        colour: &[0xFF, 0, 0],
        palette: &[],
        transparency: &[],
        after_the_lines: &[],
        after_the_data: &[],
    };
    // Of the palette, three bytes for each colour.
    let palette = &SECRET[..45];
    let secrets = [
        ("palette", Hidden { palette, ..nothing }),
        (
            "transparency",
            Hidden {
                palette: &[0; 150],
                transparency: SECRET,
                ..nothing
            },
        ),
        (
            "after the lines",
            Hidden {
                after_the_lines: SECRET,
                ..nothing
            },
        ),
        (
            "after the data",
            Hidden {
                after_the_data: SECRET,
                ..nothing
            },
        ),
    ];
    let sent = |name: &str, bytes: &[u8]| {
        strip_metadata(bytes, CdrKind::Png).unwrap_or_else(|error| panic!("{name}: {error}"))
    };
    for visible in [0xFF, 0x80] {
        let clean = sent("clean", &hiding(visible, nothing));
        for (name, hidden) in secrets {
            let full = hiding(visible, hidden);
            assert!(contains(&full, &SECRET[..45]), "{name}");
            assert!(*sent(name, &full) == *clean, "{name}");
        }
        assert!(seen("before", &hiding(visible, nothing)) == seen("after", &clean));
    }

    // The colour of what is wholly transparent.
    let other = Hidden {
        colour: b"GPS",
        ..nothing
    };
    assert!(*sent("clean", &hiding(0, nothing)) == *sent("colour", &hiding(0, other)));
}

/// How colours are stored must be kept, or the picture would look different.
/// The rest of that part says which program made it.
#[test]
fn the_colours_of_adobe_are_kept_without_the_rest() {
    let mut full = picture("adobe.jpg");
    let at = full.windows(5).position(|window| window == b"Adobe");
    let at = at.expect("Adobe");
    let transform = full[at + 11];
    full[at + 5..at + 11].copy_from_slice(b"SEGRET");
    let sent = strip_metadata(&full, CdrKind::Jpeg).expect("sent");
    assert!(contains(
        &sent,
        &[b"Adobe\0\x64\0\0\0\0", &[transform][..]].concat()
    ));
    assert!(!contains(&sent, b"SEGRET"));
}

#[test]
fn what_is_not_clear_is_not_sent() {
    let refused = |bytes: &[u8]| {
        let kind = CdrKind::detect(bytes);
        assert!(strip_metadata(bytes, kind).is_err(), "{kind:?}");
    };
    refused(&picture("animated.webp"));
    refused(b"just a text");
    // A part that a program must understand, and this one does not.
    let mut png = png();
    png.splice(33..33, png_chunk(b"NEWc", SECRET));
    refused(&png);
    let mut jpeg = jpeg("baseline.jpg");
    jpeg.splice(2..2, jpeg_segment(0xCC, &[SECRET]));
    refused(&jpeg);
    // A picture without its end.
    for (name, full) in kept_as_they_are() {
        let kind = CdrKind::detect(&full);
        let sent = strip_metadata(&full, kind).expect(name);
        for length in 0..sent.len() - 1 {
            assert!(
                strip_metadata(&sent[..length], kind).is_err(),
                "{name} {length}"
            );
        }
    }
}

/// Files made on purpose to confuse: whatever changes, it ends, and what is
/// sent is never longer than the original.
#[test]
fn damaged_pictures_stop_nothing() {
    for (name, full) in kept_as_they_are() {
        let kind = CdrKind::detect(&full);
        for at in 0..full.len() {
            for value in [
                0x00,
                0xFF,
                0xD8,
                0xDA,
                full[at] ^ 0x80,
                full[at].wrapping_add(1),
            ] {
                let mut damaged = full.clone();
                damaged[at] = value;
                if let Ok(sent) = strip_metadata(&damaged, kind) {
                    assert!(sent.len() <= damaged.len(), "{name} {at}");
                }
            }
        }
    }
}
