//! The readers that take the text out of the PDF and DOCX documents that a
//! person sends. In the application they run inside the WebAssembly sandbox;
//! here they run natively, which is much faster.
//!
//! A DOCX is a compressed archive, which a fuzzer can hardly change: with the
//! third kind of input the bytes are the part with the text, already unpacked.
#![no_main]

use std::panic::{catch_unwind, set_hook, take_hook, PanicHookInfo};

use libfuzzer_sys::fuzz_target;
use phantom_text::is_deceptive;
use phantom_wasm_cdr::DocumentKind;

const HEADER: usize = 13;
const NAME: &[u8] = b"word/document.xml";

/// An archive with only that part, not compressed.
fn archive(part: &[u8]) -> Vec<u8> {
    let size = u32::try_from(part.len()).expect("size").to_le_bytes();
    let mut about = vec![20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    about.extend(size);
    about.extend(size);
    about.extend([NAME.len() as u8, 0, 0, 0]);
    let mut out = [b"PK\x03\x04", &about[..], NAME, part].concat();
    let list = u32::try_from(out.len()).expect("list").to_le_bytes();
    out.extend([b"PK\x01\x02\x14\0", &about[..], &[0; 14], NAME].concat());
    out.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0\0\0\0\0");
    out.extend(list);
    out.extend([0, 0]);
    out
}

/// In the sandbox a panic only refuses the document. Those of the libraries,
/// which meet numbers that make no sense, are left at that; ours are defects.
fn is_of_a_library(panic: &PanicHookInfo<'_>) -> bool {
    panic
        .location()
        .is_some_and(|place| place.file().contains("/registry/src/"))
}

fn forgive_the_libraries() {
    let end = take_hook();
    set_hook(Box::new(move |panic| {
        if !is_of_a_library(panic) {
            end(panic);
        }
    }));
}

fuzz_target!(init: forgive_the_libraries(), |data: &[u8]| {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    let Ok(Some(output)) = catch_unwind(|| match kind % 3 {
        0 => cdr_guest::process(data, DocumentKind::Pdf.code()),
        1 => cdr_guest::process(data, DocumentKind::Docx.code()),
        _ => cdr_guest::process(&archive(data), DocumentKind::Docx.code()),
    }) else {
        // Refused, by us or by a library, or too long.
        return;
    };
    assert_eq!(output[..HEADER], *b"CDR1\0\0\0\0\0\0\0\0\0");
    let text = std::str::from_utf8(&output[HEADER..]).expect("UTF-8");
    assert!(!text.contains(|c: char| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || is_deceptive(c)
    }));
    // It arrives as it is: the filter for texts has nothing to take away.
    if !text.is_empty() {
        let there = cdr_guest::process(text.as_bytes(), 0).expect("a text");
        assert!(there[HEADER..] == output[HEADER..]);
    }
});
