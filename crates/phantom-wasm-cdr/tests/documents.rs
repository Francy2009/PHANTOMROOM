//! The text of PDF and DOCX documents: what leaves, what does not, and what
//! happens with a document made to do harm.

use phantom_wasm_cdr::{CdrEngine, CdrError, CdrKind, DocumentKind};

fn text(document: &[u8]) -> Result<String, CdrError> {
    let kind = DocumentKind::detect(document).expect("a document");
    let output = CdrEngine::document_text(document, kind)?;
    assert_eq!(output.kind, CdrKind::Text);
    Ok(String::from_utf8(output.payload.as_slice().to_vec()).expect("UTF-8"))
}

// ---- making documents -----------------------------------------------------------

fn deflate(bytes: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec(bytes, 6)
}

/// A ZIP archive: names, contents, and whether to compress them.
fn zip(members: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let (mut archive, mut list) = (Vec::new(), Vec::new());
    for (name, contents, compress) in members {
        let packed = if *compress {
            deflate(contents)
        } else {
            contents.to_vec()
        };
        let mut about = Vec::new();
        about.extend([20, 0, 0, 0]); // version, flags
        about.extend([if *compress { 8 } else { 0 }, 0]);
        about.extend([0; 8]); // time, date, checksum: nobody looks at them
        for size in [packed.len(), contents.len()] {
            about.extend(u32::try_from(size).expect("size").to_le_bytes());
        }
        about.extend(u16::try_from(name.len()).expect("name").to_le_bytes());
        about.extend([0, 0]);
        list.extend(b"PK\x01\x02\x14\0");
        list.extend(&about);
        list.extend([0; 10]);
        list.extend(u32::try_from(archive.len()).expect("place").to_le_bytes());
        list.extend(name.as_bytes());
        archive.extend(b"PK\x03\x04");
        archive.extend(&about);
        archive.extend(name.as_bytes());
        archive.extend(packed);
    }
    let start = u32::try_from(archive.len()).expect("start");
    let count = u16::try_from(members.len()).expect("count").to_le_bytes();
    archive.extend(&list);
    archive.extend(b"PK\x05\x06\0\0\0\0");
    archive.extend(count);
    archive.extend(count);
    archive.extend(u32::try_from(list.len()).expect("list").to_le_bytes());
    archive.extend(start.to_le_bytes());
    archive.extend([0, 0]);
    archive
}

fn docx(body: &str) -> Vec<u8> {
    let document = format!("<w:document xmlns:w='x'><w:body>{body}</w:body></w:document>");
    zip(&[("word/document.xml", document.as_bytes(), true)])
}

/// A PDF with these objects, from number 1, of which the first is the catalog.
fn pdf_of(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut places = Vec::new();
    for (index, object) in objects.iter().enumerate() {
        places.push(out.len());
        out.extend(format!("{} 0 obj\n", index + 1).bytes());
        out.extend(object);
        out.extend(b"\nendobj\n");
    }
    let table = out.len();
    let count = objects.len() + 1;
    out.extend(format!("xref\n0 {count}\n0000000000 65535 f \n").bytes());
    for place in places {
        out.extend(format!("{place:010} 00000 n \n").bytes());
    }
    out.extend(format!("trailer<</Size {count}/Root 1 0 R>>\nstartxref\n{table}\n%%EOF\n").bytes());
    out
}

fn stream(about: &str, contents: &[u8]) -> Vec<u8> {
    let mut out = format!("<<{about}/Length {}>>stream\n", contents.len()).into_bytes();
    out.extend(contents);
    out.extend(b"\nendstream");
    out
}

/// A page of 200 × 200 with this content, which can use the font `F` and the
/// form `X`: object 6.
fn pdf_with(contents: Vec<u8>, form: Vec<u8>) -> Vec<u8> {
    pdf_of(&[
        b"<</Type/Catalog/Pages 2 0 R>>".to_vec(),
        b"<</Type/Pages/Kids[3 0 R]/Count 1>>".to_vec(),
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Contents 4 0 R\
          /Resources<</Font<</F 5 0 R>>/XObject<</X 6 0 R>>>>>>"
            .to_vec(),
        contents,
        b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>".to_vec(),
        form,
    ])
}

fn pdf(contents: &str) -> Vec<u8> {
    pdf_with(stream("", contents.as_bytes()), b"null".to_vec())
}

// ---- what leaves ----------------------------------------------------------------

#[test]
fn the_text_of_a_real_docx_is_read() {
    let text = text(include_bytes!("documents/libreoffice.docx")).expect("text");
    assert_eq!(
        text,
        "Relazione di fisica\n\
         Perché l'accelerazione è costante? «Sì», disse l'ufficio; efficiente, flusso.\n\
         - primo punto\n- secondo punto\n- uno\n- due\n\
         Tempo | Velocità\n1 s | 9,8 m/s\n\
         Ελληνικά, русский, 日本語, العربية. Prezzo: 10 €.\n"
    );
}

#[test]
fn the_text_of_a_real_pdf_is_read() {
    let text = text(include_bytes!("documents/libreoffice.pdf")).expect("text");
    for line in [
        "Relazione di fisica",
        "Perché l'accelerazione è costante? «Sì», disse l'ufficio; efficiente, flusso.",
        "• primo punto",
        "2. due",
        "1 s 9,8 m/s",
    ] {
        assert!(text.lines().any(|found| found == line), "{line}: {text}");
    }
    assert!(text.contains("Ελληνικά, русский, 日本語"));
}

#[test]
fn words_lines_and_paragraphs_of_a_pdf_come_from_the_distances() {
    let page = "BT /F 10 Tf 10 180 Td (uno) Tj 25 0 Td (due) Tj -25 -12 Td [(t) -10 (re)] TJ \
                0 -40 Td (fine) Tj ET";
    assert_eq!(text(&pdf(page)).expect("text"), "uno due\ntre\n\nfine\n");
}

#[test]
fn a_bold_made_by_drawing_twice_is_read_once() {
    let page = "BT /F 10 Tf 10 180 Td (titolo) Tj 0.3 0 Td (titolo) Tj 2 Tr 0 -12 Td (bordo) Tj ET";
    assert_eq!(text(&pdf(page)).expect("text"), "titolo\nbordo\n");
}

/// The narrow fonts have letters of less than a fifth of their height.
#[test]
fn double_letters_drawn_one_by_one_are_two() {
    let page =
        "BT /F 10 Tf 10 180 Td (be) Tj 11.12 0 Td (l) Tj 1.82 0 Td (l) Tj 1.82 0 Td (o) Tj ET";
    assert_eq!(text(&pdf(page)).expect("text"), "bello\n");
}

#[test]
fn what_is_outside_the_page_does_not_leave() {
    let page = "BT /F 10 Tf 10 180 Td (visibile) Tj 0 100 Td (segreto) Tj ET";
    assert_eq!(text(&pdf(page)).expect("text"), "visibile\n");
}

/// A text box or a stamp drawn on the page is part of what is seen, whatever
/// program added it. What is written behind it, and a note that opens with a
/// click, are not.
#[test]
fn only_the_comments_drawn_on_the_page_of_a_pdf_leave() {
    let note = |about: &str| {
        format!("<</Type/Annot/Rect[10 100 110 120]/Contents(SEGRETO)/T(SEGRETO)/{about}>>")
            .into_bytes()
    };
    let drawn = |words: &str| {
        let about = "/Type/XObject/Subtype/Form/BBox[0 0 100 20]/Resources<</Font<</F 5 0 R>>>>";
        let contents = format!("BT /F 10 Tf 2 5 Td ({words}) Tj ET");
        stream(about, contents.as_bytes())
    };
    let document = pdf_of(&[
        b"<</Type/Catalog/Pages 2 0 R>>".to_vec(),
        b"<</Type/Pages/Kids[3 0 R]/Count 1>>".to_vec(),
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]/Contents 4 0 R\
          /Resources<</Font<</F 5 0 R>>>>/Annots[6 0 R 7 0 R 8 0 R 9 0 R]>>"
            .to_vec(),
        stream("", b"BT /F 10 Tf 10 180 Td (pagina) Tj ET"),
        b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica/Encoding/WinAnsiEncoding>>".to_vec(),
        note("Subtype/FreeText/F 4/AP<</N 10 0 R>>"),
        note("Subtype/Stamp/F 4/AP<</N 11 0 R>>"),
        // Hidden, and one that is only an icon to click on.
        note("Subtype/FreeText/F 2/AP<</N 12 0 R>>"),
        note("Subtype/Text/F 4"),
        drawn("casella"),
        drawn("timbro"),
        drawn("SEGRETO"),
    ]);
    let text = text(&document).expect("text");
    for seen in ["pagina", "casella", "timbro"] {
        assert!(text.contains(seen), "{seen:?} is not in {text:?}");
    }
    assert!(!text.contains("SEGRETO"), "{text:?}");
}

#[test]
fn what_a_docx_does_not_show_does_not_leave() {
    let document = "<w:document xmlns:w='x' xmlns:mc='y'><w:body><w:p>\
        <w:del w:author='SEGRETO'><w:r><w:delText>SEGRETO</w:delText><w:t>SEGRETO</w:t>\
        <w:footnoteReference w:id='3'/></w:r></w:del>\
        <w:moveFrom><w:r><w:t>SEGRETO</w:t></w:r></w:moveFrom>\
        <w:r><w:rPr><w:vanish/></w:rPr><w:t>SEGRETO</w:t><w:footnoteReference w:id='4'/></w:r>\
        <w:r><w:rPr><w:vanish w:val='0'/></w:rPr><w:t>resta</w:t></w:r>\
        <w:r><w:rPr><w:rPrChange><w:rPr><w:vanish/></w:rPr></w:rPrChange></w:rPr>\
        <w:t xml:space='preserve'> anche</w:t></w:r>\
        <w:r><w:instrText>SEGRETO</w:instrText></w:r>\
        <w:r><mc:AlternateContent><mc:Choice><w:t> uno</w:t></mc:Choice>\
        <mc:Fallback><w:t>SEGRETO</w:t></mc:Fallback></mc:AlternateContent></w:r>\
        <!-- SEGRETO --><w:r><w:footnoteReference w:id='5'/></w:r></w:p></w:body></w:document>";
    let notes = "<w:footnotes xmlns:w='x'>\
        <w:footnote w:id='3'><w:p><w:r><w:t>SEGRETO</w:t></w:r></w:p></w:footnote>\
        <w:footnote w:id='4'><w:p><w:r><w:t>SEGRETO</w:t></w:r></w:p></w:footnote>\
        <w:footnote w:id='5'><w:p><w:r><w:t> nota</w:t></w:r></w:p></w:footnote></w:footnotes>";
    let archive = zip(&[
        ("word/document.xml", document.as_bytes(), true),
        ("word/footnotes.xml", notes.as_bytes(), true),
        ("word/comments.xml", b"<w:t>SEGRETO</w:t>", true),
        ("docProps/core.xml", b"<w:t>SEGRETO</w:t>", false),
    ]);
    assert_eq!(
        text(&archive).expect("text"),
        "resta anche uno[1]\n\n[1] nota\n"
    );
}

#[test]
fn notes_tabs_and_breaks_of_a_docx_are_kept() {
    let document = "<w:document xmlns:w='x'><w:p><w:pPr><w:tabs><w:tab/></w:tabs></w:pPr><w:r>\
        <w:t>a &amp; b &#233;</w:t><w:tab/><w:t>c</w:t><w:br/><w:t>d</w:t></w:r>\
        <w:r><w:endnoteReference w:id='2'/><w:t>e</w:t><w:footnoteReference w:id='2'/></w:r>\
        </w:p></w:document>";
    let footnotes = "<w:footnotes xmlns:w='x'><w:footnote w:type='separator' w:id='0'><w:p><w:r>\
        <w:t>no</w:t></w:r></w:p></w:footnote>\
        <w:footnote w:id='2'><w:p><w:r><w:t> al piede</w:t></w:r></w:p></w:footnote></w:footnotes>";
    let endnotes = "<w:endnotes xmlns:w='x'>\
        <w:endnote w:id='2'><w:p><w:r><w:t> alla fine</w:t></w:r></w:p></w:endnote></w:endnotes>";
    let relations = "<Relationships><Relationship Target='/altro/testo.xml' \
        Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument'/>\
        </Relationships>";
    let of_the_text = b"<Relationships><Relationship Type='x/footnotes' Target='note2.xml'/>\
        </Relationships>";
    let archive = zip(&[
        ("_rels/.rels", relations.as_bytes(), true),
        ("altro/testo.xml", document.as_bytes(), false),
        ("altro/_rels/testo.xml.rels", of_the_text, true),
        ("altro/note2.xml", footnotes.as_bytes(), true),
        ("altro/endnotes.xml", endnotes.as_bytes(), true),
    ]);
    assert_eq!(
        text(&archive).expect("text"),
        "a & b é\tc\nd[1]e[2]\n\n[2] al piede\n\n[1] alla fine\n"
    );
}

#[test]
fn lists_of_a_docx_are_those_of_now() {
    let item = |properties: &str, text: &str| {
        format!("<w:p><w:pPr>{properties}</w:pPr><w:r><w:t>{text}</w:t></w:r></w:p>")
    };
    let list = |level: u8, id: u8| {
        format!("<w:numPr><w:ilvl w:val='{level}'/><w:numId w:val='{id}'/></w:numPr>")
    };
    let before = format!("<w:pPrChange><w:pPr>{}</w:pPr></w:pPrChange>", list(0, 1));
    let body = [
        item(&list(0, 1), "uno"),
        item(&list(1, 1), "dentro"),
        item(&list(0, 0), "tolto"),
        item(&before, "prima"),
    ];
    let text = text(&docx(&body.concat())).expect("text");
    assert_eq!(text, "- uno\n  - dentro\ntolto\nprima\n");
}

/// 10 to the sixth is not 106, and a half is not 12.
#[test]
fn numbers_do_not_become_other_numbers() {
    let run = |align: &str, text: &str| {
        format!("<w:r><w:rPr><w:vertAlign w:val='{align}'/></w:rPr><w:t>{text}</w:t></w:r>")
    };
    let body = [
        "<w:p>".to_owned(),
        run("baseline", "10"),
        run("superscript", "1"),
        run("superscript", "2"),
        run("baseline", " H"),
        run("subscript", "2"),
        run("baseline", "O "),
        "<m:oMath xmlns:m='m'><m:f><m:num><m:r><m:t>1</m:t></m:r></m:num><m:den><m:r><m:t>2\
         </m:t></m:r></m:den></m:f></m:oMath>"
            .to_owned(),
        "<w:r><w:sym w:font='Wingdings' w:char='F0FE'/></w:r></w:p>".to_owned(),
    ];
    assert_eq!(
        text(&docx(&body.concat())).expect("text"),
        "10^12 H_2O [formula]\u{FFFD}\n"
    );

    let page = "BT /F 10 Tf 10 180 Td (10) Tj /F 7 Tf 4 Ts (12) Tj /F 10 Tf 0 Ts ( H) Tj \
                /F 7 Tf -2 Ts (2) Tj /F 10 Tf 0 Ts (O) Tj ET";
    assert_eq!(text(&pdf(page)).expect("text"), "10^12 H_2O\n");

    // The number of a note, and a text that starts with a number.
    let body = [
        "<w:p>",
        &run("superscript", "1"),
        &run("baseline", "10 euro"),
        "</w:p>",
    ];
    assert_eq!(text(&docx(&body.concat())).expect("text"), "^1 10 euro\n");
    let page = "BT /F 7 Tf 10 180 Td 4 Ts (1) Tj /F 10 Tf 0 Ts (10 euro) Tj ET";
    assert_eq!(text(&pdf(page)).expect("text"), "1 10 euro\n");
}

#[test]
fn commands_for_the_terminal_do_not_leave_a_document() {
    let body = "<w:p><w:r><w:t>a\u{202E}b&#x200B;c&#x9b;d</w:t></w:r></w:p>";
    assert_eq!(text(&docx(body)).expect("text"), "abcd\n");
}

#[test]
fn a_scanned_pdf_has_no_text() {
    let page = "q 200 0 0 200 0 0 cm /X Do Q";
    let picture = stream(
        "/Type/XObject/Subtype/Image/Width 1/Height 1/ColorSpace/DeviceGray/BitsPerComponent 8",
        b"\x80",
    );
    let scan = pdf_with(stream("", page.as_bytes()), picture);
    assert_eq!(text(&scan).expect("empty"), "");
}

// ---- what could do harm ---------------------------------------------------------

/// Nobody can send a document as such: the other side does not know the kind.
#[test]
fn documents_are_not_among_the_files_that_are_received() {
    for kind in [DocumentKind::Pdf, DocumentKind::Docx] {
        assert_eq!(CdrKind::from_code(kind.code()), None);
    }
}

#[test]
fn a_document_is_recognised_by_its_beginning() {
    let pdf = Some(DocumentKind::Pdf);
    assert_eq!(DocumentKind::detect(b"%PDF-1.4\n"), pdf);
    assert_eq!(DocumentKind::detect(b"\r\n%PDF-1.4\n"), pdf);
    assert_eq!(DocumentKind::detect(b"\xFF\x00junk%PDF-1.4\n"), pdf);
    assert_eq!(DocumentKind::detect(b"Il formato %PDF-1.4 dice"), None);
    assert_eq!(DocumentKind::detect(b"\xFF\xD8\xFF\xE1%PDF-1.4"), None);
    assert_eq!(DocumentKind::detect(b"PK"), None);
    assert_eq!(DocumentKind::detect(b""), None);
}

#[test]
fn other_archives_and_damaged_documents_are_refused() {
    let whole = docx("<w:p><w:r><w:t>ciao</w:t></w:r></w:p>");
    let mut encrypted = whole.clone();
    let list = whole.windows(4).position(|four| four == b"PK\x01\x02");
    encrypted[list.expect("list") + 8] = 1;
    let relations: &[u8] = b"<a><b Type='x/officeDocument' Target='xl/workbook.xml'/></a>";
    for document in [
        zip(&[
            ("_rels/.rels", relations, true),
            ("xl/workbook.xml", b"<?xml version='1.0'?><workbook/>", true),
        ]),
        zip(&[(
            "mimetype",
            b"application/vnd.oasis.opendocument.text",
            false,
        )]),
        [b"PK\x03\x04".to_vec(), zip(&[])].concat(),
        docx("<w:p><w:r><w:t>ciao</w:t></w:p>"),
        whole[..whole.len() / 2].to_vec(),
        encrypted,
        b"PK\x03\x04".to_vec(),
        b"%PDF-1.7\n%\xE2\xE3\xCF\xD3".to_vec(),
    ] {
        assert!(matches!(text(&document), Err(CdrError::Malformed(_))));
    }
}

#[test]
fn an_archive_that_unpacks_without_end_is_refused() {
    let bomb = vec![b' '; 100 * 1024 * 1024];
    let archive = zip(&[("word/document.xml", &bomb, true)]);
    assert!(archive.len() < 200_000);
    assert!(matches!(text(&archive), Err(CdrError::Malformed(_))));
}

#[test]
fn entities_that_multiply_are_never_expanded() {
    let document = "<!DOCTYPE d [<!ENTITY a 'ha'><!ENTITY b '&a;&a;&a;'>]>\
        <w:document xmlns:w='x'><w:p><w:r><w:t>&b;</w:t></w:r></w:p></w:document>";
    let archive = zip(&[("word/document.xml", document.as_bytes(), true)]);
    assert!(matches!(text(&archive), Err(CdrError::Malformed(_))));
}

/// Each level draws the next one ten times.
#[test]
fn a_pdf_that_multiplies_ends() {
    let page = stream("", b"/X Do ".repeat(10).as_slice());
    let form = stream(
        "/Type/XObject/Subtype/Form/BBox[0 0 200 200]\
         /Resources<</Font<</F 5 0 R>>/XObject<</X 6 0 R>>>>",
        [
            b"BT /F 10 Tf 10 10 Td (ancora) Tj ET ".to_vec(),
            b"/X Do ".repeat(10),
        ]
        .concat()
        .as_slice(),
    );
    // Either it is read once or the sandbox stops it: it always ends.
    if let Ok(text) = text(&pdf_with(page, form)) {
        assert!(text.len() < 1000, "{}", text.len());
    }
}

#[test]
fn a_page_that_unpacks_without_end_is_stopped() {
    let page = deflate(&vec![b' '; 100 * 1024 * 1024]);
    let mut wrapped = vec![0x78, 0x9C];
    wrapped.extend(page);
    let bomb = pdf_with(stream("/Filter/FlateDecode", &wrapped), b"null".to_vec());
    // Its text is empty, or the memory of the sandbox ends: never more.
    assert!(text(&bomb).map_or(true, |text| text.is_empty()));
}
