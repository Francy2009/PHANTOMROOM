use super::*;

const SECRET: &[u8] = b"N 45.4642 E 9.1900";

fn contains(bytes: &[u8], what: &[u8]) -> bool {
    bytes.windows(what.len()).any(|window| window == what)
}

/// A folder that disappears at the end of the test.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("phantom-{name}-{}", std::process::id()));
        std::fs::create_dir(&path).expect("folder");
        Self(path)
    }

    async fn load(&self, name: &str, contents: &[u8]) -> Result<Arc<LoadedFile>, String> {
        let path = self.0.join(name);
        std::fs::write(&path, contents).expect("write");
        load_file(path).await
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The other person may have changed the application, and read everything
/// that arrives: it must not be there.
#[tokio::test]
async fn a_photo_leaves_without_saying_where_it_was_taken() {
    let folder = Folder::new("photo");
    let mut photo = include_bytes!("../../phantom-wasm-cdr/tests/pictures/baseline.jpg").to_vec();
    let length = u16::try_from(SECRET.len() + 8).expect("length");
    let mut exif = vec![0xFF, 0xE1];
    exif.extend(length.to_be_bytes());
    exif.extend(b"Exif\0\0");
    exif.extend(SECRET);
    photo.splice(2..2, exif);
    photo.extend(SECRET);
    let file = folder.load("Milano.jpg", &photo).await.expect("loaded");
    assert_eq!(
        (file.name.as_str(), file.kind),
        ("Milano.jpg", CdrKind::Jpeg)
    );
    assert_eq!((file.width, file.height), (24, 16));
    assert!(!contains(file.sent.as_slice(), SECRET));

    // What was seen here is made from the same bytes.
    let there = CdrEngine::sanitize(file.sent.as_slice(), file.kind).expect("there");
    assert!(there.payload.as_slice() == file.payload.as_slice());
}

/// A text can carry invisible marks that say who had that copy.
#[tokio::test]
async fn a_text_leaves_as_it_is_seen() {
    let folder = Folder::new("text");
    let marked = "riga\u{200B}\u{200D}\u{E0041} uno\n\x1b]0;x\x07riga due\n";
    let file = folder.load("a\u{202E}b  c.txt", marked.as_bytes()).await;
    let file = file.expect("loaded");
    assert_eq!(file.name, "ab c.txt");
    assert_eq!(file.sent.as_slice(), "riga uno\nriga due\n".as_bytes());
    assert_eq!(file.sent.as_slice(), file.payload.as_slice());
}

/// The document stays here: its author, its layout and its pictures too.
#[tokio::test]
async fn only_the_text_of_a_document_leaves() {
    let folder = Folder::new("document");
    let documents: [(&str, &[u8], DocumentKind); 2] = [
        (
            "relazione.pdf",
            include_bytes!("../../phantom-wasm-cdr/tests/documents/libreoffice.pdf"),
            DocumentKind::Pdf,
        ),
        (
            "relazione.docx",
            include_bytes!("../../phantom-wasm-cdr/tests/documents/libreoffice.docx"),
            DocumentKind::Docx,
        ),
    ];
    for (name, contents, kind) in documents {
        let file = folder.load(name, contents).await.expect("loaded");
        assert_eq!((file.kind, file.document), (CdrKind::Text, Some(kind)));
        assert_eq!(file.name, format!("{name}.txt"));
        assert_eq!(file.sent.as_slice(), file.payload.as_slice());
        assert!(contains(file.sent.as_slice(), "costante? «Sì»".as_bytes()));
        assert!(!contains(file.sent.as_slice(), b"LibreOffice"));

        // The other person receives it as any other text, unchanged.
        let there = CdrEngine::sanitize(file.sent.as_slice(), file.kind).expect("there");
        assert_eq!(there.payload.as_slice(), file.payload.as_slice());
    }
}

#[test]
fn the_name_of_a_long_document_still_says_that_it_is_a_text() {
    let name = name_of_text(&"è".repeat(MAX_NAME_CHARS));
    assert_eq!(name.chars().count(), MAX_NAME_CHARS);
    assert!(name.ends_with("è.txt"));
    assert_eq!(clean_name(&name), name);
}

#[tokio::test]
async fn what_cannot_be_sent_is_explained() {
    let folder = Folder::new("refused");
    let refused = async |name: &str, contents: &[u8], why: &str| {
        let result = folder.load(name, contents).await;
        let error = result.err().expect(name);
        assert!(error.contains(why), "{name}: {error}");
    };
    refused("empty", b"", "vuoto").await;
    refused("invisible", "\u{200B}".as_bytes(), "vuoto").await;
    refused("a.pdf", b"%PDF-1.7\n%\xE2\xE3\xCF\xD3", "password").await;
    refused("a.zip", b"PK\x03\x04", "archivio").await;
    refused("a.exe", b"MZ\x90\0\xFF", "né un testo").await;
    refused("cut.jpg", b"\xFF\xD8\xFF\xE0\0\x10JFIF", "danneggiata").await;
    refused("big.txt", &vec![b'a'; MAX_INPUT_BYTES + 1], "8 MiB").await;
    for (path, why) in [
        (folder.0.clone(), "cartella"),
        (folder.0.join("no"), "non esiste"),
    ] {
        let error = load_file(path).await.err().expect("refused");
        assert!(error.contains(why), "{error}");
    }
}

/// Opening a pipe waits for somebody to write in it.
#[cfg(unix)]
#[test]
fn a_pipe_is_refused_without_waiting() {
    let folder = Folder::new("pipe");
    let path = folder.0.join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&path).status();
    assert!(made.expect("mkfifo").success());
    // On a thread that nobody waits for, or the test would never fail.
    let (done, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(read(&path, None).err()));
    let answer = answer.recv_timeout(std::time::Duration::from_secs(10));
    let error = answer.expect("it waits").expect("refused");
    assert!(error.contains("non è un file"), "{error}");
}

/// Wherever they are: the cage refuses only those directly in the personal folder.
#[cfg(unix)]
#[test]
fn hidden_files_never_leave() {
    let folder = Folder::new("hidden");
    // The personal folder may be inside a hidden one.
    let home = folder.0.join(".users/ada");
    for path in ["Documenti/.git/deep", ".ssh"] {
        std::fs::create_dir_all(home.join(path)).expect("folder");
    }
    for path in [
        "Documenti/a.txt",
        "Documenti/.b.txt",
        "Documenti/.git/deep/c.txt",
        ".ssh/d.txt",
        "e..txt",
    ] {
        std::fs::write(home.join(path), b"testo").expect("write");
    }
    for (to, name) in [
        ("Documenti/.git/deep/c.txt", "innocente.txt"),
        ("Documenti/.git", "cartella"),
        ("Documenti/a.txt", "buono.txt"),
        ("Documenti/a.txt", ".nome.txt"),
    ] {
        std::os::unix::fs::symlink(home.join(to), home.join(name)).expect("link");
    }
    std::fs::write(folder.0.join("fuori.txt"), b"testo").expect("write");
    std::fs::write(folder.0.join(".fuori.txt"), b"testo").expect("write");

    let load = |path: PathBuf| read(&path, Some(home.clone()));
    for path in [
        "Documenti/a.txt",
        "Documenti/../Documenti/./a.txt",
        "Documenti/.git/../a.txt",
        "e..txt",
        "buono.txt",
        "../../fuori.txt",
    ] {
        assert!(load(home.join(path)).is_ok(), "{path}");
    }
    for path in [
        "Documenti/.b.txt",
        "Documenti/.git/deep/c.txt",
        ".ssh/d.txt",
        ".ssh/../.ssh/d.txt",
        "innocente.txt",
        "cartella/deep/c.txt",
        ".nome.txt",
        "../../.fuori.txt",
    ] {
        assert_eq!(
            load(home.join(path)).err().as_deref(),
            Some(HIDDEN),
            "{path}"
        );
    }
    // Of another person's hidden folder there is no exception.
    let file = home.join("Documenti/a.txt");
    assert_eq!(read(&file, None).err().as_deref(), Some(HIDDEN));
}

/// Another program can put something else in the place of the chosen file, or
/// of its folder, after the path was checked. What was opened is what counts.
#[cfg(unix)]
#[test]
fn a_file_swapped_before_it_is_opened_does_not_leave() {
    let folder = Folder::new("swapped");
    let at = |name: &str| folder.0.join(name);
    std::fs::create_dir(at(".hidden")).expect("folder");
    for name in [".hidden/a.txt", ".b.txt", "c.txt"] {
        std::fs::write(at(name), SECRET).expect("write");
    }
    for (to, name) in [
        (".hidden", "folder"),
        (".b.txt", "file.txt"),
        ("c.txt", "good.txt"),
    ] {
        std::os::unix::fs::symlink(at(to), at(name)).expect("link");
    }
    for name in ["folder/a.txt", "file.txt"] {
        let error = read_checked(&at(name), None).err();
        assert_eq!(error.as_deref(), Some(HIDDEN), "{name}");
    }
    assert!(read_checked(&at("good.txt"), None).is_ok());
}

#[test]
fn hidden_files_are_not_completed() {
    let folder = Folder::new("tab");
    std::fs::write(folder.0.join(".nascosto"), b"").expect("write");
    let typed = format!("{}/.nas", folder.0.display());
    assert_eq!(crate::tui::complete_path(&typed), typed);
}
