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
    refused("a.pdf", b"%PDF-1.7\n%\xE2\xE3\xCF\xD3", "né un testo").await;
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
    std::thread::spawn(move || done.send(read(&path).err()));
    let answer = answer.recv_timeout(std::time::Duration::from_secs(10));
    let error = answer.expect("it waits").expect("refused");
    assert!(error.contains("non è un file"), "{error}");
}
