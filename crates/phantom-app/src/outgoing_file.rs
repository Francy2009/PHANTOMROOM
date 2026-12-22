//! A file chosen by the person, read once and passed through the CDR sandbox.

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use phantom_mem::SecretVec;
use phantom_net::clean_name;
use phantom_wasm_cdr::{
    strip_metadata, CdrEngine, CdrError, CdrKind, MAX_IMAGE_DIMENSION, MAX_INPUT_BYTES,
};
use zeroize::Zeroizing;

/// The kernel cage refuses to read most of the disk: see
/// [`crate::hardening::engage_kernel_cage`].
const NOT_ALLOWED: &str = "non ho il permesso di leggerlo. Per sicurezza non leggo file e \
                           cartelle nascosti, né quello che sta fuori dalla cartella personale, \
                           da /tmp e dai dischi collegati. Un file messo nella cartella personale \
                           dopo l'avvio va spostato in una delle sue cartelle";

/// File loaded and sanitised by the blocking CDR worker.
pub struct LoadedFile {
    /// Base name, as the other person will see it.
    pub name: String,
    /// Content class.
    pub kind: CdrKind,
    /// Image width.
    pub width: u32,
    /// Image height.
    pub height: u32,
    /// Sanitised payload (used for the local preview and vault storage).
    pub payload: Arc<SecretVec>,
    /// What goes to the other person: the text as it is shown here, or the
    /// picture without its metadata. Their sandbox rebuilds it again.
    pub sent: Arc<SecretVec>,
}

/// Reads, size-checks and CDR-sanitises a local file on a blocking worker.
pub async fn load_file(path: PathBuf) -> Result<Arc<LoadedFile>, String> {
    tokio::task::spawn_blocking(move || {
        let name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        prepare(&clean_name(&name), &read(&path)?)
            .map(Arc::new)
            .map_err(explain)
    })
    .await
    .map_err(|_| explain(CdrError::GuestLoadFailed))?
}

fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let failed = |error: std::io::Error| match error.kind() {
        ErrorKind::PermissionDenied => NOT_ALLOWED.to_owned(),
        ErrorKind::NotFound => "non esiste".to_owned(),
        _ => format!("non riesco a leggerlo ({error})"),
    };
    // Before opening it: a pipe would wait for ever for somebody to write.
    let metadata = std::fs::metadata(path).map_err(failed)?;
    if !metadata.is_file() {
        return Err("non è un file (forse è una cartella)".to_owned());
    }
    if metadata.len() > MAX_INPUT_BYTES as u64 {
        return Err(explain(CdrError::InputTooLarge));
    }
    // One more than allowed: it may have grown meanwhile.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_INPUT_BYTES + 1));
    File::open(path)
        .map_err(failed)?
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    Ok(bytes)
}

/// Makes what is sent and what is shown here. The second comes from the first:
/// nothing goes to the other person that is not seen on this side.
fn prepare(name: &str, bytes: &[u8]) -> Result<LoadedFile, CdrError> {
    let secret = |bytes: &[u8]| {
        SecretVec::from_slice(bytes)
            .map(Arc::new)
            .map_err(|_| CdrError::HostWorkingSetExceeded)
    };
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(CdrError::InputTooLarge);
    }
    let kind = CdrKind::detect(bytes);
    let (output, sent) = if kind == CdrKind::Text {
        let output = CdrEngine::sanitize(bytes, kind)?;
        if output.payload.as_slice().is_empty() {
            return Err(CdrError::Malformed(kind.label()));
        }
        (output, None)
    } else {
        let stripped = strip_metadata(bytes, kind)?;
        let output = CdrEngine::sanitize(&stripped, kind)?;
        (output, Some(secret(&stripped)?))
    };
    let payload = Arc::new(output.payload);
    Ok(LoadedFile {
        name: name.to_owned(),
        kind,
        width: output.width,
        height: output.height,
        sent: sent.unwrap_or_else(|| Arc::clone(&payload)),
        payload,
    })
}

fn explain(error: CdrError) -> String {
    match error {
        CdrError::InputTooLarge => {
            format!("è più grande di {} MiB", MAX_INPUT_BYTES / (1024 * 1024))
        }
        CdrError::InvalidUtf8 | CdrError::Malformed("text") => {
            "è vuoto, oppure non è né un testo né un'immagine PNG, JPEG o WebP".to_owned()
        }
        CdrError::Malformed(_) | CdrError::ImageTooLarge => format!(
            "l'immagine è danneggiata o animata, ha un lato di più di {MAX_IMAGE_DIMENSION} \
             pixel, oppure contiene dati che non so togliere"
        ),
        CdrError::SandboxTrapOrQuotaExceeded
        | CdrError::OutputTooLarge
        | CdrError::HostWorkingSetExceeded => {
            "è danneggiato, oppure è troppo grande da controllare: le immagini possono avere al \
             massimo circa 4 milioni di pixel (2 milioni i JPEG progressivi)"
                .to_owned()
        }
        CdrError::GuestLoadFailed | CdrError::InvalidGuestResult => {
            "il controllo dei file non funziona su questo computer".to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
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
        let mut photo =
            include_bytes!("../../phantom-wasm-cdr/tests/pictures/baseline.jpg").to_vec();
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
}
