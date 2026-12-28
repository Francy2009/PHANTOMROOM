//! A file chosen by the person, read once and passed through the CDR sandbox.
//!
//! Of a PDF or DOCX document only the text leaves, as a text file: the other
//! person has nothing that could open the document, and does not have to trust
//! it.

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use phantom_mem::{open_to_read, SecretVec};
use phantom_net::{clean_name, MAX_NAME_CHARS};
use phantom_wasm_cdr::{
    strip_metadata, CdrEngine, CdrError, CdrKind, DocumentKind, MAX_IMAGE_DIMENSION,
    MAX_INPUT_BYTES,
};
use zeroize::Zeroizing;

use crate::hardening::{is_hidden, real_home};

/// The kernel cage refuses to read most of the disk: see
/// [`crate::hardening::engage_kernel_cage`].
const NOT_ALLOWED: &str = "non ho il permesso di leggerlo. Per sicurezza non leggo file e \
                           cartelle nascosti, né quello che sta fuori dalla cartella personale, \
                           da /tmp e dai dischi collegati. Un file messo nella cartella personale \
                           dopo l'avvio va spostato in una delle sue cartelle";

/// Keys and passwords are usually in files like these.
const HIDDEN: &str =
    "è nascosto, o sta in una cartella nascosta (il nome inizia con un punto). Per \
                      sicurezza i file nascosti non partono. Se vuoi davvero inviarlo, fanne una \
                      copia con un altro nome";

/// File loaded and sanitised by the blocking CDR worker.
pub struct LoadedFile {
    /// Base name, as the other person will see it.
    pub name: String,
    /// Content class.
    pub kind: CdrKind,
    /// The document that the text was taken from, if it was one.
    pub document: Option<DocumentKind>,
    /// Image width.
    pub width: u32,
    /// Image height.
    pub height: u32,
    /// Sanitised payload (used for the local preview and vault storage).
    pub payload: Arc<SecretVec>,
    /// What goes to the other person: the text as it is shown here, also when
    /// it comes from a document, or the picture without its metadata. Their
    /// sandbox rebuilds it again.
    pub sent: Arc<SecretVec>,
}

/// Reads, size-checks and CDR-sanitises a local file on a blocking worker.
pub async fn load_file(path: PathBuf) -> Result<Arc<LoadedFile>, String> {
    tokio::task::spawn_blocking(move || {
        let name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let home = std::env::var_os("HOME").map(PathBuf::from);
        prepare(&clean_name(&name), &read(&path, home)?).map(Arc::new)
    })
    .await
    .map_err(|_| explain(CdrError::GuestLoadFailed))?
}

fn failed(error: std::io::Error) -> String {
    match error.kind() {
        ErrorKind::PermissionDenied => NOT_ALLOWED.to_owned(),
        ErrorKind::NotFound => "non esiste".to_owned(),
        _ => format!("non riesco a leggerlo ({error})"),
    }
}

fn read(path: &Path, home: Option<PathBuf>) -> Result<Zeroizing<Vec<u8>>, String> {
    let home = real_home(home);
    let named_hidden = path
        .file_name()
        .is_some_and(|name| is_hidden(name.as_ref(), None));
    // The cage may refuse to open it: this says why.
    let real = std::fs::canonicalize(path).map_err(failed)?;
    if named_hidden || is_hidden(&real, home.as_deref()) {
        return Err(HIDDEN.to_owned());
    }
    read_checked(&real, home.as_deref())
}

/// Reads `real`, whose path is good. What counts is the file that is opened:
/// meanwhile another program may have put a link to a hidden one in its place.
fn read_checked(real: &Path, home: Option<&Path>) -> Result<Zeroizing<Vec<u8>>, String> {
    let (file, place) = open_to_read(real).map_err(failed)?;
    if is_hidden(&place, home) {
        return Err(HIDDEN.to_owned());
    }
    let metadata = file.metadata().map_err(failed)?;
    if !metadata.is_file() {
        return Err("non è un file (forse è una cartella)".to_owned());
    }
    if metadata.len() > MAX_INPUT_BYTES as u64 {
        return Err(explain(CdrError::InputTooLarge));
    }
    // One more than allowed: it may have grown meanwhile.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_INPUT_BYTES + 1));
    file.take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    Ok(bytes)
}

/// Makes what is sent and what is shown here. The second comes from the first:
/// nothing goes to the other person that is not seen on this side.
fn prepare(name: &str, bytes: &[u8]) -> Result<LoadedFile, String> {
    if bytes.len() > MAX_INPUT_BYTES {
        return Err(explain(CdrError::InputTooLarge));
    }
    match DocumentKind::detect(bytes) {
        Some(kind) => prepare_document(name, bytes, kind),
        None => prepare_file(name, bytes).map_err(explain),
    }
}

fn prepare_file(name: &str, bytes: &[u8]) -> Result<LoadedFile, CdrError> {
    let secret = |bytes: &[u8]| {
        SecretVec::from_slice(bytes)
            .map(Arc::new)
            .map_err(|_| CdrError::HostWorkingSetExceeded)
    };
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
        document: None,
        width: output.width,
        height: output.height,
        sent: sent.unwrap_or_else(|| Arc::clone(&payload)),
        payload,
    })
}

fn prepare_document(name: &str, bytes: &[u8], kind: DocumentKind) -> Result<LoadedFile, String> {
    let output =
        CdrEngine::document_text(bytes, kind).map_err(|error| explain_document(kind, error))?;
    if output.payload.as_slice().is_empty() {
        return Err(format!(
            "in questo {} non ho trovato testo da inviare (forse è una scansione: di un documento \
             parte solo il testo)",
            kind.label()
        ));
    }
    let payload = Arc::new(output.payload);
    Ok(LoadedFile {
        name: name_of_text(name),
        kind: output.kind,
        document: Some(kind),
        width: output.width,
        height: output.height,
        sent: Arc::clone(&payload),
        payload,
    })
}

/// The name says that what arrives is a text and not the document.
fn name_of_text(document: &str) -> String {
    const EXTENSION: &str = ".txt";
    let room = MAX_NAME_CHARS - EXTENSION.len();
    let mut name: String = document.chars().take(room).collect();
    name.push_str(EXTENSION);
    name
}

fn explain_document(kind: DocumentKind, error: CdrError) -> String {
    match error {
        CdrError::Malformed(_) => match kind {
            DocumentKind::Pdf => {
                "questo PDF è danneggiato, protetto da una password o troppo lungo".to_owned()
            }
            DocumentKind::Docx => "non è un DOCX che so leggere: è danneggiato, protetto da una \
                                   password o troppo lungo, oppure è un archivio o un documento \
                                   di un altro tipo"
                .to_owned(),
        },
        CdrError::SandboxTrapOrQuotaExceeded
        | CdrError::OutputTooLarge
        | CdrError::HostWorkingSetExceeded => format!(
            "questo {} è danneggiato, oppure è troppo lungo o complicato da controllare",
            kind.label()
        ),
        error => explain(error),
    }
}

fn explain(error: CdrError) -> String {
    match error {
        CdrError::InputTooLarge => {
            format!("è più grande di {} MiB", MAX_INPUT_BYTES / (1024 * 1024))
        }
        CdrError::InvalidUtf8 | CdrError::Malformed("text") => {
            "è vuoto, oppure non è né un testo, né un PDF o DOCX, né un'immagine PNG, \
             JPEG o WebP"
                .to_owned()
        }
        CdrError::RebuiltTooLarge => format!(
            "riscritta senza i dati nascosti, l'immagine supera {} MiB: salvala più piccola, o \
             in JPEG",
            MAX_INPUT_BYTES / (1024 * 1024)
        ),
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
#[path = "outgoing_file_tests.rs"]
mod tests;
