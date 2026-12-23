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
#[path = "outgoing_file_tests.rs"]
mod tests;
