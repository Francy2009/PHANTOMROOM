//! A file chosen by the person, read once and passed through the CDR sandbox.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
use std::path::PathBuf;
use std::sync::Arc;

use phantom_mem::SecretVec;
use phantom_wasm_cdr::{CdrEngine, CdrKind, MAX_INPUT_BYTES};
use zeroize::Zeroizing;

/// The kernel cage refuses to read most of the disk: see
/// [`crate::hardening::engage_kernel_cage`].
const NOT_ALLOWED: &str = "non ho il permesso di leggerlo. Per sicurezza non leggo file e \
                           cartelle nascosti, né quello che sta fuori dalla cartella personale, \
                           da /tmp e dai dischi collegati. Un file messo nella cartella personale \
                           dopo l'avvio va spostato in una delle sue cartelle";

/// File loaded and sanitised by the blocking CDR worker.
pub struct LoadedFile {
    /// Sanitised base name.
    pub name: String,
    /// Content class.
    pub kind: CdrKind,
    /// Image width.
    pub width: u32,
    /// Image height.
    pub height: u32,
    /// Sanitised payload (used for the local preview and vault storage).
    pub payload: Arc<SecretVec>,
    /// Original file bytes, sent to the peer so *its* CDR performs the
    /// sanitisation. Kept in a zeroizing secret buffer.
    pub original: Arc<SecretVec>,
}

/// Reads, size-checks and CDR-sanitises a local file on a blocking worker.
pub async fn load_file(path: PathBuf) -> Result<Arc<LoadedFile>, String> {
    tokio::task::spawn_blocking(move || {
        let mut file =
            OpenOptions::new()
                .read(true)
                .open(&path)
                .map_err(|error| match error.kind() {
                    ErrorKind::PermissionDenied => NOT_ALLOWED.to_owned(),
                    _ => error.to_string(),
                })?;
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        if !metadata.file_type().is_file() {
            return Err("only regular files can be loaded".to_owned());
        }
        if metadata.len() > MAX_INPUT_BYTES as u64 {
            return Err(format!(
                "file is larger than the {} MiB CDR limit",
                MAX_INPUT_BYTES / (1024 * 1024)
            ));
        }
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_owned());
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            usize::try_from(metadata.len())
                .unwrap_or(MAX_INPUT_BYTES)
                .min(MAX_INPUT_BYTES),
        ));
        (&mut file)
            .take(MAX_INPUT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        if bytes.len() > MAX_INPUT_BYTES {
            return Err(format!(
                "file is larger than the {} MiB CDR limit",
                MAX_INPUT_BYTES / (1024 * 1024)
            ));
        }
        let kind = CdrKind::detect(&bytes);
        let original = SecretVec::from_slice(&bytes).map_err(|error| error.to_string())?;
        let output = CdrEngine::sanitize(&bytes, kind).map_err(|error| error.to_string())?;
        Ok(Arc::new(LoadedFile {
            name,
            kind,
            width: output.width,
            height: output.height,
            payload: Arc::new(output.payload),
            original: Arc::new(original),
        }))
    })
    .await
    .map_err(|error| error.to_string())?
}
