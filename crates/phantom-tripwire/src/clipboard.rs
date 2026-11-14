//! Ephemeral clipboard scrubber.
//!
//! Sensitive text is marked as excluded from OS clipboard history where the
//! platform supports it, overwritten and cleared automatically after
//! [`CLIPBOARD_SCRUB_DELAY`].

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zeroize::Zeroizing;

/// Automatic clipboard clear delay.
pub const CLIPBOARD_SCRUB_DELAY: Duration = Duration::from_secs(20);

/// Clipboard backends supported by the scrubber.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClipboardBackendKind {
    /// Windows clipboard with history exclusion.
    Windows,
    /// X11 / Wayland clipboard owned by the process.
    Unix,
    /// In-memory clipboard used by tests and headless runs.
    InMemory,
}

/// Clipboard failures.
#[derive(Debug, thiserror::Error)]
pub enum ClipboardError {
    /// The platform clipboard is unavailable.
    #[error("clipboard backend unavailable")]
    Unavailable,
    /// The text could not be marked as excluded from history.
    #[error("clipboard history exclusion failed")]
    ExclusionFailed,
    /// The clipboard could not be cleared.
    #[error("clipboard clear failed")]
    ClearFailed,
}

/// OS clipboard abstraction.
pub trait ClipboardBackend: Send + Sync {
    /// Writes text marked as excluded from clipboard history.
    fn set_ephemeral(&self, text: &str) -> Result<(), ClipboardError>;

    /// Overwrites and clears the clipboard.
    fn clear(&self) -> Result<(), ClipboardError>;
}

/// In-memory clipboard used by tests and headless runs.
#[derive(Debug, Default)]
pub struct InMemoryClipboard {
    content: Mutex<Option<Zeroizing<String>>>,
    history_excluded: AtomicBool,
}

impl InMemoryClipboard {
    /// Creates an empty clipboard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current text, if any.
    #[must_use]
    pub fn content(&self) -> Option<String> {
        self.content
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|text| text.to_string())
    }

    /// Returns `true` when the last write was excluded from history.
    #[must_use]
    pub fn history_excluded(&self) -> bool {
        self.history_excluded.load(Ordering::SeqCst)
    }
}

impl ClipboardBackend for InMemoryClipboard {
    fn set_ephemeral(&self, text: &str) -> Result<(), ClipboardError> {
        *self
            .content
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(Zeroizing::new(text.to_owned()));
        self.history_excluded.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn clear(&self) -> Result<(), ClipboardError> {
        *self
            .content
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        self.history_excluded.store(false, Ordering::SeqCst);
        Ok(())
    }
}

/// Ephemeral clipboard with automatic scrub.
pub struct EphemeralClipboard {
    backend: Arc<dyn ClipboardBackend>,
    scrub_delay: Duration,
}

impl EphemeralClipboard {
    /// Creates a clipboard with the default 20-second scrub delay.
    #[must_use]
    pub fn new(backend: Arc<dyn ClipboardBackend>) -> Self {
        Self {
            backend,
            scrub_delay: CLIPBOARD_SCRUB_DELAY,
        }
    }

    /// Creates a clipboard with a custom scrub delay (used by tests).
    #[must_use]
    pub fn with_delay(backend: Arc<dyn ClipboardBackend>, scrub_delay: Duration) -> Self {
        Self {
            backend,
            scrub_delay,
        }
    }

    /// Copies text marked as ephemeral and schedules an automatic scrub.
    pub fn copy_ephemeral(&self, text: &str) -> Result<(), ClipboardError> {
        self.backend.set_ephemeral(text)?;
        let backend = Arc::clone(&self.backend);
        let delay = self.scrub_delay;
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let _ = backend.clear();
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ephemeral_copy_is_scrubbed_after_delay() {
        let concrete = Arc::new(InMemoryClipboard::new());
        let clipboard = EphemeralClipboard::with_delay(concrete.clone(), Duration::from_millis(20));

        clipboard.copy_ephemeral("ephemeral secret").expect("copy");
        assert_eq!(concrete.content().as_deref(), Some("ephemeral secret"));
        assert!(concrete.history_excluded());

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(concrete.content().is_none());
        assert!(!concrete.history_excluded());
    }
}
