//! Ephemeral clipboard scrubber.
//!
//! An automatic clear is requested after [`CLIPBOARD_SCRUB_DELAY`]. This crate
//! does not implement native clipboard-history exclusion or operating-system
//! clipboard ownership, so clipboard managers may retain a copy and a backend
//! may clear content subsequently copied by another application.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use zeroize::Zeroizing;

/// Automatic clipboard clear delay.
pub const CLIPBOARD_SCRUB_DELAY: Duration = Duration::from_secs(20);

/// Clipboard backend selectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClipboardBackendKind {
    /// Windows clipboard backend selector.
    ///
    /// Native history exclusion is not implemented by this crate.
    Windows,
    /// X11 / Wayland clipboard backend selector.
    ///
    /// Native clipboard ownership is not implemented by this crate.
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
    /// Legacy history-exclusion error retained for API compatibility.
    ///
    /// The scrubber does not claim or implement native history exclusion.
    #[error("clipboard history exclusion failed")]
    ExclusionFailed,
    /// The clipboard could not be cleared.
    #[error("clipboard clear failed")]
    ClearFailed,
}

/// OS clipboard abstraction.
pub trait ClipboardBackend: Send + Sync {
    /// Writes text for timed scrubbing.
    ///
    /// This operation does not mark the text as excluded from native clipboard
    /// history.
    fn set_ephemeral(&self, text: &str) -> Result<(), ClipboardError>;

    /// Clears the clipboard contents.
    ///
    /// A backend without native ownership detection may also clear content
    /// subsequently copied by another application.
    fn clear(&self) -> Result<(), ClipboardError>;
}

/// In-memory clipboard used by tests and headless runs.
#[derive(Debug, Default)]
pub struct InMemoryClipboard {
    content: Mutex<Option<Zeroizing<String>>>,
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

    /// Returns `false`; the in-memory backend has no native clipboard history.
    #[must_use]
    pub const fn history_excluded(&self) -> bool {
        false
    }
}

impl ClipboardBackend for InMemoryClipboard {
    fn set_ephemeral(&self, text: &str) -> Result<(), ClipboardError> {
        *self
            .content
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(Zeroizing::new(text.to_owned()));
        Ok(())
    }

    fn clear(&self) -> Result<(), ClipboardError> {
        *self
            .content
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        Ok(())
    }
}

/// Ephemeral clipboard with automatic scrub.
///
/// A newer ephemeral copy supersedes an older copy's scrub timer. This only
/// tracks writes made by this handle; it is not native clipboard ownership and
/// cannot detect copies made by other applications.
pub struct EphemeralClipboard {
    backend: Arc<dyn ClipboardBackend>,
    scrub_delay: Duration,
    latest_copy: Arc<Mutex<u64>>,
}

impl EphemeralClipboard {
    /// Creates a clipboard with the default 20-second scrub delay.
    #[must_use]
    pub fn new(backend: Arc<dyn ClipboardBackend>) -> Self {
        Self {
            backend,
            scrub_delay: CLIPBOARD_SCRUB_DELAY,
            latest_copy: Arc::new(Mutex::new(0)),
        }
    }

    /// Creates a clipboard with a custom scrub delay (used by tests).
    #[must_use]
    pub fn with_delay(backend: Arc<dyn ClipboardBackend>, scrub_delay: Duration) -> Self {
        Self {
            backend,
            scrub_delay,
            latest_copy: Arc::new(Mutex::new(0)),
        }
    }

    /// Copies text for timed scrubbing and schedules an automatic clear.
    pub fn copy_ephemeral(&self, text: &str) -> Result<(), ClipboardError> {
        let generation = {
            let mut latest_copy = self
                .latest_copy
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let generation = latest_copy.wrapping_add(1);
            self.backend.set_ephemeral(text)?;
            *latest_copy = generation;
            generation
        };
        let backend = Arc::clone(&self.backend);
        let latest_copy = Arc::clone(&self.latest_copy);
        let delay = self.scrub_delay;
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let latest_copy = latest_copy
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if *latest_copy == generation {
                let _ = backend.clear();
            }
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
        assert!(!concrete.history_excluded());

        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(concrete.content().is_none());
        assert!(!concrete.history_excluded());
    }

    #[tokio::test]
    async fn older_scrub_timer_does_not_clear_a_newer_copy() {
        let concrete = Arc::new(InMemoryClipboard::new());
        let clipboard =
            EphemeralClipboard::with_delay(concrete.clone(), Duration::from_millis(200));

        clipboard
            .copy_ephemeral("first secret")
            .expect("first copy");
        tokio::time::sleep(Duration::from_millis(120)).await;
        clipboard
            .copy_ephemeral("second secret")
            .expect("second copy");

        // The first timer has expired, but the second copy is still within its
        // own scrub window and must remain intact.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(concrete.content().as_deref(), Some("second secret"));

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(concrete.content().is_none());
    }
}
