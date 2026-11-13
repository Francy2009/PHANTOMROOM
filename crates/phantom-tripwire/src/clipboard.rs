//! Ephemeral clipboard scrubber.
//!
//! Sensitive text is marked as excluded from OS clipboard history where the
//! platform supports it (for example
//! `ExcludeClipboardContentFromMonitorProcessing` on Windows), overwritten and
//! cleared automatically after [`CLIPBOARD_SCRUB_DELAY`].

use std::time::Duration;

/// Automatic clipboard clear delay.
pub const CLIPBOARD_SCRUB_DELAY: Duration = Duration::from_secs(20);

/// Clipboard backends supported by the scrubber.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClipboardBackend {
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
