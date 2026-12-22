//! Content Disarm and Reconstruction contract.
//!
//! The host engine is implemented in [`crate::engine`]. This module owns the
//! limits and the error vocabulary shared by the engine, the UI and the tests.

pub use crate::limits::{
    MAX_GUEST_LINEAR_MEMORY_BYTES, MAX_HOST_WORKING_SET_BYTES, MAX_INPUT_BYTES, MAX_OUTPUT_BYTES,
};

/// Fuel budget for a single CDR run (10 billion interpreter units): a few
/// seconds of work for the slowest decoder. It is enough for the longest text
/// ([`MAX_INPUT_BYTES`]) and for the largest pictures that fit in the memory of
/// the guest, about 4 million pixels.
pub const FUEL_BUDGET: u64 = 10_000_000_000;

/// Maximum accepted image width or height.
pub const MAX_IMAGE_DIMENSION: u32 = 4096;

/// Class of content submitted to the CDR pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CdrKind {
    /// PNG image (pixel-only reconstruction).
    Png,
    /// JPEG image (pixel-only reconstruction).
    Jpeg,
    /// WebP image (pixel-only reconstruction).
    WebP,
    /// Plain text / Markdown / forensic log.
    Text,
}

impl CdrKind {
    /// Detects the content class from magic bytes, defaulting to text.
    #[must_use]
    pub fn detect(bytes: &[u8]) -> Self {
        if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            Self::Png
        } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
            Self::Jpeg
        } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
            Self::WebP
        } else {
            Self::Text
        }
    }

    /// Guest ABI discriminator.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Text => 0,
            Self::Png => 1,
            Self::Jpeg => 2,
            Self::WebP => 3,
        }
    }

    /// Decodes a guest ABI discriminator.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            0 => Some(Self::Text),
            1 => Some(Self::Png),
            2 => Some(Self::Jpeg),
            3 => Some(Self::WebP),
            _ => None,
        }
    }

    /// Human-readable label used by the UI.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Png => "PNG",
            Self::Jpeg => "JPEG",
            Self::WebP => "WebP",
            Self::Text => "text",
        }
    }
}

/// CDR engine failures. All variants are fail-closed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CdrError {
    /// The wasm guest trapped, ran out of fuel or exceeded its memory quota.
    #[error("wasm sandbox trap or quota exceeded")]
    SandboxTrapOrQuotaExceeded,
    /// The input is larger than [`MAX_INPUT_BYTES`].
    #[error("input exceeds the maximum accepted size")]
    InputTooLarge,
    /// The reconstructed output is larger than [`MAX_OUTPUT_BYTES`].
    #[error("output exceeds the maximum accepted size")]
    OutputTooLarge,
    /// A CDR buffer allocation or the aggregate working-set budget was exceeded.
    #[error("host CDR buffer allocation or working-set limit exceeded")]
    HostWorkingSetExceeded,
    /// The image dimensions exceed [`MAX_IMAGE_DIMENSION`].
    #[error("image dimensions exceed the maximum accepted size")]
    ImageTooLarge,
    /// The image or document is structurally invalid.
    #[error("malformed {0} payload")]
    Malformed(&'static str),
    /// The text is not valid UTF-8.
    #[error("text payload is not valid UTF-8")]
    InvalidUtf8,
    /// The guest module could not be loaded or instantiated.
    #[error("wasm guest could not be loaded")]
    GuestLoadFailed,
    /// The guest returned a malformed result envelope.
    #[error("wasm guest returned a malformed result")]
    InvalidGuestResult,
}
