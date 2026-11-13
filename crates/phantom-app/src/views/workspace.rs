//! Bunker workspace: chat, CBR indicator, USB tripwire toggle and preview.

/// Maximum number of chat lines retained in the ephemeral transcript.
pub const MAX_CHAT_LINES: usize = 512;

/// Maximum size of a decrypted preview buffer kept in RAM (16 MiB).
pub const MAX_PREVIEW_BYTES: usize = 16 * 1024 * 1024;
