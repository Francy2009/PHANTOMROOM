//! # phantom-app
//!
//! The terminal app `phantom`. The crate is a library plus a small program, so
//! that everything ([`tui::TuiApp`], [`AppState`], the sessions) can be tested
//! without a terminal.

pub mod app_state;
pub mod cover;
pub mod delivery;
pub mod hardening;
#[cfg(all(test, target_os = "linux"))]
mod memory_search;
pub mod observers;
pub mod outgoing_file;
pub mod session;
pub mod tui;

pub use app_state::{
    AppEvent, AppState, ChatLine, ChatParty, Delivery, FileEntry, Outgoing, PreviewBuffer, Screen,
    MAX_CHAT_LINES,
};
pub use session::{
    FileFailure, ProgressStep, SessionCommand, SessionError, SessionEvent, SessionHandle,
};

/// Keys, messages and file contents go through many buffers, also in the
/// libraries: none is given back as it was.
#[global_allocator]
static ALLOCATOR: phantom_mem::WipingAllocator = phantom_mem::WipingAllocator::new();
