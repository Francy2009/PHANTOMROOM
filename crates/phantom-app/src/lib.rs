//! # phantom-app
//!
//! The terminal app `phantomroom`. The crate is a library plus a small program, so
//! that everything ([`tui::TuiApp`], [`AppState`], the sessions) can be tested
//! without a terminal.

pub mod app_state;
pub mod chat_log;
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
    AppEvent, AppState, ChatParty, Delivery, FileEntry, Outgoing, PreviewBuffer, Screen,
};
pub use chat_log::{ChatLine, ChatLog, MAX_CHAT_LINES};
pub use session::{
    FileFailure, ProgressStep, SessionCommand, SessionError, SessionEvent, SessionHandle,
};

/// What this program is and is not, before anybody relies on it: one sentence
/// for each line. It declares, it does not limit what the licence allows.
pub const DISCLAIMER: [&str; 3] = [
    "Progetto scientifico, così com'è e senza garanzie.",
    "Nessun professionista ne ha controllato la sicurezza.",
    "Siamo contrari a ogni uso illegale.",
];

/// Keys, messages and file contents go through many buffers, also in the
/// libraries: none is given back as it was.
#[global_allocator]
static ALLOCATOR: phantom_mem::WipingAllocator = phantom_mem::WipingAllocator::new();
