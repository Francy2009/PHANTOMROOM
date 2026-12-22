//! # phantom-app
//!
//! The terminal app `phantom`. The crate is a library plus a small program, so
//! that everything ([`tui::TuiApp`], [`AppState`], the sessions) can be tested
//! without a terminal.

pub mod app_state;
pub mod cover;
pub mod delivery;
pub mod hardening;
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
