//! # phantom-app
//!
//! CPU-only `iced` front-end (tiny-skia software renderer). The crate is split
//! into a library so the state machine (`AppState`, scrambled keypad,
//! focus-locked preview) can be tested without opening a window.

pub mod app;
pub mod app_state;
pub mod cover;
pub mod hardening;
pub mod observers;
pub mod session;
pub mod tui;
pub mod views;

pub use app::{Message, PhantomApp};
pub use app_state::{
    AppEvent, AppState, BootReport, ChatLine, ChatParty, FileEntry, PreviewBuffer, Screen,
    MAX_CHAT_LINES,
};
pub use session::{
    ProgressStep, SessionCommand, SessionError, SessionEvent, SessionHandle, TorJoinError,
    TorJoinInfo,
};

/// Product name shown in the window title.
pub const APP_NAME: &str = "PHANTOMROOM";
