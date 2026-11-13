//! # phantom-app
//!
//! CPU-only `iced` front-end (tiny-skia software renderer). The crate is split
//! into a library so the state machine (`AppState`, scrambled keypad,
//! focus-locked preview) can be tested without opening a window.
//!
//! The four screens and the boot sequence land in Step 7.

pub mod app_state;
pub mod views;

/// Product name shown in the window title.
pub const APP_NAME: &str = "PHANTOMROOM";

/// Crate version as compiled into the binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
