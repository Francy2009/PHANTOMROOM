//! # phantom-app
//!
//! Terminal-only front-end of PHANTOMROOM. There is no GUI, no window system
//! and no renderer: the binary is a line-oriented command-line program.
//!
//! * [`cli`] — strict argument parsing;
//! * [`doctor`] — what this machine can protect (`phantomroom doctor`);
//! * [`session`] — handshake, SAS gate, isochronous tunnel and file flow;
//! * [`terminal`] — the interactive loop (chat, files, vault, panic wipe).

pub mod cli;
pub mod doctor;
pub mod session;
pub mod terminal;

pub use cli::{Command, Mode, RunOptions};
pub use session::{
    SessionCommand, SessionError, SessionEvent, SessionHandle, TorJoinError, TorJoinInfo,
};

/// Product name.
pub const APP_NAME: &str = "PHANTOMROOM";
