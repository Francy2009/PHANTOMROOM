//! Testable UI state machine.
//!
//! The state machine is deliberately independent from `iced` widgets so that
//! focus-loss wiping and keypad scrambling can be verified in unit tests. The
//! concrete implementation lands in Step 7.

/// Screens of the boot → pairing → SAS → workspace flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Screen {
    /// Boot / transport initialisation.
    Boot,
    /// Room code generation or entry.
    ScrambledPairing,
    /// Blocking SAS verification gate.
    SasVerify,
    /// Bunker workspace.
    BunkerWorkspace,
}

/// Events that can affect the UI state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    /// The main window lost focus.
    WindowUnfocused,
    /// The main window was minimised.
    WindowMinimised,
    /// The user pressed a scrambled keypad button.
    KeypadPressed(u16),
    /// The user confirmed the SAS.
    SasConfirmed,
    /// The emergency panic shortcut was pressed.
    PanicRequested,
}
