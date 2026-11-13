//! UI views.
//!
//! Each screen is implemented in Step 7:
//!
//! * [`boot`] — bootstrap progress and active isolation tier;
//! * [`pairing`] — scrambled keypad / word picker and decoy code;
//! * [`sas`] — blocking six-emoji verification gate;
//! * [`workspace`] — chat, CBR metronome, file transfer and focus-locked
//!   preview.

pub mod boot;
pub mod pairing;
pub mod sas;
pub mod workspace;
