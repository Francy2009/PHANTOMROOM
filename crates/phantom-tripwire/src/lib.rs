//! # phantom-tripwire
//!
//! Physical and clipboard tripwires:
//!
//! * [`usb_guard`] — BLAKE3 baseline of the USB bus, polled every 15 ms while
//!   Bunker Mode is active; any insertion or removal raises the atomic
//!   `PanicTrigger` in well under 30 ms.
//! * [`clipboard`] — ephemeral copy with OS history exclusion and automatic
//!   overwrite after 20 seconds.

pub mod clipboard;
pub mod usb_guard;

pub use clipboard::CLIPBOARD_SCRUB_DELAY;
pub use usb_guard::{baseline_digest, UsbDeviceKey, USB_POLL_INTERVAL};

/// Crate version as compiled into the binary.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
