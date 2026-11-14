//! # phantom-tripwire
//!
//! Physical and clipboard tripwires:
//!
//! * [`usb_guard`] — BLAKE3 baseline of the USB bus, polled every 15 ms while
//!   Bunker Mode is active; any insertion or removal raises the atomic
//!   [`PanicTrigger`] in well under 30 ms.
//! * [`clipboard`] — ephemeral copy with OS history exclusion and automatic
//!   overwrite after 20 seconds.

pub mod clipboard;
pub mod usb_guard;

pub use clipboard::{
    ClipboardBackend, ClipboardBackendKind, ClipboardError, EphemeralClipboard, InMemoryClipboard,
    CLIPBOARD_SCRUB_DELAY,
};
pub use usb_guard::{
    baseline_digest, NusbDeviceSource, PanicTrigger, UsbDeviceKey, UsbDeviceSource, UsbDiff,
    UsbGuard, UsbGuardError, PANIC_LATENCY_BUDGET, USB_POLL_INTERVAL,
};
