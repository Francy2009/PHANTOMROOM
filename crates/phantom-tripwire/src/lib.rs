//! # phantom-tripwire
//!
//! Physical and clipboard tripwires:
//!
//! * [`usb_guard`] — non-empty BLAKE3 baseline of the USB bus, polled every
//!   15 ms while Bunker Mode is active; insertion, removal or enumeration
//!   failure raises the atomic [`PanicTrigger`] and directly notifies waiting
//!   subscribers without the UI heartbeat.
//! * [`clipboard`] — ephemeral copy with a timed clear request after 20 seconds.
//!   Native clipboard-history exclusion and OS ownership are not implemented.

pub mod clipboard;
pub mod usb_guard;

pub use clipboard::{
    ClipboardBackend, ClipboardBackendKind, ClipboardError, EphemeralClipboard, InMemoryClipboard,
    CLIPBOARD_SCRUB_DELAY,
};
pub use usb_guard::{
    baseline_digest, NusbDeviceSource, PanicTrigger, UsbDeviceKey, UsbDeviceSource, UsbDiff,
    UsbGuard, UsbGuardError, USB_POLL_INTERVAL,
};
