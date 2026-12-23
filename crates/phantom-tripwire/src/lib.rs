//! # phantom-tripwire
//!
//! USB dead-man's switch: [`UsbGuard`] remembers what is on the USB bus when a
//! session starts and looks at it every 15 ms. A device that arrives, one that
//! leaves, or a bus that can no longer be read raises the [`PanicTrigger`],
//! which wakes the interface at once.
#![forbid(unsafe_code)]

pub mod usb_guard;

pub use usb_guard::{
    PanicTrigger, UsbBus, UsbDeviceKey, UsbDeviceSource, UsbDiff, UsbGuard, UsbGuardError,
    USB_POLL_INTERVAL,
};
