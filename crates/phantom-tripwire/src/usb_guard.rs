//! USB bus physical tripwire.
//!
//! The baseline is the BLAKE3 digest of the lexicographically sorted list of
//! `(bus_number, device_address, vendor_id, product_id, serial_number)`
//! tuples. Any change to the set — insertion or removal — is a panic event.

use std::time::Duration;

use blake3::Hasher;

/// Polling interval for the USB bus watcher.
pub const USB_POLL_INTERVAL: Duration = Duration::from_millis(15);

/// Maximum tolerated detection latency before the trigger fires.
pub const PANIC_LATENCY_BUDGET: Duration = Duration::from_millis(30);

/// Stable fingerprint of one USB device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UsbDeviceKey {
    /// USB bus number.
    pub bus_number: u8,
    /// Device address on the bus.
    pub device_address: u8,
    /// USB vendor identifier.
    pub vendor_id: u16,
    /// USB product identifier.
    pub product_id: u16,
    /// Serial number, when the device exposes one.
    pub serial_number: Option<String>,
}

impl UsbDeviceKey {
    /// Builds a fingerprint from the fields exposed by `nusb`.
    #[must_use]
    pub fn new(
        bus_number: u8,
        device_address: u8,
        vendor_id: u16,
        product_id: u16,
        serial_number: Option<String>,
    ) -> Self {
        Self {
            bus_number,
            device_address,
            vendor_id,
            product_id,
            serial_number,
        }
    }
}

/// Computes the order-independent BLAKE3 baseline digest of a device set.
///
/// The input is sorted first so that enumeration order never changes the
/// digest. Each field is length-prefixed to avoid ambiguous concatenations.
#[must_use]
pub fn baseline_digest(devices: &[UsbDeviceKey]) -> [u8; 32] {
    let mut sorted = devices.to_vec();
    sorted.sort();
    let mut hasher = Hasher::new();
    hasher.update(b"phantomroom-usb-baseline-v1");
    hasher.update(&(sorted.len() as u64).to_le_bytes());
    for device in &sorted {
        hasher.update(&[device.bus_number, device.device_address]);
        hasher.update(&device.vendor_id.to_le_bytes());
        hasher.update(&device.product_id.to_le_bytes());
        match &device.serial_number {
            Some(serial) => {
                hasher.update(&[1]);
                hasher.update(&(serial.len() as u64).to_le_bytes());
                hasher.update(serial.as_bytes());
            }
            None => {
                hasher.update(&[0]);
                hasher.update(&0u64.to_le_bytes());
            }
        }
    }
    *hasher.finalize().as_bytes()
}

/// USB tripwire failures.
#[derive(Debug, thiserror::Error)]
pub enum UsbGuardError {
    /// The USB bus is not accessible in this environment.
    #[error("USB bus is not accessible: {0}")]
    BusUnavailable(String),
    /// Device enumeration failed.
    #[error("USB device enumeration failed: {0}")]
    Enumeration(String),
}
