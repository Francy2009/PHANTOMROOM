//! USB bus physical tripwire.
//!
//! The baseline is the BLAKE3 digest of the lexicographically sorted list of
//! `(bus_id, device_address, vendor_id, product_id, serial_number)` tuples.
//! Any change to the set — insertion or removal — is a panic event.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use blake3::Hasher;

/// Polling interval for the USB bus watcher.
pub const USB_POLL_INTERVAL: Duration = Duration::from_millis(15);

/// Maximum tolerated detection latency before the trigger fires.
pub const PANIC_LATENCY_BUDGET: Duration = Duration::from_millis(30);

/// Stable fingerprint of one USB device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UsbDeviceKey {
    /// Bus identifier exposed by the OS.
    pub bus_id: String,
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
        bus_id: impl Into<String>,
        device_address: u8,
        vendor_id: u16,
        product_id: u16,
        serial_number: Option<String>,
    ) -> Self {
        Self {
            bus_id: bus_id.into(),
            device_address,
            vendor_id,
            product_id,
            serial_number,
        }
    }
}

/// Atomic panic signal shared by the tripwire and the UI.
#[derive(Debug, Default)]
pub struct PanicTrigger {
    fired: AtomicBool,
}

impl PanicTrigger {
    /// Creates a non-fired trigger.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fired: AtomicBool::new(false),
        }
    }

    /// Raises the trigger.
    pub fn fire(&self) {
        self.fired.store(true, Ordering::SeqCst);
    }

    /// Returns `true` once the trigger has fired.
    #[must_use]
    pub fn is_fired(&self) -> bool {
        self.fired.load(Ordering::SeqCst)
    }

    /// Clears the trigger (used when re-arming Bunker Mode).
    pub fn reset(&self) {
        self.fired.store(false, Ordering::SeqCst);
    }
}

/// Difference between the armed baseline and the current bus.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsbDiff {
    /// Newly inserted devices.
    pub inserted: Vec<UsbDeviceKey>,
    /// Removed devices.
    pub removed: Vec<UsbDeviceKey>,
}

impl UsbDiff {
    /// Returns `true` when the bus matches the baseline.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inserted.is_empty() && self.removed.is_empty()
    }
}

/// Device source abstraction used by the watcher and by tests.
pub trait UsbDeviceSource: Send + Sync {
    /// Returns the current device set.
    fn snapshot(&self) -> Result<Vec<UsbDeviceKey>, UsbGuardError>;
}

/// Real `nusb` device source.
pub struct NusbDeviceSource;

impl UsbDeviceSource for NusbDeviceSource {
    fn snapshot(&self) -> Result<Vec<UsbDeviceKey>, UsbGuardError> {
        use nusb::MaybeFuture;

        let devices = nusb::list_devices()
            .wait()
            .map_err(|error| UsbGuardError::BusUnavailable(error.to_string()))?;
        Ok(devices
            .map(|device| {
                UsbDeviceKey::new(
                    device.bus_id(),
                    device.device_address(),
                    device.vendor_id(),
                    device.product_id(),
                    device.serial_number().map(str::to_owned),
                )
            })
            .collect())
    }
}

/// Armed USB tripwire.
pub struct UsbGuard {
    baseline: Vec<UsbDeviceKey>,
    baseline_digest: [u8; 32],
    trigger: Arc<PanicTrigger>,
}

impl UsbGuard {
    /// Arms the tripwire with a known device set.
    #[must_use]
    pub fn arm(devices: Vec<UsbDeviceKey>, trigger: Arc<PanicTrigger>) -> Self {
        let digest = baseline_digest(&devices);
        Self {
            baseline: devices,
            baseline_digest: digest,
            trigger,
        }
    }

    /// Arms the tripwire from a live device source.
    pub fn from_source(
        source: &dyn UsbDeviceSource,
        trigger: Arc<PanicTrigger>,
    ) -> Result<Self, UsbGuardError> {
        Ok(Self::arm(source.snapshot()?, trigger))
    }

    /// Baseline digest captured at arming time.
    #[must_use]
    pub const fn baseline_digest(&self) -> [u8; 32] {
        self.baseline_digest
    }

    /// Compares the current bus with the baseline and fires the trigger on any
    /// insertion or removal.
    #[must_use]
    pub fn check(&self, current: &[UsbDeviceKey]) -> UsbDiff {
        let baseline: BTreeSet<&UsbDeviceKey> = self.baseline.iter().collect();
        let current_set: BTreeSet<&UsbDeviceKey> = current.iter().collect();
        let inserted = current_set
            .difference(&baseline)
            .map(|key| (*key).clone())
            .collect();
        let removed = baseline
            .difference(&current_set)
            .map(|key| (*key).clone())
            .collect();
        let diff = UsbDiff { inserted, removed };
        if !diff.is_empty() {
            self.trigger.fire();
        }
        diff
    }

    /// Polls the source until a change is detected, then returns.
    pub async fn run(
        self,
        source: Arc<dyn UsbDeviceSource>,
        interval: Duration,
    ) -> Result<(), UsbGuardError> {
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            let source = Arc::clone(&source);
            let devices = tokio::task::spawn_blocking(move || source.snapshot())
                .await
                .map_err(|_| UsbGuardError::Enumeration("usb poll task".to_owned()))??;
            if !self.check(&devices).is_empty() {
                return Ok(());
            }
        }
    }
}

/// Computes the order-independent BLAKE3 baseline digest of a device set.
#[must_use]
pub fn baseline_digest(devices: &[UsbDeviceKey]) -> [u8; 32] {
    let mut sorted = devices.to_vec();
    sorted.sort();
    let mut hasher = Hasher::new();
    hasher.update(b"phantomroom-usb-baseline-v2");
    hasher.update(&(sorted.len() as u64).to_le_bytes());
    for device in &sorted {
        hasher.update(&(device.bus_id.len() as u64).to_le_bytes());
        hasher.update(device.bus_id.as_bytes());
        hasher.update(&[device.device_address]);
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

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    fn baseline() -> Vec<UsbDeviceKey> {
        vec![
            UsbDeviceKey::new("1", 2, 0x1111, 0x2222, Some("token-a".to_owned())),
            UsbDeviceKey::new("1", 3, 0x3333, 0x4444, None),
            UsbDeviceKey::new("2", 2, 0x5555, 0x6666, Some("token-b".to_owned())),
            UsbDeviceKey::new("2", 3, 0x7777, 0x8888, None),
        ]
    }

    #[test]
    fn nusb_enumeration_is_graceful() {
        use nusb::MaybeFuture;

        match nusb::list_devices().wait() {
            Ok(devices) => {
                let _ = devices.count();
            }
            Err(_) => {
                // Container without /dev/bus/usb: graceful skip.
            }
        }
    }

    #[test]
    fn insertion_fires_trigger_under_five_milliseconds() {
        let baseline = baseline();
        let trigger = Arc::new(PanicTrigger::new());
        let guard = UsbGuard::arm(baseline.clone(), Arc::clone(&trigger));

        let mut current = baseline;
        current.push(UsbDeviceKey::new(
            "3",
            4,
            0xDEAD,
            0xBEEF,
            Some("Cellebrite".to_owned()),
        ));

        let start = Instant::now();
        let diff = guard.check(&current);
        let elapsed = start.elapsed();

        assert_eq!(diff.inserted.len(), 1);
        assert!(diff.removed.is_empty());
        assert!(trigger.is_fired());
        assert!(
            elapsed < Duration::from_millis(5),
            "trigger latency {elapsed:?}"
        );
    }

    #[test]
    fn removal_fires_trigger() {
        let baseline = baseline();
        let trigger = Arc::new(PanicTrigger::new());
        let guard = UsbGuard::arm(baseline.clone(), Arc::clone(&trigger));
        let current = baseline[1..].to_vec();

        let diff = guard.check(&current);
        assert_eq!(diff.removed.len(), 1);
        assert!(trigger.is_fired());
    }

    #[test]
    fn baseline_digest_is_order_independent() {
        let mut reversed = baseline();
        reversed.reverse();
        assert_eq!(baseline_digest(&baseline()), baseline_digest(&reversed));
    }
}
