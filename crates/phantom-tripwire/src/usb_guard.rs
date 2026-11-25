//! USB bus physical tripwire.
//!
//! The baseline is the BLAKE3 digest of the lexicographically sorted list of
//! `(bus_id, device_address, vendor_id, product_id, serial_number)` tuples.
//! Any change to the set — insertion or removal — is a panic event.

use std::collections::BTreeSet;
#[cfg(target_os = "linux")]
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use blake3::Hasher;
use tokio::sync::Notify;

/// Polling interval for the USB bus watcher.
pub const USB_POLL_INTERVAL: Duration = Duration::from_millis(15);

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
///
/// Waiting subscribers are notified directly when the trigger fires; they do
/// not need to poll the atomic flag on the UI heartbeat.
#[derive(Debug, Default)]
pub struct PanicTrigger {
    fired: AtomicBool,
    event: Notify,
}

impl PanicTrigger {
    /// Creates a non-fired trigger.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fired: AtomicBool::new(false),
            event: Notify::const_new(),
        }
    }

    /// Raises the trigger and wakes every waiting subscriber.
    pub fn fire(&self) {
        self.fired.store(true, Ordering::SeqCst);
        self.event.notify_waiters();
    }

    /// Returns `true` once the trigger has fired.
    #[must_use]
    pub fn is_fired(&self) -> bool {
        self.fired.load(Ordering::SeqCst)
    }

    /// Waits until the trigger fires without polling.
    ///
    /// This returns immediately if the trigger has already fired. Registering
    /// the notification before checking the flag avoids a lost-wakeup race.
    pub async fn wait(&self) {
        loop {
            let notified = self.event.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_fired() {
                return;
            }
            notified.await;
        }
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

/// Real USB device source.
///
/// Linux reads sysfs strictly so an entry that `nusb` would silently omit is an
/// enumeration error rather than an unchanged bus. Other platforms use `nusb`.
pub struct NusbDeviceSource;

impl UsbDeviceSource for NusbDeviceSource {
    #[cfg(target_os = "linux")]
    fn snapshot(&self) -> Result<Vec<UsbDeviceKey>, UsbGuardError> {
        linux_sysfs_snapshot()
    }

    #[cfg(not(target_os = "linux"))]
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

#[cfg(target_os = "linux")]
fn linux_sysfs_snapshot() -> Result<Vec<UsbDeviceKey>, UsbGuardError> {
    linux_sysfs_snapshot_at(Path::new("/sys/bus/usb/devices"))
}

#[cfg(target_os = "linux")]
fn linux_sysfs_snapshot_at(root: &Path) -> Result<Vec<UsbDeviceKey>, UsbGuardError> {
    let entries = std::fs::read_dir(root)
        .map_err(|error| UsbGuardError::BusUnavailable(error.to_string()))?;
    let mut devices = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| UsbGuardError::Enumeration(error.to_string()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| UsbGuardError::Enumeration("non-UTF-8 sysfs device name".to_owned()))?;
        if name.starts_with("usb") || name.contains(':') {
            continue;
        }
        if !is_device_entry(&name) {
            return Err(UsbGuardError::Enumeration(format!(
                "unexpected sysfs entry {name}"
            )));
        }

        let path = entry.path();
        let bus_id = format!("{:03}", read_decimal::<u8>(&path, "busnum")?);
        let device_address = read_decimal::<u8>(&path, "devnum")?;
        let vendor_id = read_hex_u16(&path, "idVendor")?;
        let product_id = read_hex_u16(&path, "idProduct")?;
        let serial_number = match path.join("serial").try_exists() {
            Ok(true) => Some(read_attribute(&path, "serial")?),
            Ok(false) => None,
            Err(error) => {
                return Err(UsbGuardError::Enumeration(format!(
                    "cannot inspect {}: {error}",
                    path.join("serial").display()
                )));
            }
        };
        devices.push(UsbDeviceKey::new(
            bus_id,
            device_address,
            vendor_id,
            product_id,
            serial_number,
        ));
    }
    devices.sort();
    Ok(devices)
}

#[cfg(target_os = "linux")]
fn is_device_entry(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b'.'))
}

#[cfg(target_os = "linux")]
fn read_attribute(path: &Path, attribute: &str) -> Result<String, UsbGuardError> {
    let path = path.join(attribute);
    std::fs::read_to_string(&path)
        // Sysfs appends one newline; other whitespace can be part of a USB serial.
        .map(|value| value.strip_suffix('\n').unwrap_or(&value).to_owned())
        .map_err(|error| UsbGuardError::Enumeration(format!("{}: {error}", path.display())))
}

#[cfg(target_os = "linux")]
fn read_decimal<T: std::str::FromStr>(path: &Path, attribute: &str) -> Result<T, UsbGuardError> {
    read_attribute(path, attribute)?.parse().map_err(|_| {
        UsbGuardError::Enumeration(format!("invalid {}", path.join(attribute).display()))
    })
}

#[cfg(target_os = "linux")]
fn read_hex_u16(path: &Path, attribute: &str) -> Result<u16, UsbGuardError> {
    let value = read_attribute(path, attribute)?;
    u16::from_str_radix(value.strip_prefix("0x").unwrap_or(&value), 16).map_err(|_| {
        UsbGuardError::Enumeration(format!("invalid {}", path.join(attribute).display()))
    })
}

/// Armed USB tripwire.
pub struct UsbGuard {
    baseline: Vec<UsbDeviceKey>,
    baseline_digest: [u8; 32],
    trigger: Arc<PanicTrigger>,
}

impl UsbGuard {
    /// Arms the tripwire with a known, non-empty device set.
    ///
    /// An empty baseline is rejected and fires the trigger: treating a failed
    /// or inaccessible bus as "no devices" would make the guard fail open.
    pub fn arm(
        devices: Vec<UsbDeviceKey>,
        trigger: Arc<PanicTrigger>,
    ) -> Result<Self, UsbGuardError> {
        if devices.is_empty() {
            trigger.fire();
            return Err(UsbGuardError::EmptyBaseline);
        }
        let digest = baseline_digest(&devices);
        Ok(Self {
            baseline: devices,
            baseline_digest: digest,
            trigger,
        })
    }

    /// Captures a live baseline before arming the tripwire.
    ///
    /// Enumeration failure fires the supplied trigger and is returned to the
    /// caller so no session can be enabled without a valid baseline.
    pub fn from_source(
        source: &dyn UsbDeviceSource,
        trigger: Arc<PanicTrigger>,
    ) -> Result<Self, UsbGuardError> {
        let devices = match source.snapshot() {
            Ok(devices) => devices,
            Err(error) => {
                trigger.fire();
                return Err(error);
            }
        };
        Self::arm(devices, trigger)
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
    ///
    /// Any enumeration or polling-task failure fires the trigger before the
    /// error is returned, so loss of visibility always fails closed.
    pub async fn run(
        self,
        source: Arc<dyn UsbDeviceSource>,
        interval: Duration,
    ) -> Result<(), UsbGuardError> {
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            let source = Arc::clone(&source);
            let snapshot = tokio::task::spawn_blocking(move || source.snapshot()).await;
            let devices = match snapshot {
                Ok(Ok(devices)) => devices,
                Ok(Err(error)) => {
                    self.trigger.fire();
                    return Err(error);
                }
                Err(_) => {
                    self.trigger.fire();
                    return Err(UsbGuardError::Enumeration("usb poll task".to_owned()));
                }
            };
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
    /// Enumeration returned no devices, so no trustworthy baseline exists.
    #[error("USB baseline is empty; refusing to arm")]
    EmptyBaseline,
}

#[cfg(test)]
#[path = "usb_guard_tests.rs"]
mod tests;
