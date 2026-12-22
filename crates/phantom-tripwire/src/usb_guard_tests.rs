use std::collections::VecDeque;

use super::*;

#[cfg(target_os = "linux")]
use std::path::PathBuf;

#[cfg(target_os = "linux")]
struct SysfsFixture {
    root: PathBuf,
}

#[cfg(target_os = "linux")]
impl SysfsFixture {
    fn new() -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "phantomroom-sysfs-test-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root).expect("create sysfs fixture");
        Self { root }
    }

    fn device(&self, name: &str, serial: Option<&str>) -> PathBuf {
        let path = self.root.join(name);
        std::fs::create_dir(&path).expect("create fixture device");
        for (attribute, value) in [
            ("busnum", "1\n"),
            ("devnum", "2\n"),
            ("idVendor", "1234\n"),
            ("idProduct", "5678\n"),
        ] {
            std::fs::write(path.join(attribute), value).expect("write fixture attribute");
        }
        if let Some(serial) = serial {
            std::fs::write(path.join("serial"), format!("{serial}\n"))
                .expect("write fixture serial");
        }
        path
    }
}

#[cfg(target_os = "linux")]
impl Drop for SysfsFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_snapshot_reads_every_sysfs_device_strictly() {
    if !Path::new("/sys/bus/usb/devices").is_dir() {
        return;
    }
    UsbBus
        .snapshot()
        .expect("Linux sysfs enumeration must not silently omit entries");
}

#[cfg(target_os = "linux")]
#[test]
fn sysfs_fixture_excludes_only_interfaces() {
    let fixture = SysfsFixture::new();
    std::fs::create_dir(fixture.root.join("1-2:1.0")).expect("create interface fixture");
    fixture.device("1-2", Some("token"));
    fixture.device("1-2.3", None);

    let devices = linux_sysfs_snapshot_at(&fixture.root).expect("enumerate fixture");

    assert_eq!(devices.len(), 2);
    assert_eq!(
        devices
            .iter()
            .filter(|device| device.serial_number.as_deref() == Some("token"))
            .count(),
        1
    );
}

/// A computer with nothing plugged in can be guarded too.
#[cfg(target_os = "linux")]
#[test]
fn the_first_device_plugged_in_is_noticed() {
    let fixture = SysfsFixture::new();
    fixture.device("usb1", Some("0000:00:14.0"));
    let trigger = Arc::new(PanicTrigger::new());
    let devices = linux_sysfs_snapshot_at(&fixture.root).expect("only the hub");
    let guard = UsbGuard::arm(devices, Arc::clone(&trigger)).expect("a baseline");
    let snapshot = || linux_sysfs_snapshot_at(&fixture.root).expect("enumerate fixture");
    assert!(guard.check(&snapshot()).is_empty());
    assert!(!trigger.is_fired());

    fixture.device("1-2", None);
    assert_eq!(guard.check(&snapshot()).inserted.len(), 1);
    assert!(trigger.is_fired());
}

#[cfg(target_os = "linux")]
#[test]
fn sysfs_fixture_malformed_device_fails_closed() {
    let fixture = SysfsFixture::new();
    let device = fixture.device("1-2", None);
    std::fs::remove_file(device.join("idVendor")).expect("remove fixture attribute");

    assert!(matches!(
        linux_sysfs_snapshot_at(&fixture.root),
        Err(UsbGuardError::Enumeration(_))
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn sysfs_fixture_serial_read_error_fails_closed() {
    let fixture = SysfsFixture::new();
    let device = fixture.device("1-2", None);
    std::fs::create_dir(device.join("serial")).expect("create unreadable serial fixture");

    assert!(matches!(
        linux_sysfs_snapshot_at(&fixture.root),
        Err(UsbGuardError::Enumeration(_))
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn sysfs_fixture_preserves_serial_whitespace() {
    let fixture = SysfsFixture::new();
    fixture.device("1-2", Some(" ABC "));

    let devices = linux_sysfs_snapshot_at(&fixture.root).expect("enumerate fixture");

    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].serial_number.as_deref(), Some(" ABC "));
}

#[cfg(target_os = "linux")]
#[test]
fn sysfs_device_names_exclude_interfaces() {
    assert!(is_device_entry("1-2"));
    assert!(is_device_entry("1-2.3.4"));
    assert!(is_device_entry("usb1"));
    assert!(!is_device_entry("usb"));
    assert!(!is_device_entry("1-2:1.0"));
    assert!(!is_device_entry(""));
    assert!(!is_device_entry("1-2/3"));
}

fn baseline() -> Vec<UsbDeviceKey> {
    vec![
        UsbDeviceKey::new("1", 2, 0x1111, 0x2222, Some("token-a".to_owned())),
        UsbDeviceKey::new("1", 3, 0x3333, 0x4444, None),
        UsbDeviceKey::new("2", 2, 0x5555, 0x6666, Some("token-b".to_owned())),
        UsbDeviceKey::new("2", 3, 0x7777, 0x8888, None),
    ]
}

#[derive(Debug)]
enum ScriptedSnapshot {
    Devices(Vec<UsbDeviceKey>),
    Error(&'static str),
}

#[derive(Debug)]
struct ScriptedSource {
    snapshots: std::sync::Mutex<VecDeque<ScriptedSnapshot>>,
}

impl ScriptedSource {
    fn new(snapshots: impl IntoIterator<Item = ScriptedSnapshot>) -> Self {
        Self {
            snapshots: std::sync::Mutex::new(snapshots.into_iter().collect()),
        }
    }
}

impl UsbDeviceSource for ScriptedSource {
    fn snapshot(&self) -> Result<Vec<UsbDeviceKey>, UsbGuardError> {
        match self.snapshots.lock().expect("snapshot lock").pop_front() {
            Some(ScriptedSnapshot::Devices(devices)) => Ok(devices),
            Some(ScriptedSnapshot::Error(message)) => {
                Err(UsbGuardError::Enumeration(message.to_owned()))
            }
            None => panic!("unexpected USB snapshot"),
        }
    }
}

#[test]
fn insertion_fires_trigger() {
    let baseline = baseline();
    let trigger = Arc::new(PanicTrigger::new());
    let guard = UsbGuard::arm(baseline.clone(), Arc::clone(&trigger)).expect("non-empty baseline");

    let mut current = baseline;
    current.push(UsbDeviceKey::new(
        "3",
        4,
        0xDEAD,
        0xBEEF,
        Some("Cellebrite".to_owned()),
    ));

    let diff = guard.check(&current);

    assert_eq!(diff.inserted.len(), 1);
    assert!(diff.removed.is_empty());
    assert!(trigger.is_fired());
}

#[test]
fn removal_fires_trigger() {
    let baseline = baseline();
    let trigger = Arc::new(PanicTrigger::new());
    let guard = UsbGuard::arm(baseline.clone(), Arc::clone(&trigger)).expect("non-empty baseline");
    let current = baseline[1..].to_vec();

    let diff = guard.check(&current);
    assert_eq!(diff.removed.len(), 1);
    assert!(trigger.is_fired());
}

#[test]
fn the_order_of_the_devices_does_not_matter() {
    let trigger = Arc::new(PanicTrigger::new());
    let guard = UsbGuard::arm(baseline(), Arc::clone(&trigger)).expect("non-empty baseline");
    let mut reversed = baseline();
    reversed.reverse();
    assert!(guard.check(&reversed).is_empty());
    assert!(!trigger.is_fired());
}

#[test]
fn empty_baseline_is_rejected_and_fires_trigger() {
    let trigger = Arc::new(PanicTrigger::new());

    let error = UsbGuard::arm(Vec::new(), Arc::clone(&trigger))
        .err()
        .expect("empty baseline must be rejected");

    assert!(matches!(error, UsbGuardError::EmptyBaseline));
    assert!(trigger.is_fired());
}

#[test]
fn empty_live_baseline_fails_closed() {
    let trigger = Arc::new(PanicTrigger::new());
    let source = ScriptedSource::new([ScriptedSnapshot::Devices(Vec::new())]);

    let error = UsbGuard::from_source(&source, Arc::clone(&trigger))
        .err()
        .expect("empty live baseline must be rejected");

    assert!(matches!(error, UsbGuardError::EmptyBaseline));
    assert!(trigger.is_fired());
}

#[tokio::test]
async fn polling_enumeration_failure_fires_trigger() {
    let trigger = Arc::new(PanicTrigger::new());
    let source = Arc::new(ScriptedSource::new([
        ScriptedSnapshot::Devices(baseline()),
        ScriptedSnapshot::Error("bus disconnected"),
    ]));
    let guard = UsbGuard::from_source(source.as_ref(), Arc::clone(&trigger))
        .expect("valid initial baseline");

    let result = tokio::time::timeout(
        Duration::from_millis(100),
        guard.run(source, Duration::from_millis(1)),
    )
    .await
    .expect("polling must stop on enumeration failure");

    assert!(matches!(
        result,
        Err(UsbGuardError::Enumeration(message)) if message == "bus disconnected"
    ));
    assert!(trigger.is_fired());
}

#[tokio::test]
async fn trigger_wait_is_notified_without_polling() {
    let trigger = Arc::new(PanicTrigger::new());
    let waiter_trigger = Arc::clone(&trigger);
    let waiter = tokio::spawn(async move { waiter_trigger.wait().await });
    tokio::task::yield_now().await;

    trigger.fire();
    tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .expect("panic subscriber must wake without the UI tick")
        .expect("panic subscriber task");
}

#[tokio::test]
async fn trigger_wait_observes_an_already_fired_signal() {
    let trigger = Arc::new(PanicTrigger::new());
    trigger.fire();

    tokio::time::timeout(Duration::from_secs(1), trigger.wait())
        .await
        .expect("an already-fired trigger must not block");
}
