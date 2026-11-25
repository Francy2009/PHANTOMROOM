use super::*;

#[derive(Debug)]
struct StaticUsbSource(Vec<UsbDeviceKey>);

impl UsbDeviceSource for StaticUsbSource {
    fn snapshot(&self) -> Result<Vec<UsbDeviceKey>, phantom_tripwire::UsbGuardError> {
        Ok(self.0.clone())
    }
}

fn test_app() -> PhantomApp {
    PhantomApp {
        state: AppState::new().expect("app state"),
        session: None,
        session_rx: None,
        pending_start: None,
        tripwire_task: None,
        tripwire_trigger: None,
        load_epoch: 0,
    }
}

fn usb_baseline() -> Vec<UsbDeviceKey> {
    vec![UsbDeviceKey::new(
        "1",
        1,
        0x1234,
        0x5678,
        Some("test-token".to_owned()),
    )]
}

#[test]
fn empty_usb_baseline_blocks_arming_without_a_session() {
    let mut app = test_app();

    assert!(!app.arm_tripwire_with(Arc::new(StaticUsbSource(Vec::new()))));
    assert!(!app.state.tripwire_armed());
    assert!(app.tripwire_trigger.is_none());
    assert!(app.session.is_none());
    assert!(app.state.session_status().contains("refusing to start"));
}

#[tokio::test]
async fn valid_baseline_arms_before_any_session_exists() {
    let mut app = test_app();

    assert!(app.arm_tripwire_with(Arc::new(StaticUsbSource(usb_baseline()))));
    assert!(app.state.tripwire_armed());
    assert!(app.tripwire_trigger.is_some());
    assert!(app.session.is_none());

    app.disarm_tripwire();
}

#[tokio::test]
async fn fired_trigger_is_not_replaced_while_panic_is_pending() {
    let mut app = test_app();
    assert!(app.arm_tripwire_with(Arc::new(StaticUsbSource(usb_baseline()))));
    let fired = Arc::clone(app.tripwire_trigger.as_ref().expect("armed trigger"));
    fired.fire();

    assert!(!app.ensure_tripwire_armed());
    assert!(Arc::ptr_eq(
        app.tripwire_trigger.as_ref().expect("pending trigger"),
        &fired,
    ));

    app.disarm_tripwire();
}

#[tokio::test]
async fn active_session_cannot_disarm_the_tripwire() {
    let mut app = test_app();
    assert!(app.arm_tripwire_with(Arc::new(StaticUsbSource(usb_baseline()))));
    app.state.set_session_active(true);

    let _ = app.update(Message::TripwireToggled(false));

    assert!(app.state.tripwire_armed());
    assert!(app.tripwire_trigger.is_some());
    assert!(app
        .state
        .session_status()
        .contains("required during a session"));
    app.disarm_tripwire();
}

#[tokio::test]
async fn iced_tripwire_event_does_not_wait_for_the_ui_tick() {
    let trigger = Arc::new(PanicTrigger::new());
    let subscription = TripwireSubscription(Arc::clone(&trigger));
    let mut events = Box::pin(tripwire_events(&subscription));
    let next_event = tokio::spawn(async move { events.next().await });
    tokio::task::yield_now().await;

    trigger.fire();
    let event = tokio::time::timeout(std::time::Duration::from_secs(1), next_event)
        .await
        .expect("direct Iced tripwire event")
        .expect("tripwire event task");

    assert!(matches!(event, Some(Message::TripwireFired)));
}
