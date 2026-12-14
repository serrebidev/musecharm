//! BLE pairing for the app: the WinRT GATT server half of the pairing
//! module. The protocol half (pairing v5, BLE framing, setup commands)
//! lives in `musecharm_session::{pairing, ble_framing, ble_setup}`; this
//! file only carries bytes between WinRT characteristics and the
//! session crate's `SetupController`, exactly as the proven DeskNasBox
//! spike did. Provisioned credentials go straight to DPAPI storage via
//! [`crate::creds`]; token values are never logged or sent to the UI,
//! only status lines are.

use std::sync::mpsc::Sender;

#[derive(Debug)]
pub enum BleEvent {
    /// A human-readable status line (no secrets; the session crate only
    /// ever logs token lengths).
    Log(String),
    Status(String),
    /// Pairing finished and the device tokens were stored with DPAPI.
    Provisioned,
    /// Pairing could not start or failed.
    Failed(String),
}

/// Writes a BLE status line to the log file AND queues it for the
/// UI, from the producing thread. The file write must not wait for
/// the UI: `BleEvent::Log` used to reach the file only when the main
/// window's poll timer drained the channel and called the logger,
/// so the file record of a pairing depended on the UI loop running
/// and on which windows were open. In Brandon's 25-minute v0.1.4
/// test the 2-minute no-phone status reached the Settings output
/// but never appeared in musecharm.log. The live manager's thread
/// already logs directly (see live.rs); BLE lines do the same now,
/// and the UI poll only mirrors the line to the Settings output.
pub(crate) fn emit_log(events: &Sender<BleEvent>, line: String) {
    emit_log_with(events, &crate::log_line, line);
}

fn emit_log_with(events: &Sender<BleEvent>, write: &dyn Fn(&str), line: String) {
    write(&line);
    let _ = events.send(BleEvent::Log(line));
}

/// Same production-side file logging for the user-facing Status and
/// Failed events (the 2-minute no-phone status is a Status): every
/// text-carrying BleEvent is written to musecharm.log by the thread
/// that produced it, never left to the UI poll.
pub(crate) fn emit_status(events: &Sender<BleEvent>, line: String) {
    emit_status_with(events, &crate::log_line, line);
}

fn emit_status_with(events: &Sender<BleEvent>, write: &dyn Fn(&str), line: String) {
    write(&line);
    let _ = events.send(BleEvent::Status(line));
}

pub(crate) fn emit_failed(events: &Sender<BleEvent>, line: String) {
    emit_failed_with(events, &crate::log_line, line);
}

fn emit_failed_with(events: &Sender<BleEvent>, write: &dyn Fn(&str), line: String) {
    write(&line);
    let _ = events.send(BleEvent::Failed(line));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    /// Regression test for the v0.1.4 missing-log-line bug: the
    /// production path itself must write the file line, not leave it
    /// to whichever UI code later drains the event channel.
    #[test]
    fn emit_log_writes_file_line_and_notifies_ui() {
        let (tx, rx) = channel();
        let written = std::cell::RefCell::new(Vec::new());
        emit_log_with(
            &tx,
            &|line| written.borrow_mut().push(line.to_string()),
            "[ble] test line".to_string(),
        );
        assert_eq!(written.borrow().as_slice(), ["[ble] test line"]);
        match rx.try_recv() {
            Ok(BleEvent::Log(line)) => assert_eq!(line, "[ble] test line"),
            other => panic!("expected a Log event, got {other:?}"),
        }
    }

    #[test]
    fn emit_status_and_failed_write_file_line_and_notify_ui() {
        let (tx, rx) = channel();
        let written = std::cell::RefCell::new(Vec::new());
        let record = |line: &str| written.borrow_mut().push(line.to_string());
        emit_status_with(&tx, &record, "status line".to_string());
        emit_failed_with(&tx, &record, "failed line".to_string());
        assert_eq!(written.borrow().as_slice(), ["status line", "failed line"]);
        assert!(matches!(rx.try_recv(), Ok(BleEvent::Status(_))));
        assert!(matches!(rx.try_recv(), Ok(BleEvent::Failed(_))));
    }

    #[test]
    fn emit_log_reaches_channel_with_real_logger() {
        // crate::log_line is a no-op when no log path is available
        // (e.g. LOCALAPPDATA unset in CI), so this is safe anywhere;
        // the event must still be delivered for the UI mirror.
        let (tx, rx) = channel();
        emit_log(&tx, "[ble] test line".to_string());
        assert!(matches!(rx.try_recv(), Ok(BleEvent::Log(_))));
    }
}

pub struct BlePairing {
    thread: std::thread::JoinHandle<()>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl BlePairing {
    /// Asks the pairing thread to stop advertising and exit. The GATT
    /// provider and publisher are owned by that thread, so dropping
    /// them there is what takes the gadget off the air. Safe to call
    /// more than once, and on a thread that already exited.
    pub fn stop(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        self.thread.thread().unpark();
    }
}

#[cfg(not(windows))]
pub fn start_pairing(_sdk_token: String, _events: Sender<BleEvent>) -> Result<BlePairing, String> {
    Err("BLE pairing is Windows-only".to_string())
}

#[cfg(windows)]
pub fn start_pairing(sdk_token: String, events: Sender<BleEvent>) -> Result<BlePairing, String> {
    // Last line of defence: never start a pairing with a token that
    // is not a complete SDK-format token (see
    // `creds::validate_sdk_token`). The Settings dialog validates
    // first and shows the reason; this returns the same reason.
    let sdk_token = crate::creds::validate_sdk_token(&sdk_token)?;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let thread_stop = stop.clone();
    let thread = std::thread::Builder::new()
        .name("musecharm-ble".to_string())
        .spawn(move || {
            if let Err(e) = platform::run(sdk_token, events.clone(), thread_stop) {
                emit_failed(&events, format!("BLE pairing failed: {e}"));
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(BlePairing { thread, stop })
}

#[cfg(windows)]
mod platform {
    use super::BleEvent;
    use crate::creds;
    use musecharm_session::ble_setup::SetupController;
    use musecharm_session::pairing::PairingSession;
    use std::sync::mpsc::Sender;
    use std::sync::{Arc, Mutex};
    use windows::core::{GUID, HSTRING};
    use windows::Devices::Bluetooth::Advertisement::{
        BluetoothLEAdvertisementDataSection, BluetoothLEAdvertisementPublisher,
        BluetoothLEManufacturerData,
    };
    use windows::Devices::Bluetooth::GenericAttributeProfile::{
        GattCommunicationStatus, GattServiceProviderAdvertisementStatus as Adv,
        GattCharacteristicProperties, GattLocalCharacteristic, GattLocalCharacteristicParameters,
        GattProtectionLevel, GattServiceProvider, GattServiceProviderAdvertisingParameters,
        GattWriteOption, GattWriteRequestedEventArgs,
    };
    use windows::Devices::Bluetooth::{BluetoothAdapter, BluetoothError};
    use windows::Devices::Radios::{Radio, RadioState};
    use windows::Foundation::TypedEventHandler;
    use windows::Storage::Streams::{DataReader, DataWriter};

    const SERVICE_GUID: GUID = GUID::from_u128(0x7fdd3d1c_38ea_46cf_8b46_314ecf5f240c);
    const RX_GUID: GUID = GUID::from_u128(0x4d593029_28a2_4a6e_a1f0_3c2d5e8f9b01);
    const TX_GUID: GUID = GUID::from_u128(0xd75dc4ca_7b2b_4e9c_8f0a_1d2e3f4a5b6c);

    fn load_or_create_mac() -> String {
        // The identity lives in the per-user data folder (see
        // `creds::identity_path`): Program Files is not writable by a
        // standard user, so nothing may be stored beside the exe. A
        // legacy beside-the-exe identity is adopted and migrated.
        if let Some(mac) = creds::read_identity_mac() {
            creds::store_identity_mac(&mac);
            return mac;
        }
        let mut octets = musecharm_session::pairing::random_bytes(6);
        octets[0] = (octets[0] & 0xFC) | 0x02; // unicast, locally administered
        let mac = octets
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        creds::store_identity_mac(&mac);
        mac
    }

    fn buffer_from_bytes(bytes: &[u8]) -> windows::core::Result<windows::Storage::Streams::IBuffer> {
        let writer = DataWriter::new()?;
        writer.WriteBytes(bytes)?;
        writer.DetachBuffer()
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum NameMode {
        None,
        Typed,
        SectionComplete,
        SectionShortened,
    }

    /// One advertisement publisher attempt. Windows 11 on DeskNasBox
    /// reserves the local-name section for the OS (proven in the spike:
    /// any payload with a name fails Start), so variants are tried in
    /// order and the first that starts is kept; a failure is logged,
    /// never fatal to the GATT advertising.
    fn try_publisher(
        log: &dyn Fn(String),
        name: Option<&str>,
        name_mode: NameMode,
        extended: bool,
        with_uuid: bool,
        with_manuf: bool,
    ) -> windows::core::Result<BluetoothLEAdvertisementPublisher> {
        let publisher = BluetoothLEAdvertisementPublisher::new()?;
        if extended {
            publisher.SetUseExtendedAdvertisement(true)?;
        }
        let advertisement = publisher.Advertisement()?;
        if let Some(n) = name {
            match name_mode {
                NameMode::Typed => advertisement.SetLocalName(&HSTRING::from(n))?,
                NameMode::SectionComplete | NameMode::SectionShortened => {
                    let section = BluetoothLEAdvertisementDataSection::new()?;
                    section.SetDataType(if name_mode == NameMode::SectionComplete { 0x09 } else { 0x08 })?;
                    section.SetData(&buffer_from_bytes(n.as_bytes())?)?;
                    advertisement.DataSections()?.Append(&section)?;
                }
                NameMode::None => {}
            }
        }
        if with_uuid {
            advertisement.ServiceUuids()?.Append(SERVICE_GUID)?;
        }
        if with_manuf {
            let manufacturer = BluetoothLEManufacturerData::new()?;
            manufacturer.SetCompanyId(0xFFFF)?;
            manufacturer.SetData(&buffer_from_bytes(&[0x02])?)?;
            advertisement.ManufacturerData()?.Append(&manufacturer)?;
        }
        publisher.Start()?;
        log(format!(
            "[ble] advertisement publisher requested (extended={extended} name={name:?} uuid={with_uuid} manufacturer={with_manuf})"
        ));
        Ok(publisher)
    }

    fn start_name_publisher(log: &dyn Fn(String), ble_name: &str) -> Option<BluetoothLEAdvertisementPublisher> {
        let attempts: [(bool, Option<&str>, NameMode, bool, bool); 8] = [
            // The GATT provider already advertises the service UUID.
            (false, None, NameMode::None, false, true),
            (false, None, NameMode::None, true, true),
            (false, Some(ble_name), NameMode::SectionComplete, true, true),
            (false, Some(ble_name), NameMode::SectionComplete, false, true),
            (false, Some(ble_name), NameMode::SectionComplete, false, false),
            (false, Some(ble_name), NameMode::SectionShortened, false, true),
            (true, Some(ble_name), NameMode::SectionComplete, true, true),
            (false, Some(ble_name), NameMode::Typed, true, true),
        ];
        for (extended, name, name_mode, with_uuid, with_manuf) in attempts {
            match try_publisher(log, name, name_mode, extended, with_uuid, with_manuf) {
                Ok(p) => return Some(p),
                Err(e) => log(format!("[ble] publisher attempt failed: {e}")),
            }
        }
        log("[ble] WARNING: no advertisement publisher variant started".into());
        None
    }

    // Windows can report Aborted with BluetoothError::Success before Started.
    fn advertising_timed_out(state: Adv, inactive: std::time::Duration) -> bool {
        !matches!(state, Adv::Started | Adv::StartedWithoutAllAdvertisementData)
            && inactive.as_secs() >= 15
    }

    #[test]
    fn advertising_allows_transient_abort_but_bounds_the_wait() {
        use std::time::Duration;
        assert!(!advertising_timed_out(Adv::Aborted, Duration::from_millis(200)));
        for state in [Adv::Stopped, Adv::Aborted, Adv::Created] {
            assert!(advertising_timed_out(state, Duration::from_secs(15)));
        }
        for state in [Adv::Started, Adv::StartedWithoutAllAdvertisementData] {
            assert!(!advertising_timed_out(state, Duration::from_secs(16)));
        }
    }

    pub fn run(
        sdk_token: String,
        events: Sender<BleEvent>,
        stop: Arc<std::sync::atomic::AtomicBool>,
    ) -> windows::core::Result<()> {
        let log_events = events.clone();
        let log = move |line: String| {
            super::emit_log(&log_events, line);
        };
        let mac = load_or_create_mac();
        let suffix = mac.replace(':', "")[6..].to_string();
        let ble_name = format!("MuseGadget-{}", suffix.to_uppercase());
        let node_id = format!("gadget-{suffix}");
        let device_id = format!("hatch-link:{mac}");
        log(format!("[ble] identity node_id={node_id} ble_name={ble_name}"));

        let adapter = pollster::block_on(BluetoothAdapter::GetDefaultAsync()?)?;
        log(format!(
            "[ble] adapter: LE supported={}, peripheral role supported={}",
            adapter.IsLowEnergySupported()?,
            adapter.IsPeripheralRoleSupported()?
        ));
        if !adapter.IsLowEnergySupported()? || !adapter.IsPeripheralRoleSupported()? {
            super::emit_failed(&events, "This Bluetooth adapter cannot advertise BLE peripherals.".into());
            return Ok(());
        }
        let radio: Radio = pollster::block_on(adapter.GetRadioAsync()?)?;
        if radio.State()? != RadioState::On {
            let status = pollster::block_on(radio.SetStateAsync(RadioState::On)?)?;
            log(format!("[ble] radio SetStateAsync(On) -> {status:?}"));
        }

        if radio.State()? != RadioState::On {
            super::emit_failed(&events, "Turn on Bluetooth in Windows, then choose Pair again.".into());
            return Ok(());
        }
        let result = pollster::block_on(GattServiceProvider::CreateAsync(SERVICE_GUID)?)?;
        if result.Error()? != BluetoothError::Success {
            super::emit_failed(&events, format!("Could not create the Bluetooth service: {:?}", result.Error()?));
            return Ok(());
        }
        let provider = result.ServiceProvider()?;
        let service = provider.Service()?;

        let rx_params = GattLocalCharacteristicParameters::new()?;
        rx_params.SetCharacteristicProperties(
            GattCharacteristicProperties::Write | GattCharacteristicProperties::WriteWithoutResponse,
        )?;
        rx_params.SetWriteProtectionLevel(GattProtectionLevel::Plain)?;
        rx_params.SetUserDescription(&HSTRING::from("RX"))?;
        let rx = pollster::block_on(service.CreateCharacteristicAsync(RX_GUID, &rx_params)?)?.Characteristic()?;

        let tx_params = GattLocalCharacteristicParameters::new()?;
        tx_params.SetCharacteristicProperties(GattCharacteristicProperties::Read | GattCharacteristicProperties::Notify)?;
        tx_params.SetReadProtectionLevel(GattProtectionLevel::Plain)?;
        tx_params.SetUserDescription(&HSTRING::from("TX"))?;
        let tx = pollster::block_on(service.CreateCharacteristicAsync(TX_GUID, &tx_params)?)?.Characteristic()?;

        let (tx_sender, tx_receiver) = std::sync::mpsc::channel::<Vec<u8>>();
        let tx_char = tx.clone();
        let tx_log_events = events.clone();
        std::thread::spawn(move || {
            let mut first = true;
            let mut sent_count: u64 = 0;
            while let Ok(packet) = tx_receiver.recv() {
                if !first {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                first = false;
                // Every failure here is logged: a silently dropped
                // notification is a silently failed pairing (this
                // path previously swallowed buffer and notify errors
                // whole, leaving no evidence when a phone never
                // received pairing_ready or the provision statuses).
                let buffer = match buffer_from_bytes(&packet) {
                    Ok(buffer) => buffer,
                    Err(e) => {
                        super::emit_log(
                            &tx_log_events,
                            format!(
                                "[ble] TX packet dropped ({} bytes): buffer creation failed: {e}",
                                packet.len()
                            ),
                        );
                        continue;
                    }
                };
                match tx_char.NotifyValueAsync(&buffer) {
                    Ok(op) => match pollster::block_on(op) {
                        Ok(results) => {
                            if !results.into_iter().any(|r| matches!(r.Status(), Ok(GattCommunicationStatus::Success))) {
                                super::emit_status(
                                    &tx_log_events,
                                    "No phone received the Bluetooth notification. Retry pairing.".into(),
                                );
                                continue;
                            }
                            sent_count += 1;
                            if sent_count == 1 {
                                super::emit_log(
                                    &tx_log_events,
                                    "[ble] TX notify working (first packet delivered)".into(),
                                );
                            }
                        }
                        Err(e) => {
                            super::emit_log(
                                &tx_log_events,
                                format!("[ble] TX notify failed ({} bytes): {e}", packet.len()),
                            );
                        }
                    },
                    Err(e) => {
                        super::emit_log(
                            &tx_log_events,
                            format!("[ble] TX notify could not start ({} bytes): {e}", packet.len()),
                        );
                    }
                }
            }
        });

        let mut session = PairingSession::new(
            node_id.clone(),
            device_id,
            mac.clone(),
            env!("CARGO_PKG_VERSION").to_string(),
        );
        // The SDK token comes only from the Settings dialog (typed
        // there or loaded from its DPAPI store by the dialog); here it
        // is memory-only and carried in pairing_confirmed.
        log(format!("[ble] SDK token supplied from Settings (len {}, format valid)", sdk_token.len()));
        session.sdk_token = Some(sdk_token);

        let provision_events = events.clone();
        // When provisioning finished (stored or failed): the run
        // loop below stops advertising a few seconds later, once the
        // queued success statuses have had time to reach the phone.
        // Before this, the thread parked forever and the app could
        // never pair again in the same run.
        let provision_finished: Arc<Mutex<Option<std::time::Instant>>> =
            Arc::new(Mutex::new(None));
        let provision_finished_cb = provision_finished.clone();
        let controller = Arc::new(Mutex::new(SetupController::new(
            session,
            node_id,
            env!("CARGO_PKG_VERSION").to_string(),
            Box::new(move |packet| {
                let _ = tx_sender.send(packet);
            }),
            Box::new(log.clone()),
            Box::new(move |credentials| {
                let stored = creds::store_device_tokens(
                    &credentials.access_token,
                    &credentials.refresh_token,
                    &credentials.preferred_vm_id,
                );
                match &stored {
                    Ok(()) => {
                        let _ = provision_events.send(BleEvent::Provisioned);
                    }
                    Err(e) => super::emit_failed(
                        &provision_events,
                        format!("Could not save device tokens: {e}"),
                    ),
                }
                *provision_finished_cb.lock().unwrap() = Some(std::time::Instant::now());
                stored.is_ok()
            }),
        )));

        // Set when any phone actually reaches us (subscribes to TX
        // or writes to RX): the run loop uses it to report a pairing
        // window where no phone connected at all, which previously
        // ended in silence and was indistinguishable from a
        // mid-pairing failure.
        let saw_client = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let write_controller = controller.clone();
        let write_saw_client = saw_client.clone();
        let write_id = rx.WriteRequested(&TypedEventHandler::<GattLocalCharacteristic, GattWriteRequestedEventArgs>::new(
            move |_sender, args| {
                write_saw_client.store(true, std::sync::atomic::Ordering::Relaxed);
                let args = args.as_ref().expect("write args");
                let deferral = args.GetDeferral()?;
                let request = pollster::block_on(args.GetRequestAsync()?)?;
                let buffer = request.Value()?;
                let reader = DataReader::FromBuffer(&buffer)?;
                let len = reader.UnconsumedBufferLength()? as usize;
                let mut bytes = vec![0u8; len];
                reader.ReadBytes(&mut bytes)?;
                write_controller.lock().unwrap().on_write(&bytes);
                if request.Option()? == GattWriteOption::WriteWithResponse {
                    request.Respond()?;
                }
                deferral.Complete()?;
                Ok(())
            },
        ))?;

        let sub_controller = Arc::downgrade(&controller);
        let sub_saw_client = saw_client.clone();
        let sub_id = tx.SubscribedClientsChanged(&TypedEventHandler::<GattLocalCharacteristic, windows::core::IInspectable>::new(
            move |sender, _args| {
                let count = sender
                    .as_ref()
                    .map(|s| s.SubscribedClients().map(|v| v.Size().unwrap_or(0)).unwrap_or(0))
                    .unwrap_or(0);
                if count > 0 {
                    sub_saw_client.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                if count == 0 && let Some(controller) = sub_controller.upgrade() {
                    controller.lock().unwrap().on_disconnect();
                }
                Ok(())
            },
        ))?;

        let adv_params = GattServiceProviderAdvertisingParameters::new()?;
        adv_params.SetIsConnectable(true)?;
        adv_params.SetIsDiscoverable(true)?;
        provider.StartAdvertisingWithParameters(&adv_params)?;
        let mut previous = None;

        let publisher = start_name_publisher(&log, &ble_name);
        // Advertise until stopped (BlePairing::stop, called when a
        // new pairing starts) or until provisioning finished a few
        // seconds ago (the success statuses need time to flush).
        // Dropping the provider and publisher on exit stops the
        // advertising. This loop previously parked forever, so the
        // gadget kept advertising a completed pairing and Pair could
        // never be run again in the same app run.
        let run_started = std::time::Instant::now();
        let mut last_active = run_started;
        let mut no_client_hint_sent = false;
        loop {
            std::thread::park_timeout(std::time::Duration::from_millis(200));
            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let state = provider.AdvertisementStatus()?;
            if matches!(state, Adv::Started | Adv::StartedWithoutAllAdvertisementData) {
                last_active = std::time::Instant::now();
            } else if advertising_timed_out(state, last_active.elapsed()) {
                super::emit_failed(
                    &events,
                    format!(
                        "Windows could not advertise over Bluetooth for 15 seconds ({state:?}). Check Bluetooth and choose Pair again."
                    ),
                );
                break;
            }
            if previous != Some(state) {
                previous = Some(state);
                let message = match state {
                    Adv::Started => format!("Pairing as {ble_name} for up to 10 minutes. In Muse, choose Settings, Devices, Add Device. Windows may show the PC name."),
                    Adv::StartedWithoutAllAdvertisementData => format!("Windows omitted some Bluetooth discovery data. Look for {ble_name} or the PC name in Muse."),
                    _ => "Waiting for Windows to start Bluetooth advertising.".into(),
                };
                super::emit_status(&events, message);
            }
            if run_started.elapsed().as_secs() >= 600 && provision_finished.lock().unwrap().is_none() {
                super::emit_failed(&events, "Pairing expired after 10 minutes. Choose Pair to try again.".into());
                break;
            }
            // Diagnosability: a window where the phone never reaches
            // us must not end in silence (Brandon's v0.1.3 retest log
            // stopped at READY with no way to tell discovery failure
            // from protocol failure). Advertising continues; this
            // line is a status, not a timeout.
            if !no_client_hint_sent
                && run_started.elapsed() >= std::time::Duration::from_secs(120)
                && !saw_client.load(std::sync::atomic::Ordering::Relaxed)
            {
                no_client_hint_sent = true;
                super::emit_status(&events, "No phone connected after 2 minutes. Still advertising. In Muse, choose Settings, Devices, Add Device.".into());
            }
            let finished_long_ago = provision_finished
                .lock()
                .unwrap()
                .map(|at| at.elapsed() >= std::time::Duration::from_secs(3))
                .unwrap_or(false);
            if finished_long_ago {
                break;
            }
        }
        let _ = rx.RemoveWriteRequested(write_id);
        let _ = tx.RemoveSubscribedClientsChanged(sub_id);
        if let Some(publisher) = publisher {
            let _ = publisher.Stop();
        }
        provider.StopAdvertising()?;
        log("[ble] advertising ended".into());
        Ok(())
    }
}
