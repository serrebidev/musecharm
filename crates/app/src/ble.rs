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
    /// Pairing finished and the device tokens were stored with DPAPI.
    Provisioned,
    /// Pairing could not start or failed.
    Failed(String),
}

pub struct BlePairing {
    _thread: std::thread::JoinHandle<()>,
}

#[cfg(not(windows))]
pub fn start_pairing(_sdk_token: String, _events: Sender<BleEvent>) -> Result<BlePairing, String> {
    Err("BLE pairing is Windows-only".to_string())
}

#[cfg(windows)]
pub fn start_pairing(sdk_token: String, events: Sender<BleEvent>) -> Result<BlePairing, String> {
    let thread = std::thread::Builder::new()
        .name("musecharm-ble".to_string())
        .spawn(move || {
            if let Err(e) = platform::run(sdk_token, events.clone()) {
                let _ = events.send(BleEvent::Failed(format!("BLE pairing failed: {e}")));
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(BlePairing { _thread: thread })
}

#[cfg(windows)]
mod platform {
    use super::BleEvent;
    use crate::creds;
    use musecharm_session::ble_setup::SetupController;
    use musecharm_session::pairing::PairingSession;
    use std::io::Read as _;
    use std::sync::mpsc::Sender;
    use std::sync::{Arc, Mutex};
    use windows::core::{GUID, HSTRING};
    use windows::Devices::Bluetooth::Advertisement::{
        BluetoothLEAdvertisementDataSection, BluetoothLEAdvertisementPublisher,
        BluetoothLEManufacturerData,
    };
    use windows::Devices::Bluetooth::GenericAttributeProfile::{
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
        let path = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join("identity.txt");
        if let Ok(mut file) = std::fs::File::open(&path) {
            let mut text = String::new();
            if file.read_to_string(&mut text).is_ok() {
                let mac = text.trim().to_lowercase();
                if mac.len() == 17 {
                    return mac;
                }
            }
        }
        let mut octets = musecharm_session::pairing::random_bytes(6);
        octets[0] = (octets[0] & 0xFC) | 0x02; // unicast, locally administered
        let mac = octets
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        let _ = std::fs::write(&path, &mac);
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
            "[ble] advertisement publisher started (extended={extended} name={name:?} uuid={with_uuid} manufacturer={with_manuf})"
        ));
        Ok(publisher)
    }

    fn start_name_publisher(log: &dyn Fn(String), ble_name: &str) -> Option<BluetoothLEAdvertisementPublisher> {
        let attempts: [(bool, Option<&str>, NameMode, bool, bool); 8] = [
            (false, None, NameMode::None, true, true),
            (false, None, NameMode::None, false, true),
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

    pub fn run(sdk_token: String, events: Sender<BleEvent>) -> windows::core::Result<()> {
        let log_events = events.clone();
        let log = move |line: String| {
            let _ = log_events.send(BleEvent::Log(line));
        };
        let mac = load_or_create_mac();
        let suffix = mac.replace(':', "")[6..].to_string();
        let ble_name = format!("MuseGadget{}", suffix.to_uppercase());
        let node_id = format!("gadget-{suffix}");
        let device_id = format!("hatch-link:{mac}");
        log(format!("[ble] identity node_id={node_id} ble_name={ble_name}"));

        let adapter = pollster::block_on(BluetoothAdapter::GetDefaultAsync()?)?;
        log(format!(
            "[ble] adapter: LE supported={}, peripheral role supported={}",
            adapter.IsLowEnergySupported()?,
            adapter.IsPeripheralRoleSupported()?
        ));
        let radio: Radio = pollster::block_on(adapter.GetRadioAsync()?)?;
        if radio.State()? != RadioState::On {
            let status = pollster::block_on(radio.SetStateAsync(RadioState::On)?)?;
            log(format!("[ble] radio SetStateAsync(On) -> {status:?}"));
        }

        let result = pollster::block_on(GattServiceProvider::CreateAsync(SERVICE_GUID)?)?;
        if result.Error()? != BluetoothError::Success {
            log(format!("[ble] FATAL: GattServiceProvider::CreateAsync error {:?}", result.Error()?));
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
            while let Ok(packet) = tx_receiver.recv() {
                if !first {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                first = false;
                if let Ok(buffer) = buffer_from_bytes(&packet) {
                    if let Ok(op) = tx_char.NotifyValueAsync(&buffer) {
                        if let Err(e) = pollster::block_on(op) {
                            let _ = tx_log_events.send(BleEvent::Log(format!("[ble] TX notify failed: {e}")));
                        }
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
        log(format!("[ble] SDK token supplied from Settings (len {})", sdk_token.len()));
        session.sdk_token = Some(sdk_token);

        let provision_events = events.clone();
        let controller = Arc::new(Mutex::new(SetupController::new(
            session,
            node_id,
            env!("CARGO_PKG_VERSION").to_string(),
            Box::new(move |packet| {
                let _ = tx_sender.send(packet);
            }),
            Box::new(log.clone()),
            Box::new(move |credentials| {
                match creds::store_device_tokens(&credentials.access_token, &credentials.refresh_token) {
                    Ok(()) => {
                        let _ = provision_events.send(BleEvent::Provisioned);
                    }
                    Err(e) => {
                        let _ = provision_events.send(BleEvent::Failed(format!(
                            "pairing completed but storing device tokens failed: {e}"
                        )));
                    }
                }
            }),
        )));

        let write_controller = controller.clone();
        rx.WriteRequested(&TypedEventHandler::<GattLocalCharacteristic, GattWriteRequestedEventArgs>::new(
            move |_sender, args| {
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

        let sub_controller = controller.clone();
        tx.SubscribedClientsChanged(&TypedEventHandler::<GattLocalCharacteristic, windows::core::IInspectable>::new(
            move |sender, _args| {
                let count = sender
                    .as_ref()
                    .map(|s| s.SubscribedClients().map(|v| v.Size().unwrap_or(0)).unwrap_or(0))
                    .unwrap_or(0);
                if count == 0 {
                    sub_controller.lock().unwrap().on_disconnect();
                }
                Ok(())
            },
        ))?;

        let adv_params = GattServiceProviderAdvertisingParameters::new()?;
        adv_params.SetIsConnectable(true)?;
        adv_params.SetIsDiscoverable(true)?;
        provider.StartAdvertisingWithParameters(&adv_params)?;
        log("[ble] GATT service provider advertising started".into());

        let _publisher = start_name_publisher(&log, &ble_name);
        log(format!("[ble] READY: advertising as {ble_name} (Windows may show the PC name instead)"));
        loop {
            std::thread::park();
        }
    }
}
