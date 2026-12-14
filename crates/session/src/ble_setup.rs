//! BLE setup command handling, port of linux/src/musegadget/ble_setup.py.
//! Transport-agnostic: reassembled writes in, framed packets out via
//! callback. Proven first in the DeskNasBox pairing spike and moved here;
//! the one change from the spike is provisioning: instead of validating
//! and dropping the credentials, a valid `provision_v2` hands them to the
//! host through `on_provision` (the app stores them with DPAPI; this crate
//! never persists or logs token values, only their lengths in log lines).

use crate::ble_framing::{encode_chunks, ChunkAssembler};
use crate::pairing::PairingSession;
use serde_json::{json, Value};

pub const SERVICE_UUID: &str = "7fdd3d1c-38ea-46cf-8b46-314ecf5f240c";
pub const RX_UUID: &str = "4d593029-28a2-4a6e-a1f0-3c2d5e8f9b01";
pub const TX_UUID: &str = "d75dc4ca-7b2b-4e9c-8f0a-1d2e3f4a5b6c";

const SENSITIVE: [&str; 8] = [
    "provision", "provision_v2", "wifi_scan", "ota", "device.ota", "unpair", "set_wifi", "set_auth",
];
const PLAINTEXT_STATUSES: [&str; 4] = [
    "error_encryption_required",
    "error_pairing_invalid_hello",
    "error_pairing_unavailable",
    "error_pairing_decrypt",
];

/// Device credentials delivered by `provision_v2`. The `Debug` impl is
/// redacted on purpose: lengths only, never values.
pub struct ProvisionedCredentials {
    pub access_token: String,
    pub refresh_token: String,
    /// `provision_v2`'s `preferred_vm_id` when it is a VM id (1 to 64
    /// printable ASCII characters, no spaces), else empty. The
    /// reference stores it with the tokens and prefers that VM for
    /// the live session; dropping it made the app connect to an
    /// arbitrary VM instead of the one the phone app was using.
    pub preferred_vm_id: String,
}

/// `provision_v2`'s `preferred_vm_id` when it is a VM id, else ""
/// (the reference's `preferred_vm`: a hint, dropped rather than
/// refusing the setup when malformed).
fn preferred_vm(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text))
            if !text.is_empty()
                && text.len() <= 64
                && text.bytes().all(|b| (0x21..=0x7e).contains(&b)) =>
        {
            text.clone()
        }
        _ => String::new(),
    }
}

impl std::fmt::Debug for ProvisionedCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionedCredentials")
            .field("access_token_len", &self.access_token.len())
            .field("refresh_token_len", &self.refresh_token.len())
            .finish()
    }
}

pub struct SetupController {
    pub pairing: PairingSession,
    pub node_id: String,
    pub version: String,
    assembler: ChunkAssembler,
    plaintext_blocked: bool,
    send: Box<dyn Fn(Vec<u8>) + Send>,
    log: Box<dyn Fn(String) + Send>,
    on_provision: Box<dyn FnMut(ProvisionedCredentials) -> bool + Send>,
    mtu: usize,
}

impl SetupController {
    pub fn new(
        pairing: PairingSession,
        node_id: String,
        version: String,
        send: Box<dyn Fn(Vec<u8>) + Send>,
        log: Box<dyn Fn(String) + Send>,
        on_provision: Box<dyn FnMut(ProvisionedCredentials) -> bool + Send>,
    ) -> Self {
        SetupController {
            pairing,
            node_id,
            version,
            assembler: ChunkAssembler::default(),
            plaintext_blocked: false,
            send,
            log,
            on_provision,
            mtu: 163, // assumed until a phone negotiates; SDK assumes >= 160-byte packets
        }
    }

    fn say(&self, line: String) {
        (self.log)(line);
    }

    pub fn on_write(&mut self, packet: &[u8]) {
        if let Some(message) = self.assembler.feed(packet) {
            self.handle_message(&message, false);
        }
    }

    pub fn on_disconnect(&mut self) {
        self.say("[setup] client disconnected; clearing pairing session".into());
        self.assembler.reset();
        self.plaintext_blocked = false;
        self.pairing.reset();
    }

    fn handle_message(&mut self, raw: &[u8], decrypted: bool) {
        let command: Value = match serde_json::from_slice(raw) {
            Ok(v) => v,
            Err(_) => {
                self.send_status("error_invalid_command");
                return;
            }
        };
        if !command.is_object() {
            self.send_status("error_invalid_command");
            return;
        }
        let action = command.get("action").and_then(|v| v.as_str()).unwrap_or("").to_string();
        self.say(format!(
            "[setup] RX action: {} {}",
            if action.is_empty() { "?" } else { &action },
            if decrypted { "(encrypted)" } else { "" }
        ));

        if !decrypted && action == "pairing_client_hello" {
            match self.pairing.handle_hello(&command) {
                Ok(ready) => {
                    self.plaintext_blocked = true;
                    self.send_json(&ready);
                }
                Err(status) => self.send_status(status),
            }
        } else if !decrypted && action == "pairing_encrypted" {
            match self.pairing.decrypt(&command) {
                Ok(plaintext) => self.handle_message(plaintext.as_bytes(), true),
                Err(status) => self.send_status(status),
            }
        } else if action == "get_device_info" {
            let info = self.device_info();
            self.send_json(&info);
        } else if !decrypted && self.plaintext_blocked {
            self.say(format!("[setup] plaintext command ignored after pairing started: {action}"));
        } else if !decrypted && SENSITIVE.contains(&action.as_str()) {
            self.send_status("error_encryption_required");
        } else if decrypted && action == "pairing_client_finished" {
            if self.pairing.handle_client_finished(&command) {
                self.say("[setup] pairing confirmed (app consent)".into());
                self.send_status("pairing_confirmed");
            } else {
                self.send_status("error_pairing_decrypt");
            }
        } else if decrypted && SENSITIVE.contains(&action.as_str()) && !self.pairing.confirmed() {
            self.send_status("error_pairing_confirm_required");
        } else if decrypted && action == "wifi_scan" {
            // The PC is already online on its current connection.
            let result = json!({"type": "wifi_scan_result", "networks": []});
            self.send_encrypted_json(&result);
        } else if decrypted && action == "provision_v2" {
            self.handle_provision(&command);
        } else {
            self.send_status("error_unknown_action");
        }
    }

    fn device_info(&self) -> Value {
        let mut info = json!({
            "type": "device_info",
            "node_id": self.node_id,
            "version": self.version,
            "build_sha": "",
            "network_ready": true,
            // Token-only mode: the PC is already online, no Wi-Fi join.
            "wifi": "none",
        });
        if let (Some(obj), Some(fields)) = (info.as_object_mut(), self.pairing.device_info_fields().as_object()) {
            for (k, v) in fields {
                obj.insert(k.clone(), v.clone());
            }
        }
        info
    }

    fn handle_provision(&mut self, command: &Value) {
        let text = |key: &str| command.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string();
        // Token-only mode (device_info.wifi = "none"): ssid/password may be
        // absent entirely; if present they must be strings. Tokens required.
        let ssid_ok = command.get("ssid").map(|v| v.is_string()).unwrap_or(true);
        let password_ok = command.get("password").map(|v| v.is_string()).unwrap_or(true);
        if !ssid_ok
            || !password_ok
            || text("access_token").is_empty()
            || text("refresh_token").is_empty()
            || text("token_type") != "device"
        {
            self.send_status("error_missing_credentials");
            return;
        }
        if !self.pairing.mark_provisioning() {
            self.send_status("error_pairing_confirm_required");
            return;
        }
        let credentials = ProvisionedCredentials {
            access_token: text("access_token"),
            refresh_token: text("refresh_token"),
            preferred_vm_id: preferred_vm(command.get("preferred_vm_id")),
        };
        self.say(format!(
            "[setup] provision_v2 received: access_token len {}, refresh_token len {}, token_type device, wifi fields dropped (token-only, PC already online)",
            credentials.access_token.len(),
            credentials.refresh_token.len()
        ));
        if !(self.on_provision)(credentials) {
            self.send_status("error_storage");
            return;
        }
        self.send_status("auth_ok");
        self.say("[setup] setup complete; credentials handed to host for DPAPI storage".into());
    }

    pub fn send_status(&mut self, status: &str) {
        if let Some(envelope) = self.pairing.encrypt_status(status) {
            let text = serde_json::to_string(&envelope).unwrap();
            self.say(format!("[setup] TX status (encrypted): {status}"));
            self.send_bytes(text.as_bytes());
            return;
        }
        if self.plaintext_blocked || !PLAINTEXT_STATUSES.contains(&status) {
            self.say(format!("[setup] TX status suppressed: {status}"));
            return;
        }
        (self.send)(status.as_bytes().to_vec());
        self.say(format!("[setup] TX status: {status}"));
    }

    fn send_json(&mut self, obj: &Value) {
        let text = serde_json::to_string(obj).unwrap();
        self.say(format!("[setup] TX {}", obj.get("type").and_then(|v| v.as_str()).unwrap_or("?")));
        self.send_bytes(text.as_bytes());
    }

    fn send_encrypted_json(&mut self, obj: &Value) {
        let text = serde_json::to_string(obj).unwrap();
        match self.pairing.encrypt_json(&text) {
            Some(envelope) => {
                let env_text = serde_json::to_string(&envelope).unwrap();
                self.send_bytes(env_text.as_bytes());
            }
            None => self.say("[setup] TX suppressed: no session".into()),
        }
    }

    fn send_bytes(&mut self, data: &[u8]) {
        for packet in encode_chunks(data, self.mtu) {
            (self.send)(packet);
        }
    }
}
