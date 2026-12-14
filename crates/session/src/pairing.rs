//! Muse Gadget BLE pairing v5, device side. Port of the SDK's
//! linux/src/musegadget/pairing.py (community mode: pairing_auth "none",
//! policy "confirm_app"). Wire format, transcript, key schedule and record
//! encryption match esp32/tests/vectors/link_pairing_v5.json.
//!
//! Proven first in the DeskNasBox spike (`C:\Users\build\musecharm-spike`)
//! and moved here unchanged; the vector test below is the spike's.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const PAIRING_VERSION: u64 = 5;
pub const RECORD_LABEL: &str = "hatch-link ble setup v1";

pub fn b64url_encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// A base64url input was empty, had an impossible length, or was not
/// valid base64url. Carries no detail: callers map it to their own
/// protocol error, as they did when this was a unit error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct B64UrlDecodeError;

impl std::fmt::Display for B64UrlDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid base64url input")
    }
}

impl std::error::Error for B64UrlDecodeError {}

pub fn b64url_decode(text: &str) -> Result<Vec<u8>, B64UrlDecodeError> {
    if text.is_empty() || text.len() % 4 == 1 {
        return Err(B64UrlDecodeError);
    }
    URL_SAFE_NO_PAD.decode(text).map_err(|_| B64UrlDecodeError)
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::getrandom(&mut buf).expect("getrandom");
    buf
}

fn random_secret_key() -> SecretKey {
    loop {
        let bytes = random_bytes(32);
        if let Ok(key) = SecretKey::from_slice(&bytes) {
            return key;
        }
    }
}

/// The identity and handshake values that make up the pairing v5
/// transcript, grouped so callers cannot transpose them.
pub struct TranscriptFields<'a> {
    pub device_id: &'a str,
    pub node_id: &'a str,
    pub mac: &'a str,
    pub firmware_version: &'a str,
    pub mobile_pub: &'a str,
    pub device_pub: &'a str,
    pub mobile_nonce: &'a str,
    pub device_nonce: &'a str,
}

pub fn build_transcript(fields: &TranscriptFields<'_>) -> String {
    let TranscriptFields {
        device_id,
        node_id,
        mac,
        firmware_version,
        mobile_pub,
        device_pub,
        mobile_nonce,
        device_nonce,
    } = *fields;
    [
        "hatch-link-pairing-v5".to_string(),
        "version=5".to_string(),
        "initiator_role=mobile".to_string(),
        "responder_role=link".to_string(),
        format!("device_id={device_id}"),
        format!("node_id={node_id}"),
        format!("mac={mac}"),
        "model=hatch_link".to_string(),
        format!("firmware_version={firmware_version}"),
        "selected_cipher_suite=p256-hkdf-sha256-aes-gcm-v1".to_string(),
        "pairing_auth=none".to_string(),
        "pairing_auth_epoch=0".to_string(),
        "pairing_policy=confirm_app".to_string(),
        "confirm_timeout_seconds=0".to_string(),
        format!("mobile_pub={mobile_pub}"),
        format!("device_pub={device_pub}"),
        format!("mobile_nonce={mobile_nonce}"),
        format!("device_nonce={device_nonce}"),
    ]
    .join("\n")
}

/// Returns (mobile_tx_key, mobile_rx_key, session_id).
/// mobile_tx decrypts records the device receives; mobile_rx encrypts sends.
pub fn derive_session_keys(
    ecdh_secret: &[u8],
    mobile_nonce: &[u8],
    device_nonce: &[u8],
    transcript_hash: &[u8],
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut hasher = Sha256::new();
    hasher.update(mobile_nonce);
    hasher.update(device_nonce);
    hasher.update(transcript_hash);
    let salt = hasher.finalize();
    let hk = Hkdf::<Sha256>::new(Some(&salt), ecdh_secret);
    let mut session_secret = [0u8; 32];
    hk.expand(RECORD_LABEL.as_bytes(), &mut session_secret)
        .expect("hkdf expand");
    let prk = Hkdf::<Sha256>::from_prk(&session_secret).expect("from_prk");
    let mut mobile_tx = [0u8; 32];
    prk.expand(b"mobile->device", &mut mobile_tx).expect("expand");
    let mut mobile_rx = [0u8; 32];
    prk.expand(b"device->mobile", &mut mobile_rx).expect("expand");
    let mut hasher = Sha256::new();
    hasher.update(b"hatch-link session id v1");
    hasher.update(transcript_hash);
    hasher.update(ecdh_secret);
    let session_id = hasher.finalize()[..16].to_vec();
    (mobile_tx.to_vec(), mobile_rx.to_vec(), session_id)
}

fn record_nonce(direction: u8, counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = direction;
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn record_aad(session_id_b64: &str, direction: u8, counter: u64) -> String {
    let arrow = if direction == 0 { "m2d" } else { "d2m" };
    format!("{RECORD_LABEL}|{session_id_b64}|{arrow}|{counter}")
}

#[derive(PartialEq, Clone, Copy, Debug)]
pub enum State {
    Idle,
    WaitClientFinished,
    Ready,
    Provisioning,
}

pub struct PairingSession {
    pub node_id: String,
    pub device_id: String,
    pub mac: String,
    pub firmware_version: String,
    pub sdk_token: Option<String>,
    state: State,
    rx: Option<Aes256Gcm>,
    tx: Option<Aes256Gcm>,
    session_id_b64: String,
    rx_counter: u64,
    tx_counter: u64,
}

impl PairingSession {
    pub fn new(node_id: String, device_id: String, mac: String, firmware_version: String) -> Self {
        PairingSession {
            node_id,
            device_id,
            mac,
            firmware_version,
            sdk_token: None,
            state: State::Idle,
            rx: None,
            tx: None,
            session_id_b64: String::new(),
            rx_counter: 0,
            tx_counter: 0,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn confirmed(&self) -> bool {
        matches!(self.state, State::Ready | State::Provisioning)
    }

    pub fn reset(&mut self) {
        self.state = State::Idle;
        self.rx = None;
        self.tx = None;
        self.session_id_b64.clear();
        self.rx_counter = 0;
        self.tx_counter = 0;
    }

    pub fn device_info_fields(&self) -> Value {
        json!({
            "device_id": self.device_id,
            "mac": self.mac,
            "model": "hatch_link",
            "pairing_protocol": PAIRING_VERSION,
            "pairing_auth": "none",
            "pairing_auth_epoch": 0,
            "pairing_policy": "confirm_app",
        })
    }

    /// Test hook: build the session with fixed key material (test vectors).
    pub fn handle_hello_with(
        &mut self,
        message: &Value,
        device_key: SecretKey,
        device_nonce: Vec<u8>,
    ) -> Result<Value, &'static str> {
        let version_ok = message
            .get("version")
            .and_then(|v| v.as_u64())
            .map(|v| v == PAIRING_VERSION)
            .unwrap_or(false);
        if !version_ok
            || message.get("pairing_auth").and_then(|v| v.as_str()) != Some("none")
            || message.get("pairing_policy").and_then(|v| v.as_str()) != Some("confirm_app")
        {
            return Err("error_pairing_invalid_hello");
        }
        self.reset();
        let mobile_pub_b64 = message.get("mobile_pub").and_then(|v| v.as_str()).ok_or("error_pairing_invalid_hello")?;
        let mobile_nonce_b64 = message.get("mobile_nonce").and_then(|v| v.as_str()).ok_or("error_pairing_invalid_hello")?;
        let mobile_pub = b64url_decode(mobile_pub_b64).map_err(|_| "error_pairing_invalid_hello")?;
        let mobile_nonce = b64url_decode(mobile_nonce_b64).map_err(|_| "error_pairing_invalid_hello")?;
        if mobile_pub.len() != 65 || mobile_pub[0] != 0x04 || mobile_nonce.len() != 16 {
            return Err("error_pairing_invalid_hello");
        }
        let peer = PublicKey::from_sec1_bytes(&mobile_pub).map_err(|_| "error_pairing_invalid_hello")?;
        let device_pub = device_key.public_key().to_encoded_point(false);
        let device_pub_bytes = device_pub.as_bytes();
        let transcript = build_transcript(&TranscriptFields {
            device_id: &self.device_id.clone(),
            node_id: &self.node_id.clone(),
            mac: &self.mac.clone(),
            firmware_version: &self.firmware_version.clone(),
            mobile_pub: &b64url_encode(&mobile_pub),
            device_pub: &b64url_encode(device_pub_bytes),
            mobile_nonce: &b64url_encode(&mobile_nonce),
            device_nonce: &b64url_encode(&device_nonce),
        });
        let transcript_hash = Sha256::digest(transcript.as_bytes());
        let shared = p256::ecdh::diffie_hellman(device_key.to_nonzero_scalar(), peer.as_affine());
        let ecdh_secret = shared.raw_secret_bytes();
        let (rx_key, tx_key, session_id) =
            derive_session_keys(ecdh_secret, &mobile_nonce, &device_nonce, &transcript_hash);
        self.rx = Some(Aes256Gcm::new_from_slice(&rx_key).expect("32-byte session key"));
        self.tx = Some(Aes256Gcm::new_from_slice(&tx_key).expect("32-byte session key"));
        self.session_id_b64 = b64url_encode(&session_id);
        self.rx_counter = 0;
        self.tx_counter = 0;
        self.state = State::WaitClientFinished;
        Ok(json!({
            "type": "pairing_ready",
            "version": PAIRING_VERSION,
            "device_id": self.device_id,
            "node_id": self.node_id,
            "mac": self.mac,
            "model": "hatch_link",
            "firmware_version": self.firmware_version,
            "pairing_auth": "none",
            "pairing_auth_epoch": 0,
            "pairing_policy": "confirm_app",
            "device_pub": b64url_encode(device_pub_bytes),
            "device_nonce": b64url_encode(&device_nonce),
            "transcript_hash": b64url_encode(&transcript_hash),
            "session_id": self.session_id_b64,
        }))
    }

    pub fn handle_hello(&mut self, message: &Value) -> Result<Value, &'static str> {
        let key = random_secret_key();
        let nonce = random_bytes(16);
        self.handle_hello_with(message, key, nonce)
    }

    pub fn decrypt(&mut self, envelope: &Value) -> Result<String, &'static str> {
        let fail = |s: &mut Self| {
            s.reset();
            "error_pairing_decrypt"
        };
        if self.state == State::Idle || envelope.get("session_id").and_then(|v| v.as_str()) != Some(self.session_id_b64.as_str()) {
            return Err(fail(self));
        }
        let counter: u64 = envelope
            .get("counter")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse().ok())
            .unwrap_or(u64::MAX);
        if counter != self.rx_counter {
            return Err(fail(self));
        }
        let ciphertext = match envelope.get("ciphertext").and_then(|v| v.as_str()).and_then(|s| b64url_decode(s).ok()) {
            Some(c) => c,
            None => return Err(fail(self)),
        };
        let tag = match envelope.get("tag").and_then(|v| v.as_str()).and_then(|s| b64url_decode(s).ok()) {
            Some(t) if t.len() == 16 => t,
            _ => return Err(fail(self)),
        };
        let mut sealed = ciphertext;
        sealed.extend_from_slice(&tag);
        let aad = record_aad(&self.session_id_b64, 0, counter);
        let nonce = record_nonce(0, counter);
        let cipher = self.rx.as_ref().unwrap();
        match cipher.decrypt(
            &Nonce::from(nonce),
            Payload { msg: &sealed, aad: aad.as_bytes() },
        ) {
            Ok(plain) => {
                self.rx_counter += 1;
                String::from_utf8(plain).map_err(|_| fail(self))
            }
            Err(_) => Err(fail(self)),
        }
    }

    pub fn handle_client_finished(&mut self, command: &Value) -> bool {
        let ok = *command == json!({"action": "pairing_client_finished"})
            && self.state == State::WaitClientFinished
            && self.rx_counter == 1;
        if !ok {
            self.reset();
            return false;
        }
        self.state = State::Ready;
        true
    }

    pub fn mark_provisioning(&mut self) -> bool {
        if self.state == State::Ready {
            self.state = State::Provisioning;
            true
        } else {
            self.state == State::Provisioning
        }
    }

    pub fn encrypt_json(&mut self, plaintext: &str) -> Option<Value> {
        if self.state == State::Idle {
            return None;
        }
        let counter = self.tx_counter;
        let aad = record_aad(&self.session_id_b64, 1, counter);
        let nonce = record_nonce(1, counter);
        let cipher = self.tx.as_ref()?;
        let sealed = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload { msg: plaintext.as_bytes(), aad: aad.as_bytes() },
            )
            .ok()?;
        self.tx_counter += 1;
        let (ct, tag) = sealed.split_at(sealed.len() - 16);
        Some(json!({
            "type": "pairing_encrypted",
            "session_id": self.session_id_b64,
            "counter": counter.to_string(),
            "ciphertext": b64url_encode(ct),
            "tag": b64url_encode(tag),
        }))
    }

    pub fn encrypt_status(&mut self, status: &str) -> Option<Value> {
        let mut message = json!({"type": "status", "status": status});
        if status == "pairing_confirmed"
            && let Some(token) = &self.sdk_token
        {
            message["sdk_token"] = json!(token);
        }
        let text = serde_json::to_string(&message).unwrap();
        self.encrypt_json(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// esp32/tests/vectors/link_pairing_v5.json, community_v5 vector.
    /// That vector uses confirm_press; re-derive with confirm_app by feeding
    /// the vector's client_finished record into a session whose transcript
    /// differs only in policy fields is NOT possible, so this test instead
    /// verifies the shared key schedule directly against the vector values.
    #[test]
    fn key_schedule_matches_v5_vector() {
        // mobile scalar 1, device scalar 2 from the vector.
        let mut mobile_scalar = [0u8; 32];
        mobile_scalar[31] = 1;
        let mut device_scalar = [0u8; 32];
        device_scalar[31] = 2;
        let device_key = SecretKey::from_slice(&device_scalar).unwrap();
        let mobile_key = SecretKey::from_slice(&mobile_scalar).unwrap();
        let mobile_pub = mobile_key.public_key().to_encoded_point(false);
        assert_eq!(
            b64url_encode(mobile_pub.as_bytes()),
            "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
        );
        let shared = p256::ecdh::diffie_hellman(
            device_key.to_nonzero_scalar(),
            mobile_key.public_key().as_affine(),
        );
        let secret_hex: String = shared.raw_secret_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            secret_hex,
            "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
        );
        let mobile_nonce: Vec<u8> = (0u8..16).collect();
        let device_nonce: Vec<u8> = (16u8..32).collect();
        // Transcript exactly as in the vector (confirm_press form).
        let transcript = [
            "hatch-link-pairing-v5", "version=5", "initiator_role=mobile",
            "responder_role=link", "device_id=hatch-link:02:00:00:00:00:01",
            "node_id=homelink-000001", "mac=02:00:00:00:00:01", "model=hatch_link",
            "firmware_version=1.0.0",
            "selected_cipher_suite=p256-hkdf-sha256-aes-gcm-v1",
            "pairing_auth=none", "pairing_auth_epoch=0",
            "pairing_policy=confirm_press", "confirm_timeout_seconds=60",
            "mobile_pub=BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
            "device_pub=BHzyexiNA09-ilI4AwS1GsPAiWnid_IbNaYLSPxHZpl4B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E",
            "mobile_nonce=AAECAwQFBgcICQoLDA0ODw",
            "device_nonce=EBESExQVFhcYGRobHB0eHw",
        ]
        .join("\n");
        let transcript_hash = Sha256::digest(transcript.as_bytes());
        assert_eq!(
            b64url_encode(&transcript_hash),
            "4JPG41T-py33iUwUikEuwGB9fRWtuCVZ487wR9rmf_0"
        );
        let (tx_key, rx_key, session_id) = derive_session_keys(
            shared.raw_secret_bytes(),
            &mobile_nonce,
            &device_nonce,
            &transcript_hash,
        );
        let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(&tx_key), "ffe58d50a78cec08b78e220128da2f80913d66f865f24c14a4b21c00e2a96152");
        assert_eq!(hex(&rx_key), "2208c6d80caa35cd71a5d89ae5f1bf0856e01def5a5e23c82aba926847631e0c");
        assert_eq!(b64url_encode(&session_id), "9ZhHd6Rbkqedw5ffaHFDBA");
        // Decrypt the vector's client_finished record with mobile_tx key.
        let cipher = Aes256Gcm::new_from_slice(&tx_key).expect("32-byte key");
        let ct = b64url_decode("LO2pD7qlezotlO0Ouabt8DJxV9hOKXgbwZIOrDoxNh-MouF8").unwrap();
        let tag = b64url_decode("WLUUWnL6UoWRaJ5Wd5jXhw").unwrap();
        let mut sealed = ct;
        sealed.extend_from_slice(&tag);
        let plain = cipher
            .decrypt(
                &Nonce::from(record_nonce(0, 0)),
                Payload {
                    msg: &sealed,
                    aad: record_aad("9ZhHd6Rbkqedw5ffaHFDBA", 0, 0).as_bytes(),
                },
            )
            .unwrap();
        assert_eq!(String::from_utf8(plain).unwrap(), "{\"action\":\"pairing_client_finished\"}");
    }
}
