//! Fake-phone end-to-end test of the BLE setup flow: a simulated
//! mobile client runs pairing v5 against `SetupController` exactly as
//! the Muse app does (hello, encrypted client-finished, encrypted
//! provision_v2) and asserts the credentials reach `on_provision` and
//! the phone receives pairing_confirmed then the provision statuses
//! in order. This is the device-side half of Brandon's live pairing:
//! if this passes, the protocol/persistence path is sound and a live
//! failure lives in the WinRT transport or the phone's behaviour.

use std::sync::{Arc, Mutex};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use musecharm_session::ble_framing::ChunkAssembler;
use musecharm_session::ble_setup::{ProvisionedCredentials, SetupController};
use musecharm_session::pairing::{
    b64url_decode, b64url_encode, build_transcript, derive_session_keys, PairingSession,
    TranscriptFields, RECORD_LABEL,
};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::SecretKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn nonce_for(direction: u8, counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = direction;
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn aad(session_id_b64: &str, direction: u8, counter: u64) -> String {
    let arrow = if direction == 0 { "m2d" } else { "d2m" };
    format!("{RECORD_LABEL}|{session_id_b64}|{arrow}|{counter}")
}

struct FakePhone {
    tx_key: Vec<u8>, // mobile -> device
    rx_key: Vec<u8>, // device -> mobile
    session_id_b64: String,
    tx_counter: u64,
    rx_counter: u64,
    assembler: ChunkAssembler,
    inbox: Vec<Value>,
}

impl FakePhone {
    fn encrypt(&mut self, plaintext: &str) -> Value {
        let counter = self.tx_counter;
        let cipher = Aes256Gcm::new_from_slice(&self.tx_key).expect("32-byte key");
        let sealed = cipher
            .encrypt(
                &Nonce::from(nonce_for(0, counter)),
                Payload { msg: plaintext.as_bytes(), aad: aad(&self.session_id_b64, 0, counter).as_bytes() },
            )
            .expect("encrypt");
        self.tx_counter += 1;
        let (ct, tag) = sealed.split_at(sealed.len() - 16);
        json!({
            "action": "pairing_encrypted",
            "type": "pairing_encrypted",
            "session_id": self.session_id_b64,
            "counter": counter.to_string(),
            "ciphertext": b64url_encode(ct),
            "tag": b64url_encode(tag),
        })
    }

    fn drain(&mut self, packets: &[Vec<u8>]) {
        for packet in packets {
            if let Some(message) = self.assembler.feed(packet) {
                let value: Value = serde_json::from_slice(&message).expect("device sent JSON");
                if value.get("type").and_then(|v| v.as_str()) == Some("pairing_encrypted") {
                    let counter: u64 = value["counter"].as_str().unwrap().parse().unwrap();
                    assert_eq!(counter, self.rx_counter, "device record counter out of order");
                    let ct = b64url_decode(value["ciphertext"].as_str().unwrap()).unwrap();
                    let tag = b64url_decode(value["tag"].as_str().unwrap()).unwrap();
                    let mut sealed = ct;
                    sealed.extend_from_slice(&tag);
                    let cipher = Aes256Gcm::new_from_slice(&self.rx_key).expect("32-byte key");
                    let plain = cipher
                        .decrypt(
                            &Nonce::from(nonce_for(1, counter)),
                            Payload { msg: &sealed, aad: aad(&self.session_id_b64, 1, counter).as_bytes() },
                        )
                        .expect("decrypt device record");
                    self.rx_counter += 1;
                    self.inbox.push(serde_json::from_slice(&plain).unwrap());
                } else {
                    self.inbox.push(value);
                }
            }
        }
    }

    fn statuses(&self) -> Vec<String> {
        self.inbox
            .iter()
            .filter(|v| v.get("type").and_then(|t| t.as_str()) == Some("status"))
            .map(|v| v["status"].as_str().unwrap().to_string())
            .collect()
    }
}

#[test]
fn full_pairing_and_provision_flow_hands_credentials_to_host() {
    provision_flow(true);
}

#[test]
fn failed_storage_never_reports_pairing_success() {
    provision_flow(false);
}

fn provision_flow(storage_ok: bool) {
    let sent: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let provisioned: Arc<Mutex<Vec<ProvisionedCredentials>>> = Arc::new(Mutex::new(Vec::new()));
    let sent_clone = sent.clone();
    let provisioned_clone = provisioned.clone();

    let mut session = PairingSession::new(
        "gadget-a1b2c3".to_string(),
        "hatch-link:aa:bb:cc:a1:b2:c3".to_string(),
        "aa:bb:cc:a1:b2:c3".to_string(),
        "0.1.2".to_string(),
    );
    session.sdk_token = Some("mgst_test_token_value".to_string());
    let mut controller = SetupController::new(
        session,
        "gadget-a1b2c3".to_string(),
        "0.1.2".to_string(),
        Box::new(move |packet| sent_clone.lock().unwrap().push(packet)),
        Box::new(|_| {}),
        Box::new(move |credentials| {
            provisioned_clone.lock().unwrap().push(credentials);
            storage_ok
        }),
    );

    // Mobile key material (deterministic for the test).
    let mut mobile_scalar = [0u8; 32];
    mobile_scalar[31] = 7;
    let mobile_key = SecretKey::from_slice(&mobile_scalar).unwrap();
    let mobile_pub = mobile_key.public_key().to_encoded_point(false);
    let mobile_nonce: Vec<u8> = (100u8..116).collect();

    let hello = json!({
        "action": "pairing_client_hello",
        "version": 5,
        "pairing_auth": "none",
        "pairing_policy": "confirm_app",
        "mobile_pub": b64url_encode(mobile_pub.as_bytes()),
        "mobile_nonce": b64url_encode(&mobile_nonce),
    });
    controller.on_write(serde_json::to_string(&hello).unwrap().as_bytes());

    // pairing_ready comes back (plaintext JSON, possibly chunked).
    let mut assembler = ChunkAssembler::default();
    let mut ready: Option<Value> = None;
    for packet in sent.lock().unwrap().iter() {
        if let Some(message) = assembler.feed(packet) {
            ready = Some(serde_json::from_slice(&message).unwrap());
        }
    }
    let ready = ready.expect("pairing_ready received");
    assert_eq!(ready["type"], "pairing_ready");
    sent.lock().unwrap().clear();

    // Derive the mobile side of the session exactly as the app does.
    let device_pub = b64url_decode(ready["device_pub"].as_str().unwrap()).unwrap();
    let device_nonce = b64url_decode(ready["device_nonce"].as_str().unwrap()).unwrap();
    let transcript = build_transcript(&TranscriptFields {
        device_id: "hatch-link:aa:bb:cc:a1:b2:c3",
        node_id: "gadget-a1b2c3",
        mac: "aa:bb:cc:a1:b2:c3",
        firmware_version: "0.1.2",
        mobile_pub: &b64url_encode(mobile_pub.as_bytes()),
        device_pub: &b64url_encode(&device_pub),
        mobile_nonce: &b64url_encode(&mobile_nonce),
        device_nonce: &b64url_encode(&device_nonce),
    });
    let transcript_hash = Sha256::digest(transcript.as_bytes());
    assert_eq!(b64url_encode(&transcript_hash), ready["transcript_hash"].as_str().unwrap());
    let peer = p256::PublicKey::from_sec1_bytes(&device_pub).unwrap();
    let shared = p256::ecdh::diffie_hellman(mobile_key.to_nonzero_scalar(), peer.as_affine());
    let (tx_key, rx_key, session_id) =
        derive_session_keys(shared.raw_secret_bytes(), &mobile_nonce, &device_nonce, &transcript_hash);
    let mut phone = FakePhone {
        tx_key,
        rx_key,
        session_id_b64: b64url_encode(&session_id),
        tx_counter: 0,
        rx_counter: 0,
        assembler: ChunkAssembler::default(),
        inbox: Vec::new(),
    };
    assert_eq!(phone.session_id_b64, ready["session_id"].as_str().unwrap());

    // Encrypted client-finished -> pairing_confirmed carrying the SDK token.
    let finished = phone.encrypt("{\"action\":\"pairing_client_finished\"}");
    controller.on_write(serde_json::to_string(&finished).unwrap().as_bytes());
    phone.drain(&sent.lock().unwrap());
    sent.lock().unwrap().clear();
    assert_eq!(phone.statuses(), ["pairing_confirmed"]);
    let confirmed = phone.inbox.iter().find(|v| v["status"] == "pairing_confirmed").unwrap();
    assert_eq!(confirmed["sdk_token"].as_str().unwrap(), "mgst_test_token_value");

    // Encrypted provision_v2 (token-only: ssid/password present as
    // empty strings, as the app sends them) -> credentials handed to
    // the host, then the three success statuses in order.
    let provision = phone.encrypt(&serde_json::to_string(&json!({
        "action": "provision_v2",
        "ssid": "",
        "password": "",
        "access_token": "access-token-value",
        "refresh_token": "refresh-token-value",
        "token_type": "device",
        "username": "user",
        "api_url": "",
        "api_url_v2": "",
        "noise_host": "",
        "preferred_vm_id": "vm-preferred-1",
    })).unwrap());
    // provision_v2 is large: it goes over the chunked framing.
    let chunks = musecharm_session::ble_framing::encode_chunks(
        serde_json::to_string(&provision).unwrap().as_bytes(),
        163,
    );
    assert!(chunks.len() > 1, "provision envelope should need chunking");
    for chunk in &chunks {
        controller.on_write(chunk);
    }
    phone.drain(&sent.lock().unwrap());
    sent.lock().unwrap().clear();

    let expected = if storage_ok { "auth_ok" } else { "error_storage" };
    assert_eq!(phone.statuses(), ["pairing_confirmed", expected]);
    let stored = provisioned.lock().unwrap();
    assert_eq!(stored.len(), 1, "on_provision must fire exactly once");
    assert_eq!(stored[0].access_token, "access-token-value");
    assert_eq!(stored[0].refresh_token, "refresh-token-value");
    assert_eq!(stored[0].preferred_vm_id, "vm-preferred-1");
}

#[test]
fn provision_before_confirm_is_refused_and_stores_nothing() {
    let provisioned: Arc<Mutex<Vec<ProvisionedCredentials>>> = Arc::new(Mutex::new(Vec::new()));
    let provisioned_clone = provisioned.clone();
    let session = PairingSession::new(
        "gadget-a1b2c3".to_string(),
        "hatch-link:aa:bb:cc:a1:b2:c3".to_string(),
        "aa:bb:cc:a1:b2:c3".to_string(),
        "0.1.2".to_string(),
    );
    let mut controller = SetupController::new(
        session,
        "gadget-a1b2c3".to_string(),
        "0.1.2".to_string(),
        Box::new(|_| {}),
        Box::new(|_| {}),
        Box::new(move |credentials| {
            provisioned_clone.lock().unwrap().push(credentials);
            true
        }),
    );
    // Plaintext provision attempt (no pairing at all): encryption required.
    controller.on_write(
        br#"{"action":"provision_v2","access_token":"a","refresh_token":"r","token_type":"device"}"#,
    );
    assert!(provisioned.lock().unwrap().is_empty());
}
