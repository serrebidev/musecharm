//! Noise XX byte-exactness against a vector produced by the SDK's own
//! Python reference implementation (noise_xx.py) with deterministic keys.
//! The generator monkeypatched the reference's key generation to fixed
//! private keys = sha256("musecharm noise vector <label>") and recorded
//! the handshake messages, hash and first transport ciphertexts.

use musecharm_session::noise_xx::{KeyPair, KeySource, NoiseXXInitiator, NoiseXXResponder};
use serde_json::Value;
use std::collections::VecDeque;

struct FixedKeys(VecDeque<KeyPair>);

impl FixedKeys {
    fn from_privates(privates: &[[u8; 32]]) -> Self {
        Self(privates.iter().map(|p| KeyPair::from_private_bytes(*p)).collect())
    }
}

impl KeySource for FixedKeys {
    fn next_key_pair(&mut self) -> KeyPair {
        self.0.pop_front().expect("fixed key queue exhausted")
    }
}

fn hex_bytes(s: &str) -> Vec<u8> {
    hex::decode(s).expect("vector hex")
}

fn key32(v: &Value, label: &str, field: &str) -> [u8; 32] {
    let bytes = hex_bytes(v["keys"][label][field].as_str().unwrap());
    bytes.try_into().unwrap()
}

#[test]
fn noise_xx_matches_python_reference_vector() {
    let v: Value = serde_json::from_str(include_str!("../testdata/noise-xx-v1.json")).unwrap();

    let i_e = key32(&v, "initiator ephemeral", "private");
    let i_s = key32(&v, "initiator static", "private");
    let r_e = key32(&v, "responder ephemeral", "private");
    let r_s = key32(&v, "responder static", "private");

    // Public keys derived from the private keys must match the vector too.
    assert_eq!(KeyPair::from_private_bytes(i_e).public_bytes().to_vec(), hex_bytes(v["keys"]["initiator ephemeral"]["public"].as_str().unwrap()));
    assert_eq!(KeyPair::from_private_bytes(r_s).public_bytes().to_vec(), hex_bytes(v["keys"]["responder static"]["public"].as_str().unwrap()));

    let payload2 = v["msg2_payload"].as_str().unwrap().as_bytes().to_vec();
    let mut initiator = NoiseXXInitiator::with_key_source(Box::new(FixedKeys::from_privates(&[i_e, i_s])));
    let mut responder = NoiseXXResponder::with_key_source(payload2.clone(), Box::new(FixedKeys::from_privates(&[r_e, r_s])));

    initiator.initialize().unwrap();
    responder.initialize().unwrap();

    let msg1 = initiator.write_message1().unwrap();
    assert_eq!(msg1, hex_bytes(v["msg1"].as_str().unwrap()), "message 1");

    let msg2 = responder.read_message1_and_write_message2(&msg1).unwrap();
    assert_eq!(msg2, hex_bytes(v["msg2"].as_str().unwrap()), "message 2");

    let got_payload = initiator.read_message2(&msg2).unwrap();
    assert_eq!(got_payload, payload2, "message 2 payload");
    assert_eq!(
        initiator.remote_static_public_key().unwrap().to_vec(),
        hex_bytes(v["keys"]["responder static"]["public"].as_str().unwrap()),
        "remote static key"
    );

    let msg3 = initiator.write_message3().unwrap();
    assert_eq!(msg3, hex_bytes(v["msg3"].as_str().unwrap()), "message 3");
    responder.read_message3(&msg3).unwrap();

    assert_eq!(initiator.handshake_hash().to_vec(), hex_bytes(v["handshake_hash"].as_str().unwrap()), "handshake hash");
    assert_eq!(responder.handshake_hash(), initiator.handshake_hash());

    let (mut i_send, mut i_recv) = initiator.split().unwrap();
    let (mut r_send, mut r_recv) = responder.split().unwrap();

    let t0 = &v["transport"][0];
    let ct = i_send.encrypt_with_ad(b"", t0["plaintext"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(ct, hex_bytes(t0["ciphertext"].as_str().unwrap()), "initiator->responder ciphertext");
    assert_eq!(r_recv.decrypt_with_ad(b"", &ct).unwrap(), t0["plaintext"].as_str().unwrap().as_bytes());

    let t1 = &v["transport"][1];
    let ct = r_send.encrypt_with_ad(b"", t1["plaintext"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(ct, hex_bytes(t1["ciphertext"].as_str().unwrap()), "responder->initiator ciphertext");
    assert_eq!(i_recv.decrypt_with_ad(b"", &ct).unwrap(), t1["plaintext"].as_str().unwrap().as_bytes());
}

#[test]
fn noise_xx_random_handshake_roundtrip() {
    let mut initiator = NoiseXXInitiator::new();
    let mut responder = NoiseXXResponder::new(b"ping".to_vec());
    initiator.initialize().unwrap();
    responder.initialize().unwrap();
    let msg1 = initiator.write_message1().unwrap();
    let msg2 = responder.read_message1_and_write_message2(&msg1).unwrap();
    assert_eq!(initiator.read_message2(&msg2).unwrap(), b"ping");
    let msg3 = initiator.write_message3().unwrap();
    responder.read_message3(&msg3).unwrap();
    assert_eq!(initiator.handshake_hash(), responder.handshake_hash());
    let (mut i_send, mut i_recv) = initiator.split().unwrap();
    let (mut r_send, mut r_recv) = responder.split().unwrap();
    let ct = i_send.encrypt_with_ad(b"", b"hello vm").unwrap();
    assert_eq!(r_recv.decrypt_with_ad(b"", &ct).unwrap(), b"hello vm");
    let ct = r_send.encrypt_with_ad(b"", b"hello gadget").unwrap();
    assert_eq!(i_recv.decrypt_with_ad(b"", &ct).unwrap(), b"hello gadget");
    // Tampered ciphertext must fail, not silently pass.
    let mut bad = i_send.encrypt_with_ad(b"", b"x").unwrap();
    bad[0] ^= 1;
    assert!(r_recv.decrypt_with_ad(b"", &bad).is_err());
}
