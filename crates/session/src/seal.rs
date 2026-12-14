//! Sealed device session (protocols/mgcommands.h, "Sealed credentials"),
//! ported from `protocols/test-vectors/mg_session_seal_ref.py`.
//!
//! `enc_key || mac_key = HKDF-SHA256(salt "mg session seal v1", IKM K,
//! info client_nonce || device_nonce || node_id, 64)`, where K is the
//! token-proof key. The cipher is HMAC-SHA256 in counter mode with a
//! truncated HMAC tag, so a gadget that can do the token proof can seal
//! with no new crypto. Verified byte-for-byte against
//! `testdata/mg-session-seal-v1.json`.

use crate::token_proof::hkdf_sha256;
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const SALT: &[u8] = b"mg session seal v1";
pub const STREAM_LABEL: &[u8] = b"mg session seal v1 stream";
pub const TAG_LABEL: &[u8] = b"mg session seal v1 tag";
pub const TAG_LEN: usize = 16;
pub const COUNTER_LEN: usize = 4;

/// Credentials and the device's data.
pub const DEVICE_TO_CLIENT: u8 = 0x01;
/// credentials_update and the client's data.
pub const CLIENT_TO_DEVICE: u8 = 0x02;

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// (enc_key, mac_key) bound to one proven token-proof exchange.
pub fn seal_keys(k: &[u8; 32], client_nonce: &[u8], device_nonce: &[u8], node_id: &str) -> ([u8; 32], [u8; 32]) {
    let mut info = Vec::with_capacity(client_nonce.len() + device_nonce.len() + node_id.len());
    info.extend_from_slice(client_nonce);
    info.extend_from_slice(device_nonce);
    info.extend_from_slice(node_id.as_bytes());
    let keys = hkdf_sha256(SALT, k, &info, 64);
    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    enc.copy_from_slice(&keys[..32]);
    mac.copy_from_slice(&keys[32..]);
    (enc, mac)
}

/// HMAC counter-mode keystream: block i = HMAC(enc_key, label || dir ||
/// counter BE || i BE).
pub fn keystream(enc_key: &[u8; 32], direction: u8, counter: u32, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut head = Vec::with_capacity(STREAM_LABEL.len() + 1 + 4);
    head.extend_from_slice(STREAM_LABEL);
    head.push(direction);
    head.extend_from_slice(&counter.to_be_bytes());
    let mut i: u32 = 0;
    while out.len() < n {
        let block = hmac_sha256(enc_key, &[&head, &i.to_be_bytes()]);
        out.extend_from_slice(&block);
        i += 1;
    }
    out.truncate(n);
    out
}

pub fn tag(mac_key: &[u8; 32], direction: u8, counter: u32, ciphertext: &[u8]) -> [u8; TAG_LEN] {
    let mut data = Vec::with_capacity(TAG_LABEL.len() + 1 + 4 + 4 + ciphertext.len());
    data.extend_from_slice(TAG_LABEL);
    data.push(direction);
    data.extend_from_slice(&counter.to_be_bytes());
    data.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    data.extend_from_slice(ciphertext);
    let full = hmac_sha256(mac_key, &[&data]);
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&full[..TAG_LEN]);
    out
}

/// Sealed bytes = counter (u32 BE) || ciphertext || tag (16).
pub fn seal(enc_key: &[u8; 32], mac_key: &[u8; 32], direction: u8, counter: u32, plaintext: &[u8]) -> Vec<u8> {
    let stream = keystream(enc_key, direction, counter, plaintext.len());
    let ciphertext: Vec<u8> = plaintext.iter().zip(stream.iter()).map(|(a, b)| a ^ b).collect();
    let mut out = Vec::with_capacity(COUNTER_LEN + ciphertext.len() + TAG_LEN);
    out.extend_from_slice(&counter.to_be_bytes());
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag(mac_key, direction, counter, &ciphertext));
    out
}

/// Inverse of [`seal`]. `None` if the counter is not the expected one or
/// the tag does not match (constant-time compare, as in the reference).
pub fn unseal(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    direction: u8,
    expected_counter: u32,
    sealed: &[u8],
) -> Option<Vec<u8>> {
    if sealed.len() < COUNTER_LEN + TAG_LEN {
        return None;
    }
    let counter = u32::from_be_bytes(sealed[..4].try_into().ok()?);
    let ciphertext = &sealed[COUNTER_LEN..sealed.len() - TAG_LEN];
    let given_tag = &sealed[sealed.len() - TAG_LEN..];
    let expected_tag = tag(mac_key, direction, counter, ciphertext);
    if counter != expected_counter || !constant_time_eq(given_tag, &expected_tag) {
        return None;
    }
    let stream = keystream(enc_key, direction, counter, ciphertext.len());
    Some(ciphertext.iter().zip(stream.iter()).map(|(a, b)| a ^ b).collect())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
