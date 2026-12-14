//! Token proof (protocols/mgcommands.h, "Token proof"), ported from
//! `protocols/test-vectors/mg_token_proof_ref.py`.
//!
//! `K = HKDF-SHA256(salt "mg token proof v1", IKM access token, info node_id, 32)`;
//! challenge/response MACs are HMAC-SHA256 over labelled nonce pairs.
//! Verified byte-for-byte against `testdata/mg-token-proof-v1.json`.

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const SALT: &[u8] = b"mg token proof v1";
pub const DEVICE_LABEL: &[u8] = b"mg token proof v1 device";
pub const CLIENT_LABEL: &[u8] = b"mg token proof v1 client";
pub const NONCE_LEN: usize = 16;
pub const MAC_LEN: usize = 32;

/// mgcommands.h command id for the token proof exchange.
pub const MG_COMMAND_TOKEN_PROOF: u8 = 34;
pub const PHASE_CHALLENGE: u8 = 0;
pub const PHASE_RESPONSE: u8 = 1;
pub const PHASE_CONFIRM: u8 = 2;
pub const PHASE_RESULT: u8 = 3;
pub const PHASE_CLEAR: u8 = 4;

type HmacSha256 = Hmac<Sha256>;

/// RFC 5869 HKDF-SHA256 (extract with `salt`, expand with `info`).
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut extract = <HmacSha256 as Mac>::new_from_slice(salt).expect("HMAC accepts any key length");
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();

    let mut out = Vec::with_capacity(length);
    let mut block: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < length {
        let mut expand = <HmacSha256 as Mac>::new_from_slice(&prk).expect("HMAC accepts any key length");
        expand.update(&block);
        expand.update(info);
        expand.update(&[counter]);
        block = expand.finalize().into_bytes().to_vec();
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(length);
    out
}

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

/// K for one (access token, node id) pair. The access token is a secret:
/// callers must not log it or the derived key.
pub fn proof_key(access_token: &str, node_id: &str) -> [u8; 32] {
    let key = hkdf_sha256(SALT, access_token.as_bytes(), node_id.as_bytes(), 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&key);
    out
}

pub fn device_mac(k: &[u8; 32], client_nonce: &[u8], device_nonce: &[u8]) -> [u8; 32] {
    hmac_sha256(k, &[DEVICE_LABEL, client_nonce, device_nonce])
}

pub fn client_mac(k: &[u8; 32], client_nonce: &[u8], device_nonce: &[u8]) -> [u8; 32] {
    hmac_sha256(k, &[CLIENT_LABEL, client_nonce, device_nonce])
}

/// Control payloads of one matching exchange, as in the reference.
pub struct ProofFrames {
    pub challenge: Vec<u8>,
    pub response: Vec<u8>,
    pub confirm: Vec<u8>,
    pub result: Vec<u8>,
    pub clear: Vec<u8>,
}

pub fn frames(client_nonce: &[u8], device_nonce: &[u8], device_mac: &[u8], client_mac: &[u8]) -> ProofFrames {
    let c = MG_COMMAND_TOKEN_PROOF;
    let mut response = vec![c, PHASE_RESPONSE];
    response.extend_from_slice(device_nonce);
    response.extend_from_slice(device_mac);
    let mut challenge = vec![c, PHASE_CHALLENGE];
    challenge.extend_from_slice(client_nonce);
    let mut confirm = vec![c, PHASE_CONFIRM];
    confirm.extend_from_slice(client_mac);
    ProofFrames {
        challenge,
        response,
        confirm,
        result: vec![c, PHASE_RESULT, 1],
        clear: vec![c, PHASE_CLEAR],
    }
}
