//! Noise XX handshake (`Noise_XX_25519_AESGCM_SHA256`), ported from the
//! SDK's `linux/src/musegadget/noise/noise_xx.py`.
//!
//! The device is the initiator. [`NoiseXXResponder`] is the reference
//! responder, kept for interop tests exactly as the Python package keeps it.
//! Byte-exactness is checked against a vector produced by the Python
//! reference itself (see `tests/noise_vectors.rs`).

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use hmac::{Hmac, Mac};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use std::fmt;
use x25519_dalek::{PublicKey, StaticSecret};

pub const PROTOCOL_NAME: &[u8] = b"Noise_XX_25519_AESGCM_SHA256";
pub const DH_KEY_LEN: usize = 32;
pub const AEAD_TAG_LEN: usize = 16;
pub const MIN_MSG2_LEN: usize = DH_KEY_LEN + (DH_KEY_LEN + AEAD_TAG_LEN) + AEAD_TAG_LEN;
pub const MIN_MSG3_LEN: usize = DH_KEY_LEN + AEAD_TAG_LEN + AEAD_TAG_LEN;
pub const MAX_SAFE_NONCE: u64 = (1 << 53) - 1;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseError(pub String);

impl fmt::Display for NoiseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "noise: {}", self.0)
    }
}
impl std::error::Error for NoiseError {}

pub type Result<T> = std::result::Result<T, NoiseError>;

fn err(msg: impl Into<String>) -> NoiseError {
    NoiseError(msg.into())
}

fn hmac2(key: &[u8], a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(a);
    mac.update(b);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Noise HKDF: 2 or 3 outputs chained as in the reference.
fn hkdf(ck: &[u8; 32], ikm: &[u8], num_outputs: usize) -> Vec<[u8; 32]> {
    let temp_key = hmac_sha256(ck, ikm);
    let o1 = hmac_sha256(&temp_key, &[0x01]);
    let o2 = hmac2(&temp_key, &o1, &[0x02]);
    if num_outputs == 2 {
        return vec![o1, o2];
    }
    let o3 = hmac2(&temp_key, &o2, &[0x03]);
    vec![o1, o2, o3]
}

pub fn build_nonce_iv(nonce: u64) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[4..].copy_from_slice(&nonce.to_be_bytes());
    iv
}

#[derive(Clone)]
pub struct CipherState {
    key: Option<[u8; 32]>,
    nonce: u64,
    poisoned: bool,
}

impl Default for CipherState {
    fn default() -> Self {
        Self::new()
    }
}

impl CipherState {
    pub fn new() -> Self {
        Self { key: None, nonce: 0, poisoned: false }
    }

    pub fn initialize_key(&mut self, key: [u8; 32]) {
        self.key = Some(key);
        self.nonce = 0;
    }

    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    fn assert_alive(&self) -> Result<()> {
        if self.poisoned {
            return Err(err("CipherState: poisoned after prior failure"));
        }
        Ok(())
    }

    fn next_nonce(&mut self) -> Result<u64> {
        if self.nonce >= MAX_SAFE_NONCE {
            self.poisoned = true;
            return Err(err("CipherState: nonce exhausted"));
        }
        let current = self.nonce;
        self.nonce += 1;
        Ok(current)
    }

    pub fn encrypt_with_ad(&mut self, ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        self.assert_alive()?;
        let key = match self.key {
            None => return Ok(plaintext.to_vec()),
            Some(k) => k,
        };
        let nonce = self.next_nonce()?;
        let cipher = Aes256Gcm::new_from_slice(&key).expect("32-byte key");
        let iv = build_nonce_iv(nonce);
        cipher
            .encrypt(aes_gcm::Nonce::from_slice(&iv), Payload { msg: plaintext, aad: ad })
            .map_err(|_| {
                self.poisoned = true;
                err("CipherState: encrypt failed")
            })
    }

    pub fn decrypt_with_ad(&mut self, ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.assert_alive()?;
        let key = match self.key {
            None => return Ok(ciphertext.to_vec()),
            Some(k) => k,
        };
        let nonce = self.next_nonce()?;
        let cipher = Aes256Gcm::new_from_slice(&key).expect("32-byte key");
        let iv = build_nonce_iv(nonce);
        cipher
            .decrypt(aes_gcm::Nonce::from_slice(&iv), Payload { msg: ciphertext, aad: ad })
            .map_err(|_| {
                self.poisoned = true;
                err("CipherState: decrypt failed")
            })
    }
}

#[derive(Clone)]
pub struct KeyPair {
    secret: StaticSecret,
    public: [u8; 32],
}

impl KeyPair {
    pub fn random() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    pub fn from_private_bytes(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    fn dh(&self, public_bytes: &[u8]) -> Result<[u8; 32]> {
        x25519_dh(&self.secret, public_bytes)
    }
}

const X25519_LOW_ORDER_POINTS: [[u8; 32]; 7] = [
    [0u8; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xE0, 0xEB, 0x7A, 0x7C, 0x3B, 0x41, 0xB8, 0xAE, 0x16, 0x56, 0xE3, 0xFA, 0xF1, 0x9F, 0xC4,
        0x6A, 0xDA, 0x09, 0x8D, 0xEB, 0x9C, 0x32, 0xB1, 0xFD, 0x86, 0x62, 0x05, 0x16, 0x5F, 0x49,
        0xB8, 0x00,
    ],
    [
        0x5F, 0x9C, 0x95, 0xBC, 0xA3, 0x50, 0x8C, 0x24, 0xB1, 0xD0, 0xB1, 0x55, 0x9C, 0x83, 0xEF,
        0x5B, 0x04, 0x44, 0x5C, 0xC4, 0x58, 0x1C, 0x8E, 0x86, 0xD8, 0x22, 0x4E, 0xDD, 0xD0, 0x9F,
        0x11, 0x57,
    ],
    [
        0xEC, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0x7F,
    ],
    [
        0xED, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0x7F,
    ],
    [
        0xEE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0x7F,
    ],
];

fn x25519_dh(secret: &StaticSecret, public_bytes: &[u8]) -> Result<[u8; 32]> {
    if public_bytes.len() != DH_KEY_LEN {
        return Err(err("x25519: invalid public key length"));
    }
    let mut public = [0u8; 32];
    public.copy_from_slice(public_bytes);
    if X25519_LOW_ORDER_POINTS.contains(&public) {
        return Err(err("x25519: rejected low-order public key"));
    }
    let shared = secret.diffie_hellman(&PublicKey::from(public)).to_bytes();
    if shared == [0u8; 32] {
        return Err(err("x25519: DH produced all-zeros output"));
    }
    Ok(shared)
}

struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
    cipher: CipherState,
}

impl SymmetricState {
    fn new() -> Self {
        Self { ck: [0u8; 32], h: [0u8; 32], cipher: CipherState::new() }
    }

    fn initialize(&mut self) {
        let mut padded = [0u8; 32];
        padded[..PROTOCOL_NAME.len()].copy_from_slice(PROTOCOL_NAME);
        self.h = padded;
        self.ck = self.h;
        self.mix_hash(b"");
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let out = hkdf(&self.ck, ikm, 2);
        self.ck = out[0];
        self.cipher = CipherState::new();
        self.cipher.initialize_key(out[1]);
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let ciphertext = self.cipher.encrypt_with_ad(&self.h, plaintext)?;
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let plaintext = self.cipher.decrypt_with_ad(&self.h, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    fn split(&mut self) -> (CipherState, CipherState) {
        let out = hkdf(&self.ck, b"", 2);
        self.ck = [0u8; 32];
        self.h = [0u8; 32];
        let mut c1 = CipherState::new();
        c1.initialize_key(out[0]);
        let mut c2 = CipherState::new();
        c2.initialize_key(out[1]);
        (c1, c2)
    }

    fn handshake_hash(&self) -> [u8; 32] {
        self.h
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Created,
    Initialized,
    Msg1Sent,
    Msg2Read,
    Msg3Sent,
    Split,
    Dead,
}

/// Source of handshake key pairs. Random in production; tests inject
/// deterministic keys to replay reference vectors.
pub trait KeySource {
    fn next_key_pair(&mut self) -> KeyPair;
}

pub struct RandomKeys;

impl KeySource for RandomKeys {
    fn next_key_pair(&mut self) -> KeyPair {
        KeyPair::random()
    }
}

pub struct NoiseXXInitiator {
    ss: SymmetricState,
    keys: Box<dyn KeySource>,
    e: Option<KeyPair>,
    s: Option<KeyPair>,
    re: Option<[u8; 32]>,
    rs: Option<[u8; 32]>,
    phase: Phase,
}

impl Default for NoiseXXInitiator {
    fn default() -> Self {
        Self::new()
    }
}

impl NoiseXXInitiator {
    pub fn new() -> Self {
        Self::with_key_source(Box::new(RandomKeys))
    }

    pub fn with_key_source(keys: Box<dyn KeySource>) -> Self {
        Self {
            ss: SymmetricState::new(),
            keys,
            e: None,
            s: None,
            re: None,
            rs: None,
            phase: Phase::Created,
        }
    }

    fn require(&self, expected: Phase, method: &str) -> Result<()> {
        if self.phase == Phase::Dead {
            return Err(err(format!("NoiseXX: {method} called on dead handshake")));
        }
        if self.phase != expected {
            return Err(err(format!("NoiseXX: {method} called in wrong phase")));
        }
        Ok(())
    }

    pub fn initialize(&mut self) -> Result<()> {
        self.require(Phase::Created, "initialize")?;
        self.ss.initialize();
        self.phase = Phase::Initialized;
        Ok(())
    }

    pub fn write_message1(&mut self) -> Result<Vec<u8>> {
        self.require(Phase::Initialized, "write_message1")?;
        let result = (|| {
            let e = self.keys.next_key_pair();
            self.ss.mix_hash(&e.public);
            self.ss.encrypt_and_hash(b"")?;
            let public = e.public;
            self.e = Some(e);
            Ok(public.to_vec())
        })();
        match result {
            Ok(msg) => {
                self.phase = Phase::Msg1Sent;
                Ok(msg)
            }
            Err(e) => {
                self.phase = Phase::Dead;
                Err(e)
            }
        }
    }

    /// Returns the responder's message 2 payload.
    pub fn read_message2(&mut self, msg: &[u8]) -> Result<Vec<u8>> {
        self.require(Phase::Msg1Sent, "read_message2")?;
        if msg.len() < MIN_MSG2_LEN {
            self.phase = Phase::Dead;
            return Err(err(format!("NoiseXX: message 2 too short ({} < {MIN_MSG2_LEN})", msg.len())));
        }
        let result = (|| {
            let mut offset = 0usize;
            let mut re = [0u8; 32];
            re.copy_from_slice(&msg[offset..offset + DH_KEY_LEN]);
            self.re = Some(re);
            self.ss.mix_hash(&re);
            offset += DH_KEY_LEN;

            let e = self.e.as_ref().ok_or_else(|| err("NoiseXX: missing initiator ephemeral key"))?;
            let ee = e.dh(&re)?;
            self.ss.mix_key(&ee);

            let rs_bytes = self.ss.decrypt_and_hash(&msg[offset..offset + DH_KEY_LEN + AEAD_TAG_LEN])?;
            offset += DH_KEY_LEN + AEAD_TAG_LEN;
            let mut rs = [0u8; 32];
            rs.copy_from_slice(&rs_bytes);
            self.rs = Some(rs);

            let es = e.dh(&rs)?;
            self.ss.mix_key(&es);

            self.ss.decrypt_and_hash(&msg[offset..])
        })();
        match result {
            Ok(payload) => {
                self.phase = Phase::Msg2Read;
                Ok(payload)
            }
            Err(e) => {
                self.phase = Phase::Dead;
                Err(e)
            }
        }
    }

    pub fn write_message3(&mut self) -> Result<Vec<u8>> {
        self.require(Phase::Msg2Read, "write_message3")?;
        let result = (|| {
            let s = self.keys.next_key_pair();
            let mut out = self.ss.encrypt_and_hash(&s.public)?;
            let re = self.re.ok_or_else(|| err("NoiseXX: missing responder ephemeral key"))?;
            let se = s.dh(&re)?;
            self.s = Some(s);
            self.ss.mix_key(&se);
            let enc_payload = self.ss.encrypt_and_hash(b"")?;
            out.extend_from_slice(&enc_payload);
            Ok(out)
        })();
        match result {
            Ok(msg) => {
                self.phase = Phase::Msg3Sent;
                Ok(msg)
            }
            Err(e) => {
                self.phase = Phase::Dead;
                Err(e)
            }
        }
    }

    /// Returns (send, recv) cipher states, initiator perspective.
    pub fn split(&mut self) -> Result<(CipherState, CipherState)> {
        self.require(Phase::Msg3Sent, "split")?;
        self.phase = Phase::Split;
        let result = self.ss.split();
        self.e = None;
        self.s = None;
        self.re = None;
        self.rs = None;
        Ok(result)
    }

    pub fn remote_static_public_key(&self) -> Option<[u8; 32]> {
        self.rs
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        self.ss.handshake_hash()
    }
}

/// Reference responder, for protocol verification only (mirrors the Python
/// package's `NoiseXXResponder`). Not used by the shipping client path.
pub struct NoiseXXResponder {
    ss: SymmetricState,
    keys: Box<dyn KeySource>,
    e: Option<KeyPair>,
    s: Option<KeyPair>,
    re: Option<[u8; 32]>,
    payload: Vec<u8>,
    phase: Phase,
}

impl NoiseXXResponder {
    pub fn new(payload: Vec<u8>) -> Self {
        Self::with_key_source(payload, Box::new(RandomKeys))
    }

    pub fn with_key_source(payload: Vec<u8>, keys: Box<dyn KeySource>) -> Self {
        Self {
            ss: SymmetricState::new(),
            keys,
            e: None,
            s: None,
            re: None,
            payload,
            phase: Phase::Created,
        }
    }

    fn require(&self, expected: Phase, method: &str) -> Result<()> {
        if self.phase == Phase::Dead {
            return Err(err(format!("NoiseXX: {method} called on dead handshake")));
        }
        if self.phase != expected {
            return Err(err(format!("NoiseXX: {method} called in wrong phase")));
        }
        Ok(())
    }

    pub fn initialize(&mut self) -> Result<()> {
        self.require(Phase::Created, "initialize")?;
        self.ss.initialize();
        self.phase = Phase::Initialized;
        Ok(())
    }

    pub fn read_message1_and_write_message2(&mut self, msg1: &[u8]) -> Result<Vec<u8>> {
        self.require(Phase::Initialized, "read_message1_and_write_message2")?;
        if msg1.len() < DH_KEY_LEN {
            self.phase = Phase::Dead;
            return Err(err(format!("NoiseXX: message 1 too short ({} < {DH_KEY_LEN})", msg1.len())));
        }
        let result = (|| {
            let mut re = [0u8; 32];
            re.copy_from_slice(&msg1[..DH_KEY_LEN]);
            self.re = Some(re);
            self.ss.mix_hash(&re);
            self.ss.decrypt_and_hash(&msg1[DH_KEY_LEN..])?;

            let e = self.keys.next_key_pair();
            self.ss.mix_hash(&e.public);
            let ee = e.dh(&re)?;
            self.ss.mix_key(&ee);

            let s = self.keys.next_key_pair();
            let enc_s = self.ss.encrypt_and_hash(&s.public)?;
            let es = s.dh(&re)?;
            self.ss.mix_key(&es);
            let enc_payload = self.ss.encrypt_and_hash(&self.payload)?;

            let mut out = e.public.to_vec();
            out.extend_from_slice(&enc_s);
            out.extend_from_slice(&enc_payload);
            self.e = Some(e);
            self.s = Some(s);
            Ok(out)
        })();
        match result {
            Ok(msg) => {
                self.phase = Phase::Msg2Read;
                Ok(msg)
            }
            Err(e) => {
                self.phase = Phase::Dead;
                Err(e)
            }
        }
    }

    pub fn read_message3(&mut self, msg3: &[u8]) -> Result<()> {
        self.require(Phase::Msg2Read, "read_message3")?;
        if msg3.len() < MIN_MSG3_LEN {
            self.phase = Phase::Dead;
            return Err(err(format!("NoiseXX: message 3 too short ({} < {MIN_MSG3_LEN})", msg3.len())));
        }
        let result = (|| {
            let mut offset = 0usize;
            let rs = self.ss.decrypt_and_hash(&msg3[offset..offset + DH_KEY_LEN + AEAD_TAG_LEN])?;
            offset += DH_KEY_LEN + AEAD_TAG_LEN;
            let e = self.e.as_ref().ok_or_else(|| err("NoiseXX: missing responder ephemeral key"))?;
            let se = e.dh(&rs)?;
            self.ss.mix_key(&se);
            self.ss.decrypt_and_hash(&msg3[offset..])?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.phase = Phase::Msg3Sent;
                Ok(())
            }
            Err(e) => {
                self.phase = Phase::Dead;
                Err(e)
            }
        }
    }

    /// Returns (send, recv) from the responder's perspective, matching the
    /// Python reference's swapped split order.
    pub fn split(&mut self) -> Result<(CipherState, CipherState)> {
        self.require(Phase::Msg3Sent, "split")?;
        self.phase = Phase::Split;
        let (c1, c2) = self.ss.split();
        self.e = None;
        self.s = None;
        self.re = None;
        Ok((c2, c1))
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        self.ss.handshake_hash()
    }
}
