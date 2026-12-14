//! Session seal against the SDK's official vectors
//! (protocols/test-vectors/mg-session-seal-v1.json, the `vectors` array).

use musecharm_session::seal::{seal, seal_keys, unseal};
use serde_json::Value;

fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn hex_bytes(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

#[test]
fn session_seal_matches_official_vectors() {
    let v: Value = serde_json::from_str(include_str!("../testdata/mg-session-seal-v1.json")).unwrap();
    let vectors = v["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 4);
    for vec in vectors {
        let name = vec["name"].as_str().unwrap();
        let k = hex32(vec["K"].as_str().unwrap());
        let cn = hex_bytes(vec["client_nonce"].as_str().unwrap());
        let dn = hex_bytes(vec["device_nonce"].as_str().unwrap());
        let node_id = vec["node_id"].as_str().unwrap();
        let (enc_key, mac_key) = seal_keys(&k, &cn, &dn, node_id);
        assert_eq!(enc_key, hex32(vec["enc_key"].as_str().unwrap()), "{name}: enc_key");
        assert_eq!(mac_key, hex32(vec["mac_key"].as_str().unwrap()), "{name}: mac_key");

        let direction = vec["direction"].as_u64().unwrap() as u8;
        let counter = vec["counter"].as_u64().unwrap() as u32;
        let plaintext = vec["plaintext"].as_str().unwrap().as_bytes();
        let sealed = seal(&enc_key, &mac_key, direction, counter, plaintext);
        assert_eq!(sealed, hex_bytes(vec["sealed"].as_str().unwrap()), "{name}: sealed bytes");
        assert_eq!(
            unseal(&enc_key, &mac_key, direction, counter, &sealed).unwrap(),
            plaintext,
            "{name}: unseal roundtrip"
        );
        // Wrong counter and tampering must both be refused.
        assert!(unseal(&enc_key, &mac_key, direction, counter + 1, &sealed).is_none(), "{name}: wrong counter");
        let mut tampered = sealed.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 1;
        assert!(unseal(&enc_key, &mac_key, direction, counter, &tampered).is_none(), "{name}: tampered");
    }
}
