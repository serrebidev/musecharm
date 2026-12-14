//! Token proof against the SDK's official vectors
//! (protocols/test-vectors/mg-token-proof-v1.json).

use musecharm_session::token_proof::{client_mac, device_mac, frames, proof_key};
use serde_json::Value;

fn hex_bytes(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

#[test]
fn token_proof_matches_official_vectors() {
    let v: Value = serde_json::from_str(include_str!("../testdata/mg-token-proof-v1.json")).unwrap();
    let vectors = v["vectors"].as_array().unwrap();
    assert!(!vectors.is_empty());
    for vec in vectors {
        let name = vec["name"].as_str().unwrap();
        let k = proof_key(vec["access_token"].as_str().unwrap(), vec["node_id"].as_str().unwrap());
        assert_eq!(k.to_vec(), hex_bytes(vec["K"].as_str().unwrap()), "{name}: K");

        let cn = hex_bytes(vec["client_nonce"].as_str().unwrap());
        let dn = hex_bytes(vec["device_nonce"].as_str().unwrap());
        let dmac = device_mac(&k, &cn, &dn);
        let cmac = client_mac(&k, &cn, &dn);
        assert_eq!(dmac.to_vec(), hex_bytes(vec["device_mac"].as_str().unwrap()), "{name}: device_mac");
        assert_eq!(cmac.to_vec(), hex_bytes(vec["client_mac"].as_str().unwrap()), "{name}: client_mac");

        let f = frames(&cn, &dn, &dmac, &cmac);
        assert_eq!(f.challenge, hex_bytes(vec["frames"]["challenge"].as_str().unwrap()), "{name}: challenge frame");
        assert_eq!(f.response, hex_bytes(vec["frames"]["response"].as_str().unwrap()), "{name}: response frame");
        assert_eq!(f.confirm, hex_bytes(vec["frames"]["confirm"].as_str().unwrap()), "{name}: confirm frame");
        assert_eq!(f.result, hex_bytes(vec["frames"]["result"].as_str().unwrap()), "{name}: result frame");
        assert_eq!(f.clear, hex_bytes(vec["frames"]["clear"].as_str().unwrap()), "{name}: clear frame");
    }
}
