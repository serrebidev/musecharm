//! Control-stream framing (LE-u32 length-prefixed JSON) and the register
//! scope rules, mirroring link_client.py's encode_message / MessageDecoder.

use musecharm_session::link::{
    classify, encode_message, ControlEvent, DeviceDescription, Invoke, MessageDecoder,
};
use serde_json::json;

#[test]
fn encode_message_is_le_u32_plus_compact_json() {
    let frame = encode_message(&json!({"method": "link.result", "id": "1", "ok": true}));
    let payload = br#"{"method":"link.result","id":"1","ok":true}"#;
    assert_eq!(&frame[..4], &(payload.len() as u32).to_le_bytes());
    assert_eq!(&frame[4..], payload);
}

#[test]
fn decoder_handles_split_and_batched_messages() {
    let a = encode_message(&json!({"id": "a", "ok": true}));
    let b = encode_message(&json!({"method": "link.invoke", "id": "b", "command": "device.health", "params": {}}));
    let mut wire = a.clone();
    wire.extend_from_slice(&b);

    let mut decoder = MessageDecoder::new();
    // Feed in awkward pieces: partial prefix, rest, then both at once.
    assert!(decoder.feed(&wire[..2]).unwrap().is_empty());
    let first = decoder.feed(&wire[2..a.len()]).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0]["id"], "a");
    let rest = decoder.feed(&wire[a.len()..]).unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0]["id"], "b");
}

#[test]
fn decoder_drops_malformed_and_skips_keepalive() {
    let mut decoder = MessageDecoder::new();
    let mut wire = Vec::new();
    wire.extend_from_slice(&0u32.to_le_bytes()); // keepalive
    let bad = b"not json";
    wire.extend_from_slice(&(bad.len() as u32).to_le_bytes());
    wire.extend_from_slice(bad);
    wire.extend_from_slice(&encode_message(&json!({"event": "link.unpaired"})));
    let messages = decoder.feed(&wire).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["event"], "link.unpaired");
    assert_eq!(decoder.dropped_malformed, 1);
    assert_eq!(classify(&messages[0], "reg-1"), Some(ControlEvent::Unpaired));
}

#[test]
fn decoder_rejects_oversized_message() {
    let mut decoder = MessageDecoder::new();
    let huge = (5 * 1024 * 1024u32).to_le_bytes();
    assert!(decoder.feed(&huge).is_err());
}

#[test]
fn register_is_health_only_and_refuses_out_of_scope_commands() {
    let device = DeviceDescription::new("gadget-000001", "MuseCharm", "0.1.0");
    let message = device.register_message("reg-1").unwrap();
    assert_eq!(message["type"], "req");
    assert_eq!(message["method"], "link.register");
    let params = &message["params"];
    assert_eq!(params["device_family"], "gadget");
    assert_eq!(params["node_id"], "gadget-000001");
    // The closed registration list (docs/features.md): health, guide,
    // notify - and nothing else, ever.
    let commands = params["commands_v2"].as_object().unwrap();
    assert_eq!(commands.len(), 3);
    assert!(commands.contains_key("device.health"));
    assert!(commands.contains_key("device.guide"));
    assert!(commands.contains_key("charm.notify"));
    assert!(commands["charm.notify"]["required"].get("text").is_some());

    for forbidden in ["system.run", "file.read", "file.write"] {
        let mut bad = DeviceDescription::new("gadget-000001", "MuseCharm", "0.1.0");
        bad.commands.insert(forbidden.to_string(), json!({"description": "x", "required": {}, "optional": {}}));
        assert!(bad.register_message("reg-1").is_err(), "{forbidden} must be refused");
    }
}

#[test]
fn invoke_parse_and_result_roundtrip() {
    let wire = json!({
        "method": "link.invoke", "id": "inv-9", "command": "device.health",
        "params": {"verbose": true}, "timeout_ms": 5000
    });
    let invoke = Invoke::parse(&wire).unwrap();
    assert_eq!(invoke.id, "inv-9");
    assert_eq!(invoke.command, "device.health");
    assert_eq!(invoke.timeout_ms, Some(5000));
    let result = invoke.result_message(&json!({"ok": true, "payload": {"uptime_s": 42}}));
    assert_eq!(result["method"], "link.result");
    assert_eq!(result["id"], "inv-9");
    assert_eq!(result["ok"], true);
    assert_eq!(result["payload"]["uptime_s"], 42);
}
