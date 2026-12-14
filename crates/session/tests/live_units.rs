//! Unit tests for the live-session helpers: VM lookup shapes, token
//! rotation shapes, backoff, NDJSON/chat event parsing, and the voice
//! protocol pieces (framing, audio extraction, barge-in fencing).

use serde_json::json;

use musecharm_session::chat_events::{parse_chat_event, ChatEvent, ReplyAccumulator};
use musecharm_session::live::{
    base64_decode, base64_encode, noise_url, parse_fetch_vms, parse_refresh_response,
    refresh_auth_header, select_vm, vm_session_id, Backoff, NdjsonParser,
};
use musecharm_session::voice::{
    audio_from_event, confirm_session, is_session_stop, BargeInFence, PcmFramer,
    FRAME_BYTES, FRAME_SAMPLES,
};

#[test]
fn fetch_vms_parsing_and_selection() {
    let data = json!({
        "vm_list": [
            {"vm_url": "wss://vm-one.example/", "vm_auth_token": "t1", "vm_id": "vm-one"},
            {"vm_url": "wss://vm-two.example/", "vm_auth_token": "t2", "default": true},
            {"vm_url": "wss://no-token.example/"},
            {"vm_ws_url": "wss://vm-three.example/", "vm_auth_token": "t3"}
        ]
    });
    let vms = parse_fetch_vms(&data);
    assert_eq!(vms.len(), 3);
    assert_eq!(vm_session_id(&vms[0]), "vm-one");
    assert_eq!(vm_session_id(&vms[1]), "vm-two"); // first host label
    assert_eq!(vm_session_id(&vms[2]), "vm-three");
    // Preferred wins while listed; then default; then first.
    assert_eq!(select_vm(&vms, Some("vm-one")).unwrap().vm_auth_token, "t1");
    assert_eq!(select_vm(&vms, Some("gone")).unwrap().vm_auth_token, "t2");
    assert_eq!(select_vm(&vms, None).unwrap().vm_auth_token, "t2");
    assert!(parse_fetch_vms(&json!({"error_title": "nope"})).is_empty());
    assert!(parse_fetch_vms(&json!({})).is_empty());
}

#[test]
fn noise_url_shape() {
    assert_eq!(
        noise_url("hatch.metaaivm.com", "vm 1", None),
        "wss://hatch.metaaivm.com/v1/noise?vm_id=vm%201"
    );
    assert_eq!(
        noise_url("hatch.metaaivm.com", "vm1", Some("123")),
        "wss://hatch.metaaivm.com/v1/noise?vm_id=vm1&app_id=123"
    );
}

#[test]
fn refresh_shapes() {
    // The stored refresh token's prefix is not doubled.
    assert_eq!(refresh_auth_header("hatch_refresh:abc"), "Bearer hatch_refresh:abc");
    assert_eq!(refresh_auth_header("abc"), "Bearer hatch_refresh:abc");
    let parsed = parse_refresh_response(&json!({
        "payload": {"access_token": "a2", "refresh_token": "r2"}
    }));
    assert_eq!(parsed, Some(("a2".to_string(), "r2".to_string())));
    assert_eq!(parse_refresh_response(&json!({"payload": {}})), None);
}

#[test]
fn backoff_grows_caps_and_floors() {
    let mut backoff = Backoff::default();
    assert_eq!(backoff.next_delay().as_secs(), 2);
    assert_eq!(backoff.next_delay().as_secs(), 4);
    assert_eq!(backoff.next_delay().as_secs(), 8);
    for _ in 0..10 {
        backoff.next_delay();
    }
    assert_eq!(backoff.next_delay().as_secs(), 60);
    backoff.reset();
    backoff.floor = std::time::Duration::from_secs(15);
    assert_eq!(backoff.next_delay().as_secs(), 15);
}

#[test]
fn ndjson_and_base64() {
    let mut parser = NdjsonParser::new();
    assert!(parser.feed(b"{\"a\":1}\n{\"b\"").len() == 1);
    let lines = parser.feed(b":2}\r\n\n");
    assert_eq!(lines, [b"{\"b\":2}".as_slice()]);
    assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
    assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
    assert!(base64_decode("not!base64").is_none());
}

#[test]
fn chat_event_parsing_and_accumulation() {
    let mut acc = ReplyAccumulator::new();
    let append = parse_chat_event(&json!({
        "type": "event", "event": "delta.text_append",
        "payload": {"message_id": "m1", "text": "Hel"}
    }));
    assert_eq!(
        append,
        ChatEvent::TextAppend { message_id: "m1".to_string(), text: "Hel".to_string() }
    );
    acc.apply(&append);
    let append2 = parse_chat_event(&json!({
        "type": "event", "event": "delta.text_append",
        "payload": {"message_id": "m1", "text": "lo"}
    }));
    let (_, text, done) = acc.apply(&append2).unwrap();
    assert_eq!(text, "Hello");
    assert!(!done);
    let done_event = parse_chat_event(&json!({
        "type": "event", "event": "delta.message_done",
        "payload": {"message_id": "m1", "display_text": "Hello!"}
    }));
    let (_, text, done) = acc.apply(&done_event).unwrap();
    assert_eq!(text, "Hello!");
    assert!(done);

    let activity = parse_chat_event(&json!({
        "type": "event", "event": "agent.status",
        "payload": {"activity_code": "thinking", "activity_text": "Thinking"}
    }));
    assert_eq!(
        activity,
        ChatEvent::Activity {
            code: Some("thinking".to_string()),
            text: Some("Thinking".to_string())
        }
    );

    let user = parse_chat_event(&json!({
        "type": "event", "event": "message.user",
        "payload": {"message_id": "u1", "text": "from phone"}
    }));
    assert_eq!(
        user,
        ChatEvent::UserMessage { message_id: "u1".to_string(), text: "from phone".to_string() }
    );
}

#[test]
fn voice_framing_and_audio() {
    let mut framer = PcmFramer::new();
    let frames = framer.push(&[7i16; FRAME_SAMPLES - 10]);
    assert!(frames.is_empty());
    let frames = framer.push(&[7i16; 20]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].len(), FRAME_BYTES);
    assert_eq!(framer.pending_samples(), 10);

    let pcm = musecharm_session::voice::samples_to_pcm(&[100i16; 240]);
    let event = json!({
        "type": "response.output_audio.delta",
        "delta": base64_encode(&pcm)
    });
    assert_eq!(audio_from_event(&event).unwrap().unwrap(), pcm);

    let continuous = json!({
        "type": "continuous_audio_video.delta",
        "audio_delta": {
            "format": {"type": "audio/pcm", "rate": 24000},
            "num_channels": 1,
            "audio_frames": base64_encode(&pcm)
        }
    });
    assert_eq!(audio_from_event(&continuous).unwrap().unwrap(), pcm);

    let wrong_rate = json!({
        "type": "continuous_audio_video.delta",
        "audio_delta": {"format": {"type": "audio/pcm", "rate": 16000},
                        "audio_frames": base64_encode(&pcm)}
    });
    assert!(audio_from_event(&wrong_rate).is_err());
    assert_eq!(audio_from_event(&json!({"type": "response.created"})).unwrap(), None);
}

#[test]
fn voice_session_stop_and_confirm() {
    let stop = json!({
        "type": "conversation.item.added",
        "item": {"type": "session_control", "name": "Stop", "call_id": "ctl-1"}
    });
    assert!(is_session_stop(&stop));
    let not_stop = json!({
        "type": "conversation.item.added",
        "item": {"type": "message", "name": "stop"}
    });
    assert!(!is_session_stop(&not_stop));

    let ready = json!({
        "type": "hatch.voice.session", "call_id": "c1",
        "session_id": "s1", "thread_id": "t1"
    });
    assert_eq!(
        confirm_session(&ready, "c1", Some("t1")).unwrap(),
        ("s1".to_string(), Some("t1".to_string()))
    );
    assert!(confirm_session(&ready, "other", None).is_err());
    assert!(confirm_session(&ready, "c1", Some("t2")).is_err());
}

#[test]
fn barge_in_fence() {
    let mut fence = BargeInFence::new();
    fence.response_started(Some("r1".to_string()));
    assert!(fence.accepts(Some("r1")));
    assert_eq!(fence.speech_started(), Some("r1".to_string()));
    assert!(!fence.accepts(Some("r1")));
    assert!(!fence.accepts(None)); // until the next response identifies itself
    fence.response_started(Some("r2".to_string()));
    assert!(fence.accepts(Some("r2")));
    assert!(fence.accepts(None));
}
