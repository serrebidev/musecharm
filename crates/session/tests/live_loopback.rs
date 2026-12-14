//! Live-session loopback: a fake VM on the other end of an in-memory
//! message transport runs the reference responder side of the Noise
//! handshake and answers the Gadget/chat/voice surfaces. The real
//! [`LiveSession`] registers, reads the Muse's name, chats, subscribes,
//! fetches TTS, handles invokes (including a refused `system.run`), and
//! hears `link.unpaired` - all without a network or a real token.

use std::collections::HashMap;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use musecharm_session::client::{CommandHandler, MessageTransport, Outcome};
use musecharm_session::envelope::{
    decode_service_request, ApplicationResponse, BodyChunk as EnvBodyChunk, ServiceFrame,
    ServiceFrameValue,
};
use musecharm_session::framing::{encode_noise_frames, NoiseFrameDecoder};
use musecharm_session::link::{DeviceDescription, Invoke, MessageDecoder};
use musecharm_session::live::{
    LiveSession, NdjsonParser, SessionEvent,
};
use musecharm_session::noise_xx::{CipherState, NoiseXXResponder};
use musecharm_session::transport::{decode_request_envelope, encode_response_envelope};
use musecharm_session::chat_events::{parse_chat_event, ChatEvent, ReplyAccumulator};
use musecharm_session::voice as voice_proto;

// -- In-memory message transport -------------------------------------------

#[derive(Debug)]
struct ChanError(String);

impl std::fmt::Display for ChanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for ChanError {}

struct ChanTransport {
    tx: Sender<Vec<u8>>,
    rx: Receiver<Vec<u8>>,
}

impl MessageTransport for ChanTransport {
    type Error = ChanError;

    fn send_message(&mut self, message: &[u8]) -> Result<(), ChanError> {
        self.tx
            .send(message.to_vec())
            .map_err(|_| ChanError("peer gone".to_string()))
    }

    fn recv_message(&mut self) -> Result<Option<Vec<u8>>, ChanError> {
        Ok(self.rx.recv().ok())
    }
}

fn chan_pair() -> (ChanTransport, ChanTransport) {
    let (tx_a, rx_a) = channel();
    let (tx_b, rx_b) = channel();
    (
        ChanTransport { tx: tx_a, rx: rx_b },
        ChanTransport { tx: tx_b, rx: rx_a },
    )
}

// -- Fake VM -----------------------------------------------------------------

#[derive(Default)]
struct ServerLog {
    register_params: Option<Value>,
    chat_bodies: Vec<Value>,
    results: Vec<Value>,
    voice_audio_frames: usize,
    voice_start: Option<Value>,
    end_call: Option<Value>,
    tts_paths: Vec<String>,
}

#[derive(Clone)]
struct Script {
    muse_name: &'static str,
    notify_then_unpair: bool,
}

struct FakeVm {
    send: CipherState,
    recv: CipherState,
    decoder: NoiseFrameDecoder,
    chunk_id: i64,
    tx: Sender<Vec<u8>>,
    control_stream: Option<i64>,
    control_decoder: MessageDecoder,
    streams: HashMap<i64, ServerStream>,
    log: Arc<Mutex<ServerLog>>,
    script: Script,
    results_seen: usize,
}

#[derive(Default)]
struct ServerStream {
    path: String,
    body: Vec<u8>,
    ndjson: NdjsonParser,
}

impl FakeVm {
    fn send_frame(&mut self, frame: &ServiceFrame) {
        let envelope = encode_response_envelope(frame);
        self.chunk_id += 1;
        let frames = encode_noise_frames(&envelope, self.chunk_id).unwrap();
        for frame in &frames {
            let ciphertext = self.send.encrypt_with_ad(b"", frame).unwrap();
            let _ = self.tx.send(ciphertext);
        }
    }

    fn respond(&mut self, stream_id: i64, status: i32, body: &[u8], end_body: bool) {
        self.send_frame(&ServiceFrame::response(
            stream_id,
            ApplicationResponse {
                status,
                headers: vec![],
                body: body.to_vec(),
                end_body,
            },
        ));
    }

    fn body_chunk(&mut self, stream_id: i64, data: &[u8], end_body: bool) {
        self.send_frame(&ServiceFrame::body_chunk(
            stream_id,
            EnvBodyChunk { data: data.to_vec(), end_body },
        ));
    }

    fn control_send(&mut self, message: &Value) {
        let stream_id = self.control_stream.expect("control stream");
        let encoded = musecharm_session::link::encode_message(message);
        self.body_chunk(stream_id, &encoded, false);
    }

    fn run(mut self, mut transport: ChanTransport) {
        // Handshake (responder side).
        let mut responder = NoiseXXResponder::new(Vec::new());
        responder.initialize().unwrap();
        let msg1 = transport.recv_message().unwrap().unwrap();
        let msg2 = responder.read_message1_and_write_message2(&msg1).unwrap();
        transport.send_message(&msg2).unwrap();
        let msg3 = transport.recv_message().unwrap().unwrap();
        responder.read_message3(&msg3).unwrap();
        let (send, recv) = responder.split().unwrap();
        self.send = send;
        self.recv = recv;

        while let Ok(Some(message)) = transport.recv_message() {
            let plain = self.recv.decrypt_with_ad(b"", &message).unwrap();
            let Some(assembled) = self.decoder.decode(&plain).unwrap() else {
                continue;
            };
            let request = decode_service_request(&assembled).unwrap();
            let frame = decode_request_envelope(&assembled).unwrap();
            let _ = request;
            self.on_frame(frame);
        }
    }

    fn on_frame(&mut self, frame: ServiceFrame) {
        let stream_id = frame.stream_id;
        match frame.value {
            Some(ServiceFrameValue::Request(req)) => {
                if req.path == musecharm_session::link::CONTROL_PATH {
                    self.control_stream = Some(stream_id);
                    self.respond(stream_id, 200, b"", false);
                    return;
                }
                let stream = self
                    .streams
                    .entry(stream_id)
                    .or_insert_with(ServerStream::default);
                stream.path = req.path.clone();
                stream.body.extend_from_slice(&req.body);
                if req.path.starts_with(voice_proto::REALTIME_PATH) {
                    // Duplex: answer the head now; events flow as body
                    // chunks in both directions.
                    self.respond(stream_id, 200, b"", false);
                    return;
                }
                if req.end_body {
                    self.process(stream_id);
                }
            }
            Some(ServiceFrameValue::BodyChunk(chunk)) => {
                if Some(stream_id) == self.control_stream {
                    for message in self.control_decoder.feed(&chunk.data).unwrap() {
                        self.on_control_message(message);
                    }
                    return;
                }
                // Duplex voice stream: NDJSON lines up.
                let is_voice = self
                    .streams
                    .get(&stream_id)
                    .map(|s| s.path.starts_with(voice_proto::REALTIME_PATH))
                    .unwrap_or(false);
                if is_voice {
                    let lines = self
                        .streams
                        .get_mut(&stream_id)
                        .unwrap()
                        .ndjson
                        .feed(&chunk.data);
                    for line in lines {
                        if let Ok(event) = serde_json::from_slice::<Value>(&line) {
                            self.on_voice_event(stream_id, &event);
                        }
                    }
                    return;
                }
                let stream = self
                    .streams
                    .entry(stream_id)
                    .or_insert_with(ServerStream::default);
                stream.body.extend_from_slice(&chunk.data);
                if chunk.end_body {
                    self.process(stream_id);
                }
            }
            Some(ServiceFrameValue::Reset(_)) => {
                self.streams.remove(&stream_id);
            }
            _ => {}
        }
    }

    fn on_control_message(&mut self, message: Value) {
        if message.get("method").and_then(Value::as_str) == Some("link.register") {
            let params = message.get("params").cloned().unwrap_or(Value::Null);
            let register_id = message.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            self.log.lock().unwrap().register_params = Some(params);
            self.control_send(&json!({"id": register_id, "ok": true}));
            if self.script.notify_then_unpair {
                self.control_send(&json!({
                    "method": "link.invoke", "id": "inv-1", "command": "charm.notify",
                    "params": {"text": "Reminder: stretch"}
                }));
                self.control_send(&json!({
                    "method": "link.invoke", "id": "inv-2", "command": "system.run",
                    "params": {"command": "echo no"}
                }));
            }
            return;
        }
        if message.get("method").and_then(Value::as_str) == Some("link.result") {
            self.log.lock().unwrap().results.push(message.clone());
            self.results_seen += 1;
            if self.script.notify_then_unpair && self.results_seen >= 2 {
                self.control_send(&json!({"event": "link.unpaired"}));
            }
        }
    }

    fn on_voice_event(&mut self, stream_id: i64, event: &Value) {
        match event.get("type").and_then(Value::as_str) {
            Some("hatch.voice.call.start") => {
                let call_id = event.get("call_id").and_then(Value::as_str).unwrap_or("").to_string();
                self.log.lock().unwrap().voice_start = Some(event.clone());
                let pcm = voice_proto::samples_to_pcm(&[100i16; 480]);
                let lines = [
                    json!({"type": "hatch.voice.session", "call_id": call_id,
                           "session_id": "vs-1", "thread_id": event.get("thread_id").cloned().unwrap_or(Value::Null)}),
                    json!({"type": "response.created", "response": {"id": "r1"}}),
                    json!({"type": "response.output_audio_transcript.delta", "delta": "Hello "}),
                    json!({"type": "response.output_audio.delta",
                           "delta": musecharm_session::live::base64_encode(&pcm)}),
                    json!({"type": "response.output_audio_transcript.done", "transcript": "Hello there"}),
                    json!({"type": "response.done", "response": {"id": "r1", "status": "completed"}}),
                ];
                let mut payload = String::new();
                for line in &lines {
                    payload.push_str(&serde_json::to_string(line).unwrap());
                    payload.push('\n');
                }
                self.body_chunk(stream_id, payload.as_bytes(), false);
            }
            Some("input_audio_buffer.append") => {
                self.log.lock().unwrap().voice_audio_frames += 1;
            }
            _ => {}
        }
    }

    fn process(&mut self, stream_id: i64) {
        let stream = self.streams.remove(&stream_id).unwrap_or_default();
        let path = stream.path.clone();
        if path == musecharm_session::link::GADGET_ME_PATH {
            let body = json!({"response": {"result": {"muse_name": self.script.muse_name}}});
            self.respond(stream_id, 200, serde_json::to_vec(&body).unwrap().as_slice(), true);
        } else if path == musecharm_session::link::CHAT_PATH {
            let body_json: Value = serde_json::from_slice(&stream.body).unwrap_or(Value::Null);
            self.log.lock().unwrap().chat_bodies.push(body_json);
            self.respond(stream_id, 200, br#"{"result":{"message_id":"u1"}}"#, true);
        } else if path == musecharm_session::live::CHAT_SUBSCRIBE_PATH {
            let lines = [
                json!({"type": "event", "event": "agent.status",
                       "payload": {"activity_code": "working", "activity_text": "Working on it"}}),
                json!({"type": "event", "event": "delta.message_start", "payload": {"message_id": "m1"}}),
                json!({"type": "event", "event": "delta.text_append",
                       "payload": {"message_id": "m1", "text": "Hello "}}),
                json!({"type": "event", "event": "delta.text_append",
                       "payload": {"message_id": "m1", "text": "there"}}),
                json!({"type": "event", "event": "delta.message_done",
                       "payload": {"message_id": "m1", "display_text": "Hello there"}}),
                json!({"type": "event", "event": "message.user",
                       "payload": {"message_id": "u9", "text": "hi from phone"}}),
            ];
            let mut payload = String::new();
            for line in &lines {
                payload.push_str(&serde_json::to_string(line).unwrap());
                payload.push('\n');
            }
            // Head carries the first bytes; the rest stays open.
            self.respond(stream_id, 200, payload.as_bytes(), false);
        } else if path.starts_with(musecharm_session::live::CHAT_HISTORY_PATH) {
            self.respond(stream_id, 403, b"{}", true);
        } else if path.starts_with("/api/voice/tts-stream") {
            self.log.lock().unwrap().tts_paths.push(path.clone());
            if path.contains("message_id=missing") {
                self.respond(stream_id, 404, b"", true);
            } else {
                self.respond(stream_id, 200, b"MP3DATA", true);
            }
        } else if path.starts_with("/voice/tts-stream") {
            self.log.lock().unwrap().tts_paths.push(path.clone());
            self.respond(stream_id, 200, b"MP3FALLBACK", true);
        } else if path == "/voice/end-call" {
            let body_json: Value = serde_json::from_slice(&stream.body).unwrap_or(Value::Null);
            self.log.lock().unwrap().end_call = Some(body_json);
            self.respond(stream_id, 200, br#"{"response":{"ok":true,"result":{"ok":true}}}"#, true);
        } else {
            self.respond(stream_id, 404, b"{}", true);
        }
    }
}

fn spawn_vm(script: Script) -> (ChanTransport, Arc<Mutex<ServerLog>>) {
    let (client_side, server_side) = chan_pair();
    let log = Arc::new(Mutex::new(ServerLog::default()));
    let vm = FakeVm {
        send: CipherState::new(),
        recv: CipherState::new(),
        decoder: NoiseFrameDecoder::new(),
        chunk_id: 100,
        tx: server_side.tx.clone(),
        control_stream: None,
        control_decoder: MessageDecoder::new(),
        streams: HashMap::new(),
        log: log.clone(),
        script,
        results_seen: 0,
    };
    std::thread::spawn(move || vm.run(server_side));
    (client_side, log)
}

// -- Test handler --------------------------------------------------------------

#[derive(Default)]
struct TestHandler {
    notifies: Vec<String>,
    health_calls: usize,
    ran_forbidden: Vec<String>,
}

impl CommandHandler for TestHandler {
    fn run_command(&mut self, invoke: &Invoke) -> Value {
        match invoke.command.as_str() {
            "device.health" => {
                self.health_calls += 1;
                json!({"ok": true, "payload": {"version": "0.1.0"}})
            }
            "charm.notify" => {
                let text = invoke.params.get("text").and_then(Value::as_str).unwrap_or("");
                self.notifies.push(text.to_string());
                json!({"ok": true})
            }
            other => {
                self.ran_forbidden.push(other.to_string());
                json!({"ok": false, "error": "should not run"})
            }
        }
    }
}

fn device() -> DeviceDescription {
    DeviceDescription::new("gadget-test1", "MuseCharm test", "0.1.0")
}

fn pump_until<H: CommandHandler>(
    session: &mut LiveSession<ChanTransport>,
    handler: &mut H,
    wanted: &SessionEvent,
) -> Vec<SessionEvent> {
    let mut seen = Vec::new();
    for _ in 0..200 {
        match session.pump(handler, Duration::from_millis(10)).unwrap() {
            Some(event) => {
                let found = &event == wanted;
                seen.push(event);
                if found {
                    return seen;
                }
            }
            None => std::thread::sleep(Duration::from_millis(2)),
        }
    }
    panic!("event {wanted:?} never arrived; saw {seen:?}");
}

// -- Tests ---------------------------------------------------------------------

#[test]
fn live_session_registers_chats_subscribes_and_unpairs() {
    let script = Script { muse_name: "Nova", notify_then_unpair: true };
    let (transport, log) = spawn_vm(script);
    let mut handler = TestHandler::default();
    let mut session = LiveSession::connect(transport, device(), true).unwrap();

    pump_until(&mut session, &mut handler, &SessionEvent::Registered);
    assert!(session.registered);
    assert_eq!(session.muse_name.as_deref(), Some("Nova"));

    // Registration carried exactly the allowed commands.
    {
        let log = log.lock().unwrap();
        let params = log.register_params.as_ref().expect("register seen");
        assert_eq!(params["device_family"], "gadget");
        assert_eq!(params["platform"], "windows");
        let commands = params["commands_v2"].as_object().unwrap();
        let mut names: Vec<&str> = commands.keys().map(String::as_str).collect();
        names.sort();
        assert_eq!(names, ["charm.notify", "device.guide", "device.health"]);
        let notify = &commands["charm.notify"];
        assert!(notify["required"].get("text").is_some());
    }

    // Text chat round trip.
    let ack = session
        .send_chat(&mut handler, "hello", None, "text", None)
        .unwrap();
    assert_eq!(ack["message_id"], "u1");
    {
        let log = log.lock().unwrap();
        let body = &log.chat_bodies[0];
        assert_eq!(body["device_id"], "gadget-test1");
        assert_eq!(body["output_modality"], "text");
        assert!(body.get("session_id").is_none());
    }

    // Voice note: WAV item, 2 MiB bound enforced locally.
    let wav = b"RIFFfake-wav-bytes";
    let ack = session
        .send_voice(&mut handler, wav, Some("side-1"), "", Some("voice"), Some("mcu-wearable"))
        .unwrap();
    assert_eq!(ack["message_id"], "u1");
    {
        let log = log.lock().unwrap();
        let body = &log.chat_bodies[1];
        assert_eq!(body["session_id"], "side-1");
        assert_eq!(body["device"], "mcu-wearable");
        assert_eq!(body["items"][0]["mime_type"], "audio/wav");
    }
    let too_big = vec![0u8; musecharm_session::live::MAX_VOICE_BYTES + 1];
    assert!(session
        .send_voice(&mut handler, &too_big, None, "", None, None)
        .is_err());

    // History is best-effort: the fake VM refuses with 403.
    let history = session.chat_history(&mut handler, 20).unwrap();
    assert_eq!(history.status, 403);

    // Subscription: streamed deltas accumulate, activity surfaces.
    let handle = session.subscribe_chat(&mut handler, None).unwrap();
    let mut parser = NdjsonParser::new();
    let mut accumulator = ReplyAccumulator::new();
    let mut activities = Vec::new();
    let mut user_messages = Vec::new();
    let mut final_text = String::new();
    for _ in 0..40 {
        match session
            .stream_chunk(&mut handler, &handle, Duration::from_secs(2))
            .unwrap()
        {
            Some(chunk) => {
                for line in parser.feed(&chunk) {
                    let Some(event) = musecharm_session::live::parse_chat_event_line(&line)
                    else {
                        continue;
                    };
                    match parse_chat_event(&event) {
                        ChatEvent::Activity { text, .. } => {
                            if let Some(text) = text {
                                activities.push(text);
                            }
                        }
                        ChatEvent::UserMessage { text, .. } => user_messages.push(text),
                        parsed => {
                            if let Some((_, text, done)) = accumulator.apply(&parsed) {
                                if done {
                                    final_text = text;
                                }
                            }
                        }
                    }
                }
                if !final_text.is_empty() && !user_messages.is_empty() {
                    break;
                }
            }
            None => break,
        }
    }
    assert_eq!(activities, ["Working on it"]);
    assert_eq!(final_text, "Hello there");
    assert_eq!(user_messages, ["hi from phone"]);
    session.close_stream(&handle);

    // charm.notify was invoked and answered; system.run was refused and
    // never reached the handler.
    pump_until(
        &mut session,
        &mut handler,
        &SessionEvent::InvokeAnswered("system.run".to_string()),
    );
    assert_eq!(handler.notifies, ["Reminder: stretch"]);
    assert_eq!(handler.ran_forbidden, Vec::<String>::new());
    {
        let log = log.lock().unwrap();
        let by_id: HashMap<&str, &Value> = log
            .results
            .iter()
            .map(|r| (r["id"].as_str().unwrap(), r))
            .collect();
        assert_eq!(by_id["inv-1"]["ok"], true);
        assert_eq!(by_id["inv-2"]["ok"], false);
    }

    // Then the VM unpairs the device.
    pump_until(&mut session, &mut handler, &SessionEvent::Unpaired);
    assert_eq!(session.outcome(), Some(Outcome::Unpaired));
}

#[test]
fn tts_fetch_uses_primary_then_fallback() {
    let script = Script { muse_name: "Nova", notify_then_unpair: false };
    let (transport, log) = spawn_vm(script);
    let mut handler = TestHandler::default();
    let mut session = LiveSession::connect(transport, device(), true).unwrap();
    pump_until(&mut session, &mut handler, &SessionEvent::Registered);

    let audio = session.fetch_tts(&mut handler, "ok").unwrap();
    assert_eq!(audio, b"MP3DATA");
    let audio = session.fetch_tts(&mut handler, "missing").unwrap();
    assert_eq!(audio, b"MP3FALLBACK");
    let paths = log.lock().unwrap().tts_paths.clone();
    assert_eq!(paths.len(), 3);
    assert!(paths[0].starts_with("/api/voice/tts-stream"));
    assert!(paths[2].starts_with("/voice/tts-stream"));
}

#[test]
fn voice_call_loopback() {
    let script = Script { muse_name: "Nova", notify_then_unpair: false };
    let (transport, log) = spawn_vm(script);
    let mut handler = TestHandler::default();
    // Voice connection: no control stream, no registration.
    let mut session = LiveSession::connect(transport, device(), false).unwrap();

    let call_id = "call-test-1";
    let path = format!(
        "{}?call_id={}",
        voice_proto::REALTIME_PATH,
        call_id
    );
    let headers = vec![musecharm_session::envelope::Header {
        key: "Content-Type".to_string(),
        value: "application/x-ndjson; charset=utf-8".to_string(),
    }];
    let handle = session
        .open_duplex_stream(
            "POST",
            &path,
            musecharm_session::envelope::ServiceType::Daemon,
            &headers,
            musecharm_session::live::MAX_STREAM_BUFFER_BYTES,
        )
        .unwrap();
    let start = voice_proto::call_start_event(call_id, "gadget-test1", Some("thread-9"));
    let mut payload = serde_json::to_vec(&start).unwrap();
    payload.push(b'\n');
    payload.extend_from_slice(&serde_json::to_vec(&voice_proto::end_call_stop_offer()).unwrap());
    payload.push(b'\n');
    session
        .stream_send_body(&handle, &payload, musecharm_session::envelope::ServiceType::Daemon, false)
        .unwrap();
    let status = session.stream_wait_status(&mut handler, &handle, Duration::from_secs(5)).unwrap();
    assert_eq!(status, 200);

    // Read events until the session confirmation and reply audio arrive.
    let mut parser = NdjsonParser::new();
    let mut confirmed = None;
    let mut audio_bytes = 0usize;
    let mut transcript = String::new();
    for _ in 0..40 {
        match session
            .stream_chunk(&mut handler, &handle, Duration::from_secs(2))
            .unwrap()
        {
            Some(chunk) => {
                for line in parser.feed(&chunk) {
                    let event: Value = serde_json::from_slice(&line).unwrap();
                    match event.get("type").and_then(Value::as_str) {
                        Some("hatch.voice.session") => {
                            confirmed = Some(
                                voice_proto::confirm_session(&event, call_id, Some("thread-9"))
                                    .unwrap(),
                            );
                        }
                        Some("response.output_audio.delta") => {
                            audio_bytes += voice_proto::audio_from_event(&event)
                                .unwrap()
                                .map(|pcm| pcm.len())
                                .unwrap_or(0);
                        }
                        Some("response.output_audio_transcript.done") => {
                            transcript = event
                                .get("transcript")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                        }
                        _ => {}
                    }
                }
                if confirmed.is_some() && audio_bytes > 0 && !transcript.is_empty() {
                    break;
                }
            }
            None => break,
        }
    }
    assert_eq!(confirmed, Some(("vs-1".to_string(), Some("thread-9".to_string()))));
    assert_eq!(audio_bytes, 960);
    assert_eq!(transcript, "Hello there");

    // Uplink: one 40 ms frame goes up as an append event.
    let frame = voice_proto::samples_to_pcm(&[200i16; voice_proto::FRAME_SAMPLES]);
    let append = voice_proto::append_event(&frame, 1234);
    let mut payload = serde_json::to_vec(&append).unwrap();
    payload.push(b'\n');
    session
        .stream_send_body(&handle, &payload, musecharm_session::envelope::ServiceType::Daemon, false)
        .unwrap();

    // End call on the same connection; the fake VM acknowledges.
    let body = voice_proto::end_call_body(
        call_id,
        "2026-12-13T00:00:00.000Z",
        "2026-12-13T00:01:00.000Z",
        Some("thread-9"),
    );
    let reply = session
        .request(
            &mut handler,
            "POST",
            "/voice/end-call",
            &serde_json::to_vec(&body).unwrap(),
            musecharm_session::envelope::ServiceType::Daemon,
            &[musecharm_session::envelope::Header {
                key: "Content-Type".to_string(),
                value: "application/json".to_string(),
            }],
        )
        .unwrap();
    assert!(voice_proto::end_call_acknowledged(&reply));

    // Half-close the call stream, then close it.
    session
        .stream_send_body(&handle, &[], musecharm_session::envelope::ServiceType::Daemon, true)
        .unwrap();
    session.close_stream(&handle);

    // Give the fake VM a moment to count the uplink frame.
    for _ in 0..50 {
        if log.lock().unwrap().voice_audio_frames >= 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let log = log.lock().unwrap();
    assert_eq!(log.voice_audio_frames, 1);
    let start = log.voice_start.as_ref().expect("voice start seen");
    assert_eq!(start["device_id"], "gadget-test1");
    assert_eq!(start["thread_id"], "thread-9");
    assert!(log.end_call.is_some());
}
