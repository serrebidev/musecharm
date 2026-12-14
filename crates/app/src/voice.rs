//! The realtime voice call driver (experimental, as in the SDK).
//!
//! Runs on its own thread with its own, second Noise connection
//! (voice-only: no control stream, no `link.register`). It opens
//! `POST /voice/realtime`, sends the admission record and the
//! end-call-stop capability offer, then loops: mic frames up as
//! `input_audio_buffer.append` (PCM16LE mono 24 kHz, 40 ms frames,
//! server endpointing, no manual commit), reply audio down to the
//! speaker, live turn text to the transcript. Barge-in: on
//! speech-start, playback is flushed and the interrupted response is
//! fenced. Half duplex (default) gates the mic during playback plus a
//! short tail; full duplex leaves it open. Every exit path posts
//! `POST /voice/end-call` before the stream closes.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

use musecharm_session::client::CommandHandler;
use musecharm_session::envelope::{Header, ServiceType};
use musecharm_session::link::DeviceDescription;
use musecharm_session::live::{LiveSession, NdjsonParser};
use musecharm_session::voice as proto;
use serde_json::Value;

use crate::audio::{Player, Recorder};
use crate::live::LiveEvent;
use crate::net::WsTransport;
use crate::settings::CharmSettings;

/// A no-op command handler for the voice connection: it registers no
/// commands, so there is nothing to dispatch. (The session crate only
/// invokes the handler for control-stream invokes, and this connection
/// has no control stream.)
struct NoHandler;

impl CommandHandler for NoHandler {
    fn run_command(&mut self, _invoke: &musecharm_session::link::Invoke) -> Value {
        serde_json::json!({"ok": false, "error": "no commands on the voice connection"})
    }
}

/// Spawns the call thread. `stop` asks it to end; `done` is set when
/// it has fully ended (after the end-call post).
#[allow(clippy::too_many_arguments)]
pub fn spawn_call(
    events: Sender<LiveEvent>,
    stop: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    access_token: String,
    preferred_vm_id: String,
    node_id: String,
    settings: CharmSettings,
) -> Result<(), String> {
    std::thread::Builder::new()
        .name("musecharm-voice".to_string())
        .spawn(move || {
            let reason = match run_call(
                &events,
                &stop,
                &access_token,
                &preferred_vm_id,
                &node_id,
                &settings,
            ) {
                Ok(reason) => reason,
                Err(e) => format!("Voice call failed: {e}"),
            };
            let _ = events.send(LiveEvent::CallEnded(reason));
            done.store(true, Ordering::Relaxed);
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn iso_now(offset_ms: i64) -> String {
    // RFC3339 UTC with milliseconds, from the system clock. The
    // end-call body only needs a consistent start/end pair.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let total_ms = now.as_millis() as i64 + offset_ms;
    let secs = total_ms.div_euclid(1000);
    let ms = total_ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        day_secs / 3600,
        (day_secs % 3600) / 60,
        day_secs % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn run_call(
    events: &Sender<LiveEvent>,
    stop: &Arc<AtomicBool>,
    access_token: &str,
    preferred_vm_id: &str,
    node_id: &str,
    settings: &CharmSettings,
) -> Result<String, String> {
    let _ = events.send(LiveEvent::CallState(
        "Voice call (experimental): connecting.".to_string(),
    ));
    // A fresh VM lookup for this connection's own per-VM bearer.
    let (vms, status) = crate::net::fetch_vms(access_token);
    if status == Some(401) {
        return Err("the device token was rejected; pair again from Settings".to_string());
    }
    let vm = musecharm_session::live::select_vm(&vms, Some(preferred_vm_id))
        .ok_or("no Muse VM is available right now")?;
    let host = musecharm_session::live::noise_host_of(vm);
    let vm_id = musecharm_session::live::vm_session_id(vm);
    // The realtime connection's app identity: the reference validates
    // a numeric app id or "hatch-web"; the gadget API id is musegadget
    // for chat, and the voice connection uses the same numeric-free
    // default (no app_id parameter) unless the VM requires one.
    let url = musecharm_session::live::noise_url(&host, &vm_id, None);
    let ws = WsTransport::connect(&url, &vm.vm_auth_token).map_err(|e| e.to_string())?;
    let device = DeviceDescription::new(node_id, "MuseCharm", env!("CARGO_PKG_VERSION"));
    let mut handler = NoHandler;
    let mut session = LiveSession::connect(ws, device, false)
        .map_err(|e| format!("voice connection failed: {e}"))?;

    let call_id = uuid();
    let thread_id = if settings.session_id.is_empty() {
        None
    } else {
        Some(settings.session_id.as_str())
    };
    let path = format!("{}?call_id={call_id}", proto::REALTIME_PATH);
    let headers = vec![Header {
        key: "Content-Type".to_string(),
        value: "application/x-ndjson; charset=utf-8".to_string(),
    }];
    let handle = session
        .open_duplex_stream(
            "POST",
            &path,
            ServiceType::Daemon,
            &headers,
            musecharm_session::live::MAX_STREAM_BUFFER_BYTES,
        )
        .map_err(|e| e.to_string())?;

    let started_at = iso_now(0);
    let started = Instant::now();
    let mut admission = serde_json::to_vec(&proto::call_start_event(&call_id, node_id, thread_id))
        .map_err(|e| e.to_string())?;
    admission.push(b'\n');
    admission.extend_from_slice(&serde_json::to_vec(&proto::end_call_stop_offer()).unwrap());
    admission.push(b'\n');
    session
        .stream_send_body(&handle, &admission, ServiceType::Daemon, false)
        .map_err(|e| e.to_string())?;
    let status = session
        .stream_wait_status(&mut handler, &handle, Duration::from_secs(35))
        .map_err(|e| e.to_string())?;
    if !(200..300).contains(&status) {
        // Admission failed; the reference still posts end-call for an
        // admission that may have taken effect, using our own call id.
        let _ = post_end_call(&mut session, &mut handler, &call_id, &started_at, thread_id);
        return Err(format!("Muse refused the voice call (HTTP {status})"));
    }

    let result = call_loop(
        events,
        stop,
        &mut session,
        &mut handler,
        &handle,
        &call_id,
        thread_id,
        settings,
        started,
    );

    // Every exit path: explicit end-call, then half-close.
    let _ = events.send(LiveEvent::CallState("Voice call ending.".to_string()));
    let end_call = post_end_call(&mut session, &mut handler, &call_id, &started_at, thread_id);
    let _ = session.stream_send_body(&handle, &[], ServiceType::Daemon, true);
    session.close_stream(&handle);
    match (result, end_call) {
        (Ok(reason), _) => Ok(reason),
        (Err(e), _) => Err(e),
    }
}

fn post_end_call(
    session: &mut LiveSession<WsTransport>,
    handler: &mut NoHandler,
    call_id: &str,
    started_at: &str,
    thread_id: Option<&str>,
) -> Result<(), String> {
    let body = proto::end_call_body(call_id, started_at, &iso_now(1), thread_id);
    let data = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    let headers = [Header {
        key: "Content-Type".to_string(),
        value: "application/json".to_string(),
    }];
    let reply = session
        .request(handler, "POST", "/voice/end-call", &data, ServiceType::Daemon, &headers)
        .map_err(|e| e.to_string())?;
    if proto::end_call_acknowledged(&reply) {
        Ok(())
    } else {
        Err(format!("end-call was not acknowledged (HTTP {})", reply.status))
    }
}

fn uuid() -> String {
    let mut bytes = musecharm_session::pairing::random_bytes(16);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

#[allow(clippy::too_many_arguments)]
fn call_loop(
    events: &Sender<LiveEvent>,
    stop: &Arc<AtomicBool>,
    session: &mut LiveSession<WsTransport>,
    handler: &mut NoHandler,
    handle: &musecharm_session::live::StreamHandle,
    call_id: &str,
    thread_id: Option<&str>,
    settings: &CharmSettings,
    started: Instant,
) -> Result<String, String> {
    let recorder = Recorder::start()?;
    let player = Player::start(proto::SAMPLE_RATE)?;
    let mut framer = proto::PcmFramer::new();
    let mut parser = NdjsonParser::new();
    let mut fence = proto::BargeInFence::new();
    let mut ready = false;
    let mut last_activity = Instant::now();
    let mut playing_until: Option<Instant> = None;
    let mut transcript_current = String::new();
    let mut user_turn_text = String::new();
    let idle_limit = Duration::from_secs(settings.voice_idle_timeout_s.max(1));
    let overall_limit = Duration::from_secs(settings.voice_overall_timeout_s.max(1));
    let mut mic_carry: VecDeque<i16> = VecDeque::new();

    let _ = events.send(LiveEvent::CallState(
        "Voice call (experimental): waiting for Muse.".to_string(),
    ));

    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok("Voice call ended.".to_string());
        }
        if started.elapsed() >= overall_limit {
            return Ok("Voice call ended (time limit).".to_string());
        }
        if ready && last_activity.elapsed() >= idle_limit {
            return Ok("Voice call ended (no activity).".to_string());
        }
        if session.is_closed() {
            return Ok("Voice call ended (connection closed).".to_string());
        }

        // Mic: drain the recorder, frame it, gate it, send it.
        let captured = recorder.take_24k();
        if !captured.is_empty() {
            mic_carry.extend(captured);
        }
        let gate_open = if settings.full_duplex {
            true
        } else {
            player.audible_pending() == 0
                && playing_until.map(|t| Instant::now() >= t).unwrap_or(true)
        };
        if ready && gate_open {
            let drained: Vec<i16> = mic_carry.drain(..).collect();
            for frame in framer.push(&drained) {
                if proto::pcm_rms(&frame) >= 300.0 {
                    last_activity = Instant::now();
                }
                let event = proto::append_event(&frame, unix_ms());
                let mut payload = serde_json::to_vec(&event).map_err(|e| e.to_string())?;
                payload.push(b'\n');
                session
                    .stream_send_body(handle, &payload, ServiceType::Daemon, false)
                    .map_err(|e| e.to_string())?;
            }
        } else {
            // Gated (half duplex during playback): discard, never
            // replay stale capture when the gate reopens.
            mic_carry.clear();
        }

        // Downlink: one short pump per loop turn.
        let chunk = match session.stream_chunk(handler, handle, Duration::from_millis(40)) {
            Ok(Some(chunk)) => chunk,
            Ok(None) => {
                if handle.ended() {
                    return Ok("Voice call ended by Muse.".to_string());
                }
                continue;
            }
            Err(e) => return Err(format!("voice stream failed: {e}")),
        };
        for line in parser.feed(&chunk) {
            let event: Value = match serde_json::from_slice(&line) {
                Ok(event) => event,
                Err(_) => continue,
            };
            let kind = event.get("type").and_then(Value::as_str).unwrap_or("");
            match kind {
                "hatch.voice.session" => {
                    proto::confirm_session(&event, call_id, thread_id)
                        .map_err(|e| e.to_string())?;
                    ready = true;
                    last_activity = Instant::now();
                    let _ = events.send(LiveEvent::CallState(
                        "Voice call (experimental): connected. Speak now.".to_string(),
                    ));
                }
                "error" => {
                    let code = event
                        .get("error")
                        .and_then(|e| e.get("code"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if !ready || code == "session_dead" {
                        return Err("the voice session failed".to_string());
                    }
                    // Advisory mid-call error: the session stays open.
                }
                "input_audio_buffer.speech_started" => {
                    last_activity = Instant::now();
                    // Barge-in: flush playback, fence the interrupted
                    // response, and cancel it best-effort.
                    if let Some(interrupted) = fence.speech_started() {
                        player.flush();
                        playing_until = None;
                        let cancel = proto::response_cancel_event(&interrupted);
                        let mut payload =
                            serde_json::to_vec(&cancel).map_err(|e| e.to_string())?;
                        payload.push(b'\n');
                        let _ = session.stream_send_body(
                            handle,
                            &payload,
                            ServiceType::Daemon,
                            false,
                        );
                    }
                    user_turn_text.clear();
                }
                "input_audio_buffer.speech_stopped" => {
                    last_activity = Instant::now();
                }
                "conversation.item.added" => {
                    if proto::is_session_stop(&event) {
                        return Ok("Voice call ended (goodbye).".to_string());
                    }
                    // The user's own transcribed speech, when the VM
                    // reports it as a conversation item: show it live.
                    if let Some(text) = item_transcript(&event) {
                        user_turn_text = text;
                        let _ = events.send(LiveEvent::UserMessage(user_turn_text.clone()));
                    }
                }
                "conversation.item.input_audio_transcription.completed" => {
                    if let Some(text) = event.get("transcript").and_then(Value::as_str) {
                        if !text.is_empty() {
                            let _ = events.send(LiveEvent::UserMessage(text.to_string()));
                        }
                    }
                }
                "hatch.voice.turn_started" | "hatch.voice.turn_settled" => {
                    last_activity = Instant::now();
                }
                "response.created" => {
                    let id = proto::response_id_of(&event);
                    fence.response_started(id);
                    transcript_current.clear();
                    let _ = events.send(LiveEvent::AssistantStart);
                }
                "response.output_audio_transcript.delta" => {
                    let id = proto::response_id_of(&event);
                    if fence.accepts(id.as_deref()) {
                        if let Some(delta) = event.get("delta").and_then(Value::as_str) {
                            transcript_current.push_str(delta);
                            let _ = events.send(LiveEvent::AssistantAppend(
                                transcript_current.clone(),
                            ));
                        }
                    }
                }
                "response.output_audio_transcript.done" => {
                    let id = proto::response_id_of(&event);
                    if fence.accepts(id.as_deref()) {
                        if let Some(text) = event.get("transcript").and_then(Value::as_str) {
                            transcript_current = text.to_string();
                            let _ = events.send(LiveEvent::AssistantDone(text.to_string()));
                        }
                    }
                }
                "response.done" | "response.completed" => {
                    last_activity = Instant::now();
                }
                _ => {}
            }
            // Reply audio can ride any of the audio event kinds.
            match proto::audio_from_event(&event) {
                Ok(Some(pcm)) => {
                    let id = proto::response_id_of(&event);
                    if fence.accepts(id.as_deref()) && pcm.iter().any(|b| *b != 0) {
                        let samples = proto::pcm_to_samples(&pcm);
                        player.push(&samples);
                        let seconds =
                            samples.len() as f64 / proto::SAMPLE_RATE as f64;
                        playing_until = Some(
                            Instant::now()
                                + Duration::from_secs_f64(seconds)
                                + Duration::from_millis(200),
                        );
                        last_activity = Instant::now();
                    }
                }
                Ok(None) => {}
                Err(e) => return Err(e),
            }
        }
    }
}

fn item_transcript(event: &Value) -> Option<String> {
    let item = event.get("item")?;
    if item.get("type").and_then(Value::as_str) != Some("message") {
        return None;
    }
    if item.get("role").and_then(Value::as_str) != Some("user") {
        return None;
    }
    let content = item.get("content")?.as_array()?;
    let texts: Vec<&str> = content
        .iter()
        .filter(|part| {
            matches!(
                part.get("type").and_then(Value::as_str),
                Some("input_audio") | Some("text")
            )
        })
        .filter_map(|part| part.get("transcript").or_else(|| part.get("text")))
        .filter_map(Value::as_str)
        .collect();
    if texts.is_empty() {
        None
    } else {
        Some(texts.join(" "))
    }
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
