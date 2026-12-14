//! Realtime voice call protocol: the pure half of `voice_call.py`.
//!
//! A call runs on a second, voice-only Noise connection (no control
//! stream, no `link.register`): `POST /voice/realtime?call_id=<id>` as a
//! duplex NDJSON stream. PCM16LE mono 24 kHz goes up in
//! `input_audio_buffer.append` events, framed at 960 samples (40 ms);
//! reply audio comes back base64 in audio delta events; the server does
//! endpointing (no manual commit). Every exit path ends with
//! `POST /voice/end-call`. The call is experimental in the SDK and is
//! flagged as such in the app's UI text.

use std::collections::HashSet;

use serde_json::{json, Value};

use crate::live::{base64_decode, base64_encode};

pub const SAMPLE_RATE: u32 = 24_000;
pub const FRAME_SAMPLES: usize = 960;
pub const FRAME_BYTES: usize = FRAME_SAMPLES * 2;
pub const REALTIME_PATH: &str = "/voice/realtime";
pub const DEFAULT_IDLE_TIMEOUT_S: u64 = 45;
pub const DEFAULT_OVERALL_TIMEOUT_S: u64 = 300;
pub const MAX_AUDIO_BYTES: usize = SAMPLE_RATE as usize * 2 * 4;

/// The say-goodbye capability offer, sent right after admission
/// (`voice_call.END_CALL_STOP_OFFER`): a VM that supports it ends the
/// call with a `session_control` stop when the user says goodbye; a VM
/// that does not know the key ignores it.
pub fn end_call_stop_offer() -> Value {
    json!({"type": "hatch.voice.capability.offer", "end_call_stop": 1})
}

/// The call admission record (`voice_call._start`). No device class is
/// set, deliberately (the reference drops the wearable class here).
/// `thread_id` targets a conversation when set; `screen` is only ever
/// false-or-absent.
pub fn call_start_event(call_id: &str, device_id: &str, thread_id: Option<&str>) -> Value {
    let mut start = json!({
        "type": "hatch.voice.call.start",
        "call_id": call_id,
        "device_id": device_id,
        "call_media_type": "audio",
        "proactive_greeting_enabled": false,
        "screen": false,
    });
    if let Some(thread_id) = thread_id.filter(|t| !t.is_empty()) {
        start["thread_id"] = json!(thread_id);
    }
    start
}

/// One uplink audio event for a frame of PCM16LE (at most
/// [`FRAME_SAMPLES`] samples).
pub fn append_event(pcm: &[u8], send_timestamp_ms: i64) -> Value {
    json!({
        "type": "input_audio_buffer.append",
        "audio": base64_encode(pcm),
        "send_timestamp_ms": send_timestamp_ms,
    })
}

/// A `response.cancel` for the interrupted response (barge-in,
/// best-effort in the reference).
pub fn response_cancel_event(response_id: &str) -> Value {
    json!({"type": "response.cancel", "response_id": response_id})
}

/// The `POST /voice/end-call` body (`voice_call._cleanup`): our own
/// call id and the call's start/end instants, plus `thread_id` once the
/// call has one.
pub fn end_call_body(
    call_id: &str,
    started_at_iso: &str,
    ended_at_iso: &str,
    thread_id: Option<&str>,
) -> Value {
    let mut body = json!({
        "call_id": call_id,
        "call_started_at": started_at_iso,
        "call_ended_at": ended_at_iso,
    });
    if let Some(thread_id) = thread_id.filter(|t| !t.is_empty()) {
        body["thread_id"] = json!(thread_id);
    }
    body
}

/// Whether an end-call reply acknowledges the hang-up
/// (`response.result.ok == true` inside an ok reply).
pub fn end_call_acknowledged(reply: &crate::live::HttpReply) -> bool {
    if !reply.ok() {
        return false;
    }
    let Some(decoded) = reply.json() else {
        return false;
    };
    let response = decoded.get("response").unwrap_or(&decoded);
    response.get("ok") == Some(&Value::Bool(true))
        && response
            .get("result")
            .and_then(|r| r.get("ok"))
            == Some(&Value::Bool(true))
}

/// Extracts reply PCM from an inbound event (`audio_from_event`):
/// `continuous_audio_video.delta` carries `audio_delta.audio_frames`;
/// `response.output_audio.delta` / `response.audio.delta` carry
/// `delta`. Validates the declared format (PCM, 24 kHz, mono).
pub fn audio_from_event(event: &Value) -> Result<Option<Vec<u8>>, String> {
    let kind = event.get("type").and_then(Value::as_str).unwrap_or("");
    let encoded = match kind {
        "continuous_audio_video.delta" => {
            let Some(audio) = event.get("audio_delta") else {
                return Ok(None);
            };
            if !audio.is_object() {
                return Err("invalid audio delta".to_string());
            }
            if let Some(format) = audio.get("format") {
                let format_type = format.get("type").and_then(Value::as_str).unwrap_or("");
                if !format.is_object()
                    || !["", "audio/pcm"].contains(&format_type)
                    || format.get("rate").and_then(Value::as_u64) != Some(SAMPLE_RATE as u64)
                {
                    return Err("unsupported audio format; expected PCM16LE mono 24 kHz".to_string());
                }
            }
            if audio.get("num_channels").and_then(Value::as_u64).unwrap_or(1) != 1 {
                return Err("voice audio must be mono".to_string());
            }
            audio.get("audio_frames").and_then(Value::as_str)
        }
        "response.output_audio.delta" | "response.audio.delta" => {
            event.get("delta").and_then(Value::as_str)
        }
        _ => return Ok(None),
    };
    let Some(encoded) = encoded else {
        return Ok(None);
    };
    if encoded.len() > ((MAX_AUDIO_BYTES + 2) / 3) * 4 {
        return Err("invalid or oversized audio delta".to_string());
    }
    let pcm = base64_decode(encoded).ok_or("invalid audio base64")?;
    if pcm.len() % 2 != 0 || pcm.len() > MAX_AUDIO_BYTES {
        return Err("invalid PCM16 audio length".to_string());
    }
    Ok(Some(pcm))
}

/// The response id an event belongs to: `response.id` on response
/// events, else an explicit `response_id`.
pub fn response_id_of(event: &Value) -> Option<String> {
    if let Some(id) = event
        .get("response")
        .and_then(|r| r.get("id"))
        .and_then(Value::as_str)
    {
        if !id.is_empty() {
            return Some(id.to_string());
        }
    }
    event
        .get("response_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
}

/// True when the event is the say-goodbye `session_control` stop item
/// (`conversation.item.added` with a session_control item named stop).
pub fn is_session_stop(event: &Value) -> bool {
    if event.get("type").and_then(Value::as_str) != Some("conversation.item.added") {
        return false;
    }
    let Some(item) = event.get("item") else {
        return false;
    };
    item.get("type").and_then(Value::as_str) == Some("session_control")
        && item
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|name| name.trim().eq_ignore_ascii_case("stop"))
        && item
            .get("call_id")
            .and_then(Value::as_str)
            .is_some_and(|id| !id.is_empty() && id.len() <= 128)
}

/// Validates a `hatch.voice.session` readiness event against our call
/// (`voice_call._confirm`); returns the (session_id, thread_id) it
/// establishes.
pub fn confirm_session(
    event: &Value,
    call_id: &str,
    expected_thread: Option<&str>,
) -> Result<(String, Option<String>), String> {
    if event.get("call_id").and_then(Value::as_str) != Some(call_id) {
        return Err("duplicate or mismatched voice call identity".to_string());
    }
    let session_id = event
        .get("session_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or("voice readiness is missing session identity")?;
    let thread_id = event.get("thread_id").and_then(Value::as_str);
    if let Some(expected) = expected_thread.filter(|t| !t.is_empty()) {
        if thread_id != Some(expected) {
            return Err("voice thread identity mismatch".to_string());
        }
    }
    if let Some(thread) = thread_id {
        if thread.trim().is_empty() {
            return Err("invalid voice thread identity".to_string());
        }
    }
    Ok((session_id.to_string(), thread_id.map(str::to_string)))
}

/// Splits a PCM16LE sample stream into 40 ms frames (960 samples),
/// holding any partial frame until more samples arrive.
#[derive(Default)]
pub struct PcmFramer {
    pending: Vec<i16>,
}

impl PcmFramer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pushes samples; returns the complete frames now available, each
    /// exactly [`FRAME_BYTES`] bytes of PCM16LE.
    pub fn push(&mut self, samples: &[i16]) -> Vec<Vec<u8>> {
        self.pending.extend_from_slice(samples);
        let mut frames = Vec::new();
        while self.pending.len() >= FRAME_SAMPLES {
            let frame: Vec<i16> = self.pending.drain(..FRAME_SAMPLES).collect();
            frames.push(samples_to_pcm(&frame));
        }
        frames
    }

    pub fn pending_samples(&self) -> usize {
        self.pending.len()
    }
}

pub fn samples_to_pcm(samples: &[i16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(samples.len() * 2);
    for sample in samples {
        out.extend_from_slice(&sample.to_le_bytes());
    }
    out
}

pub fn pcm_to_samples(pcm: &[u8]) -> Vec<i16> {
    pcm.chunks_exact(2)
        .map(|pair| i16::from_le_bytes([pair[0], pair[1]]))
        .collect()
}

/// Root-mean-square level of a PCM frame (`pcm_rms`), for activity
/// detection: quiet frames never count as call activity.
pub fn pcm_rms(pcm: &[u8]) -> f64 {
    let samples = pcm_to_samples(pcm);
    if samples.is_empty() {
        return 0.0;
    }
    let sum: f64 = samples.iter().map(|s| (*s as f64) * (*s as f64)).sum();
    (sum / samples.len() as f64).sqrt()
}

/// Barge-in fencing (`voice_gate.py` in spirit, per the task spec): on
/// speech-start, the currently playing response is fenced; its
/// remaining audio and words are dropped, and only replies to the
/// latest input play.
#[derive(Default)]
pub struct BargeInFence {
    fenced: HashSet<String>,
    current: Option<String>,
    /// Set when a fence is active and no new response has started yet:
    /// unidentified audio is dropped until the next `response.created`.
    fencing_unidentified: bool,
}

impl BargeInFence {
    pub fn new() -> Self {
        Self::default()
    }

    /// A new response started; it becomes the playing response.
    pub fn response_started(&mut self, response_id: Option<String>) {
        self.current = response_id;
        self.fencing_unidentified = false;
    }

    /// The user started speaking over playback: fence the playing
    /// response. Returns the fenced response id, if any, so the caller
    /// can flush playback and send `response.cancel` for it.
    pub fn speech_started(&mut self) -> Option<String> {
        self.fencing_unidentified = true;
        let current = self.current.take()?;
        self.fenced.insert(current.clone());
        Some(current)
    }

    /// Whether audio/words for `response_id` may play. A `None` id is
    /// the latest response's, unless a fence is waiting for the next
    /// response to identify itself.
    pub fn accepts(&self, response_id: Option<&str>) -> bool {
        match response_id {
            Some(id) => !self.fenced.contains(id),
            None => !self.fencing_unidentified,
        }
    }

    pub fn is_fenced(&self, response_id: &str) -> bool {
        self.fenced.contains(response_id)
    }
}
