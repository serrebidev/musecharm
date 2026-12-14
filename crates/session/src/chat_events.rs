//! Chat subscription events: the typed view of the NDJSON events from
//! `POST /chat/subscribe`, following `muse_turn.py`'s event model.
//!
//! Wire shape: `{"type": "event", "event": <name>, "payload": {...}}`.
//! Message events are `delta.message_start`, `delta.text_append`,
//! `delta.message_done`, `message.assistant` and `message.user`; status
//! events are `agent.status` / `task.status` carrying `activity_code` /
//! `activity_text`. Text is the primary surface (docs/features.md): the
//! app renders these into the transcript and status line.

use serde_json::Value;

/// One parsed chat event.
#[derive(Debug, Clone, PartialEq)]
pub enum ChatEvent {
    /// `delta.message_start`: a reply message began streaming.
    MessageStart { message_id: String },
    /// `delta.text_append`: more streamed reply text.
    TextAppend { message_id: String, text: String },
    /// `delta.message_done`: the reply's final text (replaces streamed).
    MessageDone { message_id: String, text: String },
    /// `message.assistant`: a complete assistant message.
    AssistantMessage { message_id: String, text: String },
    /// `message.user`: a user message seen on the chat (from this
    /// device, the phone, or the web app).
    UserMessage { message_id: String, text: String },
    /// `agent.status` / `task.status`: what Muse is doing right now.
    Activity { code: Option<String>, text: Option<String> },
    /// Anything else: kept whole for logging/future use.
    Other(Value),
}

fn payload_of(event: &Value) -> &Value {
    event.get("payload").unwrap_or(&Value::Null)
}

fn message_id_of(event: &Value) -> String {
    let payload = payload_of(event);
    for candidate in [
        payload.get("message_id"),
        payload.get("id"),
        event.get("message_id"),
    ] {
        if let Some(id) = candidate.and_then(Value::as_str) {
            if !id.is_empty() {
                return id.to_string();
            }
        }
    }
    String::new()
}

/// The best complete text of a message payload: `display_text`, else a
/// string `transcript`, else the structured transcript's assistant
/// text, else a plain `content` string (`muse_turn._update_reply`).
fn completed_text(payload: &Value) -> String {
    if let Some(text) = payload.get("display_text").and_then(Value::as_str) {
        return text.to_string();
    }
    match payload.get("transcript") {
        Some(Value::String(text)) => return text.clone(),
        Some(transcript @ Value::Object(_)) => {
            let from_transcript = transcript_text(transcript);
            if !from_transcript.is_empty() {
                return from_transcript;
            }
        }
        _ => {}
    }
    payload
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// Reads assistant text out of a structured transcript object
/// (`muse_turn.transcript_text`): the last assistant message's text
/// items, joined with newlines.
pub fn transcript_text(transcript: &Value) -> String {
    let Some(messages) = transcript.get("messages").and_then(Value::as_array) else {
        return String::new();
    };
    let assistants: Vec<&Value> = messages
        .iter()
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("assistant"))
        .collect();
    let Some(last) = assistants.last() else {
        return String::new();
    };
    let Some(content) = last.get("content").and_then(Value::as_array) else {
        return String::new();
    };
    content
        .iter()
        .filter(|item| item.get("type").and_then(Value::as_str) == Some("text"))
        .filter_map(|item| item.get("text").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A user message's text: the same completed-text rules, plus plain
/// text items in a `content` array.
fn user_text(payload: &Value) -> String {
    let text = completed_text(payload);
    if !text.is_empty() {
        return text;
    }
    if let Some(content) = payload.get("content").and_then(Value::as_array) {
        let texts: Vec<&str> = content
            .iter()
            .filter(|item| item.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|item| item.get("text").and_then(Value::as_str))
            .collect();
        if !texts.is_empty() {
            return texts.join("\n");
        }
    }
    payload.get("text").and_then(Value::as_str).unwrap_or("").to_string()
}

/// Parses one subscription event (already filtered to `type=="event"`
/// by [`crate::live::parse_chat_event_line`]).
pub fn parse_chat_event(event: &Value) -> ChatEvent {
    let name = event.get("event").and_then(Value::as_str).unwrap_or("");
    let payload = payload_of(event);
    match name {
        "delta.message_start" => ChatEvent::MessageStart { message_id: message_id_of(event) },
        "delta.text_append" => ChatEvent::TextAppend {
            message_id: message_id_of(event),
            text: payload.get("text").and_then(Value::as_str).unwrap_or("").to_string(),
        },
        "delta.message_done" => ChatEvent::MessageDone {
            message_id: message_id_of(event),
            text: completed_text(payload),
        },
        "message.assistant" => ChatEvent::AssistantMessage {
            message_id: message_id_of(event),
            text: completed_text(payload),
        },
        "message.user" => ChatEvent::UserMessage {
            message_id: message_id_of(event),
            text: user_text(payload),
        },
        "agent.status" | "task.status" => ChatEvent::Activity {
            code: payload.get("activity_code").and_then(Value::as_str).map(str::to_string),
            text: payload.get("activity_text").and_then(Value::as_str).map(str::to_string),
        },
        _ => ChatEvent::Other(event.clone()),
    }
}

/// Accumulates streamed reply text per message, following
/// `muse_turn._update_reply`: appends accumulate until the message is
/// done, when the final text replaces the streamed text in place.
#[derive(Debug, Default)]
pub struct ReplyAccumulator {
    messages: Vec<(String, String, bool)>, // (id, text, done)
}

impl ReplyAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Applies one event; returns the (id, current text, done) of the
    /// message it touched, when it touched one.
    pub fn apply(&mut self, event: &ChatEvent) -> Option<(String, String, bool)> {
        let (id, append, final_text) = match event {
            ChatEvent::MessageStart { message_id } => {
                self.entry(message_id);
                return Some((message_id.clone(), String::new(), false));
            }
            ChatEvent::TextAppend { message_id, text } => (message_id, Some(text.as_str()), None),
            ChatEvent::MessageDone { message_id, text } => (message_id, None, Some(text.as_str())),
            ChatEvent::AssistantMessage { message_id, text } => (message_id, None, Some(text.as_str())),
            _ => return None,
        };
        let entry = self.entry(id);
        if let Some(delta) = append {
            if !entry.2 {
                entry.1.push_str(delta);
            }
        }
        if let Some(final_text) = final_text {
            if !final_text.is_empty() {
                entry.1 = final_text.to_string();
            }
            entry.2 = true;
        }
        Some((entry.0.clone(), entry.1.clone(), entry.2))
    }

    fn entry(&mut self, id: &str) -> &mut (String, String, bool) {
        if !self.messages.iter().any(|(existing, _, _)| existing == id) {
            self.messages.push((id.to_string(), String::new(), false));
        }
        self.messages.iter_mut().find(|(existing, _, _)| existing == id).unwrap()
    }

    pub fn text_of(&self, id: &str) -> Option<&str> {
        self.messages
            .iter()
            .find(|(existing, _, _)| existing == id)
            .map(|(_, text, _)| text.as_str())
    }
}
