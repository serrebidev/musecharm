//! Gadget link protocol: the control stream's length-prefixed JSON and
//! the `link.register` / `link.invoke` / `link.result` messages, ported
//! from the SDK's `linux/src/musegadget/link_client.py`.
//!
//! Both directions of the long-lived `POST /api/gadget/control` stream
//! carry JSON messages, each prefixed with its length as a little-endian
//! u32. Chat goes separately as `POST /chat/stream` on the same session.
//!
//! Scope rule (deliberate, do not widen): MuseCharm registers only
//! `device.health`, `device.guide` and `charm.notify`. The SDK's
//! `system.run`, `file.read` and `file.write` commands are refused at
//! register-build time by [`DeviceDescription::register_message`] and
//! again at invoke time by `client::dispatch_invoke`.

use serde_json::{json, Map, Value};

pub const NOISE_PATH: &str = "/v1/noise";
pub const CONTROL_PATH: &str = "/api/gadget/control";
pub const CHAT_PATH: &str = "/chat/stream";
pub const GADGET_ME_PATH: &str = "/api/gadget/me";
pub const APP_ID: &str = "musegadget";

/// Documented VM limit: 256 KiB per device control message, including the
/// u32 length prefix in our budget, as the reference does.
pub const MAX_CONTROL_MESSAGE_BYTES: usize = 256 * 1024;
/// Inbound cap from the reference decoder.
pub const MAX_INBOUND_MESSAGE: usize = 4 * 1024 * 1024;

/// The only link commands MuseCharm will ever register.
pub const ALLOWED_COMMANDS: [&str; 3] = ["device.health", "device.guide", "charm.notify"];

/// The usage guide registered under `device.guide` and returned as its
/// payload, following the SDK's `device_guide.py` (Markdown, at most
/// 4096 bytes). It teaches Muse when to use `charm.notify` and
/// `device.health`, per docs/features.md.
pub const GUIDE: &str = "\
# MuseCharm (Windows)

MuseCharm is a Windows desktop gadget for this Muse: a chat window with a \
transcript, push-to-talk voice notes, and an experimental realtime voice call. \
The user is a screen-reader user; everything Muse says also exists as text \
in the transcript.

## Controls

- Type in the message box, or hold the push-to-talk hotkey for a voice note.
- Settings holds the chat target (main chat or a named side chat), the \
speak-replies toggle, and the half/full duplex choice.

## Commands Muse may invoke here

- `device.health`: this PC's status (uptime, memory, disk, version).
- `device.guide`: this guide.
- `charm.notify` (one required text parameter, `text`): show a short \
message to the user in the transcript and notification area, spoken aloud \
if speak-replies is on. Use it for reminders and messages the user should \
see on this device. It never steals focus.

## Limits

MuseCharm registers no system.run and no file commands, ever. It cannot \
run programs or read or write files on this PC.";

/// The `device.guide` result payload, as in the SDK's
/// `device_guide.payload()`.
pub fn guide_payload() -> Value {
    json!({"format": "markdown", "guide": GUIDE})
}

/// The `charm.notify` spec in the SDK's commands_v2 shape: one required
/// text parameter and nothing else.
pub fn notify_spec() -> Value {
    json!({
        "description": "Show a short message to the user on this device (transcript and notification area; spoken if speak-replies is on). Never steals focus.",
        "required": {"text": {"type": "string", "description": "The message to show the user."}},
        "optional": {}
    })
}

pub fn allowed_command_names() -> Vec<&'static str> {
    // device.guide is only registered when a guide text is set; health
    // and notify are the standing registrations.
    vec!["device.health", "charm.notify"]
}

/// Encode one control message: compact JSON with an LE-u32 length prefix.
pub fn encode_message(message: &Value) -> Vec<u8> {
    let data = serde_json::to_vec(message).expect("serde_json::Value always serializes");
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&data);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    MessageTooLarge(usize),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MessageTooLarge(n) => write!(f, "inbound message too large: {n}"),
        }
    }
}
impl std::error::Error for DecodeError {}

/// Splits the control stream into JSON messages. A message may span body
/// chunks, so bytes are buffered until complete. Malformed or non-object
/// messages are dropped, as in the reference.
#[derive(Default)]
pub struct MessageDecoder {
    buf: Vec<u8>,
    /// Count of malformed messages dropped so far (the reference logs them).
    pub dropped_malformed: usize,
}

impl MessageDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Value>, DecodeError> {
        self.buf.extend_from_slice(data);
        let mut messages = Vec::new();
        loop {
            if self.buf.len() < 4 {
                break;
            }
            let length = u32::from_le_bytes(self.buf[..4].try_into().unwrap()) as usize;
            if length > MAX_INBOUND_MESSAGE {
                return Err(DecodeError::MessageTooLarge(length));
            }
            if self.buf.len() < 4 + length {
                break;
            }
            let raw: Vec<u8> = self.buf.drain(..4 + length).skip(4).collect();
            if raw.is_empty() {
                continue; // keepalive
            }
            match serde_json::from_slice::<Value>(&raw) {
                Ok(value) if value.is_object() => messages.push(value),
                _ => self.dropped_malformed += 1,
            }
        }
        Ok(messages)
    }
}

/// What the device tells the VM in `link.register`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceDescription {
    pub node_id: String,
    pub display_name: String,
    pub version: String,
    /// Command specs keyed by command name, in the SDK's commands_v2 shape.
    /// Only [`ALLOWED_COMMANDS`] keys are accepted.
    pub commands: Map<String, Value>,
    pub model_id: String,
    pub model_name: String,
    pub guide: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterError {
    ForbiddenCommand(String),
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForbiddenCommand(name) => {
                write!(f, "refusing to register command outside the charm's scope: {name}")
            }
        }
    }
}
impl std::error::Error for RegisterError {}

impl DeviceDescription {
    /// A description with the standing commands: `device.health` and
    /// `charm.notify`, plus the MuseCharm guide (so `device.guide` is
    /// registered too). Platform in the register params is "windows".
    pub fn new(node_id: impl Into<String>, display_name: impl Into<String>, version: impl Into<String>) -> Self {
        let mut commands = Map::new();
        commands.insert(
            "device.health".to_string(),
            json!({
                "description": "Device status: uptime, load, memory, disk, temperature, software version.",
                "required": {},
                "optional": {}
            }),
        );
        commands.insert("charm.notify".to_string(), notify_spec());
        Self {
            node_id: node_id.into(),
            display_name: display_name.into(),
            version: version.into(),
            commands,
            model_id: "muse-charm-windows".to_string(),
            model_name: "Windows gadget".to_string(),
            guide: Some(GUIDE.to_string()),
        }
    }

    pub fn register_params(&self) -> Result<Value, RegisterError> {
        for name in self.commands.keys() {
            if !ALLOWED_COMMANDS.contains(&name.as_str()) {
                return Err(RegisterError::ForbiddenCommand(name.clone()));
            }
        }
        let mut commands = self.commands.clone();
        if self.guide.is_some() && !commands.contains_key("device.guide") {
            commands.insert(
                "device.guide".to_string(),
                json!({"description": "Device guide text.", "required": {}, "optional": {}}),
            );
        }
        Ok(json!({
            "node_id": self.node_id,
            "display_name": self.display_name,
            "platform": "windows",
            "version": self.version,
            "device_family": "gadget",
            "model_id": self.model_id,
            "metadata": {"model_name": self.model_name},
            "is_wakeup_supported": false,
            "commands_v2": commands,
        }))
    }

    pub fn register_message(&self, request_id: &str) -> Result<Value, RegisterError> {
        Ok(json!({
            "type": "req",
            "id": request_id,
            "method": "link.register",
            "params": self.register_params()?,
        }))
    }
}

/// A `link.invoke` from the VM.
#[derive(Debug, Clone, PartialEq)]
pub struct Invoke {
    pub id: String,
    pub command: String,
    pub params: Map<String, Value>,
    pub timeout_ms: Option<u64>,
}

impl Invoke {
    pub fn parse(message: &Value) -> Option<Self> {
        if message.get("method")?.as_str()? != "link.invoke" {
            return None;
        }
        let id = message.get("id")?.as_str()?.to_string();
        let command = message.get("command").and_then(Value::as_str).unwrap_or("").to_string();
        let params = message
            .get("params")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let timeout_ms = message.get("timeout_ms").and_then(Value::as_u64);
        Some(Self { id, command, params, timeout_ms })
    }

    /// The `link.result` message answering this invoke.
    pub fn result_message(&self, result: &Value) -> Value {
        let mut message = json!({"method": "link.result", "id": self.id});
        if let (Some(target), Some(source)) = (message.as_object_mut(), result.as_object()) {
            for (key, value) in source {
                target.insert(key.clone(), value.clone());
            }
        }
        message
    }
}

/// Non-invoke control-stream outcomes the session loop surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlEvent {
    /// The VM accepted (or rejected) our registration; carries the raw reply.
    RegisterReply(Value),
    /// The Muse removed this device (`link.unpaired` / `node.unpaired`).
    Unpaired,
    /// An event message we do not act on, kept for logging.
    Other(Value),
}

pub fn classify(message: &Value, register_id: &str) -> Option<ControlEvent> {
    if message.get("id").and_then(Value::as_str) == Some(register_id) && message.get("method").is_none() {
        return Some(ControlEvent::RegisterReply(message.clone()));
    }
    match message.get("event").and_then(Value::as_str) {
        Some("link.unpaired") | Some("node.unpaired") => return Some(ControlEvent::Unpaired),
        _ => {}
    }
    if message.get("method").and_then(Value::as_str) == Some("link.invoke") {
        return None; // handled as Invoke
    }
    Some(ControlEvent::Other(message.clone()))
}
