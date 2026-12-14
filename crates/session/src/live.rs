//! The live session: a synchronous, multiplexed client over one Noise
//! connection, ported from the SDK's `link_client.py` (`LinkSession`)
//! and `muse_api.py` (VM lookup and token rotation).
//!
//! One [`LiveSession`] owns the WebSocket-shaped [`MessageTransport`]
//! and the [`NoiseTransport`]. Everything is pump-driven: any operation
//! that waits (a buffered request, a stream read) pumps inbound frames
//! and routes them, control-stream messages to the caller's
//! [`CommandHandler`], other streams to their pending state. There is no
//! async runtime and no background thread inside the session; the app
//! gives the session its own thread.
//!
//! Scope lock, as everywhere in this crate: the control loop dispatches
//! only registered commands (see [`crate::client::dispatch_invoke`]);
//! `system.run` and `file.*` are refused at register and invoke time.

use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::cell::RefCell;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::client::{dispatch_invoke, run_handshake, CommandHandler, MessageTransport, Outcome, Poll};
use crate::envelope::{Header, ServiceType};
use crate::link::{
    DeviceDescription, Invoke, MessageDecoder, CONTROL_PATH, GADGET_ME_PATH,
    MAX_CONTROL_MESSAGE_BYTES,
};
use crate::transport::{DecryptedFrame, NoiseTransport};

pub const API_BASE: &str = "https://api.muse.ai";
pub const FETCH_PATH: &str = "/fetch_vms";
pub const REFRESH_PATH: &str = "/device_token/refresh";
pub const NOISE_HOST: &str = "hatch.metaaivm.com";
pub const CHAT_SUBSCRIBE_PATH: &str = "/chat/subscribe";
pub const CHAT_HISTORY_PATH: &str = "/chat/history";
pub const TTS_PATH: &str = "/api/voice/tts-stream";
pub const TTS_FALLBACK_PATH: &str = "/voice/tts-stream";
pub const END_CALL_PATH: &str = "/voice/end-call";

pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub const MAX_STREAM_BUFFER_BYTES: usize = 1024 * 1024;
pub const MAX_TTS_BUFFER_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_VOICE_BYTES: usize = 2 * 1024 * 1024;
const POLL_STEP: Duration = Duration::from_millis(50);

pub type BoxErr = Box<dyn std::error::Error + Send + Sync>;
pub type LResult<T> = Result<T, BoxErr>;

fn err(message: impl Into<String>) -> BoxErr {
    Box::new(crate::noise_xx::NoiseError(message.into()))
}

/// One leased VM from `fetch_vms` (`muse_api.fetch_vms_with_status`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmInfo {
    pub vm_url: String,
    pub vm_auth_token: String,
    pub vm_name: String,
    pub vm_id: String,
    pub is_default: bool,
}

/// The VM id a session names for this entry: its `vm_id`, else the first
/// host label of its `vm_url` (`muse_api.vm_session_id`).
pub fn vm_session_id(vm: &VmInfo) -> String {
    if !vm.vm_id.is_empty() {
        return vm.vm_id.clone();
    }
    let Some((_, rest)) = vm.vm_url.split_once("://") else {
        return String::new();
    };
    let host = rest.split('/').next().unwrap_or("");
    let Some((label, tail)) = host.split_once('.') else {
        return String::new();
    };
    if tail.is_empty()
        || !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return String::new();
    }
    label.to_string()
}

/// Parses a `fetch_vms` response body into the usable VM list. Entries
/// without a URL or a per-VM bearer are dropped, as in the reference.
pub fn parse_fetch_vms(data: &Value) -> Vec<VmInfo> {
    if data.get("error_title").is_some() || data.get("backend_error_code").is_some() {
        return Vec::new();
    }
    let Some(list) = data.get("vm_list").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut vms = Vec::new();
    for entry in list {
        let vm_url = entry
            .get("vm_ws_url")
            .or_else(|| entry.get("vm_url"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let vm_token = entry.get("vm_auth_token").and_then(Value::as_str).unwrap_or("");
        if vm_url.is_empty() || vm_token.is_empty() {
            continue;
        }
        vms.push(VmInfo {
            vm_url: vm_url.to_string(),
            vm_auth_token: vm_token.to_string(),
            vm_name: entry.get("vm_name").and_then(Value::as_str).unwrap_or("").to_string(),
            vm_id: entry.get("vm_id").and_then(Value::as_str).unwrap_or("").to_string(),
            is_default: entry.get("default").and_then(Value::as_bool).unwrap_or(false),
        });
    }
    vms
}

/// The VM to connect to (`service.select_vm`): the preferred id when it
/// is still listed, else the account default, else the first.
pub fn select_vm<'a>(vms: &'a [VmInfo], preferred_vm_id: Option<&str>) -> Option<&'a VmInfo> {
    if let Some(preferred) = preferred_vm_id.filter(|p| !p.is_empty()) {
        if let Some(vm) = vms.iter().find(|vm| vm_session_id(vm) == preferred) {
            return Some(vm);
        }
    }
    vms.iter().find(|vm| vm.is_default).or_else(|| vms.first())
}

/// `wss://<host>/v1/noise?vm_id=<id>` (`link_client.noise_url`), with an
/// optional numeric `app_id` (the realtime voice connection's identity).
pub fn noise_url(noise_host: &str, vm_id: &str, app_id: Option<&str>) -> String {
    let mut url = format!(
        "wss://{noise_host}{}?vm_id={}",
        crate::link::NOISE_PATH,
        percent_encode(vm_id)
    );
    if let Some(app_id) = app_id {
        url += &format!("&app_id={}", percent_encode(app_id));
    }
    url
}

/// The noise host for a `fetch_vms` entry: the host of its `vm_url`.
/// Falls back to the SDK's default noise host.
pub fn noise_host_of(vm: &VmInfo) -> String {
    let rest = vm.vm_url.split("://").nth(1).unwrap_or("");
    let host = rest.split(['/', '?']).next().unwrap_or("");
    if host.is_empty() {
        NOISE_HOST.to_string()
    } else {
        host.to_string()
    }
}

fn percent_encode(text: &str) -> String {
    // The reference quotes with safe="-_.!~*'()".
    let mut out = String::new();
    for byte in text.bytes() {
        let c = byte as char;
        if c.is_ascii_alphanumeric() || "-_.!~*'()".contains(c) {
            out.push(c);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The token-refresh request body (`muse_api._post_refresh`).
pub fn refresh_body(device_id: &str, sdk_token: Option<&str>) -> Value {
    let mut body = json!({"device_id": device_id});
    if let Some(token) = sdk_token {
        body["sdk_token"] = json!(token);
    }
    body
}

/// The Authorization header for a refresh: `Bearer hatch_refresh:<raw>`,
/// the raw part after the last ':' of the stored refresh token (the
/// reference strips an existing prefix the same way). The access token
/// is never presented for refresh.
pub fn refresh_auth_header(refresh_token: &str) -> String {
    let raw = refresh_token.rsplit(':').next().unwrap_or(refresh_token);
    format!("Bearer hatch_refresh:{raw}")
}

/// Parses a refresh response into the rotated pair, unwrapping one
/// `payload` level as the reference does.
pub fn parse_refresh_response(data: &Value) -> Option<(String, String)> {
    let data = data.get("payload").unwrap_or(data);
    let access = data.get("access_token")?.as_str()?;
    let refresh = data.get("refresh_token")?.as_str()?;
    if access.is_empty() || refresh.is_empty() {
        return None;
    }
    Some((access.to_string(), refresh.to_string()))
}

/// Exponential reconnect backoff (`service.Backoff`): base 2 s, ceiling
/// 60 s, with an optional floor (15 s after auth outcomes).
#[derive(Debug, Clone, Default)]
pub struct Backoff {
    pub failures: u32,
    pub floor: Duration,
}

impl Backoff {
    pub fn next_delay(&mut self) -> Duration {
        let scaled = 2.0f64 * 2.0f64.powi(self.failures.min(16) as i32);
        let delay = Duration::from_secs_f64(scaled.min(60.0));
        self.failures += 1;
        delay.max(self.floor)
    }

    pub fn reset(&mut self) {
        self.failures = 0;
        self.floor = Duration::ZERO;
    }
}

/// A buffered HTTP reply carried over the Noise session.
#[derive(Debug, Clone)]
pub struct HttpReply {
    pub status: i32,
    pub body: Vec<u8>,
}

impl HttpReply {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

#[derive(Default)]
struct RequestState {
    status: Option<i32>,
    body: Vec<u8>,
    done: Option<Result<HttpReply, String>>,
}

/// Shared state of one open response stream (subscribe, TTS, voice).
#[derive(Default)]
pub struct StreamState {
    pub status: Option<i32>,
    pub headers: Vec<Header>,
    chunks: VecDeque<Vec<u8>>,
    buffered: usize,
    pub ended: bool,
    error: Option<String>,
    reset_requested: bool,
    max_buffer: usize,
}

impl StreamState {
    fn on_frame(&mut self, frame: DecryptedFrame) -> bool {
        if self.ended || self.error.is_some() {
            return true;
        }
        let (data, ended) = match frame {
            DecryptedFrame::Reset(reset) => {
                self.ended = true;
                self.error = Some(format!("stream reset: {}", reset.reason));
                return true;
            }
            DecryptedFrame::Response(response) => {
                if self.status.is_some() {
                    self.error = Some("duplicate response head".to_string());
                    self.ended = true;
                    return true;
                }
                self.status = Some(response.status);
                self.headers = response.headers;
                (response.body, response.end_body)
            }
            DecryptedFrame::BodyChunk(chunk) => {
                if self.status.is_none() {
                    self.error = Some("response body before head".to_string());
                    self.ended = true;
                    return false;
                }
                (chunk.data, chunk.end_body)
            }
        };
        if !data.is_empty() {
            if self.buffered + data.len() > self.max_buffer {
                self.error = Some("response stream buffer full".to_string());
                self.ended = true;
                return false;
            }
            self.buffered += data.len();
            self.chunks.push_back(data);
        }
        if ended {
            self.ended = true;
        }
        true
    }

    fn take_chunk(&mut self) -> Option<Vec<u8>> {
        let chunk = self.chunks.pop_front()?;
        self.buffered -= chunk.len();
        Some(chunk)
    }
}

/// A handle to one open response stream. Clone it freely; the session
/// routes frames into the shared state as it pumps.
#[derive(Clone)]
pub struct StreamHandle {
    pub stream_id: i64,
    state: Rc<RefCell<StreamState>>,
}

impl StreamHandle {
    pub fn status(&self) -> Option<i32> {
        self.state.borrow().status
    }

    pub fn ended(&self) -> bool {
        self.state.borrow().ended
    }

    pub fn error(&self) -> Option<String> {
        self.state.borrow().error.clone()
    }
}

enum Pending {
    Request(Rc<RefCell<RequestState>>),
    Stream(Rc<RefCell<StreamState>>),
}

/// What one pump produced, besides routing stream frames.
#[derive(Debug, Clone, PartialEq)]
pub enum SessionEvent {
    /// `link.register` was accepted.
    Registered,
    /// Registration was rejected; the session outcome is Forbidden.
    RegisterRejected,
    /// The Muse removed this device.
    Unpaired,
    /// A registered command was invoked and answered.
    InvokeAnswered(String),
    /// Any other control message, kept for logging.
    Other(Value),
}

/// A chat acknowledgement: the reference's `acknowledgement()` unwraps
/// `result` and requires a user message id.
pub fn acknowledgement(reply: &HttpReply) -> LResult<Value> {
    if !reply.ok() {
        return Err(err(format!("Muse rejected the conversation request: HTTP {}", reply.status)));
    }
    let decoded = reply.json().ok_or_else(|| err("Muse did not acknowledge the request"))?;
    let result = decoded.get("result").cloned().unwrap_or(decoded);
    let has_id = ["message_id", "reply_to_message_id"]
        .iter()
        .any(|key| result.get(key).and_then(Value::as_str).is_some_and(|s| !s.is_empty()));
    if !has_id {
        return Err(err("Muse chat acknowledgement omitted the user message ID"));
    }
    Ok(result)
}

fn uuid_v4() -> String {
    let mut bytes = crate::pairing::random_bytes(16);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn http_headers(extra: &[Header]) -> Vec<Header> {
    let mut headers = extra.to_vec();
    headers.push(Header { key: "x-request-id".to_string(), value: uuid_v4() });
    headers.push(Header { key: "x-app-id".to_string(), value: crate::link::APP_ID.to_string() });
    headers
}

/// One live Noise session. See the module docs for the pump model.
pub struct LiveSession<T: MessageTransport> {
    ws: T,
    transport: NoiseTransport,
    device: DeviceDescription,
    register_device: bool,
    control_stream: Option<i64>,
    register_id: String,
    decoder: MessageDecoder,
    pending: HashMap<i64, Pending>,
    events: VecDeque<SessionEvent>,
    pub muse_name: Option<String>,
    pub registered: bool,
    closed: bool,
    outcome: Option<Outcome>,
}

impl<T: MessageTransport> LiveSession<T> {
    /// Handshakes over `ws` and, when `register_device` is set, opens
    /// the control stream and sends `link.register`. The voice
    /// connection passes `register_device = false`: it never opens the
    /// control stream and never registers (features.md).
    pub fn connect(
        ws: T,
        device: DeviceDescription,
        register_device: bool,
    ) -> LResult<Self> {
        let mut ws = ws;
        let (transport, _remote_static) = run_handshake(&mut ws)?;
        let mut session = LiveSession {
            ws,
            transport,
            device,
            register_device,
            control_stream: None,
            register_id: String::new(),
            decoder: MessageDecoder::new(),
            pending: HashMap::new(),
            events: VecDeque::new(),
            muse_name: None,
            registered: false,
            closed: false,
            outcome: None,
        };
        if register_device {
            let opened = session.send_frames(|t| {
                t.start_stream_request("POST", CONTROL_PATH, ServiceType::Gadget, &[])
            })?;
            session.control_stream = Some(opened);
            session.register_id = uuid_v4();
            let message = session
                .device
                .register_message(&session.register_id)
                .map_err(|e| err(e.to_string()))?;
            if crate::link::encode_message(&message).len() > MAX_CONTROL_MESSAGE_BYTES {
                return Err(err("link.register exceeds the VM's control message budget"));
            }
            session.send_control(&message)?;
        }
        Ok(session)
    }

    pub fn device(&self) -> &DeviceDescription {
        &self.device
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// The terminal outcome once known (Unpaired, Forbidden, ...).
    pub fn outcome(&self) -> Option<Outcome> {
        self.outcome
    }

    fn send_frames(
        &mut self,
        encrypt: impl FnOnce(&mut NoiseTransport) -> crate::transport::TResult<crate::transport::EncryptedFrames>,
    ) -> LResult<i64> {
        if self.closed {
            return Err(err("session closed"));
        }
        let encrypted = encrypt(&mut self.transport).map_err(|e| {
            self.closed = true;
            err(e.to_string())
        })?;
        for frame in &encrypted.frames {
            self.ws.send_message(frame).map_err(|e| {
                self.closed = true;
                err(e.to_string())
            })?;
        }
        Ok(encrypted.stream_id)
    }

    fn send_raw_frames(&mut self, frames: Vec<Vec<u8>>) -> LResult<()> {
        if self.closed {
            return Err(err("session closed"));
        }
        for frame in &frames {
            self.ws.send_message(frame).map_err(|e| {
                self.closed = true;
                err(e.to_string())
            })?;
        }
        Ok(())
    }

    /// Sends one control-stream message (`link.result` and friends).
    pub fn send_control(&mut self, message: &Value) -> LResult<()> {
        if !self.register_device {
            return Err(err("no device control stream on this session"));
        }
        let stream_id = self.control_stream.ok_or_else(|| err("no control stream"))?;
        let encoded = crate::link::encode_message(message);
        let frames = self
            .transport
            .encrypt_body_chunk(stream_id, &encoded, ServiceType::Gadget, false)
            .map_err(|e| err(e.to_string()))?;
        self.send_raw_frames(frames)
    }

    /// Waits up to `timeout` for inbound traffic, routes whatever
    /// arrives, and returns the next queued session event, if any.
    /// `Ok(None)` on timeout with nothing to report.
    pub fn pump<H: CommandHandler>(
        &mut self,
        handler: &mut H,
        timeout: Duration,
    ) -> LResult<Option<SessionEvent>> {
        if let Some(event) = self.events.pop_front() {
            return Ok(Some(event));
        }
        self.pump_inner(handler, timeout)?;
        Ok(self.events.pop_front())
    }

    /// Routes one inbound message, if any arrives within `timeout`,
    /// queueing any session events it produces. Internal wait loops
    /// (requests, streams) use this, never [`LiveSession::pump`]: an
    /// event queued by a nested wait (registration, an invoke) belongs
    /// to the outermost caller's next `pump`, and popping it here would
    /// drop it on the floor.
    fn pump_inner<H: CommandHandler>(
        &mut self,
        handler: &mut H,
        timeout: Duration,
    ) -> LResult<()> {
        if self.closed {
            return Ok(());
        }
        match self.ws.poll_message(timeout) {
            Ok(Poll::Timeout) => Ok(()),
            Ok(Poll::Closed) => {
                self.closed = true;
                if self.outcome.is_none() {
                    self.outcome = Some(Outcome::Closed);
                }
                Ok(())
            }
            Ok(Poll::Message(message)) => self.route_message(handler, &message),
            Err(e) => {
                self.closed = true;
                Err(err(e.to_string()))
            }
        }
    }

    fn route_message<H: CommandHandler>(&mut self, handler: &mut H, message: &[u8]) -> LResult<()> {
        let Some((stream_id, frame)) = self
            .transport
            .decrypt_frame(message)
            .map_err(|e| err(e.to_string()))?
        else {
            return Ok(()); // chunked message still incomplete
        };
        if Some(stream_id) == self.control_stream {
            self.route_control(handler, frame)
        } else {
            self.route_stream_frame(stream_id, frame);
            Ok(())
        }
    }

    fn route_stream_frame(&mut self, stream_id: i64, frame: DecryptedFrame) {
        let Some(pending) = self.pending.get(&stream_id) else {
            return;
        };
        match pending {
            Pending::Request(state) => {
                let mut state = state.borrow_mut();
                if state.done.is_some() {
                    return;
                }
                match frame {
                    DecryptedFrame::Reset(reset) => {
                        state.done = Some(Err(format!("stream reset: {}", reset.reason)));
                    }
                    DecryptedFrame::Response(response) => {
                        if state.status.is_some() || !(100..=599).contains(&response.status) {
                            state.done = Some(Err("invalid or duplicate response head".to_string()));
                            return;
                        }
                        state.status = Some(response.status);
                        if state.body.len() + response.body.len() > MAX_RESPONSE_BYTES {
                            state.done = Some(Err("response too large".to_string()));
                            return;
                        }
                        state.body.extend_from_slice(&response.body);
                        if response.end_body {
                            let done = HttpReply {
                                status: response.status,
                                body: std::mem::take(&mut state.body),
                            };
                            state.done = Some(Ok(done));
                        }
                    }
                    DecryptedFrame::BodyChunk(chunk) => {
                        if state.status.is_none() {
                            state.done = Some(Err("response body before head".to_string()));
                            return;
                        }
                        if state.body.len() + chunk.data.len() > MAX_RESPONSE_BYTES {
                            state.done = Some(Err("response too large".to_string()));
                            return;
                        }
                        state.body.extend_from_slice(&chunk.data);
                        if chunk.end_body {
                            let done = HttpReply {
                                status: state.status.unwrap_or(0),
                                body: std::mem::take(&mut state.body),
                            };
                            state.done = Some(Ok(done));
                        }
                    }
                }
            }
            Pending::Stream(state) => {
                let needs_reset = !state.borrow_mut().on_frame(frame);
                if needs_reset {
                    state.borrow_mut().reset_requested = true;
                    let _ = self.reset_stream(stream_id);
                }
            }
        }
    }

    fn route_control<H: CommandHandler>(&mut self, handler: &mut H, frame: DecryptedFrame) -> LResult<()> {
        let (data, ended) = match frame {
            DecryptedFrame::Reset(_) => {
                self.closed = true;
                if self.outcome.is_none() {
                    self.outcome = Some(Outcome::Closed);
                }
                return Ok(());
            }
            DecryptedFrame::Response(response) => {
                if !(200..300).contains(&response.status) {
                    self.closed = true;
                    self.outcome = Some(if response.status == 403 {
                        Outcome::Forbidden
                    } else {
                        Outcome::Closed
                    });
                    return Ok(());
                }
                (response.body, response.end_body)
            }
            DecryptedFrame::BodyChunk(chunk) => (chunk.data, chunk.end_body),
        };
        let messages = self.decoder.feed(&data).map_err(|e| err(e.to_string()))?;
        for message in messages {
            self.handle_control_message(handler, &message)?;
        }
        if ended {
            self.closed = true;
            if self.outcome.is_none() {
                self.outcome = Some(Outcome::Closed);
            }
        }
        Ok(())
    }

    fn handle_control_message<H: CommandHandler>(&mut self, handler: &mut H, message: &Value) -> LResult<()> {
        if message.get("id").and_then(Value::as_str) == Some(self.register_id.as_str())
            && message.get("method").is_none()
        {
            if message.get("error").is_some() || message.get("ok") == Some(&Value::Bool(false)) {
                self.outcome = Some(Outcome::Forbidden);
                self.events.push_back(SessionEvent::RegisterRejected);
            } else {
                let first = !self.registered;
                self.registered = true;
                self.events.push_back(SessionEvent::Registered);
                if first {
                    // Best-effort, as in the reference: a failure only
                    // leaves the Muse's name unset.
                    if let Ok(name) = self.read_muse_name(handler) {
                        self.muse_name = name;
                    }
                }
            }
            return Ok(());
        }
        match message.get("event").and_then(Value::as_str) {
            Some("link.unpaired") | Some("node.unpaired") => {
                self.outcome = Some(Outcome::Unpaired);
                self.events.push_back(SessionEvent::Unpaired);
                return Ok(());
            }
            _ => {}
        }
        if let Some(invoke) = Invoke::parse(message) {
            let command = invoke.command.clone();
            let result = dispatch_invoke(handler, &self.device, &invoke);
            self.send_control(&result)?;
            self.events.push_back(SessionEvent::InvokeAnswered(command));
            return Ok(());
        }
        self.events.push_back(SessionEvent::Other(message.clone()));
        Ok(())
    }

    /// `GET /api/gadget/me` on the Gadget service, unwrapping
    /// `response.result.muse_name` (the reference's `_read_muse_name`).
    fn read_muse_name<H: CommandHandler>(&mut self, handler: &mut H) -> LResult<Option<String>> {
        let reply = self.request(handler, "GET", GADGET_ME_PATH, &[], ServiceType::Gadget, &http_headers(&[]))?;
        if !reply.ok() {
            return Ok(None);
        }
        let decoded = reply.json().ok_or_else(|| err("gadget/me reply was not JSON"))?;
        let name = decoded
            .get("response")
            .and_then(|r| r.get("result"))
            .and_then(|r| r.get("muse_name"))
            .and_then(Value::as_str)
            .filter(|name| !name.trim().is_empty());
        Ok(name.map(str::to_string))
    }

    /// A buffered request: pumps until the reply completes, the session
    /// ends, or `timeout` elapses. Large bodies upload in 16 KiB body
    /// chunks after an open stream request, as in the reference.
    pub fn request<H: CommandHandler>(
        &mut self,
        handler: &mut H,
        method: &str,
        path: &str,
        body: &[u8],
        service: ServiceType,
        headers: &[Header],
    ) -> LResult<HttpReply> {
        let state = Rc::new(RefCell::new(RequestState::default()));
        let stream_id = if body.len() > 64 * 1024 {
            let id = self.send_frames(|t| t.start_stream_request(method, path, service, headers))?;
            self.pending.insert(id, Pending::Request(state.clone()));
            let mut offset = 0;
            while offset < body.len() {
                let end = (offset + 16 * 1024).min(body.len());
                let part = body[offset..end].to_vec();
                let last = end == body.len();
                let frames = self
                    .transport
                    .encrypt_body_chunk(id, &part, service, last)
                    .map_err(|e| err(e.to_string()))?;
                self.send_raw_frames(frames)?;
                offset = end;
            }
            id
        } else {
            let id = self.send_frames(|t| t.encrypt_http_request(method, path, body, service, headers))?;
            self.pending.insert(id, Pending::Request(state.clone()));
            id
        };
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        let result = loop {
            if let Some(done) = state.borrow_mut().done.take() {
                break done.map_err(err);
            }
            if self.closed {
                break Err(err("session ended before the reply completed"));
            }
            if Instant::now() >= deadline {
                break Err(err("request timed out"));
            }
            self.pump_inner(handler, POLL_STEP)?;
        };
        self.pending.remove(&stream_id);
        if result.is_err() && !self.closed {
            let _ = self.reset_stream(stream_id);
        }
        result
    }

    /// Opens a streaming request and registers its state. The caller
    /// pumps via [`LiveSession::stream_chunk`] / `stream_body` helpers.
    pub fn open_stream(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        service: ServiceType,
        headers: &[Header],
        max_buffer: usize,
    ) -> LResult<StreamHandle> {
        let state = Rc::new(RefCell::new(StreamState {
            max_buffer,
            ..Default::default()
        }));
        let stream_id = self.send_frames(|t| t.encrypt_http_request(method, path, body, service, headers))?;
        self.pending.insert(stream_id, Pending::Stream(state.clone()));
        Ok(StreamHandle { stream_id, state })
    }

    /// Opens a duplex stream (open request, body sent later in chunks):
    /// the realtime voice call's shape.
    pub fn open_duplex_stream(
        &mut self,
        method: &str,
        path: &str,
        service: ServiceType,
        headers: &[Header],
        max_buffer: usize,
    ) -> LResult<StreamHandle> {
        let state = Rc::new(RefCell::new(StreamState {
            max_buffer,
            ..Default::default()
        }));
        let stream_id = self.send_frames(|t| t.start_stream_request(method, path, service, headers))?;
        self.pending.insert(stream_id, Pending::Stream(state.clone()));
        Ok(StreamHandle { stream_id, state })
    }

    /// Sends one body chunk on an open stream.
    pub fn stream_send_body(
        &mut self,
        handle: &StreamHandle,
        data: &[u8],
        service: ServiceType,
        end_body: bool,
    ) -> LResult<()> {
        if data.len() > 64 * 1024 {
            return Err(err("request chunk exceeds 64 KiB"));
        }
        let frames = self
            .transport
            .encrypt_body_chunk(handle.stream_id, data, service, end_body)
            .map_err(|e| err(e.to_string()))?;
        self.send_raw_frames(frames)
    }

    /// Pumps until the stream has a chunk, ends, or the wait times out.
    /// Returns `Ok(None)` at end of stream (or on timeout with no data;
    /// check `handle.ended()` / `handle.error()` to tell them apart).
    pub fn stream_chunk<H: CommandHandler>(
        &mut self,
        handler: &mut H,
        handle: &StreamHandle,
        timeout: Duration,
    ) -> LResult<Option<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(chunk) = handle.state.borrow_mut().take_chunk() {
                return Ok(Some(chunk));
            }
            if let Some(error) = handle.error() {
                return Err(err(error));
            }
            if handle.ended() || self.closed {
                return Ok(None);
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            self.pump_inner(handler, POLL_STEP)?;
        }
    }

    /// Pumps until the stream's response head has arrived.
    pub fn stream_wait_status<H: CommandHandler>(
        &mut self,
        handler: &mut H,
        handle: &StreamHandle,
        timeout: Duration,
    ) -> LResult<i32> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = handle.status() {
                return Ok(status);
            }
            if let Some(error) = handle.error() {
                return Err(err(error));
            }
            if handle.ended() || self.closed {
                return Err(err("stream ended before its response head"));
            }
            if Instant::now() >= deadline {
                return Err(err("timed out waiting for the response head"));
            }
            self.pump_inner(handler, POLL_STEP)?;
        }
    }

    /// Closes a stream: resets it (unless it already ended cleanly) and
    /// drops its pending state, as the reference's stream close does.
    pub fn close_stream(&mut self, handle: &StreamHandle) {
        self.pending.remove(&handle.stream_id);
        let ended = handle.ended();
        let reset_requested = handle.state.borrow().reset_requested;
        if !ended && !reset_requested && !self.closed {
            let _ = self.reset_stream(handle.stream_id);
        }
    }

    fn reset_stream(&mut self, stream_id: i64) -> LResult<()> {
        let frames = self
            .transport
            .encrypt_reset(stream_id, ServiceType::Daemon, "request ended", crate::envelope::ResetCode::Cancelled)
            .map_err(|e| err(e.to_string()))?;
        self.send_raw_frames(frames)
    }

    // -- Chat ------------------------------------------------------------

    /// `POST /chat/stream` with a text message (`send_chat`). Returns
    /// the acknowledgement (with the user message id).
    pub fn send_chat<H: CommandHandler>(
        &mut self,
        handler: &mut H,
        message: &str,
        session_id: Option<&str>,
        output_modality: &str,
        device_hint: Option<&str>,
    ) -> LResult<Value> {
        let mut body = json!({
            "message": message,
            "output_modality": output_modality,
            "device_id": self.device.node_id,
        });
        if let Some(session_id) = session_id.filter(|s| !s.is_empty()) {
            body["session_id"] = json!(session_id);
        }
        if let Some(device) = device_hint {
            body["device"] = json!(device);
        }
        let reply = self.post_chat(handler, &body)?;
        acknowledgement(&reply)
    }

    /// `POST /chat/stream` with a WAV voice note (`send_voice`).
    pub fn send_voice<H: CommandHandler>(
        &mut self,
        handler: &mut H,
        wav_bytes: &[u8],
        session_id: Option<&str>,
        message: &str,
        output_modality: Option<&str>,
        device_hint: Option<&str>,
    ) -> LResult<Value> {
        if wav_bytes.is_empty() || wav_bytes.len() > MAX_VOICE_BYTES {
            return Err(err("voice note must contain at most 2 MiB of WAV audio"));
        }
        let voice = json!({
            "type": "file", "mime_type": "audio/wav", "filename": "voice_note.wav",
            "data_base64": base64_encode(wav_bytes),
        });
        let mut items = Vec::new();
        if !message.trim().is_empty() {
            items.push(json!({"type": "text", "text": message}));
        }
        items.push(voice);
        let mut body = json!({
            "message": message,
            "device_id": self.device.node_id,
            "items": items,
        });
        if let Some(session_id) = session_id.filter(|s| !s.is_empty()) {
            body["session_id"] = json!(session_id);
        }
        if let Some(modality) = output_modality {
            body["output_modality"] = json!(modality);
        }
        if let Some(device) = device_hint {
            body["device"] = json!(device);
        }
        let reply = self.post_chat(handler, &body)?;
        acknowledgement(&reply)
    }

    fn post_chat<H: CommandHandler>(&mut self, handler: &mut H, body: &Value) -> LResult<HttpReply> {
        let data = serde_json::to_vec(body)?;
        let headers = http_headers(&[Header {
            key: "Content-Type".to_string(),
            value: "application/json".to_string(),
        }]);
        self.request(handler, "POST", crate::link::CHAT_PATH, &data, ServiceType::Daemon, &headers)
    }

    /// Opens the chat subscription (`subscribe_chat`): an NDJSON stream
    /// of chat events on the Daemon service.
    pub fn subscribe_chat<H: CommandHandler>(
        &mut self,
        handler: &mut H,
        session_id: Option<&str>,
    ) -> LResult<StreamHandle> {
        let body = match session_id.filter(|s| !s.is_empty()) {
            Some(session_id) => json!({"session_id": session_id}),
            None => json!({}),
        };
        let data = serde_json::to_vec(&body)?;
        let headers = http_headers(&[
            Header { key: "Content-Type".to_string(), value: "application/json".to_string() },
            Header { key: "Accept".to_string(), value: "application/x-ndjson".to_string() },
        ]);
        let handle = self.open_stream(
            "POST",
            CHAT_SUBSCRIBE_PATH,
            &data,
            ServiceType::Daemon,
            &headers,
            MAX_STREAM_BUFFER_BYTES,
        )?;
        let status = self.stream_wait_status(handler, &handle, REQUEST_TIMEOUT)?;
        if !(200..300).contains(&status) {
            self.close_stream(&handle);
            return Err(err(format!("chat subscription refused: HTTP {status}")));
        }
        Ok(handle)
    }

    /// Best-effort recent history (`GET /chat/history?limit=N`). The
    /// reference documents servers that refuse device credentials here
    /// with 403; the caller treats any non-2xx as "start empty".
    pub fn chat_history<H: CommandHandler>(
        &mut self,
        handler: &mut H,
        limit: u32,
    ) -> LResult<HttpReply> {
        let path = format!("{CHAT_HISTORY_PATH}?limit={limit}");
        self.request(handler, "GET", &path, &[], ServiceType::Daemon, &http_headers(&[]))
    }

    /// Streams a voice-modality reply's MP3 (`stream_tts`), with the
    /// legacy path fallback on 404. Returns the collected audio (the
    /// reference caps TTS at 8 MiB; so does the stream buffer).
    pub fn fetch_tts<H: CommandHandler>(
        &mut self,
        handler: &mut H,
        message_id: &str,
    ) -> LResult<Vec<u8>> {
        for (index, prefix) in [TTS_PATH, TTS_FALLBACK_PATH].iter().enumerate() {
            let path = format!("{prefix}?message_id={}", percent_encode(message_id));
            let headers = http_headers(&[Header {
                key: "Accept".to_string(),
                value: "audio/mpeg".to_string(),
            }]);
            let handle = self.open_stream(
                "GET",
                &path,
                &[],
                ServiceType::Daemon,
                &headers,
                MAX_TTS_BUFFER_BYTES,
            )?;
            let status = self.stream_wait_status(handler, &handle, REQUEST_TIMEOUT)?;
            if status == 404 && index == 0 {
                self.close_stream(&handle);
                continue;
            }
            if !(200..300).contains(&status) {
                self.close_stream(&handle);
                return Err(err(format!("TTS request failed: HTTP {status}")));
            }
            let mut audio = Vec::new();
            while let Some(chunk) = self.stream_chunk(handler, &handle, REQUEST_TIMEOUT)? {
                audio.extend_from_slice(&chunk);
            }
            if let Some(error) = handle.error() {
                return Err(err(error));
            }
            return Ok(audio);
        }
        Err(err("TTS request failed"))
    }
}

/// Splits a byte stream into NDJSON lines (LF-terminated; CRLF and blank
/// lines accepted), as the SDK's `read_ndjson` / subscribe loops do.
#[derive(Default)]
pub struct NdjsonParser {
    pending: Vec<u8>,
}

impl NdjsonParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one chunk; returns the complete lines (without terminators).
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        self.pending.extend_from_slice(chunk);
        let mut lines = Vec::new();
        while let Some(pos) = self.pending.iter().position(|b| *b == b'\n') {
            let mut line: Vec<u8> = self.pending.drain(..=pos).collect();
            line.pop(); // \n
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if !line.iter().all(|b| b.is_ascii_whitespace()) {
                lines.push(line);
            }
        }
        lines
    }

    /// Any unterminated remainder (a truncated final line).
    pub fn remainder(&self) -> &[u8] {
        &self.pending
    }
}

/// Parses one NDJSON line into a chat event: only objects with
/// `type == "event"` count (`LinkSession._chat_event`).
pub fn parse_chat_event_line(line: &[u8]) -> Option<Value> {
    let value: Value = serde_json::from_slice(line).ok()?;
    if value.is_object() && value.get("type").and_then(Value::as_str) == Some("event") {
        Some(value)
    } else {
        None
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 (the wire format for voice notes and call audio).
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Decodes standard base64, rejecting anything malformed.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut values = Vec::with_capacity(text.len());
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        values.push(value);
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let n = ((chunk[0] as u32) << 18)
            | ((chunk[1] as u32) << 12)
            | ((*chunk.get(2).unwrap_or(&0) as u32) << 6)
            | *chunk.get(3).unwrap_or(&0) as u32;
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}
