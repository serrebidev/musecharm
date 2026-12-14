//! The live session manager: owns the session thread, which owns the
//! [`LiveSession`] (main connection) and runs the reconnect loop from
//! the SDK's `service.py`: fetch VMs, connect, register, serve; back
//! off on failure; rotate the device token at ~3 hours or on a 401;
//! stop for good when the Muse unpairs the device.
//!
//! The UI talks to the thread through [`LiveCommand`]s and receives
//! [`LiveEvent`]s. Chat sends are commands, so the input box stays
//! enabled: the thread queues them and sends each in order, waiting
//! only for its ack, exactly like the SDK's terminal chat. Replies
//! arrive over the chat subscription running on the same connection.
//!
//! Scope: the command handler answers `device.health` and
//! `charm.notify` (and `device.guide`, answered by the session crate).
//! `system.run` / `file.*` are refused by the session crate before
//! they can reach this handler.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use musecharm_session::client::{CommandHandler, Outcome};
use musecharm_session::link::DeviceDescription;
use musecharm_session::live::{Backoff, LiveSession, SessionEvent};
use serde_json::{json, Value};

use crate::audio;
use crate::creds;
use crate::net::{self, ConnectError, WsTransport};
use crate::settings::CharmSettings;
use crate::voice;

/// The device identity from BLE pairing: the per-user `identity.txt`
/// (see `creds::identity_path`) holds the MAC the pairing module
/// created; the node id derives from it exactly as in `ble.rs`.
/// Empty when pairing never ran.
pub fn node_id() -> String {
    let Some(mac) = creds::read_identity_mac() else {
        return String::new();
    };
    let suffix: String = mac.replace(':', "").chars().skip(6).collect();
    format!("gadget-{suffix}")
}

#[derive(Debug)]
pub enum LiveCommand {
    SendChat { text: String },
    SendVoiceNote { wav: Vec<u8> },
    StopSpeaking,
    StartCall,
    StopCall,
    Shutdown,
}

#[derive(Debug, Clone, PartialEq)]
pub enum LiveEvent {
    Status(String),
    Paired(bool),
    MuseName(String),
    UserMessage(String),
    AssistantStart,
    AssistantAppend(String),
    AssistantDone(String),
    Activity(String),
    Notify(String),
    CallState(String),
    CallEnded(String),
    Error(String),
}

struct CharmHandler {
    events: Sender<LiveEvent>,
    started: Instant,
}

impl CharmHandler {
    fn health(&self) -> Value {
        let uptime = self.started.elapsed().as_secs();
        let mut payload = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_seconds": uptime,
            "platform": "windows",
        });
        #[cfg(windows)]
        {
            if let Some((total, avail)) = memory_status() {
                payload["memory_total_bytes"] = json!(total);
                payload["memory_available_bytes"] = json!(avail);
            }
        }
        payload
    }
}

#[cfg(windows)]
fn memory_status() -> Option<(u64, u64)> {
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut status = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    unsafe { GlobalMemoryStatusEx(&mut status).ok()? };
    Some((status.ullTotalPhys, status.ullAvailPhys))
}

impl CommandHandler for CharmHandler {
    fn run_command(&mut self, invoke: &musecharm_session::link::Invoke) -> Value {
        match invoke.command.as_str() {
            "device.health" => json!({"ok": true, "payload": self.health()}),
            "charm.notify" => {
                match invoke.params.get("text").and_then(Value::as_str) {
                    Some(text) if !text.trim().is_empty() => {
                        let _ = self.events.send(LiveEvent::Notify(text.to_string()));
                        json!({"ok": true})
                    }
                    _ => json!({"ok": false, "error": "charm.notify needs a text parameter"}),
                }
            }
            // device.guide is answered by the session crate; anything
            // else here was never registered.
            _ => json!({"ok": false, "error": "unknown command"}),
        }
    }
}

/// Handle to the running session thread.
pub struct LiveHandle {
    pub commands: Sender<LiveCommand>,
    stop: Arc<AtomicBool>,
}

impl LiveHandle {
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.commands.send(LiveCommand::Shutdown);
    }
}

/// Spawns the session thread. When no device tokens are stored the
/// thread reports the not-paired status and idles (it picks tokens up
/// after a pairing completes and the app restarts the manager).
pub fn start(events: Sender<LiveEvent>) -> LiveHandle {
    let (command_tx, command_rx) = std::sync::mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = stop.clone();
    let handle = LiveHandle { commands: command_tx.clone(), stop };
    // A failed spawn leaves the handle inert; status stays honest
    // because no Connected event can ever arrive.
    let _ = std::thread::Builder::new()
        .name("musecharm-session".to_string())
        .spawn(move || run(events, command_rx, thread_stop));
    handle
}

fn send_status(events: &Sender<LiveEvent>, text: impl Into<String>) {
    let _ = events.send(LiveEvent::Status(text.into()));
}

/// Headless post-pairing diagnostic (`musecharm.exe --diag`): reports
/// what is stored (presence only, never values), and when device
/// tokens exist, exercises the real connection path - fetch_vms,
/// VM selection (honouring the stored preferred VM), Noise connect,
/// registration - then disconnects. It sends no chat message and
/// never refreshes or deletes tokens, so it cannot disturb a good
/// pairing. Added after Brandon's first live pairing produced no
/// stored tokens and, with logging env-gated off, no evidence.
pub fn diag() -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!("identity node_id: {}", node_id()));
    lines.push(format!("sdk token stored: {}", creds::has_sdk_token()));
    let Some(tokens) = creds::load_device_tokens() else {
        lines.push(
            "device tokens: NONE loadable (missing file or DPAPI unprotect failed); the app is not paired"
                .to_string(),
        );
        return lines;
    };
    lines.push(format!(
        "device tokens: loaded (stored_unix {}, preferred_vm_id {:?})",
        tokens.stored_unix, tokens.preferred_vm_id
    ));
    let (vms, status) = net::fetch_vms(&tokens.access_token);
    lines.push(format!(
        "fetch_vms: status {:?}, {} VM(s)",
        status,
        vms.len()
    ));
    if status == Some(401) {
        lines.push("fetch_vms rejected the device token (401)".to_string());
        return lines;
    }
    let Some(vm) = musecharm_session::live::select_vm(&vms, Some(tokens.preferred_vm_id.as_str()))
    else {
        lines.push("no VM selectable".to_string());
        return lines;
    };
    let host = musecharm_session::live::noise_host_of(vm);
    let vm_id = musecharm_session::live::vm_session_id(vm);
    lines.push(format!("selected VM: {vm_id}"));
    let url = musecharm_session::live::noise_url(&host, &vm_id, None);
    let ws = match WsTransport::connect(&url, &vm.vm_auth_token) {
        Ok(ws) => ws,
        Err(e) => {
            lines.push(format!("noise connect failed: {e}"));
            return lines;
        }
    };
    let device = DeviceDescription::new(
        node_id().as_str(),
        "MuseCharm",
        env!("CARGO_PKG_VERSION"),
    );
    let (event_tx, _event_rx) = std::sync::mpsc::channel();
    let mut handler = CharmHandler { events: event_tx, started: Instant::now() };
    let mut session = match LiveSession::connect(ws, device, true) {
        Ok(session) => session,
        Err(e) => {
            lines.push(format!("session connect/handshake failed: {e}"));
            return lines;
        }
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match session.pump(&mut handler, Duration::from_millis(200)) {
            Ok(Some(SessionEvent::Registered)) => {
                lines.push(format!(
                    "registered with Muse (muse_name: {:?})",
                    session.muse_name
                ));
                break;
            }
            Ok(Some(SessionEvent::RegisterRejected)) => {
                lines.push("registration rejected by Muse".to_string());
                break;
            }
            Ok(Some(SessionEvent::Unpaired)) => {
                lines.push("Muse reported this device unpaired during registration".to_string());
                break;
            }
            Ok(_) => {}
            Err(e) => {
                lines.push(format!("session pump failed: {e}"));
                break;
            }
        }
        if session.is_closed() {
            lines.push(format!("session closed early (outcome {:?})", session.outcome()));
            break;
        }
        if Instant::now() >= deadline {
            lines.push("registration timed out after 20 s".to_string());
            break;
        }
    }
    lines.push("diag done (disconnected; no chat message sent)".to_string());
    lines
}

fn run(events: Sender<LiveEvent>, commands: Receiver<LiveCommand>, stop: Arc<AtomicBool>) {
    let mut manager = Manager {
        events,
        commands,
        stop,
        call: None,
        speaking: None,
        voice_reply_pending: false,
    };
    manager.run();
}

/// One in-flight TTS playback (stop flag from `audio::play_mp3`).
struct Speaking {
    stop: Arc<AtomicBool>,
    #[allow(dead_code)]
    done: Arc<AtomicBool>,
}

struct CallControl {
    stop: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
}

struct Manager {
    events: Sender<LiveEvent>,
    commands: Receiver<LiveCommand>,
    stop: Arc<AtomicBool>,
    call: Option<CallControl>,
    speaking: Option<Speaking>,
    /// A voice-modality send is awaiting its reply: when that reply
    /// completes on the subscription, fetch and play its TTS.
    voice_reply_pending: bool,
}

const TOKEN_REFRESH_AGE_S: u64 = 3 * 3600;
const HEALTHY_SESSION_S: u64 = 30;

impl Manager {
    fn run(&mut self) {
        crate::log_line(&format!(
            "live manager starting: device tokens present={}, sdk token present={}",
            creds::has_device_tokens(),
            creds::has_sdk_token()
        ));
        let Some(mut tokens) = creds::load_device_tokens() else {
            send_status(
                &self.events,
                "Not paired. Open Settings, enter an SDK token if needed, and choose Pair.",
            );
            let _ = self.events.send(LiveEvent::Paired(false));
            // Idle until shutdown; pairing restarts the manager.
            while !self.stop.load(Ordering::Relaxed) {
                match self.commands.recv_timeout(Duration::from_millis(250)) {
                    Ok(LiveCommand::Shutdown) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Ok(_) => {
                        let _ = self.events.send(LiveEvent::Error(
                            "not paired: open Settings and pair first".to_string(),
                        ));
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
            return;
        };
        let _ = self.events.send(LiveEvent::Paired(true));
        let node = node_id();
        if node.is_empty() {
            send_status(
                &self.events,
                "Paired, but the device identity is missing. Pair again from Settings.",
            );
            return;
        }

        let mut backoff = Backoff::default();
        let mut token_rejected = false;
        while !self.stop.load(Ordering::Relaxed) {
            // Rotate the token pair when it is due (age) before use.
            if token_age_due(&tokens) {
                match self.try_refresh(&mut tokens, &node) {
                    RefreshResult::Rotated => {}
                    RefreshResult::Unpaired => {
                        self.enter_unpaired();
                        return;
                    }
                    RefreshResult::Failed => {
                        if !self.sleep_interruptible(Duration::from_secs(300)) {
                            return;
                        }
                        continue;
                    }
                }
            }

            let (vms, status) = net::fetch_vms(&tokens.access_token);
            if status == Some(401) {
                // The API rejected the device token: rotate once, and
                // do not spin through successful refreshes on repeats.
                match self.try_refresh(&mut tokens, &node) {
                    RefreshResult::Rotated => {
                        if token_rejected {
                            backoff.floor = Duration::from_secs(15);
                            if !self.sleep_interruptible(backoff.next_delay()) {
                                return;
                            }
                        }
                        token_rejected = true;
                        continue;
                    }
                    RefreshResult::Unpaired => {
                        self.enter_unpaired();
                        return;
                    }
                    RefreshResult::Failed => {
                        if !self.sleep_interruptible(Duration::from_secs(300)) {
                            return;
                        }
                        continue;
                    }
                }
            }
            token_rejected = false;

            let Some(vm) = musecharm_session::live::select_vm(
                &vms,
                Some(tokens.preferred_vm_id.as_str()),
            ) else {
                send_status(&self.events, "No Muse VM is available right now. Reconnecting.");
                if !self.sleep_interruptible(backoff.next_delay()) {
                    return;
                }
                continue;
            };

            let started = Instant::now();
            let outcome = self.serve(vm, &tokens, &node);
            let lasted = started.elapsed();
            match outcome {
                Outcome::Stopped => return,
                Outcome::Unpaired => {
                    self.enter_unpaired();
                    return;
                }
                Outcome::AuthRejected => {
                    // The edge refused the per-VM bearer: the next loop
                    // re-fetches VMs (and rotates on a 401 there).
                    backoff.floor = Duration::from_secs(15);
                    if !self.sleep_interruptible(backoff.next_delay()) {
                        return;
                    }
                }
                Outcome::Forbidden => {
                    backoff.floor = Duration::from_secs(15);
                    send_status(
                        &self.events,
                        "Muse refused the registration right now. Reconnecting.",
                    );
                    if !self.sleep_interruptible(backoff.next_delay()) {
                        return;
                    }
                }
                Outcome::Closed => {
                    if lasted.as_secs() >= HEALTHY_SESSION_S {
                        backoff.reset();
                        if !self.sleep_interruptible(Duration::from_secs(1)) {
                            return;
                        }
                    } else if !self.sleep_interruptible(backoff.next_delay()) {
                        return;
                    }
                }
            }
        }
    }

    fn enter_unpaired(&mut self) {
        creds::clear_device_tokens();
        let _ = self.events.send(LiveEvent::Paired(false));
        send_status(
            &self.events,
            "This device was unpaired by Muse. Open Settings and pair again.",
        );
    }

    fn try_refresh(
        &mut self,
        tokens: &mut creds::DeviceTokens,
        node: &str,
    ) -> RefreshResult {
        let sdk_token = creds::load_sdk_token();
        match net::refresh_device_token(&tokens.refresh_token, node, sdk_token.as_deref()) {
            Ok((access, refresh)) => {
                // Rotation invalidates the old pair even when the disk write fails.
                tokens.access_token = access;
                tokens.refresh_token = refresh;
                tokens.stored_unix = now_unix();
                if let Err(e) = creds::store_device_tokens(
                    &tokens.access_token,
                    &tokens.refresh_token,
                    &tokens.preferred_vm_id,
                ) {
                    let _ = self.events.send(LiveEvent::Error(format!(
                        "Could not save renewed device tokens. You may need to pair again after restarting: {e}"
                    )));
                }
                RefreshResult::Rotated
            }
            Err(Some(401)) => RefreshResult::Unpaired,
            Err(_) => RefreshResult::Failed,
        }
    }

    /// Sleeps, but wakes for commands that matter while disconnected
    /// (shutdown; sends are answered honestly). Returns false when the
    /// manager should exit.
    fn sleep_interruptible(&mut self, duration: Duration) -> bool {
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            if self.stop.load(Ordering::Relaxed) {
                return false;
            }
            match self.commands.recv_timeout(Duration::from_millis(200)) {
                Ok(LiveCommand::Shutdown) => return false,
                Ok(LiveCommand::StopSpeaking) => self.stop_speaking(),
                Ok(_) => {
                    let _ = self.events.send(LiveEvent::Error("not connected to Muse".to_string()));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return false,
            }
        }
        true
    }

    fn stop_speaking(&mut self) {
        if let Some(speaking) = &self.speaking {
            speaking.stop.store(true, Ordering::Relaxed);
        }
        self.speaking = None;
    }

    /// One connection's lifetime: connect, register, subscribe, then
    /// pump + command loop until the session ends.
    fn serve(
        &mut self,
        vm: &musecharm_session::live::VmInfo,
        tokens: &creds::DeviceTokens,
        node: &str,
    ) -> Outcome {
        send_status(&self.events, "Connecting to Muse.");
        let host = musecharm_session::live::noise_host_of(vm);
        let vm_id = musecharm_session::live::vm_session_id(vm);
        let url = musecharm_session::live::noise_url(&host, &vm_id, None);
        let ws = match WsTransport::connect(&url, &vm.vm_auth_token) {
            Ok(ws) => ws,
            Err(ConnectError::AuthRejected) => return Outcome::AuthRejected,
            Err(ConnectError::Other(message)) => {
                send_status(&self.events, format!("Connection failed: {message} Reconnecting."));
                return Outcome::Closed;
            }
        };
        let device = DeviceDescription::new(
            node,
            "MuseCharm",
            env!("CARGO_PKG_VERSION"),
        );
        let mut handler = CharmHandler {
            events: self.events.clone(),
            started: Instant::now(),
        };
        let mut session = match LiveSession::connect(ws, device, true) {
            Ok(session) => session,
            Err(e) => {
                send_status(&self.events, format!("Connection failed: {e} Reconnecting."));
                return Outcome::Closed;
            }
        };

        // Wait for the registration ack (pump until Registered).
        let mut registered = false;
        while !registered {
            if self.stop.load(Ordering::Relaxed) {
                return Outcome::Stopped;
            }
            match session.pump(&mut handler, Duration::from_millis(200)) {
                Ok(Some(SessionEvent::Registered)) => registered = true,
                Ok(Some(SessionEvent::RegisterRejected)) => return Outcome::Forbidden,
                Ok(Some(SessionEvent::Unpaired)) => return Outcome::Unpaired,
                Ok(_) => {}
                Err(_) => return Outcome::Closed,
            }
            if session.is_closed() {
                return session.outcome().unwrap_or(Outcome::Closed);
            }
        }
        if let Some(name) = session.muse_name.clone() {
            let _ = self.events.send(LiveEvent::MuseName(name));
        }
        send_status(&self.events, "Connected to Muse");

        // Best-effort history, then the live subscription.
        let settings = CharmSettings::load();
        if let Ok(reply) = session.chat_history(&mut handler, 50)
            && reply.ok()
            && let Some(decoded) = reply.json()
        {
            for line in history_lines(&decoded) {
                let _ = self.events.send(line);
            }
            // 403 (and any refusal): start empty, per docs/features.md.
        }
        let session_id = settings.session_id.clone();
        let subscribe = session.subscribe_chat(&mut handler, opt_str(&session_id));
        let mut chat = match subscribe {
            Ok(handle) => Some(ChatPump {
                handle,
                parser: musecharm_session::live::NdjsonParser::new(),
                accumulator: musecharm_session::chat_events::ReplyAccumulator::new(),
                current: None,
            }),
            Err(e) => {
                send_status(
                    &self.events,
                    format!("Connected to Muse. Chat subscription failed: {e}"),
                );
                None
            }
        };

        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Outcome::Stopped;
            }
            // Drain UI commands (non-blocking), then pump once.
            loop {
                match self.commands.try_recv() {
                    Ok(command) => {
                        if let Some(outcome) =
                            self.handle_command(command, &mut session, &mut handler, tokens, node)
                        {
                            return outcome;
                        }
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        return Outcome::Stopped;
                    }
                }
            }
            match session.pump(&mut handler, Duration::from_millis(50)) {
                Ok(Some(SessionEvent::Unpaired)) => return Outcome::Unpaired,
                Ok(Some(SessionEvent::RegisterRejected)) => return Outcome::Forbidden,
                Ok(_) => {}
                Err(_) => return Outcome::Closed,
            }
            if session.is_closed() {
                return session.outcome().unwrap_or(Outcome::Closed);
            }
            if let Some(chat) = chat.as_mut() {
                self.pump_chat(&mut session, &mut handler, chat);
            }
            // A voice call runs on its own connection/thread; this
            // loop only reaps its handle when the thread reports done.
            if let Some(call) = &self.call
                && call.done.load(Ordering::Relaxed)
            {
                self.call = None;
            }
        }
    }

    fn pump_chat(
        &mut self,
        session: &mut LiveSession<WsTransport>,
        handler: &mut CharmHandler,
        chat: &mut ChatPump,
    ) {
        use musecharm_session::chat_events::{parse_chat_event, ChatEvent};
        // One chunk per serve-loop turn keeps commands responsive.
        let chunk = match session.stream_chunk(handler, &chat.handle, Duration::from_millis(30)) {
            Ok(Some(chunk)) => chunk,
            Ok(None) => return,
            Err(_) => return,
        };
        let mut speak_id: Option<String> = None;
        for line in chat.parser.feed(&chunk) {
            let Some(event) = musecharm_session::live::parse_chat_event_line(&line) else {
                continue;
            };
            match parse_chat_event(&event) {
                ChatEvent::Activity { text, code } => {
                    let label = text.or(code).unwrap_or_default();
                    if !label.is_empty() {
                        let _ = self.events.send(LiveEvent::Activity(label));
                    }
                }
                ChatEvent::UserMessage { text, .. } if !text.is_empty() => {
                    let _ = self.events.send(LiveEvent::UserMessage(text));
                }
                parsed @ (ChatEvent::MessageStart { .. }
                | ChatEvent::TextAppend { .. }
                | ChatEvent::MessageDone { .. }
                | ChatEvent::AssistantMessage { .. }) => {
                    if let Some((id, text, done)) = chat.accumulator.apply(&parsed) {
                        if chat.current.as_deref() != Some(&id) {
                            chat.current = Some(id.clone());
                            let _ = self.events.send(LiveEvent::AssistantStart);
                        }
                        if done {
                            let _ = self.events.send(LiveEvent::AssistantDone(text));
                            chat.current = None;
                            if self.voice_reply_pending {
                                self.voice_reply_pending = false;
                                speak_id = Some(id.clone());
                            }
                        } else if !text.is_empty() {
                            let _ = self.events.send(LiveEvent::AssistantAppend(text));
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(message_id) = speak_id {
            self.speak_completed_reply(session, handler, &message_id);
        }
    }

    /// Returns Some(outcome) when the serve loop must end.
    fn handle_command(
        &mut self,
        command: LiveCommand,
        session: &mut LiveSession<WsTransport>,
        handler: &mut CharmHandler,
        tokens: &creds::DeviceTokens,
        node: &str,
    ) -> Option<Outcome> {
        let settings = CharmSettings::load();
        let session_id = opt_str(&settings.session_id);
        match command {
            LiveCommand::Shutdown => Some(Outcome::Stopped),
            LiveCommand::StopSpeaking => {
                self.stop_speaking();
                None
            }
            LiveCommand::SendChat { text } => {
                let modality = if settings.speak_replies { "voice" } else { "text" };
                let hint = if settings.speak_replies { Some("mcu-wearable") } else { None };
                match session.send_chat(handler, &text, session_id, modality, hint) {
                    Ok(_ack) => {
                        // No local echo: the message itself arrives
                        // over the chat subscription as a user message,
                        // like the SDK's terminal chat shows it.
                        if settings.speak_replies {
                            self.voice_reply_pending = true;
                        }
                    }
                    Err(e) => {
                        let _ = self.events.send(LiveEvent::Error(format!("message not sent: {e}")));
                    }
                }
                None
            }
            LiveCommand::SendVoiceNote { wav } => {
                let modality = if settings.speak_replies { Some("voice") } else { None };
                let hint = if settings.speak_replies { Some("mcu-wearable") } else { None };
                match session.send_voice(handler, &wav, session_id, "", modality, hint) {
                    Ok(_ack) => {
                        if settings.speak_replies {
                            self.voice_reply_pending = true;
                        }
                    }
                    Err(e) => {
                        let _ = self.events.send(LiveEvent::Error(format!("voice note not sent: {e}")));
                    }
                }
                None
            }
            LiveCommand::StartCall => {
                if self.call.is_none() {
                    let stop = Arc::new(AtomicBool::new(false));
                    let done = Arc::new(AtomicBool::new(false));
                    let started = voice::spawn_call(
                        self.events.clone(),
                        stop.clone(),
                        done.clone(),
                        tokens.access_token.clone(),
                        tokens.preferred_vm_id.clone(),
                        node.to_string(),
                        settings.clone(),
                    );
                    match started {
                        Ok(()) => {
                            self.call = Some(CallControl { stop, done });
                            let _ = self.events.send(LiveEvent::CallState(
                                "Voice call starting (experimental).".to_string(),
                            ));
                        }
                        Err(e) => {
                            let _ = self.events.send(LiveEvent::Error(e));
                        }
                    }
                }
                None
            }
            LiveCommand::StopCall => {
                if let Some(call) = self.call.take() {
                    call.stop.store(true, Ordering::Relaxed);
                }
                None
            }
        }
    }

    /// For a voice-modality send, the reply's message id arrives over
    /// the subscription as a completed assistant message; the ack
    /// carries only the *user* message id. So `handle_command` sets
    /// `voice_reply_pending`, and the chat pump calls
    /// `speak_completed_reply` with the reply's own id when it
    /// completes.
    /// Fetches and plays the TTS audio for a completed voice-modality
    /// reply. Called by the serve loop's chat pump when a reply
    /// finishes and speak-replies is on.
    fn speak_completed_reply(
        &mut self,
        session: &mut LiveSession<WsTransport>,
        handler: &mut CharmHandler,
        message_id: &str,
    ) {
        match session.fetch_tts(handler, message_id) {
            Ok(bytes) => match audio::play_mp3(bytes) {
                Ok((stop, done)) => {
                    self.speaking = Some(Speaking { stop, done });
                }
                Err(e) => {
                    let _ = self.events.send(LiveEvent::Error(format!("could not play the reply: {e}")));
                }
            },
            Err(e) => {
                let _ = self.events.send(LiveEvent::Error(format!("could not fetch the spoken reply: {e}")));
            }
        }
    }
}

enum RefreshResult {
    Rotated,
    Unpaired,
    Failed,
}

fn token_age_due(tokens: &creds::DeviceTokens) -> bool {
    tokens.stored_unix > 0 && now_unix().saturating_sub(tokens.stored_unix) >= TOKEN_REFRESH_AGE_S
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn opt_str(value: &str) -> Option<&str> {
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

struct ChatPump {
    handle: musecharm_session::live::StreamHandle,
    parser: musecharm_session::live::NdjsonParser,
    accumulator: musecharm_session::chat_events::ReplyAccumulator,
    current: Option<String>,
}

/// Extracts transcript lines from a history reply, tolerating the
/// shapes the reference documents (a list of message objects with
/// role/text-ish fields). Anything unrecognized is skipped: history
/// is best-effort.
fn history_lines(decoded: &Value) -> Vec<LiveEvent> {
    let mut lines = Vec::new();
    let messages = decoded
        .get("messages")
        .and_then(Value::as_array)
        .or_else(|| decoded.get("result").and_then(|r| r.get("messages")).and_then(Value::as_array))
        .or_else(|| decoded.as_array());
    let Some(messages) = messages else {
        return lines;
    };
    for message in messages {
        let role = message.get("role").and_then(Value::as_str).unwrap_or("");
        let text = message
            .get("text")
            .and_then(Value::as_str)
            .or_else(|| message.get("display_text").and_then(Value::as_str))
            .unwrap_or("");
        if text.is_empty() {
            continue;
        }
        match role {
            "user" => lines.push(LiveEvent::UserMessage(text.to_string())),
            "assistant" => {
                lines.push(LiveEvent::AssistantStart);
                lines.push(LiveEvent::AssistantDone(text.to_string()));
            }
            _ => {}
        }
    }
    lines
}

