//! MuseCharm: Muse Charm for Windows.
//!
//! wxWidgets UI via wxdragon, following BlindRadio's patterns. Layout:
//! a main window with a labelled read-only chat transcript, a labelled
//! message input and Send button, and a connection status line (also in
//! the frame status bar, where NVDA's status command looks); a tray icon
//! (Show/Hide, Settings, Quit); a global hotkey (Ctrl+Alt+Shift+M) that
//! raises the window; and a Settings dialog holding the SDK token entry
//! (password-style) and the Pair button that starts BLE pairing.
//!
//! The live session (see `live.rs`) connects once pairing has stored
//! device tokens; until then chat sends report the exact state (see
//! `chat.rs`). All on Windows: no WSL, no sidecar.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod audio;
mod ble;
mod chat;
mod creds;
mod live;
mod net;
mod settings;
mod update;
mod voice;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc::{channel, Receiver, Sender};

use wxdragon::event::TextEvents;
use wxdragon::prelude::*;
use wxdragon::timer::Timer;
use wxdragon::widgets::textctrl::TextCtrlStyle;
use wxdragon::widgets::taskbar_icon::TaskBarIcon;

use ble::BleEvent;
use chat::ChatService;
use live::{LiveCommand, LiveEvent};

const APP_NAME: &str = "MuseCharm";
const ICON_SVG: &[u8] = include_bytes!("../assets/musecharm.svg");
const HOTKEY_CHORD: &str = "Ctrl+Alt+Shift+M";
const POLL_MS: i32 = 200;

const ID_TRAY_SHOW: Id = ID_HIGHEST + 101;
const ID_TRAY_SETTINGS: Id = ID_HIGHEST + 102;
const ID_TRAY_QUIT: Id = ID_HIGHEST + 103;
const ID_TRAY_CALL: Id = ID_HIGHEST + 104;
const PTT_CHORD: &str = "Ctrl+Alt+Shift+V";
const ID_MENU_SETTINGS: Id = ID_HIGHEST + 111;
const ID_MENU_QUIT: Id = ID_HIGHEST + 112;
const ID_MENU_UPDATE: Id = ID_HIGHEST + 113;
const ID_TRAY_UPDATE: Id = ID_HIGHEST + 105;
/// Delay before the automatic (daily) update check runs after startup.
const UPDATE_DELAY: std::time::Duration = std::time::Duration::from_secs(20);

/// The log file: `MUSECHARM_LOG` when set, else
/// `%LOCALAPPDATA%\MuseCharm\musecharm.log`. Logging used to be
/// env-gated only, so a normal interactive run wrote nothing
/// anywhere and a failed pairing left zero evidence to audit (that
/// is exactly what happened with Brandon's first pairing). The log
/// never contains token values: callers log presence, lengths, and
/// status text only.
fn default_log_path() -> Option<std::path::PathBuf> {
    if let Ok(path) = std::env::var("MUSECHARM_LOG")
        && !path.is_empty()
    {
        return Some(std::path::PathBuf::from(path));
    }
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(
        std::path::PathBuf::from(base)
            .join("MuseCharm")
            .join("musecharm.log"),
    )
}

/// Appends a line to the log file (see [`default_log_path`]),
/// rotating once past about 1 MiB to `musecharm.log.old`.
fn log_line(line: &str) {
    use std::io::Write as _;
    let Some(path) = default_log_path() else {
        return;
    };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if std::fs::metadata(&path).map(|m| m.len() > 1_000_000).unwrap_or(false) {
        let _ = std::fs::rename(&path, path.with_extension("log.old"));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "[{stamp}] {line}");
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;

    #[test]
    fn default_log_path_uses_localappdata_when_env_unset() {
        // The env override wins when present; otherwise the path is
        // the per-user data folder (or None off Windows CI without
        // LOCALAPPDATA). Either way it must never be empty.
        if let Some(path) = default_log_path() {
            assert!(path.file_name().is_some());
            if std::env::var("MUSECHARM_LOG").is_err() {
                assert!(path.ends_with("MuseCharm\\musecharm.log") || path.ends_with("MuseCharm/musecharm.log"));
            }
        }
    }
}

struct Ui {
    frame: Frame,
    status: StaticText,
    transcript: TextCtrl,
    input: TextCtrl,
    #[allow(dead_code)]
    tray: Option<Tray>,
}

struct Tray {
    #[allow(dead_code)]
    icon: TaskBarIcon,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hotkey {
    Raise,
    Ptt,
}

struct App {
    ui: Ui,
    chat: ChatService,
    ble_events: Receiver<BleEvent>,
    ble_sender: Sender<BleEvent>,
    hotkey_events: Receiver<Hotkey>,
    _hotkeys: Option<wx_utils::global_hotkeys::GlobalHotkeys>,
    ble: Option<ble::BlePairing>,
    settings_status: Option<StaticText>,
    settings_pair_output: Option<TextCtrl>,
    live_events: Receiver<LiveEvent>,
    live_sender: Sender<LiveEvent>,
    recorder: Option<audio::Recorder>,
    /// Push-to-talk started by the hotkey in hold mode: stop when the
    /// chord is released.
    ptt_hold: bool,
    call_active: bool,
    /// The reply currently streaming into the transcript (full text
    /// so far), for delta appends.
    reply_text: String,
    reply_open: bool,
    /// When the daily update check is due this run.
    update_due: Option<std::time::Instant>,
}

impl App {
    fn set_status(&mut self, text: &str) {
        self.ui.status.set_label(&escape(text));
        self.ui.frame.set_status_text(text, 0);
    }

    fn refresh_status(&mut self) {
        let text = self.chat.status_text();
        self.set_status(&text);
    }

    fn append_transcript(&mut self, line: &str) {
        self.ui.transcript.append_text(&format!("{line}\n"));
    }

    fn raise_window(&mut self) {
        self.ui.frame.show(true);
        self.ui.frame.raise();
        self.ui.input.set_focus();
    }

    fn poll(&mut self) {
        if let Some(due) = self.update_due
            && std::time::Instant::now() >= due
        {
            self.update_due = None;
            let mut settings = settings::CharmSettings::load();
            settings.last_update_check = Some(update::now());
            let _ = settings.save();
            update::check(&self.ui.frame, ship_shape::ui::CheckTrigger::Automatic);
        }
        while let Ok(hotkey) = self.hotkey_events.try_recv() {
            match hotkey {
                Hotkey::Raise => self.raise_window(),
                Hotkey::Ptt => self.ptt_pressed(),
            }
        }
        if self.ptt_hold && !ptt_keys_down() {
            self.ptt_hold = false;
            self.stop_recording();
        }
        while let Ok(event) = self.live_events.try_recv() {
            self.on_live_event(event);
        }
        while let Ok(event) = self.ble_events.try_recv() {
            match event {
                BleEvent::Status(ref line) | BleEvent::Failed(ref line) | BleEvent::Log(ref line) => {
                    if !matches!(event, BleEvent::Log(_))
                        && let Some(status) = &self.settings_status
                    {
                        status.set_label(&escape(line));
                    }
                    // No log_line here: ble::emit_log / emit_status /
                    // emit_failed already wrote the line to the log
                    // file on the BLE thread when it was produced.
                    // Logging in this poll (up to v0.1.5) made the
                    // file record depend on the UI loop running, which
                    // is how the 2-minute no-phone status reached the
                    // Settings output but never musecharm.log in
                    // Brandon's 25-minute test. This arm only mirrors
                    // the line to the UI.
                    if let Some(out) = &self.settings_pair_output {
                        out.append_text(&format!("{line}\n"));
                    }
                }
                BleEvent::Provisioned => {
                    log_line("pairing provisioned: device tokens stored (DPAPI), starting live session");
                    self.chat.paired = true;
                    self.chat.connected = false;
                    self.chat.shutdown_live();
                    let handle = live::start(self.live_sender.clone());
                    self.chat.attach_live(handle);
                    self.refresh_status();
                    self.append_transcript("Pairing complete. Device tokens stored (DPAPI).");
                    if let Some(out) = &self.settings_pair_output {
                        out.append_text("Pairing complete. Device tokens stored.\n");
                    }
                    if let Some(status) = &self.settings_status {
                        status.set_label("Paired. Device tokens stored.");
                    }
                }
            }
        }
    }

    fn on_live_event(&mut self, event: LiveEvent) {
        match event {
            LiveEvent::Status(text) => {
                log_line(&format!("live status: {text}"));
                if text == "Connected to Muse" {
                    self.chat.connected = true;
                } else if text.contains("Connecting")
                    || text.contains("Not paired")
                    || text.contains("unpaired")
                    || text.contains("refused")
                    || text.contains("failed")
                {
                    self.chat.connected = false;
                }
                self.set_status(&text);
            }
            LiveEvent::Paired(paired) => {
                self.chat.paired = paired;
                if !paired {
                    self.chat.connected = false;
                }
                self.refresh_status();
            }
            LiveEvent::MuseName(name) => {
                self.ui.frame.set_title(&format!("{APP_NAME} - {name}"));
            }
            LiveEvent::UserMessage(text) => {
                self.append_transcript(&format!("You: {text}"));
            }
            LiveEvent::AssistantStart => {
                if !self.reply_open {
                    self.reply_open = true;
                    self.reply_text.clear();
                    self.ui.transcript.append_text("Muse: ");
                }
            }
            LiveEvent::AssistantAppend(full) => {
                if !self.reply_open {
                    self.on_live_event(LiveEvent::AssistantStart);
                }
                self.append_reply_delta(&full);
            }
            LiveEvent::AssistantDone(full) => {
                if self.reply_open {
                    self.append_reply_delta(&full);
                    self.ui.transcript.append_text("\n");
                    self.reply_open = false;
                    self.reply_text.clear();
                } else if !full.is_empty() {
                    self.append_transcript(&format!("Muse: {full}"));
                }
            }
            LiveEvent::Activity(text) => {
                // Activity is a status line, not a transcript entry.
                self.ui.frame.set_status_text(&text, 0);
            }
            LiveEvent::Notify(text) => {
                // A proactive message: transcript entry only, never a
                // modal, never focus theft.
                self.append_transcript(&format!("[Muse] {text}"));
            }
            LiveEvent::CallState(text) => {
                self.append_transcript(&text);
                self.set_status(&text);
            }
            LiveEvent::CallEnded(text) => {
                self.call_active = false;
                self.append_transcript(&text);
                self.refresh_status();
            }
            LiveEvent::Error(text) => {
                self.append_transcript(&format!("[{text}]"));
            }
        }
    }

    /// Appends only the new part of a streaming reply (events carry
    /// the full text so far).
    fn append_reply_delta(&mut self, full: &str) {
        if let Some(delta) = full.strip_prefix(&self.reply_text) {
            if !delta.is_empty() {
                self.ui.transcript.append_text(delta);
            }
        } else if full != self.reply_text && !full.is_empty() {
            // The final text replaced the streamed text: show it whole
            // on its own line rather than garbling the stream.
            self.ui.transcript.append_text(&format!("\n{full}"));
        }
        self.reply_text = full.to_string();
    }

    fn ptt_pressed(&mut self) {
        let settings = settings::CharmSettings::load();
        if self.recorder.is_some() {
            if settings.ptt_toggle || self.ptt_hold {
                self.ptt_hold = false;
                self.stop_recording();
            }
            return;
        }
        self.start_recording();
        if !settings.ptt_toggle {
            self.ptt_hold = true;
        }
    }

    fn start_recording(&mut self) {
        if !self.chat.paired {
            self.append_transcript("[not paired: open Settings and pair first]");
            return;
        }
        match audio::Recorder::start() {
            Ok(recorder) => {
                self.recorder = Some(recorder);
                self.set_status("Recording a voice note. Release push-to-talk to send.");
            }
            Err(e) => self.append_transcript(&format!("[{e}]")),
        }
    }

    fn stop_recording(&mut self) {
        let Some(recorder) = self.recorder.take() else {
            return;
        };
        let samples = recorder.finish();
        if samples.is_empty() {
            self.set_status("Voice note was empty; nothing sent.");
            return;
        }
        let wav = audio::wav_encode(&samples, musecharm_session::voice::SAMPLE_RATE);
        if wav.len() > musecharm_session::live::MAX_VOICE_BYTES {
            self.append_transcript("[voice note too long (over 2 MiB); not sent]");
            return;
        }
        match self.chat.live_commands() {
            Some(commands) => {
                if commands.send(LiveCommand::SendVoiceNote { wav }).is_ok() {
                    self.set_status("Voice note sent.");
                } else {
                    self.append_transcript("[voice note not sent: not connected]");
                }
            }
            None => self.append_transcript("[voice note not sent: not connected]"),
        }
    }

    fn toggle_call(&mut self) {
        let Some(commands) = self.chat.live_commands() else {
            self.append_transcript("[not connected: voice call unavailable]");
            return;
        };
        if self.call_active {
            let _ = commands.send(LiveCommand::StopCall);
            self.call_active = false;
            self.append_transcript("Voice call ending.");
        } else {
            let _ = commands.send(LiveCommand::StartCall);
            self.call_active = true;
            self.append_transcript("Voice call (experimental) starting.");
        }
    }

    fn stop_speaking(&mut self) {
        if let Some(commands) = self.chat.live_commands() {
            let _ = commands.send(LiveCommand::StopSpeaking);
        }
    }

    fn do_send(&mut self) {
        let text = self.ui.input.get_value().trim().to_string();
        if text.is_empty() {
            return;
        }
        match self.chat.send(&text) {
            Ok(()) => {
                // Sent and acknowledged by Muse; the message and the
                // reply arrive over the chat subscription.
                self.ui.input.clear();
            }
            Err(e) => {
                // Not sent, and not shown as sent: the input keeps the
                // text so nothing is lost, and the transcript records
                // the outcome as a system note.
                self.append_transcript(&format!("[not sent: {e}] {text}"));
                self.set_status(&format!("Not sent: {e}"));
            }
        }
        self.ui.input.set_focus();
    }
}

/// Whether the whole push-to-talk chord is currently held (Windows
/// only; off Windows it reports held, and toggle mode still works).
#[cfg(windows)]
fn ptt_keys_down() -> bool {
    use windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    unsafe {
        let down = |vk: i32| (GetAsyncKeyState(vk) as u16 & 0x8000) != 0;
        down(0x11) && down(0x12) && down(0x10) && down(0x56) // Ctrl, Alt, Shift, V
    }
}

#[cfg(not(windows))]
fn ptt_keys_down() -> bool {
    true
}

/// A label shown as typed: a lone `&` would underline the next letter.
fn escape(text: &str) -> String {
    text.replace('&', "&&")
}

fn raise(app: &Rc<RefCell<App>>) {
    app.borrow_mut().raise_window();
}

fn install_tray(app: &Rc<RefCell<App>>) -> Option<Tray> {
    let bundle = BitmapBundle::from_svg_data(ICON_SVG, Size::new(16, 16))?;
    let icon = TaskBarIcon::builder()
        .with_icon_bundle(bundle)
        .with_tooltip(APP_NAME)
        .build();
    let menu = Menu::builder().build();
    menu.append(ID_TRAY_SHOW, "Show/Hide", "", ItemKind::Normal);
    menu.append(ID_TRAY_CALL, "Voice call (experimental)", "", ItemKind::Normal);
    menu.append(ID_TRAY_SETTINGS, "Settings...", "", ItemKind::Normal);
    menu.append(ID_TRAY_UPDATE, "Check for Updates", "", ItemKind::Normal);
    menu.append_separator();
    menu.append(ID_TRAY_QUIT, "Quit", "", ItemKind::Normal);
    let mut menu = menu;
    icon.set_popup_menu(&mut menu);

    {
        let a = app.clone();
        icon.on_left_up(move |_| raise(&a));
        let a = app.clone();
        icon.on_left_double_click(move |_| raise(&a));
    }
    {
        let a = app.clone();
        icon.on_menu(move |e| match e.get_id() {
            ID_TRAY_SHOW => {
                let app = a.borrow_mut();
                let shown = app.ui.frame.is_shown();
                app.ui.frame.show(!shown);
                if !shown {
                    app.ui.frame.raise();
                }
            }
            ID_TRAY_CALL => a.borrow_mut().toggle_call(),
            ID_TRAY_SETTINGS => show_settings(&a),
            ID_TRAY_UPDATE => update::check(&a.borrow().ui.frame, ship_shape::ui::CheckTrigger::Manual),
            ID_TRAY_QUIT => {
                a.borrow().ui.frame.close(true);
            }
            _ => {}
        });
    }
    Some(Tray { icon })
}

/// The Settings dialog (modeless, so pairing status can update live):
/// SDK token entry, Pair button, pairing status output, and the stored
/// device-token state (presence only, never values).
fn show_settings(app: &Rc<RefCell<App>>) {
    if app.borrow().settings_status.is_some() {
        return; // already open
    }
    let frame = app.borrow().ui.frame;
    let dialog = Dialog::builder(&frame, "MuseCharm Settings").build();
    let panel = Panel::builder(&dialog).build();

    let token_label = StaticText::builder(&panel)
        .with_label("SDK &token (from gadgets.muse.ai/settings/sdk-tokens):")
        .build();
    let token = TextCtrl::builder(&panel)
        .with_style(TextCtrlStyle::Password)
        .build();
    token.set_name("SDK token");
    let stored_text = match (creds::has_sdk_token(), creds::has_device_tokens()) {
        (true, true) => "SDK token: stored (DPAPI encrypted). Device tokens: stored (DPAPI encrypted).",
        (true, false) => "SDK token: stored (DPAPI encrypted). Device tokens: none stored yet. Choose Pair to pair.",
        (false, true) => "SDK token: not entered yet. Device tokens: stored (DPAPI encrypted).",
        (false, false) => "SDK token: not entered yet. Enter it once here; the app stores it encrypted. Device tokens: none stored.",
    };
    let stored = StaticText::builder(&panel).with_label(stored_text).build();
    let pair = Button::builder(&panel).with_label("&Pair").build();

    // Chat target and voice behaviour (docs/features.md). Non-secret;
    // saved to settings.json by the Save button below.
    let current = settings::CharmSettings::load();
    let chat_name_label = StaticText::builder(&panel)
        .with_label("Side chat &name (blank for main chat):")
        .build();
    let chat_name = TextCtrl::builder(&panel).build();
    chat_name.set_name("Side chat name");
    chat_name.set_value(&current.chat_name);
    let session_label = StaticText::builder(&panel)
        .with_label("Session &ID (blank for main chat; a new ID starts a side chat):")
        .build();
    let session_id = TextCtrl::builder(&panel).build();
    session_id.set_name("Session ID");
    session_id.set_value(&current.session_id);
    let speak = CheckBox::builder(&panel).with_label("S&peak replies aloud").build();
    speak.set_value(current.speak_replies);
    let duplex = CheckBox::builder(&panel)
        .with_label("&Full duplex voice (off = half duplex, the default)")
        .build();
    duplex.set_value(current.full_duplex);
    let ptt = CheckBox::builder(&panel)
        .with_label("Push-to-talk &toggle mode (off = hold to talk)")
        .build();
    ptt.set_value(current.ptt_toggle);
    let updates = CheckBox::builder(&panel).with_label("Check for &updates automatically (once a day)").build();
    updates.set_value(current.check_updates);
    let audio_note = StaticText::builder(&panel)
        .with_label("Microphone and speaker: system default devices. There is no voice picker: the voice is Muse's own, chosen in the Muse app. Push-to-talk is Ctrl+Alt+Shift+V (hold, or toggle per the setting above); the voice call is experimental.")
        .build();
    let idle_label = StaticText::builder(&panel)
        .with_label("Voice call &idle timeout, seconds (default 45):")
        .build();
    let idle_timeout = TextCtrl::builder(&panel).build();
    idle_timeout.set_name("Voice call idle timeout");
    idle_timeout.set_value(&current.voice_idle_timeout_s.to_string());
    let overall_label = StaticText::builder(&panel)
        .with_label("Voice call &overall timeout, seconds (default 300):")
        .build();
    let overall_timeout = TextCtrl::builder(&panel).build();
    overall_timeout.set_name("Voice call overall timeout");
    overall_timeout.set_value(&current.voice_overall_timeout_s.to_string());
    let save = Button::builder(&panel).with_label("Sa&ve settings").build();
    let status_label = StaticText::builder(&panel).with_label("Pairing &status:").build();
    let pair_status = StaticText::builder(&panel)
        .with_label("Choose Pair to use the saved SDK token, or enter a new one first.")
        .build();
    pair_status.set_name("Pairing status");
    let output_label = StaticText::builder(&panel).with_label("Pairing &log:").build();
    let output = TextCtrl::builder(&panel)
        .with_style(TextCtrlStyle::MultiLine | TextCtrlStyle::ReadOnly)
        .build();
    output.set_name("Pairing log");
    let close = Button::builder(&panel).with_label("&Close").build();

    let sizer = BoxSizer::builder(Orientation::Vertical).build();
    sizer.add(&token_label, 0, SizerFlag::Left | SizerFlag::Right | SizerFlag::Top, 5);
    sizer.add(&token, 0, SizerFlag::Expand | SizerFlag::All, 5);
    sizer.add(&stored, 0, SizerFlag::Expand | SizerFlag::All, 5);
    sizer.add(&pair, 0, SizerFlag::All, 5);
    sizer.add(&chat_name_label, 0, SizerFlag::Left | SizerFlag::Right | SizerFlag::Top, 5);
    sizer.add(&chat_name, 0, SizerFlag::Expand | SizerFlag::All, 5);
    sizer.add(&session_label, 0, SizerFlag::Left | SizerFlag::Right | SizerFlag::Top, 5);
    sizer.add(&session_id, 0, SizerFlag::Expand | SizerFlag::All, 5);
    sizer.add(&speak, 0, SizerFlag::All, 5);
    sizer.add(&duplex, 0, SizerFlag::All, 5);
    sizer.add(&ptt, 0, SizerFlag::All, 5);
    sizer.add(&updates, 0, SizerFlag::All, 5);
    sizer.add(&audio_note, 0, SizerFlag::Expand | SizerFlag::All, 5);
    sizer.add(&idle_label, 0, SizerFlag::Left | SizerFlag::Right | SizerFlag::Top, 5);
    sizer.add(&idle_timeout, 0, SizerFlag::Expand | SizerFlag::All, 5);
    sizer.add(&overall_label, 0, SizerFlag::Left | SizerFlag::Right | SizerFlag::Top, 5);
    sizer.add(&overall_timeout, 0, SizerFlag::Expand | SizerFlag::All, 5);
    sizer.add(&save, 0, SizerFlag::All, 5);
    sizer.add(&status_label, 0, SizerFlag::Left | SizerFlag::Right | SizerFlag::Top, 5);
    sizer.add(&pair_status, 0, SizerFlag::Expand | SizerFlag::All, 5);
    sizer.add(&output_label, 0, SizerFlag::Left | SizerFlag::Right | SizerFlag::Top, 5);
    sizer.add(&output, 1, SizerFlag::Expand | SizerFlag::All, 5);
    sizer.add(&close, 0, SizerFlag::All, 5);
    panel.set_sizer(sizer, true);
    let dlg_sizer = BoxSizer::builder(Orientation::Vertical).build();
    dlg_sizer.add(&panel, 1, SizerFlag::Expand, 0);
    dialog.set_sizer_and_fit(dlg_sizer, true);
    dialog.set_size(Size::new(560, 640));

    {
        let status_ctrl = pair_status;
        save.on_click(move |_| {
            let typed = token.get_value();
            if !typed.trim().is_empty() {
                if let Err(e) = creds::store_sdk_token(&typed) {
                    status_ctrl.set_label(&escape(&format!("Could not save SDK token: {e}")));
                    token.set_focus();
                    return;
                }
                token.clear();
                stored.set_label("SDK token stored encrypted. Leave the token field blank to use it.");
            }
            let updated = settings::CharmSettings {
                chat_name: chat_name.get_value().trim().to_string(),
                session_id: session_id.get_value().trim().to_string(),
                speak_replies: speak.get_value(),
                full_duplex: duplex.get_value(),
                ptt_toggle: ptt.get_value(),
                voice_idle_timeout_s: idle_timeout
                    .get_value()
                    .trim()
                    .parse()
                    .unwrap_or(45),
                voice_overall_timeout_s: overall_timeout
                    .get_value()
                    .trim()
                    .parse()
                    .unwrap_or(300),
                check_updates: updates.get_value(),
                last_update_check: settings::CharmSettings::load().last_update_check,
            };
            match updated.save() {
                Ok(()) => status_ctrl.set_label("Settings saved."),
                Err(e) => status_ctrl.set_label(&escape(&format!("Could not save settings: {e}"))),
            }
        });
    }

    {
        let mut a = app.borrow_mut();
        a.settings_status = Some(pair_status);
        a.settings_pair_output = Some(output);
    }
    {
        let (a, token_ctrl, status_ctrl) = (app.clone(), token, pair_status);
        pair.on_click(move |_| {
            // Token path: a newly typed token wins (and is stored,
            // DPAPI-encrypted, for next time); otherwise the stored
            // token is used. Brandon enters it once, in the app only.
            let typed = token_ctrl.get_value();
            let sdk_token = if !typed.trim().is_empty() {
                // Full SDK-format validation (48 characters, SDK
                // character rules): a truncated paste is refused
                // here with the reason, never stored, never paired
                // with. Only the length is logged, never the value.
                let token = match creds::validate_sdk_token(&typed) {
                    Ok(token) => token,
                    Err(e) => {
                        log_line(&format!(
                            "pair refused: typed SDK token invalid (len {})",
                            typed.trim().chars().count()
                        ));
                        status_ctrl.set_label(&escape(&e));
                        token_ctrl.set_focus();
                        return;
                    }
                };
                if let Err(e) = creds::store_sdk_token(&token) {
                    status_ctrl.set_label(&escape(&format!("Could not store the SDK token: {e}")));
                    return;
                }
                token_ctrl.clear();
                stored.set_label("SDK token stored encrypted. Leave the token field blank to use it.");
                token
            } else if let Some(stored) = creds::load_sdk_token() {
                // A token stored by an older, laxer build may be a
                // truncated paste; refuse it the same way rather
                // than pairing with a token that cannot work.
                match creds::validate_sdk_token(&stored) {
                    Ok(token) => token,
                    Err(e) => {
                        log_line(&format!(
                            "pair refused: stored SDK token invalid (len {})",
                            stored.trim().chars().count()
                        ));
                        status_ctrl.set_label(&escape(&e));
                        token_ctrl.set_focus();
                        return;
                    }
                }
            } else {
                status_ctrl.set_label("Enter your SDK token first (it starts with mgst_). It is stored encrypted.");
                token_ctrl.set_focus();
                return;
            };
            let mut app = a.borrow_mut();
            // Pair always starts a fresh pairing: any previous run
            // (still advertising, finished, or failed) is stopped
            // first. Before this, the first Pair press latched for
            // the whole app run and every later press just said
            // "already advertising", even after the phone had
            // disconnected or provisioning had failed.
            if let Some(old) = app.ble.take() {
                old.stop();
            }
            let sender = app.ble_sender.clone();
            match ble::start_pairing(sdk_token, sender) {
                Ok(handle) => {
                    app.ble = Some(handle);
                    status_ctrl.set_label("Pairing started. In the Muse phone app: Settings, Devices, Add Device.");
                }
                Err(e) => status_ctrl.set_label(&escape(&format!("Pairing failed to start: {e}"))),
            }
        });
    }
    close.on_click(move |_| dialog.end_modal(0));
    token.set_focus();
    log_line("settings dialog opened");
    dialog.show_modal();
    let mut app = app.borrow_mut();
    app.settings_status = None;
    app.settings_pair_output = None;
    drop(app);
    dialog.destroy();
}

/// A synthetic SDK-format token for the headless self-tests (dev
/// only): valid in shape (48 chars, legal final character), not a
/// real credential. Pairing with it can never complete; it only
/// proves the advertising path starts.
fn selftest_token() -> String {
    format!("mgst_{}A", "s".repeat(42))
}

fn main() {
    log_line("musecharm process started (pre-wx)");

    // Headless pairing self-test (dev only, never user-facing):
    // `musecharm.exe --pair-selftest` runs the exact BLE pairing path
    // the Settings Pair button runs (ble::start_pairing) without the
    // GUI, because wxWidgets cannot initialise in the non-interactive
    // session used for remote launches on DeskNasBox. Token comes from
    // MUSECHARM_SDK_TOKEN (a dummy in tests; only its length is logged).
    if std::env::args().any(|a| a == "--pair-selftest") {
        let token = std::env::var("MUSECHARM_SDK_TOKEN")
            .unwrap_or_else(|_| selftest_token());
        let (sender, receiver) = channel::<BleEvent>();
        std::thread::spawn(move || {
            while let Ok(event) = receiver.recv() {
                log_line(&format!("selftest event: {event:?}"));
            }
        });
        match ble::start_pairing(token, sender) {
            Ok(_handle) => {
                log_line("selftest: ble::start_pairing returned Ok; advertising for 20s");
                std::thread::sleep(std::time::Duration::from_secs(20));
                log_line("selftest: done");
            }
            Err(e) => log_line(&format!("selftest: start_pairing failed: {e}")),
        }
        return;
    }
    // Headless post-pairing diagnostic: stored-state presence plus a
    // real connect/register/disconnect when tokens exist. No chat is
    // sent and tokens are never refreshed or deleted. Lines go to
    // the log file (and stdout where a console is attached).
    if std::env::args().any(|a| a == "--diag") {
        for line in live::diag() {
            log_line(&format!("diag: {line}"));
            println!("diag: {line}");
        }
        return;
    }
    // Headless update check (install verification): the same ship-shape
    // config and Forgejo lookup as the in-app check, logged, no dialogs.
    if std::env::args().any(|a| a == "--update-check") {
        log_line(&format!("update check: {}", update::check_headless()));
        return;
    }
    let _ = wxdragon::main(|_| {
        log_line("musecharm closure entered");
        let frame = Frame::builder()
            .with_title(APP_NAME)
            .with_size(Size::new(680, 560))
            .build();
        ship_shape::ui::bring_to_front_after_update(&frame);
        let status_bar = frame.create_status_bar(1, 0x10131, ID_ANY as i32, "statusBar");
        status_bar.raise();
        let panel = Panel::builder(&frame).build();

        // wxMSW names a control after the label created just before it;
        // set_name makes the names explicit for NVDA either way.
        let status_label = StaticText::builder(&panel).with_label("Connection &status:").build();
        let status = StaticText::builder(&panel).with_label("").build();
        status.set_name("Connection status");
        let transcript_label = StaticText::builder(&panel).with_label("Chat &transcript:").build();
        let transcript = TextCtrl::builder(&panel)
            .with_style(TextCtrlStyle::MultiLine | TextCtrlStyle::ReadOnly | TextCtrlStyle::WordWrap)
            .build();
        transcript.set_name("Chat transcript");
        let input_label = StaticText::builder(&panel).with_label("&Message:").build();
        let input = TextCtrl::builder(&panel)
            .with_style(TextCtrlStyle::ProcessEnter)
            .build();
        input.set_name("Message");
        let send = Button::builder(&panel).with_label("&Send").build();
        send.set_default();
        let settings_button = Button::builder(&panel).with_label("Se&ttings...").build();
        let voice_note = Button::builder(&panel).with_label("Voice &note").build();
        let voice_call = Button::builder(&panel)
            .with_label("Voice &call (experimental)")
            .build();
        let stop_speaking = Button::builder(&panel).with_label("Stop spea&king").build();

        let sizer = BoxSizer::builder(Orientation::Vertical).build();
        sizer.add(&status_label, 0, SizerFlag::Left | SizerFlag::Right | SizerFlag::Top, 5);
        sizer.add(&status, 0, SizerFlag::Expand | SizerFlag::All, 5);
        sizer.add(&transcript_label, 0, SizerFlag::Left | SizerFlag::Right | SizerFlag::Top, 5);
        sizer.add(&transcript, 1, SizerFlag::Expand | SizerFlag::All, 5);
        sizer.add(&input_label, 0, SizerFlag::Left | SizerFlag::Right | SizerFlag::Top, 5);
        let row = BoxSizer::builder(Orientation::Horizontal).build();
        row.add(&input, 1, SizerFlag::Expand | SizerFlag::All, 5);
        row.add(&send, 0, SizerFlag::All, 5);
        row.add(&settings_button, 0, SizerFlag::All, 5);
        sizer.add_sizer(&row, 0, SizerFlag::Expand, 0);
        let voice_row = BoxSizer::builder(Orientation::Horizontal).build();
        voice_row.add(&voice_note, 0, SizerFlag::All, 5);
        voice_row.add(&voice_call, 0, SizerFlag::All, 5);
        voice_row.add(&stop_speaking, 0, SizerFlag::All, 5);
        sizer.add_sizer(&voice_row, 0, SizerFlag::Expand, 0);
        panel.set_sizer(sizer, true);

        // Menu bar: File > Settings, Quit.
        let file_menu = Menu::builder().build();
        file_menu.append(ID_MENU_SETTINGS, "Se&ttings...", "", ItemKind::Normal);
        file_menu.append(ID_MENU_UPDATE, "Check for &Updates", "", ItemKind::Normal);
        file_menu.append_separator();
        file_menu.append(ID_MENU_QUIT, "&Quit", "", ItemKind::Normal);
        let mut bar = MenuBar::builder();
        bar = bar.append(file_menu, "&File");
        frame.set_menu_bar(bar.build());

        let (ble_sender, ble_events) = channel::<BleEvent>();
        let (hotkey_sender, hotkey_events) = channel::<Hotkey>();
        let hotkeys = match (
            wx_utils::shortcuts::KeyChord::parse(HOTKEY_CHORD),
            wx_utils::shortcuts::KeyChord::parse(PTT_CHORD),
        ) {
            (Some(raise_chord), Some(ptt_chord)) => {
                let (handle, _failed) = wx_utils::global_hotkeys::GlobalHotkeys::register(
                    vec![(raise_chord, Hotkey::Raise), (ptt_chord, Hotkey::Ptt)],
                    move |hotkey| {
                        let _ = hotkey_sender.send(hotkey);
                    },
                );
                handle
            }
            _ => None,
        };

        let paired = creds::has_device_tokens();
        let (live_sender, live_events) = channel::<LiveEvent>();
        let mut chat = ChatService::new(paired);
        let live_handle = live::start(live_sender.clone());
        chat.attach_live(live_handle);
        let app = Rc::new(RefCell::new(App {
            ui: Ui { frame, status, transcript, input, tray: None },
            chat,
            ble_events,
            ble_sender,
            hotkey_events,
            _hotkeys: hotkeys,
            ble: None,
            settings_status: None,
            settings_pair_output: None,
            live_events,
            live_sender,
            recorder: None,
            ptt_hold: false,
            call_active: false,
            reply_text: String::new(),
            reply_open: false,
            update_due: {
                let s = settings::CharmSettings::load();
                if s.check_updates && update::daily_check_due(s.last_update_check, update::now()) {
                    Some(std::time::Instant::now() + UPDATE_DELAY)
                } else {
                    None
                }
            },
        }));

        log_line("musecharm controls built");
        let tray = install_tray(&app);
        app.borrow_mut().ui.tray = tray;
        log_line("musecharm tray installed (or skipped)");

        {
            let a = app.clone();
            send.on_click(move |_| a.borrow_mut().do_send());
            let a = app.clone();
            input.on_enter_pressed(move |_| a.borrow_mut().do_send());
            let a = app.clone();
            voice_note.on_click(move |_| {
                let mut app = a.borrow_mut();
                if app.recorder.is_some() {
                    app.stop_recording();
                } else {
                    app.start_recording();
                }
            });
            let a = app.clone();
            voice_call.on_click(move |_| a.borrow_mut().toggle_call());
            let a = app.clone();
            stop_speaking.on_click(move |_| a.borrow_mut().stop_speaking());
            let a = app.clone();
            settings_button.on_click(move |_| show_settings(&a));
            let a = app.clone();
            frame.on_menu(move |e| match e.get_id() {
                ID_MENU_SETTINGS => show_settings(&a),
                ID_MENU_UPDATE => update::check(&a.borrow().ui.frame, ship_shape::ui::CheckTrigger::Manual),
                ID_MENU_QUIT => a.borrow().ui.frame.close(true),
                _ => {}
            });
        }

        let timer = Timer::new(&frame);
        {
            let a = app.clone();
            timer.on_tick(move |_| a.borrow_mut().poll());
        }
        timer.start(POLL_MS, false);
        // Keep the timer alive for the app's lifetime.
        std::mem::forget(timer);

        {
            let mut a = app.borrow_mut();
            a.refresh_status();
            a.append_transcript("MuseCharm started.");
            let status = a.chat.status_text();
            a.append_transcript(&status);
        }
        frame.show(true);
        frame.centre();
        input.set_focus();
        log_line("musecharm main window created and shown");

        // Headless self-test (dev only, env-gated, never user-facing):
        // MUSECHARM_SELFTEST=pair starts BLE pairing exactly as the
        // Settings Pair button does, using MUSECHARM_SDK_TOKEN (a dummy
        // in tests; the value is never logged). Proves the app itself
        // advertises the GATT setup service on DeskNasBox.
        if std::env::var("MUSECHARM_SELFTEST").as_deref() == Ok("pair") {
            let token = std::env::var("MUSECHARM_SDK_TOKEN")
                .unwrap_or_else(|_| selftest_token());
            let mut a = app.borrow_mut();
            let sender = a.ble_sender.clone();
            match ble::start_pairing(token, sender) {
                Ok(handle) => {
                    a.ble = Some(handle);
                    log_line("selftest: pairing started from app");
                }
                Err(e) => log_line(&format!("selftest: pairing failed to start: {e}")),
            }
        }
    });
}
