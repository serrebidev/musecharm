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
//! Nothing here fakes a connection: until pairing stores device tokens
//! and the live session transport lands, chat sends report the exact
//! state (see `chat.rs`). All on Windows: no WSL, no sidecar.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ble;
mod chat;
mod creds;
mod settings;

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

const APP_NAME: &str = "MuseCharm";
const ICON_SVG: &[u8] = include_bytes!("../assets/musecharm.svg");
const HOTKEY_CHORD: &str = "Ctrl+Alt+Shift+M";
const POLL_MS: i32 = 200;

const ID_TRAY_SHOW: Id = ID_HIGHEST + 101;
const ID_TRAY_SETTINGS: Id = ID_HIGHEST + 102;
const ID_TRAY_QUIT: Id = ID_HIGHEST + 103;
const ID_MENU_SETTINGS: Id = ID_HIGHEST + 111;
const ID_MENU_QUIT: Id = ID_HIGHEST + 112;

/// Appends a line to the launch log when MUSECHARM_LOG names a file.
/// Used as headless launch evidence on DeskNasBox; never logs secrets.
fn log_line(line: &str) {
    if let Ok(path) = std::env::var("MUSECHARM_LOG") {
        use std::io::Write as _;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{line}");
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

struct App {
    ui: Ui,
    chat: ChatService,
    ble_events: Receiver<BleEvent>,
    ble_sender: Sender<BleEvent>,
    hotkey_events: Receiver<()>,
    _hotkeys: Option<wx_utils::global_hotkeys::GlobalHotkeys>,
    ble: Option<ble::BlePairing>,
    settings_status: Option<StaticText>,
    settings_pair_output: Option<TextCtrl>,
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
        while let Ok(()) = self.hotkey_events.try_recv() {
            self.raise_window();
        }
        while let Ok(event) = self.ble_events.try_recv() {
            match event {
                BleEvent::Log(line) => {
                    log_line(&line);
                    if let Some(out) = &self.settings_pair_output {
                        out.append_text(&format!("{line}\n"));
                    }
                }
                BleEvent::Provisioned => {
                    self.chat.paired = true;
                    self.refresh_status();
                    self.append_transcript("Pairing complete. Device tokens stored (DPAPI).");
                    if let Some(out) = &self.settings_pair_output {
                        out.append_text("Pairing complete. Device tokens stored.\n");
                    }
                    if let Some(status) = &self.settings_status {
                        status.set_label("Paired. Device tokens stored.");
                    }
                }
                BleEvent::Failed(line) => {
                    log_line(&line);
                    if let Some(out) = &self.settings_pair_output {
                        out.append_text(&format!("{line}\n"));
                    }
                    if let Some(status) = &self.settings_status {
                        status.set_label(&escape(&line));
                    }
                }
            }
        }
    }

    fn do_send(&mut self) {
        let text = self.ui.input.get_value().trim().to_string();
        if text.is_empty() {
            return;
        }
        match self.chat.send(&text) {
            Ok(reply) => {
                self.append_transcript(&format!("You: {text}"));
                self.append_transcript(&format!("Muse: {reply}"));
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
    menu.append(ID_TRAY_SETTINGS, "Settings...", "", ItemKind::Normal);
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
                let mut app = a.borrow_mut();
                let shown = app.ui.frame.is_shown();
                app.ui.frame.show(!shown);
                if !shown {
                    app.ui.frame.raise();
                }
            }
            ID_TRAY_SETTINGS => show_settings(&a),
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
    let audio_note = StaticText::builder(&panel)
        .with_label("Microphone and speaker: system default. Device choice arrives with the voice slice. There is no voice picker: the voice is Muse's own, chosen in the Muse app.")
        .build();
    let save = Button::builder(&panel).with_label("Sa&ve settings").build();
    let status_label = StaticText::builder(&panel).with_label("Pairing &status:").build();
    let pair_status = StaticText::builder(&panel)
        .with_label("Not pairing. Enter your SDK token and choose Pair.")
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
    sizer.add(&audio_note, 0, SizerFlag::Expand | SizerFlag::All, 5);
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
            let updated = settings::CharmSettings {
                chat_name: chat_name.get_value().trim().to_string(),
                session_id: session_id.get_value().trim().to_string(),
                speak_replies: speak.get_value(),
                full_duplex: duplex.get_value(),
                ptt_toggle: ptt.get_value(),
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
            let typed = token_ctrl.get_value().trim().to_string();
            let sdk_token = if !typed.is_empty() {
                if !(typed.starts_with("mgst_") && typed.len() > 10) {
                    status_ctrl.set_label("That does not look like an SDK token (it starts with mgst_).");
                    token_ctrl.set_focus();
                    return;
                }
                if let Err(e) = creds::store_sdk_token(&typed) {
                    status_ctrl.set_label(&escape(&format!("Could not store the SDK token: {e}")));
                    return;
                }
                token_ctrl.clear();
                typed
            } else if let Some(stored) = creds::load_sdk_token() {
                stored
            } else {
                status_ctrl.set_label("Enter your SDK token first (it starts with mgst_). It is stored encrypted.");
                token_ctrl.set_focus();
                return;
            };
            let mut app = a.borrow_mut();
            if app.ble.is_some() {
                status_ctrl.set_label("Pairing is already advertising.");
                return;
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
    {
        let a = app.clone();
        close.on_click(move |_| {
            let mut app = a.borrow_mut();
            app.settings_status = None;
            app.settings_pair_output = None;
            drop(app);
            dialog.destroy();
        });
    }
    dialog.show(true);
    token.set_focus();
    log_line("settings dialog opened");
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
            .unwrap_or_else(|_| "mgst_selftest_dummy".to_string());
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
    let _ = wxdragon::main(|_| {
        log_line("musecharm closure entered");
        let frame = Frame::builder()
            .with_title(APP_NAME)
            .with_size(Size::new(680, 560))
            .build();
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
        panel.set_sizer(sizer, true);

        // Menu bar: File > Settings, Quit.
        let file_menu = Menu::builder().build();
        file_menu.append(ID_MENU_SETTINGS, "Se&ttings...", "", ItemKind::Normal);
        file_menu.append_separator();
        file_menu.append(ID_MENU_QUIT, "&Quit", "", ItemKind::Normal);
        let mut bar = MenuBar::builder();
        bar = bar.append(file_menu, "&File");
        frame.set_menu_bar(bar.build());

        let (ble_sender, ble_events) = channel::<BleEvent>();
        let (hotkey_sender, hotkey_events) = channel::<()>();
        let hotkeys = match wx_utils::shortcuts::KeyChord::parse(HOTKEY_CHORD) {
            Some(chord) => {
                let (handle, _failed) = wx_utils::global_hotkeys::GlobalHotkeys::register(
                    vec![(chord, ())],
                    move |_| {
                        let _ = hotkey_sender.send(());
                    },
                );
                handle
            }
            None => None,
        };

        let paired = creds::has_device_tokens();
        let app = Rc::new(RefCell::new(App {
            ui: Ui { frame, status, transcript, input, tray: None },
            chat: ChatService::new(paired),
            ble_events,
            ble_sender,
            hotkey_events,
            _hotkeys: hotkeys,
            ble: None,
            settings_status: None,
            settings_pair_output: None,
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
            settings_button.on_click(move |_| show_settings(&a));
            let a = app.clone();
            frame.on_menu(move |e| match e.get_id() {
                ID_MENU_SETTINGS => show_settings(&a),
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
                .unwrap_or_else(|_| "mgst_selftest_dummy".to_string());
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
