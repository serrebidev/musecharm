# MuseCharm features: what the SDK actually supports

Researched 2026-12-13 from the Muse Gadgets SDK (`facebookincubator/muse-gadget-sdk`, Linux client and `protocols/`), Meta's Muse Charm announcement, and community gadgets built on the SDK. Every "Build now" item is verified against a named SDK source. Anything the sources do not support is listed as dropped, not assumed.

Scope lock, unchanged: MuseCharm registers no `system.run`, no `file.read`, no `file.write`, ever. The upstream Linux client registers all three by default (`linux/src/musegadget/executor.py`, `COMMAND_SPECS`); MuseCharm deliberately does not.

Note on sources: `meta.com/muse-charm` was unreachable from the research VM (fetch refused, no HTTP status). The hardware-Charm facts below come from Meta's Newsroom announcement instead: "Meet Muse Charm, the First Device Made Just for Your Muse", about.fb.com, 2026-12-03.

## What the official Muse Charm is (reference only)

Meta's hardware Charm is a $299 keychain device: press the fingerprint button, say or show what you want, and the same Muse you use in the app handles it. 2-inch OLED showing a customizable avatar (name, look, voice are user-chosen), front 5 MP and rear 9 MP cameras that capture only when asked, speaker and microphones, Verizon 5G plus Wi-Fi, up to 24 hours battery. MuseCharm is a Windows desktop equivalent built on the Gadgets SDK: it copies the interaction model (one button, talk, Muse handles it), not the hardware.

## (a) Build now

### Connection core

- Noise session to the user's Muse VM: WebSocket `wss://<noise_host>/v1/noise?vm_id=<vm_id>`, per-VM bearer from `fetch_vms`, Noise XX handshake, then a long-lived `POST /api/gadget/control` stream (Gadget API service 6) carrying LE-u32 length-prefixed JSON. Source: `linux/AGENTS.md` "Talking to the Muse"; `linux/src/musegadget/link_client.py` (`CONTROL_PATH = "/api/gadget/control"`).
- Register as `device_family: "gadget"`, with `model_id` and `metadata.model_name` in `link.register`. Source: `protocols/DEVICE.md`.
- Reconnect with backoff, device-token rotation, and handling of `link.unpaired` / `node.unpaired` (Muse removed the device: stop, say so, offer re-pair). Sources: `linux/src/musegadget/service.py`; `link_client.py` (unpaired event handling).
- Connection status in the window and tray: connecting, connected, reconnecting, unpaired. This is local UI over the session state above; the SDK service model is exactly this reconnect loop.
- Muse's own name: read once per session from the Gadget API (`/api/gadget/me`, `muse_name`) and use it in the window title and spoken prompts instead of a hardcoded "Muse". Source: `link_client.py` `_read_muse_name()`.

### Text chat

- Send user messages with `POST /chat/stream` on the same Noise session, `device_id` set to the node id, `output_modality: "text"`. The response is only an ack (`message_id`); the reply itself arrives over the chat subscription, not in the POST response. Sources: `linux/AGENTS.md`; `link_client.py` `send_chat()`.
- Chat target selection, main vs side chats: supported, and the field is `session_id`. No `session_id` means the main chat. A `session_id` Muse has not seen starts a new side chat; reusing one keeps posting into that side chat. `chat_id` is not an API field and is ignored. Sources: `link_client.py` `send_chat()` docstring; `linux/README.md` "Hack and extend it" (`send-user-msg --session-id`, `musegadget chat --session-id`).
- Streaming replies in the transcript: subscribe with `POST /chat/subscribe` (NDJSON events). Turn events include `delta.message_start`, `delta.text_append`, `delta.message_done`, `message.assistant`, plus `message.user`, and activity events carrying `activity_code` / `activity_text` (what Muse is doing right now). Sources: `link_client.py` `subscribe_chat()`; `linux/src/musegadget/muse_turn.py` (`_MESSAGE_EVENTS`, `MuseTurn`).
- Live incoming messages while connected: the same subscription shows user messages and assistant replies sent from the phone or web app while the gadget is connected. This is how the SDK's own terminal chat works. Source: `linux/README.md` (terminal chat section).
- Follow-ups while Muse is still replying: the terminal chat sends them in typing order, waiting only for each send ack; Muse decides whether to combine them. MuseCharm's input box stays enabled during a reply for the same reason. Source: `linux/README.md` (terminal chat section).
- Recent history on open: `GET /chat/history?limit=N` works with device credentials only on servers that enable those device-token operations, so treat it as best-effort: if it returns 403, start with an empty transcript and rely on the live subscription. Source: `linux/README.md` "History and user-VM files".

### Voice

- Push-to-talk voice notes: record, then send the clip as a WAV item on `/chat/stream` (`send_voice()`, at most 2 MiB of WAV). Muse transcribes it server-side and replies in the chat. An optional text instruction can ride along. Source: `link_client.py` `send_voice()`.
- Spoken replies for text and voice-note turns (TTS): send the turn with `output_modality: "voice"`, then fetch the reply audio with `GET /api/voice/tts-stream?message_id=<reply id>` (fallback path `/voice/tts-stream`), which streams MP3. This only works for voice-modality replies; a text-modality reply has no TTS stream. Sources: `link_client.py` `stream_tts()` and `send_chat()`; `linux/tests/test_link_client.py` (both paths asserted).
- Short plain replies for spoken turns: pass the `device="mcu-wearable"` hint on a chat or voice request and Muse answers in short plain sentences, better for listening. Per-request only; it does not change device identity or modality. Sources: `link_client.py` `send_chat()` / `send_voice()`; `linux/README.md`.
- Realtime voice calls (experimental in the SDK, build in v1 but flag it as such): a second, voice-only Noise connection (it never opens the control stream and never sends `link.register`), `POST /voice/realtime`, PCM16LE mono 24 kHz up in frames of up to 960 samples every 40 ms, reply audio back on the same stream, server-side endpointing (no manual commit), and explicit `POST /voice/end-call` on every exit path. Client defaults in the reference: 45 s inactivity and 300 s overall timeout, both adjustable. Sources: `linux/README.md` "Realtime voice"; `linux/AGENTS.md` "Realtime voice"; `linux/src/musegadget/voice_call.py`.
- Barge-in: on speech-start, flush playback and fence the interrupted response's IDs so its remaining audio never plays; only replies to the latest input play. Half duplex is the default (mic gated during playback plus a short tail); full duplex is an option for headphone users. Sources: `linux/README.md`; `link_client.py` / `voice_gate.py` per `linux/AGENTS.md` module map.
- Say-goodbye hang-up: right after call admission, offer `hatch.voice.capability.offer` with `end_call_stop: 1`; if the VM supports it, a `session_control` stop on the call's stream ends the call when the user says goodbye. A VM that does not know the key ignores the offer, so the push-to-talk button and the idle timer remain the reliable hang-up. Source: `linux/README.md` "Server compatibility"; `linux/AGENTS.md`.
- Call targeting: a realtime call can carry a `thread_id` in its admission record to target a particular conversation. Resume and session-ID targeting are not supported; every invocation is a fresh call. Source: `linux/README.md` "Realtime voice".
- No voice choice on the gadget side: the SDK has no voice-selection API for gadgets (no voice id/name parameter anywhere in `link_client.py`, `voice_call.py`, or the ESP32 settings headers). The voice is Muse's own, chosen in the Muse app. Do not build a voice picker.

### Images (user-initiated only)

- Attach a picture to a chat turn: `send_image()` posts JPEG, PNG, GIF or WebP, at most 2 MiB, as an image item on `/chat/stream` with an optional text question. In MuseCharm this is an explicit "Attach image" action (file picker or paste), never automatic capture. Source: `link_client.py` `send_image()`; `linux/README.md` (`send-user-msg --image`).

### Commands Muse can invoke on the gadget (the whole list)

Registration is the attack surface, so this list is closed. Adding a command is a deliberate code change, per `linux/AGENTS.md` "Adding a command".

- `device.health`: uptime, load, memory, disk, temperature, software version. No parameters. Source: `linux/src/musegadget/executor.py` `COMMAND_SPECS`.
- `device.guide`: returns MuseCharm's usage guide as Markdown (`{"format": "markdown", "guide": ...}`): what the app is, its controls, its limits. It is the sole runtime discovery entry point and teaches Muse when to use `charm.notify` and `device.health`. Source: `protocols/DEVICE.md`; `linux/src/musegadget/device_guide.py`.
- `charm.notify` (ours, following the community pattern): one required text parameter; MuseCharm shows it in the transcript and notification area and, if enabled, speaks it. This is how Muse reaches the user on the gadget: reminders and messages Muse decides to send. The pattern is proven by Lux Watch's `watch.notify`, registered the same way in `link.register` and answered over `link.invoke`. Sources: `linux/AGENTS.md` "Adding a command"; Lux Watch README, "Muse can reach the watch".

Explicitly not registered: `system.run`, `file.read`, `file.write` (upstream defaults, rejected by scope), and no owner-defined drop-in commands from disk (the upstream `commands.d` mechanism is not shipped).

### Proactive messages: what is actually supported

There is no notification push on the control stream in the upstream SDK. The control stream carries only `link.register`, `link.result`, `link.invoke`, `link.unpaired`, and `link.error_report` (`linux/AGENTS.md`; `protocols/ERROR_REPORT.md`). Proactive reach works two other ways, both built above:

1. Chat subscription: while connected, `/chat/subscribe` delivers live chat events, including messages Muse sends in the targeted chat and messages sent from phone or web. MuseCharm surfaces these in the transcript and, optionally, speaks them.
2. `charm.notify` invocations: Muse can invoke the registered notify command when it decides to (for example a reminder it set). Delivery needs the link up; there is no store-and-forward in the SDK.

Crash reporting: after a run that ended in an exception, the next registration may send one `link.error_report` naming the exception type and where it was raised, never its message. Optional, and off if the user prefers. Source: `protocols/ERROR_REPORT.md`; `linux/AGENTS.md`.

### Desktop shell (local, no SDK surface needed)

- Tray icon with connection state, show/hide window, start/stop voice call, quit.
- Global push-to-talk hotkey (hold to talk a voice note; separate binding to start/stop a realtime call), configurable in settings.
- Settings: SDK token entry and pairing (BLE pairing v5, `confirm_app`, 10-minute window opened only by an explicit local action), chat target (main chat or a named side chat, with its `session_id` shown), speak-replies toggle, half/full duplex toggle, mic/speaker device choice (local audio stack, not an SDK surface).
- Signed in-app updater (project requirement, follows BlindFB's ship-shape + minisign pattern; not an SDK feature).

## (b) Later / not applicable

- Avatar display and avatar clips: the SDK has avatar surfaces (ESP32 avatar face, `protocols/PIXEL_AVATAR.md`; Lux Watch's `avatar.set_clips`), but an animated avatar is visual-only, adds nothing for an NVDA user, and the desktop window is a transcript, not a character stage. Later, optional, purely cosmetic.
- Video calls: the SDK supports them (`linux/src/musegadget/video_call.py`, `rtc/`: JOIN over Noise, SRTP media, Opus audio, Muse's H.264 video at about 1 Mbit/s), but the video is Muse's picture on a screen; not applicable to a screen-reader-first desktop charm. The audio-only realtime path covers the need.
- Receiving pictures from Muse (`display.draw_file` / `display.draw_url` in Lux Watch, backed by `GET /fs/raw/...` on the VM): real in the SDK (`linux/README.md` "History and user-VM files"), but it is a visual display feature and sits next to file access MuseCharm keeps out of scope. Later only if a text-described equivalent is wanted.
- Wake word ("Hey Muse"): the SDK's detector is a native library built for Linux and ESP32 (`linux/src/musegadget/wakeword.py`, `wakeword/`), off by default even there, with no Windows build in the SDK. Push-to-talk is the v1 trigger. Later if a Windows detector exists.
- BLE-only protocol features (UI streaming and touch-back in `protocols/UI.md`, BLE HID, sealed BLE commands in `protocols/mgcommands.h`): these serve phone-to-gadget screen streaming on ESP32 panels. BLE in MuseCharm is pairing only; the session runs over the network.
- Hardware-Charm-only features: fingerprint unlock, 5G, cameras that capture on a button press, battery and motion reactions, outfits and animations. No equivalent hardware on a Windows PC, and no SDK surface for them in the Linux/Windows-class client.
- Gadget camera streaming to Muse: the SDK's camera flow is a phone streaming its camera to a gadget's screen (`protocols/VIDEO.md`, iOS test app), the reverse direction. The only gadget-to-Muse image path is the user-attached still in `send_image()`, already in Build now.
- Self-hosted or third-party brains: community forks replace Muse's backend or TTS (self-host musehost, BYO STT/chat/TTS stacks). Out of scope: MuseCharm talks directly to the user's own Muse service only.

## Community gadgets: what they added that the docs do not emphasize

- Lux Watch (Wear OS, `arvindavidson/lux-watch`): the model citizen for MuseCharm's design. Voice notes at 16 kHz sent as ESP32 boards send them, replies streamed into an on-watch chat over `/chat/subscribe`, optional read-aloud of replies starting at the first sentence, live calls as a separate mode on a second Noise connection, an "own chat" side chat dedicated to the gadget's talks, and custom registered commands (`watch.notify`, `avatar.set_clips`, `display.draw_file`, `display.draw_url`) as the way Muse reaches the device. Its README is explicit that live calls and the own chat follow the SDK's October 2026 additions and were tested only against fakes.
- reSpeaker XVF3800 port (Seeed wiki, fork by KasunThushara): hold for a voice note, tap for a live call, and a hard lesson on TTS: on ESP32, spoken replies are bring-your-own (AssemblyAI or Groq Orpheus keys in firmware config); the phone app has no TTS setting and the app side shows replies as text. The Linux client is better off: `stream_tts()` is implemented there.
- dan1t0/muse-esp32-unchained and the TTS write-ups around it: confirms from the firmware side that `start_tts()` in `esp32/components/muse/muse_chat_session.cpp` is a hook the builder must fill, and that speech recognition is Muse-side while speech output is the gadget's problem on the voice-note path.
- AIPI Lite "Hey Muse" build (`smoking-buddha/aipi-lite-hey-muse`): stock SDK firmware compiled with realtime voice and the wake word switched on, plus one patch so the wake word starts a call. Shows wake word is a build-time option, not a runtime feature.
- esp32-thinks (`raullenchai/esp32-thinks`): replaces STT, chat and TTS with separate OpenAI-compatible endpoints and synthesizes replies sentence by sentence as they stream. Interesting technique (sentence-chunked TTS lowers latency), wrong architecture for MuseCharm, which stays on Muse's own service and its `tts-stream`.

## Accessibility implications for NVDA users

- Everything Muse says must exist as text first. The transcript is the primary surface: streamed deltas append live (`muse_turn.py` event model), activity text ("Muse is working on...") is shown as a status line, and final replies replace streamed text in place. Audio is always a second channel, never the only one.
- Spoken replies must be interruptible and optional. Barge-in flushing is an SDK behavior, not a nicety: a screen-reader user cannot skim audio, so stop-speaking must be one keystroke, and the speak-replies toggle must be reachable without starting a call.
- Voice input must confirm what was heard. Voice notes are transcribed server-side and the transcript appears as the user's own message in the chat; the user must be able to read that transcript with NVDA before treating the turn as sent correctly. Realtime calls need the same: show the live turn text in the transcript as events arrive.
- State changes must be announced in text, not by sound or icon alone: connecting, connected, reconnecting, unpaired, mic open, mic gated during playback (half duplex), call admitted, call ended and why (idle timeout, overall timeout, goodbye stop, error). Tray icon state needs a text equivalent in the window and in the tray tooltip.
- Push-to-talk must be keyboard-complete: global hotkey from any window, a hold-to-talk and a toggle mode (holding a key is not possible for every user), and no action that exists only as a tray right-click or a button without a label.
- Proactive messages must not steal focus. A `charm.notify` invocation or a subscribed message raises a transcript entry and an optional spoken line; it never pops a modal dialog over the user's current work.
- Pairing must be operable blind: the 10-minute window, the device name to pick in the phone app, and success or failure are all spoken and shown as text in the app, and the SDK token field is a normal labelled edit control. Token entry happens only in the app, never in chat.
- Errors must say what happened and what to do, in plain text: the SDK distinguishes fatal admission errors from advisory mid-call errors, and a 401/403 on the session upgrade means "fetch fresh credentials", not "retry"; the UI wording should follow those distinctions instead of showing raw codes.
