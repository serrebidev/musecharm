# MuseCharm

Muse Charm for Windows: a desktop gadget that talks directly from
Brandon's PC to his Muse service. Rust + wxWidgets, following
BlindRadio's conventions. All on Windows: no Linux sidecar, no WSL
engine, no VPS in the loop; the only external party is the Muse service
itself.

Status: foundation, app, and live session + voice slices. The protocol
crate is built and vector-tested; the wx app (main window, tray,
hotkeys, Settings with SDK token entry and BLE pairing, DPAPI
credential storage) is built. The live session connects after pairing:
VM lookup, Noise session, registration, streaming chat, voice notes,
TTS playback, and the experimental realtime voice call. The updater
is a later slice. Nothing has run against a real Muse VM yet: no
device has been paired, so the live paths are proven against an
in-test fake VM only (see `crates/session/tests/live_loopback.rs`).

## Layout

- `crates/session` (`musecharm-session`): pure protocol, no UI, no
  transport I/O. Noise XX handshake, protobuf service envelopes, chunked
  transport framing, the gadget link control stream (LE-u32
  length-prefixed JSON: `link.register`, `link.invoke`, `link.result`),
  and the BLE-side token proof + session seal from
  protocols/mgcommands.h. Ported from Meta's muse-gadget-sdk
  (Apache-2.0) Python reference and checked against its test vectors:
  - `testdata/mg-token-proof-v1.json` and `testdata/mg-session-seal-v1.json`:
    the SDK's official vectors, byte-for-byte.
  - `testdata/noise-xx-v1.json`: a Noise XX vector produced by the SDK's
    own Python reference (`noise_xx.py`) with deterministic keys.
- `crates/app` (`musecharm`): the Windows app: wxdragon UI (main
  window, tray, push-to-talk hotkey Ctrl+Alt+Shift+V, settings), the
  WinRT BLE pairing server, the live session thread (`live.rs`), the
  native WASAPI audio layer (`audio.rs`: mic capture, playback, MP3
  decode), and the realtime voice call driver (`voice.rs`).
- The session crate also carries the live client: `live.rs` (VM
  lookup and token-rotation shapes from `muse_api.py`, the
  multiplexed request/stream pump from `link_client.py`), plus
  `chat_events.rs` (the `/chat/subscribe` event model from
  `muse_turn.py`) and `voice.rs` (the realtime call protocol from
  `voice_call.py`).
- `xtask`: release tasks, like BlindRadio's: `dist-windows` (release
  build, portable zip with flat entries, Inno Setup installer from
  `installer/musecharm.iss.in`, minisign signing), `sign`,
  `update-check`, `minisign-key` and `version`.

## Updates

ship-shape against this repo's Forgejo releases
(`https://git.serrebiradio.com/api/v1`, repo `serrebi/musecharm`),
verified with minisign before install and fail-closed. The public key
is `crates/app/assets/minisign.pub`, compiled in by `build.rs`; the
secret half lives outside git (the SigningThings key file on
DeskNasBox, and the `MINISIGN_KEY` CI secret) and signs every release
asset via `MINISIGN_KEY`. The app checks automatically once a day on
startup (Settings can turn it off) and manually via File, Check for
Updates. Release assets: `MuseCharm.zip` and `MuseCharm_setup.exe`,
each with a `.minisig`, plus `SHA256SUMS` and its `.minisig`. CI:
`.github/workflows/ci.yml` (tests + clippy on windows-latest) and
`release.yml` (workflow_dispatch: gate, build, verify, tag, publish on
Forgejo).

## Pairing code

The BLE pairing v5 implementation proven in the DeskNasBox spike
(`C:\Users\build\musecharm-spike`: pairing crypto verified against the
SDK's `link_pairing_v5.json`, WinRT GATT server) now lives in the
session crate as `pairing` + `ble_framing` + `ble_setup` (moved from
the spike; its vector test moved with it). The Windows-only WinRT GATT
server that carries it is `crates/app/src/ble.rs`. One deliberate
change from the spike: a valid `provision_v2` hands the credentials to
the app, which stores them with DPAPI (`crates/app/src/creds.rs`)
instead of dropping them, and `device_info` advertises the token-only
mode (`wifi: "none"`).

## Scope

The link layer registers exactly three commands: `device.health`,
`device.guide`, and `charm.notify` (one text parameter; shows the
message in the transcript and notification area, never steals focus).
The SDK's `system.run`, `file.read` and `file.write` commands are
refused at register-build time (`crates/session/src/link.rs`) and
again at invoke time (`client::dispatch_invoke`).

## Credentials

Device tokens arrive only through BLE pairing (provision_v2) and are
stored DPAPI-encrypted by the app. The SDK token is entered once by
Brandon in the app's Settings dialog and likewise stored DPAPI-
encrypted by the app; there is no token file to place anywhere. No
token is ever committed, logged or printed.

## Build and test

```
cargo test -p musecharm-session
cargo build --workspace
```

Forgejo is the source of truth; GitHub is a mirror for runners, as with
BlindRadio.
