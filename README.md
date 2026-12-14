# MuseCharm

Muse Charm for Windows: a desktop gadget that talks directly from
Brandon's PC to his Muse service. Rust + wxWidgets, following
BlindRadio's conventions. All on Windows: no Linux sidecar, no WSL
engine, no VPS in the loop; the only external party is the Muse service
itself.

Status: foundation + app slices. The protocol crate is built and
vector-tested; the wx app (main window, tray, hotkey, Settings with
SDK token entry and BLE pairing, DPAPI credential storage) is built.
Voice and the updater are later slices; the live VM session transport
lands once pairing yields a device token.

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
- `crates/app` (`musecharm`): the Windows app. Currently a stub; the
  wxdragon UI (main window, tray, push-to-talk, settings) lands here.
- `xtask`: release tasks. `cargo xtask sign` / `update-check`
  (ship-shape + minisign, like BlindRadio/BlindFB) land with the updater
  slice.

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

The link layer registers only `device.health` (plus `device.guide` when
a guide is set). The SDK's `system.run`, `file.read` and `file.write`
commands are refused at register-build time
(`crates/session/src/link.rs`). Planned for a later slice
(`docs/features.md`): `charm.notify`, one text parameter, shows/speaks
a notification and never steals focus. Not registered yet.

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
