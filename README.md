# MuseCharm

Muse Charm for Windows: a desktop gadget that talks directly from
Brandon's PC to his Muse service. Rust + wxWidgets, following
BlindRadio's conventions. All on Windows: no Linux sidecar, no WSL
engine, no VPS in the loop; the only external party is the Muse service
itself.

Status: foundation slice. The protocol crate is built and vector-tested;
the UI, voice and updater are later slices.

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
SDK's `link_pairing_v5.json`, WinRT GATT server) lands in a `pairing`
module of the session crate (Windows-only parts in the app crate) once
the live phone pairing test passes. The spike is the source; do not
rewrite it from scratch.

## Scope

The link layer registers only `device.health` (plus `device.guide` when
a guide is set). The SDK's `system.run`, `file.read` and `file.write`
commands are refused at register-build time
(`crates/session/src/link.rs`).

## Credentials

Device tokens arrive only through BLE pairing (provision_v2) and are
stored with DPAPI / Windows Credential Manager by the app. The SDK token
is entered by Brandon in the app at pairing time. No token is ever
committed, logged or printed.

## Build and test

```
cargo test -p musecharm-session
cargo build --workspace
```

Forgejo is the source of truth; GitHub is a mirror for runners, as with
BlindRadio.
