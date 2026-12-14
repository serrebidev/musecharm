//! MuseCharm session crate: the pure protocol half of the Muse Charm.
//!
//! Layers, each ported from the muse-gadget-sdk reference and checked
//! against its test vectors:
//!
//! - [`noise_xx`]: Noise XX handshake (`Noise_XX_25519_AESGCM_SHA256`).
//! - [`envelope`] + [`framing`] + [`transport`]: protobuf service envelopes,
//!   chunked transport framing, encrypted HTTP-like requests to the VM.
//! - [`link`]: the gadget control stream (LE-u32 length-prefixed JSON,
//!   `link.register` / `link.invoke` / `link.result`).
//! - [`token_proof`] + [`seal`]: the BLE-side token proof and sealed
//!   session from protocols/mgcommands.h.
//! - [`pairing`] + [`ble_framing`] + [`ble_setup`]: BLE pairing v5 (the
//!   device side of the Muse Gadget setup service), ported from the SDK's
//!   `pairing.py` / `ble_framing.py` / `ble_setup.py` and proven first in
//!   the DeskNasBox spike. The WinRT GATT server that carries it lives in
//!   the app crate (Windows-only); everything here is transport-agnostic.
//! - [`client`]: the transport boundary trait and handshake driver. The
//!   live WebSocket implementation lands once a device token exists
//!   (after pairing); nothing here fakes a connection.
//!
//! Scope: the link layer registers only `device.health` (plus
//! `device.guide` when a guide is set). `system.run`, `file.read` and
//! `file.write` are refused by construction. Planned for a later slice
//! (docs/features.md): `charm.notify`, one text parameter, shows/speaks
//! a notification and never steals focus; it is NOT registered yet.

pub mod ble_framing;
pub mod ble_setup;
pub mod client;
pub mod envelope;
pub mod framing;
pub mod link;
pub mod noise_xx;
pub mod pairing;
pub mod proto;
pub mod seal;
pub mod token_proof;
pub mod transport;
