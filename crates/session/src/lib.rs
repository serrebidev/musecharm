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
//! - [`client`]: the transport boundary trait and handshake driver. The
//!   live WebSocket implementation lands once a device token exists
//!   (after pairing); nothing here fakes a connection.
//!
//! Scope: the link layer registers only `device.health` (plus
//! `device.guide` when a guide is set). `system.run`, `file.read` and
//! `file.write` are refused by construction.

pub mod client;
pub mod envelope;
pub mod framing;
pub mod link;
pub mod noise_xx;
pub mod proto;
pub mod seal;
pub mod token_proof;
pub mod transport;
