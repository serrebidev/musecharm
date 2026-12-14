# MuseCharm Changelog

## 0.1.0

First release.

- Main window with NVDA-accessible chat transcript, message input and
  connection status; tray icon, global hotkeys, Settings dialog.
- BLE pairing in the app (pairing v5, token-only): the Muse phone app
  pairs the PC as a community gadget; device tokens are stored
  DPAPI-encrypted, the SDK token is entered once in Settings and stored
  DPAPI-encrypted.
- Live session after pairing: Noise XX session to the Muse VM, gadget
  link registration (device.health, device.guide, charm.notify only),
  streaming text chat, voice notes (push-to-talk), TTS playback of
  replies, and an experimental realtime voice call.
- Updates: ship-shape against this repo's Forgejo releases, minisign
  verified before install and fail-closed; automatic daily check on
  startup plus File, Check for Updates.
- Windows only, native: no WSL, no sidecar, no VPS in the loop.
- Not yet proven against a real Muse VM: no device has been paired
  yet, so the live paths are verified against an in-test fake VM only.
