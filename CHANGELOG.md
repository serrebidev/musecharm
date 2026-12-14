# MuseCharm Changelog

## 0.1.2

- The app now embeds a proper Windows application manifest (Common
  Controls v6, PerMonitorV2 DPI awareness, asInvoker), the same
  shipfitter embedding BlindRadio uses. This removes the wxWidgets
  startup warning about a missing Common Controls v6 manifest.

## 0.1.1

- Installer is machine-wide: installs to `C:\Program Files\MuseCharm`
  for all users (admin/UAC required), with the Start menu shortcut in
  the common Start menu and a machine-wide uninstall entry. The 0.1.0
  per-user install does not upgrade in place across this scope change:
  run the 0.1.1 installer once manually; later updates flow through the
  in-app updater as before (the installer asks for UAC elevation).
- The BLE pairing identity file moved beside the other per-user data
  in `%LOCALAPPDATA%\MuseCharm`; a machine-wide install in Program
  Files is not writable by a standard user. Settings and DPAPI
  credentials were already per-user and are unchanged; an identity
  created by 0.1.0 next to the exe is adopted automatically.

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
