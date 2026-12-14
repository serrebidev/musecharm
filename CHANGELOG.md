# MuseCharm Changelog

## 0.1.5

- Save settings now validates and encrypts a new SDK token. Leave the
  field blank to reuse the saved token. Pair still saves a new token too.
- Closing Settings with Escape or Alt+F4 now lets you reopen it.
- Pairing reports Windows Bluetooth advertising status, partial discovery
  data, failed notifications and a missing phone. It allows Windows 15
  seconds to recover from transient advertising failures. Pairing ends after
  ten minutes. Choose Pair again to retry.
- Token-only setup now acknowledges success only after Windows saves the
  credentials. It skips Wi-Fi progress and reports storage failures to the
  phone. The pairing name follows the SDK format, MuseGadget-XXXXXX.
- Credential writes preserve the old file on failure. If saving renewed
  credentials fails, the running session keeps the new pair and warns you.
- Invalid pairing identities no longer cause a crash. Old Bluetooth
  subscriptions are released when pairing ends.

## 0.1.4

SDK token format validation. A truncated 15-character paste was
accepted as an SDK token and pairing then failed at the phone with
no explanation; the app now enforces the SDK's own format.

- The SDK token is validated everywhere it is accepted or used
  (Settings/Pair, token storage, and the BLE pairing path) against
  the SDK's exact format: `mgst_` plus 43 base64url characters, 48
  in total, with the SDK's restricted final character. A bad token
  is refused with a plain message saying how long what was entered
  is and that a full SDK token is 48 characters. Surrounding
  whitespace from a paste is trimmed. A truncated token stored by
  an older version is refused the same way instead of being paired
  with. Only token lengths are ever logged, never values.
- Pairing diagnosability: if no phone has connected two minutes
  after advertising starts, the pairing log and status say so
  plainly ("no phone connected yet; still advertising") instead of
  ending in silence at READY.

## 0.1.3

Post-pairing audit fixes. A first live pairing could appear to
succeed on the phone while the app ended up with nothing stored and
no way to see why; these changes fix the proven defects and make
the next attempt fully observable.

- Pairing can be restarted: pressing Pair now stops any previous
  pairing run and starts fresh, and the BLE thread stops
  advertising a few seconds after provisioning finishes or fails.
  Before, the first Pair press latched for the whole app run, the
  gadget advertised forever, and later Pair presses only said
  "already advertising".
- The app now always keeps a log at
  `%LOCALAPPDATA%\MuseCharm\musecharm.log` (previously logging
  only happened when an environment variable was set, so an
  interactive run left no evidence at all). BLE transmit failures
  are logged with the packet size instead of being silently
  dropped, and pairing/session state changes are recorded.
  Token values are never logged.
- `provision_v2`'s `preferred_vm_id` is stored with the device
  tokens (as the SDK reference stores it) and the live session and
  voice calls now prefer that VM. It was previously dropped, so
  the app connected to an arbitrary VM instead of the one the
  phone app was using during pairing.
- New headless diagnostic: `musecharm.exe --diag` reports the
  stored pairing state (presence only) and, when tokens exist,
  exercises connect and registration without sending any chat.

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
