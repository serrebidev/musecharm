//! Non-secret app settings, stored as plain JSON in
//! `%LOCALAPPDATA%\MuseCharm\settings.json`. No credentials live here:
//! tokens are DPAPI-encrypted in `creds.rs`. These are the settings the
//! feature research (docs/features.md) calls for; chat and voice slices
//! read them when they land.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CharmSettings {
    /// Named side chat to target. Display only; the wire field is
    /// `session_id` (docs/features.md). Empty = no named target.
    #[serde(default)]
    pub chat_name: String,
    /// Chat target session_id. Empty = main chat. A fresh value starts
    /// a new side chat; reusing one keeps posting into that side chat.
    /// `chat_id` is not an API field and is never sent.
    #[serde(default)]
    pub session_id: String,
    /// Speak Muse's replies aloud (TTS) for voice turns.
    #[serde(default = "default_true")]
    pub speak_replies: bool,
    /// Full duplex voice (mic open during playback). Default false =
    /// half duplex, the SDK default (mic gated during playback).
    #[serde(default)]
    pub full_duplex: bool,
    /// Push-to-talk toggle mode (press once to start, again to stop)
    /// instead of hold-to-talk. Default false = hold.
    #[serde(default)]
    pub ptt_toggle: bool,
    /// Realtime voice call idle timeout, seconds (SDK default 45).
    #[serde(default = "default_idle_timeout")]
    pub voice_idle_timeout_s: u64,
    /// Realtime voice call overall timeout, seconds (SDK default 300).
    #[serde(default = "default_overall_timeout")]
    pub voice_overall_timeout_s: u64,
    /// Automatic update check on startup, at most once a day (like
    /// BlindFB). Default on.
    #[serde(default = "default_true")]
    pub check_updates: bool,
    /// When the last automatic update check ran, Unix seconds. None =
    /// never checked, so the first run checks.
    #[serde(default)]
    pub last_update_check: Option<u64>,
    // Mic/speaker device choice: stub. The voice slice adds device
    // pickers backed by the local audio stack; until then the system
    // default devices are used. No voice picker is ever added: the SDK
    // has no gadget-side voice selection (docs/features.md).
}

fn default_true() -> bool {
    true
}

fn default_idle_timeout() -> u64 {
    45
}

fn default_overall_timeout() -> u64 {
    300
}

impl Default for CharmSettings {
    fn default() -> Self {
        CharmSettings {
            chat_name: String::new(),
            session_id: String::new(),
            speak_replies: true,
            full_duplex: false,
            ptt_toggle: false,
            voice_idle_timeout_s: default_idle_timeout(),
            voice_overall_timeout_s: default_overall_timeout(),
            check_updates: true,
            last_update_check: None,
        }
    }
}

#[cfg(windows)]
fn settings_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(std::path::PathBuf::from(base).join("MuseCharm").join("settings.json"))
}

impl CharmSettings {
    pub fn load() -> CharmSettings {
        #[cfg(windows)]
        {
            if let Some(path) = settings_path() {
                if let Ok(text) = std::fs::read_to_string(&path) {
                    if let Ok(s) = serde_json::from_str(&text) {
                        return s;
                    }
                }
            }
        }
        CharmSettings::default()
    }

    pub fn save(&self) -> Result<(), String> {
        #[cfg(windows)]
        {
            let path = settings_path().ok_or("LOCALAPPDATA not set")?;
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
            let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
            std::fs::write(&path, text).map_err(|e| e.to_string())?;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            Err("settings storage is Windows-only".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_feature_spec() {
        let s = CharmSettings::default();
        assert_eq!(s.session_id, "", "no session_id = main chat");
        assert!(s.speak_replies, "speak replies on by default");
        assert!(!s.full_duplex, "half duplex is the SDK default");
        assert!(!s.ptt_toggle, "hold-to-talk by default");
        assert_eq!(s.voice_idle_timeout_s, 45, "SDK idle timeout default");
        assert_eq!(s.voice_overall_timeout_s, 300, "SDK overall timeout default");
        assert!(s.check_updates, "automatic update check on by default");
        assert_eq!(s.last_update_check, None, "never checked yet");
    }

    #[test]
    fn json_round_trip() {
        let s = CharmSettings {
            chat_name: "Charm".into(),
            session_id: "abc-123".into(),
            speak_replies: false,
            full_duplex: true,
            ptt_toggle: true,
            voice_idle_timeout_s: 30,
            voice_overall_timeout_s: 120,
            check_updates: false,
            last_update_check: Some(1_700_000_000),
        };
        let text = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<CharmSettings>(&text).unwrap(), s);
    }
}
