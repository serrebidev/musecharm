//! Credential storage.
//!
//! Two secrets, both encrypted with Windows DPAPI (current-user scope),
//! both under `%LOCALAPPDATA%\MuseCharm\`:
//!
//! - `device-tokens.dpapi`: the device access/refresh tokens delivered
//!   by BLE pairing (`provision_v2`), as a small JSON payload.
//! - `sdk-token.dpapi`: the SDK token Brandon enters once in the app's
//!   Settings dialog. He asked for in-app entry only ("just in the
//!   app"), so the app stores it DPAPI-encrypted and reuses it for
//!   pairing; there is no token file to place anywhere and no plaintext
//!   config.
//!
//! Plaintext tokens exist only in memory. Nothing here logs or prints a
//! token value.

#[derive(serde::Serialize, serde::Deserialize)]
struct StoredTokens {
    access_token: String,
    refresh_token: String,
    /// When this pair was stored (unix seconds): the live session
    /// rotates the pair at about 3 hours of age, as the reference does.
    #[serde(default)]
    stored_unix: u64,
    /// The VM the phone app was connected to during pairing
    /// (`provision_v2`'s `preferred_vm_id`), stored with the tokens
    /// as the reference stores it. The live session prefers this VM.
    /// Empty when the pairing named none. Older stores lack the
    /// field and load with it empty.
    #[serde(default)]
    preferred_vm_id: String,
}

/// The stored device token pair, with its storage time.
pub struct DeviceTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub stored_unix: u64,
    pub preferred_vm_id: String,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Deletes the stored device tokens (the device was unpaired, locally
/// or by the Muse). The SDK token is kept: re-pairing reuses it.
pub fn clear_device_tokens() {
    #[cfg(windows)]
    {
        if let Some(path) = storage_path() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(windows)]
fn storage_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(std::path::PathBuf::from(base).join("MuseCharm").join("device-tokens.dpapi"))
}

#[cfg(windows)]
fn sdk_token_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(std::path::PathBuf::from(base).join("MuseCharm").join("sdk-token.dpapi"))
}

/// The BLE pairing identity (the gadget MAC) also lives per-user, in
/// `%LOCALAPPDATA%\MuseCharm\identity.txt`: a machine-wide install puts
/// the exe in Program Files, where a standard user cannot write, so
/// nothing the app persists may sit beside the exe.
#[cfg(windows)]
pub fn identity_path() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")?;
    Some(std::path::PathBuf::from(base).join("MuseCharm").join("identity.txt"))
}

/// The pre-0.1.1 location of the identity file, beside the exe. Read as
/// a fallback only, so an identity created by a per-user or portable
/// install survives the move to the per-user location.
pub fn legacy_identity_path() -> Option<std::path::PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("identity.txt")))
}

fn read_mac(path: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let mac = text.trim().to_lowercase();
    if mac.len() == 17 && mac.split(':').all(|part| {
        part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit())
    }) {
        Some(mac)
    } else {
        None
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn failed_replacement_preserves_the_saved_credential() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("musecharm-store-{}", std::process::id()));
        let path = dir.join("credential.dpapi");
        write_encrypted(&path, b"first").unwrap();
        let lock = std::fs::OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
        assert!(write_encrypted(&path, b"second").is_err());
        drop(lock);
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        write_encrypted(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn read_mac_accepts_only_a_full_mac() {
        let dir = std::env::temp_dir().join(format!("musecharm-identity-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("identity.txt");
        std::fs::write(&path, " AA:BB:CC:DD:EE:FF \n").expect("write");
        assert_eq!(read_mac(&path).as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        for invalid in [":::::::::::::::::", "aa:bb:cc:dd:ee:zz", "aaaaaé1234567890"] {
            std::fs::write(&path, invalid).expect("write");
            assert_eq!(read_mac(&path), None);
        }
        std::fs::write(&path, "not-a-mac").expect("write");
        assert_eq!(read_mac(&path), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The stored pairing identity MAC, per-user location first, legacy
/// beside-the-exe location as a fallback.
pub fn read_identity_mac() -> Option<String> {
    #[cfg(windows)]
    {
        if let Some(path) = identity_path()
            && let Some(mac) = read_mac(&path)
        {
            return Some(mac);
        }
    }
    legacy_identity_path().and_then(|path| read_mac(&path))
}

/// Persists the pairing identity MAC in the per-user location,
/// creating the folder if needed. Best-effort: pairing can proceed
/// with an in-memory identity if the write fails.
#[cfg(windows)]
pub fn store_identity_mac(mac: &str) {
    if let Some(path) = identity_path() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&path, mac);
    }
}

/// Total length of a genuine SDK token (`mgst_` + 43 characters).
pub const SDK_TOKEN_LENGTH: usize = 48;

/// Legal final characters of an SDK token: the SDK's own validation
/// (`web-flasher/sdk-token.js`) is the regex
/// `^mgst_[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$` - the token is the
/// base64url encoding of 32 bytes, so the last character only ever
/// takes these values.
const SDK_TOKEN_FINAL_CHARS: &str = "AEIMQUYcgkosw048";

/// Validates an SDK token against the SDK's own format and returns
/// the trimmed token. Surrounding whitespace from a paste is trimmed;
/// anything else that does not match exactly is rejected with a
/// plain-language reason (never containing the token itself). This
/// exists because a 15-character truncated paste was accepted by the
/// old prefix-plus-length check and pairing then failed silently at
/// the phone: a full SDK token is 48 characters.
pub fn validate_sdk_token(raw: &str) -> Result<String, String> {
    let token = raw.trim();
    let count = token.chars().count();
    if count != SDK_TOKEN_LENGTH {
        return Err(format!(
            "SDK token looks incomplete: it is {count} characters; a full SDK token is {SDK_TOKEN_LENGTH}. \
             Re-copy it from gadgets.muse.ai, Settings, SDK tokens."
        ));
    }
    if !token.starts_with("mgst_") {
        return Err(
            "That does not look like an SDK token: it must start with mgst_. \
             Re-copy it from gadgets.muse.ai, Settings, SDK tokens."
                .to_string(),
        );
    }
    let body = &token["mgst_".len()..];
    if !body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(
            "That does not look like an SDK token: it contains characters an SDK token never has. \
             Re-copy it from gadgets.muse.ai, Settings, SDK tokens."
                .to_string(),
        );
    }
    let final_char = token.chars().last().unwrap_or_default();
    if !SDK_TOKEN_FINAL_CHARS.contains(final_char) {
        return Err(
            "That does not look like a complete SDK token: its last character cannot end one. \
             Re-copy it from gadgets.muse.ai, Settings, SDK tokens."
                .to_string(),
        );
    }
    Ok(token.to_string())
}

#[cfg(test)]
mod sdk_token_tests {
    use super::validate_sdk_token;

    /// A synthetic token matching the SDK pattern exactly:
    /// `mgst_` + 42 base64url characters + a legal final character.
    fn synthetic_valid() -> String {
        format!("mgst_{}A", "a".repeat(42))
    }

    #[test]
    fn valid_48_char_token_accepted() {
        let token = synthetic_valid();
        assert_eq!(token.chars().count(), 48);
        assert_eq!(validate_sdk_token(&token).unwrap(), token);
    }

    #[test]
    fn truncated_15_char_token_rejected() {
        let err = validate_sdk_token("mgst_abc1234567").unwrap_err();
        assert!(err.contains("15 characters"), "unexpected message: {err}");
        assert!(err.contains("48"), "unexpected message: {err}");
    }

    #[test]
    fn wrong_prefix_rejected() {
        let token = format!("xxxx_{}", "a".repeat(43));
        assert_eq!(token.chars().count(), 48);
        assert!(validate_sdk_token(&token).is_err());
    }

    #[test]
    fn bad_final_char_rejected() {
        // 'B' is a legal base64url character but can never end an SDK
        // token (it is not in AEIMQUYcgkosw048).
        let token = format!("mgst_{}B", "a".repeat(42));
        assert_eq!(token.chars().count(), 48);
        assert!(validate_sdk_token(&token).is_err());
    }

    #[test]
    fn whitespace_trimmed_valid_accepted() {
        let token = synthetic_valid();
        let pasted = format!("  {token}\r\n");
        assert_eq!(validate_sdk_token(&pasted).unwrap(), token);
    }
}

/// True when an SDK token has been entered in the app and stored.
pub fn has_sdk_token() -> bool {
    #[cfg(windows)]
    {
        load_sdk_token().is_some_and(|token| validate_sdk_token(&token).is_ok())
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn write_encrypted(path: &std::path::Path, encrypted: &[u8]) -> std::io::Result<()> {
    use musecharm_session::pairing::{b64url_encode, random_bytes};
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let temp = path.with_extension(format!("{}.tmp", b64url_encode(&random_bytes(12))));
    let mut file = std::fs::File::create_new(&temp)?;
    let result = file.write_all(encrypted).and_then(|()| file.sync_all());
    drop(file);
    result.and_then(|()| std::fs::rename(&temp, path)).inspect_err(|_| {
        let _ = std::fs::remove_file(temp);
    })
}

/// Stores the SDK token entered in Settings (DPAPI-encrypted).
/// Refuses anything that is not a complete SDK-format token, so a
/// truncated paste can never be stored (see [`validate_sdk_token`]).
#[cfg(windows)]
pub fn store_sdk_token(token: &str) -> Result<(), String> {
    let token = validate_sdk_token(token)?;
    let encrypted = platform::protect_with(token.as_bytes(), platform::SDK_ENTROPY)?;
    let path = sdk_token_path().ok_or("LOCALAPPDATA not set")?;
    write_encrypted(&path, &encrypted).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
pub fn store_sdk_token(token: &str) -> Result<(), String> {
    validate_sdk_token(token)?;
    Err("credential storage is Windows-only".to_string())
}

/// Loads the stored SDK token for a pairing run. The caller must not
/// log the returned value.
#[cfg(windows)]
pub fn load_sdk_token() -> Option<String> {
    let path = sdk_token_path()?;
    let encrypted = std::fs::read(path).ok()?;
    let plain = platform::unprotect_with(&encrypted, platform::SDK_ENTROPY).ok()?;
    String::from_utf8(plain).ok()
}

#[cfg(not(windows))]
pub fn load_sdk_token() -> Option<String> {
    None
}

/// True when a stored (DPAPI-encrypted) device token pair exists.
pub fn has_device_tokens() -> bool {
    #[cfg(windows)]
    {
        load_device_tokens().is_some()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Stores the pair from a completed pairing. Called from the BLE
/// provision handler; the values are never logged.
#[cfg(windows)]
pub fn store_device_tokens(
    access_token: &str,
    refresh_token: &str,
    preferred_vm_id: &str,
) -> Result<(), String> {
    let payload = serde_json::to_vec(&StoredTokens {
        access_token: access_token.to_string(),
        refresh_token: refresh_token.to_string(),
        stored_unix: now_unix(),
        preferred_vm_id: preferred_vm_id.to_string(),
    })
    .map_err(|e| e.to_string())?;
    let encrypted = platform::protect(&payload)?;
    let path = storage_path().ok_or("LOCALAPPDATA not set")?;
    write_encrypted(&path, &encrypted).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
pub fn store_device_tokens(_access_token: &str, _refresh_token: &str) -> Result<(), String> {
    Err("credential storage is Windows-only".to_string())
}

/// Loads the stored pair, if any. For the live session; the caller
/// must not log the returned values.
#[cfg(windows)]
pub fn load_device_tokens() -> Option<DeviceTokens> {
    let path = storage_path()?;
    let encrypted = std::fs::read(path).ok()?;
    let payload = platform::unprotect(&encrypted).ok()?;
    let stored: StoredTokens = serde_json::from_slice(&payload).ok()?;
    Some(DeviceTokens {
        access_token: stored.access_token,
        refresh_token: stored.refresh_token,
        stored_unix: stored.stored_unix,
        preferred_vm_id: stored.preferred_vm_id,
    })
}

#[cfg(not(windows))]
pub fn load_device_tokens() -> Option<DeviceTokens> {
    None
}

#[cfg(windows)]
mod platform {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::LocalFree;
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    /// App-specific optional entropy: a stored blob is only decryptable
    /// by this app (same user, same entropy) through DPAPI.
    const ENTROPY: &[u8] = b"MuseCharm/device-tokens/v1";
    pub const SDK_ENTROPY: &[u8] = b"MuseCharm/sdk-token/v1";

    fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_ptr() as *mut u8,
        }
    }

    fn take_blob(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        unsafe {
            let data = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            let _ = LocalFree(Some(windows::Win32::Foundation::HLOCAL(out.pbData as *mut _)));
            data
        }
    }

    pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
        protect_with(plain, ENTROPY)
    }

    pub fn protect_with(plain: &[u8], entropy_bytes: &[u8]) -> Result<Vec<u8>, String> {
        let input = blob(plain);
        let entropy = blob(entropy_bytes);
        let mut out = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptProtectData(
                &input,
                PCWSTR::null(),
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
            .map_err(|e| format!("CryptProtectData failed: {e}"))?;
        }
        Ok(take_blob(out))
    }

    pub fn unprotect(encrypted: &[u8]) -> Result<Vec<u8>, String> {
        unprotect_with(encrypted, ENTROPY)
    }

    pub fn unprotect_with(encrypted: &[u8], entropy_bytes: &[u8]) -> Result<Vec<u8>, String> {
        let input = blob(encrypted);
        let entropy = blob(entropy_bytes);
        let mut out = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptUnprotectData(
                &input,
                None,
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
            .map_err(|e| format!("CryptUnprotectData failed: {e}"))?;
        }
        Ok(take_blob(out))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn dpapi_round_trip_and_ciphertext_differs() {
            let plain = br#"{"access_token":"a","refresh_token":"r"}"#;
            let encrypted = protect(plain).expect("protect");
            assert_ne!(encrypted.as_slice(), plain.as_slice());
            assert_eq!(unprotect(&encrypted).expect("unprotect"), plain);
        }
    }
}
