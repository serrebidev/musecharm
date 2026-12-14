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
}

/// The stored device token pair, with its storage time.
pub struct DeviceTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub stored_unix: u64,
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

/// True when an SDK token has been entered in the app and stored.
pub fn has_sdk_token() -> bool {
    #[cfg(windows)]
    {
        sdk_token_path().map(|p| p.exists()).unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Stores the SDK token entered in Settings (DPAPI-encrypted).
#[cfg(windows)]
pub fn store_sdk_token(token: &str) -> Result<(), String> {
    let encrypted = platform::protect_with(token.as_bytes(), platform::SDK_ENTROPY)?;
    let path = sdk_token_path().ok_or("LOCALAPPDATA not set")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(&path, &encrypted).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(not(windows))]
pub fn store_sdk_token(_token: &str) -> Result<(), String> {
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
        storage_path().map(|p| p.exists()).unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Stores the pair from a completed pairing. Called from the BLE
/// provision handler; the values are never logged.
#[cfg(windows)]
pub fn store_device_tokens(access_token: &str, refresh_token: &str) -> Result<(), String> {
    let payload = serde_json::to_vec(&StoredTokens {
        access_token: access_token.to_string(),
        refresh_token: refresh_token.to_string(),
        stored_unix: now_unix(),
    })
    .map_err(|e| e.to_string())?;
    let encrypted = platform::protect(&payload)?;
    let path = storage_path().ok_or("LOCALAPPDATA not set")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(&path, &encrypted).map_err(|e| e.to_string())?;
    Ok(())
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
