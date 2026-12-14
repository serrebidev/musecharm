//! Updates: ship-shape against this repository's Forgejo releases, verified with minisign.
//!
//! The public key below is the one `cargo xtask minisign-key` made; its secret half signs
//! every release asset and lives outside git (the `MINISIGN_KEY` secret in CI, and the
//! SigningThings key file on DeskNasBox), never in the repo. A download whose signature
//! does not verify is never installed: ship-shape fails closed.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ship_shape::ui::{self, CheckTrigger};
use ship_shape::{InstallKind, UpdateChannel, UpdaterConfig};
use wxdragon::prelude::WxWidget;

/// The second line of `assets/minisign.pub`, read in by `build.rs`.
const PUBLIC_KEY: &str = env!("MUSECHARM_MINISIGN_PUBLIC_KEY");
const DAY: u64 = 24 * 60 * 60;

/// Before the first show, so the relaunch after an update comes to the front.
pub fn config() -> Arc<UpdaterConfig> {
    Arc::new(
        UpdaterConfig::new(
            "serrebi/musecharm",
            "MuseCharm",
            "MuseCharm",
            PUBLIC_KEY,
            env!("CARGO_PKG_VERSION"),
        )
        .with_api_base_url("https://git.serrebiradio.com/api/v1")
        .with_commit(env!("MUSECHARM_COMMIT_HASH"))
        .with_install_kind(install_kind(is_portable())),
    )
}

/// Portable when the exe's folder carries the `data` folder the portable
/// zip ships; an install (Program Files / Programs) has none.
pub fn is_portable() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("data").is_dir()))
        .unwrap_or(false)
}

/// The portable zip updates from the archive; an install updates from the installer.
///
/// Since 0.1.1 the installer is machine-wide (`PrivilegesRequired=admin`).
/// ship-shape launches it with `Start-Process` from its hidden helper
/// script; the Inno setup exe's own admin manifest is what Windows acts
/// on, so the user gets a UAC prompt and the install proceeds elevated.
/// If the user declines UAC, nothing is installed and the helper simply
/// relaunches the existing version: the update fails visibly, never
/// silently or halfway.
pub fn install_kind(portable: bool) -> InstallKind {
    if portable {
        InstallKind::Portable
    } else {
        InstallKind::Installer
    }
}

/// Once a day: never checked, a day has passed, or the clock went backwards.
pub fn daily_check_due(last: Option<u64>, now: u64) -> bool {
    last.is_none_or(|checked| checked > now || now - checked >= DAY)
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// Runs off the UI thread; only the result comes back to it. The dialogs
/// ship-shape shows are native wx dialogs, reachable with NVDA.
pub fn check(parent: &dyn WxWidget, trigger: CheckTrigger) {
    ui::run_update_check(config(), parent, UpdateChannel::Stable, trigger);
}

/// Headless check for `musecharm.exe --update-check`: the same config and
/// Forgejo release lookup the UI check makes, without the dialogs, so a
/// remote install verification can log the outcome. Downloads nothing.
pub fn check_headless() -> String {
    match ship_shape::check_for_updates(&config(), UpdateChannel::Stable) {
        Ok(ship_shape::UpdateCheckOutcome::UpToDate(version)) => {
            format!("up to date at {version}")
        }
        Ok(ship_shape::UpdateCheckOutcome::UpdateAvailable(update)) => {
            format!("update available: {}", update.latest_version)
        }
        Err(e) => format!("update check failed: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daily_check_due_policy() {
        assert!(daily_check_due(None, 1_000));
        assert!(daily_check_due(Some(0), 2 * DAY));
        assert!(!daily_check_due(Some(1_000), 1_000));
        assert!(!daily_check_due(Some(1_000), 1_000 + DAY - 1));
        assert!(daily_check_due(Some(1_000), 1_000 + DAY));
        // A clock that went backwards does not wedge the check forever.
        assert!(daily_check_due(Some(DAY * 10), 0));
    }

    #[test]
    fn install_kind_from_portable() {
        assert_eq!(install_kind(true), InstallKind::Portable);
        assert_eq!(install_kind(false), InstallKind::Installer);
    }

    #[test]
    fn config_names_the_release_assets() {
        let config = config();
        assert_eq!(config.github_repo, "serrebi/musecharm");
        assert_eq!(config.api_base_url, "https://git.serrebiradio.com/api/v1");
        assert_eq!(config.app_name, "MuseCharm");
        assert_eq!(config.current_version, env!("CARGO_PKG_VERSION"));
        assert!(!config.minisign_public_key.is_empty());
    }
}
