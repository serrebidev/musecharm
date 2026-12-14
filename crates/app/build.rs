//! Build script: exposes the commit hash and the updater's minisign
//! public key (the second line of `assets/minisign.pub`) to the app,
//! following BlindRadio's build.rs.

fn commit_hash() -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/minisign.pub");
    let hash = commit_hash();
    println!("cargo:rustc-env=MUSECHARM_COMMIT_HASH={hash}");

    // Windows application manifest + version resource, the same
    // shipfitter calls BlindRadio makes. Without the manifest wxWidgets
    // warns at startup that Common Controls v6 is not requested; the
    // embedded manifest asks for Common Controls 6.0, PerMonitorV2 DPI
    // awareness, segment heap and long paths, and runs asInvoker (only
    // the installer elevates, never the app).
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        if let Err(e) = shipfitter::windows::embed_manifest("MuseCharm") {
            println!("cargo:warning=manifest not embedded: {e}");
        }
        let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
        let product_version = format!("{version} ({hash})");
        let info = shipfitter::windows::VersionInfo {
            product_name: "MuseCharm",
            company: "serrebidev",
            copyright: "Copyright (c) 2026 serrebidev",
            original_filename: "musecharm.exe",
            product_version: Some(&product_version),
            icon: None,
        };
        if let Err(e) = info.embed() {
            println!("cargo:warning=version resource not embedded: {e}");
        }
    }
    let public =
        std::fs::read_to_string("assets/minisign.pub").expect("assets/minisign.pub is missing");
    let public = public.lines().nth(1).unwrap_or_default().trim();
    assert!(!public.is_empty(), "assets/minisign.pub has no key line");
    println!("cargo:rustc-env=MUSECHARM_MINISIGN_PUBLIC_KEY={public}");
}
