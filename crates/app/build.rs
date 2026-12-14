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
    println!("cargo:rustc-env=MUSECHARM_COMMIT_HASH={}", commit_hash());
    let public =
        std::fs::read_to_string("assets/minisign.pub").expect("assets/minisign.pub is missing");
    let public = public.lines().nth(1).unwrap_or_default().trim();
    assert!(!public.is_empty(), "assets/minisign.pub has no key line");
    println!("cargo:rustc-env=MUSECHARM_MINISIGN_PUBLIC_KEY={public}");
}
