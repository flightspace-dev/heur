//! Stamp `HEUR_GIT_SHA` at compile time from `.cargo_vcs_info.json` (crates.io
//! tarballs) or `git rev-parse --short=12 HEAD` (git checkouts).
//!
//! Intentionally performs ZERO sysroot or `@rpath` linker injection so `heur`
//! compiles and runs cleanly on stable Rust.

use std::path::Path;
use std::process::Command;

fn main() {
    if let Some(manifest_dir) = std::env::var_os("CARGO_MANIFEST_DIR") {
        let vcs_info = Path::new(&manifest_dir).join(".cargo_vcs_info.json");
        if vcs_info.is_file() {
            println!("cargo:rerun-if-changed=.cargo_vcs_info.json");
        } else {
            let git_head = Path::new(&manifest_dir).join("../../.git/HEAD");
            if git_head.is_file() {
                println!("cargo:rerun-if-changed=../../.git/HEAD");
            }
        }
    }
    if let Some(sha) = read_cargo_vcs_info().or_else(read_git_head_sha) {
        println!("cargo:rustc-env=BUILD_GIT_SHA={sha}");
    }
}

fn read_cargo_vcs_info() -> Option<String> {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")?;
    let path = Path::new(&manifest_dir).join(".cargo_vcs_info.json");
    let raw = std::fs::read_to_string(path).ok()?;
    // Extract `"sha1": "<hex>"` without adding a build-dependency.
    let marker = "\"sha1\"";
    let idx = raw.find(marker)?;
    let rest = &raw[idx + marker.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let quoted = after_colon.strip_prefix('"')?;
    let end = quoted.find('"')?;
    let sha = &quoted[..end];
    if sha.is_empty() || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(sha.chars().take(12).collect())
}

fn read_git_head_sha() -> Option<String> {
    let output = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let sha = String::from_utf8(output.stdout).ok()?.trim().to_string();
    if sha.is_empty() || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(sha)
}
