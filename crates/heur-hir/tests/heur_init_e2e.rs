//! Cross-binary E2E tests exercising stable `heur` + nightly `heur-hir`:
//! - `heur-hir --version --json` ABI/sysroot/wire handshake contract
//! - Live Cargo crate lifecycle: uninitialized `heur scan` exits 2 ->
//!   `heur init` exits 0 -> `heur scan` exits 0 with 0 validity errors.

use std::path::{Path, PathBuf};
use std::process::Command;

fn heur_bin() -> PathBuf {
    if let Ok(explicit) = std::env::var("HEUR_BIN") {
        if !explicit.is_empty() {
            return PathBuf::from(explicit);
        }
    }
    let sibling = Path::new(env!("CARGO_BIN_EXE_heur-hir"))
        .parent()
        .expect("heur-hir parent dir")
        .join(if cfg!(windows) { "heur.exe" } else { "heur" });
    assert!(
        sibling.is_file(),
        "sibling `heur` binary missing at {}; run `cargo +stable build -p heur --bin heur` first",
        sibling.display()
    );
    sibling
}

fn scratch(label: &str) -> tempfile::TempDir {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/he1103-e2e-tests");
    std::fs::create_dir_all(&dir).unwrap();
    tempfile::Builder::new()
        .prefix(&format!("{label}-"))
        .tempdir_in(dir)
        .unwrap()
}

#[test]
fn heur_hir_version_json_reports_sysroot_rustc_and_wire_schema() {
    let output = Command::new(env!("CARGO_BIN_EXE_heur-hir"))
        .args(["--version", "--json"])
        .output()
        .expect("execute heur-hir --version --json");
    assert!(
        output.status.success(),
        "heur-hir --version --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: heur_core::wire::HirDriverVersion =
        serde_json::from_slice(&output.stdout).expect("parse HirDriverVersion JSON");
    assert_eq!(parsed.tool, "heur-hir");
    assert_eq!(parsed.wire_schema_version, heur_core::wire::SCHEMA_VERSION);
    assert!(
        parsed.rustc_version_verbose.contains("rustc "),
        "unexpected rustc_version_verbose: {:?}",
        parsed.rustc_version_verbose
    );
    assert!(
        Path::new(&parsed.sysroot).is_dir(),
        "sysroot must exist: {:?}",
        parsed.sysroot
    );
}

#[test]
fn end_to_end_live_cargo_crate_refuse_then_init_then_scan_succeeds() {
    let root = scratch("e2e-live");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::write(
        root.path().join("Cargo.toml"),
        r#"[package]
name = "live-init-probe"
version = "0.1.0"
edition = "2021"
publish = false

[workspace]
"#,
    )
    .unwrap();
    std::fs::write(
        root.path().join("src/lib.rs"),
        r#"pub fn add(a: i32, b: i32) -> i32 {
    a + b
}
"#,
    )
    .unwrap();

    let heur = heur_bin();

    // 1. Before `heur init`, `heur gate` refuses with exit code 2.
    let refused = Command::new(&heur)
        .current_dir(root.path())
        .args([
            "gate",
            "--no-report-file",
            "--format",
            "json",
            "--",
            "cargo",
            "+nightly",
            "check",
            "--offline",
        ])
        .env("HEUR_HIR_BIN", env!("CARGO_BIN_EXE_heur-hir"))
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TARGET_DIR", root.path().join("target"))
        .env_remove("HEUR_ALLOW_UNINITIALIZED")
        .output()
        .expect("execute uninitialized heur gate");
    assert_eq!(
        refused.status.code(),
        Some(2),
        "expected exit 2 before init; stderr:\n{}",
        String::from_utf8_lossy(&refused.stderr)
    );

    // 2. Run `heur init`.
    let init = Command::new(&heur)
        .current_dir(root.path())
        .arg("init")
        .output()
        .expect("execute heur init");
    assert!(
        init.status.success(),
        "heur init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // 3. Re-run `heur scan` -> exits 0 with ObservationLedger v2 and measured T0/T1/T2.
    let scanned = Command::new(&heur)
        .current_dir(root.path())
        .args([
            "scan",
            "--no-report-file",
            "--format",
            "json",
            "--",
            "cargo",
            "+nightly",
            "check",
            "--offline",
        ])
        .env("HEUR_HIR_BIN", env!("CARGO_BIN_EXE_heur-hir"))
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TARGET_DIR", root.path().join("target"))
        .env_remove("HEUR_ALLOW_UNINITIALIZED")
        .output()
        .expect("execute initialized heur scan");
    assert!(
        scanned.status.success(),
        "initialized scan failed (exit {:?}):\nstderr:\n{}\nstdout:\n{}",
        scanned.status.code(),
        String::from_utf8_lossy(&scanned.stderr),
        String::from_utf8_lossy(&scanned.stdout),
    );

    let ledger: serde_json::Value =
        serde_json::from_slice(&scanned.stdout).expect("parse ObservationLedger JSON");
    assert_eq!(ledger["schema_version"], serde_json::json!(2));
    let receipts = ledger["tier_receipts"]
        .as_array()
        .expect("tier_receipts array");
    let t2 = receipts
        .iter()
        .find(|r| r["tier"] == "t2")
        .expect("expected t2 tier receipt");
    assert_eq!(t2["state"]["state"], "measured");
    assert!(
        t2["invocation_count"].as_u64().unwrap_or(0) >= 1,
        "expected >= 1 invocation in T2 receipt: {t2}"
    );

    // 4. `heur gate --stage full` passes cleanly on the initialized crate with T2 measured.
    let gated = Command::new(&heur)
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "full",
            "--no-report-file",
            "--format",
            "agent-json",
            "--",
            "cargo",
            "+nightly",
            "check",
            "--offline",
        ])
        .env("HEUR_HIR_BIN", env!("CARGO_BIN_EXE_heur-hir"))
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TARGET_DIR", root.path().join("target"))
        .output()
        .expect("execute heur gate --stage full");
    assert_eq!(
        gated.status.code(),
        Some(0),
        "expected heur gate --stage full pass; stderr:\n{}\nstdout:\n{}",
        String::from_utf8_lossy(&gated.stderr),
        String::from_utf8_lossy(&gated.stdout)
    );
    let gate_env: serde_json::Value =
        serde_json::from_slice(&gated.stdout).expect("parse AgentJsonEnvelope");
    assert_eq!(gate_env["outcome"]["status"], "pass");
}

#[test]
fn abstraction_without_generality_routes_strictly_to_diagnostic_shape_and_never_findings() {
    let root = scratch("awg-shape");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::create_dir_all(root.path().join("out")).unwrap();
    std::fs::write(
        root.path().join("src/lib.rs"),
        r#"#![allow(dead_code)]

trait OnlyOnce {
    fn value(&self) -> i32;
}

struct Concrete;
impl OnlyOnce for Concrete {
    fn value(&self) -> i32 {
        42
    }
}

fn target_fn(a: i32, b: i32) -> i32 {
    a + b
}

fn pass_through(a: i32, b: i32) -> i32 {
    target_fn(a, b)
}

pub fn entry() -> i32 {
    Concrete.value() + pass_through(1, 2)
}
"#,
    )
    .unwrap();

    let heur = heur_bin();
    let init = Command::new(&heur)
        .current_dir(root.path())
        .arg("init")
        .output()
        .expect("heur init");
    assert!(init.status.success());

    let rustc_cmd = r#""$RUSTC_WORKSPACE_WRAPPER" rustc --edition=2021 --crate-type=lib --crate-name=awg_probe -Wsingle_impl_trait -Wpass_through_function --out-dir=out src/lib.rs"#;

    let scanned = Command::new(&heur)
        .current_dir(root.path())
        .args([
            "scan",
            "--no-report-file",
            "--format",
            "json",
            "--",
            "sh",
            "-c",
            rustc_cmd,
        ])
        .env("HEUR_HIR_BIN", env!("CARGO_BIN_EXE_heur-hir"))
        .env("CARGO_NET_OFFLINE", "true")
        .output()
        .expect("execute heur scan for abstraction_without_generality");
    assert!(
        scanned.status.success(),
        "heur scan failed:\nstderr:\n{}\nstdout:\n{}",
        String::from_utf8_lossy(&scanned.stderr),
        String::from_utf8_lossy(&scanned.stdout)
    );
    let ledger: serde_json::Value = serde_json::from_slice(&scanned.stdout).unwrap();
    assert!(
        ledger["findings"].as_array().unwrap().is_empty(),
        "single_impl_trait / pass_through_function must NEVER enter ledger.findings: {}",
        ledger["findings"]
    );
    let notes = ledger["diagnostic_shape"]["proxy_shape_notes"]
        .as_array()
        .expect("diagnostic_shape.proxy_shape_notes array");
    assert!(
        notes
            .iter()
            .any(|n| n.as_str().unwrap_or("").contains("single_impl_trait")),
        "expected single_impl_trait in proxy_shape_notes: {notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.as_str().unwrap_or("").contains("pass_through_function")),
        "expected pass_through_function in proxy_shape_notes: {notes:?}"
    );

    // Gate must PASS (exit 0) because DiagnosticShape items are strictly ungated!
    let gated = Command::new(&heur)
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "full",
            "--no-report-file",
            "--",
            "sh",
            "-c",
            rustc_cmd,
        ])
        .env("HEUR_HIR_BIN", env!("CARGO_BIN_EXE_heur-hir"))
        .env("CARGO_NET_OFFLINE", "true")
        .output()
        .expect("execute heur gate --stage full for awg");
    assert_eq!(
        gated.status.code(),
        Some(0),
        "DiagnosticShape HIR items must never fail heur gate; stderr:\n{}\nstdout:\n{}",
        String::from_utf8_lossy(&gated.stderr),
        String::from_utf8_lossy(&gated.stdout)
    );
}

#[test]
fn partial_t2_compile_marks_degraded_with_skipped_files_and_blocks_resolved_credit() {
    let root = scratch("partial-t2");
    std::fs::create_dir_all(root.path().join("crate_a/src")).unwrap();
    std::fs::create_dir_all(root.path().join("crate_b/src")).unwrap();
    std::fs::write(
        root.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crate_a\", \"crate_b\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("crate_a/Cargo.toml"),
        "[package]\nname = \"crate_a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("crate_a/src/lib.rs"),
        "pub fn clean_a() -> u32 { 1 }\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("crate_b/Cargo.toml"),
        "[package]\nname = \"crate_b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("crate_b/src/lib.rs"),
        "pub fn risky_b(x: Option<u32>) -> Result<u32, ()> {\n    Ok(x.unwrap())\n}\n",
    )
    .unwrap();

    let heur = heur_bin();
    let init = Command::new(&heur)
        .current_dir(root.path())
        .arg("init")
        .output()
        .expect("heur init");
    assert!(init.status.success());

    // Lower coverage floor to 40% so a 50% partial T2 compile passes coverage_floor
    // and specifically exercises the `Degraded` skipped_files unverified_disappearance check.
    let policy_path = root.path().join(".heur/policy.toml");
    let pol = std::fs::read_to_string(&policy_path)
        .unwrap()
        .replace("coverage_floor = 80.0", "coverage_floor = 40.0");
    std::fs::write(&policy_path, pol).unwrap();

    // Capture full workspace baseline (2 files measured, 1 CompilerProven finding in crate_b).
    let cap = Command::new(&heur)
        .current_dir(root.path())
        .args([
            "baseline",
            "capture",
            "--stage",
            "full",
            "--",
            "cargo",
            "+nightly",
            "check",
            "--workspace",
            "--offline",
        ])
        .env("HEUR_HIR_BIN", env!("CARGO_BIN_EXE_heur-hir"))
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TARGET_DIR", root.path().join("target"))
        .output()
        .expect("baseline capture");
    assert!(
        cap.status.success(),
        "full baseline capture failed: {}",
        String::from_utf8_lossy(&cap.stderr)
    );

    // Narrow T2 compile to `-p crate_a` ONLY:
    // - T2 receipt MUST be `Degraded` with `crate_b/src/lib.rs` in `skipped_files`
    // - `crate_b`'s CompilerProven finding MUST route to `unverified_disappearances`
    // - `--require-improvement` MUST FAIL (exit 1)!
    let narrowed = Command::new(&heur)
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "full",
            "--require-improvement",
            "--no-report-file",
            "--format",
            "agent-json",
            "--",
            "cargo",
            "+nightly",
            "check",
            "-p",
            "crate_a",
            "--offline",
        ])
        .env("HEUR_HIR_BIN", env!("CARGO_BIN_EXE_heur-hir"))
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TARGET_DIR", root.path().join("target"))
        .output()
        .expect("narrowed heur gate");
    assert_eq!(
        narrowed.status.code(),
        Some(1),
        "narrowed T2 compile must NOT earn resolved credit; stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&narrowed.stdout),
        String::from_utf8_lossy(&narrowed.stderr)
    );
    let env: serde_json::Value = serde_json::from_slice(&narrowed.stdout).unwrap();
    let t2 = env["tier_receipts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["tier"] == "t2")
        .expect("T2 receipt");
    assert_eq!(
        t2["state"]["state"], "degraded",
        "T2 must be Degraded: {t2}"
    );
    let skipped = t2["skipped_files"].as_array().unwrap();
    assert!(
        skipped.iter().any(|p| p == "crate_b/src/lib.rs"),
        "crate_b/src/lib.rs must be in T2 skipped_files: {t2}"
    );
    assert_eq!(env["audit_summary"]["hazard"]["resolved_count"], 0);
    assert_eq!(
        env["audit_summary"]["hazard"]["unverified_disappearances"],
        1
    );
}
