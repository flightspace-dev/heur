//! CLI integration tests for HE1094:
//! - Fail closed on missing or malformed `<clippy.json>.lints` sidecars.
//! - Explicit `--allow-unverified-clippy` opt-in preserves unverified provenance
//!   when the sidecar is missing while still failing closed on malformed sidecars.
//! - `clippy::run` inherits caller `CARGO_TARGET_DIR` when set and non-empty,
//!   falling back to `target/heur-clippy` when unset or empty.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

fn scratch() -> tempfile::TempDir {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/he1094-tests");
    std::fs::create_dir_all(&dir).unwrap();
    tempfile::tempdir_in(dir).unwrap()
}

fn run_scan_with_cmd(root: &Path, args: &[&str], shell_cmd: &str) -> Output {
    let invocation = heur_core::report::InvocationReport {
        schema_version: heur_core::wire::SCHEMA_VERSION,
        ..Default::default()
    };
    std::fs::write(
        root.join("invocation.json"),
        serde_json::to_vec(&invocation).unwrap(),
    )
    .unwrap();
    Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root)
        .arg("scan")
        .arg("--allow-uninitialized")
        .arg("--no-report-file")
        .args(args)
        .args(["--", "sh", "-c", shell_cmd])
        .env("CARGO_NET_OFFLINE", "true")
        .output()
        .unwrap()
}

fn run_scan(root: &Path, args: &[&str]) -> Output {
    run_scan_with_cmd(
        root,
        args,
        r#"cp invocation.json "$HEURISTIC_RUN_DIR/invocations/fixture.json"; exit 0"#,
    )
}

#[test]
fn scan_clippy_json_fails_closed_when_sidecar_missing() {
    let root = scratch();
    let json = root.path().join("external.json");
    std::fs::write(&json, "").unwrap();

    let output = run_scan(
        root.path(),
        &["--format", "json", "--clippy-json", "external.json"],
    );
    assert!(
        !output.status.success(),
        "expected non-zero exit when sidecar is missing, stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        output.stdout.is_empty(),
        "fail-closed scan must not emit a report on stdout"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("external.json.lints"), "stderr: {stderr}");
    assert!(
        stderr.contains("--allow-unverified-clippy"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("heur scan --clippy"), "stderr: {stderr}");
    assert!(stderr.contains("clippy::<lint>"), "stderr: {stderr}");
    assert!(!stderr.contains("heur clippy"), "stderr: {stderr}");
}

#[test]
fn scan_clippy_json_allow_unverified_succeeds_with_unverified_provenance() {
    let root = scratch();
    let json = root.path().join("external.json");
    std::fs::write(&json, "").unwrap();

    let output = run_scan(
        root.path(),
        &[
            "--format",
            "json",
            "--clippy-json",
            "external.json",
            "--allow-unverified-clippy",
        ],
    );
    assert!(
        output.status.success(),
        "expected exit 0 with --allow-unverified-clippy, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr
            .matches("heur: warning: Clippy counts unverified")
            .count(),
        1,
        "stderr: {stderr}"
    );

    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let clippy = &report["metrics_snapshot"]["clippy_coverage"];
    assert_eq!(clippy["provenance"], "external");
    assert!(clippy["lints_enabled"].is_null());
    assert!(clippy["toolchain"].is_null());
    assert_eq!(
        report["metrics_snapshot"]["assurance"]["guard_hazards"]["total_active"],
        "unverified"
    );
    assert_eq!(
        report["metrics_snapshot"]["assurance"]["api_hygiene"]["counts"]["missing_safety_doc"],
        "unverified"
    );
    let ext_artifacts = report["comparability"]["external_artifacts"]
        .as_array()
        .expect("external_artifacts provenance");
    assert_eq!(ext_artifacts.len(), 1);
    assert_eq!(ext_artifacts[0]["tool"], "clippy");
    assert_eq!(ext_artifacts[0]["source_path"], "external.json");
}

#[test]
fn scan_clippy_json_malformed_sidecar_fails_closed_even_with_allow_unverified() {
    let root = scratch();
    let json = root.path().join("external.json");
    std::fs::write(&json, "").unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&json),
        "-W clippy::await_holding_lock\n",
    )
    .unwrap();

    let output = run_scan(
        root.path(),
        &[
            "--format",
            "json",
            "--clippy-json",
            "external.json",
            "--allow-unverified-clippy",
        ],
    );
    assert!(
        !output.status.success(),
        "expected non-zero exit for malformed sidecar even with --allow-unverified-clippy"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid lint in Clippy sidecar"),
        "stderr: {stderr}"
    );
}

#[test]
fn scan_clippy_json_valid_sidecar_succeeds_without_allow_unverified() {
    let root = scratch();
    let json = root.path().join("external.json");
    std::fs::write(&json, "").unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&json),
        "clippy::await_holding_lock\n",
    )
    .unwrap();

    let output = run_scan(
        root.path(),
        &["--format", "json", "--clippy-json", "external.json"],
    );
    assert!(
        output.status.success(),
        "expected exit 0 with valid sidecar, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["metrics_snapshot"]["clippy_coverage"]["provenance"],
        "external"
    );
    assert_eq!(
        report["metrics_snapshot"]["clippy_coverage"]["lints_enabled"],
        serde_json::json!(["clippy::await_holding_lock"])
    );
    assert_eq!(
        report["metrics_snapshot"]["assurance"]["guard_hazards"]["active_counts"]
            ["await_holding_lock"],
        0
    );
    assert_eq!(
        report["metrics_snapshot"]["assurance"]["guard_hazards"]["active_counts"]
            ["await_holding_refcell_ref"],
        "unverified"
    );
    let ext_artifacts = report["comparability"]["external_artifacts"]
        .as_array()
        .expect("external_artifacts provenance");
    assert_eq!(ext_artifacts.len(), 1);
    assert_eq!(ext_artifacts[0]["tool"], "clippy");
    assert_eq!(ext_artifacts[0]["source_path"], "external.json");
}

#[test]
fn scan_clippy_json_fails_closed_when_wrapped_command_deletes_sidecar() {
    let root = scratch();
    let json = root.path().join("external.json");
    let sidecar = heur_core::clippy::sidecar_path(&json);
    std::fs::write(&json, "").unwrap();
    std::fs::write(&sidecar, "clippy::await_holding_lock\n").unwrap();

    let output = run_scan_with_cmd(
        root.path(),
        &["--format", "json", "--clippy-json", "external.json"],
        r#"cp invocation.json "$HEURISTIC_RUN_DIR/invocations/fixture.json"; rm -f external.json.lints; exit 0"#,
    );
    assert!(
        !sidecar.exists(),
        "wrapped command should have executed and deleted the sidecar"
    );
    assert!(
        !output.status.success(),
        "expected non-zero exit when wrapped command deletes sidecar, stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        output.stdout.is_empty(),
        "fail-closed scan must not emit a report on stdout"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("external.json.lints"), "stderr: {stderr}");
    assert!(
        stderr.contains("--allow-unverified-clippy"),
        "stderr: {stderr}"
    );
}

#[test]
fn scan_clippy_json_allow_unverified_degrades_when_wrapped_command_deletes_sidecar() {
    let root = scratch();
    let json = root.path().join("external.json");
    let sidecar = heur_core::clippy::sidecar_path(&json);
    std::fs::write(&json, "").unwrap();
    std::fs::write(&sidecar, "clippy::await_holding_lock\n").unwrap();

    let output = run_scan_with_cmd(
        root.path(),
        &[
            "--format",
            "json",
            "--clippy-json",
            "external.json",
            "--allow-unverified-clippy",
        ],
        r#"cp invocation.json "$HEURISTIC_RUN_DIR/invocations/fixture.json"; rm -f external.json.lints; exit 0"#,
    );
    assert!(!sidecar.exists());
    assert!(
        output.status.success(),
        "expected exit 0 with --allow-unverified-clippy when sidecar is deleted, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["metrics_snapshot"]["clippy_coverage"]["provenance"],
        "external"
    );
    assert!(
        report["metrics_snapshot"]["clippy_coverage"]["lints_enabled"].is_null(),
        "deleted sidecar must not report stale pre-command lints_enabled"
    );
    assert_eq!(
        report["metrics_snapshot"]["assurance"]["guard_hazards"]["active_counts"]
            ["await_holding_lock"],
        "unverified"
    );
}

#[test]
fn scan_clippy_json_fails_closed_when_wrapped_command_corrupts_sidecar() {
    for allow_unverified in [false, true] {
        let root = scratch();
        let json = root.path().join("external.json");
        let sidecar = heur_core::clippy::sidecar_path(&json);
        std::fs::write(&json, "").unwrap();
        std::fs::write(&sidecar, "clippy::await_holding_lock\n").unwrap();

        let mut args = vec!["--format", "json", "--clippy-json", "external.json"];
        if allow_unverified {
            args.push("--allow-unverified-clippy");
        }

        let output = run_scan_with_cmd(
            root.path(),
            &args,
            r#"cp invocation.json "$HEURISTIC_RUN_DIR/invocations/fixture.json"; printf 'not a lint\n' > external.json.lints; exit 0"#,
        );
        assert_eq!(
            std::fs::read_to_string(&sidecar).unwrap(),
            "not a lint\n",
            "wrapped command should have executed and overwritten the sidecar"
        );
        assert!(
            !output.status.success(),
            "expected non-zero exit when wrapped command corrupts sidecar (allow_unverified={allow_unverified}), stdout: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(
            output.stdout.is_empty(),
            "fail-closed scan must not emit a report on stdout (allow_unverified={allow_unverified})"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("invalid lint in Clippy sidecar"),
            "allow_unverified={allow_unverified}, stderr: {stderr}"
        );
    }
}

#[test]
fn clippy_run_inherits_cargo_target_dir_and_falls_back_when_unset_or_empty() {
    let root = scratch();
    let stub_bin = root.path().join("stub-bin");
    std::fs::create_dir_all(&stub_bin).unwrap();
    let marker = root.path().join("captured-target-dir.txt");

    let stub_cargo = stub_bin.join("cargo");
    std::fs::write(
        &stub_cargo,
        format!(
            "#!/bin/sh\nprintf '%s' \"$CARGO_TARGET_DIR\" > \"{}\"\nexit 0\n",
            marker.display()
        ),
    )
    .unwrap();
    let mut perms = std::fs::metadata(&stub_cargo).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&stub_cargo, perms).unwrap();

    let invocation = heur_core::report::InvocationReport {
        schema_version: heur_core::wire::SCHEMA_VERSION,
        ..Default::default()
    };
    std::fs::write(
        root.path().join("invocation.json"),
        serde_json::to_vec(&invocation).unwrap(),
    )
    .unwrap();

    let base_path = std::env::var_os("PATH").unwrap_or_default();
    let mut combined_path = std::ffi::OsString::from(&stub_bin);
    combined_path.push(":");
    combined_path.push(&base_path);

    let run_with_target_dir = |target_dir: Option<&str>| -> String {
        let _ = std::fs::remove_file(&marker);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_heur"));
        cmd.env("HEUR_HIR_BIN", "none")
            .current_dir(root.path())
            .args([
                "scan",
                "--allow-uninitialized",
                "--no-report-file",
                "--clippy",
                "--format",
                "json",
                "--",
                "sh",
                "-c",
                r#"cp invocation.json "$HEURISTIC_RUN_DIR/invocations/fixture.json"; exit 0"#,
            ])
            .env("PATH", &combined_path)
            .env("CARGO_NET_OFFLINE", "true");
        match target_dir {
            Some(val) => {
                cmd.env("CARGO_TARGET_DIR", val);
            }
            None => {
                cmd.env_remove("CARGO_TARGET_DIR");
            }
        }
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "heur scan --clippy failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::read_to_string(&marker).unwrap()
    };

    assert_eq!(
        run_with_target_dir(Some("/tmp/he1094-inherited-target")),
        "/tmp/he1094-inherited-target"
    );
    assert_eq!(run_with_target_dir(None), "target/heur-clippy");
    assert_eq!(run_with_target_dir(Some("")), "target/heur-clippy");
}

#[test]
fn managed_clippy_caps_deny_warnings_and_ingests_default_style_lints() {
    let root = scratch();
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::write(
        root.path().join("Cargo.toml"),
        r#"[package]
name = "deny_warnings_probe"
version = "0.1.0"
edition = "2021"
publish = false

[workspace]
"#,
    )
    .unwrap();
    std::fs::write(
        root.path().join("src/lib.rs"),
        r#"#![deny(warnings)]

pub fn takes_vec_ref(v: &Vec<u8>) -> usize {
    v.len()
}
"#,
    )
    .unwrap();

    let invocation = heur_core::report::InvocationReport {
        schema_version: heur_core::wire::SCHEMA_VERSION,
        ..Default::default()
    };
    std::fs::write(
        root.path().join("invocation.json"),
        serde_json::to_vec(&invocation).unwrap(),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "scan",
            "--allow-uninitialized",
            "--no-report-file",
            "--clippy",
            "--format",
            "json",
            "--",
            "sh",
            "-c",
            r#"cp invocation.json "$HEURISTIC_RUN_DIR/invocations/fixture.json"; exit 0"#,
        ])
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TARGET_DIR", root.path().join("target"))
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "heur scan --clippy must succeed on #![deny(warnings)] crate, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let enabled = report["metrics_snapshot"]["clippy_coverage"]["lints_enabled"]
        .as_array()
        .expect("lints_enabled array");
    assert_eq!(enabled.len(), 37);
    let additional = report["metrics_snapshot"]["assurance"]["api_hygiene"]["additional_counts"]
        .as_object()
        .expect("additional_counts object");
    assert_eq!(additional.len(), 28);
    assert_eq!(additional["clippy::ptr_arg"], 1);
    assert_eq!(additional["clippy::unwrap_used"], 0);
}
