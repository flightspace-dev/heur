//! End-to-end CLI integration tests for `[[HE1109]]` Phase 4 v2 architecture:
//! - Fail-closed `.heur/` validation and banned `HEUR_*` / `HEURISTIC_*` env vars
//! - `heur gate --stage fast` pass/fail/refusal exit codes & `run_dir` retention
//! - `--format agent-json` bounded envelope + `full_ledger_path` / `retained_run_dir`
//! - Two-Plane `--clippy-json` gating (`ExternalIngested` hazards vs ungated `DiagnosticShape`)
//! - `heur gate --require-improvement` verified reduction vs zero-reduction failure
//! - `heur baseline capture --replace-tiers` guard & `show`/`diff` v1 refusal
//! - Atomic Diagnostic Shape cutover (zero shape items in `findings`, ungated by `heur gate`)

use heur_core::catalog::{EvidenceGrade, Tier};
use heur_core::config::PolicyConfig;
use heur_core::ledger::{
    BaselineEntryV2, BaselineV2, ComparabilityTuple, MeasurementState, TierReceipt,
    BASELINE_SCHEMA_VERSION,
};
use heur_core::report::finding::{Axis, Severity};
use std::path::Path;
use std::process::Command;

fn scratch(label: &str) -> tempfile::TempDir {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/he1113-cli-v2-tests");
    std::fs::create_dir_all(&dir).unwrap();
    tempfile::Builder::new()
        .prefix(&format!("{label}-"))
        .tempdir_in(dir)
        .unwrap()
}

fn init_minimal_crate(root: &Path, lib_src: &str) {
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        r#"[package]
name = "v2_cli_probe"
version = "0.1.0"
edition = "2021"
publish = false

[workspace]
"#,
    )
    .unwrap();
    std::fs::write(root.join("src/lib.rs"), lib_src).unwrap();
}

fn run_heur_init(root: &Path) {
    let out = Command::new(env!("CARGO_BIN_EXE_heur"))
        .current_dir(root)
        .arg("init")
        .output()
        .expect("run heur init");
    assert!(
        out.status.success(),
        "heur init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn clippy_artifact_line(manifest_path: &Path, src_path: &Path) -> String {
    serde_json::json!({
        "reason": "compiler-artifact",
        "manifest_path": manifest_path.to_string_lossy(),
        "target": {
            "kind": ["lib"],
            "crate_types": ["lib"],
            "name": "v2_cli_probe",
            "src_path": src_path.to_string_lossy()
        },
        "fresh": false
    })
    .to_string()
}

fn clippy_diag_line(lint: &str, file: &str, line: u32, message: &str) -> String {
    serde_json::json!({
        "reason": "compiler-message",
        "message": {
            "message": message,
            "code": { "code": lint },
            "level": "warning",
            "spans": [{
                "file_name": file,
                "line_start": line,
                "line_end": line,
                "column_start": 5,
                "column_end": 20,
                "is_primary": true
            }]
        }
    })
    .to_string()
}

#[test]
fn scan_fails_closed_on_invalid_or_legacy_heur_toml_and_warns_on_forbidden_env() {
    // 1. Malformed `.heur/policy.toml` -> exit 2.
    let bad_policy = scratch("bad-policy");
    init_minimal_crate(bad_policy.path(), "pub fn ok() -> u32 { 1 }\n");
    std::fs::create_dir_all(bad_policy.path().join(".heur")).unwrap();
    std::fs::write(
        bad_policy.path().join(".heur/policy.toml"),
        "schema_version = 2\nunknown_field = true\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(bad_policy.path())
        .args(["scan", "--no-report-file"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());

    // 2. Extra legacy `.heur/lints.toml` -> exit 2.
    let extra_toml = scratch("extra-toml");
    init_minimal_crate(extra_toml.path(), "pub fn ok() -> u32 { 1 }\n");
    run_heur_init(extra_toml.path());
    std::fs::write(
        extra_toml.path().join(".heur/lints.toml"),
        "schema_version = 1\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(extra_toml.path())
        .args(["scan", "--no-report-file"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("lints.toml"));

    // 3. Legacy `.heuristic/comments.toml` -> exit 2.
    let legacy_dir = scratch("legacy-dir");
    init_minimal_crate(legacy_dir.path(), "pub fn ok() -> u32 { 1 }\n");
    std::fs::create_dir_all(legacy_dir.path().join(".heuristic")).unwrap();
    std::fs::write(
        legacy_dir.path().join(".heuristic/comments.toml"),
        "schema_version = 1\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(legacy_dir.path())
        .args(["scan", "--no-report-file"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // 4. Forbidden env var on `heur scan` warns on stderr and ignores it (exits 0).
    let env_warn = scratch("scan-env-warn");
    init_minimal_crate(env_warn.path(), "pub fn ok() -> u32 { 1 }\n");
    let out = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .env("HEURISTIC_STRICT", "1")
        .current_dir(env_warn.path())
        .args(["scan", "--no-report-file", "--format", "json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "heur scan should warn and ignore forbidden env var, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("HEURISTIC_STRICT") && stderr.contains("ignoring"),
        "expected env-var warning on stderr: {stderr}"
    );
}

#[test]
fn gate_refuses_forbidden_env_vars_and_v1_baseline_with_exit_2() {
    let root = scratch("gate-refusals");
    init_minimal_crate(root.path(), "pub fn ok() -> u32 { 1 }\n");
    run_heur_init(root.path());

    // 1. Forbidden env vars -> exit 2 (`EnvOverrideForbidden`) in both pretty & agent-json.
    for var in [
        "HEURISTIC_STRICT",
        "HEURISTIC_RUN_ID",
        "HEUR_ALLOW_UNINITIALIZED",
        "HEUR_FN_LOC_THRESHOLD",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_heur"))
            .env("HEUR_HIR_BIN", "none")
            .env(var, "1")
            .current_dir(root.path())
            .args([
                "gate",
                "--stage",
                "fast",
                "--no-report-file",
                "--format",
                "agent-json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "gate must refuse {var} with exit 2; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let envelope: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("parse agent-json refusal envelope");
        assert_eq!(envelope["outcome"]["status"], "refused");
        assert_eq!(
            envelope["outcome"]["refusal"]["kind"],
            "env_override_forbidden"
        );
    }

    // 2. Legacy v1 baseline -> exit 2 with actionable `heur baseline capture` guidance.
    std::fs::write(
        root.path().join(".heur/baseline.json"),
        r#"{"schema_version": 1, "entries": []}"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["gate", "--stage", "fast", "--no-report-file"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("heur baseline capture"),
        "v1 baseline refusal must guide operator to `heur baseline capture`: {stderr}"
    );
}

#[test]
fn gate_fast_stage_passes_on_clean_fails_on_new_hazard_suppression_and_retains_run_dir() {
    let root = scratch("gate-retention");
    init_minimal_crate(root.path(), "pub fn clean(x: u32) -> u32 { x + 1 }\n");
    run_heur_init(root.path());

    // Capture initial v2 baseline on T0,T1.
    let cap = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["baseline", "capture"])
        .output()
        .unwrap();
    assert!(
        cap.status.success(),
        "baseline capture failed: {}",
        String::from_utf8_lossy(&cap.stderr)
    );
    assert!(root.path().join(".heur/baseline.json").is_file());

    // Clean gate pass: exit 0 AND temporary run_dir is cleaned up!
    let pass = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--format",
            "agent-json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        pass.status.code(),
        Some(0),
        "expected gate pass, stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&pass.stderr),
        String::from_utf8_lossy(&pass.stdout)
    );
    let pass_env: serde_json::Value = serde_json::from_slice(&pass.stdout).unwrap();
    assert_eq!(pass_env["outcome"]["status"], "pass");
    assert!(pass_env["retained_run_dir"].is_null());
    let runs_dir = root.path().join(".heur/out/runs");
    if runs_dir.exists() {
        let remaining: Vec<_> = std::fs::read_dir(&runs_dir).unwrap().collect();
        assert!(
            remaining.is_empty(),
            "Pass gate must clean up temporary run_dir, found: {remaining:?}"
        );
    }

    // Introduce an unbaselined hazard suppression -> gate FAILS (exit 1) and RETAINS run_dir!
    std::fs::write(
        root.path().join("src/lib.rs"),
        "#[allow(clippy::unwrap_used)]\npub fn bad(x: Option<u32>) -> u32 { x.unwrap() }\n",
    )
    .unwrap();
    let fail = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--format",
            "agent-json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        fail.status.code(),
        Some(1),
        "expected gate fail on new hazard suppression; stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&fail.stderr),
        String::from_utf8_lossy(&fail.stdout)
    );
    assert!(
        fail.stdout.len() <= 32 * 1024,
        "agent-json summary must stay <= 32 KB"
    );
    let fail_env: serde_json::Value = serde_json::from_slice(&fail.stdout).unwrap();
    assert_eq!(fail_env["outcome"]["status"], "fail");
    let retained = fail_env["retained_run_dir"]
        .as_str()
        .expect("retained_run_dir must be populated on Fail");
    let retained_path = Path::new(retained);
    assert!(
        retained_path.is_dir(),
        "retained_run_dir must exist on disk"
    );
    assert!(retained_path.join("ledger.json").is_file());
    assert!(retained_path.join("gate.json").is_file());
}

#[test]
fn gate_fast_stage_clippy_json_gates_hazards_and_isolates_diagnostic_shape() {
    let root = scratch("clippy-two-plane-gate");
    init_minimal_crate(
        root.path(),
        "pub fn work() -> usize {\n    let x = 1;\n    let y = 2;\n    x + y\n}\n",
    );
    run_heur_init(root.path());

    // Capture empty baseline.
    let cap = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["baseline", "capture"])
        .output()
        .unwrap();
    assert!(cap.status.success());

    // 1. Clippy JSON containing ONLY a DiagnosticShape lint (`clippy::struct_excessive_bools`):
    //    must route to `diagnostic_shape.proxy_shape_notes`, leave `findings` empty,
    //    and PASS `heur gate --stage fast`!
    let shape_json = root.path().join("clippy-shape.json");
    std::fs::write(
        &shape_json,
        clippy_diag_line(
            "clippy::struct_excessive_bools",
            "src/lib.rs",
            1,
            "more than 3 bools in a struct",
        ),
    )
    .unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&shape_json),
        "clippy::struct_excessive_bools\n",
    )
    .unwrap();

    let scan_shape = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "scan",
            "--no-report-file",
            "--format",
            "json",
            "--clippy-json",
            "clippy-shape.json",
        ])
        .output()
        .unwrap();
    assert!(scan_shape.status.success());
    let shape_ledger: serde_json::Value = serde_json::from_slice(&scan_shape.stdout).unwrap();
    assert!(
        shape_ledger["findings"].as_array().unwrap().is_empty(),
        "DiagnosticShape Clippy lint must never enter findings"
    );
    let notes = shape_ledger["diagnostic_shape"]["proxy_shape_notes"]
        .as_array()
        .expect("proxy_shape_notes array");
    assert!(
        notes
            .iter()
            .any(|n| n.as_str().unwrap_or("").contains("struct_excessive_bools")),
        "expected struct_excessive_bools in proxy_shape_notes: {notes:?}"
    );

    let gate_shape = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--clippy-json",
            "clippy-shape.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        gate_shape.status.code(),
        Some(0),
        "DiagnosticShape-only Clippy JSON must not fail gate: {}",
        String::from_utf8_lossy(&gate_shape.stderr)
    );

    // 2. Clippy JSON containing a built-in Invariant Hazard (`clippy::await_holding_lock`):
    //    must enter `findings` as `ExternalIngested` and FAIL `heur gate --stage fast`!
    let hazard_json = root.path().join("clippy-hazard.json");
    std::fs::write(
        &hazard_json,
        clippy_diag_line(
            "clippy::await_holding_lock",
            "src/lib.rs",
            2,
            "this MutexGuard is held across an await point",
        ),
    )
    .unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&hazard_json),
        "clippy::await_holding_lock\n",
    )
    .unwrap();

    let gate_hazard = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--format",
            "agent-json",
            "--clippy-json",
            "clippy-hazard.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        gate_hazard.status.code(),
        Some(1),
        "Clippy hazard must fail gate; stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&gate_hazard.stdout),
        String::from_utf8_lossy(&gate_hazard.stderr)
    );
    let env_val: serde_json::Value = serde_json::from_slice(&gate_hazard.stdout).unwrap();
    assert_eq!(env_val["outcome"]["status"], "fail");
    assert!(!env_val["culprit_finding_ids"]
        .as_array()
        .unwrap()
        .is_empty());
    let retained_dir = Path::new(env_val["retained_run_dir"].as_str().unwrap());
    let full_ledger_raw = std::fs::read_to_string(retained_dir.join("ledger.json")).unwrap();
    let full_ledger: serde_json::Value = serde_json::from_str(&full_ledger_raw).unwrap();
    let findings = full_ledger["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["detector_id"], "clippy::await_holding_lock");
    assert_eq!(findings[0]["evidence_grade"], "external_ingested");
}

#[test]
fn gate_require_improvement_passes_on_verified_reduction_and_fails_without_reduction() {
    let root = scratch("require-improvement");
    init_minimal_crate(
        root.path(),
        "pub fn work() -> usize {\n    let x = 1;\n    x\n}\n",
    );
    run_heur_init(root.path());

    let artifact_line = clippy_artifact_line(
        &root.path().join("Cargo.toml"),
        &root.path().join("src/lib.rs"),
    );
    let realistic_clean =
        format!("{artifact_line}\n{{\"reason\":\"build-finished\",\"success\":true}}\n");

    let with_hazard = root.path().join("before.json");
    std::fs::write(
        &with_hazard,
        format!(
            "{}\n{}\n{{\"reason\":\"build-finished\",\"success\":true}}\n",
            clippy_diag_line(
                "clippy::await_holding_lock",
                "src/lib.rs",
                2,
                "MutexGuard held across await",
            ),
            artifact_line
        ),
    )
    .unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&with_hazard),
        "clippy::await_holding_lock\n",
    )
    .unwrap();

    let empty_clippy = root.path().join("after_empty.json");
    std::fs::write(&empty_clippy, "").unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&empty_clippy),
        "clippy::await_holding_lock\n",
    )
    .unwrap();

    let trivial_obj_clippy = root.path().join("after_trivial_obj.json");
    std::fs::write(&trivial_obj_clippy, "{}\n").unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&trivial_obj_clippy),
        "clippy::await_holding_lock\n",
    )
    .unwrap();

    let no_artifact_clippy = root.path().join("after_no_artifact.json");
    std::fs::write(
        &no_artifact_clippy,
        "{\"reason\":\"build-finished\",\"success\":true}\n",
    )
    .unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&no_artifact_clippy),
        "clippy::await_holding_lock\n",
    )
    .unwrap();

    let failed_build_clippy = root.path().join("after_failed_build.json");
    std::fs::write(
        &failed_build_clippy,
        format!("{artifact_line}\n{{\"reason\":\"build-finished\",\"success\":false}}\n"),
    )
    .unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&failed_build_clippy),
        "clippy::await_holding_lock\n",
    )
    .unwrap();

    let narrow_clippy = root.path().join("after_narrow.json");
    std::fs::write(&narrow_clippy, &realistic_clean).unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&narrow_clippy),
        "clippy::unwrap_used\n",
    )
    .unwrap();

    let no_sidecar_clippy = root.path().join("after_no_sidecar.json");
    std::fs::write(&no_sidecar_clippy, &realistic_clean).unwrap();

    let malformed_clippy = root.path().join("after_malformed.json");
    std::fs::write(&malformed_clippy, "{not valid json\n").unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&malformed_clippy),
        "clippy::await_holding_lock\n",
    )
    .unwrap();

    let clean_clippy = root.path().join("after.json");
    std::fs::write(&clean_clippy, &realistic_clean).unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&clean_clippy),
        "clippy::await_holding_lock\n",
    )
    .unwrap();

    let stale_mtime_clippy = root.path().join("after_stale_mtime.json");
    std::fs::write(&stale_mtime_clippy, &realistic_clean).unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&stale_mtime_clippy),
        "clippy::await_holding_lock\n",
    )
    .unwrap();
    let older = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stale_mtime_clippy)
        .unwrap()
        .set_modified(older)
        .unwrap();

    // Stop git discovery at `root`'s parent so this test exercises the non-git mtime freshness path
    // cleanly (git-repo `.provenance.json` freshness is verified in `gate_stale_clippy_head_*`).
    let git_ceiling = root.path().parent().unwrap();

    // Capture baseline containing the 1 ExternalIngested hazard.
    let cap = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .env("GIT_CEILING_DIRECTORIES", git_ceiling)
        .current_dir(root.path())
        .args(["baseline", "capture", "--clippy-json", "before.json"])
        .output()
        .unwrap();
    assert!(
        cap.status.success(),
        "baseline capture failed: {}",
        String::from_utf8_lossy(&cap.stderr)
    );

    // 1. Same hazard still present -> `--require-improvement` MUST FAIL (exit 1).
    let no_improve = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .env("GIT_CEILING_DIRECTORIES", git_ceiling)
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--require-improvement",
            "--clippy-json",
            "before.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        no_improve.status.code(),
        Some(1),
        "expected fail when hazard count did not decrease"
    );

    // 2. Empty 0-byte, trivial `{}`, build-finished without `compiler-artifact`,
    //    failed `build-finished: false`, narrow sidecar, and stale mtime MUST ALL FAIL (exit 1).
    for (label, json_name) in [
        ("empty 0-byte JSON", "after_empty.json"),
        ("trivial `{}` JSON", "after_trivial_obj.json"),
        (
            "build-finished without compiler-artifact",
            "after_no_artifact.json",
        ),
        (
            "failed build-finished (success: false)",
            "after_failed_build.json",
        ),
        (
            "narrow sidecar omitting baselined lint",
            "after_narrow.json",
        ),
        (
            "stale mtime older than src/lib.rs",
            "after_stale_mtime.json",
        ),
    ] {
        let attempt = Command::new(env!("CARGO_BIN_EXE_heur"))
            .env("HEUR_HIR_BIN", "none")
            .env("GIT_CEILING_DIRECTORIES", git_ceiling)
            .current_dir(root.path())
            .args([
                "gate",
                "--stage",
                "fast",
                "--no-report-file",
                "--require-improvement",
                "--clippy-json",
                json_name,
            ])
            .output()
            .unwrap();
        assert_eq!(
            attempt.status.code(),
            Some(1),
            "{label} must NOT earn resolved credit; stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&attempt.stdout),
            String::from_utf8_lossy(&attempt.stderr)
        );
    }

    // 3. Missing sidecar MUST REFUSE (exit 2) with valid agent-json stdout.
    let no_sidecar_attempt = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .env("GIT_CEILING_DIRECTORIES", git_ceiling)
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--format",
            "agent-json",
            "--require-improvement",
            "--clippy-json",
            "after_no_sidecar.json",
        ])
        .output()
        .unwrap();
    assert_eq!(no_sidecar_attempt.status.code(), Some(2));
    let env_no_sidecar: serde_json::Value =
        serde_json::from_slice(&no_sidecar_attempt.stdout).expect("valid agent-json on refusal");
    assert_eq!(env_no_sidecar["outcome"]["status"], "refused");

    // 4. Malformed NDJSON MUST REFUSE (exit 2) with valid agent-json stdout.
    let malformed_attempt = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .env("GIT_CEILING_DIRECTORIES", git_ceiling)
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--format",
            "agent-json",
            "--require-improvement",
            "--clippy-json",
            "after_malformed.json",
        ])
        .output()
        .unwrap();
    assert_eq!(malformed_attempt.status.code(), Some(2));
    let env_malformed: serde_json::Value =
        serde_json::from_slice(&malformed_attempt.stdout).expect("valid agent-json on malformed");
    assert_eq!(env_malformed["outcome"]["status"], "refused");

    // 5. Realistic fresh `after.json` (workspace `compiler-artifact` + `build-finished: true` +
    //    matching `.lints` sidecar + fresh mtime >= src/lib.rs) -> PASS (exit 0).
    let improved = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .env("GIT_CEILING_DIRECTORIES", git_ceiling)
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--require-improvement",
            "--clippy-json",
            "after.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        improved.status.code(),
        Some(0),
        "expected pass on verified hazard reduction; stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&improved.stdout),
        String::from_utf8_lossy(&improved.stderr)
    );
}

#[test]
fn baseline_capture_enforces_replace_tiers_guard_and_show_diff_refuse_v1() {
    let root = scratch("replace-tiers");
    init_minimal_crate(root.path(), "pub fn ok() -> u32 { 1 }\n");
    run_heur_init(root.path());

    // Write a v2 baseline carrying a stronger-grade CompilerProven (T2) entry.
    let strong_baseline = BaselineV2 {
        schema_version: BASELINE_SCHEMA_VERSION,
        comparability: ComparabilityTuple::current(
            serde_json::to_value(PolicyConfig::default_v2().to_snapshot()).unwrap(),
        ),
        tier_receipts: vec![
            TierReceipt {
                tier: Tier::T0,
                state: MeasurementState::Measured,
                files_measured: 1,
                files_total: 1,
                skipped_files: Vec::new(),
                duration_ms: 1,
                invocation_count: 0,
            },
            TierReceipt {
                tier: Tier::T1,
                state: MeasurementState::Measured,
                files_measured: 1,
                files_total: 1,
                skipped_files: Vec::new(),
                duration_ms: 1,
                invocation_count: 0,
            },
            TierReceipt {
                tier: Tier::T2,
                state: MeasurementState::Measured,
                files_measured: 1,
                files_total: 1,
                skipped_files: Vec::new(),
                duration_ms: 10,
                invocation_count: 1,
            },
        ],
        entries: vec![BaselineEntryV2 {
            id: "f-t2-1".into(),
            reconciliation_keys: vec!["rk:v1:f-t2-1".into()],
            detector_id: "hir::unwrap_in_result_fn".into(),
            lint: "unwrap_in_result_fn".into(),
            evidence_grade: EvidenceGrade::CompilerProven,
            rule_revision: 1,
            path: "src/lib.rs".into(),
            line: 1,
            axis: Axis::Correctness,
            severity: Severity::Warn,
            first_seen: "2026-04-24T00:00:00Z".into(),
            last_seen: None,
            allowed_until: None,
            rationale: None,
            owner_review: None,
            accepted_weight: None,
            ext: Default::default(),
        }],
        approved_suppressions: Vec::new(),
    };
    let baseline_path = root.path().join(".heur/baseline.json");
    strong_baseline.save(&baseline_path).unwrap();

    // T0,T1 capture without `--replace-tiers` MUST REFUSE with exit 2.
    let refused = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["baseline", "capture"])
        .output()
        .unwrap();
    assert_eq!(
        refused.status.code(),
        Some(2),
        "baseline capture must refuse overwriting stronger-grade entries without --replace-tiers"
    );
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--replace-tiers"));

    // With `--replace-tiers`, capture succeeds and replaces baseline.
    let replaced = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["baseline", "capture", "--replace-tiers"])
        .output()
        .unwrap();
    assert!(
        replaced.status.success(),
        "baseline capture --replace-tiers failed: {}",
        String::from_utf8_lossy(&replaced.stderr)
    );

    // `baseline show` succeeds on v2 baseline.
    let show = Command::new(env!("CARGO_BIN_EXE_heur"))
        .current_dir(root.path())
        .args(["baseline", "show", "--baseline", ".heur/baseline.json"])
        .output()
        .unwrap();
    assert!(
        show.status.success(),
        "baseline show failed: {}",
        String::from_utf8_lossy(&show.stderr)
    );

    // `baseline show` refuses v1 baselines with exit 2.
    let v1_path = root.path().join("v1-baseline.json");
    std::fs::write(&v1_path, r#"{"schema_version": 1, "entries": []}"#).unwrap();
    let show_v1 = Command::new(env!("CARGO_BIN_EXE_heur"))
        .current_dir(root.path())
        .args(["baseline", "show", "--baseline", "v1-baseline.json"])
        .output()
        .unwrap();
    assert_eq!(show_v1.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&show_v1.stderr).contains("heur baseline capture"));
}

#[test]
fn diagnostic_shape_cutover_never_emits_shape_items_in_findings_and_never_fails_gate() {
    let root = scratch("diagnostic-shape-cutover");
    init_minimal_crate(
        root.path(),
        r#"pub fn deep(a: bool) -> i32 {
    if a {
        if a {
            if a {
                return 1;
            }
        }
    }
    0
}
"#,
    );
    run_heur_init(root.path());
    std::fs::write(
        root.path().join(".heur/domain.toml"),
        "schema_version = 2\n\n[diagnostic_shape]\nfile_loc = 3\nfn_loc = 2\nnesting = 2\n",
    )
    .unwrap();

    // `heur scan --format json` must emit ZERO shape items in `findings`,
    // and populate `diagnostic_shape.{file_loc_items,fn_loc_items,nesting_items}`.
    let scan = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["scan", "--no-report-file", "--format", "json"])
        .output()
        .unwrap();
    assert!(scan.status.success());
    let ledger: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    assert!(
        ledger["findings"].as_array().unwrap().is_empty(),
        "Diagnostic Shape items must NEVER enter ledger.findings: {}",
        ledger["findings"]
    );
    assert!(
        !ledger["diagnostic_shape"]["file_loc_items"]
            .as_array()
            .unwrap()
            .is_empty(),
        "expected file_loc_items in diagnostic_shape"
    );
    assert!(
        !ledger["diagnostic_shape"]["fn_loc_items"]
            .as_array()
            .unwrap()
            .is_empty(),
        "expected fn_loc_items in diagnostic_shape"
    );
    assert!(
        !ledger["diagnostic_shape"]["nesting_items"]
            .as_array()
            .unwrap()
            .is_empty(),
        "expected nesting_items in diagnostic_shape"
    );

    // `heur gate --stage fast` without any baseline STILL PASSES (exit 0) because
    // Diagnostic Shape is strictly ungated!
    let gate = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["gate", "--stage", "fast", "--no-report-file"])
        .output()
        .unwrap();
    assert_eq!(
        gate.status.code(),
        Some(0),
        "Diagnostic Shape hotspots must never fail heur gate; stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&gate.stderr),
        String::from_utf8_lossy(&gate.stdout)
    );
}

#[test]
fn gate_tracks_dev_only_feature_suppressions_and_stale_clippy_head_and_refusal_exit_codes() {
    let root = scratch("dev-only-and-refusals");
    init_minimal_crate(root.path(), "pub fn clean() -> u32 { 1 }\n");
    run_heur_init(root.path());

    // Configure `dev_only_features = ["dev-only"]` in `.heur/policy.toml`.
    let policy_path = root.path().join(".heur/policy.toml");
    let policy_text = std::fs::read_to_string(&policy_path).unwrap().replace(
        "dev_only_features = []",
        "dev_only_features = [\"dev-only\"]",
    );
    std::fs::write(&policy_path, policy_text).unwrap();

    // Capture clean baseline (0 dev_only_features sites).
    let cap = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["baseline", "capture"])
        .output()
        .unwrap();
    assert!(cap.status.success());

    // Adding a new `#[cfg(feature = "dev-only")]` exclusion MUST increment
    // `hazard_unbaselined_new` and FAIL `heur gate` (exit 1)!
    std::fs::write(
        root.path().join("src/lib.rs"),
        "pub fn clean() -> u32 { 1 }\n\n#[cfg(feature = \"dev-only\")]\npub fn hidden() {}\n",
    )
    .unwrap();
    let gate_fail = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--format",
            "agent-json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        gate_fail.status.code(),
        Some(1),
        "new dev_only_features exclusion must fail gate; stdout: {}",
        String::from_utf8_lossy(&gate_fail.stdout)
    );
    let env: serde_json::Value = serde_json::from_slice(&gate_fail.stdout).unwrap();
    assert_eq!(
        env["audit_summary"]["suppressions"]["hazard_unbaselined_new"],
        1
    );

    // Recapture baseline -> now the 1 site is approved and gate PASSES (exit 0).
    let cap2 = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["baseline", "capture"])
        .output()
        .unwrap();
    assert!(cap2.status.success());
    let gate_pass = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["gate", "--stage", "fast", "--no-report-file"])
        .output()
        .unwrap();
    assert_eq!(gate_pass.status.code(), Some(0));

    // Adding a 2nd `#[cfg(feature = "dev-only")]` site in the same file MUST FAIL
    // because approvals are count-anchored (`count = 1`)!
    std::fs::write(
        root.path().join("src/lib.rs"),
        "pub fn clean() -> u32 { 1 }\n\n#[cfg(feature = \"dev-only\")]\npub fn hidden() {}\n\n#[cfg(feature = \"dev-only\")]\npub fn hidden2() {}\n",
    )
    .unwrap();
    let gate_fail2 = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--format",
            "agent-json",
        ])
        .output()
        .unwrap();
    assert_eq!(gate_fail2.status.code(), Some(1));
    let env2: serde_json::Value = serde_json::from_slice(&gate_fail2.stdout).unwrap();
    assert_eq!(
        env2["audit_summary"]["suppressions"]["baseline_approved"],
        1
    );
    assert_eq!(
        env2["audit_summary"]["suppressions"]["hazard_unbaselined_new"],
        1
    );

    // Bad `--since` ref -> exit 2 (Refused, NOT 1) with valid agent-json stdout & zero leaked run_dir.
    let runs_dir = root.path().join(".heur/out/runs");
    let _ = std::fs::remove_dir_all(&runs_dir);
    let bad_since = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--since",
            "definitely-nonexistent-ref-xyz",
            "--format",
            "agent-json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_since.status.code(), Some(2));
    let env_since: serde_json::Value =
        serde_json::from_slice(&bad_since.stdout).expect("valid agent-json on bad --since");
    assert_eq!(env_since["outcome"]["status"], "refused");
    let leaked_runs = std::fs::read_dir(&runs_dir)
        .map(|it| it.count())
        .unwrap_or(0);
    assert_eq!(leaked_runs, 0, "bad --since must not leak run_dir");

    // `--clippy-json` when T1 is excluded -> refused (exit 2) on gate.
    let clippy_excluded = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--tier",
            "T0",
            "--clippy-json",
            "missing.json",
            "--no-report-file",
            "--format",
            "agent-json",
        ])
        .output()
        .unwrap();
    assert_eq!(clippy_excluded.status.code(), Some(2));

    // `heur scan --format agent-json` exits 0, reports `outcome: pass`, and sets `full_ledger_path: None`.
    let scan_agent = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["scan", "--no-report-file", "--format", "agent-json"])
        .output()
        .unwrap();
    assert_eq!(scan_agent.status.code(), Some(0));
    let scan_env: serde_json::Value = serde_json::from_slice(&scan_agent.stdout).unwrap();
    assert_eq!(scan_env["outcome"]["status"], "pass");
    assert!(scan_env["retained_run_dir"].is_null());

    // Gate refuses if only `.heur/domain.toml` exists and `.heur/policy.toml` is missing.
    let only_domain = scratch("only-domain");
    init_minimal_crate(only_domain.path(), "pub fn ok() -> u32 { 1 }\n");
    std::fs::create_dir_all(only_domain.path().join(".heur")).unwrap();
    std::fs::write(
        only_domain.path().join(".heur/domain.toml"),
        "schema_version = 2\n",
    )
    .unwrap();
    let gate_no_policy = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(only_domain.path())
        .args(["gate", "--no-report-file", "--format", "agent-json"])
        .output()
        .unwrap();
    assert_eq!(gate_no_policy.status.code(), Some(2));
    let no_pol_env: serde_json::Value = serde_json::from_slice(&gate_no_policy.stdout).unwrap();
    assert_eq!(no_pol_env["outcome"]["status"], "refused");
}

#[test]
fn gate_stale_clippy_head_and_empty_since_diff_and_internal_error_exit_3() {
    let root = scratch("git-stale-clippy");
    init_minimal_crate(root.path(), "pub fn ok() -> u32 { 1 }\n");
    run_heur_init(root.path());

    // Initialize a real git repo with 1 commit so HEAD SHA is populated.
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(root.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "initial"]);

    // Capture baseline with 1 Clippy hazard in `crates/target/src/lib.rs` (plus sibling `crates/other`).
    std::fs::write(
        root.path().join("Cargo.toml"),
        r#"[package]
name = "v2_cli_probe"
version = "0.1.0"
edition = "2021"
publish = false

[workspace]
members = ["crates/target", "crates/other"]
"#,
    )
    .unwrap();
    std::fs::create_dir_all(root.path().join("crates/target/src")).unwrap();
    std::fs::create_dir_all(root.path().join("crates/other/src")).unwrap();
    std::fs::write(
        root.path().join("crates/target/Cargo.toml"),
        "[package]\nname = \"target_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("crates/target/src/lib.rs"),
        "pub fn target_ok() -> u32 { 1 }\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("crates/other/Cargo.toml"),
        "[package]\nname = \"other_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("crates/other/src/lib.rs"),
        "pub fn other_ok() -> u32 { 2 }\n",
    )
    .unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "add member crates"]);
    let head_sha = String::from_utf8(
        Command::new("git")
            .current_dir(root.path())
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    let target_artifact = clippy_artifact_line(
        &root.path().join("crates/target/Cargo.toml"),
        &root.path().join("crates/target/src/lib.rs"),
    );
    let other_artifact = clippy_artifact_line(
        &root.path().join("crates/other/Cargo.toml"),
        &root.path().join("crates/other/src/lib.rs"),
    );
    let realistic_target_clean =
        format!("{target_artifact}\n{{\"reason\":\"build-finished\",\"success\":true}}\n");

    let before = root.path().join("before.json");
    std::fs::write(
        &before,
        format!(
            "{}\n{}\n{{\"reason\":\"build-finished\",\"success\":true}}\n",
            clippy_diag_line(
                "clippy::unwrap_used",
                "crates/target/src/lib.rs",
                1,
                "used unwrap"
            ),
            target_artifact
        ),
    )
    .unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&before),
        "clippy::unwrap_used\n",
    )
    .unwrap();
    let cap = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["baseline", "capture", "--clippy-json", "before.json"])
        .output()
        .unwrap();
    assert!(cap.status.success());

    // 1. In a git repo, a Clippy JSON with NO `.provenance.json` sidecar MUST NOT earn resolved credit!
    let no_prov = root.path().join("no_prov.json");
    std::fs::write(&no_prov, &realistic_target_clean).unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&no_prov),
        "clippy::unwrap_used\n",
    )
    .unwrap();
    let no_prov_gate = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--require-improvement",
            "--clippy-json",
            "no_prov.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        no_prov_gate.status.code(),
        Some(1),
        "git repo Clippy JSON without `.provenance.json` must NOT resolve findings"
    );

    // 2. Malformed `.provenance.json` MUST FAIL CLOSED with exit 2!
    let bad_prov = root.path().join("bad_prov.json");
    std::fs::write(&bad_prov, &realistic_target_clean).unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&bad_prov),
        "clippy::unwrap_used\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("bad_prov.json.provenance.json"),
        "{corrupt",
    )
    .unwrap();
    let bad_prov_gate = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--format",
            "agent-json",
            "--require-improvement",
            "--clippy-json",
            "bad_prov.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        bad_prov_gate.status.code(),
        Some(2),
        "malformed `.provenance.json` must refuse with exit 2"
    );

    // 3. Clean Clippy JSON with a STALE `.provenance.json` HEAD SHA must NOT earn resolved credit!
    let stale = root.path().join("stale.json");
    std::fs::write(&stale, &realistic_target_clean).unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&stale),
        "clippy::unwrap_used\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("stale.json.provenance.json"),
        r#"{"repo_head_sha": "0000000000000000000000000000000000000000"}"#,
    )
    .unwrap();

    let stale_gate = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--require-improvement",
            "--clippy-json",
            "stale.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        stale_gate.status.code(),
        Some(1),
        "stale Clippy provenance HEAD must NOT resolve findings"
    );

    // 4. Partial Clippy JSON covering only `crates/other` (matching HEAD + valid `.lints`)
    //    must NOT resolve a baseline finding in `crates/target/src/lib.rs`!
    let partial_crate = root.path().join("partial_crate.json");
    std::fs::write(
        &partial_crate,
        format!("{other_artifact}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"),
    )
    .unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&partial_crate),
        "clippy::unwrap_used\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("partial_crate.json.provenance.json"),
        format!(r#"{{"repo_head_sha": "{head_sha}"}}"#),
    )
    .unwrap();
    let partial_gate = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--require-improvement",
            "--clippy-json",
            "partial_crate.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        partial_gate.status.code(),
        Some(1),
        "partial Clippy JSON compiling only crates/other must NOT resolve crates/target findings"
    );

    // 4b. Root-package-only Clippy JSON (`manifest_path = <root>/Cargo.toml`, `""`) in this
    //     mixed workspace MUST NOT resolve a baseline finding in member `crates/target/src/lib.rs`!
    let root_manifest_str = root.path().join("Cargo.toml").display().to_string();
    let root_src_str = root.path().join("src/lib.rs").display().to_string();
    let root_only_artifact = serde_json::json!({
        "reason": "compiler-artifact",
        "manifest_path": root_manifest_str,
        "target": { "kind": ["lib"], "src_path": root_src_str },
    })
    .to_string();
    let root_only_clippy = root.path().join("root_only.json");
    std::fs::write(
        &root_only_clippy,
        format!("{root_only_artifact}\n{{\"reason\":\"build-finished\",\"success\":true}}\n"),
    )
    .unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&root_only_clippy),
        "clippy::unwrap_used\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("root_only.json.provenance.json"),
        format!(r#"{{"repo_head_sha": "{head_sha}"}}"#),
    )
    .unwrap();
    let root_only_gate = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--require-improvement",
            "--clippy-json",
            "root_only.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        root_only_gate.status.code(),
        Some(1),
        "root-package-only Clippy JSON in a mixed workspace must NOT resolve crates/target findings; stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&root_only_gate.stdout),
        String::from_utf8_lossy(&root_only_gate.stderr)
    );

    // 5. Realistic Clippy JSON covering `crates/target` + `build-finished: true` +
    //    matching `.lints` + matching `.provenance.json` HEAD + fresh mtime -> PASS (exit 0)!
    let fresh_valid = root.path().join("fresh_valid.json");
    std::fs::write(&fresh_valid, &realistic_target_clean).unwrap();
    std::fs::write(
        heur_core::clippy::sidecar_path(&fresh_valid),
        "clippy::unwrap_used\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("fresh_valid.json.provenance.json"),
        format!(r#"{{"repo_head_sha": "{head_sha}"}}"#),
    )
    .unwrap();
    let fresh_valid_gate = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--require-improvement",
            "--clippy-json",
            "fresh_valid.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        fresh_valid_gate.status.code(),
        Some(0),
        "realistic fresh Clippy JSON with matching provenance must PASS; stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&fresh_valid_gate.stdout),
        String::from_utf8_lossy(&fresh_valid_gate.stderr)
    );

    // `--since HEAD` (0 touched files) passes empty touched set -> `touched_findings` is empty even when findings exist!
    let since_empty = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "fast",
            "--no-report-file",
            "--since",
            "HEAD",
            "--clippy-json",
            "before.json",
            "--format",
            "agent-json",
        ])
        .output()
        .unwrap();
    assert_eq!(since_empty.status.code(), Some(0));
    let since_env: serde_json::Value = serde_json::from_slice(&since_empty.stdout).unwrap();
    assert!(
        since_env["touched_findings"].as_array().unwrap().is_empty(),
        "--since HEAD with 0 touched files must emit empty touched_findings, got: {}",
        since_env["touched_findings"]
    );

    // Wrapped command spawn failure -> exit 3 (internal tool error, NEVER exit 1).
    let spawn_err = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "gate",
            "--stage",
            "full",
            "--no-report-file",
            "--",
            "definitely-nonexistent-binary-heur-xyz",
        ])
        .output()
        .unwrap();
    assert_eq!(
        spawn_err.status.code(),
        Some(3),
        "command spawn failure must exit 3 (internal error), got {:?}; stderr: {}",
        spawn_err.status.code(),
        String::from_utf8_lossy(&spawn_err.stderr)
    );
}
