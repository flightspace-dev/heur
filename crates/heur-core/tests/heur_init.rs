//! End-to-end integration tests for `[[HE1103]]` & `[[HE1109]]` Phase 4 Item 18:
//! - `heur scan` is zero-config read-only when `.heur/` is absent, while `heur gate`
//!   fails closed (exit code 2 + signpost) when `.heur/policy.toml` is missing.
//! - `baseline merge` and `init` do not require `.heur/` initialization.
//! - Banned `HEUR_*` / `HEURISTIC_*` environment overrides are refused on `heur gate`
//!   and warned/ignored on `heur scan`.
//! - `heur init` scaffolds the 2 schema v2 files (`.heur/domain.toml` and
//!   `.heur/policy.toml`) with zero extra `.heur/*.toml` files, passes
//!   `WorkspaceConfigV2::load`, preserves existing files without `--force`,
//!   overwrites with `--force`, updates `.gitignore` idempotently, and
//!   `--print-workspace-lints` prints `[workspace.lints.clippy]` without
//!   mutating `Cargo.toml`.

use heur_core::config::{DomainConfig, PolicyConfig, WorkspaceConfigV2};
use std::path::Path;
use std::process::Command;

fn scratch(label: &str) -> tempfile::TempDir {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/he1103-tests");
    std::fs::create_dir_all(&dir).unwrap();
    tempfile::Builder::new()
        .prefix(&format!("{label}-"))
        .tempdir_in(dir)
        .unwrap()
}

fn write_invocation_fixture(root: &Path) {
    let invocation = heur_core::report::InvocationReport {
        schema_version: heur_core::wire::SCHEMA_VERSION,
        ..Default::default()
    };
    std::fs::write(
        root.join("invocation.json"),
        serde_json::to_vec(&invocation).unwrap(),
    )
    .unwrap();
}

fn sorted_heur_toml_files(root: &Path) -> Vec<String> {
    let mut files: Vec<String> = std::fs::read_dir(root.join(".heur"))
        .expect("read .heur dir")
        .filter_map(|entry| {
            let name = entry.ok()?.file_name().to_string_lossy().into_owned();
            name.ends_with(".toml").then_some(name)
        })
        .collect();
    files.sort();
    files
}

#[test]
fn uninitialized_workspace_fails_closed_with_exit_2_on_gate_and_baseline_capture() {
    let cases: &[(&str, &[&str])] = &[
        ("gate", &["gate", "--no-report-file"]),
        ("baseline capture", &["baseline", "capture"]),
    ];

    for &(label, args) in cases {
        let root = scratch("refuse");
        let output = Command::new(env!("CARGO_BIN_EXE_heur"))
            .env("HEUR_HIR_BIN", "none")
            .current_dir(root.path())
            .args(args)
            .env_remove("HEUR_ALLOW_UNINITIALIZED")
            .output()
            .expect("execute heur");

        assert_eq!(
            output.status.code(),
            Some(2),
            "{label} must exit 2 on uninitialized workspace; stderr:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stdout.is_empty(),
            "{label} refusal must emit nothing on stdout"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("heur init"),
            "{label} stderr must signpost `heur init`: {stderr}"
        );
        assert!(
            !stderr.contains("HEUR_ALLOW_UNINITIALIZED"),
            "{label} stderr must not mention banned HEUR_ALLOW_UNINITIALIZED env var: {stderr}"
        );
        assert!(
            !root.path().join(".heur/out").exists(),
            "{label} refusal must not create `.heur/out` before failing"
        );
    }
}

#[test]
fn baseline_merge_does_not_require_workspace_initialization() {
    let root = scratch("merge-no-init");
    let ledger = heur_core::ledger::ObservationLedger {
        schema_version: heur_core::ledger::LEDGER_SCHEMA_VERSION,
        run_id: "merge-smoke".into(),
        generated_at: "2026-04-24T00:00:00Z".into(),
        comparability: heur_core::ledger::ComparabilityTuple::current(
            serde_json::to_value(PolicyConfig::default_v2().to_snapshot()).unwrap(),
        ),
        tier_receipts: vec![
            heur_core::ledger::TierReceipt {
                tier: heur_core::catalog::Tier::T0,
                state: heur_core::ledger::MeasurementState::Measured,
                files_measured: 1,
                files_total: 1,
                skipped_files: Vec::new(),
                duration_ms: 1,
                invocation_count: 0,
            },
            heur_core::ledger::TierReceipt {
                tier: heur_core::catalog::Tier::T1,
                state: heur_core::ledger::MeasurementState::Measured,
                files_measured: 1,
                files_total: 1,
                skipped_files: Vec::new(),
                duration_ms: 1,
                invocation_count: 0,
            },
        ],
        findings: Vec::new(),
        experimental: Vec::new(),
        diagnostic_shape: heur_core::ledger::DiagnosticShapeSummary::default(),
        suppressions: Vec::new(),
        per_file_sloc: Default::default(),
        touched_files: Vec::new(),
        since_ref: None,
        metrics_snapshot: serde_json::Value::Null,
    };
    let report_path = root.path().join("ledger.json");
    std::fs::write(&report_path, serde_json::to_vec(&ledger).unwrap()).unwrap();

    let baseline_path = root.path().join("baseline.json");
    let output = Command::new(env!("CARGO_BIN_EXE_heur"))
        .current_dir(root.path())
        .args([
            "baseline",
            "merge",
            report_path.to_str().unwrap(),
            "--baseline",
            baseline_path.to_str().unwrap(),
        ])
        .env_remove("HEUR_ALLOW_UNINITIALIZED")
        .output()
        .expect("execute heur baseline merge");

    assert!(
        output.status.success(),
        "baseline merge must succeed without .heur/: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(baseline_path.is_file());
    let loaded = heur_core::ledger::BaselineV2::load(&baseline_path)
        .expect("baseline merge must write schema v2 baseline");
    assert_eq!(
        loaded.schema_version,
        heur_core::ledger::BASELINE_SCHEMA_VERSION
    );
}

#[test]
fn scan_is_zero_config_read_only_and_allow_uninitialized_is_deprecated_noop() {
    let root = scratch("zero-config-scan");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();

    // 1. Default zero-config `heur scan` without `.heur/` succeeds on T0,T1.
    let zero_cfg = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["scan", "--no-report-file", "--format", "json"])
        .env_remove("HEUR_ALLOW_UNINITIALIZED")
        .output()
        .expect("execute zero-config heur scan");
    assert!(
        zero_cfg.status.success(),
        "zero-config scan must succeed: {}",
        String::from_utf8_lossy(&zero_cfg.stderr)
    );
    assert!(
        !root.path().join(".heur/out").exists(),
        "zero-config scan must stay read-only and never create .heur/out"
    );
    let ledger: serde_json::Value =
        serde_json::from_slice(&zero_cfg.stdout).expect("parse ObservationLedger JSON");
    assert_eq!(ledger["schema_version"], 2);
    let receipts = ledger["tier_receipts"].as_array().unwrap();
    assert_eq!(receipts[0]["tier"], "t0");
    assert_eq!(receipts[0]["state"]["state"], "measured");
    assert_eq!(receipts[1]["tier"], "t1");
    assert_eq!(receipts[1]["state"]["state"], "measured");

    // 2. Deprecated `--allow-uninitialized` flag still works as a no-op with a stderr notice.
    let with_flag = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args([
            "scan",
            "--allow-uninitialized",
            "--no-report-file",
            "--format",
            "json",
        ])
        .env_remove("HEUR_ALLOW_UNINITIALIZED")
        .output()
        .expect("execute heur scan --allow-uninitialized");
    assert!(with_flag.status.success());
    let stderr = String::from_utf8_lossy(&with_flag.stderr);
    assert!(
        stderr.contains("--allow-uninitialized") && stderr.contains("deprecated"),
        "expected deprecated no-op notice, got: {stderr}"
    );
}

#[test]
fn heur_init_cli_scaffolds_v2_files_force_gitignore_and_workspace_lints() {
    let root = scratch("init-cli");
    let cargo_toml_before = r#"[package]
name = "sample-app"
version = "0.1.0"
edition = "2021"

[workspace]
"#;
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("Cargo.toml"), cargo_toml_before).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), "pub fn lib_fn() {}\n").unwrap();
    std::fs::write(root.path().join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(root.path().join(".gitignore"), "/target\n").unwrap();

    // --help works cleanly.
    let help = Command::new(env!("CARGO_BIN_EXE_heur"))
        .args(["init", "--help"])
        .output()
        .expect("heur init --help");
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("--root"));
    assert!(help_out.contains("--force"));
    assert!(help_out.contains("--print-workspace-lints"));
    assert!(
        !help_out.contains("--full"),
        "`heur init --full` must be removed in schema v2"
    );

    // Removed `--full` flag must be rejected by CLI parser.
    let bad_full = Command::new(env!("CARGO_BIN_EXE_heur"))
        .current_dir(root.path())
        .args(["init", "--full"])
        .output()
        .expect("heur init --full");
    assert_eq!(bad_full.status.code(), Some(2));

    // First run: creates exactly the 2 schema v2 files and updates .gitignore.
    let init1 = Command::new(env!("CARGO_BIN_EXE_heur"))
        .current_dir(root.path())
        .arg("init")
        .output()
        .expect("heur init");
    assert!(
        init1.status.success(),
        "heur init failed: {}",
        String::from_utf8_lossy(&init1.stderr)
    );
    let stdout1 = String::from_utf8_lossy(&init1.stdout);
    assert!(stdout1.contains("sample_app (lib + bin)"), "{stdout1}");
    assert!(stdout1.contains(".heur/domain.toml"), "{stdout1}");
    assert!(stdout1.contains(".heur/policy.toml"), "{stdout1}");
    assert!(stdout1.contains("CODEOWNERS"), "{stdout1}");
    assert!(stdout1.contains("PolicyRelaxed"), "{stdout1}");
    assert!(stdout1.contains("heur baseline capture"), "{stdout1}");

    assert_eq!(
        sorted_heur_toml_files(root.path()),
        vec!["domain.toml", "policy.toml"]
    );
    for core in heur_core::init::CORE_CONFIG_FILES {
        assert!(
            root.path().join(".heur").join(core).is_file(),
            "missing schema v2 file {core}"
        );
    }

    let loaded = WorkspaceConfigV2::load(root.path())
        .expect("heur init output must pass WorkspaceConfigV2::load");
    assert!(loaded.domain_present);
    assert!(loaded.policy_present);
    assert_eq!(loaded.domain, DomainConfig::default_v2());
    assert_eq!(loaded.policy, PolicyConfig::default_v2());
    assert_eq!(
        loaded.policy_snapshot(),
        PolicyConfig::default_v2().to_snapshot()
    );

    let gitignore_after_1 = std::fs::read_to_string(root.path().join(".gitignore")).unwrap();
    assert!(gitignore_after_1.contains(".heur/out/"));
    assert!(gitignore_after_1.contains(".heur/reports/"));

    // Customize `.heur/domain.toml`, then re-run `heur init --print-workspace-lints`
    // without `--force`: preserves `.heur/domain.toml`, keeps exactly 2 TOML files,
    // prints `[workspace.lints.clippy]`, leaves Cargo.toml untouched, and keeps
    // `.gitignore` idempotent.
    let custom_domain = "schema_version = 2\n[diagnostic_shape]\nfn_loc = 111\n";
    std::fs::write(root.path().join(".heur/domain.toml"), custom_domain).unwrap();

    let init2 = Command::new(env!("CARGO_BIN_EXE_heur"))
        .current_dir(root.path())
        .args(["init", "--print-workspace-lints"])
        .output()
        .expect("heur init --print-workspace-lints");
    assert!(init2.status.success());
    let stdout2 = String::from_utf8_lossy(&init2.stdout);
    assert!(stdout2.contains("[workspace.lints.clippy]"), "{stdout2}");
    assert!(
        stdout2.contains("await_holding_lock = \"warn\""),
        "{stdout2}"
    );
    assert!(stdout2.contains("unwrap_used = \"warn\""), "{stdout2}");
    assert_eq!(
        std::fs::read_to_string(root.path().join("Cargo.toml")).unwrap(),
        cargo_toml_before,
        "heur init must never mutate Cargo.toml"
    );
    assert_eq!(
        std::fs::read_to_string(root.path().join(".heur/domain.toml")).unwrap(),
        custom_domain,
        "existing config must be preserved without --force"
    );
    assert_eq!(
        sorted_heur_toml_files(root.path()),
        vec!["domain.toml", "policy.toml"]
    );
    let loaded_custom = WorkspaceConfigV2::load(root.path())
        .expect("customized schema v2 config must load cleanly");
    assert_eq!(loaded_custom.domain.diagnostic_shape.fn_loc, 111);
    assert_eq!(
        std::fs::read_to_string(root.path().join(".gitignore")).unwrap(),
        gitignore_after_1,
        ".gitignore update must be idempotent"
    );

    // `--force` overwrites customized domain.toml back to scaffolded default.
    let init3 = Command::new(env!("CARGO_BIN_EXE_heur"))
        .current_dir(root.path())
        .args(["init", "--force"])
        .output()
        .expect("heur init --force");
    assert!(init3.status.success());
    let restored_domain = std::fs::read_to_string(root.path().join(".heur/domain.toml")).unwrap();
    assert!(restored_domain.contains("fn_loc = 80"), "{restored_domain}");
    assert_eq!(
        sorted_heur_toml_files(root.path()),
        vec!["domain.toml", "policy.toml"]
    );
    let loaded_restored = WorkspaceConfigV2::load(root.path())
        .expect("force-restored schema v2 config must load cleanly");
    assert_eq!(loaded_restored.domain, DomainConfig::default_v2());
    assert_eq!(loaded_restored.policy, PolicyConfig::default_v2());
}

#[test]
fn subcrate_init_and_scan_agree_on_workspace_root_v2() {
    let ws = scratch("subcrate-ws");
    std::fs::write(
        ws.path().join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/member-a\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    let member = ws.path().join("crates/member-a");
    std::fs::create_dir_all(member.join("src")).unwrap();
    std::fs::write(
        member.join("Cargo.toml"),
        "[package]\nname = \"member-a\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = false\n",
    )
    .unwrap();
    std::fs::write(member.join("src/lib.rs"), "pub fn ping() -> u32 { 1 }\n").unwrap();

    // Uninitialized gate from inside the sub-crate refuses with exit 2 and signposts `--root <ws>`.
    let refused = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(&member)
        .args(["gate", "--no-report-file"])
        .env_remove("HEUR_ALLOW_UNINITIALIZED")
        .output()
        .expect("refused subcrate gate");
    assert_eq!(refused.status.code(), Some(2));
    let refused_err = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refused_err.contains("heur init --root"),
        "expected `--root` signpost when subcrate CWD != workspace root: {refused_err}"
    );

    // Initialize at the workspace root (running `heur init` from inside the sub-crate
    // auto-detects the Cargo workspace root).
    let init = Command::new(env!("CARGO_BIN_EXE_heur"))
        .current_dir(&member)
        .arg("init")
        .output()
        .expect("heur init from subcrate");
    assert!(
        init.status.success(),
        "heur init from subcrate failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert_eq!(
        sorted_heur_toml_files(ws.path()),
        vec!["domain.toml", "policy.toml"]
    );
    assert!(!member.join(".heur").exists());

    // WorkspaceConfigV2 and root path helpers agree on workspace root from member subdir.
    let loaded = WorkspaceConfigV2::load(ws.path())
        .expect("workspace root .heur/ must validate under schema v2");
    assert!(loaded.domain_present);
    assert!(loaded.policy_present);
    assert_eq!(
        heur_core::init::resolve_default_baseline_path(None, &[], &member.join("src")),
        ws.path().join(".heur/baseline.json")
    );
    assert_eq!(
        heur_core::init::resolve_default_report_dir(None, &[], &member.join("src")),
        ws.path().join(".heur/reports")
    );

    // Sub-crate scan succeeds once workspace root is initialized with schema v2 files.
    write_invocation_fixture(&member);
    let scanned = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(&member)
        .args([
            "scan",
            "--no-report-file",
            "--format",
            "json",
            "--",
            "sh",
            "-c",
            r#"cp invocation.json "$HEURISTIC_RUN_DIR/invocations/fixture.json"; exit 0"#,
        ])
        .env_remove("HEUR_ALLOW_UNINITIALIZED")
        .output()
        .expect("initialized subcrate scan");
    assert!(
        scanned.status.success(),
        "subcrate scan must succeed once workspace root is initialized: {}",
        String::from_utf8_lossy(&scanned.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&scanned.stdout).expect("parse subcrate ledger");
    assert_eq!(report["schema_version"], 2);
}

#[test]
fn scan_and_fix_plan_refuse_cargo_and_empty_capture_when_heur_hir_is_absent() {
    let root = scratch("missing-hir");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
    for (label, args) in [
        (
            "scan-cargo",
            &[
                "scan",
                "--allow-uninitialized",
                "--no-report-file",
                "--",
                "cargo",
                "check",
            ][..],
        ),
        (
            "fix-plan-cargo",
            &[
                "fix-plan",
                "--allow-uninitialized",
                "--no-report-file",
                "--",
                "cargo",
                "check",
            ][..],
        ),
        (
            "scan-shell-wrapped-empty",
            &[
                "scan",
                "--allow-uninitialized",
                "--no-report-file",
                "--",
                "sh",
                "-c",
                "true",
            ][..],
        ),
        (
            "fix-plan-shell-wrapped-empty",
            &[
                "fix-plan",
                "--allow-uninitialized",
                "--no-report-file",
                "--",
                "sh",
                "-c",
                "true",
            ][..],
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_heur"))
            .env("HEUR_HIR_BIN", "none")
            .current_dir(root.path())
            .args(args)
            .output()
            .expect("execute heur");
        assert_eq!(
            output.status.code(),
            Some(2),
            "{label} must exit 2 (REFUSED) when heur-hir is absent, stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("heur-hir companion"),
            "{label}: expected missing/disabled heur-hir diagnostic, got: {stderr}"
        );
    }

    // Initialized workspace: `heur gate -- cargo check` refuses with missing heur-hir (exit 2).
    let init = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["init"])
        .output()
        .expect("heur init");
    assert!(init.status.success());
    let gate_out = Command::new(env!("CARGO_BIN_EXE_heur"))
        .env("HEUR_HIR_BIN", "none")
        .current_dir(root.path())
        .args(["gate", "--no-report-file", "--", "cargo", "check"])
        .output()
        .expect("execute heur gate");
    assert_eq!(gate_out.status.code(), Some(2));
    let gate_stderr = String::from_utf8_lossy(&gate_out.stderr);
    assert!(
        gate_stderr.contains("heur-hir companion"),
        "gate-cargo: expected missing/disabled heur-hir diagnostic, got: {gate_stderr}"
    );
}
