//! Report persistence through the CLI, without invoking the compiler.
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch() -> tempfile::TempDir {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/he1090-tests");
    std::fs::create_dir_all(&dir).unwrap();
    tempfile::tempdir_in(dir).unwrap()
}

fn run(root: &Path, subcommand: &str, args: &[&str], success: bool) -> Output {
    if subcommand == "gate" {
        std::fs::create_dir_all(root.join(".heur")).unwrap();
        std::fs::write(
            root.join(".heur/policy.toml"),
            "schema_version = 2\n[tiers]\nfast = [\"T0\", \"T1\"]\nfull = [\"T0\", \"T1\", \"T2\"]\n[gate]\nfail_on_new_denies = true\nfail_on_new_hazards = true\nfail_on_new_anti_gaming = true\nfail_on_expired_exemptions = true\nsuppression_gate = \"hazard_only\"\ncoverage_floor = 80.0\n",
        )
        .unwrap();
    }
    let invocation = heur_core::report::InvocationReport {
        schema_version: heur_core::wire::SCHEMA_VERSION,
        ..Default::default()
    };
    std::fs::write(
        root.join("invocation.json"),
        serde_json::to_vec(&invocation).unwrap(),
    )
    .unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_heur"));
    cmd.env("HEUR_HIR_BIN", "none")
        .current_dir(root)
        .arg(subcommand);
    if subcommand != "gate" {
        cmd.arg("--allow-uninitialized");
    }
    cmd.args(args)
        .args([
            "--",
            "sh",
            "-c",
            if success {
                r#"cp invocation.json "$HEURISTIC_RUN_DIR/invocations/fixture.json"; exit 0"#
            } else {
                r#"cp invocation.json "$HEURISTIC_RUN_DIR/invocations/fixture.json"; exit 7"#
            },
        ])
        .env("CARGO_NET_OFFLINE", "true")
        .output()
        .unwrap()
}

fn files(dir: &Path) -> Vec<PathBuf> {
    if !dir.exists() {
        return Vec::new();
    }
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect()
}

fn assert_report(output: &Output, dir: &Path, suffix: &str) {
    let reports = files(dir);
    assert_eq!(
        reports.len(),
        1,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let path = &reports[0];
    let name = path.file_name().unwrap().to_str().unwrap();
    assert!(name.ends_with(suffix), "{name}");
    let stamp = &name[..16];
    assert_eq!(&stamp[8..9], "T");
    assert_eq!(&stamp[15..16], "Z");
    assert!(stamp
        .chars()
        .all(|c| c.is_ascii_digit() || c == 'T' || c == 'Z'));
    assert_eq!(std::fs::read(path).unwrap(), output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.matches("heur: report written to ").count(), 1);
    assert!(stderr.contains(&path.file_name().unwrap().to_string_lossy().to_string()));
}

#[test]
fn default_reports_match_stdout_for_every_format_and_entry_point() {
    for subcommand in ["scan", "gate", "fix-plan"] {
        for (format, ext) in [
            ("pretty", "txt"),
            ("json", "json"),
            ("sarif", "sarif"),
            ("fix-plan", "md"),
        ] {
            if subcommand == "fix-plan" && format != "fix-plan" {
                continue;
            }
            let root = scratch();
            let args = if subcommand == "fix-plan" {
                vec![]
            } else {
                vec!["--format", format]
            };
            let output = run(root.path(), subcommand, &args, true);
            // No compiler artifacts: gate refuses; scan and fix-plan still emit.
            assert_eq!(
                output.status.code(),
                Some(if subcommand == "gate" { 2 } else { 0 })
            );
            assert_report(
                &output,
                &root.path().join(".heur/reports"),
                &format!("-{subcommand}.{ext}"),
            );
        }
    }
}

#[test]
fn no_report_file_overrides_default_and_custom_directory() {
    for subcommand in ["scan", "gate", "fix-plan"] {
        let root = scratch();
        let output = run(root.path(), subcommand, &["--no-report-file"], true);
        assert!(!output.stdout.is_empty());
        assert!(!root.path().join(".heur/reports").exists());
        let output = run(
            root.path(),
            subcommand,
            &["--no-report-file", "--report-dir", "custom"],
            true,
        );
        assert!(!output.stdout.is_empty());
        assert!(!root.path().join("custom").exists());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("heur: report written"));
    }
}

#[test]
fn custom_directory_and_keep_artifacts_are_independent() {
    for keep in [false, true] {
        let root = scratch();
        let mut args = vec!["--report-dir", "nested/custom", "--format", "json"];
        if keep {
            args.push("--keep-artifacts");
        }
        let output = run(root.path(), "scan", &args, true);
        assert_eq!(output.status.code(), Some(0));
        assert_report(&output, &root.path().join("nested/custom"), "-scan.json");
        assert!(!root.path().join(".heur/reports").exists());
        assert_eq!(!files(&root.path().join(".heur/out/runs")).is_empty(), keep);
    }
}

#[test]
fn write_failure_preserves_exit_status_including_wrapped_failure() {
    for subcommand in ["scan", "gate", "fix-plan"] {
        for success in [true, false] {
            let root = scratch();
            // Deterministically fails even when tests run as root.
            std::fs::write(root.path().join("blocked"), "not a directory").unwrap();
            let control = run(root.path(), subcommand, &["--no-report-file"], success);
            let output = run(
                root.path(),
                subcommand,
                &["--report-dir", "blocked/reports"],
                success,
            );
            assert_eq!(output.status.code(), control.status.code());
            assert!(!output.stdout.is_empty());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                stderr
                    .matches("heur: warning: could not write report ")
                    .count(),
                1
            );
            assert!(!stderr.contains("heur: report written to "));
            assert!(!root.path().join(".heur/reports").exists());
        }
    }
}

#[test]
fn repeated_runs_keep_distinct_reports_with_their_run_ids() {
    let root = scratch();
    for _ in 0..2 {
        let output = run(root.path(), "scan", &["--format", "json"], false);
        assert_eq!(output.status.code(), Some(1));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let id = report["run_id"].as_str().unwrap();
        let matching: Vec<_> = files(&root.path().join(".heur/reports"))
            .into_iter()
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .ends_with(&format!("-{id}-scan.json"))
            })
            .collect();
        assert_eq!(matching.len(), 1);
        assert_eq!(std::fs::read(&matching[0]).unwrap(), output.stdout);
    }
    assert_eq!(files(&root.path().join(".heur/reports")).len(), 2);
}
