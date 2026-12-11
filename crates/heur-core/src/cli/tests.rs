use super::fingerprint::{
    invalidate_workspace_cargo_fingerprints, resolve_effective_cargo_target_dir,
};
use super::runner::{clippy_cargo_args, extract_feature_flags_from_command, resolve_active_tiers};
use super::*;
use crate::catalog::Tier;
use crate::config::{PolicyConfig, PolicyStage};
use crate::lenses::LensFormat;
use clap::Parser;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn clippy_scan_accepts_default_command_and_rejects_external_input_together() {
    let cli = Cli::try_parse_from(["heur", "scan", "--clippy"]).unwrap();
    assert!(
        matches!(cli.command, SubCmd::Scan { clippy: true, allow_unverified_clippy: false, command, .. } if command.is_empty())
    );
    assert!(
        Cli::try_parse_from(["heur", "scan", "--clippy", "--clippy-json", "input.json"]).is_err()
    );

    let repeatable = Cli::try_parse_from([
        "heur",
        "scan",
        "--clippy-json",
        "a.json",
        "--clippy-json",
        "b.json",
    ])
    .unwrap();
    assert!(matches!(
        repeatable.command,
        SubCmd::Scan {
            clippy: false,
            ref clippy_json,
            ..
        } if clippy_json == &[PathBuf::from("a.json"), PathBuf::from("b.json")]
    ));
}

#[test]
fn clippy_preserves_cargo_scope_and_features_without_test_execution_flags() {
    let command = [
        "cargo",
        "+nightly",
        "test",
        "--manifest-path",
        "fixture/Cargo.toml",
        "--workspace",
        "--features=async",
        "--all-targets",
        "--offline",
        "--locked",
        "--no-run",
        "--message-format=json",
        "--",
        "--ignored",
    ]
    .map(str::to_owned);
    assert_eq!(
        clippy_cargo_args(&command),
        [
            "--manifest-path",
            "fixture/Cargo.toml",
            "--workspace",
            "--features=async",
            "--all-targets",
            "--offline",
            "--locked"
        ]
    );
}

#[test]
fn extract_feature_flags_parses_all_cargo_feature_forms() {
    let cmd = [
        "cargo",
        "check",
        "--no-default-features",
        "--features",
        "alpha,beta gamma",
        "-F=delta",
        "--all-features",
        "--",
        "--features",
        "ignored_after_sep",
    ]
    .map(str::to_owned);
    assert_eq!(
        extract_feature_flags_from_command(&cmd),
        vec![
            "--all-features",
            "--no-default-features",
            "alpha",
            "beta",
            "delta",
            "gamma",
        ]
    );
}

#[test]
fn resolve_active_tiers_honors_explicit_tier_stage_and_wrapped_cmd() {
    let policy = PolicyConfig::default_v2();

    // Default zero-config scan: T0, T1 (no T2).
    assert_eq!(
        resolve_active_tiers(None, None, &[], &policy),
        BTreeSet::from([Tier::T0, Tier::T1])
    );

    // Passing `-- <cmd>` implies T2 unless `--tier` excludes it.
    let cmd = vec!["cargo".into(), "check".into()];
    assert_eq!(
        resolve_active_tiers(None, None, &cmd, &policy),
        BTreeSet::from([Tier::T0, Tier::T1, Tier::T2])
    );
    assert_eq!(
        resolve_active_tiers(None, Some(&[Tier::T0, Tier::T1]), &cmd, &policy),
        BTreeSet::from([Tier::T0, Tier::T1])
    );

    // `--stage full` selects T0, T1, T2; `--stage fast` selects T0, T1.
    assert_eq!(
        resolve_active_tiers(Some(PolicyStage::Fast), None, &[], &policy),
        BTreeSet::from([Tier::T0, Tier::T1])
    );
    assert_eq!(
        resolve_active_tiers(Some(PolicyStage::Full), None, &[], &policy),
        BTreeSet::from([Tier::T0, Tier::T1, Tier::T2])
    );

    // Explicit `--tier` overrides `--stage`.
    assert_eq!(
        resolve_active_tiers(Some(PolicyStage::Full), Some(&[Tier::T0]), &cmd, &policy),
        BTreeSet::from([Tier::T0])
    );
}

#[test]
fn v2_cli_flags_parse_across_all_subcommands_and_reject_removed_init_full() {
    assert!(SUBCOMMANDS.contains(&"init"));

    // `--full` was retired from `heur init` in schema v2.
    assert!(Cli::try_parse_from(["heur", "init", "--full"]).is_err());

    let init_cli = Cli::try_parse_from([
        "heur",
        "init",
        "--root",
        "/tmp/ws",
        "--force",
        "--print-workspace-lints",
    ])
    .expect("parse heur init");
    assert!(matches!(
        init_cli.command,
        SubCmd::Init {
            root: Some(ref p),
            force: true,
            print_workspace_lints: true,
        } if p == Path::new("/tmp/ws")
    ));

    let scan_cli = Cli::try_parse_from([
        "heur",
        "scan",
        "--stage",
        "fast",
        "--tier",
        "T0,T1",
        "--format",
        "agent-json",
        "--verbose",
        "--strict",
        "--allow-uninitialized",
    ])
    .expect("parse v2 scan");
    assert!(matches!(
        scan_cli.command,
        SubCmd::Scan {
            format: LensFormat::AgentJson,
            verbose: true,
            stage: Some(PolicyStage::Fast),
            tiers: Some(ref ts),
            strict: true,
            allow_uninitialized: true,
            ..
        } if ts == &[Tier::T0, Tier::T1]
    ));

    let gate_cli = Cli::try_parse_from([
        "heur",
        "gate",
        "--stage",
        "fast",
        "--require-improvement",
        "--clippy-json",
        "clippy.json",
        "--format",
        "agent-json",
    ])
    .expect("parse v2 gate without wrapped command");
    assert!(matches!(
        gate_cli.command,
        SubCmd::Gate {
            stage: Some(PolicyStage::Fast),
            require_improvement: true,
            format: LensFormat::AgentJson,
            ref clippy_json,
            ref command,
            ..
        } if clippy_json == &[PathBuf::from("clippy.json")] && command.is_empty()
    ));

    let cap_cli = Cli::try_parse_from([
        "heur",
        "baseline",
        "capture",
        "--replace-tiers",
        "--output",
        "/tmp/base.json",
        "--tier",
        "T0,T1",
    ])
    .expect("parse v2 baseline capture");
    assert!(matches!(
        cap_cli.command,
        SubCmd::Baseline {
            action: BaselineAction::Capture {
                baseline: Some(ref p),
                replace_tiers: true,
                tiers: Some(ref ts),
                ref command,
                ..
            }
        } if p == Path::new("/tmp/base.json") && ts == &[Tier::T0, Tier::T1] && command.is_empty()
    ));
}

#[test]
fn test_cli_semantic_mode_parsing() {
    assert_eq!("dual".parse::<SemanticMode>().unwrap(), SemanticMode::Dual);
    assert_eq!("both".parse::<SemanticMode>().unwrap(), SemanticMode::Dual);
    assert_eq!("true".parse::<SemanticMode>().unwrap(), SemanticMode::Dual);
    assert_eq!("".parse::<SemanticMode>().unwrap(), SemanticMode::Dual);
    assert_eq!(
        "lexical".parse::<SemanticMode>().unwrap(),
        SemanticMode::Lexical
    );
    assert_eq!(
        "lex".parse::<SemanticMode>().unwrap(),
        SemanticMode::Lexical
    );
    assert_eq!(
        "structural".parse::<SemanticMode>().unwrap(),
        SemanticMode::Structural
    );
    assert_eq!(
        "struct".parse::<SemanticMode>().unwrap(),
        SemanticMode::Structural
    );
    assert_eq!(
        "ast".parse::<SemanticMode>().unwrap(),
        SemanticMode::Structural
    );
}

#[test]
fn invalidate_workspace_cargo_fingerprints_removes_members_and_preserves_third_party() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws_root = tmp.path();

    std::fs::write(
        ws_root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crate-alpha\", \"crate_beta\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(ws_root.join("crate-alpha/src")).unwrap();
    std::fs::write(
        ws_root.join("crate-alpha/Cargo.toml"),
        "[package]\nname = \"crate-alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(ws_root.join("crate-alpha/src/lib.rs"), "").unwrap();

    std::fs::create_dir_all(ws_root.join("crate_beta/src")).unwrap();
    std::fs::write(
        ws_root.join("crate_beta/Cargo.toml"),
        "[package]\nname = \"crate_beta\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(ws_root.join("crate_beta/src/lib.rs"), "").unwrap();

    let target_dir = ws_root.join("target/heur");
    let classic_fp = target_dir.join("debug/.fingerprint");
    let alpha_classic = classic_fp.join("crate-alpha-0123456789abcdef");
    let beta_classic = classic_fp.join("crate_beta-fedcba9876543210");
    let serde_classic = classic_fp.join("serde-1122334455667788");
    for dir in [&alpha_classic, &beta_classic, &serde_classic] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("invoked.timestamp"), "ts").unwrap();
    }

    let build_dir = target_dir.join("debug/build");
    let alpha_build_fp = build_dir.join("crate-alpha/0123456789abcdef/fingerprint");
    let alpha_build_out = build_dir.join("crate-alpha/0123456789abcdef/out");
    let beta_build_fp = build_dir.join("crate_beta/fedcba9876543210/fingerprint");
    let serde_build_fp = build_dir.join("serde/1122334455667788/fingerprint");
    for dir in [
        &alpha_build_fp,
        &alpha_build_out,
        &beta_build_fp,
        &serde_build_fp,
    ] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("marker"), "ok").unwrap();
    }

    let cmd_args = vec![
        "cargo".to_string(),
        "check".to_string(),
        "--target-dir".to_string(),
        target_dir.display().to_string(),
    ];
    let cmd = Command::new("cargo");
    invalidate_workspace_cargo_fingerprints(&cmd_args, &cmd, ws_root, None);

    assert!(!alpha_classic.exists());
    assert!(!beta_classic.exists());
    assert!(serde_classic.exists());
    assert!(!alpha_build_fp.exists());
    assert!(alpha_build_out.join("marker").exists());
    assert!(!beta_build_fp.exists());
    assert!(serde_build_fp.exists());
}

#[test]
fn resolve_effective_cargo_target_dir_precedence() {
    let mut cmd_with_default = Command::new("cargo");
    cmd_with_default.env("CARGO_TARGET_DIR", "target/heur");
    let bare_args = vec!["cargo".to_string(), "check".to_string()];

    assert_eq!(
        resolve_effective_cargo_target_dir(&bare_args, &cmd_with_default, None),
        PathBuf::from("target/heur")
    );
    assert_eq!(
        resolve_effective_cargo_target_dir(
            &bare_args,
            &cmd_with_default,
            Some(std::ffi::OsStr::new("/tmp/env-target-dir"))
        ),
        PathBuf::from("/tmp/env-target-dir")
    );

    let flag_separate = vec![
        "cargo".to_string(),
        "check".to_string(),
        "--target-dir".to_string(),
        "/tmp/cli-target-sep".to_string(),
    ];
    assert_eq!(
        resolve_effective_cargo_target_dir(
            &flag_separate,
            &cmd_with_default,
            Some(std::ffi::OsStr::new("/tmp/env-target-dir"))
        ),
        PathBuf::from("/tmp/cli-target-sep")
    );

    let flag_eq = vec![
        "cargo".to_string(),
        "check".to_string(),
        "--target-dir=/tmp/cli-target-eq".to_string(),
    ];
    assert_eq!(
        resolve_effective_cargo_target_dir(
            &flag_eq,
            &cmd_with_default,
            Some(std::ffi::OsStr::new("/tmp/env-target-dir"))
        ),
        PathBuf::from("/tmp/cli-target-eq")
    );
}

#[test]
fn non_cargo_invocation_does_not_touch_fingerprints() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws_root = tmp.path();
    std::fs::write(
        ws_root.join("Cargo.toml"),
        "[package]\nname = \"crate-alpha\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let alpha_classic = ws_root.join("target/heur/debug/.fingerprint/crate-alpha-0123456789abcdef");
    std::fs::create_dir_all(&alpha_classic).unwrap();

    let mut cmd = Command::new("true");
    cmd.env("CARGO_TARGET_DIR", ws_root.join("target/heur"));
    invalidate_workspace_cargo_fingerprints(&["true".to_string()], &cmd, ws_root, None);

    assert!(alpha_classic.exists());
}

#[test]
fn extract_feature_flags_handles_attached_short_flag() {
    let cmd: Vec<String> = ["cargo", "check", "-Ffoo,bar", "--no-default-features"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        super::runner::extract_feature_flags_from_command(&cmd),
        vec![
            "--no-default-features".to_owned(),
            "bar".to_owned(),
            "foo".to_owned(),
        ]
    );
}
