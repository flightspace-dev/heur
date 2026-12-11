use super::flush::{artifact_stem, fingerprint_args, write_invocation_artifact};
use super::resolve::{resolve_finding_scope, target_kind_from_args};
use super::{record_analyzed_file, record_boolean_trap, record_file_sloc, with_buffer};
use heur_core::wire::{days_to_ymd, BooleanTrap, FindingScope, InvocationMeta, InvocationReport};
use std::path::Path;

#[test]
fn compiler_workers_share_observations_with_the_flush_thread() {
    const PATH: &str = "collector-worker-probe.rs";
    const CRATE: &str = "collector_worker_probe";
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                record_analyzed_file(PATH.into());
                record_file_sloc(PATH.into(), 7, CRATE.into());
                record_boolean_trap(BooleanTrap {
                    path: PATH.into(),
                    line: 7,
                    column: 1,
                    callee: CRATE.into(),
                    parameter: "enabled".into(),
                    argument_index: 1,
                    value: true,
                });
            });
        }
    });
    with_buffer(|b| {
        assert_eq!(b.analyzed_files.iter().filter(|p| *p == PATH).count(), 1);
        let records: Vec<_> = b
            .file_sloc
            .iter()
            .filter(|entry| entry.crate_name.as_deref() == Some(CRATE))
            .collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].sloc, 7);
        assert_eq!(
            b.boolean_traps
                .iter()
                .filter(|obs| obs.path == PATH)
                .count(),
            4
        );
        b.boolean_traps.retain(|obs| obs.path != PATH);
        b.analyzed_files.retain(|p| p != PATH);
        b.file_sloc
            .retain(|entry| entry.crate_name.as_deref() != Some(CRATE));
    });
}

#[test]
fn fingerprint_pins_known_input_and_argument_boundaries() {
    let args = vec!["--edition=2021".to_string(), "foo.rs".to_string()];
    assert_eq!(fingerprint_args(&args), "aecbf3d344e82f22");
    assert_ne!(
        fingerprint_args(&args),
        fingerprint_args(&["--edition=2021foo.rs".to_string()])
    );
}

#[test]
fn target_kind_separates_same_named_lib_and_bin() {
    let common = ["rustc", "--crate-name", "same_name"];
    let lib: Vec<String> = common
        .iter()
        .chain(["--crate-type", "lib", "src/lib.rs"].iter())
        .map(|s| (*s).to_string())
        .collect();
    let bin: Vec<String> = common
        .iter()
        .chain(["--crate-type", "bin", "src/main.rs"].iter())
        .map(|s| (*s).to_string())
        .collect();

    assert_eq!(target_kind_from_args(&lib, false, None), "lib");
    assert_eq!(target_kind_from_args(&bin, true, None), "bin");
}

#[test]
fn cargo_manifest_keeps_each_harness_with_its_source_target() {
    let fixture_root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/finding_identity_targets");
    let manifest = fixture_root.join("Cargo.toml");
    let args = |mode: &str, source: &str| {
        vec![
            "rustc".into(),
            mode.into(),
            fixture_root.join(source).to_string_lossy().into_owned(),
        ]
    };

    assert_eq!(
        target_kind_from_args(&args("--test", "src/core.rs"), false, Some(&manifest)),
        "lib"
    );
    assert_eq!(
        target_kind_from_args(
            &args("--crate-type=bin", "examples/ordinary.rs"),
            true,
            Some(&manifest)
        ),
        "example"
    );
    assert_eq!(
        target_kind_from_args(
            &args("--test", "benches/ordinary.rs"),
            false,
            Some(&manifest)
        ),
        "bench"
    );
}

fn report_with_identity(run_id: &str, crate_name: &str, fingerprint: &str) -> InvocationReport {
    InvocationReport {
        schema_version: 1,
        tool: "heuristic-rs".into(),
        tool_version: "0".into(),
        lint_set_version: "0".into(),
        generated_at: "2026-04-24T00:00:00Z".into(),
        invocation: InvocationMeta {
            frontend_threads: None,
            run_id: Some(run_id.into()),
            pid: 42,
            crate_name: Some(crate_name.into()),
            target_triple: None,
            crate_types: vec![],
            rustc_args_fingerprint: Some(fingerprint.into()),
            toolchain: None,
            cwd: "/".into(),
            source_root: None,
        },
        findings: vec![],
        diagnostic_shapes: vec![],
        file_sloc: vec![],
        analyzed_files: vec![],
        boolean_traps: vec![],
        densities: vec![],
        hir_call_graph_nodes: vec![],
        hir_call_graph_edges: vec![],
        hir_wildcard_discards: vec![],
        ext: Default::default(),
    }
}

#[test]
fn artifact_stem_changes_with_each_invocation_identity_field() {
    let base = report_with_identity("run-a", "crate-a", "fp-a");
    assert_eq!(artifact_stem(&base), "run-a-crate-a-fp-a-42");
    assert_ne!(
        artifact_stem(&base),
        artifact_stem(&report_with_identity("run-b", "crate-a", "fp-a"))
    );
    assert_ne!(
        artifact_stem(&base),
        artifact_stem(&report_with_identity("run-a", "crate-b", "fp-a"))
    );
    assert_ne!(
        artifact_stem(&base),
        artifact_stem(&report_with_identity("run-a", "crate-a", "fp-b"))
    );
}

#[test]
fn non_production_target_kind_stamps_finding_scope_test() {
    for kind in ["test", "bench", "example"] {
        assert_eq!(
            resolve_finding_scope(false, kind),
            FindingScope::Test,
            "target_kind={kind} must stamp FindingScope::Test even when is_test=false"
        );
        assert_eq!(resolve_finding_scope(true, kind), FindingScope::Test);
    }
    for kind in ["lib", "bin", "proc-macro"] {
        assert_eq!(
            resolve_finding_scope(false, kind),
            FindingScope::Prod,
            "target_kind={kind} must remain FindingScope::Prod when is_test=false"
        );
        assert_eq!(resolve_finding_scope(true, kind), FindingScope::Test);
    }
}

#[test]
fn days_to_ymd_handles_known_dates() {
    // 1970-01-01 → day 0
    assert_eq!(days_to_ymd(0), (1970, 1, 1));
    // 2026-01-01 = 56 years * 365 + 14 leap days = 20454
    assert_eq!(days_to_ymd(20454), (2026, 1, 1));
    // 2026-04-24 = 20454 + 31 (Jan) + 28 (Feb) + 31 (Mar) + 23 = 20567
    assert_eq!(days_to_ymd(20567), (2026, 4, 24));
    // Cross a leap-year Feb 29: 2024-02-29 = 19782 days since epoch.
    assert_eq!(days_to_ymd(19782), (2024, 2, 29));
}

#[test]
fn write_invocation_artifact_returns_err_when_run_dir_is_blocked() {
    let tmp = tempfile::tempdir().unwrap();
    let blocked = tmp.path().join("not-a-dir");
    std::fs::write(&blocked, "file").unwrap();
    let report = report_with_identity("run-err", "crate-err", "fp-err");
    assert!(
        write_invocation_artifact(&blocked, &report).is_err(),
        "unwritable run_dir must fail closed instead of dropping findings"
    );
}
