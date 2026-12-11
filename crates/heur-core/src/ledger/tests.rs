use super::*;
use crate::catalog::{DetectorPlane, EvidenceGrade, ExecutionTier, InvariantKind, Tier};
use crate::metrics::assurance::guard_hazards::SuppressionScope;
use crate::passes::t0::{SuppressionKind, SuppressionSite};
use crate::wire::finding::{
    Axis, BaselineStatus, Excess, Finding, FindingScope, LintName, LocalContext, Severity,
    SpanRange,
};
use crate::wire::{
    FnShape, InvocationMeta, InvocationReport, SCHEMA_VERSION as WIRE_SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn make_finding(id: &str, lint: &str, path: &str, line: u32) -> Finding {
    Finding {
        scope: FindingScope::Prod,
        schema_version: WIRE_SCHEMA_VERSION,
        id: id.to_string(),
        reconciliation_keys: vec![format!("rk:v1:{lint}:{path}:{line}")],
        crate_name: Some("demo".to_string()),
        target_kind: Some("lib".to_string()),
        lint: LintName::new(lint),
        severity: Severity::Warn,
        axis: Axis::Correctness,
        path: path.to_string(),
        line,
        col: 1,
        span: SpanRange {
            start: (line, 1),
            end: (line, 10),
        },
        snippet: Some("x.unwrap()".to_string()),
        message: format!("finding from {lint}"),
        enclosing_owner: None,
        local_context: LocalContext::default(),
        remediation: None,
        baseline_status: BaselineStatus::Unbaselined,
        first_seen: None,
        batch_key: None,
        excess: None,
        confidence: Some(0.95),
        false_positive_shape: None,
        risk_category: None,
        evidence: None,
    }
}

fn measured_receipt(tier: Tier, files: usize, invocations: usize) -> TierReceipt {
    TierReceipt {
        tier,
        state: MeasurementState::Measured,
        files_measured: files,
        files_total: files,
        skipped_files: Vec::new(),
        duration_ms: 12,
        invocation_count: invocations,
    }
}

fn skipped_receipt(tier: Tier, reason: &str) -> TierReceipt {
    TierReceipt {
        tier,
        state: MeasurementState::Skipped {
            reason: reason.to_string(),
        },
        files_measured: 0,
        files_total: 0,
        skipped_files: Vec::new(),
        duration_ms: 0,
        invocation_count: 0,
    }
}

fn clippy_provenance() -> ExternalArtifactProvenance {
    let lints_enabled: Vec<String> = crate::catalog::DetectorCatalog::global()
        .clippy_hazard_lints()
        .into_iter()
        .map(str::to_owned)
        .collect();
    ExternalArtifactProvenance {
        tool: "clippy".to_string(),
        source_path: "target/clippy.json".to_string(),
        mtime_unix_secs: 1_700_000_000,
        repo_head_sha: Some("abcdef123456".to_string()),
        verified: true,
        lints_enabled,
        compiled_roots: vec![String::new()],
        workspace_roots: Vec::new(),
    }
}

fn build_test_ledger(
    receipts: Vec<TierReceipt>,
    raw_findings: Vec<Finding>,
    external_artifacts: Vec<ExternalArtifactProvenance>,
) -> ObservationLedger {
    let policy_snap =
        serde_json::to_value(crate::config::PolicyConfig::default_v2().to_snapshot()).unwrap();
    let mut comparability = ComparabilityTuple::current(policy_snap);
    comparability.external_artifacts = external_artifacts;
    build_observation_ledger(LedgerBuildInput {
        run_id: "run-test-1".to_string(),
        generated_at: Some("2026-12-09T17:00:00Z".to_string()),
        comparability,
        tier_receipts: receipts,
        raw_findings,
        diagnostic_shape_items: Vec::new(),
        proxy_shape_notes: Vec::new(),
        fn_shapes: Vec::new(),
        suppressions: Vec::new(),
        per_file_sloc: BTreeMap::new(),
        touched_files: Vec::new(),
        since_ref: None,
        metrics_snapshot: Value::Null,
    })
    .expect("valid test ledger")
}

// ---------------------------------------------------------------------------
// 1. 4 KB evidence cap
// ---------------------------------------------------------------------------

#[test]
fn evidence_cap_passes_small_and_exact_4kb_payloads_unchanged() {
    assert_eq!(cap_finding_evidence(None), None);

    let small = json!({ "guard": "is_some", "line": 42 });
    assert_eq!(cap_finding_evidence(Some(small.clone())), Some(small));

    // Construct a JSON string payload whose compact serialization is EXACTLY 4,096 bytes.
    // Compact JSON of `"aaaa..."` is `len + 2` bytes (opening and closing quotes).
    let exact_str = "a".repeat(EVIDENCE_MAX_BYTES - 2);
    let exact_val = Value::String(exact_str);
    assert_eq!(
        serde_json::to_string(&exact_val).unwrap().len(),
        EVIDENCE_MAX_BYTES
    );
    assert_eq!(
        cap_finding_evidence(Some(exact_val.clone())),
        Some(exact_val)
    );
}

#[test]
fn evidence_cap_truncates_oversized_payload_deterministically_within_4kb() {
    let huge = json!({
        "call_chain": "fn_alpha -> fn_beta -> ".repeat(400),
        "notes": vec!["item"; 300],
    });
    let raw_bytes = serde_json::to_string(&huge).unwrap().len();
    assert!(raw_bytes > EVIDENCE_MAX_BYTES);

    let capped = cap_finding_evidence(Some(huge)).expect("capped object present");
    let capped_json = serde_json::to_string(&capped).unwrap();
    assert!(
        capped_json.len() <= EVIDENCE_MAX_BYTES,
        "capped JSON length {} exceeded {}",
        capped_json.len(),
        EVIDENCE_MAX_BYTES
    );
    assert_eq!(capped["truncated"], json!(true));
    assert_eq!(capped["original_bytes"], json!(raw_bytes));
    assert!(capped["preview"].as_str().is_some_and(|s| !s.is_empty()));
}

#[test]
fn evidence_cap_handles_multibyte_utf8_and_heavy_escaping_within_4kb() {
    // Adversarial mix of quotes, backslashes, newlines, and 4-byte UTF-8 emojis.
    let adversarial = Value::String("\"\\\n🔥é".repeat(1_500));
    let raw_bytes = serde_json::to_string(&adversarial).unwrap().len();
    assert!(raw_bytes > EVIDENCE_MAX_BYTES);

    let capped = cap_finding_evidence(Some(adversarial)).expect("capped");
    let capped_json = serde_json::to_string(&capped).unwrap();
    assert!(
        capped_json.len() <= EVIDENCE_MAX_BYTES,
        "adversarial capped length {} exceeded {}",
        capped_json.len(),
        EVIDENCE_MAX_BYTES
    );
    assert_eq!(capped["truncated"], json!(true));
    assert_eq!(capped["original_bytes"], json!(raw_bytes));

    // Also verify LedgerFinding::new caps both `lf.evidence` and `lf.finding.evidence`.
    let mut f = make_finding("F-cap-1", "panic_in_drop", "src/lib.rs", 10);
    f.evidence = Some(Value::String("x".repeat(10_000)));
    let lf = LedgerFinding::new(
        f,
        "hir::panic_in_drop",
        EvidenceGrade::CompilerProven,
        1,
        DetectorPlane::Invariant(InvariantKind::Hazard),
        None,
        None,
    );
    let lf_ev = serde_json::to_string(lf.evidence.as_ref().unwrap()).unwrap();
    let inner_ev = serde_json::to_string(lf.finding.evidence.as_ref().unwrap()).unwrap();
    assert!(lf_ev.len() <= EVIDENCE_MAX_BYTES);
    assert_eq!(lf_ev, inner_ev);
}

// ---------------------------------------------------------------------------
// 2. Diagnostic Shape & Wip partitioning
// ---------------------------------------------------------------------------

#[test]
fn partition_findings_excludes_diagnostic_shape_and_wip_from_ledger_findings() {
    let mut file_loc = make_finding("F-file", "file_loc_warn", "src/big.rs", 1);
    file_loc.excess = Some(Excess::FileSloc {
        actual: 900,
        threshold: 500,
    });
    let fn_loc = make_finding("F-fn", "fn_loc_warn", "src/big.rs", 40);
    let nesting = make_finding("F-nest", "deep_nesting", "src/big.rs", 55);
    let single_impl = make_finding("F-sit", "single_impl_trait", "src/traits.rs", 12);
    let pass_through = make_finding("F-pt", "pass_through_function", "src/wrap.rs", 20);
    let legacy_awg = make_finding("F-awg", "abstraction_without_generality", "src/old.rs", 5);
    let clippy_style = make_finding(
        "F-bools",
        "clippy::struct_excessive_bools",
        "src/cfg.rs",
        18,
    );
    let clippy_clone = make_finding("F-clone", "clippy::redundant_clone", "src/cfg.rs", 22);

    // Wip detectors -> experimental ONLY.
    let wip_sprawl = make_finding("F-sprawl", "semantic/sprawl", "src/lib.rs", 1);
    let wip_vector = make_finding("F-vec", "semantic/vector", "src/lib.rs", 2);

    // Real Invariant findings -> ledger.findings ONLY.
    let mut hir_hazard = make_finding("F-drop", "panic_in_drop", "src/drop.rs", 33);
    hir_hazard.severity = Severity::Deny;
    hir_hazard.axis = Axis::Wcet;
    hir_hazard.evidence = Some(json!({ "callee": "core::panicking::panic" }));

    let clippy_hazard = make_finding("F-unwrap", "clippy::unwrap_used", "src/api.rs", 77);
    let t0_supp = make_finding("F-supp", "suppression_site", "src/api.rs", 5);

    let shape = FnShape {
        path: "src/big.rs".to_string(),
        line: 40,
        col: Some(1),
        crate_name: "demo".to_string(),
        fn_sloc: 120,
        nesting_depth: 5,
        statement_count: 40,
        explicit_return_count: 2,
        assertion_sites: 0,
        cyclomatic: 9,
        question_mark_count: 1,
        unwrap_expect_count: 0,
        param_count: 3,
        generic_param_count: 0,
        lifetime_count: 0,
        where_predicate_count: 0,
        trait_bound_total: 0,
    };

    let partitioned = partition_findings_with_shapes(
        vec![
            file_loc,
            fn_loc,
            nesting,
            single_impl,
            pass_through,
            legacy_awg,
            clippy_style,
            clippy_clone,
            wip_sprawl,
            wip_vector,
            hir_hazard,
            clippy_hazard,
            t0_supp,
        ],
        vec![shape.clone(), shape],
    );

    // Strictly 3 Invariant findings in `findings` — ZERO DiagnosticShape, ZERO Wip.
    assert_eq!(partitioned.findings.len(), 3);
    let finding_detectors: Vec<&str> = partitioned
        .findings
        .iter()
        .map(|f| f.detector_id.as_str())
        .collect();
    assert!(finding_detectors.contains(&"hir::panic_in_drop"));
    assert!(finding_detectors.contains(&"clippy::unwrap_used"));
    assert!(finding_detectors.contains(&"t0::suppression_site"));
    assert!(partitioned
        .findings
        .iter()
        .all(|f| f.plane.is_invariant() && f.score_breakdown.is_some()));

    let drop_finding = partitioned
        .findings
        .iter()
        .find(|f| f.detector_id == "hir::panic_in_drop")
        .unwrap();
    assert_eq!(drop_finding.evidence_grade, EvidenceGrade::CompilerProven);
    assert_eq!(drop_finding.rule_revision, 1);
    assert_eq!(
        drop_finding.evidence,
        Some(json!({ "callee": "core::panicking::panic" }))
    );

    // Wip detectors isolated strictly under `experimental`.
    assert_eq!(partitioned.experimental.len(), 2);
    let wip_ids: Vec<&str> = partitioned
        .experimental
        .iter()
        .map(|f| f.detector_id.as_str())
        .collect();
    assert!(wip_ids.contains(&"semantic/sprawl"));
    assert!(wip_ids.contains(&"semantic/vector"));

    // Diagnostic Shape summary captured all shape/style signals and deduplicated fn_shapes.
    let ds = &partitioned.diagnostic_shape;
    assert_eq!(ds.file_loc_hotspots, 1);
    assert_eq!(ds.file_loc_items.len(), 1);
    assert_eq!(ds.fn_loc_hotspots, 1);
    assert_eq!(ds.fn_loc_items.len(), 1);
    assert_eq!(ds.nesting_hotspots, 1);
    assert_eq!(ds.nesting_items.len(), 1);
    assert_eq!(ds.proxy_shape_notes.len(), 5);
    assert_eq!(ds.fn_shapes.len(), 1);
}

// ---------------------------------------------------------------------------
// 3. Fail-closed schema validation (ObservationLedger, invocations, BaselineV2)
// ---------------------------------------------------------------------------

#[test]
fn observation_ledger_roundtrips_v2_and_rejects_v1_fail_closed() {
    let ledger = build_test_ledger(
        vec![measured_receipt(Tier::T1, 10, 0)],
        vec![make_finding("F-1", "panic_in_drop", "src/lib.rs", 10)],
        Vec::new(),
    );
    let json = ledger.to_json_pretty().unwrap();
    let parsed = ObservationLedger::from_json(&json).expect("v2 ledger deserializes");
    assert_eq!(parsed.schema_version, LEDGER_SCHEMA_VERSION);
    assert_eq!(parsed.findings.len(), 1);

    // Legacy v1 RunReport JSON fails closed with UnsupportedSchemaVersion.
    let v1_json = r#"{ "schema_version": 1, "tool": "heuristic-rs", "findings": [] }"#;
    let err = ObservationLedger::from_json(v1_json).unwrap_err();
    assert_eq!(
        err,
        LedgerError::UnsupportedSchemaVersion {
            context: "observation_ledger".to_string(),
            got: 1,
            want: LEDGER_SCHEMA_VERSION,
        }
    );

    // Mismatched comparability.schema_version fails closed.
    let mut skewed = serde_json::to_value(&ledger).unwrap();
    skewed["comparability"]["schema_version"] = json!(1);
    let skewed_raw = serde_json::to_string(&skewed).unwrap();
    assert_eq!(
        ObservationLedger::from_json(&skewed_raw).unwrap_err(),
        LedgerError::ComparabilityVersionMismatch {
            ledger_version: 2,
            comparability_version: 1,
        }
    );
}

#[test]
fn validate_invocation_schema_and_directory_aggregation_fail_closed() {
    assert!(validate_invocation_schema(WIRE_SCHEMA_VERSION).is_ok());
    assert_eq!(
        validate_invocation_schema(WIRE_SCHEMA_VERSION + 99),
        Err(LedgerError::UnsupportedSchemaVersion {
            context: "invocation_report".to_string(),
            got: WIRE_SCHEMA_VERSION + 99,
            want: WIRE_SCHEMA_VERSION,
        })
    );

    let dir = tempfile::tempdir().unwrap();
    let valid_report = InvocationReport {
        schema_version: WIRE_SCHEMA_VERSION,
        tool: "heuristic-rs".to_string(),
        tool_version: "0.1.0".to_string(),
        lint_set_version: "0.1.0-v2".to_string(),
        generated_at: "2026-12-09T17:00:00Z".to_string(),
        invocation: InvocationMeta {
            cwd: "/workspace".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    std::fs::write(
        dir.path().join("ok.json"),
        serde_json::to_string(&valid_report).unwrap(),
    )
    .unwrap();
    let loaded = aggregate_invocations_dir(dir.path()).unwrap();
    assert_eq!(loaded.len(), 1);

    // Adding an invocation with wrong schema_version fails closed.
    std::fs::write(
        dir.path().join("bad.json"),
        r#"{ "schema_version": 99, "tool": "heuristic-rs" }"#,
    )
    .unwrap();
    let err = aggregate_invocations_dir(dir.path()).unwrap_err();
    assert_eq!(
        err,
        LedgerError::UnsupportedSchemaVersion {
            context: "invocation_report".to_string(),
            got: 99,
            want: WIRE_SCHEMA_VERSION,
        }
    );
}

#[test]
fn baseline_v2_refuses_v1_schema_with_capture_guidance_and_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    let v1_path = dir.path().join("baseline_v1.json");
    // Legacy v1 baseline used `"version": 1`.
    std::fs::write(
        &v1_path,
        r#"{ "version": 1, "captured_at": "2026-04-01", "findings": [] }"#,
    )
    .unwrap();

    let err = BaselineV2::load(&v1_path).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    match err {
        BaselineError::UnsupportedVersion {
            got,
            want,
            guidance,
        } => {
            assert_eq!(got, 1);
            assert_eq!(want, BASELINE_SCHEMA_VERSION);
            assert!(
                guidance.contains("heur baseline capture"),
                "missing guidance: {guidance}"
            );
        }
        other => panic!("expected UnsupportedVersion, got {other:?}"),
    }

    // Also refuses explicit `"schema_version": 1`.
    let err2 = BaselineV2::from_json(r#"{ "schema_version": 1, "entries": [] }"#).unwrap_err();
    assert_eq!(err2.exit_code(), 2);
    assert!(matches!(
        err2,
        BaselineError::UnsupportedVersion {
            got: 1,
            want: 2,
            ..
        }
    ));
}

#[test]
fn baseline_v2_save_load_roundtrip_and_coverage_ratio() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(".heur/baseline.json");

    let mut ledger = build_test_ledger(
        vec![
            measured_receipt(Tier::T0, 10, 0),
            TierReceipt {
                tier: Tier::T1,
                state: MeasurementState::Degraded {
                    reason: "1 skipped".to_string(),
                },
                files_measured: 9,
                files_total: 10,
                skipped_files: vec!["src/huge.rs".to_string()],
                duration_ms: 50,
                invocation_count: 0,
            },
        ],
        vec![
            make_finding("F-1", "clippy::unwrap_used", "src/lib.rs", 12),
            // Wip detector must NOT be captured into BaselineV2.
            make_finding("F-wip", "semantic/sprawl", "src/lib.rs", 1),
        ],
        vec![clippy_provenance()],
    );
    ledger.suppressions.push(SuppressionSite {
        path: "src/lib.rs".to_string(),
        line: 3,
        kind: SuppressionKind::Allow,
        lint: "clippy::unwrap_used".to_string(),
        scope: SuppressionScope::Fn,
        is_hazard: true,
    });

    let baseline = BaselineV2::capture(&ledger, None, false).expect("capture succeeds");
    assert_eq!(baseline.entries.len(), 1);
    assert_eq!(baseline.entries[0].detector_id, "clippy::unwrap_used");
    assert_eq!(baseline.approved_suppressions.len(), 1);
    assert_eq!(baseline.baseline_coverage_ratio(Tier::T1), Some(0.9));

    baseline.save(&path).expect("save succeeds");
    let reloaded = BaselineV2::load(&path).expect("reload succeeds");
    assert_eq!(reloaded.schema_version, BASELINE_SCHEMA_VERSION);
    assert_eq!(reloaded.entries.len(), 1);
    assert_eq!(reloaded.approved_suppressions.len(), 1);
    assert_eq!(reloaded.baseline_coverage_ratio(Tier::T1), Some(0.9));
}

// ---------------------------------------------------------------------------
// 4. EvidenceGrade Firewall Matrix
// ---------------------------------------------------------------------------

#[test]
fn firewall_prevents_t0_t1_from_resolving_t2_compiler_proven_entries() {
    // Capture baseline with T2 CompilerProven finding.
    let t2_ledger = build_test_ledger(
        vec![
            measured_receipt(Tier::T0, 5, 0),
            measured_receipt(Tier::T1, 5, 0),
            measured_receipt(Tier::T2, 5, 2),
        ],
        vec![make_finding("F-t2-1", "panic_in_drop", "src/drop.rs", 14)],
        Vec::new(),
    );
    let mut baseline = BaselineV2::capture(&t2_ledger, None, false).unwrap();

    // Run T0+T1 only with T2 Skipped and zero findings.
    let fast_ledger = build_test_ledger(
        vec![
            measured_receipt(Tier::T0, 5, 0),
            measured_receipt(Tier::T1, 5, 0),
            skipped_receipt(Tier::T2, "fast stage"),
        ],
        Vec::new(),
        Vec::new(),
    );

    let cls = classify_with_resolved(&fast_ledger, &baseline, "2026-12-09");
    assert!(cls.resolved_baseline_ids.is_empty());
    assert_eq!(cls.unverified_disappearance_ids, vec!["F-t2-1"]);
    assert!(matches!(
        cls.unverified_disappearances[0].reason,
        UnverifiedReason::TierNotMeasured {
            required_tier: ExecutionTier::T2,
            ..
        }
    ));

    // Merging the fast ledger MUST retain the T2 entry and grant zero resolved credit.
    let stats = baseline.merge_ledger(&fast_ledger, false).unwrap();
    assert_eq!(stats.resolved, 0);
    assert_eq!(stats.unverified_disappearances, 1);
    assert_eq!(baseline.entries.len(), 1);
    assert_eq!(baseline.entries[0].id, "F-t2-1");
    // Prior T2 coverage receipt must also be preserved across weaker-tier merges!
    assert_eq!(baseline.baseline_coverage_ratio(Tier::T2), Some(1.0));
}

#[test]
fn firewall_requires_t2_invocations_gt_zero_to_resolve_compiler_proven_entries() {
    let t2_ledger = build_test_ledger(
        vec![measured_receipt(Tier::T2, 5, 1)],
        vec![make_finding("F-t2-inv", "panic_in_drop", "src/drop.rs", 14)],
        Vec::new(),
    );
    let baseline = BaselineV2::capture(&t2_ledger, None, false).unwrap();

    // T2 marked Measured but invocation_count == 0 -> MUST NOT resolve.
    let empty_t2 = build_test_ledger(
        vec![measured_receipt(Tier::T2, 5, 0)],
        Vec::new(),
        Vec::new(),
    );
    let cls_empty = classify_with_resolved(&empty_t2, &baseline, "2026-12-09");
    assert!(cls_empty.resolved_baseline_ids.is_empty());
    assert_eq!(cls_empty.unverified_disappearance_ids, vec!["F-t2-inv"]);

    // T2 Measured with invocation_count == 1 -> resolves cleanly.
    let real_t2 = build_test_ledger(
        vec![measured_receipt(Tier::T2, 5, 1)],
        Vec::new(),
        Vec::new(),
    );
    let cls_real = classify_with_resolved(&real_t2, &baseline, "2026-12-09");
    assert_eq!(cls_real.resolved_baseline_ids, vec!["F-t2-inv"]);
    assert!(cls_real.unverified_disappearance_ids.is_empty());
}

#[test]
fn firewall_degraded_t1_routes_only_skipped_files_to_unverified_while_measured_and_clippy_resolve()
{
    // Capture baseline containing:
    // 1. A T1 SyntacticApprox finding in `src/huge.rs`
    // 2. A T1 SyntacticApprox finding in `src/normal.rs`
    // 3. A ClippyIngest ExternalIngested finding in `src/huge.rs`
    // 4. A ClippyIngest ExternalIngested finding in `src/normal.rs`
    let initial_ledger = build_test_ledger(
        vec![measured_receipt(Tier::T1, 20, 0)],
        vec![
            make_finding("F-t1-huge", "t1_custom_check", "src/huge.rs", 10),
            make_finding("F-t1-normal", "t1_custom_check", "src/normal.rs", 20),
            make_finding("F-clippy-huge", "clippy::unwrap_used", "src/huge.rs", 30),
            make_finding(
                "F-clippy-normal",
                "clippy::unwrap_used",
                "src/normal.rs",
                40,
            ),
        ],
        vec![clippy_provenance()],
    );
    let mut baseline = BaselineV2::capture(&initial_ledger, None, false).unwrap();
    assert_eq!(baseline.entries.len(), 4);

    // Subsequent run: T1 is Degraded (19/20 = 95%, above coverage_floor) with
    // `skipped_files = ["src/huge.rs"]`, and Clippy JSON WAS ingested.
    let degraded_ledger = build_test_ledger(
        vec![TierReceipt {
            tier: Tier::T1,
            state: MeasurementState::Degraded {
                reason: "1 file exceeded 2 MiB".to_string(),
            },
            files_measured: 19,
            files_total: 20,
            skipped_files: vec!["src/huge.rs".to_string()],
            duration_ms: 45,
            invocation_count: 0,
        }],
        Vec::new(),
        vec![clippy_provenance()],
    );

    let cls = classify_with_resolved(&degraded_ledger, &baseline, "2026-12-09");
    assert_eq!(cls.unverified_disappearance_ids, vec!["F-t1-huge"]);
    assert_eq!(
        cls.unverified_disappearances[0].reason,
        UnverifiedReason::FileSkippedInDegradedTier {
            tier: Tier::T1,
            path: "src/huge.rs".to_string(),
        }
    );
    assert_eq!(cls.resolved_baseline_ids.len(), 3);
    assert!(cls
        .resolved_baseline_ids
        .contains(&"F-t1-normal".to_string()));
    assert!(cls
        .resolved_baseline_ids
        .contains(&"F-clippy-huge".to_string()));
    assert!(cls
        .resolved_baseline_ids
        .contains(&"F-clippy-normal".to_string()));

    // Verify merge_ledger prunes the 3 verified resolved entries and retains ONLY `F-t1-huge`.
    let stats = baseline.merge_ledger(&degraded_ledger, false).unwrap();
    assert_eq!(stats.resolved, 3);
    assert_eq!(stats.unverified_disappearances, 1);
    assert_eq!(baseline.entries.len(), 1);
    assert_eq!(baseline.entries[0].id, "F-t1-huge");
}

#[test]
fn firewall_blocks_clippy_resolution_when_clippy_artifact_absent_and_blocks_statistical() {
    let initial_ledger = build_test_ledger(
        vec![measured_receipt(Tier::T1, 5, 0)],
        vec![make_finding(
            "F-clippy",
            "clippy::unwrap_used",
            "src/lib.rs",
            9,
        )],
        vec![clippy_provenance()],
    );
    let mut baseline = BaselineV2::capture(&initial_ledger, None, false).unwrap();

    // Syntactically stamp a Statistical baseline entry too — Statistical must NEVER resolve.
    let mut stat_entry = baseline.entries[0].clone();
    stat_entry.id = "F-stat".to_string();
    stat_entry.detector_id = "t1::contract_density".to_string();
    stat_entry.lint = "t1::contract_density".to_string();
    stat_entry.evidence_grade = EvidenceGrade::Statistical;
    baseline.entries.push(stat_entry);

    // Run T1 Measured WITHOUT Clippy external artifact.
    let t1_no_clippy = build_test_ledger(
        vec![measured_receipt(Tier::T1, 5, 0)],
        Vec::new(),
        Vec::new(),
    );

    let cls = classify_with_resolved(&t1_no_clippy, &baseline, "2026-12-09");
    assert!(cls.resolved_baseline_ids.is_empty());
    assert_eq!(cls.unverified_disappearance_ids.len(), 2);
    let clippy_unv = cls
        .unverified_disappearances
        .iter()
        .find(|u| u.baseline_id == "F-clippy")
        .unwrap();
    assert_eq!(
        clippy_unv.reason,
        UnverifiedReason::InsufficientEvidenceGrade {
            executing: EvidenceGrade::SyntacticApprox,
            baseline: EvidenceGrade::ExternalIngested,
        }
    );
    let stat_unv = cls
        .unverified_disappearances
        .iter()
        .find(|u| u.baseline_id == "F-stat")
        .unwrap();
    assert!(matches!(
        stat_unv.reason,
        UnverifiedReason::InsufficientEvidenceGrade { .. }
    ));
}

#[test]
fn firewall_rule_revision_bump_routes_disappearance_to_unverified() {
    let t2_ledger = build_test_ledger(
        vec![measured_receipt(Tier::T2, 5, 1)],
        vec![make_finding("F-rev", "panic_in_drop", "src/lib.rs", 15)],
        Vec::new(),
    );
    let mut baseline = BaselineV2::capture(&t2_ledger, None, false).unwrap();
    // Simulate older rule_revision in baseline (current catalog rule_revision is 1).
    baseline.entries[0].rule_revision = 0;

    let clean_t2 = build_test_ledger(
        vec![measured_receipt(Tier::T2, 5, 1)],
        Vec::new(),
        Vec::new(),
    );
    let cls = classify_with_resolved(&clean_t2, &baseline, "2026-12-09");
    assert!(cls.resolved_baseline_ids.is_empty());
    assert_eq!(cls.unverified_disappearance_ids, vec!["F-rev"]);
    assert_eq!(
        cls.unverified_disappearances[0].reason,
        UnverifiedReason::RuleRevisionChanged {
            baseline_revision: 0,
            current_revision: 1,
        }
    );

    let stats = baseline.merge_ledger(&clean_t2, false).unwrap();
    assert_eq!(stats.resolved, 0);
    assert_eq!(stats.unverified_disappearances, 1);
    assert_eq!(baseline.entries.len(), 1);
}

// ---------------------------------------------------------------------------
// 5. --replace-tiers guard on BaselineV2::capture
// ---------------------------------------------------------------------------

#[test]
fn replace_tiers_guard_refuses_overwriting_stronger_tier_entries_unless_flagged() {
    let t2_ledger = build_test_ledger(
        vec![
            measured_receipt(Tier::T0, 5, 0),
            measured_receipt(Tier::T1, 5, 0),
            measured_receipt(Tier::T2, 5, 1),
        ],
        vec![make_finding("F-t2", "panic_in_drop", "src/lib.rs", 10)],
        Vec::new(),
    );
    let existing_t2 = BaselineV2::capture(&t2_ledger, None, false).unwrap();

    // Weaker T0+T1 ledger (T2 skipped) without `--replace-tiers` -> REFUSED.
    let weaker_ledger = build_test_ledger(
        vec![
            measured_receipt(Tier::T0, 5, 0),
            measured_receipt(Tier::T1, 5, 0),
            skipped_receipt(Tier::T2, "fast stage"),
        ],
        Vec::new(),
        Vec::new(),
    );
    let err = BaselineV2::capture(&weaker_ledger, Some(&existing_t2), false).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(matches!(
        err,
        BaselineError::StrongerTierReplacementRefused {
            stronger_entry_count: 1,
            strongest_existing_grade: EvidenceGrade::CompilerProven,
            strongest_ledger_grade: Some(EvidenceGrade::SyntacticApprox),
            ..
        }
    ));

    // Same capture with `replace_tiers = true` -> ALLOWED.
    let replaced = BaselineV2::capture(&weaker_ledger, Some(&existing_t2), true)
        .expect("--replace-tiers permits replacement");
    assert!(replaced.entries.is_empty());

    // Capturing T2 over existing T2 without `--replace-tiers` -> ALLOWED.
    let fresh_t2 = BaselineV2::capture(&t2_ledger, Some(&existing_t2), false)
        .expect("equal tier capture allowed");
    assert_eq!(fresh_t2.entries.len(), 1);
}

// ---------------------------------------------------------------------------
// 6. Reconciliation keys, expiry, suppressions, and feature-flag superset
// ---------------------------------------------------------------------------

#[test]
fn reconciliation_keys_expiry_suppressions_and_feature_superset() {
    let f1 = make_finding("F-old-id", "panic_in_drop", "src/lib.rs", 25);
    let init_ledger =
        build_test_ledger(vec![measured_receipt(Tier::T2, 5, 1)], vec![f1], Vec::new());
    let mut baseline = BaselineV2::capture(&init_ledger, None, false).unwrap();
    baseline.entries[0].first_seen = "2026-01-01".to_string();
    baseline.entries[0].allowed_until = Some("2026-06-01".to_string());

    // Same location reconciliation key, new primary ID.
    let f2 = make_finding("F-new-id", "panic_in_drop", "src/lib.rs", 25);
    let next_ledger =
        build_test_ledger(vec![measured_receipt(Tier::T2, 5, 1)], vec![f2], Vec::new());

    let cls = classify_with_resolved(&next_ledger, &baseline, "2026-12-09");
    assert_eq!(cls.per_finding.len(), 1);
    assert_eq!(cls.per_finding[0].status, ClassifiedStatus::Expired);
    assert_eq!(
        cls.per_finding[0].matched_baseline_id.as_deref(),
        Some("F-old-id")
    );
    assert!(cls.resolved_baseline_ids.is_empty());

    let stats = baseline.merge_ledger(&next_ledger, false).unwrap();
    assert_eq!(stats.matched_by_rkey, 1);
    assert_eq!(baseline.entries[0].id, "F-new-id");
    assert_eq!(baseline.entries[0].first_seen, "2026-01-01");

    // Feature-flag superset check for --require-improvement.
    let mut comp = ComparabilityTuple::current(json!({}));
    comp.feature_flags = vec!["default".to_string(), "tls".to_string()];
    assert!(comp.is_feature_superset_of(&["default".to_string()]));
    assert!(!comp.is_feature_superset_of(&["default".to_string(), "extra".to_string()]));

    // ApprovedSuppression matching & expiry.
    let approval = ApprovedSuppression {
        path: "./src/lib.rs".to_string(),
        kind: ApprovedSuppressionKind::Allow,
        lint_or_feature: "clippy::unwrap_used".to_string(),
        count: 1,
        rationale: Some("validated invariant".to_string()),
        allowed_until: Some("2026-12-01".to_string()),
    };
    let site = SuppressionSite {
        path: "src/lib.rs".to_string(),
        line: 10,
        kind: SuppressionKind::Allow,
        lint: "clippy::unwrap_used".to_string(),
        scope: SuppressionScope::Fn,
        is_hazard: true,
    };
    assert!(approval.matches_site(&site));
    assert!(approval.is_expired("2026-12-09"));
    assert!(!approval.is_expired("2026-11-30"));
}

#[test]
fn capture_with_extra_suppressions_records_and_preserves_non_attr_approvals() {
    let ledger = build_test_ledger(
        vec![
            measured_receipt(Tier::T0, 3, 0),
            measured_receipt(Tier::T1, 3, 0),
        ],
        Vec::new(),
        Vec::new(),
    );
    let extras = vec![
        (
            "./src/cli/gate.rs".to_string(),
            ApprovedSuppressionKind::JustificationComment,
            "// discarded-error-ok:".to_string(),
        ),
        (
            "src/cli/gate.rs".to_string(),
            ApprovedSuppressionKind::JustificationComment,
            "// discarded-error-ok:".to_string(),
        ),
        (
            "src/lib.rs".to_string(),
            ApprovedSuppressionKind::DevOnlyFeature,
            "test-support".to_string(),
        ),
    ];
    let mut first =
        BaselineV2::capture_with_extra_suppressions(&ledger, None, false, &extras).unwrap();
    assert_eq!(first.approved_suppressions.len(), 2);
    first.approved_suppressions[0].rationale = Some("best-effort post-mortem dump".to_string());
    first.approved_suppressions[0].allowed_until = Some("2027-01-01".to_string());

    let second =
        BaselineV2::capture_with_extra_suppressions(&ledger, Some(&first), false, &extras).unwrap();
    assert_eq!(second.approved_suppressions.len(), 2);
    assert_eq!(
        second.approved_suppressions[0].rationale.as_deref(),
        Some("best-effort post-mortem dump")
    );
    assert_eq!(
        second.approved_suppressions[0].allowed_until.as_deref(),
        Some("2027-01-01")
    );
    assert_eq!(
        second.approved_suppressions[0].count, 2,
        "two identical justification markers in src/cli/gate.rs must record count=2"
    );
    assert_eq!(second.approved_suppressions[1].count, 1);
}

#[test]
fn feature_superset_rejects_no_default_features_and_missing_all_features() {
    let mut cur = ComparabilityTuple::current(json!({}));
    cur.feature_flags = vec!["--no-default-features".to_string()];
    assert!(
        !cur.is_feature_superset_of(&[]),
        "--no-default-features must not be a superset of default features"
    );
    cur.feature_flags = vec!["--no-default-features".to_string(), "default".to_string()];
    assert!(cur.is_feature_superset_of(&[]));

    cur.feature_flags = vec!["feat_a".to_string()];
    assert!(
        !cur.is_feature_superset_of(&["--all-features".to_string()]),
        "dropping --all-features must fail feature superset check"
    );

    cur.feature_flags = vec!["--all-features".to_string()];
    assert!(cur.is_feature_superset_of(&["feat_a".to_string(), "feat_b".to_string()]));
    assert!(cur.is_feature_superset_of(&["--no-default-features".to_string()]));
}

#[test]
fn merge_ledger_refuses_relaxed_policy_and_regressed_features_and_allows_tightened() {
    let base_policy = crate::config::PolicyConfig::default_v2();
    let mut base_ledger = build_test_ledger(
        vec![measured_receipt(Tier::T1, 4, 0)],
        Vec::new(),
        Vec::new(),
    );
    base_ledger.comparability.policy_snapshot =
        serde_json::to_value(base_policy.to_snapshot()).unwrap();
    base_ledger.comparability.feature_flags = vec!["tls".to_string()];
    let mut baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();

    // Relaxed policy -> Err(BaselineError::PolicyRelaxed)
    let mut relaxed_policy = base_policy.clone();
    relaxed_policy.gate.coverage_floor = 50.0;
    let mut relaxed_ledger = base_ledger.clone();
    relaxed_ledger.comparability.policy_snapshot =
        serde_json::to_value(relaxed_policy.to_snapshot()).unwrap();
    assert!(matches!(
        baseline.merge_ledger(&relaxed_ledger, false),
        Err(BaselineError::PolicyRelaxed { .. })
    ));

    // Regressed feature flags -> Err(BaselineError::FeatureFlagsRegressed)
    let mut regressed_feat_ledger = base_ledger.clone();
    regressed_feat_ledger.comparability.feature_flags = vec!["--no-default-features".to_string()];
    assert!(matches!(
        baseline.merge_ledger(&regressed_feat_ledger, false),
        Err(BaselineError::FeatureFlagsRegressed { .. })
    ));

    // Tightened policy + superset feature flags -> Ok
    let mut tightened_policy = base_policy;
    tightened_policy.gate.coverage_floor = 90.0;
    let mut tightened_ledger = base_ledger.clone();
    tightened_ledger.comparability.policy_snapshot =
        serde_json::to_value(tightened_policy.to_snapshot()).unwrap();
    tightened_ledger.comparability.feature_flags = vec!["tls".to_string(), "extra".to_string()];
    assert!(baseline.merge_ledger(&tightened_ledger, false).is_ok());
}

#[test]
fn clippy_resolution_requires_verified_artifact_and_matching_enabled_lint() {
    let initial = build_test_ledger(
        vec![measured_receipt(Tier::T1, 5, 0)],
        vec![make_finding(
            "F-clippy-unwrap",
            "clippy::unwrap_used",
            "src/lib.rs",
            10,
        )],
        vec![clippy_provenance()],
    );
    let baseline = BaselineV2::capture(&initial, None, false).unwrap();

    // 1. Unverified artifact -> unverified_disappearance (0 resolved)
    let mut unverified_art = clippy_provenance();
    unverified_art.verified = false;
    let unverified_ledger = build_test_ledger(
        vec![measured_receipt(Tier::T1, 5, 0)],
        Vec::new(),
        vec![unverified_art],
    );
    let cls_unv = classify_with_resolved(&unverified_ledger, &baseline, "2026-12-09");
    assert!(cls_unv.resolved_baseline_ids.is_empty());
    assert_eq!(
        cls_unv.unverified_disappearance_ids,
        vec!["F-clippy-unwrap"]
    );

    // 2. Verified artifact that did NOT enable clippy::unwrap_used -> unverified_disappearance
    let mut narrow_art = clippy_provenance();
    narrow_art.lints_enabled = vec!["clippy::await_holding_lock".to_string()];
    let narrow_ledger = build_test_ledger(
        vec![measured_receipt(Tier::T1, 5, 0)],
        Vec::new(),
        vec![narrow_art],
    );
    let cls_narrow = classify_with_resolved(&narrow_ledger, &baseline, "2026-12-09");
    assert!(cls_narrow.resolved_baseline_ids.is_empty());
    assert_eq!(
        cls_narrow.unverified_disappearance_ids,
        vec!["F-clippy-unwrap"]
    );

    // 3. Verified artifact enabling clippy::unwrap_used -> resolved!
    let verified_ledger = build_test_ledger(
        vec![measured_receipt(Tier::T1, 5, 0)],
        Vec::new(),
        vec![clippy_provenance()],
    );
    let cls_ok = classify_with_resolved(&verified_ledger, &baseline, "2026-12-09");
    assert_eq!(cls_ok.resolved_baseline_ids, vec!["F-clippy-unwrap"]);
    assert!(cls_ok.unverified_disappearance_ids.is_empty());
}

#[test]
fn replace_tiers_guard_blocks_dropping_clippy_or_degraded_skipped_entries() {
    let initial = build_test_ledger(
        vec![
            measured_receipt(Tier::T1, 5, 0),
            measured_receipt(Tier::T2, 5, 1),
        ],
        vec![
            make_finding("F-clippy", "clippy::unwrap_used", "src/lib.rs", 5),
            make_finding("F-t2-b", "panic_in_drop", "src/b.rs", 12),
        ],
        vec![clippy_provenance()],
    );
    let existing = BaselineV2::capture(&initial, None, false).unwrap();

    // T2 measured WITHOUT --clippy-json must refuse dropping the ClippyIngest entry!
    let t2_no_clippy = build_test_ledger(
        vec![
            measured_receipt(Tier::T1, 5, 0),
            measured_receipt(Tier::T2, 5, 1),
        ],
        vec![make_finding("F-t2-b", "panic_in_drop", "src/b.rs", 12)],
        Vec::new(),
    );
    assert!(matches!(
        BaselineV2::capture(&t2_no_clippy, Some(&existing), false),
        Err(BaselineError::StrongerTierReplacementRefused { .. })
    ));
    assert!(BaselineV2::capture(&t2_no_clippy, Some(&existing), true).is_ok());

    // Partial T2 (Degraded with src/b.rs in skipped_files) must refuse dropping F-t2-b!
    let partial_t2 = build_test_ledger(
        vec![
            measured_receipt(Tier::T1, 5, 0),
            TierReceipt {
                tier: Tier::T2,
                state: MeasurementState::Degraded {
                    reason: "1 workspace file not compiled".to_string(),
                },
                files_measured: 4,
                files_total: 5,
                skipped_files: vec!["src/b.rs".to_string()],
                duration_ms: 10,
                invocation_count: 1,
            },
        ],
        Vec::new(),
        vec![clippy_provenance()],
    );
    assert!(matches!(
        BaselineV2::capture(&partial_t2, Some(&existing), false),
        Err(BaselineError::StrongerTierReplacementRefused { .. })
    ));
}

#[test]
fn baseline_v2_rejects_unknown_fields_and_missing_schema_version() {
    let missing_ver = r#"{"entries": []}"#;
    let err = BaselineV2::from_json(missing_ver).unwrap_err();
    assert!(
        matches!(
            err,
            BaselineError::UnsupportedVersion { got: 0, want: 2, ref guidance }
            if guidance.contains("heur baseline capture")
        ),
        "expected UnsupportedVersion with capture guidance, got: {err:?}"
    );

    let ledger = build_test_ledger(
        vec![measured_receipt(Tier::T1, 1, 0)],
        Vec::new(),
        Vec::new(),
    );
    let base = BaselineV2::capture(&ledger, None, false).unwrap();
    let mut val = serde_json::to_value(&base).unwrap();
    val.as_object_mut()
        .unwrap()
        .insert("unexpected_field".to_string(), json!(true));
    let rogue_raw = serde_json::to_string(&val).unwrap();
    assert!(
        matches!(
            BaselineV2::from_json(&rogue_raw),
            Err(BaselineError::InvalidJson { .. })
        ),
        "unknown field on BaselineV2 must fail closed"
    );
}

#[test]
fn external_artifact_compiled_roots_gate_clippy_disappearance_resolution() {
    let mut partial_prov = clippy_provenance();
    partial_prov.compiled_roots = vec!["crates/other".to_string()];

    assert!(partial_prov.covers_path("crates/other/src/lib.rs"));
    assert!(!partial_prov.covers_path("crates/other_extra/src/lib.rs"));
    assert!(!partial_prov.covers_path("crates/target/src/lib.rs"));
    assert!(!partial_prov.covers_path("src/lib.rs"));

    let mut empty_roots_prov = clippy_provenance();
    empty_roots_prov.compiled_roots.clear();
    assert!(!empty_roots_prov.covers_path("src/lib.rs"));

    // Mixed workspace: root package ("") plus member crates ("crates/target", "crates/other").
    // Compiling ONLY the root package ("") must cover root files ("src/lib.rs") and MUST NOT
    // cover member crate files ("crates/target/src/lib.rs").
    let mut mixed_ws_root_only = clippy_provenance();
    mixed_ws_root_only.compiled_roots = vec![String::new()];
    mixed_ws_root_only.workspace_roots = vec![
        String::new(),
        "crates/other".to_string(),
        "crates/target".to_string(),
    ];
    assert!(mixed_ws_root_only.covers_path("src/lib.rs"));
    assert!(!mixed_ws_root_only.covers_path("crates/target/src/lib.rs"));
    assert!(!mixed_ws_root_only.covers_path("crates/other/src/lib.rs"));

    // Nested workspace crates: compiling "crates/foo" must NOT cover "crates/foo/sub/src/lib.rs".
    let mut nested_parent_only = clippy_provenance();
    nested_parent_only.compiled_roots = vec!["crates/foo".to_string()];
    nested_parent_only.workspace_roots =
        vec!["crates/foo".to_string(), "crates/foo/sub".to_string()];
    assert!(nested_parent_only.covers_path("crates/foo/src/lib.rs"));
    assert!(!nested_parent_only.covers_path("crates/foo/sub/src/lib.rs"));
    assert!(!nested_parent_only.covers_path("other/src/lib.rs"));
    assert!(!mixed_ws_root_only.covers_path("../outside/src/lib.rs"));
    assert!(!mixed_ws_root_only.covers_path("/abs/outside/src/lib.rs"));

    let baseline_ledger = build_test_ledger(
        vec![measured_receipt(Tier::T1, 2, 0)],
        vec![
            make_finding(
                "F-clippy-other",
                "clippy::unwrap_used",
                "crates/other/src/lib.rs",
                10,
            ),
            make_finding(
                "F-clippy-target",
                "clippy::unwrap_used",
                "crates/target/src/lib.rs",
                12,
            ),
        ],
        vec![clippy_provenance()],
    );
    let baseline = BaselineV2::capture(&baseline_ledger, None, false).unwrap();

    // Artifact covering only `crates/other` resolves `crates/other/src/lib.rs`
    // and keeps `crates/target/src/lib.rs` unverified!
    let partial_run = build_test_ledger(
        vec![measured_receipt(Tier::T1, 2, 0)],
        Vec::new(),
        vec![partial_prov],
    );
    let classified = classify_with_resolved(&partial_run, &baseline, "2026-12-09");
    assert_eq!(classified.resolved_baseline_ids, vec!["F-clippy-other"]);
    assert_eq!(
        classified.unverified_disappearance_ids,
        vec!["F-clippy-target"]
    );
}
