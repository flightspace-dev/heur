use super::audit::{
    classify_suppression_bucket, compute_audit_v2, compute_suppression_summary_detailed,
    is_hazard_suppression_lint, NonAttrSuppressionSite, SuppressionBucket,
};
use super::v2::{
    evaluate_v2, GateEvalInput, GateFailureReason, GateOutcome, GateRefusal as GateRefusalV2,
};
use crate::catalog::{DetectorPlane, EvidenceGrade, InvariantKind, Tier};
use crate::config::{PolicyConfig, PolicyDiff, PolicyStage, SuppressionGateMode};
use crate::ledger::{
    ApprovedSuppression, ApprovedSuppressionKind, BaselineV2, ComparabilityTuple,
    DiagnosticShapeSummary, LedgerFinding, MeasurementState, ObservationLedger, ScoreBreakdown,
    TierReceipt, LEDGER_SCHEMA_VERSION,
};
use crate::metrics::assurance::guard_hazards::SuppressionScope;
use crate::passes::t0::{SuppressionKind, SuppressionSite};
use crate::report::finding::{
    Axis, BaselineStatus, Finding, LintName, LocalContext, Severity, SpanRange,
};
use crate::report::SCHEMA_VERSION;

fn v1_audit_finding(id: &str, lint: &str, path: &str, axis: Axis, confidence: f64) -> Finding {
    Finding {
        scope: Default::default(),
        schema_version: SCHEMA_VERSION,
        id: id.into(),
        reconciliation_keys: vec![format!("rk:v1:{id}")],
        crate_name: None,
        target_kind: None,
        lint: LintName::new(lint),
        severity: Severity::Warn,
        axis,
        path: path.into(),
        line: 1,
        col: 1,
        span: SpanRange {
            start: (1, 1),
            end: (1, 2),
        },
        snippet: None,
        message: "m".into(),
        enclosing_owner: None,
        local_context: LocalContext::default(),
        remediation: None,
        baseline_status: BaselineStatus::Unbaselined,
        first_seen: None,
        batch_key: None,
        excess: None,
        confidence: Some(confidence),
        false_positive_shape: None,
        risk_category: None,
        evidence: None,
    }
}

// ---------------------------------------------------------------------------
// Wave 4B-1 v2 Gate Engine Tests (HE1109 §§2–5 & Verification Plan)
// ---------------------------------------------------------------------------

fn receipt_measured(tier: Tier, measured: usize, total: usize, invocations: usize) -> TierReceipt {
    TierReceipt {
        tier,
        state: MeasurementState::Measured,
        files_measured: measured,
        files_total: total,
        skipped_files: Vec::new(),
        duration_ms: 10,
        invocation_count: invocations,
    }
}

fn receipt_skipped(tier: Tier, reason: &str) -> TierReceipt {
    TierReceipt {
        tier,
        state: MeasurementState::Skipped {
            reason: reason.to_owned(),
        },
        files_measured: 0,
        files_total: 0,
        skipped_files: Vec::new(),
        duration_ms: 0,
        invocation_count: 0,
    }
}

fn make_ledger(policy: &PolicyConfig, receipts: Vec<TierReceipt>) -> ObservationLedger {
    let snap = serde_json::to_value(policy.to_snapshot()).unwrap();
    ObservationLedger {
        schema_version: LEDGER_SCHEMA_VERSION,
        run_id: "run-v2-test".to_owned(),
        generated_at: "2026-12-09T12:00:00Z".to_owned(),
        comparability: ComparabilityTuple::current(snap),
        tier_receipts: receipts,
        findings: Vec::new(),
        experimental: Vec::new(),
        suppressions: Vec::new(),
        diagnostic_shape: DiagnosticShapeSummary::default(),
        per_file_sloc: Default::default(),
        touched_files: Vec::new(),
        since_ref: None,
        metrics_snapshot: serde_json::Value::Null,
    }
}

fn make_fast_ledger(policy: &PolicyConfig) -> ObservationLedger {
    make_ledger(
        policy,
        vec![
            receipt_measured(Tier::T0, 1, 10, 0),
            receipt_measured(Tier::T1, 10, 10, 0),
            receipt_skipped(Tier::T2, "tier_not_requested"),
        ],
    )
}

fn make_full_ledger(policy: &PolicyConfig) -> ObservationLedger {
    make_ledger(
        policy,
        vec![
            receipt_measured(Tier::T0, 1, 10, 0),
            receipt_measured(Tier::T1, 10, 10, 0),
            receipt_measured(Tier::T2, 10, 10, 2),
        ],
    )
}

struct FindingSpec<'a> {
    id: &'a str,
    detector_id: &'a str,
    lint: &'a str,
    path: &'a str,
    axis: Axis,
    severity: Severity,
    grade: EvidenceGrade,
    plane: DetectorPlane,
}

fn make_ledger_finding(spec: FindingSpec<'_>) -> LedgerFinding {
    let mut f = v1_audit_finding(spec.id, spec.lint, spec.path, spec.axis, 0.95);
    f.severity = spec.severity;
    let breakdown = ScoreBreakdown::from_finding(&f);
    LedgerFinding::new(
        f,
        spec.detector_id,
        spec.grade,
        1,
        spec.plane,
        None,
        Some(breakdown),
    )
}

fn hazard_t2(id: &str, path: &str, axis: Axis, severity: Severity) -> LedgerFinding {
    let (detector_id, lint) = match axis {
        Axis::Safety => ("hir::panic_in_drop", "panic_in_drop"),
        Axis::Wcet => ("hir::blocking_call_in_async", "blocking_call_in_async"),
        Axis::Interface => ("hir::public_error_api", "public_error_api"),
        Axis::Correctness | Axis::Complexity => ("hir::unwrap_in_result_fn", "unwrap_in_result_fn"),
    };
    make_ledger_finding(FindingSpec {
        id,
        detector_id,
        lint,
        path,
        axis,
        severity,
        grade: EvidenceGrade::CompilerProven,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
    })
}

fn hazard_clippy(id: &str, path: &str, axis: Axis, severity: Severity) -> LedgerFinding {
    let lint = if axis == Axis::Safety {
        "clippy::await_holding_lock"
    } else {
        "clippy::unwrap_used"
    };
    make_ledger_finding(FindingSpec {
        id,
        detector_id: lint,
        lint,
        path,
        axis,
        severity,
        grade: EvidenceGrade::ExternalIngested,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
    })
}

fn anti_gaming_t0(id: &str, path: &str) -> LedgerFinding {
    make_ledger_finding(FindingSpec {
        id,
        detector_id: "t0::suppression_site",
        lint: "suppression_site",
        path,
        axis: Axis::Correctness,
        severity: Severity::Warn,
        grade: EvidenceGrade::SyntacticApprox,
        plane: DetectorPlane::Invariant(InvariantKind::AntiGaming),
    })
}

fn site(path: &str, kind: SuppressionKind, lint: &str) -> SuppressionSite {
    SuppressionSite {
        path: path.to_owned(),
        line: 10,
        kind,
        lint: lint.to_owned(),
        scope: SuppressionScope::Fn,
        is_hazard: false,
    }
}

fn attach_clippy_artifact(ledger: &mut ObservationLedger) {
    let lints_enabled: Vec<String> = crate::catalog::DetectorCatalog::global()
        .clippy_hazard_lints()
        .into_iter()
        .map(str::to_owned)
        .collect();
    ledger
        .comparability
        .external_artifacts
        .push(crate::ledger::ExternalArtifactProvenance {
            tool: "clippy".to_owned(),
            source_path: "clippy.json".to_owned(),
            mtime_unix_secs: 1_700_000_000,
            repo_head_sha: None,
            verified: true,
            lints_enabled,
            compiled_roots: vec![String::new()],
            workspace_roots: Vec::new(),
        });
}

// --- 1. Environment-variable ban ------------------------------------------

#[test]
fn v2_env_var_ban_refuses_forbidden_vars_and_allows_ipc_vars() {
    let policy = PolicyConfig::default_v2();
    let ledger = make_fast_ledger(&policy);

    // Allowed internal IPC variables pass cleanly.
    let mut allowed_input = GateEvalInput::new(&ledger, &policy, PolicyStage::Fast);
    allowed_input.env_var_names = vec![
        "PATH".to_owned(),
        "HEURISTIC_RUN_DIR".to_owned(),
        "HEUR_HIR_BIN".to_owned(),
    ];
    allowed_input.run_dir = Some("/tmp/heur-run-ok".to_owned());
    let ok = evaluate_v2(&allowed_input);
    assert_eq!(ok.outcome, GateOutcome::Pass);
    assert_eq!(ok.exit_code(), 0);
    assert_eq!(ok.retained_run_dir, None);

    // Forbidden HEUR_* / HEURISTIC_* variables refuse fail-closed with exit code 2.
    let mut forbidden_input = GateEvalInput::new(&ledger, &policy, PolicyStage::Fast);
    forbidden_input.env_var_names = vec![
        "HEURISTIC_RUN_DIR".to_owned(),
        "HEUR_HIR_BIN".to_owned(),
        "HEURISTIC_STRICT".to_owned(),
        "HEURISTIC_RUN_ID".to_owned(),
        "HEUR_FOO".to_owned(),
    ];
    forbidden_input.run_dir = Some("/tmp/heur-run-env-refused".to_owned());
    let refused = evaluate_v2(&forbidden_input);
    assert_eq!(refused.exit_code(), 2);
    assert_eq!(
        refused.retained_run_dir.as_deref(),
        Some("/tmp/heur-run-env-refused")
    );
    assert_eq!(
        refused.outcome,
        GateOutcome::Refused(GateRefusalV2::EnvOverrideForbidden {
            vars: vec![
                "HEURISTIC_RUN_ID".to_owned(),
                "HEURISTIC_STRICT".to_owned(),
                "HEUR_FOO".to_owned(),
            ],
        })
    );
}

// --- 2. PolicyDiff partial order ------------------------------------------

#[test]
fn v2_policy_diff_relaxed_refuses_and_tightened_or_unchanged_proceeds() {
    let base_policy = PolicyConfig::default_v2();
    let base_ledger = make_fast_ledger(&base_policy);
    let baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();

    // Unchanged policy proceeds.
    let mut unchanged_input = GateEvalInput::new(&base_ledger, &base_policy, PolicyStage::Fast);
    unchanged_input.baseline = Some(&baseline);
    let res = evaluate_v2(&unchanged_input);
    assert_eq!(res.outcome, GateOutcome::Pass);
    assert_eq!(res.policy_diff, Some(PolicyDiff::Unchanged));

    // Tightened policy proceeds (raise coverage_floor + strengthen suppression_gate).
    let mut tighter = base_policy.clone();
    tighter.gate.coverage_floor = 90.0;
    tighter.gate.suppression_gate = SuppressionGateMode::All;
    let mut tightened_input = GateEvalInput::new(&base_ledger, &tighter, PolicyStage::Fast);
    tightened_input.baseline = Some(&baseline);
    let res = evaluate_v2(&tightened_input);
    assert_eq!(res.outcome, GateOutcome::Pass);
    assert!(res
        .policy_diff
        .as_ref()
        .is_some_and(PolicyDiff::is_tightened));

    // Mixed edit (tighten suppression_gate to All while relaxing coverage_floor + disabling clippy defaults) -> Refused!
    let mut mixed = base_policy.clone();
    mixed.gate.suppression_gate = SuppressionGateMode::All;
    mixed.gate.coverage_floor = 70.0;
    mixed.clippy_ingest.use_defaults = false;
    let mut mixed_input = GateEvalInput::new(&base_ledger, &mixed, PolicyStage::Fast);
    mixed_input.baseline = Some(&baseline);
    mixed_input.run_dir = Some("/tmp/heur-policy-relaxed".to_owned());
    let res = evaluate_v2(&mixed_input);
    assert_eq!(res.exit_code(), 2);
    assert_eq!(
        res.retained_run_dir.as_deref(),
        Some("/tmp/heur-policy-relaxed")
    );
    match &res.outcome {
        GateOutcome::Refused(GateRefusalV2::PolicyRelaxed { relaxations }) => {
            assert_eq!(relaxations.len(), 2, "got: {relaxations:?}");
        }
        other => panic!("expected PolicyRelaxed, got {other:?}"),
    }
    assert!(res.policy_diff.as_ref().is_some_and(PolicyDiff::is_relaxed));

    // Weakening suppression_gate (HazardOnly -> Off) -> Refused!
    let mut weaker_supp = base_policy;
    weaker_supp.gate.suppression_gate = SuppressionGateMode::Off;
    let mut weak_input = GateEvalInput::new(&base_ledger, &weaker_supp, PolicyStage::Fast);
    weak_input.baseline = Some(&baseline);
    let res = evaluate_v2(&weak_input);
    assert!(matches!(
        res.outcome,
        GateOutcome::Refused(GateRefusalV2::PolicyRelaxed { .. })
    ));
}

// --- 3. Two-stage TierReceipt verification --------------------------------

#[test]
fn v2_two_stage_tier_receipt_verification_and_abi_drift() {
    let policy = PolicyConfig::default_v2();

    // Fast stage passes with T0,T1 measured and T2 skipped.
    let fast_ledger = make_fast_ledger(&policy);
    let fast_res = evaluate_v2(&GateEvalInput::new(
        &fast_ledger,
        &policy,
        PolicyStage::Fast,
    ));
    assert_eq!(fast_res.outcome, GateOutcome::Pass);
    assert_eq!(fast_res.required_tiers, vec![Tier::T0, Tier::T1]);

    // Fast stage also passes if T2 receipt is absent altogether.
    let no_t2_ledger = make_ledger(
        &policy,
        vec![
            receipt_measured(Tier::T0, 2, 10, 0),
            receipt_measured(Tier::T1, 10, 10, 0),
        ],
    );
    let fast_no_t2 = evaluate_v2(&GateEvalInput::new(
        &no_t2_ledger,
        &policy,
        PolicyStage::Fast,
    ));
    assert_eq!(fast_no_t2.outcome, GateOutcome::Pass);

    // Full stage refuses when T2 is skipped.
    let full_skipped = evaluate_v2(&GateEvalInput::new(
        &fast_ledger,
        &policy,
        PolicyStage::Full,
    ));
    assert_eq!(full_skipped.exit_code(), 2);
    assert!(matches!(
        full_skipped.outcome,
        GateOutcome::Refused(GateRefusalV2::MissingRequiredTier { tier: Tier::T2, .. })
    ));

    // Full stage refuses when T2 is absent.
    let full_absent = evaluate_v2(&GateEvalInput::new(
        &no_t2_ledger,
        &policy,
        PolicyStage::Full,
    ));
    assert!(matches!(
        full_absent.outcome,
        GateOutcome::Refused(GateRefusalV2::MissingRequiredTier { tier: Tier::T2, .. })
    ));

    // Full stage refuses when T2 is Measured with invocation_count == 0.
    let zero_inv_ledger = make_ledger(
        &policy,
        vec![
            receipt_measured(Tier::T0, 1, 10, 0),
            receipt_measured(Tier::T1, 10, 10, 0),
            receipt_measured(Tier::T2, 10, 10, 0),
        ],
    );
    let full_zero_inv = evaluate_v2(&GateEvalInput::new(
        &zero_inv_ledger,
        &policy,
        PolicyStage::Full,
    ));
    assert!(matches!(
        full_zero_inv.outcome,
        GateOutcome::Refused(GateRefusalV2::MissingRequiredTier { tier: Tier::T2, .. })
    ));

    // Full stage emits NightlyAbiDrift when T2 fails with dynamic loader ABI drift signature.
    let abi_drift_ledger = make_ledger(
        &policy,
        vec![
            receipt_measured(Tier::T0, 1, 10, 0),
            receipt_measured(Tier::T1, 10, 10, 0),
            TierReceipt {
                tier: Tier::T2,
                state: MeasurementState::Failed {
                    reason: "dyld: Library not loaded: @rpath/librustc_driver.dylib".to_owned(),
                },
                files_measured: 0,
                files_total: 10,
                skipped_files: Vec::new(),
                duration_ms: 5,
                invocation_count: 0,
            },
        ],
    );
    let drift_res = evaluate_v2(&GateEvalInput::new(
        &abi_drift_ledger,
        &policy,
        PolicyStage::Full,
    ));
    assert_eq!(drift_res.exit_code(), 2);
    assert!(matches!(
        drift_res.outcome,
        GateOutcome::Refused(GateRefusalV2::NightlyAbiDrift { .. })
    ));

    // Full stage passes when T0,T1,T2 are measured with T2 invocation_count > 0.
    let full_ok = make_full_ledger(&policy);
    let ok_res = evaluate_v2(&GateEvalInput::new(&full_ok, &policy, PolicyStage::Full));
    assert_eq!(ok_res.outcome, GateOutcome::Pass);
}

// --- 4. Workspace-wide coverage_floor & Degraded T1 -----------------------

#[test]
fn v2_coverage_floor_skips_diff_scoped_t0_and_refuses_zero_total_even_at_zero_floor() {
    let mut policy = PolicyConfig::default_v2();
    policy.gate.coverage_floor = 80.0;

    // Diff-scoped T0 (1/100 = 1%) MUST NOT fail coverage_floor; T1 (90/100 = 90%) passes.
    let diff_t0_ledger = make_ledger(
        &policy,
        vec![
            receipt_measured(Tier::T0, 1, 100, 0),
            receipt_measured(Tier::T1, 90, 100, 0),
            receipt_skipped(Tier::T2, "tier_not_requested"),
        ],
    );
    let res = evaluate_v2(&GateEvalInput::new(
        &diff_t0_ledger,
        &policy,
        PolicyStage::Fast,
    ));
    assert_eq!(res.outcome, GateOutcome::Pass);

    // T1 below floor (70/100 < 80%) refuses with InsufficientCoverage.
    let low_t1_ledger = make_ledger(
        &policy,
        vec![
            receipt_measured(Tier::T0, 1, 100, 0),
            TierReceipt {
                tier: Tier::T1,
                state: MeasurementState::Degraded {
                    reason: "parse errors".to_owned(),
                },
                files_measured: 70,
                files_total: 100,
                skipped_files: vec!["src/bad.rs".to_owned()],
                duration_ms: 15,
                invocation_count: 0,
            },
        ],
    );
    let low_res = evaluate_v2(&GateEvalInput::new(
        &low_t1_ledger,
        &policy,
        PolicyStage::Fast,
    ));
    assert_eq!(low_res.exit_code(), 2);
    assert!(matches!(
        low_res.outcome,
        GateOutcome::Refused(GateRefusalV2::InsufficientCoverage {
            tier: Tier::T1,
            measured: 70,
            total: 100,
            ..
        })
    ));

    // files_total == 0 ALWAYS refuses with InsufficientCoverage even when coverage_floor == 0.0!
    let mut zero_floor_policy = policy;
    zero_floor_policy.gate.coverage_floor = 0.0;
    let empty_t1_ledger = make_ledger(
        &zero_floor_policy,
        vec![
            receipt_measured(Tier::T0, 0, 0, 0),
            receipt_measured(Tier::T1, 0, 0, 0),
        ],
    );
    let zero_res = evaluate_v2(&GateEvalInput::new(
        &empty_t1_ledger,
        &zero_floor_policy,
        PolicyStage::Fast,
    ));
    assert_eq!(zero_res.exit_code(), 2);
    assert!(matches!(
        zero_res.outcome,
        GateOutcome::Refused(GateRefusalV2::InsufficientCoverage {
            tier: Tier::T1,
            total: 0,
            ..
        })
    ));
}

#[test]
fn v2_degraded_t1_above_floor_routes_only_skipped_files_to_unverified_disappearances() {
    let policy = PolicyConfig::default_v2();

    // Baseline has two T1 syntactic hazard findings: one in src/huge.rs and one in src/ok.rs.
    let mut base_ledger = make_fast_ledger(&policy);
    base_ledger.findings.push(make_ledger_finding(FindingSpec {
        id: "F-t1-huge",
        detector_id: "custom_t1_hazard",
        lint: "custom_t1_hazard",
        path: "src/huge.rs",
        axis: Axis::Correctness,
        severity: Severity::Warn,
        grade: EvidenceGrade::SyntacticApprox,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
    }));
    base_ledger.findings.push(make_ledger_finding(FindingSpec {
        id: "F-t1-ok",
        detector_id: "custom_t1_hazard",
        lint: "custom_t1_hazard",
        path: "src/ok.rs",
        axis: Axis::Correctness,
        severity: Severity::Warn,
        grade: EvidenceGrade::SyntacticApprox,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
    }));
    let baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();

    // Current run: T1 is Degraded (9/10 = 90% >= 80%) skipping ONLY src/huge.rs.
    // Both findings are absent: src/ok.rs resolves; src/huge.rs routes to unverified_disappearances.
    let degraded_ledger = make_ledger(
        &policy,
        vec![
            receipt_measured(Tier::T0, 1, 10, 0),
            TierReceipt {
                tier: Tier::T1,
                state: MeasurementState::Degraded {
                    reason: "file exceeded 2 MiB".to_owned(),
                },
                files_measured: 9,
                files_total: 10,
                skipped_files: vec!["src/huge.rs".to_owned()],
                duration_ms: 12,
                invocation_count: 0,
            },
            receipt_skipped(Tier::T2, "tier_not_requested"),
        ],
    );

    let mut input = GateEvalInput::new(&degraded_ledger, &policy, PolicyStage::Fast);
    input.baseline = Some(&baseline);
    let res = evaluate_v2(&input);
    assert_eq!(res.outcome, GateOutcome::Pass);
    assert_eq!(res.audit.hazard.baseline_count, 2);
    assert_eq!(res.audit.hazard.resolved_count, 1);
    assert_eq!(res.audit.hazard.unverified_disappearances, 1);
    assert_eq!(res.audit.hazard.observed_count(), 0);
    assert_eq!(res.audit.hazard.current_count, 1);
    assert_eq!(res.audit.per_file_deltas.len(), 1);
    assert_eq!(res.audit.per_file_deltas[0].path, "src/ok.rs");
    assert_eq!(res.audit.per_file_deltas[0].hazard_resolved, 1);
}

// --- 5. Two-Plane AuditMetrics & Wip containment --------------------------

#[test]
fn v2_two_plane_diagnostic_shape_and_wip_never_offset_or_affect_gate() {
    let policy = PolicyConfig::default_v2();

    // Baseline has 10 diagnostic shape hotspots and 0 invariant hazards.
    let mut base_ledger = make_full_ledger(&policy);
    base_ledger.diagnostic_shape = DiagnosticShapeSummary {
        file_loc_hotspots: 4,
        fn_loc_hotspots: 4,
        nesting_hotspots: 2,
        proxy_shape_notes: vec!["large_enum_variant".to_owned()],
        ..DiagnosticShapeSummary::default()
    };
    let baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();

    // Current run eliminates ALL 10 diagnostic shape hotspots, adds a Wip Deny finding,
    // and adds 1 real Invariant(Hazard) finding.
    let mut current = make_full_ledger(&policy);
    current.findings.push(hazard_t2(
        "F-new-haz",
        "src/core.rs",
        Axis::Correctness,
        Severity::Warn,
    ));
    // Defense-in-depth: even if a DiagnosticShape finding were injected into findings, it is ignored.
    current.findings.push(make_ledger_finding(FindingSpec {
        id: "F-shape-leaked",
        detector_id: "t1::fn_loc_warn",
        lint: "fn_loc_warn",
        path: "src/core.rs",
        axis: Axis::Complexity,
        severity: Severity::Deny,
        grade: EvidenceGrade::SyntacticApprox,
        plane: DetectorPlane::DiagnosticShape,
    }));
    // Wip experimental Deny finding MUST have zero gate effect.
    current.experimental.push(make_ledger_finding(FindingSpec {
        id: "F-wip-deny",
        detector_id: "t1::semantic_sprawl",
        lint: "semantic_sprawl",
        path: "src/core.rs",
        axis: Axis::Complexity,
        severity: Severity::Deny,
        grade: EvidenceGrade::Statistical,
        plane: DetectorPlane::DiagnosticShape,
    }));

    let mut input = GateEvalInput::new(&current, &policy, PolicyStage::Full);
    input.baseline = Some(&baseline);
    input.run_dir = Some("/tmp/heur-two-plane-fail".to_owned());
    let res = evaluate_v2(&input);
    assert_eq!(res.outcome, GateOutcome::Fail);
    assert_eq!(res.exit_code(), 1);
    assert_eq!(res.audit.hazard.new_count, 1);
    assert_eq!(
        res.audit.new_denies, 0,
        "DiagnosticShape/Wip denies must not enter gate"
    );
    assert_eq!(res.culprit_finding_ids, vec!["F-new-haz".to_owned()]);
    assert_eq!(
        res.retained_run_dir.as_deref(),
        Some("/tmp/heur-two-plane-fail")
    );

    // Pure Wip + DiagnosticShape changes with zero invariant regressions PASS cleanly.
    let mut wip_only = make_full_ledger(&policy);
    wip_only.experimental.push(make_ledger_finding(FindingSpec {
        id: "F-wip-only",
        detector_id: "t1::semantic_vector",
        lint: "semantic_vector",
        path: "src/lib.rs",
        axis: Axis::Complexity,
        severity: Severity::Deny,
        grade: EvidenceGrade::Statistical,
        plane: DetectorPlane::DiagnosticShape,
    }));
    let mut wip_input = GateEvalInput::new(&wip_only, &policy, PolicyStage::Full);
    wip_input.baseline = Some(&baseline);
    let wip_res = evaluate_v2(&wip_input);
    assert_eq!(wip_res.outcome, GateOutcome::Pass);
    assert_eq!(wip_res.audit.hazard.new_count, 0);
    assert_eq!(wip_res.audit.new_denies, 0);
}

// --- 6. Baseline-anchored SuppressionSummary partition --------------------

#[test]
fn v2_suppression_partition_and_modes_and_expired_approvals() {
    let mut policy = PolicyConfig::default_v2();
    policy
        .clippy_ingest
        .lints
        .push("clippy::indexing_slicing".to_owned());
    policy
        .exclusions
        .dev_only_features
        .push("test-helpers".to_owned());
    policy
        .exclusions
        .justification_comment_markers
        .push("// custom-ok:".to_owned());

    // Explicit hazard vs non-hazard partition checks.
    for hazard_lint in [
        "heur::panic_in_drop",
        "heur::custom_rule",
        "clippy::unwrap_used",
        "clippy::await_holding_lock",
        "clippy::fallible_impl_from",
        "clippy::undocumented_unsafe_blocks",
        "clippy::missing_safety_doc",
        "clippy::panic_in_result_fn",
        "clippy::indexing_slicing",
        "clippy::too_many_arguments",
        "warnings",
        "clippy::all",
        "// discarded-error-ok:",
        "// custom-ok: reason",
        "test-helpers",
    ] {
        assert!(
            is_hazard_suppression_lint(hazard_lint, &policy),
            "expected `{hazard_lint}` to classify as hazard suppression"
        );
        assert_eq!(
            classify_suppression_bucket(ApprovedSuppressionKind::Allow, hazard_lint, &policy),
            SuppressionBucket::Hazard
        );
    }

    assert_eq!(
        classify_suppression_bucket(
            ApprovedSuppressionKind::DevOnlyFeature,
            "any_dev_feat",
            &policy
        ),
        SuppressionBucket::Hazard
    );
    assert_eq!(
        classify_suppression_bucket(
            ApprovedSuppressionKind::JustificationComment,
            "any_comment",
            &policy
        ),
        SuppressionBucket::Hazard
    );

    for benign_lint in [
        "clippy::too_many_lines",
        "clippy::struct_excessive_bools",
        "clippy::fn_params_excessive_bools",
        "clippy::large_enum_variant",
        "dead_code",
        "unused_variables",
    ] {
        assert!(
            !is_hazard_suppression_lint(benign_lint, &policy),
            "expected `{benign_lint}` to classify as non_hazard suppression"
        );
        assert_eq!(
            classify_suppression_bucket(ApprovedSuppressionKind::Allow, benign_lint, &policy),
            SuppressionBucket::NonHazard
        );
    }

    // Matching baseline-approved vs expired vs new hazard/non-hazard suppressions.
    let sites = vec![
        site("src/lib.rs", SuppressionKind::Allow, "clippy::unwrap_used"), // approved (unexpired)
        site(
            "src/lib.rs",
            SuppressionKind::Expect,
            "clippy::await_holding_lock",
        ), // expired approval!
        site(
            "src/lib.rs",
            SuppressionKind::Allow,
            "clippy::too_many_arguments",
        ), // unbaselined hazard
        site(
            "src/lib.rs",
            SuppressionKind::Allow,
            "clippy::too_many_lines",
        ), // unbaselined non_hazard
    ];
    let extra = vec![
        NonAttrSuppressionSite {
            path: "src/dev.rs".to_owned(),
            line: 4,
            kind: ApprovedSuppressionKind::DevOnlyFeature,
            lint_or_feature: "test-helpers".to_owned(),
        },
        NonAttrSuppressionSite {
            path: "src/io.rs".to_owned(),
            line: 9,
            kind: ApprovedSuppressionKind::JustificationComment,
            lint_or_feature: "// discarded-error-ok:".to_owned(),
        },
    ];
    let approved = vec![
        ApprovedSuppression {
            path: "src/lib.rs".to_owned(),
            kind: ApprovedSuppressionKind::Allow,
            lint_or_feature: "clippy::unwrap_used".to_owned(),
            count: 1,
            rationale: Some("checked".to_owned()),
            allowed_until: Some("2027-01-01".to_owned()),
        },
        ApprovedSuppression {
            path: "src/lib.rs".to_owned(),
            kind: ApprovedSuppressionKind::Expect,
            lint_or_feature: "clippy::await_holding_lock".to_owned(),
            count: 1,
            rationale: Some("temp".to_owned()),
            allowed_until: Some("2026-12-01".to_owned()), // expired on 2026-12-09
        },
    ];

    let detailed =
        compute_suppression_summary_detailed(&sites, &extra, &approved, &policy, "2026-12-09");
    assert_eq!(detailed.summary.baseline_approved, 1);
    // Expired await_holding_lock is counted ONCE in expired_approval_ids (not double-counted as new).
    // New unbaselined hazards: too_many_arguments + DevOnlyFeature + JustificationComment = 3
    assert_eq!(detailed.summary.hazard_unbaselined_new, 3);
    assert_eq!(detailed.summary.non_hazard_unbaselined_new, 1);
    assert_eq!(
        detailed.expired_approval_ids,
        vec!["suppression:src/lib.rs:clippy::await_holding_lock".to_owned()]
    );

    // Gate mode matrix: Off vs HazardOnly vs All.
    let mut ledger = make_fast_ledger(&policy);
    ledger
        .suppressions
        .push(site("src/lib.rs", SuppressionKind::Allow, "dead_code"));

    // HazardOnly passes on benign `dead_code` allow.
    let res_haz_only = evaluate_v2(&GateEvalInput::new(&ledger, &policy, PolicyStage::Fast));
    assert_eq!(res_haz_only.outcome, GateOutcome::Pass);
    assert_eq!(
        res_haz_only.audit.suppressions.non_hazard_unbaselined_new,
        1
    );

    // All fails on benign `dead_code` allow.
    let mut all_policy = policy.clone();
    all_policy.gate.suppression_gate = SuppressionGateMode::All;
    let res_all = evaluate_v2(&GateEvalInput::new(&ledger, &all_policy, PolicyStage::Fast));
    assert_eq!(res_all.outcome, GateOutcome::Fail);
    assert!(res_all
        .failures
        .contains(&GateFailureReason::NewNonHazardSuppressions { count: 1 }));

    // Add a hazard suppression: HazardOnly fails, Off passes.
    ledger
        .suppressions
        .push(site("src/lib.rs", SuppressionKind::Allow, "warnings"));
    let res_haz_fail = evaluate_v2(&GateEvalInput::new(&ledger, &policy, PolicyStage::Fast));
    assert_eq!(res_haz_fail.outcome, GateOutcome::Fail);
    assert!(res_haz_fail
        .failures
        .contains(&GateFailureReason::NewHazardSuppressions { count: 1 }));

    let mut off_policy = policy;
    off_policy.gate.suppression_gate = SuppressionGateMode::Off;
    let res_off = evaluate_v2(&GateEvalInput::new(&ledger, &off_policy, PolicyStage::Fast));
    assert_eq!(res_off.outcome, GateOutcome::Pass);
}

// --- 7. `--require-improvement` enforcement -------------------------------

#[test]
fn v2_require_improvement_passes_on_genuine_verified_hazard_reduction() {
    let policy = PolicyConfig::default_v2();
    let mut base_ledger = make_full_ledger(&policy);
    base_ledger.comparability.feature_flags = vec!["default".to_owned(), "tls".to_owned()];
    base_ledger.findings.push(hazard_t2(
        "F-h1",
        "src/a.rs",
        Axis::Correctness,
        Severity::Warn,
    ));
    base_ledger
        .findings
        .push(hazard_t2("F-h2", "src/b.rs", Axis::Wcet, Severity::Warn));
    let baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();

    // Resolve F-h2, keep F-h1, superset feature_flags, same coverage ratio.
    let mut current = make_full_ledger(&policy);
    current.comparability.feature_flags =
        vec!["default".to_owned(), "tls".to_owned(), "metrics".to_owned()];
    current.findings.push(hazard_t2(
        "F-h1",
        "src/a.rs",
        Axis::Correctness,
        Severity::Warn,
    ));

    let mut input = GateEvalInput::new(&current, &policy, PolicyStage::Full);
    input.baseline = Some(&baseline);
    input.require_improvement = true;
    input.run_dir = Some("/tmp/heur-improve-pass".to_owned());
    let res = evaluate_v2(&input);
    assert_eq!(res.outcome, GateOutcome::Pass);
    assert_eq!(res.exit_code(), 0);
    assert_eq!(res.retained_run_dir, None);
    assert_eq!(res.audit.hazard.baseline_count, 2);
    assert_eq!(res.audit.hazard.current_count, 1);
    assert_eq!(res.audit.hazard.resolved_count, 1);
    assert_eq!(res.audit.hazard.new_count, 0);
}

#[test]
fn v2_require_improvement_refuses_without_baseline() {
    let policy = PolicyConfig::default_v2();
    let ledger = make_fast_ledger(&policy);
    let mut input = GateEvalInput::new(&ledger, &policy, PolicyStage::Fast);
    input.require_improvement = true;
    let res = evaluate_v2(&input);
    assert_eq!(res.exit_code(), 2);
    assert!(matches!(
        res.outcome,
        GateOutcome::Refused(GateRefusalV2::BaselineIncompatible { .. })
    ));
}

#[test]
fn v2_require_improvement_conserves_safety_independently_of_wcet_fixes() {
    // Even if fail_on_new_hazards is disabled in policy so net hazard reduction could pass,
    // --require-improvement MUST fail if Safety regresses while Wcet resolves more findings!
    let mut policy = PolicyConfig::default_v2();
    policy.gate.fail_on_new_hazards = false;

    let mut base_ledger = make_full_ledger(&policy);
    base_ledger
        .findings
        .push(hazard_t2("F-w1", "src/a.rs", Axis::Wcet, Severity::Warn));
    base_ledger
        .findings
        .push(hazard_t2("F-w2", "src/a.rs", Axis::Wcet, Severity::Warn));
    let baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();

    // Resolve BOTH Wcet hazards (resolved = 2) but introduce 1 Safety hazard (new = 1).
    // Net hazards dropped from 2 -> 1, yet safety.new_count == 1 -> MUST FAIL!
    let mut current = make_full_ledger(&policy);
    current
        .findings
        .push(hazard_t2("F-s1", "src/a.rs", Axis::Safety, Severity::Warn));

    let mut input = GateEvalInput::new(&current, &policy, PolicyStage::Full);
    input.baseline = Some(&baseline);
    input.require_improvement = true;
    let res = evaluate_v2(&input);
    assert_eq!(res.outcome, GateOutcome::Fail);
    assert_eq!(res.audit.hazard.baseline_count, 2);
    assert_eq!(res.audit.hazard.current_count, 1);
    assert_eq!(res.audit.safety.new_count, 1);
    assert!(res.failures.iter().any(|f| matches!(
        f,
        GateFailureReason::RequireImprovementNotMet { reason } if reason.contains("safety")
    )));
}

#[test]
fn v2_require_improvement_gives_zero_credit_to_unverified_disappearances() {
    let policy = PolicyConfig::default_v2();

    // Baseline has 1 ClippyIngest T1 finding + 1 CompilerProven T2 finding.
    let mut base_ledger = make_full_ledger(&policy);
    attach_clippy_artifact(&mut base_ledger);
    base_ledger.findings.push(hazard_clippy(
        "F-clippy-1",
        "src/a.rs",
        Axis::Correctness,
        Severity::Warn,
    ));
    base_ledger
        .findings
        .push(hazard_t2("F-hir-1", "src/b.rs", Axis::Wcet, Severity::Warn));
    let baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();

    // Fast run (T2 skipped!) fixes ZERO findings: Clippy finding still present, T2 finding unverified.
    // observed = 1, unverified = 1 -> effective current_count = 2 == baseline_count = 2 -> FAILS!
    let mut fast_unchanged = make_fast_ledger(&policy);
    attach_clippy_artifact(&mut fast_unchanged);
    fast_unchanged.findings.push(hazard_clippy(
        "F-clippy-1",
        "src/a.rs",
        Axis::Correctness,
        Severity::Warn,
    ));
    let mut fail_input = GateEvalInput::new(&fast_unchanged, &policy, PolicyStage::Fast);
    fail_input.baseline = Some(&baseline);
    fail_input.require_improvement = true;
    let fail_res = evaluate_v2(&fail_input);
    assert_eq!(fail_res.outcome, GateOutcome::Fail);
    assert_eq!(fail_res.audit.hazard.baseline_count, 2);
    assert_eq!(fail_res.audit.hazard.observed_count(), 1);
    assert_eq!(fail_res.audit.hazard.unverified_disappearances, 1);
    assert_eq!(fail_res.audit.hazard.current_count, 2);
    assert_eq!(fail_res.audit.hazard.resolved_count, 0);

    // Fast run genuinely fixes the Clippy finding (T2 still unverified):
    // observed = 0, resolved = 1, unverified = 1 -> effective current_count = 1 < 2 -> PASSES!
    let mut fast_fixed = make_fast_ledger(&policy);
    attach_clippy_artifact(&mut fast_fixed);
    let mut pass_input = GateEvalInput::new(&fast_fixed, &policy, PolicyStage::Fast);
    pass_input.baseline = Some(&baseline);
    pass_input.require_improvement = true;
    let pass_res = evaluate_v2(&pass_input);
    assert_eq!(pass_res.outcome, GateOutcome::Pass);
    assert_eq!(pass_res.audit.hazard.baseline_count, 2);
    assert_eq!(pass_res.audit.hazard.observed_count(), 0);
    assert_eq!(pass_res.audit.hazard.unverified_disappearances, 1);
    assert_eq!(pass_res.audit.hazard.current_count, 1);
    assert_eq!(pass_res.audit.hazard.resolved_count, 1);
}

#[test]
fn v2_require_improvement_rejects_diagnostic_shape_only_reductions() {
    let policy = PolicyConfig::default_v2();
    let mut base_ledger = make_fast_ledger(&policy);
    base_ledger.diagnostic_shape.fn_loc_hotspots = 8;
    base_ledger.diagnostic_shape.nesting_hotspots = 5;
    let baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();

    // Current run reduces all DiagnosticShape hotspots to 0, but resolves 0 hazards.
    let current = make_fast_ledger(&policy);
    let mut input = GateEvalInput::new(&current, &policy, PolicyStage::Fast);
    input.baseline = Some(&baseline);
    input.require_improvement = true;
    let res = evaluate_v2(&input);
    assert_eq!(res.outcome, GateOutcome::Fail);
    assert!(res
        .failures
        .iter()
        .any(|f| matches!(f, GateFailureReason::RequireImprovementNotMet { .. })));
}

#[test]
fn v2_require_improvement_rejects_coverage_ratio_and_feature_flag_and_suppression_regressions() {
    let policy = PolicyConfig::default_v2();

    // Baseline: T1 10/10 (100%), feature_flags = ["default", "tls"], 1 Clippy hazard.
    let mut base_ledger = make_fast_ledger(&policy);
    attach_clippy_artifact(&mut base_ledger);
    base_ledger.comparability.feature_flags = vec!["default".to_owned(), "tls".to_owned()];
    base_ledger.findings.push(hazard_clippy(
        "F-c1",
        "src/lib.rs",
        Axis::Correctness,
        Severity::Warn,
    ));
    let baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();

    // 1. Coverage ratio drops from 10/10 (100%) to 9/10 (90% — still above 80% floor!) -> FAILS!
    let mut cov_regressed = make_ledger(
        &policy,
        vec![
            receipt_measured(Tier::T0, 1, 10, 0),
            TierReceipt {
                tier: Tier::T1,
                state: MeasurementState::Degraded {
                    reason: "skipped 1 file".to_owned(),
                },
                files_measured: 9,
                files_total: 10,
                skipped_files: vec!["src/other.rs".to_owned()],
                duration_ms: 10,
                invocation_count: 0,
            },
            receipt_skipped(Tier::T2, "tier_not_requested"),
        ],
    );
    attach_clippy_artifact(&mut cov_regressed);
    cov_regressed.comparability.feature_flags = vec!["default".to_owned(), "tls".to_owned()];
    let mut cov_input = GateEvalInput::new(&cov_regressed, &policy, PolicyStage::Fast);
    cov_input.baseline = Some(&baseline);
    cov_input.require_improvement = true;
    let cov_res = evaluate_v2(&cov_input);
    assert_eq!(cov_res.outcome, GateOutcome::Fail);
    assert!(cov_res.failures.iter().any(|f| matches!(
        f,
        GateFailureReason::RequireImprovementNotMet { reason } if reason.contains("coverage ratio regressed")
    )));

    // 2. Feature flag dropped ("tls" missing) -> FAILS!
    let mut feat_regressed = make_fast_ledger(&policy);
    attach_clippy_artifact(&mut feat_regressed);
    feat_regressed.comparability.feature_flags = vec!["default".to_owned()];
    let mut feat_input = GateEvalInput::new(&feat_regressed, &policy, PolicyStage::Fast);
    feat_input.baseline = Some(&baseline);
    feat_input.require_improvement = true;
    let feat_res = evaluate_v2(&feat_input);
    assert_eq!(feat_res.outcome, GateOutcome::Fail);
    assert!(feat_res.failures.iter().any(|f| matches!(
        f,
        GateFailureReason::RequireImprovementNotMet { reason } if reason.contains("feature_flags") && reason.contains("tls")
    )));

    // 3. New hazard suppression introduced under HazardOnly -> FAILS!
    let mut supp_regressed = make_fast_ledger(&policy);
    attach_clippy_artifact(&mut supp_regressed);
    supp_regressed.comparability.feature_flags = vec!["default".to_owned(), "tls".to_owned()];
    supp_regressed.suppressions.push(site(
        "src/lib.rs",
        SuppressionKind::Allow,
        "clippy::unwrap_used",
    ));
    let mut supp_input = GateEvalInput::new(&supp_regressed, &policy, PolicyStage::Fast);
    supp_input.baseline = Some(&baseline);
    supp_input.require_improvement = true;
    let supp_res = evaluate_v2(&supp_input);
    assert_eq!(supp_res.outcome, GateOutcome::Fail);
    assert!(supp_res
        .failures
        .contains(&GateFailureReason::NewHazardSuppressions { count: 1 }));

    // 4. New non-hazard suppression introduced under All -> FAILS!
    let mut all_policy = policy;
    all_policy.gate.suppression_gate = SuppressionGateMode::All;
    let mut non_haz_supp = make_fast_ledger(&all_policy);
    attach_clippy_artifact(&mut non_haz_supp);
    non_haz_supp.comparability.feature_flags = vec!["default".to_owned(), "tls".to_owned()];
    non_haz_supp
        .suppressions
        .push(site("src/lib.rs", SuppressionKind::Allow, "dead_code"));
    let mut all_input = GateEvalInput::new(&non_haz_supp, &all_policy, PolicyStage::Fast);
    all_input.baseline = Some(&baseline);
    all_input.require_improvement = true;
    let all_res = evaluate_v2(&all_input);
    assert_eq!(all_res.outcome, GateOutcome::Fail);
    assert!(all_res
        .failures
        .contains(&GateFailureReason::NewNonHazardSuppressions { count: 1 }));
}

// --- 8. Anti-gaming, expired exemptions, culprit ordering & run_dir -------

#[test]
fn v2_culprit_ordering_expired_exemptions_and_anti_gaming_failures() {
    let policy = PolicyConfig::default_v2();
    let mut base_ledger = make_full_ledger(&policy);
    base_ledger.findings.push(hazard_t2(
        "F-expired-1",
        "src/old.rs",
        Axis::Correctness,
        Severity::Warn,
    ));
    let mut baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();
    baseline.entries[0].allowed_until = Some("2026-12-01".to_owned());

    let mut current = make_full_ledger(&policy);
    current.findings.push(hazard_t2(
        "F-expired-1",
        "src/old.rs",
        Axis::Correctness,
        Severity::Warn,
    ));
    current.findings.push(anti_gaming_t0("F-ag-1", "src/ag.rs"));
    current.findings.push(hazard_t2(
        "F-deny-1",
        "src/sec.rs",
        Axis::Safety,
        Severity::Deny,
    ));

    let mut input = GateEvalInput::new(&current, &policy, PolicyStage::Full);
    input.baseline = Some(&baseline);
    input.today = "2026-12-09".to_owned();
    input.run_dir = Some("/tmp/heur-fail-dir".to_owned());
    let res = evaluate_v2(&input);
    assert_eq!(res.outcome, GateOutcome::Fail);
    assert_eq!(res.exit_code(), 1);
    assert_eq!(res.retained_run_dir.as_deref(), Some("/tmp/heur-fail-dir"));
    assert_eq!(res.audit.new_denies, 1);
    assert_eq!(res.audit.expired_exemptions, 1);
    assert_eq!(res.audit.anti_gaming.new_count, 1);
    assert_eq!(
        res.culprit_finding_ids,
        vec![
            "F-deny-1".to_owned(),
            "F-ag-1".to_owned(),
            "F-expired-1".to_owned(),
        ]
    );

    // Direct compute_audit_v2 check matches evaluate_v2 audit.
    let direct = compute_audit_v2(&current, Some(&baseline), &policy, "2026-12-09", &[]);
    assert_eq!(direct.new_denies, res.audit.new_denies);
    assert_eq!(direct.expired_exemptions, res.audit.expired_exemptions);
    assert_eq!(direct.safety, res.audit.safety);
    assert_eq!(direct.hazard, res.audit.hazard);
    assert_eq!(direct.anti_gaming, res.audit.anti_gaming);
    assert_eq!(direct.per_file_deltas, res.audit.per_file_deltas);
}

#[test]
fn v2_corrupted_baseline_policy_snapshot_refuses_and_explain_round_trips_json() {
    let policy = PolicyConfig::default_v2();
    let ledger = make_fast_ledger(&policy);
    let mut bad_baseline = BaselineV2::capture(&ledger, None, false).unwrap();
    bad_baseline.comparability.policy_snapshot = serde_json::json!({});

    let mut input = GateEvalInput::new(&ledger, &policy, PolicyStage::Fast);
    input.baseline = Some(&bad_baseline);
    input.run_dir = Some("/tmp/heur-bad-base".to_owned());
    let refused = evaluate_v2(&input);
    assert_eq!(refused.exit_code(), 2);
    assert!(matches!(
        refused.outcome,
        GateOutcome::Refused(GateRefusalV2::BaselineIncompatible { .. })
    ));

    // Serde round-trip of GateExplain on Refused, Pass, and Fail.
    let json = serde_json::to_string(&refused).unwrap();
    let decoded: super::v2::GateExplain = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.outcome, refused.outcome);
    assert_eq!(decoded.retained_run_dir, refused.retained_run_dir);

    let pass = evaluate_v2(&GateEvalInput::new(&ledger, &policy, PolicyStage::Fast));
    let pass_decoded: super::v2::GateExplain =
        serde_json::from_str(&serde_json::to_string(&pass).unwrap()).unwrap();
    assert_eq!(pass_decoded.outcome, GateOutcome::Pass);
    assert_eq!(pass_decoded.retained_run_dir, None);
}

#[test]
fn v2_require_improvement_enforces_t2_coverage_ratio_and_zero_anti_gaming_and_denies() {
    let mut policy = PolicyConfig::default_v2();
    policy.gate.fail_on_new_denies = false;
    policy.gate.fail_on_new_anti_gaming = false;
    policy.gate.fail_on_new_hazards = false;

    let mut base_ledger = make_full_ledger(&policy);
    base_ledger
        .findings
        .push(hazard_t2("F-h1", "src/a.rs", Axis::Wcet, Severity::Warn));
    base_ledger
        .findings
        .push(hazard_t2("F-h2", "src/b.rs", Axis::Wcet, Severity::Warn));
    let baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();

    // Resolve both Wcet findings, but regress T2 coverage ratio (9/10 < 10/10)
    // and introduce a new anti-gaming finding and a new Deny finding.
    let mut current = make_ledger(
        &policy,
        vec![
            receipt_measured(Tier::T0, 1, 10, 0),
            receipt_measured(Tier::T1, 10, 10, 0),
            receipt_measured(Tier::T2, 9, 10, 2),
        ],
    );
    current
        .findings
        .push(anti_gaming_t0("F-ag-new", "src/a.rs"));
    current.findings.push(hazard_t2(
        "F-deny-wcet",
        "src/c.rs",
        Axis::Wcet,
        Severity::Deny,
    ));

    let mut input = GateEvalInput::new(&current, &policy, PolicyStage::Full);
    input.baseline = Some(&baseline);
    input.require_improvement = true;
    let res = evaluate_v2(&input);
    assert_eq!(res.outcome, GateOutcome::Fail);
    assert!(res.failures.iter().any(|f| matches!(
        f,
        GateFailureReason::RequireImprovementNotMet { reason } if reason.contains("t2") && reason.contains("coverage ratio regressed")
    )));
    assert!(res.failures.iter().any(|f| matches!(
        f,
        GateFailureReason::RequireImprovementNotMet { reason } if reason.contains("anti-gaming")
    )));
    assert!(res.failures.iter().any(|f| matches!(
        f,
        GateFailureReason::RequireImprovementNotMet { reason } if reason.contains("deny-level")
    )));
}

#[test]
fn v2_suppression_approval_count_is_anchored_and_expired_not_double_counted() {
    let policy = PolicyConfig::default_v2();

    // Approve count=1 for clippy::unwrap_used in src/lib.rs.
    let approved = vec![
        ApprovedSuppression {
            path: "src/lib.rs".to_owned(),
            kind: ApprovedSuppressionKind::Allow,
            lint_or_feature: "clippy::unwrap_used".to_owned(),
            count: 1,
            rationale: Some("single approved site".to_owned()),
            allowed_until: None,
        },
        ApprovedSuppression {
            path: "src/expired.rs".to_owned(),
            kind: ApprovedSuppressionKind::Allow,
            lint_or_feature: "clippy::unwrap_used".to_owned(),
            count: 1,
            rationale: Some("temp".to_owned()),
            allowed_until: Some("2026-01-01".to_owned()),
        },
    ];

    // 1 site in src/lib.rs -> approved (0 new).
    let one_site = vec![site(
        "src/lib.rs",
        SuppressionKind::Allow,
        "clippy::unwrap_used",
    )];
    let res1 =
        compute_suppression_summary_detailed(&one_site, &[], &approved, &policy, "2026-12-09");
    assert_eq!(res1.summary.baseline_approved, 1);
    assert_eq!(res1.summary.hazard_unbaselined_new, 0);

    // 2 sites in src/lib.rs -> 1 approved, 1 new unbaselined hazard!
    let two_sites = vec![
        site("src/lib.rs", SuppressionKind::Allow, "clippy::unwrap_used"),
        site("src/lib.rs", SuppressionKind::Allow, "clippy::unwrap_used"),
    ];
    let res2 =
        compute_suppression_summary_detailed(&two_sites, &[], &approved, &policy, "2026-12-09");
    assert_eq!(res2.summary.baseline_approved, 1);
    assert_eq!(res2.summary.hazard_unbaselined_new, 1);

    // 2 sites in src/expired.rs (expired approval had count=1):
    // 1st site consumes expired budget -> expired_approval_ids (NOT counted as new);
    // 2nd site exceeds expired budget -> counted as hazard_unbaselined_new = 1!
    let expired_plus_extra = vec![
        site(
            "src/expired.rs",
            SuppressionKind::Allow,
            "clippy::unwrap_used",
        ),
        site(
            "src/expired.rs",
            SuppressionKind::Allow,
            "clippy::unwrap_used",
        ),
    ];
    let res_exp = compute_suppression_summary_detailed(
        &expired_plus_extra,
        &[],
        &approved,
        &policy,
        "2026-12-09",
    );
    assert_eq!(res_exp.expired_approval_ids.len(), 1);
    assert_eq!(res_exp.summary.hazard_unbaselined_new, 1);
}

#[test]
fn v2_clippy_group_allows_are_classified_as_hazard_suppressions() {
    let policy = PolicyConfig::default_v2();
    for group in [
        "warnings",
        "clippy::all",
        "clippy::correctness",
        "clippy::suspicious",
        "clippy::restriction",
        "clippy::nursery",
        "clippy::pedantic",
        "clippy::style",
    ] {
        assert_eq!(
            classify_suppression_bucket(ApprovedSuppressionKind::Allow, group, &policy),
            SuppressionBucket::Hazard,
            "Clippy group `{group}` must be classified as Hazard"
        );
    }
}

#[test]
fn v2_require_improvement_rejects_no_default_features_and_missing_baseline_tier_receipt() {
    let policy = PolicyConfig::default_v2();
    let mut base_ledger = make_fast_ledger(&policy);
    attach_clippy_artifact(&mut base_ledger);
    base_ledger.findings.push(hazard_clippy(
        "F-c-1",
        "src/lib.rs",
        Axis::Correctness,
        Severity::Warn,
    ));
    let baseline = BaselineV2::capture(&base_ledger, None, false).unwrap();

    // Adding `--no-default-features` when baseline used default features fails --require-improvement.
    let mut no_def_ledger = make_fast_ledger(&policy);
    attach_clippy_artifact(&mut no_def_ledger);
    no_def_ledger.comparability.feature_flags = vec!["--no-default-features".to_owned()];
    let mut input = GateEvalInput::new(&no_def_ledger, &policy, PolicyStage::Fast);
    input.baseline = Some(&baseline);
    input.require_improvement = true;
    let res = evaluate_v2(&input);
    assert_eq!(res.outcome, GateOutcome::Fail);
    assert!(
        res.failures.iter().any(|f| matches!(
            f,
            GateFailureReason::RequireImprovementNotMet { reason } if reason.contains("no-default-features")
        )),
        "expected feature regression failure, got: {:?}",
        res.failures
    );

    // Missing baseline tier receipt for required T1 fails --require-improvement (A-M12).
    let mut incomplete_baseline = baseline.clone();
    incomplete_baseline
        .tier_receipts
        .retain(|r| r.tier != Tier::T1);
    let mut clean_ledger = make_fast_ledger(&policy);
    attach_clippy_artifact(&mut clean_ledger);
    let mut input2 = GateEvalInput::new(&clean_ledger, &policy, PolicyStage::Fast);
    input2.baseline = Some(&incomplete_baseline);
    input2.require_improvement = true;
    let res2 = evaluate_v2(&input2);
    assert_eq!(res2.outcome, GateOutcome::Fail);
    assert!(
        res2.failures.iter().any(|f| matches!(
            f,
            GateFailureReason::RequireImprovementNotMet { reason } if reason.contains("missing a valid coverage receipt")
        )),
        "expected missing baseline receipt failure, got: {:?}",
        res2.failures
    );
}
