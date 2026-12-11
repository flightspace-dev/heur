//! Unit tests for Layer B stateless consumer lenses (`[[HE1109]]` Phase 4 Item 20).

use super::agent::{
    build_agent_json_envelope, render_agent_json, AGENT_CULPRIT_IDS_MAX_BYTES,
    AGENT_SUMMARY_MAX_BYTES, AGENT_TOUCHED_DETAIL_MAX_BYTES,
};
use super::fix_plan::render_fix_plan;
use super::human::{
    rank_diagnostic_hotspots, render_human, HumanLensOptions, ACTIVE_LANE_PCT_THRESHOLD,
    DEFAULT_HUMAN_MAX_LINES,
};
use super::sarif::{render_sarif, SARIF_SCHEMA_URI};
use super::{plain_english_metric_label, render_ledger_json, LensFormat};
use crate::catalog::{DetectorPlane, EvidenceGrade, InvariantKind, Tier};
use crate::config::PolicyStage;
use crate::gate::{
    AuditMetrics, AxisLedger, FileAxisDelta, GateExplain, GateFailureReason, GateOutcome,
    GateRefusal, SuppressionSummary,
};
use crate::ledger::{
    ComparabilityTuple, DiagnosticShapeItem, DiagnosticShapeSummary, ExternalArtifactProvenance,
    LedgerFinding, MeasurementState, ObservationLedger, TierReceipt, LEDGER_SCHEMA_VERSION,
};
use crate::wire::finding::{
    Axis, BaselineStatus, Excess, Finding, FindingScope, LintName, LocalContext, Remediation,
    Severity, SpanRange,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

struct FindingSpec<'a> {
    id: &'a str,
    detector_id: &'a str,
    lint: &'a str,
    severity: Severity,
    axis: Axis,
    plane: DetectorPlane,
    path: &'a str,
    line: u32,
    message: &'a str,
    evidence: Option<Value>,
}

fn make_finding(spec: FindingSpec<'_>) -> LedgerFinding {
    let finding = Finding {
        scope: FindingScope::Prod,
        schema_version: crate::wire::SCHEMA_VERSION,
        id: spec.id.to_owned(),
        reconciliation_keys: Vec::new(),
        crate_name: Some("demo".to_owned()),
        target_kind: Some("lib".to_owned()),
        lint: LintName::new(spec.lint),
        severity: spec.severity,
        axis: spec.axis,
        path: spec.path.to_owned(),
        line: spec.line,
        col: 4,
        span: SpanRange {
            start: (spec.line, 4),
            end: (spec.line, 24),
        },
        snippet: None,
        message: spec.message.to_owned(),
        enclosing_owner: None,
        local_context: LocalContext::default(),
        remediation: Some(Remediation {
            suggestion: format!("fix {} at {}:{}", spec.lint, spec.path, spec.line),
            replacement: None,
        }),
        baseline_status: BaselineStatus::New,
        first_seen: None,
        batch_key: None,
        excess: None,
        confidence: Some(0.95),
        false_positive_shape: None,
        risk_category: None,
        evidence: None,
    };

    LedgerFinding::new(
        finding,
        spec.detector_id,
        EvidenceGrade::CompilerProven,
        1,
        spec.plane,
        spec.evidence,
        None,
    )
}

fn base_ledger() -> ObservationLedger {
    let mut comparability = ComparabilityTuple::current(json!({"schema_version": 2}));
    comparability.repo_head_sha = Some("abcdef0123456789fedcba".to_owned());
    comparability.rustc_version_verbose =
        Some("rustc 1.85.0-nightly (deadbeef)\nhost: macos".to_owned());
    comparability
        .external_artifacts
        .push(ExternalArtifactProvenance {
            tool: "clippy".to_owned(),
            source_path: "target/clippy.json".to_owned(),
            mtime_unix_secs: 1_700_000_000,
            repo_head_sha: Some("abcdef012345".to_owned()),
            verified: true,
            lints_enabled: vec!["clippy::unwrap_used".to_owned()],
            compiled_roots: vec![String::new()],
            workspace_roots: Vec::new(),
        });

    ObservationLedger {
        schema_version: LEDGER_SCHEMA_VERSION,
        run_id: "run-test-001".to_owned(),
        generated_at: "2026-12-09T17:00:00Z".to_owned(),
        comparability,
        tier_receipts: vec![
            TierReceipt {
                tier: Tier::T0,
                state: MeasurementState::Measured,
                files_measured: 4,
                files_total: 4,
                skipped_files: Vec::new(),
                duration_ms: 12,
                invocation_count: 0,
            },
            TierReceipt {
                tier: Tier::T1,
                state: MeasurementState::Measured,
                files_measured: 50,
                files_total: 50,
                skipped_files: Vec::new(),
                duration_ms: 140,
                invocation_count: 0,
            },
            TierReceipt {
                tier: Tier::T2,
                state: MeasurementState::Skipped {
                    reason: "fast stage".to_owned(),
                },
                files_measured: 0,
                files_total: 50,
                skipped_files: Vec::new(),
                duration_ms: 0,
                invocation_count: 0,
            },
        ],
        findings: Vec::new(),
        experimental: Vec::new(),
        suppressions: Vec::new(),
        diagnostic_shape: DiagnosticShapeSummary::default(),
        per_file_sloc: BTreeMap::new(),
        touched_files: Vec::new(),
        since_ref: Some("HEAD~1".to_owned()),
        metrics_snapshot: Value::Null,
    }
}

fn make_gate(outcome: GateOutcome, ledger: &ObservationLedger) -> GateExplain {
    let retained_run_dir = if outcome.is_pass() {
        None
    } else {
        Some("/tmp/heur-runs/run-test-001".to_owned())
    };
    GateExplain {
        outcome,
        stage: PolicyStage::Fast,
        required_tiers: vec![Tier::T0, Tier::T1],
        tier_receipts: ledger.tier_receipts.clone(),
        policy_diff: None,
        audit: AuditMetrics {
            safety: AxisLedger {
                baseline_count: 2,
                current_count: 3,
                new_count: 1,
                resolved_count: 0,
                unverified_disappearances: 0,
            },
            hazard: AxisLedger {
                baseline_count: 5,
                current_count: 7,
                new_count: 2,
                resolved_count: 0,
                unverified_disappearances: 0,
            },
            anti_gaming: AxisLedger {
                baseline_count: 0,
                current_count: 1,
                new_count: 1,
                resolved_count: 0,
                unverified_disappearances: 0,
            },
            suppressions: SuppressionSummary {
                hazard_unbaselined_new: 1,
                non_hazard_unbaselined_new: 2,
                baseline_approved: 3,
            },
            diagnostic_shape: ledger.diagnostic_shape.clone(),
            per_file_deltas: vec![FileAxisDelta {
                path: "src/engine.rs".to_owned(),
                safety_new: 1,
                safety_resolved: 0,
                hazard_new: 2,
                hazard_resolved: 0,
                anti_gaming_new: 1,
                anti_gaming_resolved: 0,
            }],
            new_denies: 1,
            expired_exemptions: 1,
        },
        failures: Vec::new(),
        require_improvement: false,
        retained_run_dir,
        culprit_finding_ids: Vec::new(),
    }
}

#[test]
fn plain_english_labels_map_catalog_and_five_assurance_acronyms() {
    assert_eq!(plain_english_metric_label("ldi"), "Unbounded loop risk");
    assert_eq!(plain_english_metric_label("LDI"), "Unbounded loop risk");
    assert_eq!(
        plain_english_metric_label("loop_depth"),
        "Unbounded loop risk"
    );
    assert_eq!(plain_english_metric_label("espei"), "Error-swallowing risk");
    assert_eq!(
        plain_english_metric_label("error_swallowing"),
        "Error-swallowing risk"
    );
    assert_eq!(
        plain_english_metric_label("icd"),
        "Invariant contract density"
    );
    assert_eq!(
        plain_english_metric_label("invariant_density"),
        "Invariant contract density"
    );
    assert_eq!(
        plain_english_metric_label("hpai"),
        "Hot-path allocation intensity"
    );
    assert_eq!(
        plain_english_metric_label("hot_path_allocation"),
        "Hot-path allocation intensity"
    );
    assert_eq!(
        plain_english_metric_label("cgrd"),
        "Call-graph recursion risk"
    );
    assert_eq!(
        plain_english_metric_label("call_graph_recursion"),
        "Call-graph recursion risk"
    );
    assert_eq!(
        plain_english_metric_label("hir::panic_in_drop"),
        "Panic inside Drop implementation"
    );
    assert_eq!(
        plain_english_metric_label("t1::file_loc_warn"),
        "Oversized source file"
    );
}

#[test]
fn lens_format_display_and_from_str_roundtrip() {
    for fmt in [
        LensFormat::Pretty,
        LensFormat::Json,
        LensFormat::AgentJson,
        LensFormat::Sarif,
        LensFormat::FixPlan,
    ] {
        let s = fmt.to_string();
        let parsed: LensFormat = s.parse().expect("valid LensFormat");
        assert_eq!(parsed, fmt);
    }
    assert!("bogus".parse::<LensFormat>().is_err());
}

#[test]
fn human_default_enforces_35_line_cap_plain_english_and_retained_run_dir_on_huge_ledger() {
    let mut ledger = base_ledger();
    ledger.touched_files.push("src/hot_00.rs".to_owned());

    // 500 invariant findings.
    for i in 0..500u32 {
        let id = format!("F-inv-{i:04}");
        let path = format!("src/mod_{:02}.rs", i % 25);
        ledger.findings.push(make_finding(FindingSpec {
            id: &id,
            detector_id: "hir::panic_in_drop",
            lint: "panic_in_drop",
            severity: if i % 10 == 0 {
                Severity::Deny
            } else {
                Severity::Warn
            },
            axis: if i % 3 == 0 { Axis::Safety } else { Axis::Wcet },
            plane: DetectorPlane::Invariant(InvariantKind::Hazard),
            path: &path,
            line: i + 1,
            message: "potential panic inside Drop",
            evidence: None,
        }));
    }

    // 100 diagnostic-shape items deliberately tagged with legacy raw acronyms.
    let raw_acronyms = ["LDI", "ESPEI", "ICD", "HPAI", "CGRD"];
    for i in 0..100usize {
        let raw_id = raw_acronyms[i % raw_acronyms.len()];
        ledger
            .diagnostic_shape
            .file_loc_items
            .push(DiagnosticShapeItem {
                detector_id: raw_id.to_owned(),
                lint: raw_id.to_owned(),
                path: format!("src/hot_{i:02}.rs"),
                line: 1,
                col: 1,
                message: format!("shape item {i}"),
                excess: Some(Excess::FileSloc {
                    actual: 600 + (100 - i as u32) * 10,
                    threshold: 400,
                }),
                crate_name: Some("demo".to_owned()),
                owner: None,
                scope: None,
                target_kind: None,
            });
    }
    ledger.diagnostic_shape.file_loc_hotspots = 100;

    let mut gate = make_gate(GateOutcome::Fail, &ledger);
    // 20 failure reasons (including embedded newline in one reason to prove single-line hygiene).
    for i in 0..20usize {
        gate.failures
            .push(GateFailureReason::RequireImprovementNotMet {
                reason: format!("failure #{i}\nwith newline"),
            });
    }

    let rendered = render_human(&ledger, Some(&gate), &HumanLensOptions::default());
    let line_count = rendered.lines().count();
    assert!(
        line_count <= DEFAULT_HUMAN_MAX_LINES,
        "default human lens must be <= {DEFAULT_HUMAN_MAX_LINES} lines, got {line_count}:\n{rendered}"
    );

    // Must contain comparability header, TierReceipt summary, Invariant deltas, top 5 hotspots, and retained_run_dir.
    assert!(rendered.contains(&ledger.comparability.heur_version));
    assert!(rendered.contains(&ledger.comparability.lint_set_version));
    assert!(rendered.contains("abcdef012345"));
    assert!(rendered.contains("stage fast | FAIL"));
    assert!(rendered.contains("T0:"));
    assert!(rendered.contains("T1:"));
    assert!(rendered.contains("Safety"));
    assert!(rendered.contains("Hazards"));
    assert!(rendered.contains("Anti-gaming"));
    assert!(rendered.contains("Suppressions"));
    assert!(rendered.contains("top 5 of 100"));
    assert!(rendered.contains("/tmp/heur-runs/run-test-001"));

    // Must use plain-English labels and NEVER print raw acronyms LDI/ESPEI/ICD/HPAI/CGRD!
    for acronym in raw_acronyms {
        assert!(
            !rendered.contains(acronym),
            "default human lens must never emit raw acronym `{acronym}`:\n{rendered}"
        );
    }
    assert!(
        rendered.contains("Unbounded loop risk")
            || rendered.contains("Error-swallowing risk")
            || rendered.contains("Invariant contract density")
            || rendered.contains("Hot-path allocation intensity")
            || rendered.contains("Call-graph recursion risk"),
        "expected plain-English telemetry label in hotspot output:\n{rendered}"
    );

    // On Refused: prints retained_run_dir and REFUSED badge, still <= 35 lines.
    let refused_gate = make_gate(
        GateOutcome::Refused(GateRefusal::MissingRequiredTier {
            tier: Tier::T2,
            reason: "heur-hir missing\non PATH".to_owned(),
        }),
        &ledger,
    );
    let refused_out = render_human(&ledger, Some(&refused_gate), &HumanLensOptions::default());
    assert!(refused_out.lines().count() <= DEFAULT_HUMAN_MAX_LINES);
    assert!(refused_out.contains("REFUSED"));
    assert!(refused_out.contains("/tmp/heur-runs/run-test-001"));

    // On Pass: omits retained_run_dir.
    let pass_gate = make_gate(GateOutcome::Pass, &ledger);
    let pass_out = render_human(&ledger, Some(&pass_gate), &HumanLensOptions::default());
    assert!(pass_out.lines().count() <= DEFAULT_HUMAN_MAX_LINES);
    assert!(pass_out.contains("PASS"));
    assert!(!pass_out.contains("Retained run_dir"));
}

#[test]
fn human_stateless_percentile_ranking_does_not_mutate_ledger() {
    let mut ledger = base_ledger();
    ledger.touched_files.push("src/f_09.rs".to_owned());
    for i in 0..10u32 {
        ledger
            .diagnostic_shape
            .fn_loc_items
            .push(DiagnosticShapeItem {
                detector_id: "t1::fn_loc_warn".to_owned(),
                lint: "fn_loc_warn".to_owned(),
                path: format!("src/f_{i:02}.rs"),
                line: 10,
                col: 1,
                message: "long fn".to_owned(),
                excess: Some(Excess::FnSloc {
                    actual: 60 + i * 20,
                    threshold: 50,
                }),
                crate_name: Some("demo".to_owned()),
                owner: None,
                scope: None,
                target_kind: None,
            });
    }

    let before_json = render_ledger_json(&ledger).expect("serialize ledger before");
    let ranked = rank_diagnostic_hotspots(&ledger);
    let _rendered = render_human(&ledger, None, &HumanLensOptions::default());
    let after_json = render_ledger_json(&ledger).expect("serialize ledger after");

    assert_eq!(
        before_json, after_json,
        "Layer B stateless ranking must never mutate ObservationLedger"
    );
    assert_eq!(ranked.len(), 10);
    assert_eq!(ranked[0].path, "src/f_09.rs");
    assert!(ranked[0].touched);
    assert!(ranked[0].percentile >= ACTIVE_LANE_PCT_THRESHOLD);
    assert!(ranked[0].active_lane);
    assert!(!ranked[9].active_lane);
}

#[test]
fn human_verbose_surfaces_per_file_deltas_findings_and_experimental_wip() {
    let mut ledger = base_ledger();
    ledger.findings.push(make_finding(FindingSpec {
        id: "F-inv-01",
        detector_id: "hir::unsafe_impl_send_sync",
        lint: "unsafe_impl_send_sync",
        severity: Severity::Deny,
        axis: Axis::Safety,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
        path: "src/engine.rs",
        line: 42,
        message: "unsafe Send impl without safety proof",
        evidence: Some(json!({"type_name": "RawHandle"})),
    }));
    ledger.experimental.push(make_finding(FindingSpec {
        id: "F-wip-01",
        detector_id: "t1::semantic_sprawl",
        lint: "semantic_sprawl",
        severity: Severity::Info,
        axis: Axis::Complexity,
        plane: DetectorPlane::DiagnosticShape,
        path: "src/sprawl.rs",
        line: 99,
        message: "experimental concept sprawl signal",
        evidence: None,
    }));

    let gate = make_gate(GateOutcome::Fail, &ledger);
    let opts = HumanLensOptions {
        verbose: true,
        ..HumanLensOptions::default()
    };
    let out = render_human(&ledger, Some(&gate), &opts);

    assert!(out.contains("Per-File Invariant Deltas"));
    assert!(out.contains("src/engine.rs"));
    assert!(out.contains("Invariant Findings (1)"));
    assert!(out.contains("unsafe Send impl without safety proof"));
    assert!(out.contains("remediation:"));
    assert!(out.contains("evidence:"));
    assert!(out.contains("Experimental (Wip — ungated) (1)"));
    assert!(out.contains("src/sprawl.rs:99"));
}

#[test]
fn agent_json_summary_only_caps_culprits_20kb_and_envelope_32kb() {
    let ledger = base_ledger();
    let mut gate = make_gate(GateOutcome::Fail, &ledger);
    // 1,000 long culprit IDs (~36 KB raw).
    for i in 0..1_000usize {
        gate.culprit_finding_ids
            .push(format!("F-culprit-adversarial-identifier-{i:06}"));
    }

    let empty_touched = BTreeSet::new();
    let env = build_agent_json_envelope(
        &ledger,
        &gate,
        Some(&empty_touched),
        Some("/tmp/heur-runs/run-test-001/ledger.json".to_owned()),
    );

    let culprits_json = serde_json::to_vec(&env.culprit_finding_ids).expect("serialize culprits");
    assert!(
        culprits_json.len() <= AGENT_CULPRIT_IDS_MAX_BYTES,
        "culprit_finding_ids serialized size {} exceeds 20 KiB ({AGENT_CULPRIT_IDS_MAX_BYTES})",
        culprits_json.len()
    );

    let rendered = render_agent_json(&env).expect("render agent json");
    assert!(
        rendered.len() <= AGENT_SUMMARY_MAX_BYTES,
        "summary envelope serialized size {} exceeds 32 KiB ({AGENT_SUMMARY_MAX_BYTES})",
        rendered.len()
    );
    assert!(env.omitted_culprit_count > 0);
    assert_eq!(
        env.culprit_finding_ids.len() + env.omitted_culprit_count,
        1_000
    );
    assert!(env.touched_findings.is_empty());
    let notice = env.truncated.as_ref().expect("truncation notice expected");
    assert_eq!(notice.omitted_count, env.omitted_culprit_count);
    assert_eq!(
        notice.full_ledger_path.as_deref(),
        Some("/tmp/heur-runs/run-test-001/ledger.json")
    );
}

#[test]
fn agent_json_summary_caps_huge_skipped_files_without_mutating_ledger() {
    let mut ledger = base_ledger();
    ledger.tier_receipts[1].state = MeasurementState::Degraded {
        reason: "many generated files skipped".to_owned(),
    };
    for i in 0..2_000usize {
        ledger.tier_receipts[1]
            .skipped_files
            .push(format!("crates/subcrate/src/generated/file_{i:05}.rs"));
    }
    let gate = make_gate(GateOutcome::Fail, &ledger);
    let before_skipped_len = ledger.tier_receipts[1].skipped_files.len();

    let empty_touched = BTreeSet::new();
    let env = build_agent_json_envelope(&ledger, &gate, Some(&empty_touched), None);
    let rendered = render_agent_json(&env).expect("render agent json");

    assert!(
        rendered.len() <= AGENT_SUMMARY_MAX_BYTES,
        "summary envelope with huge skipped_files exceeded 32 KiB: {}",
        rendered.len()
    );
    assert_eq!(
        ledger.tier_receipts[1].skipped_files.len(),
        before_skipped_len,
        "ledger must never be mutated by agent lens"
    );
}

#[test]
fn agent_json_touched_detail_caps_256kb_prioritizes_hazard_deny_and_excludes_shape_wip() {
    let mut ledger = base_ledger();
    let big_payload = "x".repeat(3_500);
    let big_evidence = json!({ "trace": big_payload });

    // Add 100 AntiGaming Warn findings first (lower priority).
    for i in 0..100u32 {
        let id = format!("F-ag-{i:04}");
        ledger.findings.push(make_finding(FindingSpec {
            id: &id,
            detector_id: "t0::suppression_site",
            lint: "suppression_site",
            severity: Severity::Warn,
            axis: Axis::Correctness,
            plane: DetectorPlane::Invariant(InvariantKind::AntiGaming),
            path: "src/touched.rs",
            line: i + 1,
            message: "unbaselined suppression",
            evidence: Some(big_evidence.clone()),
        }));
    }

    // Add 350 Hazard Warn findings.
    for i in 0..350u32 {
        let id = format!("F-haz-{i:04}");
        ledger.findings.push(make_finding(FindingSpec {
            id: &id,
            detector_id: "hir::unwrap_in_result_fn",
            lint: "unwrap_in_result_fn",
            severity: Severity::Warn,
            axis: Axis::Correctness,
            plane: DetectorPlane::Invariant(InvariantKind::Hazard),
            path: "src/touched.rs",
            line: 1000 + i,
            message: "unwrap in Result fn",
            evidence: Some(big_evidence.clone()),
        }));
    }

    // Add 50 Hazard Deny findings LAST in input to verify priority sorting puts them FIRST.
    for i in 0..50u32 {
        let id = format!("F-deny-{i:04}");
        ledger.findings.push(make_finding(FindingSpec {
            id: &id,
            detector_id: "hir::panic_in_drop",
            lint: "panic_in_drop",
            severity: Severity::Deny,
            axis: Axis::Safety,
            plane: DetectorPlane::Invariant(InvariantKind::Hazard),
            path: "src/touched.rs",
            line: 2000 + i,
            message: "panic in drop",
            evidence: Some(big_evidence.clone()),
        }));
    }

    // Deliberately inject a DiagnosticShape record into ledger.findings (defense-in-depth)
    // AND a Wip item into ledger.experimental.
    ledger.findings.push(make_finding(FindingSpec {
        id: "F-shape-leak",
        detector_id: "t1::file_loc_warn",
        lint: "file_loc_warn",
        severity: Severity::Warn,
        axis: Axis::Complexity,
        plane: DetectorPlane::DiagnosticShape,
        path: "src/touched.rs",
        line: 1,
        message: "oversized file",
        evidence: None,
    }));
    ledger.experimental.push(make_finding(FindingSpec {
        id: "F-wip-leak",
        detector_id: "t1::semantic_sprawl",
        lint: "semantic_sprawl",
        severity: Severity::Info,
        axis: Axis::Complexity,
        plane: DetectorPlane::DiagnosticShape,
        path: "src/touched.rs",
        line: 2,
        message: "wip sprawl",
        evidence: None,
    }));

    let gate = make_gate(GateOutcome::Fail, &ledger);
    let mut touched = BTreeSet::new();
    touched.insert("src/touched.rs".to_owned());

    let env = build_agent_json_envelope(
        &ledger,
        &gate,
        Some(&touched),
        Some("/tmp/run/ledger.json".to_owned()),
    );
    let rendered = render_agent_json(&env).expect("render agent json");

    assert!(
        rendered.len() <= AGENT_TOUCHED_DETAIL_MAX_BYTES,
        "touched detail envelope size {} exceeds 256 KiB ({AGENT_TOUCHED_DETAIL_MAX_BYTES})",
        rendered.len()
    );
    assert!(!env.touched_findings.is_empty());

    // First findings MUST be Hazard + Deny.
    assert_eq!(env.touched_findings[0].severity, "deny");
    assert_eq!(env.touched_findings[0].plane, "invariant_hazard");
    assert!(env.touched_findings[0].id.starts_with("F-deny-"));

    // Zero DiagnosticShape or Wip leakage.
    assert!(env
        .touched_findings
        .iter()
        .all(|f| f.id != "F-shape-leak" && f.id != "F-wip-leak"));

    let notice = env.truncated.as_ref().expect("truncation notice expected");
    assert_eq!(
        env.touched_findings.len() + notice.omitted_count,
        500,
        "kept + omitted must equal total eligible invariant findings (500)"
    );
    assert_eq!(
        notice.full_ledger_path.as_deref(),
        Some("/tmp/run/ledger.json")
    );
}

#[test]
fn agent_json_clean_small_run_has_no_truncation_and_no_retained_dir() {
    let mut ledger = base_ledger();
    ledger.findings.push(make_finding(FindingSpec {
        id: "F-clean-1",
        detector_id: "hir::unwrap_in_result_fn",
        lint: "unwrap_in_result_fn",
        severity: Severity::Warn,
        axis: Axis::Correctness,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
        path: "src/lib.rs",
        line: 12,
        message: "use ? instead of unwrap",
        evidence: None,
    }));
    let gate = make_gate(GateOutcome::Pass, &ledger);
    let mut touched = BTreeSet::new();
    touched.insert("src/lib.rs".to_owned());

    let env = build_agent_json_envelope(&ledger, &gate, Some(&touched), None);
    assert_eq!(env.schema_version, LEDGER_SCHEMA_VERSION);
    assert_eq!(env.outcome, GateOutcome::Pass);
    assert_eq!(env.omitted_culprit_count, 0);
    assert_eq!(env.truncated, None);
    assert_eq!(env.retained_run_dir, None);
    assert_eq!(env.touched_findings.len(), 1);
    assert_eq!(env.touched_findings[0].id, "F-clean-1");
}

#[test]
fn render_ledger_json_emits_full_ledger_verbatim_above_256kb() {
    let mut ledger = base_ledger();
    let payload = "y".repeat(3_500);
    for i in 0..120u32 {
        let id = format!("F-full-{i:04}");
        ledger.findings.push(make_finding(FindingSpec {
            id: &id,
            detector_id: "hir::panic_in_drop",
            lint: "panic_in_drop",
            severity: Severity::Warn,
            axis: Axis::Wcet,
            plane: DetectorPlane::Invariant(InvariantKind::Hazard),
            path: "src/big.rs",
            line: i + 1,
            message: "full ledger item",
            evidence: Some(json!({"blob": payload})),
        }));
    }

    let raw = render_ledger_json(&ledger).expect("serialize full ledger");
    assert!(
        raw.len() > AGENT_TOUCHED_DETAIL_MAX_BYTES,
        "test ledger must exceed 256 KiB to prove zero truncation (got {} bytes)",
        raw.len()
    );
    let roundtrip = ObservationLedger::from_json(&raw).expect("roundtrip full ledger");
    assert_eq!(roundtrip.findings.len(), 120);
    assert_eq!(roundtrip.run_id, ledger.run_id);
}

#[test]
fn sarif_emits_valid_2_1_0_with_fingerprints_and_excludes_shape_and_wip() {
    let mut ledger = base_ledger();
    ledger.findings.push(make_finding(FindingSpec {
        id: "F-sarif-1",
        detector_id: "hir::panic_in_drop",
        lint: "panic_in_drop",
        severity: Severity::Deny,
        axis: Axis::Wcet,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
        path: "src/drop_impl.rs",
        line: 27,
        message: "panic inside Drop may abort",
        evidence: None,
    }));
    // Defense-in-depth: DiagnosticShape in findings + Wip in experimental must be excluded.
    ledger.findings.push(make_finding(FindingSpec {
        id: "F-sarif-shape",
        detector_id: "t1::deep_nesting",
        lint: "deep_nesting",
        severity: Severity::Warn,
        axis: Axis::Complexity,
        plane: DetectorPlane::DiagnosticShape,
        path: "src/nested.rs",
        line: 5,
        message: "deeply nested",
        evidence: None,
    }));
    ledger.experimental.push(make_finding(FindingSpec {
        id: "F-sarif-wip",
        detector_id: "t1::semantic_vector",
        lint: "semantic_vector",
        severity: Severity::Info,
        axis: Axis::Complexity,
        plane: DetectorPlane::DiagnosticShape,
        path: "src/vec.rs",
        line: 9,
        message: "wip vector",
        evidence: None,
    }));

    let raw = render_sarif(&ledger).expect("render sarif");
    let doc: Value = serde_json::from_str(&raw).expect("valid JSON");

    assert_eq!(doc["$schema"], SARIF_SCHEMA_URI);
    assert_eq!(doc["version"], "2.1.0");
    assert_eq!(doc["runs"][0]["tool"]["driver"]["name"], "heur");
    assert_eq!(
        doc["runs"][0]["tool"]["driver"]["version"],
        ledger.comparability.heur_version
    );

    let rules = doc["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["id"], "hir::panic_in_drop");
    assert_eq!(
        rules[0]["shortDescription"]["text"],
        "Panic inside Drop implementation"
    );

    let results = doc["runs"][0]["results"].as_array().expect("results array");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["ruleId"], "hir::panic_in_drop");
    assert_eq!(results[0]["level"], "error");
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/drop_impl.rs"
    );
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        27
    );
    assert_eq!(
        results[0]["partialFingerprints"]["heurFindingId/v1"],
        "F-sarif-1"
    );
    assert!(results[0]["properties"]["remediation"]
        .as_str()
        .is_some_and(|s| s.contains("panic_in_drop")));
}

#[test]
fn fix_plan_prioritizes_deny_safety_hazard_antigaming_and_excludes_shape_wip() {
    let mut ledger = base_ledger();
    ledger.findings.push(make_finding(FindingSpec {
        id: "F-ag",
        detector_id: "t0::suppression_site",
        lint: "suppression_site",
        severity: Severity::Warn,
        axis: Axis::Correctness,
        plane: DetectorPlane::Invariant(InvariantKind::AntiGaming),
        path: "src/d.rs",
        line: 40,
        message: "new allow attribute",
        evidence: None,
    }));
    ledger.findings.push(make_finding(FindingSpec {
        id: "F-haz",
        detector_id: "hir::unwrap_in_result_fn",
        lint: "unwrap_in_result_fn",
        severity: Severity::Warn,
        axis: Axis::Correctness,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
        path: "src/c.rs",
        line: 30,
        message: "unwrap in Result fn",
        evidence: None,
    }));
    ledger.findings.push(make_finding(FindingSpec {
        id: "F-safe",
        detector_id: "hir::unsafe_impl_send_sync",
        lint: "unsafe_impl_send_sync",
        severity: Severity::Warn,
        axis: Axis::Safety,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
        path: "src/b.rs",
        line: 20,
        message: "unsafe impl Send",
        evidence: None,
    }));
    ledger.findings.push(make_finding(FindingSpec {
        id: "F-deny",
        detector_id: "hir::panic_in_drop",
        lint: "panic_in_drop",
        severity: Severity::Deny,
        axis: Axis::Wcet,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
        path: "src/a.rs",
        line: 10,
        message: "panic in drop",
        evidence: None,
    }));
    ledger.findings.push(make_finding(FindingSpec {
        id: "F-shape",
        detector_id: "t1::file_loc_warn",
        lint: "file_loc_warn",
        severity: Severity::Warn,
        axis: Axis::Complexity,
        plane: DetectorPlane::DiagnosticShape,
        path: "src/shape.rs",
        line: 1,
        message: "oversized file",
        evidence: None,
    }));
    ledger.experimental.push(make_finding(FindingSpec {
        id: "F-wip",
        detector_id: "t1::semantic_taxonomy",
        lint: "semantic_taxonomy",
        severity: Severity::Info,
        axis: Axis::Complexity,
        plane: DetectorPlane::DiagnosticShape,
        path: "src/wip.rs",
        line: 2,
        message: "wip taxonomy",
        evidence: None,
    }));

    let mut gate = make_gate(GateOutcome::Fail, &ledger);
    gate.culprit_finding_ids = vec![
        "F-ag".to_owned(),
        "F-haz".to_owned(),
        "F-safe".to_owned(),
        "F-deny".to_owned(),
        "F-shape".to_owned(),
    ];

    let md = render_fix_plan(&ledger, Some(&gate));
    let pos_deny = md.find("## Deny (1)").expect("Deny heading");
    let pos_safety = md.find("## Safety (1)").expect("Safety heading");
    let pos_hazard = md.find("## Hazard (1)").expect("Hazard heading");
    let pos_ag = md.find("## Anti-gaming (1)").expect("Anti-gaming heading");

    assert!(pos_deny < pos_safety);
    assert!(pos_safety < pos_hazard);
    assert!(pos_hazard < pos_ag);

    // Plain-English names and remediation present.
    assert!(md.contains("Panic inside Drop implementation"));
    assert!(md.contains("Unsafe Send or Sync implementation"));
    assert!(md.contains("Remediation:"));

    // DiagnosticShape and Wip excluded completely from required fix items.
    assert!(!md.contains("src/shape.rs"));
    assert!(!md.contains("src/wip.rs"));
    assert!(!md.contains("F-shape"));
    assert!(!md.contains("F-wip"));
}

#[test]
fn agent_json_enforces_32kib_summary_cap_even_with_giant_policy_relaxations() {
    let ledger = base_ledger();
    let giant_relaxations: Vec<crate::config::PolicyRelaxation> = (0..50)
        .map(|i| crate::config::PolicyRelaxation::ExclusionAdded {
            field: format!("exclusions.dev_only_features_{i}"),
            entry: "x".repeat(4000),
        })
        .collect();
    let gate = make_gate(
        GateOutcome::Refused(GateRefusal::PolicyRelaxed {
            relaxations: giant_relaxations,
        }),
        &ledger,
    );
    let empty_touched = BTreeSet::new();
    let env = build_agent_json_envelope(&ledger, &gate, Some(&empty_touched), None);
    let serialized = render_agent_json(&env).unwrap();
    assert!(
        serialized.len() <= AGENT_SUMMARY_MAX_BYTES,
        "summary envelope exceeded 32 KiB: {} bytes",
        serialized.len()
    );

    // Pathological receipt count forcing Pass 4 to pop tier_receipts MUST set `truncated`.
    let mut many_receipts_ledger = base_ledger();
    many_receipts_ledger.tier_receipts = (0..400)
        .map(|i| TierReceipt {
            tier: Tier::T1,
            state: MeasurementState::Degraded {
                reason: format!("degraded-{i}-{}", "r".repeat(60)),
            },
            files_measured: 1,
            files_total: 2,
            skipped_files: Vec::new(),
            duration_ms: 1,
            invocation_count: 0,
        })
        .collect();
    let gate_many = make_gate(GateOutcome::Pass, &many_receipts_ledger);
    let env_many = build_agent_json_envelope(
        &many_receipts_ledger,
        &gate_many,
        Some(&empty_touched),
        Some(".heur/out/runs/run-1/ledger.json".to_owned()),
    );
    let serialized_many = render_agent_json(&env_many).unwrap();
    assert!(
        serialized_many.len() <= AGENT_SUMMARY_MAX_BYTES,
        "many-receipt summary exceeded 32 KiB: {} bytes",
        serialized_many.len()
    );
    assert!(
        env_many.tier_receipts.len() < 400,
        "expected Pass 4 to trim tier_receipts"
    );
    assert!(
        env_many
            .truncated
            .as_ref()
            .is_some_and(|n| n.omitted_count > 0),
        "Pass 4 tier_receipt trimming must set truncated notice, got: {:?}",
        env_many.truncated
    );
}

#[test]
fn human_lens_omits_zeroed_audit_metrics_on_gate_refusal() {
    let ledger = base_ledger();
    let gate = make_gate(
        GateOutcome::Refused(GateRefusal::InvalidConfig {
            detail: "missing .heur/policy.toml".to_owned(),
        }),
        &ledger,
    );
    let default_out = render_human(&ledger, Some(&gate), &HumanLensOptions::default());
    assert!(default_out.contains("REFUSED"));
    assert!(!default_out.contains("Safety:"));
    assert!(!default_out.contains("Hazards:"));

    let verbose_out = render_human(
        &ledger,
        Some(&gate),
        &HumanLensOptions {
            verbose: true,
            ..HumanLensOptions::default()
        },
    );
    assert!(verbose_out.contains("Refusal:"));
    assert!(!verbose_out.contains("Safety:"));
}
