//! Comprehensive unit tests for [`crate::catalog`].

use super::*;
use crate::lint_contracts::{BUILT_IN_LINT_CONTRACTS, STRICT_LINT_NAMES};
use crate::metrics::assurance::api_hygiene::{DEFAULT_STYLE_LINTS, LINTS as API_HYGIENE_LINTS};
use crate::metrics::assurance::guard_hazards::GUARD_HAZARD_LINTS;
use crate::metrics::triage::lanes::{DURABILITY_RISK_LINTS, FFI_SAFETY_LINTS, RUNTIME_RISK_LINTS};
use std::cmp::Ordering;
use std::collections::HashSet;

#[test]
fn lint_set_version_matches_he1109_v2() {
    assert_eq!(LINT_SET_VERSION, "0.1.0-v2");
    assert_eq!(DetectorCatalog::global().lint_set_version(), "0.1.0-v2");
}

#[test]
fn ids_lint_names_and_plain_english_names_are_unique_and_non_empty() {
    let catalog = DetectorCatalog::global();
    assert!(!catalog.is_empty());
    assert_eq!(catalog.len(), catalog.all().len());

    let mut seen_ids = HashSet::new();
    let mut seen_lint_names = HashSet::new();

    for spec in catalog.all() {
        assert!(!spec.id.is_empty(), "empty detector id");
        assert!(
            seen_ids.insert(spec.id),
            "duplicate detector id: {}",
            spec.id
        );
        assert!(
            !spec.plain_english_name.trim().is_empty(),
            "{}: empty plain_english_name",
            spec.id
        );
        assert!(
            !spec.summary.trim().is_empty(),
            "{}: empty summary",
            spec.id
        );
        assert!(spec.rule_revision >= 1, "{}: rule_revision < 1", spec.id);

        if let Some(lint) = spec.lint_name {
            assert!(!lint.is_empty(), "{}: empty lint_name", spec.id);
            assert!(
                seen_lint_names.insert(lint),
                "duplicate lint_name: {lint} (on {})",
                spec.id
            );
            // Lookup by both canonical id and emitted lint_name must agree.
            assert_eq!(catalog.get(spec.id).map(|s| s.id), Some(spec.id));
            assert_eq!(catalog.get(lint).map(|s| s.id), Some(spec.id));
        }
    }

    // No emitted lint_name may collide with a different spec's canonical id.
    for spec in catalog.all() {
        if let Some(lint) = spec.lint_name {
            if let Some(by_id) = catalog.get_exact(lint) {
                assert_eq!(
                    by_id.id, spec.id,
                    "lint_name {lint} on {} collides with id {}",
                    spec.id, by_id.id
                );
            }
        }
    }
}

#[test]
fn every_built_in_lint_contract_maps_1_to_1_with_zero_drift() {
    let catalog = DetectorCatalog::global();
    let v1_projection = catalog.to_v1_rule_catalog();
    assert_eq!(v1_projection.schema_version, RULE_CATALOG_SCHEMA_VERSION);
    assert_eq!(v1_projection.rules.len(), BUILT_IN_LINT_CONTRACTS.len());

    for contract in BUILT_IN_LINT_CONTRACTS {
        let spec = catalog
            .get_by_lint_name(contract.lint)
            .unwrap_or_else(|| panic!("BUILT_IN_LINT_CONTRACTS lint `{}` missing", contract.lint));
        assert_eq!(spec.axis, Some(contract.axis), "{} axis drift", spec.id);
        assert_eq!(
            spec.default_severity,
            Some(contract.severity),
            "{} severity drift",
            spec.id
        );
        assert_eq!(
            spec.default_confidence,
            Some(contract.default_confidence),
            "{} default_confidence drift",
            spec.id
        );

        let expected_strict = STRICT_LINT_NAMES.contains(&contract.lint);
        assert_eq!(
            spec.strict_candidate, expected_strict,
            "{} strict_candidate drift",
            spec.id
        );

        let expected_corroborator = RUNTIME_RISK_LINTS.contains(&contract.lint)
            || FFI_SAFETY_LINTS.contains(&contract.lint)
            || DURABILITY_RISK_LINTS.contains(&contract.lint);
        assert_eq!(
            spec.hard_corroborator, expected_corroborator,
            "{} hard_corroborator drift",
            spec.id
        );

        // Verify v1 JSON projection stays 1:1 with DetectorCatalog without drift.
        let v1_rule = v1_projection
            .lookup(contract.lint)
            .unwrap_or_else(|| panic!("{} missing from v1 RuleCatalog projection", contract.lint));
        assert_eq!(v1_rule.axis, contract.axis.as_str(), "{} axis", spec.id);
        assert_eq!(
            v1_rule.default_severity,
            contract.severity.as_str(),
            "{} severity",
            spec.id
        );
        assert_eq!(
            spec.portability.as_str(),
            v1_rule.tier.as_str(),
            "{} portability drift",
            spec.id
        );
        assert_eq!(
            v1_rule.strict_candidate, expected_strict,
            "{} strict_candidate",
            spec.id
        );
        assert_eq!(
            v1_rule.hard_corroborator, expected_corroborator,
            "{} hard_corroborator",
            spec.id
        );
        assert!(!v1_rule.assumption.is_empty(), "{} assumption", spec.id);
    }

    // Deleted mutable_static_write must remain absent from the 0.1.0 catalog.
    assert!(catalog.get("mutable_static_write").is_none());
    assert!(catalog.get("hir::mutable_static_write").is_none());
}

#[test]
fn v1_rule_catalog_projection_confidence_matches_runtime_weights() {
    use crate::metrics::weights::confidence_weight;
    use crate::report::finding::{
        Axis, BaselineStatus, Finding, LintName, LocalContext, Severity, SpanRange,
    };
    let catalog = RuleCatalog::built_in();
    let json = serde_json::to_value(&catalog).unwrap();
    assert_eq!(json["schema_version"], RULE_CATALOG_SCHEMA_VERSION);
    assert_eq!(
        json["rules"].as_array().unwrap().len(),
        BUILT_IN_LINT_CONTRACTS.len()
    );
    for r in &catalog.rules {
        let f = Finding {
            scope: Default::default(),
            schema_version: crate::report::SCHEMA_VERSION,
            id: "t".into(),
            reconciliation_keys: vec![],
            crate_name: None,
            target_kind: None,
            lint: LintName::new(&r.lint),
            severity: Severity::Warn,
            axis: Axis::Correctness,
            path: "f.rs".into(),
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
            confidence: None,
            false_positive_shape: None,
            risk_category: None,
            evidence: None,
        };
        let runtime = confidence_weight(&f);
        assert!(
            (runtime - r.default_confidence).abs() < 1e-9,
            "{}: catalog says {} but confidence_weight returned {}",
            r.lint,
            r.default_confidence,
            runtime
        );
    }
}

#[test]
fn disposition_table_tiers_planes_and_stages_match_he1109() {
    let catalog = DetectorCatalog::global();

    // 15 surviving T2 HIR hazard lints are GateEligible on Invariant(Hazard) with CompilerProven.
    let hir_hazards = [
        "panic_in_drop",
        "unsafe_impl_send_sync",
        "blocking_call_in_async",
        "cancellation_unsafe_select",
        "detached_infinite_task",
        "durability_drain_before_commit",
        "dynamic_library_handle_escape",
        "path_to_str_unwrap",
        "sync_block_on_runtime",
        "unbounded_channel",
        "unwrap_in_result_fn",
        "code_before_main",
        "io_in_constructor",
        "deref_polymorphism",
        "public_error_api",
    ];
    assert_eq!(hir_hazards.len(), 15);
    for lint in hir_hazards {
        let spec = catalog.get(lint).unwrap();
        assert_eq!(spec.tier, ExecutionTier::T2, "{lint}");
        assert_eq!(spec.engine, Engine::RustcHir, "{lint}");
        assert_eq!(
            spec.plane,
            DetectorPlane::Invariant(InvariantKind::Hazard),
            "{lint}"
        );
        assert_eq!(spec.evidence_grade, EvidenceGrade::CompilerProven, "{lint}");
        assert_eq!(spec.lifecycle, LifecycleStage::GateEligible, "{lint}");
        assert!(spec.emits_findings, "{lint}");
        assert!(catalog.is_gate_eligible(lint), "{lint}");
        assert!(!catalog.is_diagnostic_shape(lint), "{lint}");
    }

    // Module #16 abstraction_without_generality (2 lints): T2 DiagnosticShape Advisory.
    for lint in ["single_impl_trait", "pass_through_function"] {
        let spec = catalog.get(lint).unwrap();
        assert_eq!(spec.tier, ExecutionTier::T2, "{lint}");
        assert_eq!(spec.engine, Engine::RustcHir, "{lint}");
        assert_eq!(spec.plane, DetectorPlane::DiagnosticShape, "{lint}");
        assert_eq!(spec.lifecycle, LifecycleStage::Advisory, "{lint}");
        assert!(!spec.emits_findings, "{lint}");
        assert!(catalog.is_diagnostic_shape(lint), "{lint}");
        assert!(!catalog.is_gate_eligible(lint), "{lint}");
    }

    // Relocated T1 DiagnosticShape lints (NOT T2).
    for lint in ["file_loc_warn", "fn_loc_warn", "deep_nesting"] {
        let spec = catalog.get(lint).unwrap();
        assert_eq!(spec.tier, ExecutionTier::T1, "{lint}");
        assert_eq!(spec.engine, Engine::SynAst, "{lint}");
        assert_eq!(spec.plane, DetectorPlane::DiagnosticShape, "{lint}");
        assert_eq!(
            spec.evidence_grade,
            EvidenceGrade::SyntacticApprox,
            "{lint}"
        );
        assert_eq!(spec.lifecycle, LifecycleStage::Advisory, "{lint}");
        assert!(!spec.emits_findings, "{lint}");
        assert!(catalog.is_diagnostic_shape(lint), "{lint}");
        assert!(!catalog.is_gate_eligible(lint), "{lint}");
    }

    // T0 passes.
    let supp = catalog.get("t0::suppression_site").unwrap();
    assert_eq!(supp.tier, ExecutionTier::T0);
    assert_eq!(
        supp.plane,
        DetectorPlane::Invariant(InvariantKind::AntiGaming)
    );
    assert!(catalog.is_gate_eligible("t0::suppression_site"));
    assert!(catalog.get("t0::policy_validation").is_some());
    assert!(catalog.get("t0::diff_scoping").is_some());

    // Plain-English assurance names per HE1109 Part I §1.
    assert_eq!(
        catalog
            .get("t1::loop_boundedness")
            .unwrap()
            .plain_english_name,
        "Unbounded loop risk"
    );
    assert_eq!(
        catalog
            .get("t1::error_swallowing")
            .unwrap()
            .plain_english_name,
        "Error-swallowing risk"
    );
    assert_eq!(
        catalog
            .get("t1::contract_density")
            .unwrap()
            .plain_english_name,
        "Invariant contract density"
    );
    assert_eq!(
        catalog
            .get("t1::allocation_intensity")
            .unwrap()
            .plain_english_name,
        "Hot-path allocation intensity"
    );
    assert!(catalog.is_diagnostic_shape("t1::allocation_intensity"));
    assert_eq!(
        catalog
            .get("hir::call_graph_recursion")
            .unwrap()
            .plain_english_name,
        "Call-graph recursion risk"
    );
    assert_eq!(
        catalog.get("t1::macro_opacity").unwrap().plain_english_name,
        "Macro opacity"
    );
    assert!(catalog.get("t1::global_state").is_some());

    // T1 Telemetry + Semantic Advisory.
    for id in [
        "t1::sloc",
        "t1::shape",
        "t1::unsafe_density",
        "t1::duplication",
        "t1::stringly_typed",
        "t1::parameter_mixup",
        "t1::structural_zones",
    ] {
        let spec = catalog.get(id).unwrap();
        assert_eq!(spec.tier, ExecutionTier::T1, "{id}");
        assert_eq!(spec.plane, DetectorPlane::DiagnosticShape, "{id}");
        assert_eq!(spec.lifecycle, LifecycleStage::Advisory, "{id}");
    }

    // T2 observational passes.
    assert_eq!(
        catalog
            .get("hir::error_swallowing_wildcard_discard")
            .unwrap()
            .plane,
        DetectorPlane::Invariant(InvariantKind::Hazard)
    );
    assert_eq!(
        catalog.get("hir::boolean_trap").unwrap().plane,
        DetectorPlane::DiagnosticShape
    );
}

#[test]
fn diagnostic_shape_entries_are_never_invariant_or_gate_eligible() {
    let catalog = DetectorCatalog::global();
    for spec in catalog.by_plane(DetectorPlane::DiagnosticShape) {
        assert!(!spec.plane.is_invariant(), "{}", spec.id);
        assert!(!spec.is_gate_eligible(), "{}", spec.id);
        assert!(
            !spec.lifecycle.is_gate_eligible(),
            "{}: DiagnosticShape must never be GateEligible",
            spec.id
        );
        assert!(
            !spec.emits_findings,
            "{}: DiagnosticShape must not emit gated findings",
            spec.id
        );
    }

    // Conversely, no GateEligible detector may live on DiagnosticShape.
    for spec in catalog.gate_eligible() {
        assert!(spec.plane.is_invariant(), "{}", spec.id);
        assert!(!spec.plane.is_diagnostic_shape(), "{}", spec.id);
    }
}

#[test]
fn evidence_grade_partial_order_laws_and_non_downgrade_invariant() {
    use EvidenceGrade::{CompilerProven, ExternalIngested, Statistical, SyntacticApprox};

    let all = [
        SyntacticApprox,
        Statistical,
        ExternalIngested,
        CompilerProven,
    ];

    // Reflexivity: a == a and a.partial_cmp(a) == Some(Equal) and a.at_least(a).
    for a in all {
        assert_eq!(a.partial_cmp(&a), Some(Ordering::Equal));
        assert!(a.at_least(&a));
        assert!(!a.dominates(&a));
    }

    // Antisymmetry & transitivity across all pairs/triples.
    for a in all {
        for b in all {
            match a.partial_cmp(&b) {
                Some(Ordering::Less) => {
                    assert_eq!(b.partial_cmp(&a), Some(Ordering::Greater));
                    assert!(b.dominates(&a));
                    assert!(b.at_least(&a));
                    assert!(!a.at_least(&b));
                }
                Some(Ordering::Greater) => {
                    assert_eq!(b.partial_cmp(&a), Some(Ordering::Less));
                    assert!(a.dominates(&b));
                    assert!(a.at_least(&b));
                    assert!(!b.at_least(&a));
                }
                Some(Ordering::Equal) => {
                    assert_eq!(a, b);
                    assert_eq!(b.partial_cmp(&a), Some(Ordering::Equal));
                }
                None => {
                    assert_eq!(b.partial_cmp(&a), None);
                    assert!(!a.dominates(&b));
                    assert!(!b.dominates(&a));
                    assert!(!a.at_least(&b));
                    assert!(!b.at_least(&a));
                }
            }

            for c in all {
                if a < b && b < c {
                    assert!(a < c, "transitivity failed for {a:?} < {b:?} < {c:?}");
                }
            }
        }
    }

    // Finding-grade total chain: CompilerProven > ExternalIngested > SyntacticApprox.
    assert!(CompilerProven > ExternalIngested);
    assert!(ExternalIngested > SyntacticApprox);
    assert!(CompilerProven > SyntacticApprox);
    assert!(CompilerProven.dominates(&ExternalIngested));
    assert!(ExternalIngested.dominates(&SyntacticApprox));
    assert!(CompilerProven.dominates(&SyntacticApprox));

    // Statistical is incomparable with all three finding grades.
    for grade in [SyntacticApprox, ExternalIngested, CompilerProven] {
        assert_eq!(Statistical.partial_cmp(&grade), None);
        assert_eq!(grade.partial_cmp(&Statistical), None);
        assert!(!Statistical.can_resolve_finding(&grade));
        assert!(!grade.can_resolve_finding(&Statistical));
    }
    // Statistical never resolves finding entries, even against itself.
    assert!(!Statistical.can_resolve_finding(&Statistical));

    // Evidence-Grade Non-Downgrade firewall for finding resolution.
    assert!(CompilerProven.can_resolve_finding(&CompilerProven));
    assert!(CompilerProven.can_resolve_finding(&ExternalIngested));
    assert!(CompilerProven.can_resolve_finding(&SyntacticApprox));
    assert!(!ExternalIngested.can_resolve_finding(&CompilerProven));
    assert!(ExternalIngested.can_resolve_finding(&ExternalIngested));
    assert!(ExternalIngested.can_resolve_finding(&SyntacticApprox));
    assert!(!SyntacticApprox.can_resolve_finding(&CompilerProven));
    assert!(!SyntacticApprox.can_resolve_finding(&ExternalIngested));
    assert!(SyntacticApprox.can_resolve_finding(&SyntacticApprox));

    // COMPILER_HIR constant alias matches CompilerProven.
    assert_eq!(EvidenceGrade::COMPILER_HIR, CompilerProven);
}

#[test]
fn clippy_ingest_hazard_vs_diagnostic_shape_partition_is_exact() {
    let catalog = DetectorCatalog::global();

    let expected_hazards: HashSet<&str> = [
        "clippy::await_holding_lock",
        "clippy::await_holding_refcell_ref",
        "clippy::significant_drop_tightening",
        "clippy::significant_drop_in_scrutinee",
        "clippy::fallible_impl_from",
        "clippy::undocumented_unsafe_blocks",
        "clippy::missing_safety_doc",
        "clippy::panic_in_result_fn",
        "clippy::unwrap_used",
    ]
    .into_iter()
    .collect();

    let actual_hazards: HashSet<&str> = catalog.clippy_hazard_lints().into_iter().collect();
    assert_eq!(actual_hazards, expected_hazards);
    assert_eq!(actual_hazards.len(), 9);

    // Every GUARD_HAZARD_LINTS entry must be in the Clippy hazard set.
    for lint in GUARD_HAZARD_LINTS {
        assert!(actual_hazards.contains(lint), "{lint} missing from hazards");
        assert!(catalog.is_gate_eligible(lint), "{lint} not gate eligible");
    }

    // Every api_hygiene::LINTS and DEFAULT_STYLE_LINTS entry must be accounted for in ClippyIngest.
    let mut all_source_clippy: HashSet<&str> = HashSet::new();
    all_source_clippy.extend(GUARD_HAZARD_LINTS);
    all_source_clippy.extend(API_HYGIENE_LINTS);
    all_source_clippy.extend(DEFAULT_STYLE_LINTS);

    let clippy_specs = catalog.by_tier(ExecutionTier::ClippyIngest);
    let catalog_clippy_ids: HashSet<&str> = clippy_specs.iter().map(|s| s.id).collect();
    assert_eq!(catalog_clippy_ids, all_source_clippy);

    // Partition must be disjoint and exhaustive.
    let actual_shapes: HashSet<&str> = catalog
        .clippy_diagnostic_shape_lints()
        .into_iter()
        .collect();
    assert!(actual_hazards.is_disjoint(&actual_shapes));
    assert_eq!(
        actual_hazards.len() + actual_shapes.len(),
        clippy_specs.len()
    );
    assert_eq!(actual_shapes.len(), 28);

    // Explicitly verify DiagnosticShape lints are rejected from hazard gating.
    for lint in [
        "clippy::struct_excessive_bools",
        "struct_excessive_bools",
        "clippy::fn_params_excessive_bools",
        "clippy::large_enum_variant",
        "clippy::redundant_clone",
        "clippy::wildcard_imports",
        "file_loc_warn",
        "t1::deep_nesting",
    ] {
        let err = catalog
            .validate_clippy_ingest_lint(lint)
            .expect_err(&format!("expected DiagnosticShape rejection for `{lint}`"));
        assert!(
            matches!(err, ClippyIngestLintError::DiagnosticShapeForbidden { .. }),
            "unexpected error for `{lint}`: {err:?}"
        );
    }

    // Built-in hazards and custom additive hazard Clippy lints are accepted.
    assert_eq!(
        catalog.validate_clippy_ingest_lint("clippy::unwrap_used"),
        Ok("clippy::unwrap_used".to_owned())
    );
    assert_eq!(
        catalog.validate_clippy_ingest_lint("await_holding_lock"),
        Ok("clippy::await_holding_lock".to_owned())
    );
    assert_eq!(
        catalog.validate_clippy_ingest_lint("clippy::indexing_slicing"),
        Ok("clippy::indexing_slicing".to_owned())
    );

    // Invalid namespaces and empty strings fail closed.
    assert_eq!(
        catalog.validate_clippy_ingest_lint("   "),
        Err(ClippyIngestLintError::EmptyName)
    );
    assert!(matches!(
        catalog.validate_clippy_ingest_lint("hir::panic_in_drop"),
        Err(ClippyIngestLintError::NonClippyNamespace { .. })
    ));
    assert!(matches!(
        catalog.validate_clippy_ingest_lint("clippy::"),
        Err(ClippyIngestLintError::InvalidSyntax { .. })
    ));
}

#[test]
fn wip_detectors_have_valid_dates_and_deterministic_ttl_enforcement() {
    let catalog = DetectorCatalog::global();
    let wip = catalog.wip_detectors();
    let wip_ids: HashSet<&str> = wip.iter().map(|s| s.id).collect();
    let expected: HashSet<&str> = ["semantic/sprawl", "semantic/vector", "semantic/taxonomy"]
        .into_iter()
        .collect();
    assert_eq!(wip_ids, expected);

    for spec in &wip {
        assert!(catalog.is_wip(spec.id));
        assert!(!catalog.is_gate_eligible(spec.id));
        assert_eq!(spec.plane, DetectorPlane::DiagnosticShape);
        let expires = spec
            .lifecycle
            .expires_on()
            .expect("Wip must carry expires_on");
        assert!(
            is_valid_iso_ymd(expires),
            "{} has invalid ISO date: {expires}",
            spec.id
        );
        assert_eq!(expires, "2027-03-09");
    }

    // Before expiry: nothing expired.
    assert!(catalog.check_wip_ttl("2026-12-09").is_empty());
    assert!(catalog.check_wip_ttl("2027-03-08").is_empty());

    // On and after expiry: all 3 Wip entries reported as expired.
    let expired_on_day = catalog.check_wip_ttl("2027-03-09");
    assert_eq!(expired_on_day.len(), 3);
    let expired_after = check_wip_ttl("2027-06-01");
    assert_eq!(expired_after.len(), 3);
}

#[test]
fn wip_ttl_wall_clock_check_runs_only_when_env_enabled() {
    if std::env::var(WIP_TTL_ENV_VAR).as_deref() != Ok("1") {
        return;
    }
    let today = today_utc_ymd();
    assert!(is_valid_iso_ymd(&today), "invalid today_utc_ymd: {today}");
    let expired = DetectorCatalog::global().check_wip_ttl(&today);
    assert!(
        expired.is_empty(),
        "expired Wip detectors as of {today}: {:?}",
        expired.iter().map(|s| s.id).collect::<Vec<_>>()
    );
}

#[test]
fn serde_roundtrip_accepts_snake_and_pascal_representations() {
    // ExecutionTier
    assert_eq!(
        serde_json::to_string(&ExecutionTier::ClippyIngest).unwrap(),
        "\"clippy_ingest\""
    );
    assert_eq!(
        serde_json::from_str::<ExecutionTier>("\"ClippyIngest\"").unwrap(),
        ExecutionTier::ClippyIngest
    );
    assert_eq!(
        serde_json::from_str::<ExecutionTier>("\"T2\"").unwrap(),
        ExecutionTier::T2
    );
    assert_eq!(ExecutionTier::ClippyIngest.base_tier(), Tier::T1);

    // EvidenceGrade (supports both CompilerProven and CompilerHir aliases)
    assert_eq!(
        serde_json::to_string(&EvidenceGrade::CompilerProven).unwrap(),
        "\"compiler_proven\""
    );
    assert_eq!(
        serde_json::from_str::<EvidenceGrade>("\"CompilerProven\"").unwrap(),
        EvidenceGrade::CompilerProven
    );
    assert_eq!(
        serde_json::from_str::<EvidenceGrade>("\"CompilerHir\"").unwrap(),
        EvidenceGrade::CompilerProven
    );
    assert_eq!(
        serde_json::from_str::<EvidenceGrade>("\"compiler_hir\"").unwrap(),
        EvidenceGrade::CompilerProven
    );

    // DetectorPlane + InvariantAxis alias
    let plane = DetectorPlane::Invariant(InvariantAxis::Hazard);
    let json = serde_json::to_string(&plane).unwrap();
    assert_eq!(serde_json::from_str::<DetectorPlane>(&json).unwrap(), plane);

    // Full catalog serializes cleanly to JSON.
    let value = serde_json::to_value(DetectorCatalog::global()).unwrap();
    assert_eq!(value["lint_set_version"], LINT_SET_VERSION);
    assert_eq!(
        value["specs"].as_array().unwrap().len(),
        DetectorCatalog::global().len()
    );
}

#[test]
fn iso_date_validator_handles_leap_years_and_invalid_inputs() {
    assert!(is_valid_iso_ymd("2024-02-29"));
    assert!(!is_valid_iso_ymd("2026-02-29"));
    assert!(is_valid_iso_ymd("2000-02-29"));
    assert!(!is_valid_iso_ymd("1900-02-29"));
    assert!(!is_valid_iso_ymd("2027-00-10"));
    assert!(!is_valid_iso_ymd("2027-13-01"));
    assert!(!is_valid_iso_ymd("2027-04-31"));
    assert!(!is_valid_iso_ymd("2027/03/09"));
    assert!(!is_valid_iso_ymd("short"));
}
