//! Typed synthetic ObservationLedger v2 for fixtures/calibration_score; never invokes rustc.

use heur_core::catalog::{DetectorPlane, EvidenceGrade, InvariantKind};
use heur_core::ledger::{
    ComparabilityTuple, DiagnosticShapeSummary, LedgerFinding, ObservationLedger,
    LEDGER_SCHEMA_VERSION,
};
use heur_core::metrics::assurance::{
    error_swallowing::{
        ErrorHandlingKind, ErrorSiteFinding, FileErrorSwallowingMetrics, FnErrorMetrics,
    },
    global_state::{
        FanIn, GlobalStateFinding, GlobalStateKind, GlobalStateScope, GlobalStateVisibility,
    },
    guard_hazards::{GuardHazardFinding, GuardHazardSeverity},
    AssuranceMetrics,
};
use heur_core::metrics::semantic::{
    duplication::{DuplicationCluster, DuplicationParticipant},
    parameter_mixup::ParameterMixup,
    stringly_typed::StringlyTypedEntry,
    structural::{StructuralViolationKind, StructuralZoneViolation},
    SemanticMetrics,
};
use heur_core::wire::{Axis, DiagnosticShapeItem, Finding, LintName, Severity, SpanRange};
use serde_json::json;
use std::collections::BTreeMap;

fn main() {
    let mut semantic = SemanticMetrics {
        schema_version: 2,
        enabled: true,
        ..Default::default()
    };
    let mut assurance = AssuranceMetrics::default();
    let guards = assurance.guard_hazards.get_or_insert_with(Default::default);
    let globals = assurance.global_state.get_or_insert_with(Default::default);
    let errors = assurance
        .error_swallowing
        .get_or_insert_with(Default::default);
    let mut findings: Vec<LedgerFinding> = Vec::new();
    let mut diagnostic_shape = DiagnosticShapeSummary::default();

    // Independent of score.py's mapping: field renames here must compile, and
    // changes to serialized names must still satisfy the fixture's fixed oracle.
    let families = [
        "panic_in_drop",
        "unwrap_in_result_fn",
        "deep_nesting",
        "fn_loc_warn",
        "file_loc_warn",
        "duplication",
        "stringly_typed",
        "parameter_mixup",
        "structural_zone:model_authority_isolation",
        "structural_zone:protocol_server_isolation",
        "structural_zone:mirror_isolation",
        "significant_drop_tightening",
        "significant_drop_in_scrutinee",
        "global_state",
        "error_swallowing",
    ];
    for split in ["sealed", "tuning"] {
        for family in families {
            for (case, line) in [
                ("tp-hit", 97),
                ("fp-hit", 203),
                ("tp-loss", 304),
                ("fp-gain", 396),
            ] {
                let file_level = ["file_loc_warn", "stringly_typed"].contains(&family);
                let suffix = if file_level && ["tp-loss", "fp-gain"].contains(&case) {
                    "-other"
                } else {
                    ""
                };
                let path = format!("cases/{split}/{family}/{case}{suffix}.rs");
                match family {
                    "duplication" => semantic.duplication_clusters.push(DuplicationCluster {
                        participants: vec![DuplicationParticipant {
                            path,
                            function_name: case.into(),
                            start_line: line,
                            end_line: line + 100,
                            peer_class: String::new(),
                        }],
                        ..Default::default()
                    }),
                    "stringly_typed" => semantic.stringly_typed.push(StringlyTypedEntry {
                        path,
                        line: line as usize,
                        name: case.into(),
                        kind: "field".into(),
                        severity: "warn".into(),
                    }),
                    "parameter_mixup" => semantic.parameter_mixups.push(ParameterMixup {
                        path,
                        line: line as usize,
                        function: case.into(),
                        first: "source_id".into(),
                        second: "target_id".into(),
                        primitive_type: "u32".into(),
                        shared_stems: vec!["id".into()],
                    }),
                    name if name.starts_with("structural_zone:") => {
                        semantic.structural_zones.push(StructuralZoneViolation {
                            scope: Default::default(),
                            path,
                            line: line as usize,
                            zone: "different_zone".into(),
                            rule: name.strip_prefix("structural_zone:").unwrap().into(),
                            disallowed_import: "a::b".into(),
                            matched_reference: "use a::b;".into(),
                            kind: StructuralViolationKind::UseImport,
                        })
                    }
                    name if name.starts_with("significant_drop_") => {
                        guards.findings.push(GuardHazardFinding {
                            path,
                            line: line as usize,
                            fn_name: case.into(),
                            lint: format!("clippy::{name}"),
                            severity: GuardHazardSeverity::Advisory,
                        })
                    }
                    "global_state" => globals.findings.push(GlobalStateFinding {
                        path,
                        line: line as usize,
                        name: case.into(),
                        crate_name: String::new(),
                        visibility: GlobalStateVisibility::Private,
                        kind: GlobalStateKind::Lock,
                        scope: GlobalStateScope::Module,
                        severity: Severity::Warn,
                        fan_in_functions: FanIn::default(),
                        fan_in_modules: FanIn::default(),
                        unresolved: 0,
                    }),
                    "error_swallowing" => errors.per_file.push(FileErrorSwallowingMetrics {
                        path: path.clone(),
                        findings: vec![ErrorSiteFinding {
                            path,
                            line: line as usize,
                            fn_name: case.into(),
                            kind: if case == "tp-hit" {
                                ErrorHandlingKind::BlindDefault
                            } else {
                                ErrorHandlingKind::Swallowed
                            },
                            detail: String::new(),
                        }],
                        ..Default::default()
                    }),
                    lint @ ("deep_nesting" | "fn_loc_warn" | "file_loc_warn") => {
                        let item = DiagnosticShapeItem {
                            detector_id: format!("t1::{lint}"),
                            lint: lint.into(),
                            path,
                            line,
                            col: 1,
                            message: "synthetic".into(),
                            excess: None,
                            crate_name: None,
                            owner: Some(case.into()),
                            scope: None,
                            target_kind: None,
                        };
                        // Repeated observations must not multiply a graded row.
                        match lint {
                            "deep_nesting" => {
                                diagnostic_shape.nesting_items.push(item.clone());
                                diagnostic_shape.nesting_items.push(item);
                            }
                            "fn_loc_warn" => {
                                diagnostic_shape.fn_loc_items.push(item.clone());
                                diagnostic_shape.fn_loc_items.push(item);
                            }
                            "file_loc_warn" => {
                                diagnostic_shape.file_loc_items.push(item.clone());
                                diagnostic_shape.file_loc_items.push(item);
                            }
                            _ => unreachable!(),
                        }
                    }
                    lint => {
                        let finding = Finding {
                            scope: Default::default(),
                            schema_version: 2,
                            id: case.into(),
                            reconciliation_keys: Vec::new(),
                            crate_name: None,
                            target_kind: None,
                            lint: LintName::new(lint),
                            severity: Severity::Warn,
                            axis: Axis::Correctness,
                            path,
                            line,
                            col: 1,
                            span: SpanRange {
                                start: (line, 1),
                                end: (line, 2),
                            },
                            snippet: None,
                            message: "synthetic".into(),
                            enclosing_owner: None,
                            local_context: Default::default(),
                            remediation: None,
                            baseline_status: Default::default(),
                            first_seen: None,
                            batch_key: None,
                            excess: None,
                            confidence: None,
                            false_positive_shape: None,
                            risk_category: None,
                            evidence: None,
                        };
                        let lf = LedgerFinding::new(
                            finding,
                            format!("hir::{lint}"),
                            EvidenceGrade::CompilerProven,
                            1,
                            DetectorPlane::Invariant(InvariantKind::Hazard),
                            None,
                            None,
                        );
                        // Repeated observations must not multiply a graded row.
                        findings.push(lf.clone());
                        findings.push(lf);
                    }
                }
            }
        }
        for (case, line, kind, swallowed) in [
            ("site-hit", 510, ErrorHandlingKind::Swallowed, None),
            ("blind-site-hit", 550, ErrorHandlingKind::BlindDefault, None),
            ("function-miss", 600, ErrorHandlingKind::Swallowed, Some(1)),
            ("panic-miss", 650, ErrorHandlingKind::Panic, None),
            ("handled-miss", 700, ErrorHandlingKind::Handled, Some(0)),
            ("outside-miss", 799, ErrorHandlingKind::Swallowed, None),
            ("after-miss", 811, ErrorHandlingKind::Swallowed, None),
        ] {
            let path = format!("recall/{split}/{case}.rs");
            let mut file = FileErrorSwallowingMetrics {
                path: path.clone(),
                ..Default::default()
            };
            if let Some(swallowed) = swallowed {
                file.functions.push(FnErrorMetrics {
                    path: path.clone(),
                    name: case.into(),
                    line,
                    swallowed,
                    acknowledged: 0,
                    panic: 0,
                    poison_bypass: 0,
                    blind_default: 0,
                    handled: 1,
                    total_sites: 1,
                    espei: 0.0,
                });
            }
            // A function start inside the recall range is not a site finding.
            if case != "function-miss" {
                file.findings.push(ErrorSiteFinding {
                    path,
                    line,
                    fn_name: case.into(),
                    kind,
                    detail: String::new(),
                });
            }
            errors.per_file.push(file);
        }
    }

    diagnostic_shape.file_loc_hotspots = diagnostic_shape.file_loc_items.len();
    diagnostic_shape.fn_loc_hotspots = diagnostic_shape.fn_loc_items.len();
    diagnostic_shape.nesting_hotspots = diagnostic_shape.nesting_items.len();

    let ledger = ObservationLedger {
        schema_version: LEDGER_SCHEMA_VERSION,
        run_id: "calibration-synthetic".into(),
        generated_at: "2026-12-09T00:00:00Z".into(),
        comparability: ComparabilityTuple::current(json!({})),
        tier_receipts: Vec::new(),
        findings,
        experimental: Vec::new(),
        suppressions: Vec::new(),
        diagnostic_shape,
        per_file_sloc: BTreeMap::new(),
        touched_files: Vec::new(),
        since_ref: None,
        metrics_snapshot: json!({
            "semantic": semantic,
            "assurance": assurance,
        }),
    };
    println!("{}", serde_json::to_string_pretty(&ledger).unwrap());
}
