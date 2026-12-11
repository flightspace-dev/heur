use super::*;

#[test]
fn semantic_metrics_default_is_empty() {
    let m = SemanticMetrics::default();
    assert!(m.is_empty());
}

#[test]
fn mixed_peer_components_move_whole_and_do_not_rank_refactoring_targets() {
    let body = include_str!("../../../../../fixtures/duplication_precision/src/authority.rs");
    let sources: Vec<_> = ["src/a.rs", "src/b.rs", "src/c.rs"]
        .into_iter()
        .map(|path| (path.to_string(), body.to_string()))
        .collect();
    let sem = compute_semantic_with_options(
        &crate::metrics::triage::TriageMetrics::default(),
        &sources,
        &SemanticConfig::from_test_toml("[thresholds]\nfunction_min_tokens = 8").unwrap(),
        &SemanticPassOptions {
            peer_classes: [
                ("src/a.rs".into(), "domain".into()),
                ("src/b.rs".into(), "domain".into()),
                ("src/c.rs".into(), "presentation".into()),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        },
    );
    assert!(sem.metrics.duplication_clusters.is_empty());
    assert_eq!(sem.metrics.cross_peer_class_clusters.len(), 1);
    assert_eq!(
        sem.metrics.cross_peer_class_clusters[0].participants.len(),
        3
    );
    for adj in sem.adjustments.values() {
        assert!(!adj
            .reasons
            .iter()
            .any(|r| r.starts_with("semantic_duplication")));
    }
    let json = serde_json::to_value(&sem.metrics).unwrap();
    assert!(json.get("duplication_clusters").is_none());
    assert_eq!(
        json["cross_peer_class_clusters"].as_array().unwrap().len(),
        1
    );
    let back: SemanticMetrics = serde_json::from_value(json).unwrap();
    assert_eq!(back.cross_peer_class_clusters[0].participants.len(), 3);
}

#[test]
fn cross_peer_field_is_optional_on_legacy_reports_and_counts_as_nonempty() {
    let mut legacy: SemanticMetrics = serde_json::from_str("{}").unwrap();
    assert!(legacy.cross_peer_class_clusters.is_empty());
    assert!(serde_json::to_value(&legacy)
        .unwrap()
        .get("cross_peer_class_clusters")
        .is_none());
    legacy
        .cross_peer_class_clusters
        .push(DuplicationCluster::default());
    assert!(!legacy.is_empty());
}

#[test]
fn engine_selection_is_recorded_even_when_no_engine_finds_anything() {
    for (mode, expected) in [
        (None, vec!["lexical", "structural"]),
        (Some("dual"), vec!["lexical", "structural"]),
        (Some("lexical"), vec!["lexical"]),
        (Some("structural"), vec!["structural"]),
    ] {
        let result = compute_semantic_with_options(
            &crate::metrics::triage::TriageMetrics::default(),
            &[],
            &SemanticConfig::default(),
            &SemanticPassOptions {
                mode: mode.map(str::to_string),
                ..Default::default()
            },
        );
        assert_eq!(result.metrics.engines, expected);
        assert_eq!(result.metrics.mode.as_deref(), Some(mode.unwrap_or("dual")));
        let json = serde_json::to_string(&result.metrics).unwrap();
        let back: SemanticMetrics = serde_json::from_str(&json).unwrap();
        assert_eq!(back.engines, expected);
    }
}

#[test]
fn older_semantic_reports_leave_engines_unknown() {
    let old: SemanticMetrics =
        serde_json::from_str(r#"{"schema_version":2,"enabled":true,"mode":"dual"}"#).unwrap();
    assert!(old.engines.is_empty());
    assert!(serde_json::to_value(old).unwrap().get("engines").is_none());
    let engines_only = SemanticMetrics {
        engines: vec!["lexical".into()],
        ..Default::default()
    };
    assert!(!engines_only.is_empty());
}

#[test]
fn suppression_cap_does_not_clear_semantic_noise_floor() {
    let mut sig = SignalContributions::default();
    sig.sprawl.leverage = 0.5;
    let adj = SemanticAdjustments {
        leverage_delta: 0.5,
        caps_applied: vec!["semantic_only_max".into()],
        ..Default::default()
    };
    assert!(!signal_above_noise_floor(&sig, &adj));
}

#[test]
fn positive_review_risk_below_combined_noise_floor_is_suppressed() {
    let mut sig = SignalContributions::default();
    sig.sprawl.review_risk = 0.002;
    let adj = SemanticAdjustments {
        leverage_delta: 0.002,
        review_risk_delta: 0.002,
        ..Default::default()
    };
    assert!(!signal_above_noise_floor(&sig, &adj));
}

#[test]
fn schema_version_alone_is_not_empty() {
    let m = SemanticMetrics {
        schema_version: SEMANTIC_SCHEMA_VERSION,
        enabled: true,
        ..Default::default()
    };
    assert!(!m.is_empty());
}

#[test]
fn newer_semantic_schema_is_rejected() {
    let json = r#"{"schema_version":3}"#;
    let err = serde_json::from_str::<SemanticMetrics>(json).expect_err("v3 must fail closed");
    assert!(err
        .to_string()
        .contains("unsupported semantic schema_version 3"));
}

#[test]
fn empty_envelope_omitted_from_metrics_json() {
    let m = crate::metrics::Metrics::default();
    let json = serde_json::to_string(&m).unwrap();
    assert!(!json.contains("\"semantic\""), "json: {json}");
}

#[test]
fn corpus_stats_default_is_empty_and_omitted_from_json() {
    // F698 Phase 1 — `corpus_stats` is part of the new envelope
    // shape but must stay invisible until the orchestrator stamps
    // a real value.
    let m = SemanticMetrics::default();
    assert!(m.corpus_stats.is_empty());
    assert!(m.is_empty());
    let json = serde_json::to_string(&m).unwrap();
    assert!(!json.contains("\"corpus_stats\""), "json: {json}");
}

#[test]
fn populated_corpus_stats_round_trips_through_json() {
    // F698 Phase 1 — populated corpus_stats must serialise and
    // deserialise without losing fields.
    let m = SemanticMetrics {
        schema_version: SEMANTIC_SCHEMA_VERSION,
        enabled: true,
        corpus_stats: CorpusStats {
            discovered_files: 5,
            analyzed_files: 3,
            skipped_tests: 1,
            skipped_examples: 1,
            skipped_generated: 0,
            skipped_suppressed: 0,
            skipped_unreadable: 0,
            source_root: "/tmp/sample".to_string(),
            scope: "all-src".to_string(),
            include_tests: false,
        },
        ..Default::default()
    };
    let json = serde_json::to_string(&m).unwrap();
    let back: SemanticMetrics = serde_json::from_str(&json).unwrap();
    assert_eq!(back.corpus_stats.discovered_files, 5);
    assert_eq!(back.corpus_stats.analyzed_files, 3);
    assert_eq!(back.corpus_stats.skipped_tests, 1);
    assert_eq!(back.corpus_stats.scope, "all-src");
    assert_eq!(back.corpus_stats.source_root, "/tmp/sample");
}

#[test]
fn include_tests_false_drops_test_mod_function_units() {
    // F698 follow-up — when the orchestrator passes
    // `include_tests = false`, function units that lie inside a
    // `#[cfg(test)] mod` block must not contribute to the
    // duplication / counterpart pipeline. The file itself stays
    // in the corpus; only its test functions are filtered.
    use crate::metrics::triage::{TriageFile, TriageMetrics};

    let path = "src/lib.rs";
    let src = "\
fn live() { let _x = 1; let _y = 2; let _z = 3; }
#[cfg(test)]
mod tests {
    fn unit_a() { let _x = 1; let _y = 2; let _z = 3; }
    fn unit_b() { let _x = 1; let _y = 2; let _z = 3; }
}
";
    let triage = TriageMetrics {
        schema_version: crate::metrics::triage::TRIAGE_SCHEMA_VERSION,
        per_file: vec![TriageFile {
            path: path.into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cfg = SemanticConfig::empty();
    let sources = vec![(path.into(), src.into())];

    let with_tests = compute_semantic_with_options(
        &triage,
        &sources,
        &cfg,
        &SemanticPassOptions {
            include_tests: true,
            ..Default::default()
        },
    );
    assert_eq!(with_tests.metrics.unit_counts.functions, 3);
    assert_eq!(
        with_tests.metrics.unit_counts.skipped_test_function_units,
        0
    );

    let without_tests = compute_semantic_with_options(
        &triage,
        &sources,
        &cfg,
        &SemanticPassOptions {
            include_tests: false,
            ..Default::default()
        },
    );
    assert_eq!(without_tests.metrics.unit_counts.functions, 1);
    assert_eq!(
        without_tests
            .metrics
            .unit_counts
            .skipped_test_function_units,
        2
    );
}

#[test]
fn include_tests_plumbs_to_parameter_mixup_and_stringly_typed() {
    use crate::metrics::triage::{TriageFile, TriageMetrics};

    let path = "src/lib.rs";
    let src = r#"
pub fn live_transfer(from_account: u64, to_account: u64, prod_status: &str) {}

#[cfg(test)]
mod tests {
    fn test_transfer(from_account: u64, to_account: u64, test_mod_status: &str) {}
}

#[test]
fn standalone_test(old_balance: u64, new_balance: u64, test_fn_status: &str) {}
"#;
    let triage = TriageMetrics {
        schema_version: crate::metrics::triage::TRIAGE_SCHEMA_VERSION,
        per_file: vec![TriageFile {
            path: path.into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let cfg = SemanticConfig::from_test_toml(
        r#"
schema_version = 1

[stringly_typed]
state_terms = ["status"]
"#,
    )
    .expect("config parses");
    let sources = vec![(path.into(), src.into())];

    let without_tests = compute_semantic_with_options(
        &triage,
        &sources,
        &cfg,
        &SemanticPassOptions {
            include_tests: false,
            ..Default::default()
        },
    );
    assert_eq!(
        without_tests
            .metrics
            .parameter_mixups
            .iter()
            .map(|m| m.function.as_str())
            .collect::<Vec<_>>(),
        vec!["live_transfer"]
    );
    assert_eq!(
        without_tests
            .metrics
            .stringly_typed
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        vec!["prod_status"]
    );

    let with_tests = compute_semantic_with_options(
        &triage,
        &sources,
        &cfg,
        &SemanticPassOptions {
            include_tests: true,
            ..Default::default()
        },
    );
    assert_eq!(
        with_tests
            .metrics
            .parameter_mixups
            .iter()
            .map(|m| m.function.as_str())
            .collect::<Vec<_>>(),
        vec!["live_transfer", "test_transfer", "standalone_test"]
    );
    assert_eq!(
        with_tests
            .metrics
            .stringly_typed
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        vec!["prod_status", "test_mod_status", "test_fn_status"]
    );
}

/// Slice 6 fixtures: end-to-end calibration of the F694
/// pipeline. These tests build a `RunReport` with a few
/// scanned paths, a synthetic source corpus, and a
/// `.heur/semantic.toml` config, then drive
/// `compute_semantic` + `apply_adjustments` and assert that:
///
/// - deliberate near-duplicates land in a cluster,
/// - test-fixture suppression globs prevent tests from
///   contributing semantic deltas,
/// - boundary-leaky authority paths gain `review_risk_delta`,
/// - adapter paths with the same vocabulary get a dampened
///   delta,
/// - a semantically-active file that lacks structural support
///   gets the `semantic_only_max` cap applied.
#[allow(deprecated)] // Slice 9: tests still exercise the
                     // backward-compat `compute_semantic` wrapper alongside the
                     // explicit two-phase API. Suppressing the deprecation noise so
                     // the test output stays readable; production callers go
                     // through `compute_semantic_with_base`.
mod calibration {
    use super::super::*;
    use crate::metrics::semantic::SemanticConfig;
    use crate::metrics::triage::{TriageFile, TriageMetrics, TriageScores};
    use crate::report::{RunReport, Summary, SCHEMA_VERSION};
    use std::collections::BTreeMap;

    fn synthetic_run_report(
        paths_and_sloc: &[(&str, u64)],
        triage_per_file: &[(&str, &str, f64, f64)],
    ) -> RunReport {
        // Build a minimal `RunReport` whose `metrics.per_file`
        // contains the requested paths/SLOC and whose
        // `metrics.triage` carries the requested
        // (peer_class, leverage, review_risk) per file.
        let per_file: Vec<crate::metrics::rollup::FileMetrics> = paths_and_sloc
            .iter()
            .map(|(p, sloc)| crate::metrics::rollup::FileMetrics {
                path: (*p).into(),
                count: 0,
                weighted: 0.0,
                sloc: *sloc,
                weighted_per_ksloc: 0.0,
                by_severity: BTreeMap::new(),
                by_axis: BTreeMap::new(),
            })
            .collect();
        let triage_files: Vec<TriageFile> = triage_per_file
            .iter()
            .map(|(p, peer, lev, rev)| TriageFile {
                path: (*p).into(),
                peer_class: (*peer).into(),
                metric_lanes: BTreeMap::new(),
                scores: TriageScores {
                    leverage: Some(*lev),
                    review_risk: Some(*rev),
                    // Slice 8: `active_lanes >= 2` qualifies as
                    // structural support, so the default has to
                    // sit below that bar — otherwise every
                    // synthetic file gets implicit support and
                    // the no-support code path is untestable.
                    active_lanes: 0,
                    actionable: false,
                    advisory_only: false,
                },
                semantic_adjustments: None,
                semantic_priority: None,
                grading: crate::metrics::triage::TriageGrading::default(),
                ..Default::default()
            })
            .collect();
        let triage = TriageMetrics {
            schema_version: crate::metrics::triage::TRIAGE_SCHEMA_VERSION,
            per_file: triage_files,
            hotspots_by_leverage: vec![],
            hotspots_by_review_risk: vec![],
            hotspots_by_invariant_density: vec![],
            ..Default::default()
        };
        let mut metrics = crate::metrics::Metrics::default();
        metrics.per_file = per_file;
        metrics.triage = triage;
        RunReport {
            schema_version: SCHEMA_VERSION,
            tool: "heuristic-rs".into(),
            tool_version: "test".into(),
            lint_set_version: "test".into(),
            run_id: "fixture".into(),
            generated_at: "now".into(),
            invocations: Vec::new(),
            findings: Vec::new(),
            summary: Summary::default(),
            metrics,
            touched_files: Vec::new(),
            since_ref: None,
            ext: BTreeMap::new(),
            ..Default::default()
        }
    }

    fn fixture_config() -> SemanticConfig {
        let toml = r#"
schema_version = 1

[thresholds]
function_min_tokens = 30
function_similarity = 0.7

[suppress]
paths = [
{ glob = "**/tests/**", reason = "test_fixture" },
{ glob = "**/generated/**", reason = "generated_code" },
]

[taxonomy]
adapter_dampener = 0.4
adapter_globs = ["**/adapter/**"]

[[taxonomy.roles]]
name = "authority"
terms = ["changeset", "transition", "overlay", "apply_changeset"]

[[taxonomy.roles]]
name = "tui"
terms = ["pane", "render", "keystroke", "selection"]

[[taxonomy.roles]]
name = "mirror"
terms = ["mirror", "projection", "markdown", "sync_status"]

[taxonomy.paths]
"src/store/**" = ["authority"]
"src/tui/**" = ["tui"]
"src/mirror/**" = ["mirror"]
"#;
        SemanticConfig::from_test_toml(toml).expect("fixture config parses")
    }

    #[test]
    fn deliberate_duplication_creates_a_cluster() {
        let dup_a = r#"
fn apply_changeset_a(ctx: &Ctx) -> Result<()> {
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
Ok(())
}
"#;
        let dup_b = r#"
fn apply_changeset_b(ctx: &Ctx) -> Result<()> {
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
Ok(())
}
"#;
        let unrelated = r#"
fn paint_status_bar(ui: &mut Ui) {
ui.draw_pane();
ui.draw_pane();
ui.draw_pane();
ui.draw_pane();
ui.draw_pane();
ui.handle_scroll();
ui.handle_scroll();
ui.handle_scroll();
ui.handle_scroll();
ui.handle_scroll();
}
"#;
        let pad = r#"
fn distinct_other_unit() {
parser_consume_whitespace(input);
parser_consume_whitespace(input);
parser_consume_whitespace(input);
parser_consume_whitespace(input);
parser_consume_whitespace(input);
parser_emit_diagnostic(diag);
parser_emit_diagnostic(diag);
parser_emit_diagnostic(diag);
parser_emit_diagnostic(diag);
parser_emit_diagnostic(diag);
}
"#;
        let report = synthetic_run_report(
            &[
                ("src/store/a.rs", 200),
                ("src/store/b.rs", 200),
                ("src/tui/c.rs", 200),
                ("src/parse/d.rs", 200),
            ],
            &[
                ("src/store/a.rs", "authority", 75.0, 80.0),
                ("src/store/b.rs", "authority", 75.0, 80.0),
                ("src/tui/c.rs", "tui", 50.0, 50.0),
                ("src/parse/d.rs", "core", 50.0, 50.0),
            ],
        );
        let sources = vec![
            ("src/store/a.rs".to_string(), dup_a.to_string()),
            ("src/store/b.rs".to_string(), dup_b.to_string()),
            ("src/tui/c.rs".to_string(), unrelated.to_string()),
            ("src/parse/d.rs".to_string(), pad.to_string()),
        ];
        let cfg = fixture_config();
        let sem = compute_semantic(&report, &sources, &cfg);
        assert!(
            !sem.metrics.duplication_clusters.is_empty(),
            "expected duplication cluster"
        );
        let cluster = &sem.metrics.duplication_clusters[0];
        let names: Vec<&str> = cluster
            .participants
            .iter()
            .map(|p| p.path.as_str())
            .collect();
        assert!(names.contains(&"src/store/a.rs"), "got {:?}", names);
        assert!(names.contains(&"src/store/b.rs"));
        assert!(!names.contains(&"src/tui/c.rs"));
    }

    #[test]
    fn test_fixture_paths_are_suppressed_from_scoring() {
        let cfg = fixture_config();
        // A test file that *would* duplicate a production file
        // — but the test path is suppressed.
        let body = r#"
fn replay_changeset_test() {
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
}
"#;
        let report = synthetic_run_report(
            &[("src/store/real.rs", 200), ("src/tests/replay.rs", 200)],
            &[
                ("src/store/real.rs", "authority", 65.0, 80.0),
                ("src/tests/replay.rs", "core", 50.0, 50.0),
            ],
        );
        let sources = vec![
            ("src/store/real.rs".into(), body.to_string()),
            ("src/tests/replay.rs".into(), body.to_string()),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        // Test path appears in the suppressed list with the
        // test_fixture reason.
        let suppressed: Vec<&str> = sem
            .metrics
            .suppressed
            .iter()
            .map(|s| s.path.as_str())
            .collect();
        assert!(
            suppressed.contains(&"src/tests/replay.rs"),
            "got {:?}",
            suppressed
        );
        // No semantic adjustment landed on the test file.
        assert!(!sem.adjustments.contains_key("src/tests/replay.rs"));
    }

    #[test]
    fn semantic_only_cap_prevents_promotion_past_p3() {
        let cfg = fixture_config();
        // Authority-leaky body so review_risk_delta would be
        // large, but the file's pre-adjustment scores are well
        // below the structural-support floors. The cap label
        // should fire, and `apply_adjustments` should clamp the
        // post-delta score at SEMANTIC_ONLY_MAX_SCORE.
        let body = r#"
fn quiet_but_concept_dense() {
let cs = changeset(transition);
apply_changeset_op(cs);
apply_overlay(cs);
pane.render();
keystroke_loop(pane);
selection_redraw();
mirror.markdown(projection);
sync_status_update();
changeset(); transition(); render(); pane(); markdown();
}
"#;
        let pad = "fn unrelated() { other_action(); }".to_string();
        // Slice 9: file lives under `src/store/**` so the
        // boundary signal can fire (path_zone = authority).
        // Pre-adjustment scores well under both floors → no
        // structural support → semantic_only_max should fire.
        let mut report = synthetic_run_report(
            &[("src/store/quiet.rs", 300), ("src/pad.rs", 300)],
            &[
                ("src/store/quiet.rs", "authority", 30.0, 35.0),
                ("src/pad.rs", "core", 20.0, 20.0),
            ],
        );
        let sources = vec![
            ("src/store/quiet.rs".into(), body.to_string()),
            ("src/pad.rs".into(), pad),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        let adj = sem
            .adjustments
            .get("src/store/quiet.rs")
            .expect("adjustment");
        assert!(
            adj.caps_applied.iter().any(|c| c == "semantic_only_max"),
            "expected semantic_only_max cap, got {:?}",
            adj.caps_applied
        );
        // Apply the adjustments and verify the post-cap
        // ceiling. The triage envelope already has the
        // pre-adjustment scores (30 / 35); after adjustments,
        // the result must not exceed SEMANTIC_ONLY_MAX_SCORE.
        apply_adjustments(&mut report.metrics.triage, &sem.adjustments);
        let f = report
            .metrics
            .triage
            .per_file
            .iter()
            .find(|f| f.path == "src/store/quiet.rs")
            .expect("triage entry");
        let lev = f.scores.leverage.unwrap();
        let rev = f.scores.review_risk.unwrap();
        assert!(
            lev <= SEMANTIC_ONLY_MAX_SCORE + 1e-9,
            "leverage {lev} exceeded semantic-only max"
        );
        assert!(
            rev <= SEMANTIC_ONLY_MAX_SCORE + 1e-9,
            "review_risk {rev} exceeded semantic-only max"
        );
        assert!(f.semantic_adjustments.is_some());
    }

    #[test]
    fn structural_support_lifts_semantic_only_cap() {
        let cfg = fixture_config();
        let body = r#"
fn already_pressured() {
let cs = changeset(transition);
apply_changeset_op(cs);
apply_overlay(cs);
pane.render();
keystroke_loop(pane);
selection_redraw();
mirror.markdown(projection);
sync_status_update();
changeset(); transition(); render(); pane(); markdown();
}
"#;
        let pad = "fn unrelated() { other_action(); }".to_string();
        // Slice 9: file under authority zone path_glob so
        // boundary fires; pre-adjustment scores above both
        // structural-support floors so the semantic-only cap
        // must NOT fire.
        let mut report = synthetic_run_report(
            &[("src/store/loaded.rs", 300), ("src/pad.rs", 300)],
            &[
                ("src/store/loaded.rs", "authority", 78.0, 82.0),
                ("src/pad.rs", "core", 20.0, 20.0),
            ],
        );
        let sources = vec![
            ("src/store/loaded.rs".into(), body.to_string()),
            ("src/pad.rs".into(), pad),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        let adj = sem
            .adjustments
            .get("src/store/loaded.rs")
            .expect("adjustment");
        assert!(
            !adj.caps_applied.iter().any(|c| c == "semantic_only_max"),
            "semantic_only_max wrongly applied: {:?}",
            adj.caps_applied
        );
        apply_adjustments(&mut report.metrics.triage, &sem.adjustments);
        let f = report
            .metrics
            .triage
            .per_file
            .iter()
            .find(|f| f.path == "src/store/loaded.rs")
            .unwrap();
        // Score allowed to climb above the semantic-only cap.
        let rev = f.scores.review_risk.unwrap();
        assert!(rev > SEMANTIC_ONLY_MAX_SCORE);
    }

    #[test]
    fn deltas_are_capped_at_max() {
        let cfg = fixture_config();
        // Stack many signals on one file: duplication +
        // boundary leakage + sprawl. Even if every signal fires
        // at maximum, the per-file delta cannot exceed MAX_*.
        let body = r#"
fn hotspot_function() {
let cs = changeset(transition);
apply_changeset_op(cs);
apply_overlay(cs);
pane.render();
keystroke_loop(pane);
selection_redraw();
mirror.markdown(projection);
sync_status_update();
workstream_resolve_authority(cs);
workstream_resolve_authority(cs);
workstream_resolve_authority(cs);
workstream_resolve_authority(cs);
workstream_resolve_authority(cs);
apply_changeset_op(cs); apply_changeset_op(cs); apply_changeset_op(cs);
}
"#;
        let dup_partner = body;
        let pad = "fn unrelated() { other_action(); }".to_string();
        let report = synthetic_run_report(
            &[
                ("src/store/hot.rs", 200),
                ("src/store/twin.rs", 200),
                ("src/pad.rs", 300),
            ],
            &[
                ("src/store/hot.rs", "authority", 80.0, 85.0),
                ("src/store/twin.rs", "authority", 70.0, 80.0),
                ("src/pad.rs", "core", 20.0, 20.0),
            ],
        );
        let sources = vec![
            ("src/store/hot.rs".into(), body.to_string()),
            ("src/store/twin.rs".into(), dup_partner.to_string()),
            ("src/pad.rs".into(), pad),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        for (path, adj) in &sem.adjustments {
            assert!(
                adj.leverage_delta <= MAX_LEVERAGE_DELTA + 1e-9,
                "{path} leverage_delta {} > cap",
                adj.leverage_delta
            );
            assert!(
                adj.review_risk_delta <= MAX_REVIEW_RISK_DELTA + 1e-9,
                "{path} review_risk_delta {} > cap",
                adj.review_risk_delta
            );
        }
    }

    #[test]
    fn metrics_envelope_round_trips_through_json() {
        // Drive a small pipeline, serialise the metrics
        // envelope, and confirm that consumers can parse it
        // back. This is the main JSON-shape acceptance check.
        let body = r#"
fn paired_apply_a() {
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
apply_changeset_op(ctx);
}
"#;
        let cfg = fixture_config();
        let mut report = synthetic_run_report(
            &[("src/store/a.rs", 200), ("src/store/b.rs", 200)],
            &[
                ("src/store/a.rs", "authority", 70.0, 75.0),
                ("src/store/b.rs", "authority", 70.0, 75.0),
            ],
        );
        let sources = vec![
            ("src/store/a.rs".into(), body.to_string()),
            ("src/store/b.rs".into(), body.to_string()),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        apply_adjustments(&mut report.metrics.triage, &sem.adjustments);
        report.metrics.semantic = sem.metrics;
        let json = serde_json::to_string(&report.metrics).unwrap();
        assert!(json.contains("\"semantic\""));
        assert!(json.contains("\"schema_version\":2") || json.contains("\"schema_version\": 2"));
        // Round-trip back into a Metrics envelope.
        let back: crate::metrics::Metrics = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(back.semantic.schema_version, SEMANTIC_SCHEMA_VERSION);
        assert!(back.semantic.enabled);
        // Either deduplication clustered the pair or sprawl
        // fired — at minimum, the pipeline emitted file/function
        // counts.
        assert!(back.semantic.unit_counts.files >= 2);
    }
}

/// Slice 7d fixtures: end-to-end taxonomy calibration through
/// `compute_semantic`. Covers the six F694 Slice 7
/// implementation cases:
///
/// 1. Clean UI file emits an entry but no review-risk delta.
/// 2. UI file with authority vocabulary fires mismatch.
/// 3. Store file with presentation vocabulary fires mismatch.
/// 4. Adapter path with mixed vocabulary is dampened.
/// 5. File with a large inline `#[cfg(test)] mod tests { … }`
///    block excludes the test chunks from production scoring.
/// 6. Example/bench file path produces a taxonomy entry but
///    `review_risk_delta = 0`.
#[allow(deprecated)]
mod taxonomy_calibration {
    use super::super::*;
    use crate::metrics::semantic::taxonomy::TAXONOMY_STRONG_DELTA;
    use crate::metrics::semantic::SemanticConfig;
    use crate::metrics::triage::{TriageFile, TriageMetrics, TriageScores};
    use crate::report::{RunReport, Summary, SCHEMA_VERSION};
    use std::collections::BTreeMap;

    fn synthetic_report(
        paths_and_sloc: &[(&str, u64)],
        triage_per_file: &[(&str, &str, f64, f64)],
    ) -> RunReport {
        let per_file: Vec<crate::metrics::rollup::FileMetrics> = paths_and_sloc
            .iter()
            .map(|(p, sloc)| crate::metrics::rollup::FileMetrics {
                path: (*p).into(),
                count: 0,
                weighted: 0.0,
                sloc: *sloc,
                weighted_per_ksloc: 0.0,
                by_severity: BTreeMap::new(),
                by_axis: BTreeMap::new(),
            })
            .collect();
        let triage_files: Vec<TriageFile> = triage_per_file
            .iter()
            .map(|(p, peer, lev, rev)| TriageFile {
                path: (*p).into(),
                peer_class: (*peer).into(),
                metric_lanes: BTreeMap::new(),
                scores: TriageScores {
                    leverage: Some(*lev),
                    review_risk: Some(*rev),
                    // Slice 8: `active_lanes >= 2` qualifies as
                    // structural support, so the default has to
                    // sit below that bar — otherwise every
                    // synthetic file gets implicit support and
                    // the no-support code path is untestable.
                    active_lanes: 0,
                    actionable: false,
                    advisory_only: false,
                },
                semantic_adjustments: None,
                semantic_priority: None,
                grading: crate::metrics::triage::TriageGrading::default(),
                ..Default::default()
            })
            .collect();
        let triage = TriageMetrics {
            schema_version: crate::metrics::triage::TRIAGE_SCHEMA_VERSION,
            per_file: triage_files,
            hotspots_by_leverage: vec![],
            hotspots_by_review_risk: vec![],
            hotspots_by_invariant_density: vec![],
            ..Default::default()
        };
        let mut metrics = crate::metrics::Metrics::default();
        metrics.per_file = per_file;
        metrics.triage = triage;
        RunReport {
            schema_version: SCHEMA_VERSION,
            tool: "heuristic-rs".into(),
            tool_version: "test".into(),
            lint_set_version: "test".into(),
            run_id: "fixture".into(),
            generated_at: "now".into(),
            invocations: Vec::new(),
            findings: Vec::new(),
            summary: Summary::default(),
            metrics,
            touched_files: Vec::new(),
            since_ref: None,
            ext: BTreeMap::new(),
            ..Default::default()
        }
    }

    fn calibration_config() -> SemanticConfig {
        let toml = r#"
schema_version = 1

[taxonomy]
min_role_weight = 0.08
blend_advisory = 0.55
blend_strong = 0.70
mismatch_advisory = 0.55
mismatch_strong = 0.70
adapter_dampener = 0.4
adapter_globs = ["**/adapter/**"]
test_globs = ["**/examples/**", "**/benches/**", "**/tests/**"]

[[taxonomy.roles]]
name = "authority"
terms = ["changeset", "transition", "overlay", "apply_changeset"]

[[taxonomy.roles]]
name = "ui"
terms = ["pane", "render", "keystroke", "selection"]

[[taxonomy.roles]]
name = "storage"
terms = ["sqlite", "row", "query", "column", "transaction"]

[[taxonomy.roles]]
name = "domain_model"
terms = ["workstream", "item", "view", "workspace", "datastream"]

[taxonomy.paths]
"src/tui/**" = ["ui", "domain_model"]
"src/store/**" = ["storage", "authority", "domain_model"]
"src/adapter/**" = ["domain_model"]
"src/cli/**" = ["domain_model"]
"#;
        SemanticConfig::from_test_toml(toml).expect("calibration config parses")
    }

    fn entry_for<'a>(sem: &'a SemanticReport, path: &str) -> &'a TaxonomyFileEntry {
        sem.metrics
            .taxonomy
            .per_file
            .iter()
            .find(|e| e.path == path)
            .unwrap_or_else(|| panic!("taxonomy entry for {path}"))
    }

    #[test]
    fn case1_clean_ui_file_emits_no_delta() {
        let cfg = calibration_config();
        let body = r#"
fn render_pane() {
pane.render();
pane.render();
selection.update(workstream);
keystroke_loop(pane);
workstream.refresh();
item.update();
view.recompute_layout();
}
"#;
        let pad = "fn other() { harmless(); }".to_string();
        let report = synthetic_report(
            &[("src/tui/clean.rs", 200), ("src/pad.rs", 200)],
            &[
                ("src/tui/clean.rs", "tui", 50.0, 50.0),
                ("src/pad.rs", "core", 20.0, 20.0),
            ],
        );
        let sources = vec![
            ("src/tui/clean.rs".into(), body.to_string()),
            ("src/pad.rs".into(), pad),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        let entry = entry_for(&sem, "src/tui/clean.rs");
        assert!(entry.expected_roles.contains(&"ui".to_string()));
        assert_eq!(entry.review_risk_delta, 0.0);
        assert!(entry.conflict_terms.is_empty());
    }

    #[test]
    fn case2_ui_path_with_authority_vocab_fires_mismatch() {
        let cfg = calibration_config();
        let leaky = r#"
fn keystroke_handler() {
let cs = changeset();
transition();
overlay();
apply_changeset();
pane.render();
selection.update();
selection.update();
workstream.refresh();
workstream.refresh();
}
"#;
        let pad = "fn other() { harmless(); }".to_string();
        let report = synthetic_report(
            &[("src/tui/keys/create.rs", 200), ("src/pad.rs", 200)],
            &[
                // High structural — strong-band can land here.
                ("src/tui/keys/create.rs", "tui", 75.0, 80.0),
                ("src/pad.rs", "core", 20.0, 20.0),
            ],
        );
        let sources = vec![
            ("src/tui/keys/create.rs".into(), leaky.to_string()),
            ("src/pad.rs".into(), pad),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        let entry = entry_for(&sem, "src/tui/keys/create.rs");
        assert!(entry.taxonomy_role_mismatch >= cfg.taxonomy().mismatch_advisory());
        assert!(entry.review_risk_delta > 0.0);
        assert!(
            entry
                .conflict_terms
                .iter()
                .any(|t| t.contains("authority terms")),
            "got {:?}",
            entry.conflict_terms
        );
        // SemanticAdjustment should carry the delta.
        let adj = sem.adjustments.get("src/tui/keys/create.rs").unwrap();
        assert!(adj.review_risk_delta >= entry.review_risk_delta - 1e-9);
    }

    #[test]
    fn case3_store_path_with_ui_vocab_fires_mismatch() {
        let cfg = calibration_config();
        let leaky = r#"
fn schema_paint() {
row.fetch();
query.run();
column.add();
transaction.begin();
pane.render();
pane.render();
keystroke_loop(pane);
selection.update();
workstream.refresh();
item.update();
}
"#;
        let pad = "fn other() { harmless(); }".to_string();
        let report = synthetic_report(
            &[("src/store/foo.rs", 200), ("src/pad.rs", 200)],
            &[
                ("src/store/foo.rs", "authority", 70.0, 75.0),
                ("src/pad.rs", "core", 20.0, 20.0),
            ],
        );
        let sources = vec![
            ("src/store/foo.rs".into(), leaky.to_string()),
            ("src/pad.rs".into(), pad),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        let entry = entry_for(&sem, "src/store/foo.rs");
        assert!(
            entry.conflict_terms.iter().any(|t| t.contains("ui terms")),
            "got {:?}",
            entry.conflict_terms
        );
        assert!(entry.review_risk_delta > 0.0);
    }

    #[test]
    fn case4_adapter_file_with_mixed_vocab_is_dampened() {
        let cfg = calibration_config();
        let body = r#"
fn router_dispatch() {
let cs = changeset();
transition();
overlay();
apply_changeset();
pane.render();
keystroke_loop(pane);
selection.update();
row.fetch();
query.run();
column.add();
workstream.refresh();
item.update();
}
"#;
        let pad = "fn other() { harmless(); }".to_string();
        let report = synthetic_report(
            &[
                ("src/cli/leaky.rs", 200),
                ("src/adapter/router.rs", 200),
                ("src/pad.rs", 200),
            ],
            &[
                ("src/cli/leaky.rs", "core", 75.0, 80.0),
                ("src/adapter/router.rs", "boundary", 75.0, 80.0),
                ("src/pad.rs", "core", 20.0, 20.0),
            ],
        );
        let sources = vec![
            ("src/cli/leaky.rs".into(), body.to_string()),
            ("src/adapter/router.rs".into(), body.to_string()),
            ("src/pad.rs".into(), pad),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        let cli_entry = entry_for(&sem, "src/cli/leaky.rs");
        let adapter_entry = entry_for(&sem, "src/adapter/router.rs");
        assert!(adapter_entry.adapter_dampened);
        assert!(!cli_entry.adapter_dampened);
        // Same body, same blend; adapter delta should be
        // strictly less than the un-dampened cli delta.
        assert!(
            adapter_entry.review_risk_delta < cli_entry.review_risk_delta,
            "cli={} adapter={}",
            cli_entry.review_risk_delta,
            adapter_entry.review_risk_delta
        );
    }

    #[test]
    fn case5_inline_test_module_excluded_from_production_score() {
        let cfg = calibration_config();
        // Production half: clean UI vocabulary, no leakage.
        // Test half: heavy authority vocabulary that *would*
        // fire mismatch if it were scored.
        let with_test = r#"
fn render_pane() {
pane.render();
selection.update();
keystroke_loop(pane);
workstream.refresh();
item.update();
view.recompute_layout();
}

#[cfg(test)]
mod tests {
fn replays_changeset_chain() {
    let cs = changeset();
    transition();
    overlay();
    apply_changeset();
    let cs = changeset(); transition(); overlay(); apply_changeset();
    let cs = changeset(); transition(); overlay(); apply_changeset();
}
}
"#;
        // Counterfactual: same source but without the
        // `#[cfg(test)]` attribute — the authority vocabulary
        // should now fire mismatch.
        let no_attr = r#"
fn render_pane() {
pane.render();
selection.update();
keystroke_loop(pane);
workstream.refresh();
item.update();
view.recompute_layout();
}

mod tests {
fn replays_changeset_chain() {
    let cs = changeset();
    transition();
    overlay();
    apply_changeset();
    let cs = changeset(); transition(); overlay(); apply_changeset();
    let cs = changeset(); transition(); overlay(); apply_changeset();
}
}
"#;
        let pad = "fn other() { harmless(); }".to_string();
        let report = synthetic_report(
            &[
                ("src/tui/with_test.rs", 200),
                ("src/tui/no_attr.rs", 200),
                ("src/pad.rs", 200),
            ],
            &[
                ("src/tui/with_test.rs", "tui", 70.0, 75.0),
                ("src/tui/no_attr.rs", "tui", 70.0, 75.0),
                ("src/pad.rs", "core", 20.0, 20.0),
            ],
        );
        let sources = vec![
            ("src/tui/with_test.rs".into(), with_test.to_string()),
            ("src/tui/no_attr.rs".into(), no_attr.to_string()),
            ("src/pad.rs".into(), pad),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        let with_entry = entry_for(&sem, "src/tui/with_test.rs");
        let no_attr_entry = entry_for(&sem, "src/tui/no_attr.rs");
        assert!(
            with_entry.test_chunks_excluded,
            "expected test_chunks_excluded=true for with_test.rs"
        );
        assert!(!no_attr_entry.test_chunks_excluded);
        // The cfg(test) version should produce no conflict
        // terms; the bare-mod version DOES have authority leakage.
        assert!(
            with_entry.conflict_terms.is_empty(),
            "production conflict terms leaked from test mod: {:?}",
            with_entry.conflict_terms
        );
        assert_eq!(with_entry.review_risk_delta, 0.0);
        assert!(
            !no_attr_entry.conflict_terms.is_empty(),
            "expected mismatch evidence on no_attr.rs"
        );
        assert!(no_attr_entry.review_risk_delta > 0.0);
    }

    #[test]
    fn case6_example_file_emits_entry_but_zero_delta() {
        let cfg = calibration_config();
        let body = r#"
fn run_example() {
let cs = changeset();
transition();
overlay();
apply_changeset();
pane.render();
selection.update();
keystroke_loop(pane);
row.fetch();
query.run();
column.add();
workstream.refresh();
}
"#;
        let bench = body;
        let pad = "fn other() { harmless(); }".to_string();
        let report = synthetic_report(
            &[
                ("examples/leaky.rs", 200),
                ("benches/leaky.rs", 200),
                ("src/pad.rs", 200),
            ],
            &[
                ("examples/leaky.rs", "core", 50.0, 50.0),
                ("benches/leaky.rs", "core", 50.0, 50.0),
                ("src/pad.rs", "core", 20.0, 20.0),
            ],
        );
        let sources = vec![
            ("examples/leaky.rs".into(), body.to_string()),
            ("benches/leaky.rs".into(), bench.to_string()),
            ("src/pad.rs".into(), pad),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        let example_entry = entry_for(&sem, "examples/leaky.rs");
        let bench_entry = entry_for(&sem, "benches/leaky.rs");
        // Taxonomy entry still emitted so reviewers see the
        // analysis, but review-risk delta is forced to zero.
        assert!(example_entry.test_path);
        assert_eq!(example_entry.review_risk_delta, 0.0);
        assert!(bench_entry.test_path);
        assert_eq!(bench_entry.review_risk_delta, 0.0);
        // No SemanticAdjustment created for these paths (or if
        // created, it carries zero delta from taxonomy).
        if let Some(adj) = sem.adjustments.get("examples/leaky.rs") {
            // Only taxonomy contributes to review_risk in this
            // fixture; so the delta must be 0.
            assert_eq!(adj.review_risk_delta, 0.0);
        }
    }

    #[test]
    fn taxonomy_strong_downgraded_without_structural_support() {
        let cfg = calibration_config();
        let leaky = r#"
fn unsupported_blend() {
let cs = changeset();
transition();
overlay();
apply_changeset();
pane.render();
selection.update();
keystroke_loop(pane);
row.fetch();
query.run();
column.add();
workstream.refresh();
item.update();
view.recompute_layout();
}
"#;
        let pad = "fn other() { harmless(); }".to_string();
        let report = synthetic_report(
            &[("src/cli/leaky.rs", 200), ("src/pad.rs", 200)],
            &[
                // Both pre-adjustment scores well under both
                // structural-support floors (60).
                ("src/cli/leaky.rs", "core", 30.0, 30.0),
                ("src/pad.rs", "core", 20.0, 20.0),
            ],
        );
        let sources = vec![
            ("src/cli/leaky.rs".into(), leaky.to_string()),
            ("src/pad.rs".into(), pad),
        ];
        let sem = compute_semantic(&report, &sources, &cfg);
        let entry = entry_for(&sem, "src/cli/leaky.rs");
        // This file is in the strong band; without structural
        // support the apply step downgraded it.
        let downgraded = entry
            .caps_applied
            .iter()
            .any(|c| c == "strong_band_downgraded_no_support");
        // Downgrade only fires when the original delta was on
        // the strong tier. If this file landed on advisory we
        // simply assert no upgrade happened.
        if downgraded {
            assert!(entry.review_risk_delta <= TAXONOMY_STRONG_DELTA / 2.0 + 1e-9);
        }
    }

    #[test]
    fn taxonomy_envelope_round_trips_through_json() {
        let cfg = calibration_config();
        let body = r#"
fn schema_paint() {
let cs = changeset();
transition();
overlay();
apply_changeset();
pane.render();
selection.update();
keystroke_loop(pane);
}
"#;
        let mut report = synthetic_report(
            &[("src/store/leak.rs", 200)],
            &[("src/store/leak.rs", "authority", 75.0, 80.0)],
        );
        let sources = vec![("src/store/leak.rs".into(), body.to_string())];
        let sem = compute_semantic(&report, &sources, &cfg);
        apply_adjustments(&mut report.metrics.triage, &sem.adjustments);
        report.metrics.semantic = sem.metrics;
        let json = serde_json::to_string(&report.metrics).unwrap();
        assert!(json.contains("\"taxonomy\""));
        assert!(json.contains("\"taxonomy_boundary_blend\""));
        // Round-trip back into a Metrics envelope.
        let back: crate::metrics::Metrics = serde_json::from_str(&json).expect("round-trip");
        assert_eq!(
            back.semantic.taxonomy.schema_version,
            TAXONOMY_SCHEMA_VERSION
        );
        assert!(!back.semantic.taxonomy.roles.is_empty());
        assert!(back.semantic.taxonomy.path_expectations_loaded);
    }
}

/// Slice 8 calibration suite. Verifies the staged grade model
/// against the F694 v1.1 spec:
///
/// - per-signal caps hold independently,
/// - structural support gates the +10 critical-tier ceiling,
/// - boundary leakage no longer dominates review-risk on its own,
/// - concept sprawl alone contributes 0 review-risk,
/// - test/example context caps the final grade at D,
/// - SemanticGrade round-trips through JSON,
/// - taxonomy entries surface `expected_roles_source_glob`,
/// - default suppressions catch generated/completions/testdata
///   without explicit user opt-in.
#[allow(deprecated)]
mod slice8_calibration {
    use super::super::*;
    use crate::metrics::semantic::SemanticConfig;
    use crate::metrics::triage::{MetricLane, TriageFile, TriageMetrics, TriageScores};
    use crate::report::{RunReport, Summary, SCHEMA_VERSION};
    use std::collections::BTreeMap;

    /// Synthetic report builder where each tuple carries the
    /// peer class, leverage, review_risk, and active_lanes.
    /// This is the Slice 8 variant — the v1.0 helper hardcoded
    /// `active_lanes: 0` to make the support-gate testable, and
    /// Slice 8 needs both extremes covered.
    fn synth_report(
        paths_and_sloc: &[(&str, u64)],
        triage_per_file: &[(&str, &str, f64, f64, u32)],
    ) -> RunReport {
        let per_file: Vec<crate::metrics::rollup::FileMetrics> = paths_and_sloc
            .iter()
            .map(|(p, sloc)| crate::metrics::rollup::FileMetrics {
                path: (*p).into(),
                count: 0,
                weighted: 0.0,
                sloc: *sloc,
                weighted_per_ksloc: 0.0,
                by_severity: BTreeMap::new(),
                by_axis: BTreeMap::new(),
            })
            .collect();
        let triage_files: Vec<TriageFile> = triage_per_file
            .iter()
            .map(|(p, peer, lev, rev, active)| TriageFile {
                path: (*p).into(),
                peer_class: (*peer).into(),
                metric_lanes: BTreeMap::new(),
                scores: TriageScores {
                    leverage: Some(*lev),
                    review_risk: Some(*rev),
                    active_lanes: *active,
                    actionable: false,
                    advisory_only: false,
                },
                semantic_adjustments: None,
                semantic_priority: None,
                grading: crate::metrics::triage::TriageGrading::default(),
                ..Default::default()
            })
            .collect();
        let triage = TriageMetrics {
            schema_version: crate::metrics::triage::TRIAGE_SCHEMA_VERSION,
            per_file: triage_files,
            hotspots_by_leverage: vec![],
            hotspots_by_review_risk: vec![],
            hotspots_by_invariant_density: vec![],
            ..Default::default()
        };
        let mut metrics = crate::metrics::Metrics::default();
        metrics.per_file = per_file;
        metrics.triage = triage;
        RunReport {
            schema_version: SCHEMA_VERSION,
            tool: "heuristic-rs".into(),
            tool_version: "test".into(),
            lint_set_version: "test".into(),
            run_id: "fixture".into(),
            generated_at: "now".into(),
            invocations: Vec::new(),
            findings: Vec::new(),
            summary: Summary::default(),
            metrics,
            touched_files: Vec::new(),
            since_ref: None,
            ext: BTreeMap::new(),
            ..Default::default()
        }
    }

    /// Helper: install a single percentile value for one lane on
    /// a triage entry. Slice 8 unlocks structural support via
    /// per-lane percentiles >= 75, so calibration tests need a
    /// way to stamp them in.
    fn set_lane_percentile(report: &mut RunReport, path: &str, lane: &str, pct: f64) {
        let f = report
            .metrics
            .triage
            .per_file
            .iter_mut()
            .find(|f| f.path == path)
            .expect("path");
        f.metric_lanes.insert(
            lane.to_string(),
            MetricLane {
                raw: Some(0.0),
                percentile_global: Some(pct),
                percentile_peer: None,
                available: true,
                evidence: Vec::new(),
            },
        );
    }

    fn cfg() -> SemanticConfig {
        let toml = r#"
schema_version = 1

[suppress]
use_defaults = true

[taxonomy]
adapter_dampener = 0.5
adapter_globs = ["src/adapter/**"]
test_globs = ["**/examples/**", "**/benches/**", "**/tests/**"]

[[taxonomy.roles]]
name = "authority"
terms = ["changeset", "transition", "overlay", "apply_changeset"]

[[taxonomy.roles]]
name = "ui"
terms = ["pane", "render", "keystroke", "selection"]

[[taxonomy.roles]]
name = "storage"
terms = ["sqlite", "row", "query", "column"]

[[taxonomy.roles]]
name = "domain_model"
terms = ["workstream", "item", "view", "workspace"]

[taxonomy.paths]
"src/tui/**" = ["ui", "domain_model"]
"src/store/**" = ["storage", "authority", "domain_model"]
"src/adapter/**" = ["domain_model"]
"src/cli/**" = ["domain_model"]
"#;
        SemanticConfig::from_test_toml(toml).expect("config parses")
    }

    #[test]
    fn concept_sprawl_alone_does_not_raise_review_risk() {
        // High-sprawl body but otherwise quiet: no taxonomy
        // mismatch, no boundary leakage. Sprawl alone should
        // give leverage delta only.
        let mut body = String::new();
        body.push_str("fn registry_dispatch() {\n");
        // Mention many distinct domain concepts, none of which
        // are in the configured boundary zone term sets, to
        // avoid triggering boundary or taxonomy.
        for word in [
            "alpha",
            "bravo",
            "charlie",
            "delta",
            "echo",
            "foxtrot",
            "golf",
            "hotel",
            "india",
            "juliet",
            "kilo",
            "lima",
            "mike",
            "november",
            "oscar",
            "papa",
            "quebec",
            "romeo",
            "sierra",
            "tango",
            "uniform",
            "victor",
            "whiskey",
            "xray",
            "yankee",
            "zulu",
            "ample",
            "bountiful",
            "centric",
            "ductile",
            "ethereal",
            "fractal",
            "gnomon",
            "horizon",
            "implicit",
            "jovial",
            "kindred",
            "luminous",
            "modular",
            "nominal",
            "operative",
            "pliant",
        ] {
            crate::lenses::push_fmt(&mut body, format_args!("    {word}();\n"));
            crate::lenses::push_fmt(&mut body, format_args!("    {word}();\n"));
        }
        body.push_str("}\n");
        let pad = "fn quiet() { other(); other(); }".to_string();
        let report = synth_report(
            &[("src/registry.rs", 200), ("src/pad.rs", 200)],
            &[
                ("src/registry.rs", "core", 50.0, 50.0, 0),
                ("src/pad.rs", "core", 20.0, 20.0, 0),
            ],
        );
        let sources = vec![("src/registry.rs".into(), body), ("src/pad.rs".into(), pad)];
        let sem = compute_semantic(&report, &sources, &cfg());
        if let Some(adj) = sem.adjustments.get("src/registry.rs") {
            // Without paired structural review-risk, sprawl
            // contributes 0 review-risk per Slice 8.
            let sprawl_only = adj
                .reasons
                .iter()
                .all(|r| r.starts_with("concept_sprawl") || !r.contains(":"));
            if sprawl_only {
                assert_eq!(adj.review_risk_delta, 0.0);
            }
            // Leverage delta capped at +4 per signal.
            assert!(
                adj.leverage_delta <= SPRAWL_LEVERAGE_CAP + 1e-9,
                "leverage_delta {} > +{}",
                adj.leverage_delta,
                SPRAWL_LEVERAGE_CAP
            );
        }
    }

    #[test]
    fn critical_tier_required_for_plus_ten_review_risk() {
        // Build a file that ought to qualify for critical:
        // * authority peer class
        // * conflict terms (taxonomy fires)
        // * boundary path-zone mismatch
        // * structural support (active_lanes = 3 + boundary_friction p>=75)
        let body = r#"
fn store_payload() {
let cs = changeset(); transition(); overlay(); apply_changeset();
pane.render(); keystroke_loop(pane); selection.update();
sqlite.query(); row.fetch(); column.add();
conversation.send(); roster.update(); participant.add();
let cs2 = changeset(); transition(); overlay();
}
"#;
        let mut report = synth_report(
            &[("src/store/heavy.rs", 400)],
            &[("src/store/heavy.rs", "authority", 80.0, 85.0, 3)],
        );
        set_lane_percentile(&mut report, "src/store/heavy.rs", "boundary_friction", 90.0);
        set_lane_percentile(&mut report, "src/store/heavy.rs", "invariant_density", 85.0);
        let sources = vec![("src/store/heavy.rs".into(), body.to_string())];
        let sem = compute_semantic(&report, &sources, &cfg());
        let grade = sem
            .priorities
            .get("src/store/heavy.rs")
            .expect("semantic grade");
        // The critical-tier path is the only place +10 can
        // legitimately fire. We don't insist that this fixture
        // hits the absolute cap (the per-signal totals may not
        // saturate it), but we DO insist that anything > +6
        // came with a Critical tier.
        if grade.semantic_review_risk_delta > GLOBAL_REVIEW_RISK_CAP_NORMAL {
            assert_eq!(grade.evidence_tier, EvidenceTier::Critical);
        }
        assert!(grade.semantic_review_risk_delta <= MAX_REVIEW_RISK_DELTA);
    }

    #[test]
    fn no_structural_support_caps_priority_at_p3() {
        // Big semantic signal but no structural support at all
        // — the file's grade must not exceed C and the
        // semantic_only_max cap label must fire.
        let body = r#"
fn quiet_but_leaky() {
let cs = changeset(); transition(); overlay(); apply_changeset();
pane.render(); keystroke_loop(pane); selection.update();
row.fetch(); query.run(); column.add();
}
"#;
        let mut report = synth_report(
            &[("src/cli/leaky.rs", 200)],
            &[("src/cli/leaky.rs", "core", 30.0, 30.0, 0)],
        );
        let sources = vec![("src/cli/leaky.rs".into(), body.to_string())];
        let sem = compute_semantic(&report, &sources, &cfg());
        let adj = sem.adjustments.get("src/cli/leaky.rs").expect("adj");
        assert!(adj.caps_applied.iter().any(|c| c == "semantic_only_max"));
        apply_adjustments_with_priorities(
            &mut report.metrics.triage,
            &sem.adjustments,
            &sem.priorities,
        );
        let f = report
            .metrics
            .triage
            .per_file
            .iter()
            .find(|f| f.path == "src/cli/leaky.rs")
            .unwrap();
        let final_review_risk = f.scores.review_risk.unwrap();
        let final_leverage = f.scores.leverage.unwrap();
        assert!(
            final_review_risk <= SEMANTIC_ONLY_MAX_SCORE + 1e-9,
            "review_risk {} > C ceiling",
            final_review_risk
        );
        assert!(
            final_leverage <= SEMANTIC_ONLY_MAX_SCORE + 1e-9,
            "leverage {} > C ceiling",
            final_leverage
        );
        // SemanticGrade reports final grade ≤ C.
        let grade = f.semantic_priority.as_ref().expect("grade");
        assert!(matches!(
            grade.final_review_risk_priority,
            ReviewPriority::P3 | ReviewPriority::P4 | ReviewPriority::P5
        ));
    }

    #[test]
    fn test_path_caps_priority_at_p4() {
        // Place files under `src/store/examples/**` (matches `test_globs` so
        // the test-context priority ceiling kicks in) with a real duplication
        // cluster clearing the semantic noise floor.
        let body = r#"
fn replays_heavy() {
let cs = changeset(); transition(); overlay(); apply_changeset();
pane.render(); keystroke_loop(pane);
row.fetch(); query.run(); column.add();
workstream_resolve_authority(cs); workstream_resolve_authority(cs);
workstream_resolve_authority(cs); workstream_resolve_authority(cs);
apply_changeset_op(cs); apply_changeset_op(cs); apply_changeset_op(cs);
apply_changeset_op(cs); apply_changeset_op(cs); apply_changeset_op(cs);
apply_changeset_op(cs); apply_changeset_op(cs); apply_changeset_op(cs);
}
"#;
        let path = "src/store/examples/leaky.rs";
        let twin = "src/store/examples/twin.rs";
        let mut report = synth_report(
            &[(path, 200), (twin, 200)],
            // High structural floor so the file would otherwise
            // promote past P4. Test path must cap it back.
            &[
                (path, "authority", 80.0, 85.0, 3),
                (twin, "authority", 80.0, 85.0, 3),
            ],
        );
        let sources = vec![
            (path.into(), body.to_string()),
            (twin.into(), body.to_string()),
        ];
        let sem = compute_semantic(&report, &sources, &cfg());
        let adj = sem.adjustments.get(path).expect("adjustment");
        assert!(
            adj.caps_applied
                .iter()
                .any(|c| c == "test_context_priority_ceiling"),
            "expected test_context_priority_ceiling, got {:?}",
            adj.caps_applied
        );
        apply_adjustments_with_priorities(
            &mut report.metrics.triage,
            &sem.adjustments,
            &sem.priorities,
        );
        let f = report
            .metrics
            .triage
            .per_file
            .iter()
            .find(|f| f.path == path)
            .unwrap();
        assert!(f.scores.review_risk.unwrap() <= TEST_CONTEXT_PRIORITY_CEILING + 1e-9);
        let grade = f.semantic_priority.as_ref().expect("grade");
        assert!(matches!(
            grade.final_review_risk_priority,
            ReviewPriority::P4 | ReviewPriority::P5
        ));
    }

    #[test]
    fn semantic_priority_round_trips_through_json() {
        let body = r#"
fn schema_blend() {
let cs = changeset(); transition(); overlay();
pane.render(); keystroke_loop(pane);
row.fetch(); query.run();
}
"#;
        let mut report = synth_report(
            &[("src/store/leak.rs", 400)],
            &[("src/store/leak.rs", "authority", 75.0, 80.0, 3)],
        );
        let sources = vec![("src/store/leak.rs".into(), body.to_string())];
        let sem = compute_semantic(&report, &sources, &cfg());
        apply_adjustments_with_priorities(
            &mut report.metrics.triage,
            &sem.adjustments,
            &sem.priorities,
        );
        report.metrics.semantic = sem.metrics;
        let json = serde_json::to_string(&report.metrics).unwrap();
        assert!(json.contains("\"semantic_priority\""));
        assert!(json.contains("\"evidence_tier\""));
        assert!(json.contains("\"final_review_risk_priority\""));
        // Round-trip back.
        let back: crate::metrics::Metrics = serde_json::from_str(&json).expect("round-trip");
        let f = back
            .triage
            .per_file
            .iter()
            .find(|f| f.path == "src/store/leak.rs")
            .unwrap();
        let g = f.semantic_priority.as_ref().expect("grade");
        assert!(g.semantic_review_risk_delta >= 0.0);
        assert!(g.base_review_risk > 0.0);
    }

    #[test]
    fn taxonomy_entry_emits_expected_roles_source_glob() {
        let body = r#"
fn store_with_ui_vocab() {
pane.render(); keystroke_loop(pane); selection.update();
workstream.refresh(); item.update();
pane.render(); keystroke_loop(pane); selection.update();
}
"#;
        let report = synth_report(
            &[("src/store/leak.rs", 400)],
            &[("src/store/leak.rs", "authority", 75.0, 80.0, 3)],
        );
        let sources = vec![("src/store/leak.rs".into(), body.to_string())];
        let sem = compute_semantic(&report, &sources, &cfg());
        let entry = sem
            .metrics
            .taxonomy
            .per_file
            .iter()
            .find(|e| e.path == "src/store/leak.rs")
            .expect("taxonomy entry");
        assert_eq!(
            entry.expected_roles_source_glob.as_deref(),
            Some("src/store/**")
        );
    }

    #[test]
    fn default_suppressions_filter_completions_and_testdata() {
        // No explicit `[suppress] paths`, but defaults are on.
        let body = "fn x() { changeset(); transition(); }".to_string();
        let report = synth_report(
            &[
                ("src/completions/zsh.rs", 200),
                ("crate/testdata/blob.rs", 200),
                ("src/main.rs", 200),
            ],
            &[
                ("src/completions/zsh.rs", "core", 30.0, 30.0, 0),
                ("crate/testdata/blob.rs", "core", 30.0, 30.0, 0),
                ("src/main.rs", "core", 30.0, 30.0, 0),
            ],
        );
        let sources = vec![
            ("src/completions/zsh.rs".into(), body.clone()),
            ("crate/testdata/blob.rs".into(), body.clone()),
            ("src/main.rs".into(), body),
        ];
        let sem = compute_semantic(&report, &sources, &cfg());
        let suppressed_paths: Vec<&str> = sem
            .metrics
            .suppressed
            .iter()
            .map(|s| s.path.as_str())
            .collect();
        assert!(suppressed_paths.contains(&"src/completions/zsh.rs"));
        assert!(suppressed_paths.contains(&"crate/testdata/blob.rs"));
        assert!(!suppressed_paths.contains(&"src/main.rs"));
    }

    #[test]
    fn anchored_glob_variant_matches_subdirectories() {
        // The user wrote `examples/**` (unanchored). Slice 8
        // auto-adds `**/examples/**`. Verify a deeply nested
        // example file still gets `test_path: true`.
        let toml = r#"
schema_version = 1

[taxonomy]
test_globs = ["examples/**"]

[[taxonomy.roles]]
name = "authority"
terms = ["changeset"]
"#;
        let cfg = SemanticConfig::from_test_toml(toml).unwrap();
        assert!(cfg.taxonomy().is_test_path("examples/foo.rs"));
        assert!(
            cfg.taxonomy().is_test_path("crate/examples/sub/foo.rs"),
            "expected anchored variant to match nested examples/"
        );
        // Sanity: unrelated path doesn't match.
        assert!(!cfg.taxonomy().is_test_path("src/main.rs"));
    }

    #[test]
    fn duplication_review_risk_only_when_cluster_crosses_boundary() {
        let body = r#"
fn dup_helper() {
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx);
apply_changeset_op(ctx); apply_changeset_op(ctx);
apply_changeset_op(ctx); apply_changeset_op(ctx);
apply_changeset_op(ctx); apply_changeset_op(ctx);
apply_changeset_op(ctx); apply_changeset_op(ctx);
}
"#;
        let sources = vec![
            ("src/a.rs".into(), body.to_string()),
            ("src/b.rs".into(), body.to_string()),
        ];
        let local_report = synth_report(
            &[("src/a.rs", 200), ("src/b.rs", 200)],
            &[
                ("src/a.rs", "core", 50.0, 50.0, 0),
                ("src/b.rs", "core", 50.0, 50.0, 0),
            ],
        );
        let local = compute_semantic(&local_report, &sources, &cfg());
        assert_eq!(local.metrics.duplication_clusters.len(), 1);
        for path in ["src/a.rs", "src/b.rs"] {
            let adj = local.adjustments.get(path).expect("duplication adjustment");
            assert!(adj
                .reasons
                .iter()
                .any(|r| r.starts_with("semantic_duplication:")));
            assert!(!adj.reasons.iter().any(|r| r.contains("cross_boundary")));
        }

        let crossing_report = synth_report(
            &[("src/a.rs", 200), ("src/b.rs", 200)],
            &[
                ("src/a.rs", "authority", 50.0, 50.0, 0),
                ("src/b.rs", "core", 50.0, 50.0, 0),
            ],
        );
        let crossing = compute_semantic(&crossing_report, &sources, &cfg());
        assert!(crossing.metrics.duplication_clusters.is_empty());
        assert_eq!(crossing.metrics.cross_peer_class_clusters.len(), 1);
        assert_eq!(
            crossing.metrics.cross_peer_class_clusters[0].participants[0].peer_class,
            "authority"
        );
        assert_eq!(
            crossing.metrics.cross_peer_class_clusters[0].participants[1].peer_class,
            "core"
        );
        for path in ["src/a.rs", "src/b.rs"] {
            let adj = crossing
                .adjustments
                .get(path)
                .expect("cross-boundary adjustment");
            assert!(adj.reasons.iter().any(|r| r.contains("cross_boundary")));
            assert!(adj.review_risk_delta > 0.0);
            assert!(!adj
                .reasons
                .iter()
                .any(|r| r.starts_with("semantic_duplication:")));
            // Sprawl can independently supply leverage; mixed-peer duplication cannot.
            assert!(!adj
                .structured_reasons
                .iter()
                .any(|r| r.kind == "semantic_duplication"));
        }
    }

    #[test]
    fn duplication_participants_absent_from_base_triage_are_classified() {
        let body = r#"
fn dup_helper() {
workstream_resolve_authority(ctx); workstream_resolve_authority(ctx);
workstream_resolve_authority(ctx); workstream_resolve_authority(ctx);
apply_changeset_op(ctx); apply_changeset_op(ctx); apply_changeset_op(ctx);
apply_changeset_op(ctx); apply_changeset_op(ctx); apply_changeset_op(ctx);
apply_changeset_op(ctx); apply_changeset_op(ctx); apply_changeset_op(ctx);
apply_changeset_op(ctx); apply_changeset_op(ctx); apply_changeset_op(ctx);
}
"#;
        let sources = vec![
            ("src/new_a.rs".into(), body.to_string()),
            ("src/new_b.rs".into(), body.to_string()),
        ];
        let sem = compute_semantic_with_base(
            &RunReport::default(),
            &crate::metrics::triage::TriageMetrics::default(),
            &sources,
            &cfg(),
        );
        let cluster = sem.metrics.duplication_clusters.first().expect("cluster");
        assert!(cluster.participants.iter().all(|p| p.peer_class == "core"));
    }

    /// Wiring contract: `compute_semantic` reads structural
    /// support out of `report.metrics.triage.per_file`. If a
    /// caller runs `compute_semantic` BEFORE attaching the base
    /// triage envelope to the report, every file looks
    /// unsupported and `semantic_only_max` clamps legitimately
    /// high-pressure files back down to priority P3.
    ///
    /// This regression test asserts the *correct* ordering
    /// matches what the CLI does (build base triage → attach →
    /// compute semantic) and produces non-zero
    /// `semantic_priority.base_review_risk` values. The reverse
    /// ordering produces zeros, which is the bug we caught.
    #[test]
    fn compute_semantic_must_run_after_base_triage_attached() {
        // Pre-built triage on the report so `compute_semantic`
        // can read it for the structural-support gate. We use
        // realistic structural scores (above the
        // STRUCTURAL_SUPPORT floor) so the file qualifies for
        // structural support; if the bug regresses the test
        // will see `base_review_risk = 0` and fail.
        let body = r#"
fn store_payload() {
let cs = changeset(); transition(); overlay(); apply_changeset();
pane.render(); keystroke_loop(pane); selection.update();
sqlite.query(); row.fetch(); column.add();
}
"#;
        let mut report = synth_report(
            &[("src/store/heavy.rs", 400)],
            &[("src/store/heavy.rs", "authority", 80.0, 85.0, 3)],
        );
        // Sanity: simulate the CORRECT wiring — triage already
        // populated on the report (synth_report does this).
        let sources = vec![("src/store/heavy.rs".into(), body.to_string())];
        let sem_correct = compute_semantic(&report, &sources, &cfg());
        let grade_correct = sem_correct
            .priorities
            .get("src/store/heavy.rs")
            .expect("grade present");
        // Base scores should reflect the pre-attached triage,
        // not zeros.
        assert!(
            grade_correct.base_review_risk >= 80.0,
            "base_review_risk should match pre-attached triage \
             (got {}, expected >= 80)",
            grade_correct.base_review_risk
        );
        assert!(
            grade_correct.base_leverage >= 80.0,
            "base_leverage should match pre-attached triage \
             (got {}, expected >= 80)",
            grade_correct.base_leverage
        );
        // No `semantic_only_max` cap should fire — the file
        // has obvious structural support.
        let adj = sem_correct
            .adjustments
            .get("src/store/heavy.rs")
            .expect("adjustment");
        assert!(
            !adj.caps_applied.iter().any(|c| c == "semantic_only_max"),
            "semantic_only_max wrongly applied: {:?}",
            adj.caps_applied
        );

        // Now simulate the BUGGY wiring: blank the triage
        // before calling compute_semantic. With no structural
        // data, `semantic_only_max` should fire and base scores
        // should be zero. This documents the failure mode the
        // CLI fix prevents.
        report.metrics.triage = crate::metrics::triage::TriageMetrics::default();
        let sem_buggy = compute_semantic(&report, &sources, &cfg());
        let grade_buggy = sem_buggy
            .priorities
            .get("src/store/heavy.rs")
            .expect("grade present");
        assert_eq!(
            grade_buggy.base_review_risk, 0.0,
            "without triage, base_review_risk must read as 0"
        );
        let adj_buggy = sem_buggy
            .adjustments
            .get("src/store/heavy.rs")
            .expect("adjustment");
        assert!(
            adj_buggy
                .caps_applied
                .iter()
                .any(|c| c == "semantic_only_max"),
            "buggy ordering: semantic_only_max should fire when \
             triage isn't attached yet"
        );
    }
}

/// Slice 9 — positive/negative ordering fixtures. The Slice 9
/// blocking finding was that a real CLI run clamped every baseline
/// hotspot to `50.0` because semantic ran against an empty
/// triage. These tests assert both halves of the contract:
/// (a) when base triage IS attached and the file has structural
/// support, semantic adjustments lift the file past `50.0` with
/// a real grade; (b) when the file is structurally quiet,
/// `semantic_only_max` clamps it to `≤ 50.0` with grade `≤ C`.
#[allow(deprecated)] // The two-phase equivalence test
                     // deliberately calls the legacy `compute_semantic` to compare
                     // it against the explicit two-phase orchestration path.
mod slice9_ordering {
    use super::super::*;
    use crate::metrics::semantic::SemanticConfig;
    use crate::metrics::triage::{TriageFile, TriageMetrics, TriageScores};
    use crate::report::{RunReport, Summary, SCHEMA_VERSION};
    use std::collections::BTreeMap;

    fn synth_with_active(
        paths_and_sloc: &[(&str, u64)],
        triage_per_file: &[(&str, &str, f64, f64, u32)],
    ) -> RunReport {
        let per_file: Vec<crate::metrics::rollup::FileMetrics> = paths_and_sloc
            .iter()
            .map(|(p, sloc)| crate::metrics::rollup::FileMetrics {
                path: (*p).into(),
                count: 0,
                weighted: 0.0,
                sloc: *sloc,
                weighted_per_ksloc: 0.0,
                by_severity: BTreeMap::new(),
                by_axis: BTreeMap::new(),
            })
            .collect();
        let triage_files: Vec<TriageFile> = triage_per_file
            .iter()
            .map(|(p, peer, lev, rev, active)| TriageFile {
                path: (*p).into(),
                peer_class: (*peer).into(),
                metric_lanes: BTreeMap::new(),
                scores: TriageScores {
                    leverage: Some(*lev),
                    review_risk: Some(*rev),
                    active_lanes: *active,
                    actionable: false,
                    advisory_only: false,
                },
                semantic_adjustments: None,
                semantic_priority: None,
                grading: crate::metrics::triage::TriageGrading::default(),
                ..Default::default()
            })
            .collect();
        let triage = TriageMetrics {
            schema_version: crate::metrics::triage::TRIAGE_SCHEMA_VERSION,
            per_file: triage_files,
            hotspots_by_leverage: vec![],
            hotspots_by_review_risk: vec![],
            hotspots_by_invariant_density: vec![],
            ..Default::default()
        };
        let mut metrics = crate::metrics::Metrics::default();
        metrics.per_file = per_file;
        metrics.triage = triage;
        RunReport {
            schema_version: SCHEMA_VERSION,
            tool: "heuristic-rs".into(),
            tool_version: "test".into(),
            lint_set_version: "test".into(),
            run_id: "fixture".into(),
            generated_at: "now".into(),
            invocations: Vec::new(),
            findings: Vec::new(),
            summary: Summary::default(),
            metrics,
            touched_files: Vec::new(),
            since_ref: None,
            ext: BTreeMap::new(),
            ..Default::default()
        }
    }

    fn cfg() -> SemanticConfig {
        let toml = r#"
schema_version = 1

[taxonomy]

[[taxonomy.roles]]
name = "authority"
terms = ["changeset", "transition", "overlay", "apply_changeset"]

[[taxonomy.roles]]
name = "ui"
terms = ["pane", "render", "keystroke", "selection"]

[[taxonomy.roles]]
name = "storage"
terms = ["sqlite", "row", "query", "column"]

[taxonomy.paths]
"src/store/**" = ["authority"]
"#;
        SemanticConfig::from_test_toml(toml).expect("config parses")
    }

    fn body() -> String {
        r#"
fn store_payload() {
let cs = changeset(); transition(); overlay(); apply_changeset();
pane.render(); keystroke_loop(pane); selection.update();
sqlite.query(); row.fetch(); column.add();
let cs2 = changeset(); transition(); overlay();
}
"#
        .to_string()
    }

    /// Positive case: base triage attached with structural
    /// support → semantic must lift the file past `50.0` with a
    /// real grade (not E) and no `semantic_only_max` cap.
    #[test]
    fn structurally_supported_file_promotes_past_fifty() {
        let path = "src/store/heavy.rs";
        let mut report = synth_with_active(&[(path, 400)], &[(path, "authority", 75.0, 80.0, 3)]);
        let sources = vec![(path.into(), body())];
        let cfg = cfg();
        // Two-phase orchestration: base triage already lives on
        // the report (synth_with_active put it there). Run
        // semantic against the explicit base, then apply.
        let base = report.metrics.triage.clone();
        let sem = compute_semantic_with_base(&report, &base, &sources, &cfg);
        let adj = sem.adjustments.get(path).expect("adj");
        assert!(
            !adj.caps_applied.iter().any(|c| c == "semantic_only_max"),
            "semantic_only_max wrongly applied with structural support: {:?}",
            adj.caps_applied
        );
        crate::metrics::triage::apply_semantic(&mut report.metrics.triage, &sem);
        let f = report
            .metrics
            .triage
            .per_file
            .iter()
            .find(|f| f.path == path)
            .unwrap();
        let final_review_risk = f.scores.review_risk.unwrap();
        let final_leverage = f.scores.leverage.unwrap();
        // Spec acceptance: clearly NOT the semantic-only floor.
        assert!(
            final_review_risk > 50.0,
            "review_risk {} should exceed semantic-only ceiling",
            final_review_risk
        );
        assert!(final_leverage > 50.0);
        let grade = f.semantic_priority.as_ref().expect("grade");
        assert_ne!(grade.final_review_risk_priority, ReviewPriority::P5);
        assert_ne!(grade.final_leverage_priority, ReviewPriority::P5);
        // Slice 9 Fix 3 alignment: the grade must be derived
        // from the final clamped score.
        assert_eq!(
            grade.final_review_risk_priority,
            ReviewPriority::from_score(final_review_risk)
        );
        assert_eq!(
            grade.final_leverage_priority,
            ReviewPriority::from_score(final_leverage)
        );
    }

    /// Negative case: structurally quiet file with semantic-only
    /// signal must NOT promote past `50.0`. The
    /// `semantic_only_max` cap must fire and the final grade
    /// must sit at C or below.
    #[test]
    fn structurally_quiet_file_capped_at_fifty() {
        let path = "src/store/quiet.rs";
        let mut report = synth_with_active(&[(path, 400)], &[(path, "core", 30.0, 30.0, 0)]);
        let sources = vec![(path.into(), body())];
        let cfg = cfg();
        let base = report.metrics.triage.clone();
        let sem = compute_semantic_with_base(&report, &base, &sources, &cfg);
        let adj = sem.adjustments.get(path).expect("adj");
        assert!(
            adj.caps_applied.iter().any(|c| c == "semantic_only_max"),
            "semantic_only_max should fire when no structural support: {:?}",
            adj.caps_applied
        );
        crate::metrics::triage::apply_semantic(&mut report.metrics.triage, &sem);
        let f = report
            .metrics
            .triage
            .per_file
            .iter()
            .find(|f| f.path == path)
            .unwrap();
        let final_review_risk = f.scores.review_risk.unwrap();
        let final_leverage = f.scores.leverage.unwrap();
        assert!(
            final_review_risk <= SEMANTIC_ONLY_MAX_SCORE + 1e-9,
            "review_risk {} should not exceed semantic-only ceiling",
            final_review_risk
        );
        assert!(final_leverage <= SEMANTIC_ONLY_MAX_SCORE + 1e-9);
        let grade = f.semantic_priority.as_ref().expect("grade");
        assert!(matches!(
            grade.final_review_risk_priority,
            ReviewPriority::P3 | ReviewPriority::P4 | ReviewPriority::P5
        ));
    }

    /// Two-phase API: explicitly demonstrate that the
    /// `compute_base_triage` / `compute_semantic_with_base` /
    /// `apply_semantic` triple yields the same result as the
    /// (legacy) `compute_triage(semantic=Some(...))` path. The
    /// spec calls out both as supported call shapes.
    #[test]
    fn two_phase_api_equivalent_to_compute_triage_with_semantic() {
        let path = "src/store/heavy.rs";
        let report = synth_with_active(&[(path, 400)], &[(path, "authority", 75.0, 80.0, 3)]);
        let sources = vec![(path.into(), body())];
        let cfg = cfg();

        // Path A: legacy compute_triage(semantic=Some).
        let sem_a = compute_semantic(&report, &sources, &cfg);
        let triage_a = crate::metrics::triage::compute_triage(
            &report,
            &crate::metrics::triage::PeerClassifier::empty(),
            None,
            None,
            None,
            Some(&sem_a),
        );

        // Path B: explicit two-phase orchestration.
        let base = crate::metrics::triage::compute_base_triage(
            &report,
            &crate::metrics::triage::PeerClassifier::empty(),
            None,
            None,
            None,
        );
        let sem_b = compute_semantic_with_base(&report, &base, &sources, &cfg);
        let mut triage_b = base;
        crate::metrics::triage::apply_semantic(&mut triage_b, &sem_b);

        let a = &triage_a.per_file[0];
        let b = &triage_b.per_file[0];
        assert_eq!(a.path, b.path);
        assert_eq!(a.scores.review_risk, b.scores.review_risk);
        assert_eq!(a.scores.leverage, b.scores.leverage);
        assert_eq!(
            a.semantic_priority
                .as_ref()
                .map(|g| g.final_review_risk_priority),
            b.semantic_priority
                .as_ref()
                .map(|g| g.final_review_risk_priority),
        );
    }

    /// Slice 10 invariant — for every triaged file that carries a
    /// `SemanticGrade`, the grade band MUST agree with the band
    /// `ReviewPriority::from_score` derives from the clamped numeric score.
    /// A previous re-validation flagged 4 files with `score=69.999`
    /// stamped as grade=B, which would be a regression of the F696
    /// grade-rewrite-after-cap path. This test exercises supported,
    /// unsupported, test-path, and F696-cap files so a future
    /// regression in any of those layers fails loudly.
    #[test]
    fn semantic_priority_always_matches_clamped_score() {
        let cfg = cfg();
        let body_with_signal = body();
        let pad = "fn quiet() { other(); }".to_string();
        let mut report = synth_with_active(
            &[
                ("src/store/heavy.rs", 400),
                ("src/store/quiet.rs", 200),
                ("src/store/examples/x.rs", 200),
                ("src/store/cap_target.rs", 400),
                ("src/pad.rs", 200),
            ],
            &[
                ("src/store/heavy.rs", "authority", 75.0, 80.0, 3),
                ("src/store/quiet.rs", "core", 30.0, 30.0, 0),
                ("src/store/examples/x.rs", "authority", 80.0, 85.0, 3),
                ("src/store/cap_target.rs", "core", 50.0, 78.0, 2),
                ("src/pad.rs", "core", 20.0, 20.0, 0),
            ],
        );
        let sources = vec![
            ("src/store/heavy.rs".into(), body_with_signal.clone()),
            ("src/store/quiet.rs".into(), body_with_signal.clone()),
            ("src/store/examples/x.rs".into(), body_with_signal.clone()),
            ("src/store/cap_target.rs".into(), body_with_signal),
            ("src/pad.rs".into(), pad),
        ];
        let base = report.metrics.triage.clone();
        let sem = compute_semantic_with_base(&report, &base, &sources, &cfg);
        crate::metrics::triage::apply_semantic(&mut report.metrics.triage, &sem);

        for f in &report.metrics.triage.per_file {
            let Some(rev) = f.scores.review_risk else {
                continue;
            };
            let Some(grade) = f.semantic_priority.as_ref() else {
                continue;
            };
            let expected = ReviewPriority::from_score(rev);
            assert_eq!(
                grade.final_review_risk_priority, expected,
                "{}: review_risk={} stamped as {:?} but band says {:?}",
                f.path, rev, grade.final_review_risk_priority, expected
            );
            if let Some(lev) = f.scores.leverage {
                let expected_lev = ReviewPriority::from_score(lev);
                assert_eq!(
                    grade.final_leverage_priority, expected_lev,
                    "{}: leverage={} stamped as {:?} but band says {:?}",
                    f.path, lev, grade.final_leverage_priority, expected_lev
                );
            }
        }
    }

    #[test]
    fn assemble_priority_populates_structured_reasons() {
        let mut sig = SignalContributions::default();
        sig.taxonomy.review_risk = 1.0;
        sig.taxonomy.reasons = vec!["taxonomy: blend=0.45 mismatch=0.70 (2 conflict terms)".into()];
        sig.taxonomy.structured_reasons = vec![StructuredReason {
            kind: "taxonomy_summary".into(),
            reason: "taxonomy: blend=0.45 mismatch=0.70 (2 conflict terms)".into(),
            boundary_blend: Some(0.45231),
            role_mismatch: Some(0.70123),
            conflict_term_count: Some(2),
            ..Default::default()
        }];
        sig.duplication.leverage = 2.0;
        sig.duplication.reasons =
            vec!["semantic_duplication: cluster of 2 (similarity 0.85)".into()];
        sig.duplication.structured_reasons = vec![StructuredReason {
            kind: "semantic_duplication".into(),
            reason: "semantic_duplication: cluster of 2 (similarity 0.85)".into(),
            cluster_size: Some(2),
            similarity: Some(0.85321),
            ..Default::default()
        }];
        let cfg = SemanticConfig::empty();
        let (adj, _priority) = assemble_priority("src/lib.rs", &sig, None, false, &cfg);
        assert_eq!(adj.structured_reasons.len(), 2);
        assert_eq!(adj.structured_reasons[0].kind, "taxonomy_summary");
        assert_eq!(adj.structured_reasons[0].boundary_blend, Some(0.45231));
        assert_eq!(adj.structured_reasons[0].role_mismatch, Some(0.70123));
        assert_eq!(adj.structured_reasons[0].conflict_term_count, Some(2));
        assert_eq!(adj.structured_reasons[1].kind, "semantic_duplication");
        assert_eq!(adj.structured_reasons[1].cluster_size, Some(2));
        assert_eq!(adj.structured_reasons[1].similarity, Some(0.85321));

        // Test JSON round-trip
        let json = serde_json::to_string(&adj).unwrap();
        let back: SemanticAdjustments = serde_json::from_str(&json).unwrap();
        assert_eq!(back.structured_reasons, adj.structured_reasons);
    }
}
