use super::*;

#[test]
fn empty_envelope_skipped_in_json() {
    let m = TriageMetrics::default();
    assert!(m.is_empty());
}

/// End-to-end smoke: build a small `RunReport` against the public
/// crate API, drive `compute_triage`, and verify the additive
/// invariants the F691 amendment requires.
mod smoke {
    use super::super::{compute_triage, PeerClassifier, TriageFile, BOUNDARY_TOML_SCHEMA_VERSION};
    use crate::metrics::{Metrics, SlocIndex};
    use crate::report::finding::{
        Axis, BatchKey, Excess, Finding, LintName, LocalContext, Severity, SpanRange,
    };
    use crate::report::{RunReport, Summary, SCHEMA_VERSION};
    use std::collections::BTreeMap;

    fn finding_with(
        id: &str,
        path: &str,
        lint: &str,
        axis: Axis,
        line: u32,
        batch: Option<&str>,
        excess: Option<Excess>,
        fp_shape: Option<&str>,
    ) -> Finding {
        Finding {
            scope: Default::default(),
            schema_version: SCHEMA_VERSION,
            id: id.into(),
            reconciliation_keys: vec![],
            crate_name: Some("sample".into()),
            target_kind: None,
            lint: LintName::new(lint),
            severity: Severity::Warn,
            axis,
            path: path.into(),
            line,
            col: 1,
            span: SpanRange {
                start: (line, 1),
                end: (line, 5),
            },
            snippet: None,
            message: "m".into(),
            enclosing_owner: None,
            local_context: LocalContext::default(),
            remediation: None,
            baseline_status: Default::default(),
            first_seen: None,
            batch_key: batch.map(BatchKey::new),
            excess,
            confidence: None,
            false_positive_shape: fp_shape.map(String::from),
            risk_category: None,
            evidence: None,
        }
    }

    fn build_report(findings: Vec<Finding>, sloc_inserts: &[(&str, u64)]) -> RunReport {
        let mut sloc = SlocIndex::new();
        for (p, n) in sloc_inserts {
            sloc.insert(*p, *n);
        }
        let summary = Summary::from_findings(&findings);
        let metrics = Metrics::from_findings(&findings, &sloc, &BTreeMap::new());
        RunReport {
            schema_version: SCHEMA_VERSION,
            tool: "heuristic-rs".into(),
            tool_version: "test".into(),
            lint_set_version: "test".into(),
            run_id: "smoke".into(),
            generated_at: "now".into(),
            invocations: Vec::new(),
            findings,
            summary,
            metrics,
            touched_files: Vec::new(),
            since_ref: None,
            ext: BTreeMap::new(),
            ..Default::default()
        }
    }

    #[test]
    fn empty_report_emits_empty_triage_envelope() {
        let report = build_report(Vec::new(), &[]);
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        assert!(triage.is_empty());
        // Drop into a Metrics envelope and confirm `triage` is
        // omitted from the JSON. Pre-F691 consumers must see no new
        // field.
        let mut report = report;
        report.metrics.triage = triage;
        let json = serde_json::to_string(&report.metrics).unwrap();
        assert!(!json.contains("\"triage\""), "json: {json}");
    }

    #[test]
    fn triage_per_file_joins_to_existing_per_file() {
        let findings = vec![
            finding_with(
                "F-deep-a-0",
                "src/hot.rs",
                "deep_nesting",
                Axis::Complexity,
                10,
                Some("deep-nesting-extract"),
                Some(Excess::NestingDepth {
                    depth: 8,
                    threshold: 4,
                }),
                None,
            ),
            finding_with(
                "F-deep-a-1",
                "src/hot.rs",
                "deep_nesting",
                Axis::Complexity,
                20,
                Some("deep-nesting-extract"),
                Some(Excess::NestingDepth {
                    depth: 6,
                    threshold: 4,
                }),
                None,
            ),
            finding_with(
                "F-unwrap-a-0",
                "src/hot.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                30,
                Some("unwrap-qmark:io_result"),
                None,
                None,
            ),
            finding_with(
                "F-unwrap-a-1",
                "src/hot.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                40,
                Some("unwrap-qmark:io_result"),
                None,
                None,
            ),
            finding_with(
                "F-deep-b-0",
                "src/cold.rs",
                "deep_nesting",
                Axis::Complexity,
                5,
                Some("deep-nesting-extract"),
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
        ];
        let report = build_report(findings, &[("src/hot.rs", 1500), ("src/cold.rs", 200)]);
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        assert_eq!(triage.per_file.len(), report.metrics.per_file.len());
        let by_path: BTreeMap<&str, &TriageFile> = triage
            .per_file
            .iter()
            .map(|f| (f.path.as_str(), f))
            .collect();
        assert!(by_path.contains_key("src/hot.rs"));
        assert!(by_path.contains_key("src/cold.rs"));
        for metrics_file in &report.metrics.per_file {
            assert_eq!(
                by_path[metrics_file.path.as_str()].absolute_weighted_risk,
                metrics_file.weighted
            );
        }
        // Existing rollups untouched — strictly additive.
        assert_eq!(report.metrics.per_file.len(), 2);
        assert!(report.metrics.weighted_total > 0.0);
    }

    #[test]
    fn shipped_lanes_available_deferred_lanes_unavailable() {
        let findings = vec![finding_with(
            "F-only",
            "src/sole.rs",
            "deep_nesting",
            Axis::Complexity,
            1,
            None,
            Some(Excess::NestingDepth {
                depth: 8,
                threshold: 4,
            }),
            None,
        )];
        let report = build_report(findings, &[("src/sole.rs", 500)]);
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        let file = &triage.per_file[0];
        for name in [
            "structural_pressure",
            "control_flow_burden",
            "error_contract_friction",
            "compression_opportunity",
        ] {
            assert!(
                file.metric_lanes.get(name).expect(name).available,
                "{name} should be available"
            );
        }
        for name in [
            "boundary_friction",
            "change_amplification",
            "invariant_density",
        ] {
            assert!(
                !file.metric_lanes.get(name).expect(name).available,
                "{name} should be unavailable in v1"
            );
        }
        assert!(
            !file.metric_lanes.contains_key("state_span"),
            "removed state_span lane should not be emitted"
        );
    }

    #[test]
    fn lane_state_never_applied_is_unavailable_with_no_raw_value() {
        let report = build_report(Vec::new(), &[("src/sole.rs", 500)]);
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        let lane = &triage.per_file[0].metric_lanes["invariant_density"];
        assert!(!lane.available);
        assert!(lane.raw.is_none());
    }

    #[test]
    fn lane_state_ran_without_findings_retains_ranked_disclosure() {
        // Synthetic wire-model fixture: no real source site is intended. Two
        // clean files pin the ordinary average-rank tie and the serialized
        // observation independently of any source collector.
        let report = build_report(
            Vec::new(),
            &[("src/clean_a.rs", 500), ("src/clean_b.rs", 500)],
        );
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        for file in &triage.per_file {
            let lane = &file.metric_lanes["runtime_risk"];
            assert!(lane.available);
            assert_eq!(lane.raw, Some(0.0));
            assert_eq!(lane.percentile_global, Some(50.0));

            let disclosed = file
                .lane_contributions
                .iter()
                .find(|contribution| contribution.lane == "runtime_risk")
                .unwrap();
            assert_eq!(disclosed.raw, 0.0);
            assert_eq!(disclosed.percentile, Some(50.0));
            assert!(!disclosed.active);
            assert!(!disclosed.hard);
            assert!(disclosed.evidence_refs.is_empty());
        }
    }

    #[test]
    fn lane_state_ran_with_findings_is_available_nonzero() {
        let findings = vec![finding_with(
            "F-path",
            "src/sole.rs",
            "path_to_str_unwrap",
            crate::lint_contracts::path_to_str_unwrap::AXIS,
            1,
            None,
            None,
            None,
        )];
        let report = build_report(findings, &[("src/sole.rs", 500)]);
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        let lane = &triage.per_file[0].metric_lanes["runtime_risk"];
        assert!(lane.available);
        assert!(lane.raw.is_some_and(|raw| raw > 0.0));
    }

    #[test]
    fn leverage_and_review_risk_in_zero_to_hundred() {
        let findings = vec![
            finding_with(
                "F-1",
                "a.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                Some("k1"),
                Some(Excess::NestingDepth {
                    depth: 8,
                    threshold: 4,
                }),
                None,
            ),
            finding_with(
                "F-2",
                "b.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                1,
                Some("k1"),
                None,
                None,
            ),
            finding_with(
                "F-3",
                "b.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                2,
                Some("k1"),
                None,
                None,
            ),
            finding_with(
                "F-4",
                "c.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                Some("k2"),
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
        ];
        let report = build_report(findings, &[("a.rs", 500), ("b.rs", 700), ("c.rs", 900)]);
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        for f in &triage.per_file {
            let lev = f.scores.leverage.expect("leverage scored");
            let rev = f.scores.review_risk.expect("review_risk scored");
            assert!(
                (0.0..=100.0).contains(&lev),
                "leverage {lev} for {}",
                f.path
            );
            assert!(
                (0.0..=100.0).contains(&rev),
                "review_risk {rev} for {}",
                f.path
            );
        }
    }

    #[test]
    fn tiny_files_marked_advisory_not_actionable() {
        let findings = vec![finding_with(
            "F-tiny",
            "src/tiny.rs",
            "deep_nesting",
            Axis::Complexity,
            1,
            Some("k"),
            Some(Excess::NestingDepth {
                depth: 12,
                threshold: 4,
            }),
            None,
        )];
        let report = build_report(findings, &[("src/tiny.rs", 50)]);
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        let f = &triage.per_file[0];
        assert!(f.scores.advisory_only, "tiny file must be advisory");
        assert!(!f.scores.actionable, "tiny file must not be actionable");
    }

    #[test]
    fn peer_class_reflected_when_config_present() {
        let toml = r#"
schema_version = 1
[[peer_classes]]
class = "authority"
globs = ["src/store/**"]
"#;
        let pc = PeerClassifier::from_toml(toml).unwrap();
        let findings = vec![finding_with(
            "F-1",
            "src/store/changeset.rs",
            "unwrap_in_result_fn",
            Axis::Correctness,
            1,
            None,
            None,
            None,
        )];
        let report = build_report(findings, &[("src/store/changeset.rs", 800)]);
        let triage = compute_triage(&report, &pc, None, None, None, None);
        assert_eq!(triage.per_file[0].peer_class, "authority");
    }

    #[test]
    fn ok_unit_return_false_positive_collapses_score() {
        // Same lint, axis, severity. The FP-shape file should rank
        // below the normal-unwrap file in error-contract friction
        // because confidence_weight collapses to 0.10.
        let findings = vec![
            finding_with(
                "F-normal",
                "src/normal.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                1,
                None,
                None,
                None,
            ),
            finding_with(
                "F-fp",
                "src/fp.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                1,
                None,
                None,
                Some("ok_unit_return"),
            ),
        ];
        let report = build_report(findings, &[("src/normal.rs", 500), ("src/fp.rs", 500)]);
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        let normal = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/normal.rs")
            .unwrap();
        let fp = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/fp.rs")
            .unwrap();
        let normal_pct = normal
            .metric_lanes
            .get("error_contract_friction")
            .unwrap()
            .percentile_global
            .unwrap();
        let fp_pct = fp
            .metric_lanes
            .get("error_contract_friction")
            .unwrap()
            .percentile_global
            .unwrap();
        assert!(normal_pct > fp_pct, "FP should rank below normal unwrap");
    }

    #[test]
    fn boundary_toml_schema_version_constant_is_stable() {
        assert_eq!(BOUNDARY_TOML_SCHEMA_VERSION, 1);
    }

    // ---- Slice 5: invariant_density ----

    use super::super::{
        FileInvariants, InvariantCounter, InvariantIndex, INVARIANTS_TOML_SCHEMA_VERSION,
    };

    fn invariants_index_for(rows: &[(&str, &[(&str, u64)], f64)]) -> InvariantIndex {
        let mut by_path: BTreeMap<String, FileInvariants> = BTreeMap::new();
        for (path, hits, total) in rows {
            let mut hit_map: BTreeMap<String, u64> = BTreeMap::new();
            for (term, count) in *hits {
                hit_map.insert((*term).to_string(), *count);
            }
            by_path.insert(
                (*path).to_string(),
                FileInvariants {
                    hits: hit_map,
                    total: *total,
                },
            );
        }
        InvariantIndex {
            by_path,
            counter_was_empty: false,
        }
    }

    #[test]
    fn invariant_density_lane_unavailable_without_index() {
        let findings = vec![finding_with(
            "F-x",
            "src/store.rs",
            "deep_nesting",
            Axis::Complexity,
            1,
            None,
            Some(Excess::NestingDepth {
                depth: 6,
                threshold: 4,
            }),
            None,
        )];
        let report = build_report(findings, &[("src/store.rs", 800)]);
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        let lane = triage.per_file[0]
            .metric_lanes
            .get("invariant_density")
            .unwrap();
        assert!(!lane.available);
        assert!(lane.raw.is_none());
        assert!(triage.hotspots_by_invariant_density.is_empty());
    }

    #[test]
    fn invariant_density_lane_available_with_index() {
        let findings = vec![
            finding_with(
                "F-1",
                "src/auth.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                None,
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
            finding_with(
                "F-2",
                "src/util.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                None,
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
        ];
        let report = build_report(findings, &[("src/auth.rs", 600), ("src/util.rs", 600)]);
        let idx = invariants_index_for(&[
            (
                "src/auth.rs",
                &[("apply_changeset", 12), ("ChangesetOp", 4)],
                16.0,
            ),
            ("src/util.rs", &[], 0.0),
        ]);
        let triage = compute_triage(
            &report,
            &PeerClassifier::empty(),
            Some(&idx),
            None,
            None,
            None,
        );
        let auth = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/auth.rs")
            .unwrap();
        let util = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/util.rs")
            .unwrap();
        let auth_lane = auth.metric_lanes.get("invariant_density").unwrap();
        let util_lane = util.metric_lanes.get("invariant_density").unwrap();
        assert!(auth_lane.available && util_lane.available);
        assert_eq!(auth_lane.raw, Some(16.0));
        assert_eq!(util_lane.raw, Some(0.0));
        assert!(auth_lane.percentile_global.unwrap() > util_lane.percentile_global.unwrap());
        // Authority-style file ranks first under invariant density.
        assert_eq!(triage.hotspots_by_invariant_density[0].path, "src/auth.rs");
    }

    #[test]
    fn invariant_density_feeds_review_risk_not_leverage() {
        // Two files, identical structural lanes; one carries
        // invariant evidence. The invariant-heavy file should have
        // higher review_risk while leverage stays comparable
        // (invariant density is excluded from leverage by spec).
        let findings = vec![
            finding_with(
                "F-1",
                "src/a.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                Some("k"),
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
            finding_with(
                "F-2",
                "src/b.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                Some("k"),
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
        ];
        let report = build_report(findings, &[("src/a.rs", 700), ("src/b.rs", 700)]);
        let idx = invariants_index_for(&[
            ("src/a.rs", &[("apply_changeset", 20)], 20.0),
            ("src/b.rs", &[], 0.0),
        ]);
        let triage = compute_triage(
            &report,
            &PeerClassifier::empty(),
            Some(&idx),
            None,
            None,
            None,
        );
        let a = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/a.rs")
            .unwrap();
        let b = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/b.rs")
            .unwrap();
        assert!(
            a.scores.review_risk.unwrap() > b.scores.review_risk.unwrap(),
            "invariant-heavy file should rank higher in review_risk"
        );
        assert!(
            (a.scores.leverage.unwrap() - b.scores.leverage.unwrap()).abs() < 1e-9,
            "leverage should NOT be perturbed by invariant_density"
        );
    }

    #[test]
    fn invariants_evidence_is_capped_at_top_three_terms() {
        let findings = vec![finding_with(
            "F-1",
            "src/auth.rs",
            "deep_nesting",
            Axis::Complexity,
            1,
            None,
            Some(Excess::NestingDepth {
                depth: 5,
                threshold: 4,
            }),
            None,
        )];
        let report = build_report(findings, &[("src/auth.rs", 600)]);
        let idx = invariants_index_for(&[(
            "src/auth.rs",
            &[
                ("apply_changeset", 30),
                ("ChangesetOp", 20),
                ("base_version", 10),
                ("rename_status", 5),
                ("retire_status", 2),
            ],
            67.0,
        )]);
        let triage = compute_triage(
            &report,
            &PeerClassifier::empty(),
            Some(&idx),
            None,
            None,
            None,
        );
        let lane = triage.per_file[0]
            .metric_lanes
            .get("invariant_density")
            .unwrap();
        assert_eq!(lane.evidence.len(), 3);
        // Top three by count: apply_changeset(30), ChangesetOp(20), base_version(10).
        let top = lane
            .evidence
            .iter()
            .filter_map(|e| e.term.as_deref())
            .collect::<Vec<_>>();
        assert_eq!(top, vec!["apply_changeset", "ChangesetOp", "base_version"]);
    }

    #[test]
    fn invariants_toml_schema_version_constant_is_stable() {
        assert_eq!(INVARIANTS_TOML_SCHEMA_VERSION, 1);
    }

    #[test]
    fn invariant_counter_helper_tolerates_unused_alias() {
        // Compile-only check that the public re-export of
        // `InvariantCounter` resolves through the triage facade.
        let _: InvariantCounter = InvariantCounter::empty();
    }

    // ---- Slice 6: change_amplification ----

    use crate::metrics::churn::{ChurnIndex, FileChurn};

    fn churn_for(rows: &[(&str, u32, u32, u32)]) -> ChurnIndex {
        let mut idx = ChurnIndex::new();
        for (path, commits_90d, lines_90d, bugfix_90d) in rows {
            idx.insert(
                (*path).to_string(),
                FileChurn {
                    commits_90d: *commits_90d,
                    lines_changed_90d: *lines_90d,
                    bugfix_commits_90d: *bugfix_90d,
                    ..Default::default()
                },
            );
        }
        idx
    }

    #[test]
    fn change_amplification_lane_unavailable_without_churn() {
        let findings = vec![finding_with(
            "F-1",
            "src/a.rs",
            "deep_nesting",
            Axis::Complexity,
            1,
            None,
            Some(Excess::NestingDepth {
                depth: 5,
                threshold: 4,
            }),
            None,
        )];
        let report = build_report(findings, &[("src/a.rs", 600)]);
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        let lane = triage.per_file[0]
            .metric_lanes
            .get("change_amplification")
            .unwrap();
        assert!(!lane.available);
        assert!(lane.raw.is_none());
    }

    #[test]
    fn change_amplification_lane_populated_when_churn_provided() {
        let findings = vec![
            finding_with(
                "F-1",
                "src/hot.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                None,
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
            finding_with(
                "F-2",
                "src/quiet.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                None,
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
        ];
        let report = build_report(findings, &[("src/hot.rs", 600), ("src/quiet.rs", 600)]);
        let churn = churn_for(&[("src/hot.rs", 25, 800, 4), ("src/quiet.rs", 1, 5, 0)]);
        let triage = compute_triage(
            &report,
            &PeerClassifier::empty(),
            None,
            Some(&churn),
            None,
            None,
        );
        let hot = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/hot.rs")
            .unwrap();
        let quiet = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/quiet.rs")
            .unwrap();
        let hot_lane = hot.metric_lanes.get("change_amplification").unwrap();
        let quiet_lane = quiet.metric_lanes.get("change_amplification").unwrap();
        assert!(hot_lane.available && quiet_lane.available);
        assert!(hot_lane.raw.unwrap() > quiet_lane.raw.unwrap());
        // Bugfix-marked commits surface as a second evidence
        // record.
        assert!(hot_lane
            .evidence
            .iter()
            .any(|e| e.kind == "bugfix_commits_90d"));
    }

    #[test]
    fn change_amplification_perturbs_review_risk_when_available() {
        // Identical structural lanes; only churn differs.
        // review_risk should jump for the file with hot churn.
        let findings = vec![
            finding_with(
                "F-1",
                "src/a.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                Some("k"),
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
            finding_with(
                "F-2",
                "src/b.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                Some("k"),
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
        ];
        let report = build_report(findings, &[("src/a.rs", 600), ("src/b.rs", 600)]);
        let churn = churn_for(&[("src/a.rs", 30, 1500, 3), ("src/b.rs", 0, 0, 0)]);
        let triage = compute_triage(
            &report,
            &PeerClassifier::empty(),
            None,
            Some(&churn),
            None,
            None,
        );
        let a = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/a.rs")
            .unwrap();
        let b = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/b.rs")
            .unwrap();
        assert!(
            a.scores.review_risk.unwrap() > b.scores.review_risk.unwrap(),
            "hot-churn file should rank higher in review_risk"
        );
    }

    // ---- Slice 7: ceremony + peer-aware percentile ----

    use super::super::{CeremonyCounter, CeremonyHits, CeremonyIndex};

    fn ceremony_index_for(
        rows: &[(&str, f64, &[(&str, u64)], f64, &[(&str, u64)])],
    ) -> CeremonyIndex {
        let mut by_path: BTreeMap<String, CeremonyHits> = BTreeMap::new();
        for (path, b_total, b_fams, c_total, c_fams) in rows {
            let mut hits = CeremonyHits {
                boundary_total: *b_total,
                compression_total: *c_total,
                ..Default::default()
            };
            for (name, count) in *b_fams {
                hits.boundary_evidence.push(super::super::LaneEvidence {
                    kind: "ceremony_family".into(),
                    term: None,
                    name: Some((*name).to_string()),
                    count: Some(*count),
                    span_lines: None,
                    branches: None,
                });
            }
            for (name, count) in *c_fams {
                hits.compression_evidence.push(super::super::LaneEvidence {
                    kind: "ceremony_family".into(),
                    term: None,
                    name: Some((*name).to_string()),
                    count: Some(*count),
                    span_lines: None,
                    branches: None,
                });
            }
            by_path.insert((*path).to_string(), hits);
        }
        CeremonyIndex {
            by_path,
            counter_was_empty: false,
        }
    }

    #[test]
    fn boundary_friction_lane_unavailable_without_ceremony() {
        let findings = vec![finding_with(
            "F-1",
            "src/x.rs",
            "deep_nesting",
            Axis::Complexity,
            1,
            None,
            Some(Excess::NestingDepth {
                depth: 5,
                threshold: 4,
            }),
            None,
        )];
        let report = build_report(findings, &[("src/x.rs", 600)]);
        let triage = compute_triage(&report, &PeerClassifier::empty(), None, None, None, None);
        let lane = triage.per_file[0]
            .metric_lanes
            .get("boundary_friction")
            .unwrap();
        assert!(!lane.available);
        assert!(lane.raw.is_none());
    }

    #[test]
    fn boundary_friction_lane_available_when_ceremony_present() {
        let findings = vec![
            finding_with(
                "F-1",
                "app-gateway/tools/read.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                1,
                None,
                None,
                None,
            ),
            finding_with(
                "F-2",
                "src/util.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                None,
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
        ];
        let report = build_report(
            findings,
            &[("app-gateway/tools/read.rs", 1200), ("src/util.rs", 600)],
        );
        let cer = ceremony_index_for(&[
            (
                "app-gateway/tools/read.rs",
                35.0,
                &[("json_macro", 20), ("string_key_lookup", 15)],
                8.0,
                &[("map_err", 8)],
            ),
            ("src/util.rs", 0.0, &[], 0.0, &[]),
        ]);
        let triage = compute_triage(
            &report,
            &PeerClassifier::empty(),
            None,
            None,
            Some(&cer),
            None,
        );
        let mcp = triage
            .per_file
            .iter()
            .find(|f| f.path == "app-gateway/tools/read.rs")
            .unwrap();
        let util = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/util.rs")
            .unwrap();
        let mcp_lane = mcp.metric_lanes.get("boundary_friction").unwrap();
        let util_lane = util.metric_lanes.get("boundary_friction").unwrap();
        assert!(mcp_lane.available && util_lane.available);
        assert_eq!(mcp_lane.raw, Some(35.0));
        assert!(mcp_lane.percentile_global.unwrap() > util_lane.percentile_global.unwrap());
        assert!(mcp_lane
            .evidence
            .iter()
            .any(|e| e.name.as_deref() == Some("json_macro")));
    }

    #[test]
    fn ceremony_compression_signal_is_additive_on_batch_signal() {
        let findings = vec![
            finding_with(
                "F-a-1",
                "src/a.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                1,
                Some("k"),
                None,
                None,
            ),
            finding_with(
                "F-a-2",
                "src/a.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                2,
                Some("k"),
                None,
                None,
            ),
            finding_with(
                "F-b-1",
                "src/b.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                1,
                Some("k"),
                None,
                None,
            ),
            finding_with(
                "F-b-2",
                "src/b.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                2,
                Some("k"),
                None,
                None,
            ),
        ];
        let report = build_report(findings, &[("src/a.rs", 500), ("src/b.rs", 500)]);
        let cer = ceremony_index_for(&[
            ("src/a.rs", 0.0, &[], 0.0, &[]),
            ("src/b.rs", 0.0, &[], 50.0, &[("map_err", 50)]),
        ]);
        let triage = compute_triage(
            &report,
            &PeerClassifier::empty(),
            None,
            None,
            Some(&cer),
            None,
        );
        let a = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/a.rs")
            .unwrap();
        let b = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/b.rs")
            .unwrap();
        let a_lane = a.metric_lanes.get("compression_opportunity").unwrap();
        let b_lane = b.metric_lanes.get("compression_opportunity").unwrap();
        assert!(b_lane.raw.unwrap() > a_lane.raw.unwrap());
    }

    #[test]
    fn peer_percentile_present_for_boundary_and_compression() {
        let toml = r#"
schema_version = 1
[[peer_classes]]
class = "boundary"
globs = ["mcp/**"]
[[peer_classes]]
class = "core"
globs = ["core/**"]
"#;
        let pc = PeerClassifier::from_toml(toml).unwrap();
        let findings = vec![
            finding_with(
                "F-1",
                "mcp/a.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                1,
                None,
                None,
                None,
            ),
            finding_with(
                "F-2",
                "mcp/b.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                1,
                None,
                None,
                None,
            ),
            finding_with(
                "F-3",
                "core/c.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                1,
                None,
                None,
                None,
            ),
        ];
        let report = build_report(
            findings,
            &[("mcp/a.rs", 700), ("mcp/b.rs", 700), ("core/c.rs", 700)],
        );
        let cer = ceremony_index_for(&[
            ("mcp/a.rs", 50.0, &[("json_macro", 50)], 0.0, &[]),
            ("mcp/b.rs", 10.0, &[("json_macro", 10)], 0.0, &[]),
            ("core/c.rs", 0.0, &[], 0.0, &[]),
        ]);
        let triage = compute_triage(&report, &pc, None, None, Some(&cer), None);
        let a = triage
            .per_file
            .iter()
            .find(|f| f.path == "mcp/a.rs")
            .unwrap();
        let a_lane = a.metric_lanes.get("boundary_friction").unwrap();
        assert!(a_lane.percentile_global.is_some());
        assert!(a_lane.percentile_peer.is_some());
        let core = triage
            .per_file
            .iter()
            .find(|f| f.path == "core/c.rs")
            .unwrap();
        let core_compression = core.metric_lanes.get("compression_opportunity").unwrap();
        assert!(core_compression.percentile_peer.is_some());
    }

    #[test]
    fn authority_peer_class_receives_explicitness_allowance() {
        // Two files with identical raw lane values but different
        // peer classes. Authority class should rank lower in
        // leverage by the F691 explicitness allowance, while
        // review_risk stays unaffected.
        let toml = r#"
schema_version = 1
[[peer_classes]]
class = "authority"
globs = ["authority/**"]
"#;
        let pc = PeerClassifier::from_toml(toml).unwrap();
        let findings = vec![
            finding_with(
                "F-1",
                "authority/changeset.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                Some("k"),
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
            finding_with(
                "F-2",
                "authority/changeset.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                1,
                Some("k"),
                None,
                None,
            ),
            finding_with(
                "F-3",
                "authority/changeset.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                2,
                Some("k"),
                None,
                None,
            ),
            finding_with(
                "F-4",
                "core/util.rs",
                "deep_nesting",
                Axis::Complexity,
                1,
                Some("k"),
                Some(Excess::NestingDepth {
                    depth: 5,
                    threshold: 4,
                }),
                None,
            ),
            finding_with(
                "F-5",
                "core/util.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                1,
                Some("k"),
                None,
                None,
            ),
            finding_with(
                "F-6",
                "core/util.rs",
                "unwrap_in_result_fn",
                Axis::Correctness,
                2,
                Some("k"),
                None,
                None,
            ),
        ];
        let report = build_report(
            findings,
            &[("authority/changeset.rs", 800), ("core/util.rs", 800)],
        );
        let triage = compute_triage(&report, &pc, None, None, None, None);
        let auth = triage
            .per_file
            .iter()
            .find(|f| f.path == "authority/changeset.rs")
            .unwrap();
        let core = triage
            .per_file
            .iter()
            .find(|f| f.path == "core/util.rs")
            .unwrap();
        // Same raw lanes → same percentiles → same review_risk
        // input. review_risk should be equal (both files have
        // identical inputs to the review_risk lanes).
        assert!(
            (auth.scores.review_risk.unwrap() - core.scores.review_risk.unwrap()).abs() < 1e-9,
            "review_risk should be equal: auth={:?} core={:?}",
            auth.scores.review_risk,
            core.scores.review_risk,
        );
        // Leverage: authority should be 3 points lower than core
        // (the F691-calibrated explicitness allowance). The exact
        // magnitude is tunable in `peer_class_leverage_allowance`;
        // this test pins the public delta so the calibration can't
        // silently regress.
        let auth_lev = auth.scores.leverage.unwrap();
        let core_lev = core.scores.leverage.unwrap();
        assert!(
            (core_lev - auth_lev - 3.0).abs() < 1e-9,
            "expected core leverage to exceed authority by 3 (allowance); got core={core_lev} auth={auth_lev}",
        );
    }

    #[test]
    fn ceremony_counter_loads_through_facade() {
        let toml = r#"
schema_version = 1
[[ceremony_patterns]]
lane = "boundary_friction"
family = "j"
patterns = ["json!("]
"#;
        let _ = CeremonyCounter::from_toml(toml).unwrap();
    }

    #[test]
    fn existing_hotspots_by_churn_unchanged_by_triage() {
        // Triage layer must NOT touch the existing
        // `metrics.hotspots_by_churn` ranking. Build a report with
        // pre-populated churn hotspots and confirm they survive a
        // triage pass.
        let findings = vec![finding_with(
            "F-1",
            "src/x.rs",
            "deep_nesting",
            Axis::Complexity,
            1,
            None,
            Some(Excess::NestingDepth {
                depth: 5,
                threshold: 4,
            }),
            None,
        )];
        let mut report = build_report(findings, &[("src/x.rs", 700)]);
        let pre_existing = vec![crate::metrics::churn::ChurnHotspot {
            path: "src/sentinel.rs".into(),
            weighted: 42.0,
            weighted_per_ksloc: 1.0,
            sloc: 100,
            churn_adjusted_hotspot: 99.0,
            structural_hotspot: 2.0,
            bug_cache_score: 0.0,
            commits_90d: 1,
            lines_changed_90d: 1,
            unique_authors: 1,
            bugfix_commits_90d: 0,
        }];
        report.metrics.hotspots_by_churn = pre_existing.clone();
        let churn = churn_for(&[("src/x.rs", 5, 50, 0)]);
        let triage = compute_triage(
            &report,
            &PeerClassifier::empty(),
            None,
            Some(&churn),
            None,
            None,
        );
        // Triage envelope is populated…
        assert!(!triage.is_empty());
        // …and existing hotspots_by_churn is untouched on the report.
        assert_eq!(report.metrics.hotspots_by_churn, pre_existing);
    }
}

#[test]
fn populated_envelope_roundtrips() {
    let mut lanes = BTreeMap::new();
    lanes.insert(
        "boundary_friction".to_string(),
        MetricLane {
            raw: Some(67.0),
            percentile_global: Some(95.0),
            percentile_peer: Some(80.0),
            available: true,
            evidence: vec![LaneEvidence {
                kind: "json_macro".into(),
                term: None,
                name: None,
                count: Some(67),
                span_lines: None,
                branches: None,
            }],
        },
    );
    let triage = TriageMetrics {
        schema_version: TRIAGE_SCHEMA_VERSION,
        per_file: vec![TriageFile {
            path: "app-gateway/src/tools/read.rs".into(),
            peer_class: "boundary".into(),
            absolute_weighted_risk: 42.0,
            metric_lanes: lanes,
            scores: TriageScores {
                leverage: Some(95.0),
                review_risk: Some(70.0),
                active_lanes: 4,
                actionable: true,
                advisory_only: false,
            },
            semantic_adjustments: None,
            semantic_priority: None,
            grading: super::TriageGrading::default(),
            ..Default::default()
        }],
        hotspots_by_leverage: vec![],
        hotspots_by_review_risk: vec![],
        hotspots_by_invariant_density: vec![],
        ..Default::default()
    };
    let json = serde_json::to_string(&triage).expect("serialises");
    let back: TriageMetrics = serde_json::from_str(&json).expect("deserialises");
    assert_eq!(back.per_file.len(), 1);
    assert_eq!(back.per_file[0].peer_class, "boundary");
    assert_eq!(back.per_file[0].absolute_weighted_risk, 42.0);
    assert!(back.per_file[0].scores.actionable);
}

/// F696 — when grading is populated, every grading field round-trips
/// through JSON and `cap_applied` makes its way out and back.
#[test]
fn populated_grading_roundtrips() {
    use super::grading::cap;
    use crate::metrics::semantic::ReviewPriority;
    let triage = TriageMetrics {
        schema_version: TRIAGE_SCHEMA_VERSION,
        per_file: vec![TriageFile {
            path: "src/foo.rs".into(),
            peer_class: "core".into(),
            metric_lanes: BTreeMap::new(),
            scores: TriageScores {
                leverage: Some(72.0),
                review_risk: Some(PRIORITY_3_UPPER),
                active_lanes: 2,
                actionable: false,
                advisory_only: false,
            },
            semantic_adjustments: None,
            semantic_priority: None,
            grading: super::TriageGrading {
                active_lane_names: vec!["structural_pressure".into(), "control_flow_burden".into()],
                hard_corroborators: Vec::new(),
                secondary_corroborators: vec!["structural_pressure".into(), "control_flow_burden".into()],
                cap_applied: Some(cap::MECHANICAL_ONLY.into()),
                priority_before_cap: Some(ReviewPriority::P1),
                priority_after_cap: Some(ReviewPriority::P3),
                reason: "active=2; hard=none; secondary=structural_pressure,control_flow_burden; cap=mechanical_only; priority P1->P3".into(),
            },
            ..Default::default()
        }],
        hotspots_by_leverage: vec![],
        hotspots_by_review_risk: vec![],
        hotspots_by_invariant_density: vec![],
        ..Default::default()
    };
    let json = serde_json::to_string(&triage).expect("serialises");
    assert!(json.contains("mechanical_only"));
    assert!(json.contains("\"priority_before_cap\":\"P1\""));
    assert!(json.contains("\"priority_after_cap\":\"P3\""));
    let back: TriageMetrics = serde_json::from_str(&json).expect("deserialises");
    let g = &back.per_file[0].grading;
    assert_eq!(g.cap_applied.as_deref(), Some(cap::MECHANICAL_ONLY));
    assert_eq!(g.priority_before_cap, Some(ReviewPriority::P1));
    assert_eq!(g.priority_after_cap, Some(ReviewPriority::P3));
    assert_eq!(g.active_lane_names.len(), 2);

    let legacy = r#"{
        "schema_version": 1,
        "per_file": [{
            "path": "src/legacy.rs",
            "peer_class": "core",
            "semantic_grade": {
                "evidence_tier": "none",
                "base_review_risk": 0.0,
                "base_leverage": 0.0,
                "semantic_review_risk_delta": 0.0,
                "semantic_leverage_delta": 0.0,
                "final_review_risk_grade": "A",
                "final_leverage_grade": "E"
            },
            "grading": {"grade_before_cap": "A", "grade_after_cap": "C"}
        }],
        "by_grade": {"A": {"files": 1}}
    }"#;
    let old: TriageMetrics = serde_json::from_str(legacy).expect("old grade report deserialises");
    assert_eq!(
        old.per_file[0].grading.priority_before_cap,
        Some(ReviewPriority::P1)
    );
    assert_eq!(
        old.per_file[0].grading.priority_after_cap,
        Some(ReviewPriority::P3)
    );
    assert_eq!(
        old.per_file[0]
            .semantic_priority
            .as_ref()
            .map(|p| p.final_review_risk_priority),
        Some(ReviewPriority::P1)
    );
    assert_eq!(old.by_priority.get("A").map(|r| r.files), Some(1));
}

#[test]
fn newer_triage_schema_is_rejected() {
    let json = r#"{"schema_version":4}"#;
    let err = serde_json::from_str::<TriageMetrics>(json).expect_err("v4 must fail closed");
    assert!(err
        .to_string()
        .contains("unsupported triage schema_version 4"));
}
