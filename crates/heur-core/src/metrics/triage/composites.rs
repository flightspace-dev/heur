//! F697 — per-file and workspace composite rollups.
//!
//! Two passes:
//!
//! - [`populate_per_file_composites`] is per-file. It joins each
//!   `TriageFile` against the workspace `Finding` list and the lane raw
//!   values to produce `risk_categories`, `lane_contributions`,
//!   `category_contributions`, `evidence_refs`, `hard_corroborator_refs`,
//!   and `advisory_refs`. Run after [`finalize_grading`] so the
//!   active-lane / hard-corroborator partition is already on each file.
//!
//! - [`populate_workspace_composites`] is workspace-level. It walks the
//!   per-file records (now populated) and produces `by_lane`,
//!   `by_risk_category`, `by_hard_corroborator`, `by_priority`, and
//!   `by_cap_reason` rollups on the outer `TriageMetrics`.
//!
//! Pure logic, no IO. Consumers that don't run grading (legacy
//! call paths) get empty composites — the `is_empty` predicates on
//! the new sub-types render the JSON surface invisibly empty.

use super::grading::{ACTIVE_LANE_PCT_THRESHOLD, HARD_STRUCTURAL_LANES};
use super::lanes::{
    DURABILITY_RISK_LINTS, FFI_SAFETY_LINTS, LANE_DURABILITY_RISK, LANE_FFI_SAFETY,
    LANE_RUNTIME_RISK, RUNTIME_RISK_LINTS,
};
use super::{
    CategoryContribution, HardCorroboratorRollup, LaneContribution, LaneRollup, PriorityRollup,
    RiskCategoryRollup, TriageMetrics,
};
use crate::report::finding::risk_category;
use crate::report::RunReport;
use std::collections::{BTreeMap, BTreeSet};

/// Cap on the number of `lints` / `example_paths` strings carried in a
/// `RiskCategoryRollup` — keeps the JSON envelope compact even when a
/// category fires across hundreds of files.
const RISK_CATEGORY_LIST_CAP: usize = 25;

/// F697 — closed map from `Finding.risk_category` value to the hard
/// corroborator lane name that should fire when the category is active.
/// Categories not in the map are advisory-only.
pub const RISK_CATEGORY_HARD_LANE: &[(&str, &str)] = &[
    (risk_category::PORTABILITY, LANE_RUNTIME_RISK),
    (risk_category::RUNTIME_CONCURRENCY, LANE_RUNTIME_RISK),
    (risk_category::FFI_BOUNDARY, LANE_FFI_SAFETY),
    (risk_category::RESOURCE_LIFECYCLE, LANE_RUNTIME_RISK),
    (risk_category::DURABILITY, LANE_DURABILITY_RISK),
];

/// Populate per-file composite fields on every `TriageFile`. Mutates the
/// envelope in place. Safe to call without `finalize_grading` having
/// run, in which case `hard_corroborator_refs` is empty for every file
/// because no lane is marked hard yet.
pub fn populate_per_file_composites(triage: &mut TriageMetrics, report: &RunReport) {
    let findings_by_path = group_findings_by_path(report);
    let lints_by_lane = lints_by_lane();
    let category_to_hard_lane: BTreeMap<&str, &str> =
        RISK_CATEGORY_HARD_LANE.iter().copied().collect();

    for f in triage.per_file.iter_mut() {
        let file_findings = findings_by_path
            .get(f.path.as_str())
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        populate_single_file_composites(f, file_findings, &lints_by_lane, &category_to_hard_lane);
    }
}

fn populate_single_file_composites(
    f: &mut super::TriageFile,
    file_findings: &[&crate::report::finding::Finding],
    lints_by_lane: &BTreeMap<String, &'static [&'static str]>,
    category_to_hard_lane: &BTreeMap<&str, &str>,
) {
    let (risk_categories, category_findings, lane_findings, evidence_refs) =
        index_file_findings(file_findings, lints_by_lane);
    let active_lanes: BTreeSet<String> = f.grading.active_lane_names.iter().cloned().collect();
    let hard_lanes: BTreeSet<String> = f.grading.hard_corroborators.iter().cloned().collect();
    let (lane_contributions, hard_corroborator_refs, advisory_refs) =
        build_lane_contributions(&f.metric_lanes, &lane_findings, &active_lanes, &hard_lanes);
    let category_contributions = build_category_contributions(
        &category_findings,
        category_to_hard_lane,
        &active_lanes,
        &hard_lanes,
    );

    f.risk_categories = risk_categories.into_iter().collect();
    f.lane_contributions = lane_contributions;
    f.category_contributions = category_contributions;
    f.evidence_refs = evidence_refs.into_iter().collect();
    f.hard_corroborator_refs = hard_corroborator_refs.into_iter().collect();
    f.advisory_refs = advisory_refs.into_iter().collect();
}

type FileFindingIndex = (
    BTreeSet<String>,
    BTreeMap<String, Vec<String>>,
    BTreeMap<String, Vec<String>>,
    BTreeSet<String>,
);

fn index_file_findings(
    file_findings: &[&crate::report::finding::Finding],
    lints_by_lane: &BTreeMap<String, &'static [&'static str]>,
) -> FileFindingIndex {
    let mut risk_categories = BTreeSet::new();
    let mut category_findings: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut lane_findings: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut evidence_refs = BTreeSet::new();

    for finding in file_findings {
        evidence_refs.insert(finding.id.clone());
        if let Some(cat) = finding.risk_category.as_ref() {
            risk_categories.insert(cat.clone());
            category_findings
                .entry(cat.clone())
                .or_default()
                .push(finding.id.clone());
        }
        for (lane_name, lints) in lints_by_lane {
            if lints.contains(&finding.lint.0.as_str()) {
                lane_findings
                    .entry(lane_name.clone())
                    .or_default()
                    .push(finding.id.clone());
            }
        }
    }
    (
        risk_categories,
        category_findings,
        lane_findings,
        evidence_refs,
    )
}

fn build_lane_contributions(
    metric_lanes: &BTreeMap<String, super::MetricLane>,
    lane_findings: &BTreeMap<String, Vec<String>>,
    active_lanes: &BTreeSet<String>,
    hard_lanes: &BTreeSet<String>,
) -> (Vec<LaneContribution>, BTreeSet<String>, BTreeSet<String>) {
    let mut contributions = Vec::new();
    let mut hard_refs = BTreeSet::new();
    let mut advisory_refs = BTreeSet::new();

    for (lane_name, lane) in metric_lanes {
        if !lane.available {
            continue;
        }
        let percentile = lane.percentile_global;
        let active = lane.contributes_to_composite(lane_name)
            && (active_lanes.contains(lane_name)
                || percentile.is_some_and(|p| p >= ACTIVE_LANE_PCT_THRESHOLD));
        let hard = hard_lanes.contains(lane_name)
            || (HARD_STRUCTURAL_LANES.contains(&lane_name.as_str()) && active);
        let evidence = lane_findings.get(lane_name).cloned().unwrap_or_default();
        if hard {
            hard_refs.extend(evidence.iter().cloned());
        } else if active {
            advisory_refs.extend(evidence.iter().cloned());
        }
        let has_signal =
            lane.raw.unwrap_or(0.0) > 0.0 || percentile.is_some() || !evidence.is_empty();
        if !has_signal {
            continue;
        }
        contributions.push(LaneContribution {
            lane: lane_name.clone(),
            raw: lane.raw.unwrap_or(0.0),
            percentile,
            active,
            hard,
            evidence_refs: evidence,
        });
    }
    contributions.sort_by(|a, b| {
        b.hard
            .cmp(&a.hard)
            .then_with(|| b.active.cmp(&a.active))
            .then_with(|| a.lane.cmp(&b.lane))
    });
    (contributions, hard_refs, advisory_refs)
}

fn build_category_contributions(
    category_findings: &BTreeMap<String, Vec<String>>,
    category_to_hard_lane: &BTreeMap<&str, &str>,
    active_lanes: &BTreeSet<String>,
    hard_lanes: &BTreeSet<String>,
) -> Vec<CategoryContribution> {
    let mut contributions: Vec<CategoryContribution> = category_findings
        .iter()
        .map(|(cat, ids)| {
            let hard = category_to_hard_lane
                .get(cat.as_str())
                .is_some_and(|lane| hard_lanes.contains(*lane) || active_lanes.contains(*lane));
            CategoryContribution {
                category: cat.clone(),
                finding_count: ids.len() as u32,
                hard,
                evidence_refs: ids.clone(),
            }
        })
        .collect();
    contributions.sort_by(|a, b| {
        b.hard
            .cmp(&a.hard)
            .then_with(|| b.finding_count.cmp(&a.finding_count))
            .then_with(|| a.category.cmp(&b.category))
    });
    contributions
}

/// Populate workspace-level rollups. Run after
/// [`populate_per_file_composites`].
pub fn populate_workspace_composites(triage: &mut TriageMetrics, report: &RunReport) {
    let mut by_lane: BTreeMap<String, LaneRollup> = BTreeMap::new();
    let mut by_priority: BTreeMap<String, PriorityRollup> = BTreeMap::new();
    let mut by_cap_reason: BTreeMap<String, u32> = BTreeMap::new();
    let mut by_hard: BTreeMap<String, HardCorroboratorRollup> = BTreeMap::new();

    for f in &triage.per_file {
        for (name, lane) in &f.metric_lanes {
            accumulate_lane_rollup(by_lane.entry(name.clone()).or_default(), name, lane);
        }
        if let Some(priority) = f.grading.priority_after_cap {
            let entry = by_priority.entry(format!("{priority:?}")).or_default();
            entry.files += 1;
            if !f.grading.hard_corroborators.is_empty() {
                entry.with_hard_corroborator += 1;
            }
            if f.grading.cap_applied.is_some() {
                entry.capped += 1;
            }
        }
        if let Some(cap) = f.grading.cap_applied.as_ref() {
            *by_cap_reason.entry(cap.clone()).or_insert(0) += 1;
        }
        let is_p1_or_p2 = matches!(
            f.grading.priority_after_cap,
            Some(crate::metrics::semantic::ReviewPriority::P1)
                | Some(crate::metrics::semantic::ReviewPriority::P2)
        );
        for hc in &f.grading.hard_corroborators {
            let entry = by_hard.entry(hc.clone()).or_default();
            entry.files += 1;
            if is_p1_or_p2 {
                entry.p1_or_p2_files += 1;
            }
        }
    }

    triage.by_lane = by_lane;
    triage.by_risk_category = build_risk_category_rollup(report);
    triage.by_hard_corroborator = by_hard;
    triage.by_priority = by_priority;
    triage.by_cap_reason = by_cap_reason;
}

fn accumulate_lane_rollup(entry: &mut LaneRollup, name: &str, lane: &super::MetricLane) {
    if !lane.available {
        return;
    }
    entry.available_files += 1;
    if let Some(raw) = lane.raw {
        entry.raw_total += raw;
        if raw > entry.raw_max {
            entry.raw_max = raw;
        }
    }
    if lane.contributes_to_composite(name)
        && matches!(lane.percentile_global, Some(p) if p >= ACTIVE_LANE_PCT_THRESHOLD)
    {
        entry.active_files += 1;
    }
}

fn group_findings_by_path(
    report: &RunReport,
) -> BTreeMap<&str, Vec<&crate::report::finding::Finding>> {
    let mut out: BTreeMap<&str, Vec<&crate::report::finding::Finding>> = BTreeMap::new();
    for f in &report.findings {
        out.entry(f.path.as_str()).or_default().push(f);
    }
    out
}

fn lints_by_lane() -> BTreeMap<String, &'static [&'static str]> {
    let mut out: BTreeMap<String, &'static [&'static str]> = BTreeMap::new();
    out.insert(LANE_RUNTIME_RISK.to_string(), RUNTIME_RISK_LINTS);
    out.insert(LANE_FFI_SAFETY.to_string(), FFI_SAFETY_LINTS);
    out.insert(LANE_DURABILITY_RISK.to_string(), DURABILITY_RISK_LINTS);
    out.insert(
        "control_flow_burden".to_string(),
        &["deep_nesting"] as &'static [&'static str],
    );
    out.insert(
        "error_contract_friction".to_string(),
        &["unwrap_in_result_fn"] as &'static [&'static str],
    );
    out
}

/// (finding_count, paths, lints, finding_ids) bag built per
/// risk-category before being projected into the public
/// `RiskCategoryRollup`. Named to keep clippy happy and the
/// builder readable.
type CategoryBag = (u32, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>);

fn build_risk_category_rollup(report: &RunReport) -> BTreeMap<String, RiskCategoryRollup> {
    let mut by_category: BTreeMap<String, CategoryBag> = BTreeMap::new();
    for f in &report.findings {
        let Some(cat) = f.risk_category.as_ref() else {
            continue;
        };
        let entry = by_category.entry(cat.clone()).or_default();
        entry.0 += 1;
        entry.1.insert(f.path.clone());
        entry.2.insert(f.lint.0.clone());
        entry.3.insert(f.path.clone());
    }
    let mut out: BTreeMap<String, RiskCategoryRollup> = BTreeMap::new();
    for (cat, (findings, paths_set, lints_set, example_paths_set)) in by_category {
        let lints: Vec<String> = lints_set.into_iter().take(RISK_CATEGORY_LIST_CAP).collect();
        let example_paths: Vec<String> = example_paths_set
            .into_iter()
            .take(RISK_CATEGORY_LIST_CAP)
            .collect();
        out.insert(
            cat,
            RiskCategoryRollup {
                findings,
                files: paths_set.len() as u32,
                lints,
                example_paths,
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::triage::lanes::{LANE_FFI_SAFETY, LANE_RUNTIME_RISK};
    use crate::metrics::triage::{MetricLane, TriageFile, TriageMetrics};
    use crate::report::finding::{
        risk_category, Axis, BaselineStatus, Finding, LintName, LocalContext, Severity, SpanRange,
    };
    use crate::report::{RunReport, Summary};

    fn finding(id: &str, lint: &str, path: &str, cat: Option<&str>) -> Finding {
        Finding {
            scope: Default::default(),
            schema_version: crate::report::SCHEMA_VERSION,
            id: id.into(),
            reconciliation_keys: Vec::new(),
            crate_name: None,
            target_kind: None,
            lint: LintName::new(lint),
            severity: Severity::Warn,
            axis: Axis::Safety,
            path: path.into(),
            line: 1,
            col: 1,
            span: SpanRange {
                start: (1, 1),
                end: (1, 5),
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
            confidence: Some(1.0),
            false_positive_shape: None,
            risk_category: cat.map(String::from),
            evidence: None,
        }
    }

    fn run_report(findings: Vec<Finding>) -> RunReport {
        RunReport {
            schema_version: crate::report::SCHEMA_VERSION,
            tool: "heur".into(),
            tool_version: "test".into(),
            lint_set_version: "test".into(),
            generated_at: "2026-04-25T00:00:00Z".into(),
            run_id: String::new(),
            invocations: Vec::new(),
            summary: Summary::from_findings(&findings),
            metrics: crate::metrics::Metrics::default(),
            findings,
            touched_files: Vec::new(),
            since_ref: None,
            ext: std::collections::BTreeMap::new(),
            ..Default::default()
        }
    }

    fn lane_at(pct: f64, raw: f64) -> MetricLane {
        MetricLane {
            raw: Some(raw),
            percentile_global: Some(pct),
            percentile_peer: None,
            available: true,
            evidence: Vec::new(),
        }
    }

    #[test]
    fn risk_categories_dedup_and_sort_per_file() {
        let mut triage = TriageMetrics::default();
        let f1 = finding(
            "F-a-foo-0",
            "path_to_str_unwrap",
            "src/foo.rs",
            Some(risk_category::PORTABILITY),
        );
        let f2 = finding(
            "F-b-foo-0",
            "unsafe_impl_send_sync",
            "src/foo.rs",
            Some(risk_category::FFI_BOUNDARY),
        );
        let f3 = finding(
            "F-c-foo-0",
            "path_to_str_unwrap",
            "src/foo.rs",
            Some(risk_category::PORTABILITY),
        );
        let report = run_report(vec![f1, f2, f3]);
        triage.per_file.push(TriageFile {
            path: "src/foo.rs".into(),
            ..Default::default()
        });
        populate_per_file_composites(&mut triage, &report);
        let f = &triage.per_file[0];
        assert_eq!(
            f.risk_categories,
            vec!["ffi_boundary".to_string(), "portability".to_string()]
        );
        assert_eq!(f.evidence_refs.len(), 3);
        // category_contributions counts findings per category.
        let port = f
            .category_contributions
            .iter()
            .find(|c| c.category == "portability")
            .unwrap();
        assert_eq!(port.finding_count, 2);
    }

    #[test]
    fn lane_contributions_mark_active_and_hard() {
        let mut triage = TriageMetrics::default();
        let mut metric_lanes = std::collections::BTreeMap::new();
        metric_lanes.insert(LANE_RUNTIME_RISK.to_string(), lane_at(95.0, 12.0));
        metric_lanes.insert(LANE_FFI_SAFETY.to_string(), lane_at(40.0, 1.0));
        let f = finding(
            "F-a-foo-0",
            "path_to_str_unwrap",
            "src/foo.rs",
            Some(risk_category::PORTABILITY),
        );
        triage.per_file.push(TriageFile {
            path: "src/foo.rs".into(),
            metric_lanes,
            grading: crate::metrics::triage::TriageGrading {
                active_lane_names: vec![LANE_RUNTIME_RISK.into()],
                hard_corroborators: vec![LANE_RUNTIME_RISK.into()],
                ..Default::default()
            },
            ..Default::default()
        });
        let report = run_report(vec![f]);
        populate_per_file_composites(&mut triage, &report);
        let f = &triage.per_file[0];
        let runtime = f
            .lane_contributions
            .iter()
            .find(|c| c.lane == LANE_RUNTIME_RISK)
            .unwrap();
        assert!(runtime.active);
        assert!(runtime.hard);
        assert_eq!(runtime.evidence_refs, vec!["F-a-foo-0".to_string()]);
        assert_eq!(f.hard_corroborator_refs, vec!["F-a-foo-0".to_string()]);
    }

    #[test]
    fn workspace_rollups_count_priorities_and_caps() {
        use crate::metrics::semantic::ReviewPriority;
        let mut triage = TriageMetrics::default();
        triage.per_file.push(TriageFile {
            path: "src/a.rs".into(),
            grading: crate::metrics::triage::TriageGrading {
                priority_after_cap: Some(ReviewPriority::P3),
                cap_applied: Some("mechanical_only".into()),
                ..Default::default()
            },
            ..Default::default()
        });
        triage.per_file.push(TriageFile {
            path: "src/b.rs".into(),
            grading: crate::metrics::triage::TriageGrading {
                priority_after_cap: Some(ReviewPriority::P1),
                hard_corroborators: vec!["runtime_risk".into()],
                ..Default::default()
            },
            ..Default::default()
        });
        let report = run_report(Vec::new());
        populate_per_file_composites(&mut triage, &report);
        populate_workspace_composites(&mut triage, &report);
        assert_eq!(triage.by_priority.get("P3").map(|p| p.files), Some(1));
        assert_eq!(triage.by_priority.get("P1").map(|p| p.files), Some(1));
        assert_eq!(triage.by_cap_reason.get("mechanical_only"), Some(&1));
        assert_eq!(
            triage
                .by_hard_corroborator
                .get("runtime_risk")
                .map(|h| h.p1_or_p2_files),
            Some(1)
        );
    }
}
