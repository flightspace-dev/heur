//! F696 review-risk priority layer.
//!
//! Runs after numeric scoring (and after any semantic adjustments) to
//! decide whether a file qualifies for P1 or P2 review priority.
//! The rule is "Hard + 2": at least one hard corroborator AND at least
//! two active lanes. Files that fail it have their review-risk score
//! capped at the upper bound of priority P3; their leverage is left alone
//! and they remain visible in structural-pressure, leverage, and
//! hotspot tables — only the review-risk severity is reduced.
//!
//! The priority record is exposed on every per-file triage entry so
//! consumers don't have to reverse-engineer lane activation from raw
//! percentiles. The pre-cap and post-cap priorities are both present, plus
//! the active lane names, the corroborator partition, the cap label
//! that fired (if any), and a one-line reason for pretty output.
//!
//! Pure logic, no IO.
//!
//! ## Lane classification
//!
//! Hard corroborators (any one promotes the file out of the cap, given
//! at least one other active lane):
//!
//! - `error_contract_friction`
//! - `boundary_friction`
//! - `invariant_density`
//! - `semantic_taxonomy_mismatch` (semantic adjustment reason starts with `taxonomy:`)
//!
//! Mechanical lanes (driven by `deep_nesting`, `fn_loc_warn`,
//! `file_loc_warn`, etc.) — kept fully visible but never hard:
//!
//! - `structural_pressure`
//! - `control_flow_burden`
//!
//! Churn (`change_amplification`) is secondary — it can corroborate a
//! hard signal but never replaces one.
//!
//! Semantic duplication and concept sprawl contribute as secondary
//! evidence only.

use super::{TriageFile, TriageMetrics};
use crate::metrics::semantic::ReviewPriority;
use serde::{Deserialize, Serialize};

/// Upper bound of priority P3 — caps applied by F696 clamp `review_risk`
/// to this value so `ReviewPriority::from_score` returns `P3`.
pub const PRIORITY_3_UPPER: f64 = 69.999;

/// Lane percentile threshold above which a lane is considered "active"
/// for the F696 corroborator count. Mirrors the existing
/// `count_active_lanes` threshold so the new grading layer is not
/// telling a different story than the legacy `scores.active_lanes`
/// field.
pub const ACTIVE_LANE_PCT_THRESHOLD: f64 = 80.0;

pub const HARD_STRUCTURAL_LANES: &[&str] = &[
    "error_contract_friction",
    "boundary_friction",
    "invariant_density",
    // F697 operational-risk lanes — each is fed by precise detectors
    // and carries enough independent signal to clear the Hard+2 cap
    // alongside any other active lane.
    "runtime_risk",
    "ffi_safety",
    "durability_risk",
];

pub const MECHANICAL_LANES: &[&str] = &["structural_pressure", "control_flow_burden"];

pub const SEMANTIC_HARD_TAXONOMY: &str = "semantic_taxonomy_mismatch";
pub const SEMANTIC_SECONDARY_DUPLICATION: &str = "semantic_duplication";
pub const SEMANTIC_SECONDARY_SPRAWL: &str = "semantic_concept_sprawl";

/// F696 cap labels. Stable strings that appear in
/// `TriageGrading::cap_applied` so consumers can branch on them.
pub mod cap {
    pub const BELOW_ABSOLUTE_RISK_FLOOR: &str = "below_absolute_risk_floor";
    pub const MECHANICAL_ONLY: &str = "mechanical_only";
    pub const MECHANICAL_PLUS_CHURN_ONLY: &str = "mechanical_plus_churn_only";
    pub const SEMANTIC_ONLY_NO_STRUCTURAL_OR_HARD: &str = "semantic_only_no_structural_or_hard";
    pub const NO_HARD_CORROBORATOR: &str = "no_hard_corroborator";
    pub const LT_2_ACTIVE_LANES: &str = "lt_2_active_lanes";
}

/// Per-file F696 grading record. Empty until [`finalize_grading`]
/// runs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TriageGrading {
    /// Lane names whose percentile is at least
    /// [`ACTIVE_LANE_PCT_THRESHOLD`], plus any semantic contribution
    /// surfaces (`semantic_taxonomy_mismatch`, `semantic_duplication`,
    /// `semantic_concept_sprawl`) reflected in the file's
    /// `semantic_adjustments`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_lane_names: Vec<String>,
    /// Subset of `active_lane_names` that count as hard corroborators
    /// for review-risk grading.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hard_corroborators: Vec<String>,
    /// Subset of `active_lane_names` that count as secondary evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secondary_corroborators: Vec<String>,
    /// Cap label that fired (one of [`cap`] constants), or `None` when
    /// the file passed the Hard+2 rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_applied: Option<String>,
    /// Review priority derived from the risk score before F696 capping.
    /// `alias` keeps reports written with the old grade vocabulary readable.
    #[serde(
        default,
        alias = "grade_before_cap",
        skip_serializing_if = "Option::is_none"
    )]
    pub priority_before_cap: Option<ReviewPriority>,
    /// Review priority after F696 capping.
    #[serde(
        default,
        alias = "grade_after_cap",
        skip_serializing_if = "Option::is_none"
    )]
    pub priority_after_cap: Option<ReviewPriority>,
    /// Compact human-readable explanation suitable for pretty output.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

impl TriageGrading {
    pub fn is_empty(&self) -> bool {
        self.active_lane_names.is_empty()
            && self.hard_corroborators.is_empty()
            && self.secondary_corroborators.is_empty()
            && self.cap_applied.is_none()
            && self.priority_before_cap.is_none()
            && self.priority_after_cap.is_none()
            && self.reason.is_empty()
    }
}

/// Run F696 grading over a fully populated `TriageMetrics`. Mutates
/// each `TriageFile`'s `grading` record and clamps `review_risk` to
/// the P3 upper bound when the Hard+2 rule fails. When a semantic
/// priority is attached, its `final_review_risk_priority` is rewritten
/// from the post-cap score so the JSON surface stays internally
/// consistent with `scores.review_risk` and `grading.priority_after_cap`.
/// Re-ranks `hotspots_by_review_risk` so consumers see the post-cap
/// ordering.
///
/// Call this exactly once at the end of triage assembly (after any
/// semantic adjustments have been applied). Calling it twice would
/// lose the pre-cap priority history, since the cap rewrites
/// `scores.review_risk` in place and the second call would read the
/// already-clamped value as its `priority_before_cap`.
pub fn finalize_grading(triage: &mut TriageMetrics) {
    finalize_grading_with_floor(triage, super::DEFAULT_ACTIONABLE_WEIGHT_FLOOR);
}

/// Assign priority using the resolved absolute weighted-risk floor. P1/P2 priorities
/// require both the Hard+2 evidence rule and enough absolute risk to
/// make a percentile spike operationally material.
pub fn finalize_grading_with_floor(triage: &mut TriageMetrics, absolute_risk_floor: f64) {
    for f in triage.per_file.iter_mut() {
        let prepared = prepare_grading_inputs(f);
        let review_risk = match f.scores.review_risk {
            Some(r) => r,
            None => {
                f.grading = TriageGrading {
                    active_lane_names: prepared.active_lane_names,
                    hard_corroborators: prepared.hard,
                    secondary_corroborators: prepared.secondary,
                    cap_applied: None,
                    priority_before_cap: None,
                    priority_after_cap: None,
                    reason: String::new(),
                };
                continue;
            }
        };

        let priority_before = ReviewPriority::from_score(review_risk);
        let would_be_p1_or_p2 = matches!(priority_before, ReviewPriority::P1 | ReviewPriority::P2);

        let absolute_risk = f.absolute_weighted_risk;
        let cap_applied = if would_be_p1_or_p2 {
            // Evidence is the primary explanation: if Hard+2 already caps
            // the file, a low absolute-risk floor is not the cause of the
            // cap and must not mask the more useful evidence diagnosis.
            decide_cap(&prepared).or_else(|| {
                (absolute_risk < absolute_risk_floor)
                    .then(|| cap::BELOW_ABSOLUTE_RISK_FLOOR.to_string())
            })
        } else {
            None
        };

        let mut review_risk_after = review_risk;
        if cap_applied.is_some() && review_risk_after > PRIORITY_3_UPPER {
            review_risk_after = PRIORITY_3_UPPER;
        }
        let priority_after = ReviewPriority::from_score(review_risk_after);

        let reason = build_reason_string(
            &prepared.hard,
            &prepared.secondary,
            &prepared.active_lane_names,
            cap_applied.as_deref(),
            priority_before,
            priority_after,
        );

        f.scores.review_risk = Some(review_risk_after);
        // Keep the semantic priority surface honest with the post-cap
        // numeric score. Without this rewrite the JSON ends up with
        // `grading.priority_after_cap = P3` but
        // `semantic_priority.final_review_risk_priority = P2` whenever a
        // F696 cap fires on a file the semantic pass had already
        // assigned a priority.
        if let Some(sg) = f.semantic_priority.as_mut() {
            sg.final_review_risk_priority = priority_after;
            if let Some(lev) = f.scores.leverage {
                sg.final_leverage_priority = ReviewPriority::from_score(lev);
            }
        }
        f.grading = TriageGrading {
            active_lane_names: prepared.active_lane_names,
            hard_corroborators: prepared.hard,
            secondary_corroborators: prepared.secondary,
            cap_applied,
            priority_before_cap: Some(priority_before),
            priority_after_cap: Some(priority_after),
            reason,
        };
    }

    let limit = crate::metrics::DEFAULT_HOTSPOT_LIMIT;
    triage.hotspots_by_review_risk =
        super::aggregate::top_n_hotspots(&triage.per_file, |f| f.scores.review_risk, limit);
}

#[derive(Debug, Default)]
struct PreparedGrading {
    active_lane_names: Vec<String>,
    hard: Vec<String>,
    secondary: Vec<String>,
    active_mechanical: u32,
    active_churn: u32,
    active_other_structural: u32,
    active_hard_structural: u32,
    semantic_hard: u32,
    semantic_secondary: u32,
}

impl PreparedGrading {
    fn active_count(&self) -> u32 {
        self.active_lane_names.len() as u32
    }

    fn has_hard(&self) -> bool {
        !self.hard.is_empty()
    }

    fn active_structural_total(&self) -> u32 {
        self.active_mechanical
            + self.active_churn
            + self.active_other_structural
            + self.active_hard_structural
    }
}

fn prepare_grading_inputs(f: &TriageFile) -> PreparedGrading {
    let mut p = PreparedGrading::default();
    collect_structural_grading_lanes(f, &mut p);
    if let Some(adj) = &f.semantic_adjustments {
        collect_semantic_grading_lanes(adj, &mut p);
    }
    p
}

fn collect_structural_grading_lanes(f: &TriageFile, p: &mut PreparedGrading) {
    for (name, lane) in &f.metric_lanes {
        if !lane.contributes_to_composite(name) {
            continue;
        }
        let Some(pct) = lane.percentile_global else {
            continue;
        };
        if pct < ACTIVE_LANE_PCT_THRESHOLD {
            continue;
        }
        p.active_lane_names.push(name.clone());
        if HARD_STRUCTURAL_LANES.contains(&name.as_str()) {
            p.hard.push(name.clone());
            p.active_hard_structural += 1;
        } else if MECHANICAL_LANES.contains(&name.as_str()) {
            p.secondary.push(name.clone());
            p.active_mechanical += 1;
        } else if name == "change_amplification" {
            p.secondary.push(name.clone());
            p.active_churn += 1;
        } else {
            p.secondary.push(name.clone());
            p.active_other_structural += 1;
        }
    }
}

fn collect_semantic_grading_lanes(
    adj: &crate::metrics::semantic::SemanticAdjustments,
    p: &mut PreparedGrading,
) {
    let has_prefix = |prefix: &str| adj.reasons.iter().any(|r| r.starts_with(prefix));

    if has_prefix("taxonomy:") {
        p.hard.push(SEMANTIC_HARD_TAXONOMY.into());
        p.active_lane_names.push(SEMANTIC_HARD_TAXONOMY.into());
        p.semantic_hard += 1;
    }
    for (present, label) in [
        (
            has_prefix("semantic_duplication"),
            SEMANTIC_SECONDARY_DUPLICATION,
        ),
        (has_prefix("concept_sprawl"), SEMANTIC_SECONDARY_SPRAWL),
    ] {
        if present {
            p.secondary.push(label.into());
            p.active_lane_names.push(label.into());
            p.semantic_secondary += 1;
        }
    }
}

fn decide_cap(p: &PreparedGrading) -> Option<String> {
    if p.has_hard() && p.active_count() >= 2 {
        return None;
    }
    if p.has_hard() {
        // Hard corroborator present but only one active lane.
        return Some(cap::LT_2_ACTIVE_LANES.into());
    }
    let semantic_total = p.semantic_hard + p.semantic_secondary;
    let only_mechanical = p.active_other_structural == 0
        && p.active_hard_structural == 0
        && semantic_total == 0
        && p.active_mechanical > 0;
    if only_mechanical && p.active_churn == 0 {
        return Some(cap::MECHANICAL_ONLY.into());
    }
    if only_mechanical && p.active_churn > 0 {
        return Some(cap::MECHANICAL_PLUS_CHURN_ONLY.into());
    }
    let only_secondary_mechanical_churn = p.active_other_structural == 0
        && p.active_hard_structural == 0
        && semantic_total == 0
        && (p.active_mechanical > 0 || p.active_churn > 0);
    if only_secondary_mechanical_churn {
        return Some(cap::MECHANICAL_PLUS_CHURN_ONLY.into());
    }
    if p.active_structural_total() == 0 && semantic_total > 0 {
        return Some(cap::SEMANTIC_ONLY_NO_STRUCTURAL_OR_HARD.into());
    }
    Some(cap::NO_HARD_CORROBORATOR.into())
}

fn build_reason_string(
    hard: &[String],
    secondary: &[String],
    active: &[String],
    cap_applied: Option<&str>,
    before: ReviewPriority,
    after: ReviewPriority,
) -> String {
    let hard_str = if hard.is_empty() {
        "none".to_string()
    } else {
        hard.join(",")
    };
    let sec_str = if secondary.is_empty() {
        "none".to_string()
    } else {
        secondary.join(",")
    };
    match cap_applied {
        Some(label) => format!(
            "active={}; hard={}; secondary={}; cap={}; priority {:?}->{:?}",
            active.len(),
            hard_str,
            sec_str,
            label,
            before,
            after
        ),
        None => format!(
            "active={}; hard={}; secondary={}; priority {:?}",
            active.len(),
            hard_str,
            sec_str,
            before
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::semantic::SemanticAdjustments;
    use crate::metrics::triage::{MetricLane, TriageFile, TriageScores};
    use std::collections::BTreeMap;

    fn lane(pct: f64) -> MetricLane {
        MetricLane {
            raw: Some(1.0),
            percentile_global: Some(pct),
            percentile_peer: None,
            available: true,
            evidence: Vec::new(),
        }
    }

    fn file_with_lanes(
        path: &str,
        review_risk: f64,
        lanes: &[(&str, f64)],
        adj: Option<SemanticAdjustments>,
    ) -> TriageFile {
        let mut metric_lanes: BTreeMap<String, MetricLane> = BTreeMap::new();
        for (name, pct) in lanes {
            metric_lanes.insert((*name).into(), lane(*pct));
        }
        TriageFile {
            path: path.into(),
            peer_class: "core".into(),
            // Keep the existing Hard+2 tests above the independent
            // absolute-risk floor; floor-specific tests override this.
            absolute_weighted_risk: 100.0,
            metric_lanes,
            scores: TriageScores {
                leverage: Some(50.0),
                review_risk: Some(review_risk),
                active_lanes: lanes
                    .iter()
                    .filter(|(_, p)| *p >= ACTIVE_LANE_PCT_THRESHOLD)
                    .count() as u32,
                actionable: false,
                advisory_only: false,
            },
            semantic_adjustments: adj,
            semantic_priority: None,
            grading: TriageGrading::default(),
            ..Default::default()
        }
    }

    #[test]
    fn mechanical_only_caps_at_p3() {
        let mut t = TriageMetrics {
            schema_version: 1,
            per_file: vec![file_with_lanes(
                "src/foo.rs",
                88.0,
                &[("structural_pressure", 95.0), ("control_flow_burden", 92.0)],
                None,
            )],
            ..Default::default()
        };
        finalize_grading(&mut t);
        let f = &t.per_file[0];
        assert_eq!(f.scores.review_risk, Some(PRIORITY_3_UPPER));
        assert_eq!(f.grading.cap_applied.as_deref(), Some(cap::MECHANICAL_ONLY));
        assert_eq!(f.grading.priority_before_cap, Some(ReviewPriority::P1));
        assert_eq!(f.grading.priority_after_cap, Some(ReviewPriority::P3));
    }

    #[test]
    fn mechanical_plus_churn_caps_at_p3() {
        let mut t = TriageMetrics {
            schema_version: 1,
            per_file: vec![file_with_lanes(
                "src/foo.rs",
                75.0,
                &[
                    ("structural_pressure", 95.0),
                    ("control_flow_burden", 92.0),
                    ("change_amplification", 90.0),
                ],
                None,
            )],
            ..Default::default()
        };
        finalize_grading(&mut t);
        let f = &t.per_file[0];
        assert_eq!(f.scores.review_risk, Some(PRIORITY_3_UPPER));
        assert_eq!(
            f.grading.cap_applied.as_deref(),
            Some(cap::MECHANICAL_PLUS_CHURN_ONLY)
        );
    }

    #[test]
    fn hard_corroborator_with_two_lanes_keeps_p1() {
        let mut t = TriageMetrics {
            schema_version: 1,
            per_file: vec![file_with_lanes(
                "src/store.rs",
                88.0,
                &[("invariant_density", 95.0), ("structural_pressure", 90.0)],
                None,
            )],
            ..Default::default()
        };
        finalize_grading(&mut t);
        let f = &t.per_file[0];
        assert_eq!(f.scores.review_risk, Some(88.0));
        assert!(f.grading.cap_applied.is_none());
        assert_eq!(f.grading.priority_after_cap, Some(ReviewPriority::P1));
        assert!(f
            .grading
            .hard_corroborators
            .iter()
            .any(|n| n == "invariant_density"));
    }

    #[test]
    fn absolute_risk_floor_caps_otherwise_qualified_p1_priority() {
        let mut file = file_with_lanes(
            "src/store.rs",
            88.0,
            &[("invariant_density", 95.0), ("structural_pressure", 90.0)],
            None,
        );
        file.absolute_weighted_risk = 14.7;
        let mut t = TriageMetrics {
            schema_version: 1,
            per_file: vec![file],
            ..Default::default()
        };
        finalize_grading_with_floor(&mut t, 20.0);
        let f = &t.per_file[0];
        assert_eq!(f.scores.review_risk, Some(PRIORITY_3_UPPER));
        assert_eq!(
            f.grading.cap_applied.as_deref(),
            Some(cap::BELOW_ABSOLUTE_RISK_FLOOR)
        );
        assert_eq!(f.grading.priority_after_cap, Some(ReviewPriority::P3));
    }

    #[test]
    fn evidence_cap_takes_precedence_when_absolute_floor_also_applies() {
        let mut file = file_with_lanes(
            "src/mechanical.rs",
            88.0,
            &[("structural_pressure", 95.0), ("control_flow_burden", 90.0)],
            None,
        );
        file.absolute_weighted_risk = 14.0;
        let mut t = TriageMetrics {
            schema_version: 1,
            per_file: vec![file],
            ..Default::default()
        };
        finalize_grading_with_floor(&mut t, 20.0);
        assert_eq!(
            t.per_file[0].grading.cap_applied.as_deref(),
            Some(cap::MECHANICAL_ONLY)
        );
    }

    #[test]
    fn high_absolute_risk_does_not_trigger_floor_cap() {
        let mut file = file_with_lanes(
            "src/store.rs",
            88.0,
            &[("invariant_density", 95.0), ("structural_pressure", 90.0)],
            None,
        );
        file.absolute_weighted_risk = 25.0;
        let mut t = TriageMetrics {
            schema_version: 1,
            per_file: vec![file],
            ..Default::default()
        };
        finalize_grading_with_floor(&mut t, 20.0);
        let f = &t.per_file[0];
        assert_eq!(f.scores.review_risk, Some(88.0));
        assert!(f.grading.cap_applied.is_none());
        assert_eq!(f.grading.priority_after_cap, Some(ReviewPriority::P1));
    }

    #[test]
    fn hard_alone_caps_lt_two() {
        let mut t = TriageMetrics {
            schema_version: 1,
            per_file: vec![file_with_lanes(
                "src/store.rs",
                90.0,
                &[("invariant_density", 95.0)],
                None,
            )],
            ..Default::default()
        };
        finalize_grading(&mut t);
        let f = &t.per_file[0];
        assert_eq!(f.scores.review_risk, Some(PRIORITY_3_UPPER));
        assert_eq!(
            f.grading.cap_applied.as_deref(),
            Some(cap::LT_2_ACTIVE_LANES)
        );
    }

    #[test]
    fn semantic_taxonomy_is_hard_corroborator() {
        let adj = SemanticAdjustments {
            leverage_delta: 0.0,
            review_risk_delta: 3.0,
            caps_applied: Vec::new(),
            reasons: vec!["taxonomy: ui contains store terms".into()],
            structured_reasons: Vec::new(),
        };
        let mut t = TriageMetrics {
            schema_version: 1,
            per_file: vec![file_with_lanes(
                "src/foo.rs",
                86.0,
                &[("structural_pressure", 95.0)],
                Some(adj),
            )],
            ..Default::default()
        };
        finalize_grading(&mut t);
        let f = &t.per_file[0];
        assert_eq!(f.scores.review_risk, Some(86.0));
        assert!(f.grading.cap_applied.is_none());
        assert!(f
            .grading
            .hard_corroborators
            .iter()
            .any(|n| n == SEMANTIC_HARD_TAXONOMY));
    }

    #[test]
    fn concept_sprawl_alone_is_secondary_and_capped() {
        let adj = SemanticAdjustments {
            leverage_delta: 4.0,
            review_risk_delta: 0.0,
            caps_applied: Vec::new(),
            reasons: vec!["concept_sprawl: 80 score across 5 concept groups".into()],
            structured_reasons: Vec::new(),
        };
        let mut t = TriageMetrics {
            schema_version: 1,
            per_file: vec![file_with_lanes("src/foo.rs", 88.0, &[], Some(adj))],
            ..Default::default()
        };
        finalize_grading(&mut t);
        let f = &t.per_file[0];
        assert_eq!(f.scores.review_risk, Some(PRIORITY_3_UPPER));
        assert_eq!(
            f.grading.cap_applied.as_deref(),
            Some(cap::SEMANTIC_ONLY_NO_STRUCTURAL_OR_HARD)
        );
    }

    #[test]
    fn already_p3_or_lower_priority_is_not_capped() {
        let mut t = TriageMetrics {
            schema_version: 1,
            per_file: vec![file_with_lanes(
                "src/foo.rs",
                55.0,
                &[("structural_pressure", 95.0)],
                None,
            )],
            ..Default::default()
        };
        finalize_grading(&mut t);
        let f = &t.per_file[0];
        assert_eq!(f.scores.review_risk, Some(55.0));
        assert!(f.grading.cap_applied.is_none());
        assert_eq!(f.grading.priority_after_cap, Some(ReviewPriority::P3));
    }
}
