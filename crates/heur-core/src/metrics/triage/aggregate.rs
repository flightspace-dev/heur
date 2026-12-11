//! Score aggregation: turn per-file lane raw values into `leverage`,
//! `review_risk`, `active_lanes`, `actionable`, and `advisory_only`.
//!
//! The F691 v2 formulas blend the lanes the lane layer can emit for
//! `leverage` and `review_risk`. The aggregator
//! renormalises the contributing weights so a file isn't penalised because
//! `boundary_friction` and friends haven't shipped yet, or because an
//! event-evidence detector ran and found nothing — this is the
//! contract from the F691 spec: "If git history is unavailable, emit
//! `null`/`unavailable` for this lane and exclude it from weighted
//! totals by renormalizing weights."
//!
//! `active_lanes` counts lanes whose percentile is at least 80; the
//! actionable gate also requires three active lanes, a non-tiny file,
//! and the configured absolute weighted-risk floor.
//!
//! Pure logic, no IO.

use super::lanes::{
    LANE_BOUNDARY_FRICTION, LANE_CHANGE_AMPLIFICATION, LANE_COMMENT_CONTRACT_RISK,
    LANE_COMPRESSION, LANE_CONTROL_FLOW, LANE_DURABILITY_RISK, LANE_ERROR_CONTRACT,
    LANE_FFI_SAFETY, LANE_INVARIANT_DENSITY, LANE_RUNTIME_RISK,
};
use super::peer_class::PeerClassifier;
use super::percentile::percentile_ranks;
use super::{
    MetricLane, PerFileLanes, TriageFile, TriageGrading, TriageHotspot, TriageMetrics, TriageScores,
};
use std::collections::BTreeMap;

/// Tiny-file SLOC threshold below which a file is reported advisory-only
/// even when its lanes spike. F691: "Tiny files with one hot lane are
/// advisory-only, not actionable."
pub const TINY_FILE_SLOC: u64 = 100;

/// Per-peer-class deduction applied to `leverage` only — never to
/// `review_risk`. F691 calls this `legitimate_explicitness_allowance`:
/// "Render/TUI accumulators and persistence/schema code need peer-class
/// handling and legitimate-explicitness allowances."
///
/// The motivation is concrete: `acme-core/src/store/sqlite.rs` and
/// the surrounding authority surface carry hundreds of legitimately
/// verbose SQL strings, schema definitions, and explicit serde
/// plumbing. The lane percentiles correctly mark them as high-pressure
/// — and they should remain high in `review_risk` — but the *refactor
/// payoff* implied by leverage is over-promised. A small per-class
/// allowance subtracted from leverage encodes "this verbosity is
/// expected for the peer class" without hiding the file from audit
/// priority.
///
/// Magnitudes are intentionally small (≤ 6 points) so a genuinely
/// over-pressurised authority file still ranks where it should; this
/// is a tilt, not a mask.
pub fn peer_class_leverage_allowance(peer_class: &str) -> f64 {
    // These magnitudes are asserted defaults, not an empirical calibration.
    // Corpus-visible effects must be pinned by
    // `scripts/verify_corpus_expectations.py`; tuning remains config-side,
    // not policy-side, and these numbers do not gate anything.
    match peer_class {
        // Persistence, schema, OCC handling, comms ingestion — the
        // explicitness is the contract.
        "authority" => 3.0,
        // Render/parser/TUI accumulators frequently look like
        // refactor candidates but are legitimately stateful per F691's
        // stress-test guardrails.
        "tui" => 3.0,
        // Some boundary code (typed adapters, response builders) is
        // genuinely typed-ceremony-heavy — small allowance.
        "boundary" => 1.0,
        // F699 Phase 3 — custom labels (`parser`, `embedded`, etc.)
        // get no built-in allowance. Consumers tune them via
        // `[[peer_class_allowances]]` in `boundary.toml`.
        _ => 0.0,
    }
}

/// F699 Phase 3 — resolve the leverage allowance for a peer class,
/// preferring a consumer override from `[[peer_class_allowances]]`
/// over the built-in default. Pure helper so callers don't have to
/// remember the precedence rule.
pub fn resolve_leverage_allowance(peer: &PeerClassifier, peer_class: &str) -> f64 {
    peer.allowance_override(peer_class)
        .unwrap_or_else(|| peer_class_leverage_allowance(peer_class))
}

/// F691 leverage / review-risk relative lane weights. Neither table is an
/// absolute-proportion vector: `aggregate_score` renormalises the contributing
/// entries at runtime, so multiplying a whole table by any positive constant
/// leaves the score unchanged. Every key must name an available lane.
/// `structural_pressure` remains reported but is intentionally absent: its
/// whole-risk density includes findings already represented by focused lanes.
pub const LEVERAGE_WEIGHTS: &[(&str, f64)] = &[
    (LANE_CONTROL_FLOW, 0.14),
    (LANE_ERROR_CONTRACT, 0.15),
    (LANE_COMPRESSION, 0.18),
    (LANE_BOUNDARY_FRICTION, 0.16),
    (LANE_CHANGE_AMPLIFICATION, 0.09),
];

pub const REVIEW_RISK_WEIGHTS: &[(&str, f64)] = &[
    (LANE_INVARIANT_DENSITY, 0.16),
    (LANE_CHANGE_AMPLIFICATION, 0.12),
    (LANE_CONTROL_FLOW, 0.08),
    // HE693 comment contracts are review evidence, never refactor payoff.
    // Suppressed/tiny files expose their Grade S object but mark this lane
    // unavailable, so it renormalises cleanly out of the score.
    (LANE_COMMENT_CONTRACT_RISK, 0.12),
    // F697 operational-risk lanes. Substantial weight so a file with
    // any operational-risk finding lands well above P3 priority — these
    // detectors are precise (one finding is meaningful evidence) and
    // the percentile concentration is high (most files in any
    // workspace have zero, so a file with one finding sits at the
    // 100th percentile in the lane).
    (LANE_RUNTIME_RISK, 0.14),
    (LANE_FFI_SAFETY, 0.10),
    (LANE_DURABILITY_RISK, 0.10),
];

/// File-level percentile snapshot for available lanes. Optional fields
/// are `None` when the lane is unavailable for this file (e.g. no
/// `.heur/invariants.toml` was supplied, or no `--with-churn`).
/// Per-class (peer) percentiles are populated for the lanes where
/// peer context is most actionable: boundary friction (where peer
/// class identifies the adapter layer) and compression opportunity
/// (where ceremony density relative to siblings drives the ranking).
#[derive(Debug, Clone, Default)]
pub struct FilePercentiles {
    pub structural: Option<f64>,
    pub control_flow: Option<f64>,
    pub error_contract: Option<f64>,
    pub compression: Option<f64>,
    pub compression_peer: Option<f64>,
    pub invariant_density: Option<f64>,
    pub change_amplification: Option<f64>,
    pub boundary_friction: Option<f64>,
    pub boundary_peer: Option<f64>,
    pub runtime_risk: Option<f64>,
    pub ffi_safety: Option<f64>,
    pub durability_risk: Option<f64>,
    pub comment_contract_risk: Option<f64>,
}

/// Build the full triage envelope from per-file lane raw values plus
/// per-file SLOC (looked up from `metrics.per_file`).
///
/// `peer` is consulted for `[[peer_class_allowances]]` overrides — F699
/// Phase 3. Pass `None` to fall back to the built-in default
/// allowance table.
pub fn build_triage(
    raw: &PerFileLanes,
    sloc_by_path: &BTreeMap<String, u64>,
    hotspot_limit: usize,
    peer: Option<&PeerClassifier>,
) -> TriageMetrics {
    build_triage_with_floor(
        raw,
        sloc_by_path,
        hotspot_limit,
        peer,
        super::DEFAULT_ACTIONABLE_WEIGHT_FLOOR,
    )
}

struct WorkspacePercentiles {
    structural: Vec<f64>,
    control_flow: Vec<f64>,
    error_contract: Vec<f64>,
    compression: Vec<f64>,
    compression_peer: Vec<Option<f64>>,
    invariant_density: Vec<f64>,
    invariant_available: bool,
    change_amplification: Vec<f64>,
    boundary_friction: Vec<f64>,
    boundary_peer: Vec<Option<f64>>,
    runtime_risk: Vec<f64>,
    ffi_safety: Vec<f64>,
    durability_risk: Vec<f64>,
    comment_by_path: BTreeMap<String, f64>,
}

impl WorkspacePercentiles {
    fn compute(raw: &PerFileLanes, paths: &[String]) -> Self {
        let lane_vals = |f: fn(&super::lanes::FileLaneRaw) -> f64| -> Vec<f64> {
            paths.iter().map(|p| f(&raw.by_path[p])).collect()
        };
        let has_optional = |lane: super::lanes::OptionalLane| {
            paths
                .iter()
                .any(|p| raw.by_path[p].available_lanes.contains(lane))
        };
        let optional_pcts =
            |available: bool, f: fn(&super::lanes::FileLaneRaw) -> f64| -> Vec<f64> {
                if available {
                    percentile_ranks(&lane_vals(f))
                } else {
                    Vec::new()
                }
            };

        let compression_vals = lane_vals(|r| r.compression_opportunity);
        let boundary_vals = lane_vals(|r| r.boundary_friction);
        let invariant_available = has_optional(super::lanes::OptionalLane::Invariant);
        let change_amp_available = has_optional(super::lanes::OptionalLane::ChangeAmplification);
        let boundary_available = has_optional(super::lanes::OptionalLane::Boundary);
        let comment_available = has_optional(super::lanes::OptionalLane::Comment);

        let peer_classes: Vec<&str> = paths
            .iter()
            .map(|p| raw.by_path[p].peer_class.as_str())
            .collect();
        let comment_by_path = if comment_available {
            let comment_paths: Vec<String> = paths
                .iter()
                .filter(|p| {
                    raw.by_path[*p]
                        .available_lanes
                        .contains(super::lanes::OptionalLane::Comment)
                })
                .cloned()
                .collect();
            let comment_vals: Vec<f64> = comment_paths
                .iter()
                .map(|p| raw.by_path[p].comment_contract_risk)
                .collect();
            comment_paths
                .into_iter()
                .zip(percentile_ranks(&comment_vals))
                .collect()
        } else {
            BTreeMap::new()
        };

        Self {
            structural: percentile_ranks(&lane_vals(|r| r.structural_pressure)),
            control_flow: percentile_ranks(&lane_vals(|r| r.control_flow_burden)),
            error_contract: percentile_ranks(&lane_vals(|r| r.error_contract_friction)),
            compression: percentile_ranks(&compression_vals),
            compression_peer: peer_percentiles(&peer_classes, &compression_vals),
            invariant_density: optional_pcts(invariant_available, |r| r.invariant_density),
            invariant_available,
            change_amplification: optional_pcts(change_amp_available, |r| r.change_amplification),
            boundary_friction: optional_pcts(boundary_available, |r| r.boundary_friction),
            boundary_peer: if boundary_available {
                peer_percentiles(&peer_classes, &boundary_vals)
            } else {
                vec![None; paths.len()]
            },
            runtime_risk: percentile_ranks(&lane_vals(|r| r.runtime_risk)),
            ffi_safety: percentile_ranks(&lane_vals(|r| r.ffi_safety)),
            durability_risk: percentile_ranks(&lane_vals(|r| r.durability_risk)),
            comment_by_path,
        }
    }

    fn for_index(&self, i: usize, path: &str) -> FilePercentiles {
        FilePercentiles {
            structural: Some(self.structural[i]),
            control_flow: Some(self.control_flow[i]),
            error_contract: Some(self.error_contract[i]),
            compression: Some(self.compression[i]),
            compression_peer: self.compression_peer[i],
            invariant_density: self.invariant_density.get(i).copied(),
            change_amplification: self.change_amplification.get(i).copied(),
            boundary_friction: self.boundary_friction.get(i).copied(),
            boundary_peer: self.boundary_peer[i],
            runtime_risk: Some(self.runtime_risk[i]),
            ffi_safety: Some(self.ffi_safety[i]),
            durability_risk: Some(self.durability_risk[i]),
            comment_contract_risk: self.comment_by_path.get(path).copied(),
        }
    }
}

fn build_triage_file(
    path: &str,
    r: &super::lanes::FileLaneRaw,
    pcts: &FilePercentiles,
    sloc: u64,
    peer: Option<&PeerClassifier>,
    actionable_weight_floor: f64,
) -> TriageFile {
    let metric_lanes = super::lanes::project_lanes_for_file(r, pcts);
    let leverage = aggregate_score(&metric_lanes, LEVERAGE_WEIGHTS).map(|raw| {
        let allowance = match peer {
            Some(pc) => resolve_leverage_allowance(pc, &r.peer_class),
            None => peer_class_leverage_allowance(&r.peer_class),
        };
        (raw - allowance).max(0.0)
    });
    let review_risk = aggregate_score(&metric_lanes, REVIEW_RISK_WEIGHTS);
    let active_lanes = count_active_lanes(&metric_lanes);
    let actionable = matches!(leverage, Some(l) if l >= 70.0)
        && active_lanes >= 3
        && sloc > TINY_FILE_SLOC
        && r.absolute_weighted_risk >= actionable_weight_floor;
    let size_unknown = sloc == 0;
    let advisory_only = size_unknown || sloc <= TINY_FILE_SLOC || active_lanes < 2;

    TriageFile {
        path: path.to_string(),
        peer_class: r.peer_class.clone(),
        absolute_weighted_risk: r.absolute_weighted_risk,
        size_unknown,
        metric_lanes,
        scores: TriageScores {
            leverage,
            review_risk,
            active_lanes,
            actionable,
            advisory_only,
        },
        comment_grade: r.comment_grade.clone(),
        comment_drift_risk: r.comment_drift_risk,
        comment_noise_watch: r.comment_noise_watch,
        semantic_adjustments: None,
        semantic_priority: None,
        grading: TriageGrading::default(),
        risk_categories: Vec::new(),
        lane_contributions: Vec::new(),
        category_contributions: Vec::new(),
        evidence_refs: Vec::new(),
        hard_corroborator_refs: Vec::new(),
        advisory_refs: Vec::new(),
    }
}

/// Build triage with an explicitly resolved absolute risk floor.
pub fn build_triage_with_floor(
    raw: &PerFileLanes,
    sloc_by_path: &BTreeMap<String, u64>,
    hotspot_limit: usize,
    peer: Option<&PeerClassifier>,
    actionable_weight_floor: f64,
) -> TriageMetrics {
    if raw.by_path.is_empty() {
        return TriageMetrics::default();
    }

    let paths: Vec<String> = raw.by_path.keys().cloned().collect();
    let pcts = WorkspacePercentiles::compute(raw, &paths);
    let per_file: Vec<TriageFile> = paths
        .iter()
        .enumerate()
        .map(|(i, path)| {
            let file_pcts = pcts.for_index(i, path);
            let sloc = sloc_by_path.get(path).copied().unwrap_or(0);
            build_triage_file(
                path,
                &raw.by_path[path],
                &file_pcts,
                sloc,
                peer,
                actionable_weight_floor,
            )
        })
        .collect();

    let hotspots_by_leverage = top_n_hotspots(&per_file, |s| s.scores.leverage, hotspot_limit);
    let hotspots_by_review_risk =
        top_n_hotspots(&per_file, |s| s.scores.review_risk, hotspot_limit);
    let hotspots_by_invariant_density = if pcts.invariant_available {
        top_n_hotspots(
            &per_file,
            |s| {
                s.metric_lanes
                    .get(LANE_INVARIANT_DENSITY)
                    .and_then(|l| l.available.then_some(l.raw).flatten())
            },
            hotspot_limit,
        )
    } else {
        Vec::new()
    };

    TriageMetrics {
        schema_version: super::TRIAGE_SCHEMA_VERSION,
        per_file,
        hotspots_by_leverage,
        hotspots_by_review_risk,
        hotspots_by_invariant_density,
        by_lane: BTreeMap::new(),
        by_risk_category: BTreeMap::new(),
        by_hard_corroborator: BTreeMap::new(),
        by_priority: BTreeMap::new(),
        by_cap_reason: BTreeMap::new(),
    }
}

/// Renormalise the supplied weight table over only the lanes that carry
/// positive evidence into the composite, then return the weighted-percentile
/// sum. A measured-empty lane remains available in the emitted envelope but is
/// excluded here. Returns `None` if no lane in the table contributes.
fn aggregate_score(lanes: &BTreeMap<String, MetricLane>, weights: &[(&str, f64)]) -> Option<f64> {
    let mut sum_weight = 0.0;
    let mut weighted_pct = 0.0;
    for (name, w) in weights {
        let Some(lane) = lanes.get(*name) else {
            continue;
        };
        if !lane.contributes_to_composite(name) {
            continue;
        }
        let Some(pct) = lane.percentile_global else {
            continue;
        };
        sum_weight += w;
        weighted_pct += w * pct;
    }
    if sum_weight <= 0.0 {
        return None;
    }
    Some(weighted_pct / sum_weight)
}

/// Percentile rank within each peer class. Files in the same class
/// are ranked against each other, giving reviewers a *local* read on
/// whether a boundary or compression value is hot for its peer group.
/// When the workspace holds only one class (the typical case before
/// `.heur/boundary.toml` is configured), peer percentile equals
/// global percentile — also correct, because there's no other group
/// to compare against.
fn peer_percentiles(peer_classes: &[&str], values: &[f64]) -> Vec<Option<f64>> {
    debug_assert_eq!(peer_classes.len(), values.len());
    let n = values.len();
    let mut out = vec![None; n];
    let mut groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, class) in peer_classes.iter().enumerate() {
        groups.entry(*class).or_default().push(i);
    }
    for (_, indices) in groups {
        if indices.is_empty() {
            continue;
        }
        let group_vals: Vec<f64> = indices.iter().map(|&i| values[i]).collect();
        let group_pct = percentile_ranks(&group_vals);
        for (k, &i) in indices.iter().enumerate() {
            out[i] = Some(group_pct[k]);
        }
    }
    out
}

fn count_active_lanes(lanes: &BTreeMap<String, MetricLane>) -> u32 {
    lanes
        .iter()
        .filter(|(name, lane)| lane.contributes_to_composite(name))
        .filter(|(_, lane)| matches!(lane.percentile_global, Some(p) if p >= 80.0))
        .count() as u32
}

pub(crate) fn top_n_hotspots<F>(
    files: &[TriageFile],
    score_of: F,
    limit: usize,
) -> Vec<TriageHotspot>
where
    F: Fn(&TriageFile) -> Option<f64>,
{
    let mut ranked: Vec<(&TriageFile, f64)> = files
        .iter()
        .filter_map(|f| score_of(f).map(|s| (f, s)))
        .collect();
    ranked.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.path.cmp(&b.0.path))
    });
    ranked
        .into_iter()
        .take(limit)
        .map(|(f, score)| TriageHotspot {
            path: f.path.clone(),
            score,
            peer_class: f.peer_class.clone(),
            active_lanes: f.scores.active_lanes,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_empty_operational_lanes_preserve_pre_disclosure_composite() {
        let lanes = BTreeMap::from([
            (
                LANE_CONTROL_FLOW.into(),
                MetricLane {
                    raw: Some(1.0),
                    percentile_global: Some(100.0),
                    available: true,
                    ..Default::default()
                },
            ),
            (
                LANE_RUNTIME_RISK.into(),
                MetricLane {
                    raw: Some(0.0),
                    percentile_global: Some(50.0),
                    available: true,
                    ..Default::default()
                },
            ),
            (
                LANE_FFI_SAFETY.into(),
                MetricLane {
                    raw: Some(0.0),
                    percentile_global: Some(50.0),
                    available: true,
                    ..Default::default()
                },
            ),
            (
                LANE_DURABILITY_RISK.into(),
                MetricLane {
                    raw: Some(0.0),
                    percentile_global: Some(50.0),
                    available: true,
                    ..Default::default()
                },
            ),
        ]);
        for name in [LANE_RUNTIME_RISK, LANE_FFI_SAFETY, LANE_DURABILITY_RISK] {
            assert!(lanes[name].available);
            assert_eq!(lanes[name].raw, Some(0.0));
        }

        let mut before_disclosure = lanes.clone();
        for name in [LANE_RUNTIME_RISK, LANE_FFI_SAFETY, LANE_DURABILITY_RISK] {
            let lane = before_disclosure.get_mut(name).unwrap();
            lane.available = false;
            lane.raw = None;
            lane.percentile_global = None;
        }
        let before = aggregate_score(&before_disclosure, REVIEW_RISK_WEIGHTS);
        let after = aggregate_score(&lanes, REVIEW_RISK_WEIGHTS);
        assert_eq!(before, Some(100.0));
        assert_eq!(after, before);

        // This is the coupling the predicate removes: treating disclosure as
        // contribution would pull the same file down to 59.5238...
        let coupled = (0.08 * 100.0 + 0.34 * 50.0) / 0.42;
        assert!((coupled - after.unwrap()).abs() > 40.0);
    }

    #[test]
    fn unequal_clean_files_keep_pre_disclosure_review_risk() {
        // Synthetic numeric fixture: there is no real source site because this
        // unit isolates aggregation from collection. Three unequal control-flow
        // inputs avoid the two-file midpoint where coupled and decoupled formulas
        // both produce 50. Measured-empty operational lanes must not move either
        // discriminating endpoint.
        let mut clean_raw = PerFileLanes::default();
        clean_raw
            .by_path
            .insert("low.rs".into(), Default::default());
        clean_raw.by_path.insert(
            "middle.rs".into(),
            super::super::lanes::FileLaneRaw {
                control_flow_burden: 1.0,
                ..Default::default()
            },
        );
        clean_raw.by_path.insert(
            "high.rs".into(),
            super::super::lanes::FileLaneRaw {
                control_flow_burden: 2.0,
                ..Default::default()
            },
        );
        let sloc = BTreeMap::from([
            ("low.rs".into(), 500),
            ("middle.rs".into(), 500),
            ("high.rs".into(), 500),
        ]);
        let clean = build_triage(&clean_raw, &sloc, 10, None);
        let by_path: BTreeMap<&str, &TriageFile> = clean
            .per_file
            .iter()
            .map(|file| (file.path.as_str(), file))
            .collect();
        assert_eq!(by_path["low.rs"].scores.review_risk, Some(0.0));
        assert_eq!(by_path["middle.rs"].scores.review_risk, Some(50.0));
        assert_eq!(by_path["high.rs"].scores.review_risk, Some(100.0));
        for file in by_path.values() {
            for name in [LANE_RUNTIME_RISK, LANE_FFI_SAFETY, LANE_DURABILITY_RISK] {
                let lane = &file.metric_lanes[name];
                assert_eq!(lane.raw, Some(0.0));
                assert_eq!(lane.percentile_global, Some(50.0));
            }
        }
    }

    #[test]
    fn weighted_lane_availability_and_relative_weight_invariants() {
        let mut available_lanes = super::super::lanes::LaneAvailability::default();
        available_lanes.enable(super::super::lanes::OptionalLane::Boundary);
        available_lanes.enable(super::super::lanes::OptionalLane::Invariant);
        available_lanes.enable(super::super::lanes::OptionalLane::ChangeAmplification);
        available_lanes.enable(super::super::lanes::OptionalLane::Comment);
        let raw = super::super::lanes::FileLaneRaw {
            available_lanes,
            change_amplification: 1.0,
            runtime_risk: 1.0,
            ffi_safety: 1.0,
            durability_risk: 1.0,
            ..Default::default()
        };
        let pcts = FilePercentiles {
            structural: Some(10.0),
            control_flow: Some(20.0),
            error_contract: Some(30.0),
            compression: Some(40.0),
            invariant_density: Some(100.0),
            change_amplification: Some(60.0),
            boundary_friction: Some(50.0),
            runtime_risk: Some(100.0),
            ffi_safety: Some(100.0),
            durability_risk: Some(100.0),
            comment_contract_risk: Some(100.0),
            ..Default::default()
        };
        let lanes = super::super::lanes::project_lanes_for_file(&raw, &pcts);
        for (name, _) in LEVERAGE_WEIGHTS.iter().chain(REVIEW_RISK_WEIGHTS) {
            let lane = lanes
                .get(*name)
                .unwrap_or_else(|| panic!("weighted lane {name} is never emitted"));
            assert!(
                lane.available,
                "weighted lane {name} cannot become available"
            );
        }
        let leverage_total: f64 = LEVERAGE_WEIGHTS.iter().map(|(_, w)| w).sum();
        let review_total: f64 = REVIEW_RISK_WEIGHTS.iter().map(|(_, w)| w).sum();
        // Relative coefficients deliberately do not sum to 1.0; removing
        // structural pressure leaves runtime renormalisation in charge.
        assert!((leverage_total - 0.72).abs() < 1e-12);
        assert!((review_total - 0.82).abs() < 1e-12);

        let leverage = aggregate_score(&lanes, LEVERAGE_WEIGHTS).unwrap();
        let scaled: Vec<(&str, f64)> = LEVERAGE_WEIGHTS
            .iter()
            .map(|(name, weight)| (*name, weight * 10.0))
            .collect();
        assert!((leverage - aggregate_score(&lanes, &scaled).unwrap()).abs() < 1e-12);

        let mut with_dead_lane = lanes;
        with_dead_lane.insert(
            "permanently_unavailable".into(),
            MetricLane {
                raw: None,
                percentile_global: None,
                percentile_peer: None,
                available: false,
                evidence: Vec::new(),
            },
        );
        let mut old_style_weights = LEVERAGE_WEIGHTS.to_vec();
        old_style_weights.push(("permanently_unavailable", 0.10));
        assert!(
            (leverage - aggregate_score(&with_dead_lane, &old_style_weights).unwrap()).abs()
                < 1e-12
        );
    }

    #[test]
    fn structural_pressure_is_reported_but_unweighted_in_both_composites() {
        let raw = super::super::lanes::FileLaneRaw {
            structural_pressure: 42.0,
            ..Default::default()
        };
        let pcts = FilePercentiles {
            structural: Some(100.0),
            control_flow: Some(0.0),
            error_contract: Some(0.0),
            compression: Some(0.0),
            ..Default::default()
        };
        let lanes = super::super::lanes::project_lanes_for_file(&raw, &pcts);

        let structural = &lanes[super::super::lanes::LANE_STRUCTURAL];
        assert!(structural.available);
        assert_eq!(structural.raw, Some(42.0));
        assert_eq!(structural.percentile_global, Some(100.0));
        assert_eq!(aggregate_score(&lanes, LEVERAGE_WEIGHTS), Some(0.0));
        assert_eq!(aggregate_score(&lanes, REVIEW_RISK_WEIGHTS), Some(0.0));
    }

    #[test]
    fn absolute_risk_floor_gates_actionable() {
        let mut raw = PerFileLanes::default();
        raw.by_path.insert(
            "hot.rs".into(),
            super::super::lanes::FileLaneRaw {
                // Deliberately huge density but sub-floor absolute risk.
                structural_pressure: 16_200.0,
                absolute_weighted_risk: 14.7,
                control_flow_burden: 10.0,
                error_contract_friction: 10.0,
                compression_opportunity: 10.0,
                ..Default::default()
            },
        );
        raw.by_path.insert("cold.rs".into(), Default::default());
        let sloc = BTreeMap::from([("hot.rs".into(), 500), ("cold.rs".into(), 500)]);

        let below = build_triage_with_floor(&raw, &sloc, 10, None, 20.0);
        let hot = below.per_file.iter().find(|f| f.path == "hot.rs").unwrap();
        assert!(hot.scores.leverage.unwrap() >= 70.0);
        assert!(hot.scores.active_lanes >= 3);
        assert!(!hot.scores.actionable);

        raw.by_path
            .get_mut("hot.rs")
            .unwrap()
            .absolute_weighted_risk = 25.0;
        let above = build_triage_with_floor(&raw, &sloc, 10, None, 20.0);
        let hot = above.per_file.iter().find(|f| f.path == "hot.rs").unwrap();
        assert!(hot.scores.actionable);
    }

    #[test]
    fn fewer_than_two_active_lanes_is_advisory_even_when_not_tiny() {
        let mut raw = PerFileLanes::default();
        raw.by_path.insert("hot.rs".into(), Default::default());
        raw.by_path.insert("quiet.rs".into(), Default::default());
        // A third value breaks the two-way zero tie: both quiet files
        // rank at 25th percentile in the always-available lanes.
        raw.by_path.insert(
            "loud.rs".into(),
            super::super::lanes::FileLaneRaw {
                structural_pressure: 10.0,
                control_flow_burden: 10.0,
                error_contract_friction: 10.0,
                compression_opportunity: 10.0,
                ..Default::default()
            },
        );
        let sloc = BTreeMap::from([
            ("hot.rs".into(), 500),
            ("quiet.rs".into(), 500),
            ("loud.rs".into(), 500),
        ]);
        let triage = build_triage_with_floor(&raw, &sloc, 10, None, 20.0);
        let quiet = triage
            .per_file
            .iter()
            .find(|f| f.path == "quiet.rs")
            .unwrap();
        assert!(quiet.scores.active_lanes < 2);
        assert!(quiet.scores.advisory_only);
    }

    #[test]
    fn zero_sloc_is_explicitly_unknown_and_advisory_only() {
        let mut raw = PerFileLanes::default();
        raw.by_path.insert(
            "unknown.rs".into(),
            super::super::lanes::FileLaneRaw {
                structural_pressure: 10.0,
                control_flow_burden: 10.0,
                error_contract_friction: 10.0,
                compression_opportunity: 10.0,
                absolute_weighted_risk: 100.0,
                ..Default::default()
            },
        );
        let triage = build_triage_with_floor(&raw, &BTreeMap::new(), 10, None, 20.0);
        let file = &triage.per_file[0];
        assert!(file.size_unknown);
        assert!(file.scores.advisory_only);
        assert!(!file.scores.actionable);
    }

    /// F699 Phase 3 — `[[peer_class_allowances]]` overrides take
    /// precedence over the built-in default; absent overrides fall
    /// through to `peer_class_leverage_allowance`.
    #[test]
    fn resolve_leverage_allowance_prefers_override() {
        let toml = r#"
schema_version = 1
[[peer_classes]]
class = "authority"
globs = ["**"]

[[peer_class_allowances]]
class = "authority"
allowance = 5.5

[[peer_class_allowances]]
class = "parser"
allowance = 2.0
"#;
        let pc = PeerClassifier::from_toml(toml).unwrap();
        // Override beats the built-in 3.0 for "authority".
        assert!((resolve_leverage_allowance(&pc, "authority") - 5.5).abs() < 1e-9);
        // Custom class with override picks up the configured value.
        assert!((resolve_leverage_allowance(&pc, "parser") - 2.0).abs() < 1e-9);
        // Custom class without override returns 0.0 (built-in default).
        assert!((resolve_leverage_allowance(&pc, "embedded") - 0.0).abs() < 1e-9);
        // Built-in class without override returns its built-in.
        assert!((resolve_leverage_allowance(&pc, "tui") - 3.0).abs() < 1e-9);
    }

    #[test]
    fn resolve_leverage_allowance_with_no_config_uses_built_in() {
        let pc = PeerClassifier::empty();
        assert!((resolve_leverage_allowance(&pc, "authority") - 3.0).abs() < 1e-9);
        assert!((resolve_leverage_allowance(&pc, "tui") - 3.0).abs() < 1e-9);
        assert!((resolve_leverage_allowance(&pc, "boundary") - 1.0).abs() < 1e-9);
        assert!((resolve_leverage_allowance(&pc, "core") - 0.0).abs() < 1e-9);
        assert!((resolve_leverage_allowance(&pc, "parser") - 0.0).abs() < 1e-9);
    }

    #[test]
    fn comment_lane_is_unavailable_for_files_without_evidence() {
        use super::super::lanes::FileLaneRaw;

        let mut available_lanes = super::super::lanes::LaneAvailability::default();
        available_lanes.enable(super::super::lanes::OptionalLane::Comment);
        let mut raw = PerFileLanes::default();
        raw.by_path.insert(
            "src/evidence.rs".into(),
            FileLaneRaw {
                comment_contract_risk: 4.0,
                available_lanes,
                ..Default::default()
            },
        );
        for i in 0..20 {
            raw.by_path
                .insert(format!("src/quiet{i:02}.rs"), FileLaneRaw::default());
        }
        let sloc = raw.by_path.keys().map(|path| (path.clone(), 500)).collect();

        let triage = build_triage(&raw, &sloc, 10, None);

        let evidence = triage
            .per_file
            .iter()
            .find(|file| file.path == "src/evidence.rs")
            .unwrap();
        assert!(evidence.metric_lanes[LANE_COMMENT_CONTRACT_RISK].available);
        assert_eq!(
            evidence.metric_lanes[LANE_COMMENT_CONTRACT_RISK].percentile_global,
            Some(100.0)
        );
        assert!(triage
            .per_file
            .iter()
            .filter(|file| file.path != "src/evidence.rs")
            .all(
                |file| !file.metric_lanes[LANE_COMMENT_CONTRACT_RISK].available
                    && file.metric_lanes[LANE_COMMENT_CONTRACT_RISK]
                        .percentile_global
                        .is_none()
            ));
    }
}
