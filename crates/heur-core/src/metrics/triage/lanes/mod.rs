//! Per-file lane raw values, computed from existing rollups and findings.
//!
//! Every lane in this module is built by reusing signals that the rest
//! of `metrics/` already produces. Focused lanes may select findings from
//! the whole-risk rollup, so the broad density lane is reported for context
//! but excluded from composite weights. In detail:
//!
//! - `structural_pressure` reuses
//!   `metrics.per_file[].weighted_per_ksloc` as a density signal — the
//!   existing risk weighting (`severity × axis × context × confidence ×
//!   excess`) already encodes structural complexity contributions. The
//!   separate `absolute_weighted_risk` value retains
//!   `metrics.per_file[].weighted` for absolute-floor policy. Structural
//!   pressure is not a composite input because it is a superset of the
//!   focused finding-derived lanes below.
//! - `control_flow_burden` re-aggregates `deep_nesting` findings per file
//!   plus `nesting_depth` excess multipliers from `Excess::NestingDepth`.
//! - `error_contract_friction` re-aggregates `unwrap_in_result_fn`
//!   findings per file. False-positive shapes are downweighted via the
//!   existing `confidence_weight` collapse.
//! - `compression_opportunity` sums each repeated local batch's weighted
//!   risk times `ln(1 + batch_size)`, then adds configured ceremony-pattern
//!   repetition. One-off batches contribute nothing.
//!
//! Boundary friction and invariant density become available with their
//! consumer configs; change amplification needs churn data. Operational-risk
//! detectors run for every analysed file, so their lanes remain available at
//! zero when they find nothing. The aggregator
//! separately renormalises around event-evidence lanes with no findings.

mod project;

pub use project::project_lanes_for_file;

use super::ceremony::CeremonyIndex;
use super::comments::{CommentGrade, CommentIndex};
use super::invariants::InvariantIndex;
use super::peer_class::PeerClassifier;
use super::LaneEvidence;
use crate::metrics::churn::ChurnInquiry;
use crate::metrics::weights::risk_weight;
use crate::report::finding::{Excess, Finding};
use crate::report::RunReport;
use std::collections::BTreeMap;

/// Available-lane name list. Mirrored in `aggregate` so the
/// renormalisation knows which weights are in play.
pub const LANE_STRUCTURAL: &str = "structural_pressure";
pub const LANE_CONTROL_FLOW: &str = "control_flow_burden";
pub const LANE_ERROR_CONTRACT: &str = "error_contract_friction";
pub const LANE_COMPRESSION: &str = "compression_opportunity";
pub const LANE_INVARIANT_DENSITY: &str = "invariant_density";
pub const LANE_CHANGE_AMPLIFICATION: &str = "change_amplification";
pub const LANE_BOUNDARY_FRICTION: &str = "boundary_friction";
pub const LANE_COMMENT_CONTRACT_RISK: &str = "comment_contract_risk";

// F697 operational-risk lanes. Each is fed by a focused detector set
// (see `accumulate_findings`) and surfaces as a hard corroborator in
// F696 grading.
pub const LANE_RUNTIME_RISK: &str = "runtime_risk";
pub const LANE_FFI_SAFETY: &str = "ffi_safety";
pub const LANE_DURABILITY_RISK: &str = "durability_risk";

/// Lints that feed each F697 operational-risk lane. Mapping is closed and
/// authoritative: any new detector that wants to qualify as a hard
/// corroborator extends this table rather than threading a new lane.
pub const RUNTIME_RISK_LINTS: &[&str] = &[
    "path_to_str_unwrap",
    "sync_block_on_runtime",
    "detached_infinite_task",
];
pub const FFI_SAFETY_LINTS: &[&str] = &["unsafe_impl_send_sync", "dynamic_library_handle_escape"];
pub const DURABILITY_RISK_LINTS: &[&str] = &["durability_drain_before_commit"];

/// Per-file lane bundle, keyed by file path.
#[derive(Debug, Default, Clone)]
pub struct PerFileLanes {
    pub by_path: BTreeMap<String, FileLaneRaw>,
}

/// Optional triage lanes whose producer may or may not have run for a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OptionalLane {
    Invariant = 1 << 0,
    ChangeAmplification = 1 << 1,
    Boundary = 1 << 2,
    Comment = 1 << 3,
}

/// Bitset recording which [`OptionalLane`] producers supplied data for a file.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LaneAvailability(u8);

impl LaneAvailability {
    pub fn contains(self, lane: OptionalLane) -> bool {
        (self.0 & (lane as u8)) != 0
    }

    pub fn enable(&mut self, lane: OptionalLane) {
        self.0 |= lane as u8;
    }

    pub fn set(&mut self, lane: OptionalLane, available: bool) {
        if available {
            self.0 |= lane as u8;
        } else {
            self.0 &= !(lane as u8);
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct FileLaneRaw {
    pub peer_class: String,
    /// Absolute per-file weighted risk from `metrics.per_file[].weighted`.
    /// This is deliberately separate from `structural_pressure`, whose
    /// raw value is a reported per-KSLOC density, not a composite input.
    pub absolute_weighted_risk: f64,
    pub structural_pressure: f64,
    pub control_flow_burden: f64,
    pub control_flow_evidence: Vec<LaneEvidence>,
    pub error_contract_friction: f64,
    pub error_contract_evidence: Vec<LaneEvidence>,
    pub compression_opportunity: f64,
    pub compression_evidence: Vec<LaneEvidence>,
    pub invariant_density: f64,
    pub invariant_evidence: Vec<LaneEvidence>,
    pub change_amplification: f64,
    pub change_amplification_evidence: Vec<LaneEvidence>,
    pub boundary_friction: f64,
    pub boundary_evidence: Vec<LaneEvidence>,
    pub comment_contract_risk: f64,
    pub comment_contract_evidence: Vec<LaneEvidence>,
    pub available_lanes: LaneAvailability,
    pub comment_grade: Option<CommentGrade>,
    pub comment_drift_risk: Option<f64>,
    pub comment_noise_watch: Option<f64>,
    /// Supplementary compression signal sourced from ceremony-pattern
    /// repetition; added to the batch-key-derived `compression_opportunity`
    /// score, with its own evidence records appended after the batch
    /// evidence.
    pub compression_ceremony_score: f64,
    pub compression_ceremony_evidence: Vec<LaneEvidence>,
    // F697 operational-risk lanes. These detectors run for every analysed
    // file; zero raw means they ran and found nothing.
    // Evidence is bounded to the top three contributing finding ids per
    // lane to keep the JSON compact on FFI-heavy files.
    pub runtime_risk: f64,
    pub runtime_risk_evidence: Vec<LaneEvidence>,
    pub runtime_risk_finding_ids: Vec<String>,
    pub ffi_safety: f64,
    pub ffi_safety_evidence: Vec<LaneEvidence>,
    pub ffi_safety_finding_ids: Vec<String>,
    pub durability_risk: f64,
    pub durability_risk_evidence: Vec<LaneEvidence>,
    pub durability_risk_finding_ids: Vec<String>,
}

/// Compute raw lane values for every file present in the report's
/// `metrics.per_file`. Files with no lint findings still appear here
/// with zero raw values. Always-on lanes, including operational event lanes,
/// retain percentile ranks for those files. The scoring layer separately
/// excludes event lanes whose raw value is zero.
///
/// `invariants`, `churn`, and `ceremony` are optional: when the
/// consumer hasn't supplied the corresponding config, that lane is
/// emitted as `available = false` and the score aggregator
/// renormalises it out of `review_risk` / `leverage`. Per F691:
/// missing data does not fail the scan.
pub fn compute(
    report: &RunReport,
    peer: &PeerClassifier,
    invariants: Option<&InvariantIndex>,
    churn: Option<&ChurnInquiry>,
    ceremony: Option<&CeremonyIndex>,
) -> PerFileLanes {
    compute_with_comments(report, peer, invariants, churn, ceremony, None)
}

/// HE693 comment-aware lane computation. The legacy [`compute`] entry
/// point delegates here with no comment index.
pub fn compute_with_comments(
    report: &RunReport,
    peer: &PeerClassifier,
    invariants: Option<&InvariantIndex>,
    churn: Option<&ChurnInquiry>,
    ceremony: Option<&CeremonyIndex>,
    comments: Option<&CommentIndex>,
) -> PerFileLanes {
    let mut out = PerFileLanes::default();
    let mut base_availability = LaneAvailability::default();
    base_availability.set(
        OptionalLane::Invariant,
        invariants.is_some_and(|idx| idx.lane_available()),
    );
    base_availability.set(
        OptionalLane::ChangeAmplification,
        churn.is_some_and(|inq| !inq.files.is_empty()),
    );
    base_availability.set(
        OptionalLane::Boundary,
        ceremony.is_some_and(|idx| idx.lane_available()),
    );
    for f in &report.metrics.per_file {
        let mut raw = FileLaneRaw {
            peer_class: peer.classify(&f.path).to_string(),
            absolute_weighted_risk: f.weighted,
            structural_pressure: f.weighted_per_ksloc,
            available_lanes: base_availability,
            ..Default::default()
        };
        accumulate_findings(&mut raw, &f.path, &report.findings);
        if let Some(hits) = ceremony.and_then(|idx| idx.for_path(&f.path)) {
            apply_ceremony(&mut raw, hits);
        }
        if let Some(c) =
            churn.and_then(|inq| inq.files.get(&crate::path_identity::normalize(&f.path)))
        {
            apply_churn(&mut raw, c);
        }
        if let Some(file_invariants) = invariants.and_then(|idx| idx.for_path(&f.path)) {
            apply_invariants(&mut raw, file_invariants);
        }
        if let Some(metrics) =
            comments.and_then(|idx| idx.for_path(&f.path, f.sloc, raw.peer_class.as_str()))
        {
            apply_comments(&mut raw, metrics);
        }
        out.by_path.insert(f.path.clone(), raw);
    }
    out
}

fn apply_ceremony(raw: &mut FileLaneRaw, hits: &super::ceremony::CeremonyHits) {
    raw.boundary_friction = hits.boundary_total;
    raw.boundary_evidence = hits.boundary_evidence.clone();
    raw.compression_opportunity += hits.compression_total;
    raw.compression_evidence
        .extend(hits.compression_evidence.iter().cloned());
    raw.compression_ceremony_score = hits.compression_total;
    raw.compression_ceremony_evidence = hits.compression_evidence.clone();
}

fn apply_churn(raw: &mut FileLaneRaw, entry: &crate::metrics::churn::FileChurnInquiry) {
    raw.change_amplification = crate::metrics::churn::active_mass(entry).ln_1p();
    if raw.change_amplification == 0.0 && entry.commits_30d == 0 && entry.commits_180d == 0 {
        return;
    }
    if entry.commits_30d > 0 {
        raw.change_amplification_evidence.push(LaneEvidence {
            kind: "churn_30d".into(),
            term: None,
            name: None,
            count: Some(u64::from(entry.commits_30d)),
            span_lines: None,
            branches: None,
        });
    } else if raw.change_amplification > 0.0 {
        raw.change_amplification_evidence.push(LaneEvidence {
            kind: "churn_180d".into(),
            term: None,
            name: None,
            count: Some(u64::from(entry.commits_180d)),
            span_lines: None,
            branches: None,
        });
    }
    if entry.bugfix_commits_30d > 0 {
        raw.change_amplification_evidence.push(LaneEvidence {
            kind: "bugfix_commits_30d".into(),
            term: None,
            name: None,
            count: Some(u64::from(entry.bugfix_commits_30d)),
            span_lines: None,
            branches: None,
        });
    }
}

fn apply_invariants(raw: &mut FileLaneRaw, file_invariants: &super::invariants::FileInvariants) {
    raw.invariant_density = file_invariants.total;
    let mut sorted: Vec<(&String, &u64)> = file_invariants.hits.iter().collect();
    sorted.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    for (term, count) in sorted.into_iter().take(3) {
        raw.invariant_evidence.push(LaneEvidence {
            kind: "invariant_term".into(),
            term: Some(term.clone()),
            name: None,
            count: Some(*count),
            span_lines: None,
            branches: None,
        });
    }
}

fn apply_comments(raw: &mut FileLaneRaw, metrics: super::comments::FileCommentMetrics) {
    raw.comment_contract_risk = metrics.contract_risk;
    raw.available_lanes
        .set(OptionalLane::Comment, !metrics.grade.suppressed);
    raw.comment_drift_risk = Some(metrics.drift_risk);
    raw.comment_noise_watch = Some(metrics.noise_watch);
    raw.comment_contract_evidence = metrics
        .grade
        .evidence
        .iter()
        .take(3)
        .map(|e| LaneEvidence {
            kind: "comment_contract_term".into(),
            term: Some(e.term.clone()),
            name: None,
            count: Some(e.count),
            span_lines: Some(e.spans.iter().map(|s| s.end_line - s.start_line + 1).sum()),
            branches: None,
        })
        .collect();
    raw.comment_grade = Some(metrics.grade);
}

#[derive(Default)]
struct RiskLaneAcc {
    total: f64,
    per_lint: BTreeMap<String, u64>,
}

impl RiskLaneAcc {
    fn record(&mut self, lint_name: &str, weight: f64, id: &str, ids: &mut Vec<String>) {
        self.total += weight;
        *self.per_lint.entry(lint_name.to_string()).or_insert(0) += 1;
        ids.push(id.to_string());
    }

    fn flush(self, kind: &str, target_total: &mut f64, target_evidence: &mut Vec<LaneEvidence>) {
        *target_total = self.total;
        for (name, count) in self.per_lint {
            target_evidence.push(LaneEvidence {
                kind: kind.into(),
                term: None,
                name: Some(name),
                count: Some(count),
                span_lines: None,
                branches: None,
            });
        }
    }
}

fn accumulate_findings(raw: &mut FileLaneRaw, path: &str, findings: &[Finding]) {
    let mut deep_nest = (0.0_f64, 0_u64, 0_u32);
    let mut error = (0.0_f64, 0_u64, 0_u64);
    let mut batch_groups: BTreeMap<String, (u64, f64)> = BTreeMap::new();
    let mut runtime = RiskLaneAcc::default();
    let mut ffi = RiskLaneAcc::default();
    let mut durability = RiskLaneAcc::default();

    for f in findings.iter().filter(|f| f.path == path) {
        let w = risk_weight(f);
        let lint_name = f.lint.0.as_str();
        match lint_name {
            "deep_nesting" => {
                deep_nest.0 += w;
                deep_nest.1 += 1;
                if let Some(Excess::NestingDepth { depth, .. }) = f.excess.as_ref() {
                    deep_nest.2 = deep_nest.2.max(*depth);
                }
            }
            "unwrap_in_result_fn" => {
                error.0 += w;
                error.1 += 1;
                if f.false_positive_shape.is_some() {
                    error.2 += 1;
                }
            }
            _ => {}
        }
        if RUNTIME_RISK_LINTS.contains(&lint_name) {
            runtime.record(lint_name, w, &f.id, &mut raw.runtime_risk_finding_ids);
        }
        if FFI_SAFETY_LINTS.contains(&lint_name) {
            ffi.record(lint_name, w, &f.id, &mut raw.ffi_safety_finding_ids);
        }
        if DURABILITY_RISK_LINTS.contains(&lint_name) {
            durability.record(lint_name, w, &f.id, &mut raw.durability_risk_finding_ids);
        }
        if let Some(bk) = f.batch_key.as_ref() {
            let entry = batch_groups.entry(bk.0.clone()).or_insert((0, 0.0));
            entry.0 += 1;
            entry.1 += w;
        }
    }

    runtime.flush(
        "runtime_risk_lint",
        &mut raw.runtime_risk,
        &mut raw.runtime_risk_evidence,
    );
    ffi.flush(
        "ffi_safety_lint",
        &mut raw.ffi_safety,
        &mut raw.ffi_safety_evidence,
    );
    durability.flush(
        "durability_risk_lint",
        &mut raw.durability_risk,
        &mut raw.durability_risk_evidence,
    );
    flush_complexity_and_batch_lanes(raw, deep_nest, error, batch_groups);
}

fn flush_complexity_and_batch_lanes(
    raw: &mut FileLaneRaw,
    deep_nest: (f64, u64, u32),
    error: (f64, u64, u64),
    batch_groups: BTreeMap<String, (u64, f64)>,
) {
    raw.control_flow_burden = deep_nest.0;
    if deep_nest.1 > 0 {
        raw.control_flow_evidence.push(LaneEvidence {
            kind: "deep_nesting_count".into(),
            term: None,
            name: None,
            count: Some(deep_nest.1),
            span_lines: None,
            branches: Some(deep_nest.2),
        });
    }
    raw.error_contract_friction = error.0;
    if error.1 > 0 {
        raw.error_contract_evidence.push(LaneEvidence {
            kind: "unwrap_in_result_fn_count".into(),
            term: None,
            name: None,
            count: Some(error.1),
            span_lines: None,
            branches: None,
        });
        if error.2 > 0 {
            raw.error_contract_evidence.push(LaneEvidence {
                kind: "ok_unit_return_false_positive".into(),
                term: None,
                name: None,
                count: Some(error.2),
                span_lines: None,
                branches: None,
            });
        }
    }
    let mut compression_score = 0.0;
    let mut largest_batch: u64 = 0;
    let mut largest_batch_key: Option<String> = None;
    for (key, (count, weight)) in batch_groups {
        if count >= 2 {
            compression_score += weight * (1.0 + count as f64).ln();
            if count > largest_batch {
                largest_batch = count;
                largest_batch_key = Some(key);
            }
        }
    }
    raw.compression_opportunity = compression_score;
    if let Some(key) = largest_batch_key {
        raw.compression_evidence.push(LaneEvidence {
            kind: "repeated_batch_key".into(),
            term: Some(key),
            name: None,
            count: Some(largest_batch),
            span_lines: None,
            branches: None,
        });
    }
}
