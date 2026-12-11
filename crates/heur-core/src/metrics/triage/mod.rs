//! F691 v2 triage envelope — review-lane percentiles, leverage and
//! review-risk scores, and lane-driven rankings layered over the
//! existing rollups.
//!
//! # Consumer guide
//!
//! ## What this is
//!
//! `metrics.triage` is a *parallel* per-file view over the same
//! finding set the rest of `metrics::*` already aggregates. For each
//! file in `metrics.per_file`, it produces:
//!
//! - a [`TriageFile`] record with a `peer_class`, a map of percentile
//!   lanes (see [`MetricLane`]), and three composite scores
//!   ([`TriageScores`]: `leverage`, `review_risk`, `active_lanes`,
//!   `actionable`, `advisory_only`);
//! - three top-N ranking lists at the envelope root —
//!   [`TriageMetrics::hotspots_by_leverage`],
//!   [`TriageMetrics::hotspots_by_review_risk`],
//!   [`TriageMetrics::hotspots_by_invariant_density`].
//!
//! The aggregate scores are weighted percentile sums over the lanes,
//! with **weight renormalisation** applied for any lane that's
//! unavailable on a given file. Concretely, if a file has only four
//! of the seven leverage-feeding lanes available, the four available
//! weights are scaled up so they sum to the full weight; the score
//! still falls in `[0, 100]`. Per F691: missing data does not fail
//! the scan and does not silently penalise a file.
//!
//! ## Strictly additive
//!
//! `metrics.triage` does **not** replace, weaken, or reinterpret any
//! existing `Metrics` field. The pre-F691 surfaces all keep their
//! current meanings:
//!
//! - `metrics.weighted_total` / `weighted_per_ksloc`,
//! - `metrics.raw_counts`, `by_axis`, `per_file`, `per_crate`,
//!   `batches`, `hotspots_by_risk`, `hotspots_by_density`,
//!   `hotspots_by_churn`,
//! - `metrics.concentration`, `by_visibility`, `baseline`, `audit`,
//! - `metrics.shape`, `metrics.density`.
//!
//! Existing JSON consumers can ignore `metrics.triage` and observe no
//! difference. The envelope is omitted from JSON when empty (see
//! [`TriageMetrics::is_empty`]).
//!
//! Existing finding IDs, reconciliation keys, severity, axis,
//! baseline status, and batch keys remain stable — F691 added new
//! optional fields (`excess`, `confidence`, `false_positive_shape`)
//! to [`Finding`](crate::report::finding::Finding) without changing
//! the meaning of existing fields. The gate continues to use existing
//! audit and weighted-risk semantics.
//!
//! ## Configuration files
//!
//! All triage configuration lives in the consuming repository, never
//! in `heuristic-rs` source. The crate is project-agnostic; project
//! vocabulary is plumbed through optional TOML files in
//! `.heur/`:
//!
//! ### `.heur/boundary.toml` — peer-class globs
//!
//! Loader: [`PeerClassifier::load_or_empty`]. Schema:
//!
//! ```toml
//! schema_version = 1
//!
//! [[peer_classes]]
//! class = "authority"   # one of: authority, boundary, tui, core
//! globs = ["myproj-core/src/store/**", "myproj-core/src/model/**"]
//!
//! [[peer_classes]]
//! class = "boundary"
//! globs = ["myproj-mcp/src/tools/**"]
//! ```
//!
//! Files that match no rule fall through to the implicit `core`
//! class. Missing file → every file classifies as `core`; the scan
//! never fails. Peer class drives both per-class percentile reporting
//! and the `legitimate_explicitness_allowance` applied to leverage
//! (see [`aggregate::peer_class_leverage_allowance`]).
//!
//! ### `.heur/invariants.toml` — invariant-density terms
//!
//! Loader: [`InvariantCounter::load_or_empty`]. Schema:
//!
//! ```toml
//! schema_version = 1
//!
//! [[terms]]
//! pattern = "apply_changeset"
//! weight = 1.5
//!
//! [[terms]]
//! pattern = "ChangesetOp"
//! ```
//!
//! Patterns are substring-matched against file bodies; weighted hit
//! totals feed the `invariant_density` lane, which is one of the
//! inputs to `review_risk` (and intentionally not to `leverage` —
//! authority surface area should drive audit priority, not refactor
//! payoff). Missing file → lane reports `available = false` and
//! renormalises out of `review_risk`.
//!
//! ### `.heur/ceremony.toml` — boundary / compression patterns
//!
//! Loader: [`CeremonyCounter::load_or_empty`]. Schema:
//!
//! ```toml
//! schema_version = 1
//!
//! [[ceremony_patterns]]
//! lane = "boundary_friction"   # or "compression_opportunity"
//! family = "json_macro"
//! patterns = ["serde_json::json!", "json!("]
//!
//! [[ceremony_patterns]]
//! lane = "compression_opportunity"
//! family = "map_err_chain"
//! patterns = [".map_err("]
//! weight = 1.0   # default: 1.0
//! ```
//!
//! Boundary families populate the `boundary_friction` lane; lacking a
//! ceremony config, that lane is `available = false`. Compression
//! families add *additively* to the existing batch-key-derived
//! `compression_opportunity` signal, so a file with only repeated
//! lint findings still scores even without a ceremony config.
//!
//! ### `.heur/comments.toml` — comment-contract calibration
//!
//! Loader: [`CommentAnalyzer::load_optional_paths`]. The built-in normative
//! terms work without configuration. Consumers may override weights and
//! grading calibration; `.heuristic/comments.toml` is accepted as a fallback.
//!
//! ```toml
//! schema_version = 1
//!
//! [terms]
//! must = 1.0
//! atomic = 1.5
//!
//! [context]
//! peer_classes = ["authority", "store", "protocol"]
//! multiplier = 1.5
//! ```
//!
//! ## Lane availability summary
//!
//! | Lane                    | Source                              | Available when                                            |
//! |-------------------------|--------------------------------------|-----------------------------------------------------------|
//! | `structural_pressure`   | `metrics.per_file[].weighted_per_ksloc` | always                                                 |
//! | `control_flow_burden`   | `deep_nesting` findings              | always                                                    |
//! | `error_contract_friction` | `unwrap_in_result_fn` findings     | always                                                    |
//! | `compression_opportunity` | repeated batch keys + ceremony     | always (ceremony adds when configured)                    |
//! | `boundary_friction`     | ceremony patterns                   | `.heur/ceremony.toml` configured                     |
//! | `invariant_density`     | invariant terms                     | `.heur/invariants.toml` configured                   |
//! | `change_amplification`  | git churn (`metrics::churn`)        | `heur scan --with-churn` succeeded                        |
//! | `comment_contract_risk` | extracted normative comments       | source readable and file is not Grade S suppressed        |
//!
//! ## Gate policy is unchanged
//!
//! Triage scores have **no effect** on `heur gate`'s pass/fail
//! decision. The audit-delta gate continues to fire on
//! `new_denies > 0`, `expired > 0`, `net_weighted_delta > 0`, and
//! `touched_file_regressions > 0`. Consumers can opt into
//! leverage / review-risk rankings without changing gate policy.
//!
//! `heur gate` and `heur fix-plan` both attach the triage envelope to
//! the report they print, mirroring `heur scan`. This keeps the JSON
//! shape consistent across subcommands so downstream consumers see
//! `metrics.triage` regardless of which command produced the report.
//! Only the gate's audit-delta inputs influence its exit code.
//!
//! ## Slice plan reference
//!
//! Implementation followed the F691 slice plan v2:
//! Slice 0 baseline, Slice 1 schema, Slice 2 peer-class loader,
//! Slice 3 core lanes, Slice 4 initial scores, Slice 5 invariant
//! density, Slice 6 change amplification, Slice 7 ceremony +
//! peer-aware percentiles, Slice 8 pretty output, Slice 9 empirical
//! re-tune, Slice 11 (this doc). Slice 12 (gate integration) remains
//! deferred per spec.

pub mod aggregate;
pub mod ceremony;
pub mod comments;
pub mod grading;
pub mod invariants;
pub mod lanes;
pub mod peer_class;
pub mod percentile;
pub mod token_match;

pub use aggregate::{build_triage, build_triage_with_floor};
pub use ceremony::{
    collect_for_cache_with_filter as collect_ceremony_for_cache_with_filter,
    collect_for_cache_with_test_context as collect_ceremony_for_cache_with_test_context,
    collect_for_paths as collect_ceremony_for_paths,
    collect_for_paths_in_root_with_filter as collect_ceremony_for_paths_in_root_with_filter,
    collect_for_paths_with_filter as collect_ceremony_for_paths_with_filter, CeremonyCounter,
    CeremonyHits, CeremonyIndex, CeremonyLane, CEREMONY_TOML_SCHEMA_VERSION,
};
pub use comments::{
    collect_for_cache_with_filter as collect_comments_for_cache_with_filter,
    collect_for_cache_with_test_context as collect_comments_for_cache_with_test_context,
    collect_for_paths as collect_comments_for_paths,
    collect_for_paths_in_root_with_filter as collect_comments_for_paths_in_root_with_filter,
    collect_for_paths_with_filter as collect_comments_for_paths_with_filter, extract_comments,
    extract_comments_with_ast, extract_comments_with_filter, CommentAnalyzer, CommentGrade,
    CommentGradeLabel, CommentIndex, CommentKind, CommentLineSpan, CommentSpan,
    CommentTermEvidence, COMMENTS_TOML_SCHEMA_VERSION,
};

/// Built-in absolute weighted-risk floor separating material triage findings
/// from noise (`[[HE1109]]` Phase 4 Item 17).
pub const DEFAULT_ACTIONABLE_WEIGHT_FLOOR: f64 = 20.0;
pub use grading::{
    finalize_grading, finalize_grading_with_floor, TriageGrading, ACTIVE_LANE_PCT_THRESHOLD,
    PRIORITY_3_UPPER,
};

mod composites;
pub use composites::{
    populate_per_file_composites, populate_workspace_composites, RISK_CATEGORY_HARD_LANE,
};
pub use invariants::{
    collect_for_cache_with_filter as collect_invariants_for_cache_with_filter,
    collect_for_cache_with_test_context as collect_invariants_for_cache_with_test_context,
    collect_for_paths as collect_invariants_for_paths,
    collect_for_paths_in_root_with_filter as collect_invariants_for_paths_in_root_with_filter,
    collect_for_paths_with_filter as collect_invariants_for_paths_with_filter, FileInvariants,
    InvariantCounter, InvariantIndex, INVARIANTS_TOML_SCHEMA_VERSION,
};
pub use lanes::{compute as compute_lanes, FileLaneRaw, PerFileLanes};
pub use peer_class::{ConfigError, PeerClassifier, BOUNDARY_TOML_SCHEMA_VERSION};

use crate::metrics::DEFAULT_HOTSPOT_LIMIT;
use crate::report::RunReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One-shot entry point for the orchestration layer. Pure over the
/// already-aggregated `RunReport` plus a peer-class classifier and
/// optional invariant / churn / ceremony indexes. No rustc, no
/// scan-blocking IO at this level (the orchestrator owns reading the
/// config files and computing each index).
///
/// Pass `semantic = None` to skip F694 adjustments. When a
/// [`SemanticReport`](crate::metrics::semantic::SemanticReport) is
/// supplied, semantic deltas are applied to `leverage` /
/// `review_risk` after the base scoring, with caps preventing
/// semantic-only evidence from promoting a file beyond the
/// equivalent of priority `P3`.
///
/// **F694 Slice 9 wiring contract.** The semantic layer reads
/// structural support out of the *base* triage. If you want the
/// two-phase decomposition explicit at the call site (so future
/// regressions can't sneak `compute_semantic` past an empty
/// triage), prefer the lower-level pair
/// [`compute_base_triage`] + [`apply_semantic`] used together with
/// [`crate::metrics::semantic::compute_semantic_with_base`].
pub fn compute_triage(
    report: &RunReport,
    peer: &PeerClassifier,
    invariants: Option<&InvariantIndex>,
    churn: Option<&crate::metrics::churn::ChurnIndex>,
    ceremony: Option<&CeremonyIndex>,
    semantic: Option<&crate::metrics::semantic::SemanticReport>,
) -> TriageMetrics {
    let floor = actionable_weight_floor(report);
    let mut triage = compute_base_triage(report, peer, invariants, churn, ceremony);
    if let Some(sem) = semantic {
        // `apply_semantic` runs `finalize_grading` itself, so the
        // semantic-on path emerges fully graded.
        apply_semantic_with_floor(&mut triage, sem, floor);
    } else {
        // Semantic-off path: run grading here so the final envelope
        // is graded regardless of which entry point was used.
        finalize_grading_with_floor(&mut triage, floor);
    }
    // F697 composites — populate after grading so per-file records
    // see the final hard / secondary corroborator partition and the
    // post-cap priority.
    populate_per_file_composites(&mut triage, report);
    populate_workspace_composites(&mut triage, report);
    triage
}

/// F694 Slice 9 — compute the base triage envelope without any
/// semantic adjustment. The returned `TriageMetrics` is the
/// structural-support source of truth that `compute_semantic_with_base`
/// reads from.
pub fn compute_base_triage(
    report: &RunReport,
    peer: &PeerClassifier,
    invariants: Option<&InvariantIndex>,
    churn: Option<&crate::metrics::churn::ChurnIndex>,
    ceremony: Option<&CeremonyIndex>,
) -> TriageMetrics {
    compute_base_triage_with_comments(report, peer, invariants, churn, ceremony, None)
}

/// Comment-aware form of [`compute_base_triage`]. Kept separate so the
/// pre-HE693 API remains source compatible for library consumers.
pub fn compute_base_triage_with_comments(
    report: &RunReport,
    peer: &PeerClassifier,
    invariants: Option<&InvariantIndex>,
    churn: Option<&crate::metrics::churn::ChurnIndex>,
    ceremony: Option<&CeremonyIndex>,
    comments: Option<&CommentIndex>,
) -> TriageMetrics {
    let raw = lanes::compute_with_comments(report, peer, invariants, churn, ceremony, comments);
    let mut sloc_by_path: BTreeMap<String, u64> = BTreeMap::new();
    for f in &report.metrics.per_file {
        sloc_by_path.insert(f.path.clone(), f.sloc);
    }
    // F696 NOTE: deliberately do NOT call `finalize_grading` here.
    // The semantic layer reads structural support (including
    // `f.scores.review_risk`) out of this base triage; calling
    // `finalize_grading` here would let an F696 cap distort the
    // semantic support gate. Callers that won't run the semantic
    // pass must call `finalize_grading` themselves on the returned
    // envelope (or use `compute_triage`, which handles both paths).
    build_triage_with_floor(
        &raw,
        &sloc_by_path,
        DEFAULT_HOTSPOT_LIMIT,
        Some(peer),
        actionable_weight_floor(report),
    )
}

/// Resolve the built-in absolute triage floor.
pub fn actionable_weight_floor(_report: &RunReport) -> f64 {
    DEFAULT_ACTIONABLE_WEIGHT_FLOOR
}

/// F694 Slice 9 — apply a `SemanticReport` to an already-built
/// `TriageMetrics`. The mutation is in-place: scores are clamped,
/// `semantic_adjustments` and `semantic_priority` are attached, and
/// hotspot lists are re-ranked.
pub fn apply_semantic(
    triage: &mut TriageMetrics,
    semantic: &crate::metrics::semantic::SemanticReport,
) {
    apply_semantic_with_floor(triage, semantic, DEFAULT_ACTIONABLE_WEIGHT_FLOOR);
}

pub fn apply_semantic_with_floor(
    triage: &mut TriageMetrics,
    semantic: &crate::metrics::semantic::SemanticReport,
    absolute_risk_floor: f64,
) {
    crate::metrics::semantic::apply_adjustments_with_priorities(
        triage,
        &semantic.adjustments,
        &semantic.priorities,
    );
    finalize_grading_with_floor(triage, absolute_risk_floor);
}

/// Schema version of the triage envelope. Bumped independently of the
/// outer `RunReport.schema_version` so consumers can pin to a particular
/// triage shape without coupling it to the wider report schema.
pub const TRIAGE_SCHEMA_VERSION: u32 = 3;

/// Refuse a triage envelope written by a newer build.
///
/// See the semantic counterpart for why this exists: the version was advanced by
/// the `grade_*` -> `priority_*` rename and nothing read it, so a reader had no
/// way to detect the rename and silently defaulted the fields it no longer knew.
/// An older version is accepted, since the serde aliases keep v1 readable.
fn deserialize_triage_schema_version<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let found = u32::deserialize(deserializer)?;
    if found > TRIAGE_SCHEMA_VERSION {
        return Err(serde::de::Error::custom(format!(
            "unsupported triage schema_version {found}: this build understands at most {TRIAGE_SCHEMA_VERSION}"
        )));
    }
    Ok(found)
}

/// The triage envelope itself. Empty by default; populated by the
/// aggregator after the base `Metrics` rollups are computed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TriageMetrics {
    #[serde(default, deserialize_with = "deserialize_triage_schema_version")]
    pub schema_version: u32,
    /// Per-file triage view, joinable to `metrics.per_file[]` by `path`.
    /// Empty when no files were scored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_file: Vec<TriageFile>,
    /// Top-N files by computed leverage score (refactor payoff).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspots_by_leverage: Vec<TriageHotspot>,
    /// Top-N files by computed review risk score (audit priority).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspots_by_review_risk: Vec<TriageHotspot>,
    /// Top-N files by invariant-density lane raw value (authority audit).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspots_by_invariant_density: Vec<TriageHotspot>,
    /// F697 — workspace-wide rollup keyed by lane name. Aggregates the
    /// per-file lane raw value, active-file count (lanes whose percentile
    /// >= 80), and total weighted finding contribution.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_lane: BTreeMap<String, LaneRollup>,
    /// F697 — workspace-wide rollup keyed by `Finding.risk_category`.
    /// Files contributing to the category are listed once.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_risk_category: BTreeMap<String, RiskCategoryRollup>,
    /// F697 — workspace-wide rollup keyed by hard corroborator name.
    /// Tracks how many files cleared the F696 Hard+2 rule because of
    /// each named hard corroborator.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_hard_corroborator: BTreeMap<String, HardCorroboratorRollup>,
    /// F697 — workspace-wide rollup keyed by post-cap review priority.
    #[serde(
        default,
        alias = "by_grade",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub by_priority: BTreeMap<String, PriorityRollup>,
    /// F697 — workspace-wide histogram keyed by F696 cap label
    /// (`mechanical_only`, `mechanical_plus_churn_only`, ...).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_cap_reason: BTreeMap<String, u32>,
}

impl TriageMetrics {
    /// True when the envelope carries no data — used by the outer
    /// `Metrics` serde gate to skip emitting an empty `triage` object.
    pub fn is_empty(&self) -> bool {
        self.schema_version == 0
            && self.per_file.is_empty()
            && self.hotspots_by_leverage.is_empty()
            && self.hotspots_by_review_risk.is_empty()
            && self.hotspots_by_invariant_density.is_empty()
            && self.by_lane.is_empty()
            && self.by_risk_category.is_empty()
            && self.by_hard_corroborator.is_empty()
            && self.by_priority.is_empty()
            && self.by_cap_reason.is_empty()
    }
}

/// F697 — per-lane workspace rollup.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LaneRollup {
    /// Number of files whose lane percentile is at least 80 (matches the
    /// active-lane gate used by F696 grading).
    #[serde(default)]
    pub active_files: u32,
    /// Sum of lane raw values across every file. Useful as a quick
    /// "total signal in this lane" indicator.
    #[serde(default)]
    pub raw_total: f64,
    /// Highest raw value for the lane — peak file pressure.
    #[serde(default)]
    pub raw_max: f64,
    /// Number of files whose lane is `available = true`.
    #[serde(default)]
    pub available_files: u32,
}

/// F697 — per-`Finding.risk_category` workspace rollup.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RiskCategoryRollup {
    /// Total findings tagged with this category.
    #[serde(default)]
    pub findings: u32,
    /// Distinct files contributing.
    #[serde(default)]
    pub files: u32,
    /// Distinct lints contributing (sorted, capped to keep JSON tight).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lints: Vec<String>,
    /// Distinct file paths (capped) so consumers can pivot directly
    /// without scanning the per_file list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub example_paths: Vec<String>,
}

/// F697 — per-hard-corroborator rollup.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct HardCorroboratorRollup {
    /// Number of files where this corroborator appears in
    /// `grading.hard_corroborators`.
    #[serde(default)]
    pub files: u32,
    /// Number of those files that ended up at priority P1 or P2 post-cap.
    #[serde(default, alias = "a_or_b_files")]
    pub p1_or_p2_files: u32,
}

/// F697 — per-priority rollup.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PriorityRollup {
    /// File count at this priority.
    #[serde(default)]
    pub files: u32,
    /// Files at this priority that carry at least one hard corroborator.
    #[serde(default)]
    pub with_hard_corroborator: u32,
    /// Files at this priority that hit a F696 cap.
    #[serde(default)]
    pub capped: u32,
}

/// Per-file triage record. Joins to `metrics.per_file[]` on `path`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TriageFile {
    pub path: String,
    /// Domain bucket used for peer-class percentile reporting and for
    /// allowing legitimate-explicitness in scoring. One of
    /// `"authority"`, `"boundary"`, `"tui"`, `"core"` (or `"unknown"`).
    pub peer_class: String,
    /// Absolute weighted risk for this file, copied from
    /// `metrics.per_file[].weighted`. Unlike the structural-pressure
    /// lane this is not density-normalised; the actionable/A-B floor is
    /// expressed in these weighted-risk units.
    #[serde(default)]
    pub absolute_weighted_risk: f64,
    /// `true` when no positive SLOC observation was available. Such files
    /// are advisory-only because size-dependent gating cannot be judged.
    #[serde(default, skip_serializing_if = "is_false")]
    pub size_unknown: bool,
    /// Lane records keyed by lane name (e.g. `"boundary_friction"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metric_lanes: BTreeMap<String, MetricLane>,
    /// Composite scores derived from the lane percentiles.
    #[serde(default)]
    pub scores: TriageScores,
    /// HE693 — comment-contract grade and line-span evidence. `None` when
    /// source text was unavailable for this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment_grade: Option<CommentGrade>,
    /// HE693 advisory calibration only. This does not participate in gate
    /// evaluation or the composite review-risk score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment_drift_risk: Option<f64>,
    /// HE693 advisory calibration only. High values indicate a large share
    /// of non-contract commentary relative to source size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment_noise_watch: Option<f64>,
    /// F694 v1 semantic adjustment record. `None` when no adjustment
    /// fired (semantic pass disabled, or no signals matched). The
    /// triage scores in `scores` are already post-adjustment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_adjustments: Option<crate::metrics::semantic::SemanticAdjustments>,
    /// F694 Slice 8 — concise priority-explanation surface. `None`
    /// unless the semantic pass fired on this file. Detailed
    /// evidence lives on `metrics.semantic.*` and on
    /// `semantic_adjustments`; this object is a compact review UI
    /// readout (evidence tier, base scores, deltas, final priorities,
    /// primary reasons).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(alias = "semantic_grade")]
    pub semantic_priority: Option<crate::metrics::semantic::SemanticPriority>,
    /// F696 review-risk priority record. Populated by
    /// [`finalize_grading`]; carries the active lane partition (hard
    /// vs secondary corroborators), the cap label that fired (if
    /// any), the pre- and post-cap review priorities, and a
    /// human-readable reason string. Empty by default for files that
    /// have not been graded.
    #[serde(default, skip_serializing_if = "TriageGrading::is_empty")]
    pub grading: TriageGrading,
    /// F697 — distinct `Finding.risk_category` values present on this
    /// file. Sorted, deduped. Drives the `by_risk_category` rollup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_categories: Vec<String>,
    /// F697 — per-available-lane observation. Each entry names the lane,
    /// gives the raw and percentile, and points to any finding ids that drove
    /// the value. A measured-empty event lane remains present with `raw = 0`,
    /// its ordinary tied percentile, `active = false`, and no evidence refs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lane_contributions: Vec<LaneContribution>,
    /// F697 — per-risk-category contribution record. `hard` indicates
    /// whether the category has a corresponding hard corroborator
    /// active on this file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub category_contributions: Vec<CategoryContribution>,
    /// F697 — every finding id contributing to this file's grading.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    /// F697 — finding ids tied to active hard-corroborator lanes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hard_corroborator_refs: Vec<String>,
    /// F697 — finding ids tied to advisory / secondary lanes only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_refs: Vec<String>,
}

/// Composite per-file scores.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TriageScores {
    /// Refactor / simplification payoff. `None` when the inputs were
    /// insufficient to score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leverage: Option<f64>,
    /// Audit priority — danger-of-touching score. `None` when inputs
    /// were insufficient.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_risk: Option<f64>,
    /// Number of contributing lanes whose percentile is at least 80 — used by
    /// the active-lane and absolute-risk gates to suppress tiny or single-lane
    /// percentile spikes. Measured-empty event lanes do not count.
    #[serde(default)]
    pub active_lanes: u32,
    /// Whether this file passes the actionable gate
    /// (`leverage >= 70 && active_lanes >= 3`).
    #[serde(default)]
    pub actionable: bool,
    /// Whether this file should be reported advisory-only (unknown/tiny
    /// file size, or only one hot lane).
    #[serde(default)]
    pub advisory_only: bool,
}

/// One lane of evidence + percentile for a file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MetricLane {
    /// Raw input quantity for the lane (e.g. number of `serde_json::json!`
    /// invocations). `None` when the lane is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<f64>,
    /// Percentile rank of this file's `raw` value within the scanned
    /// workspace (0..100). `None` when unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percentile_global: Option<f64>,
    /// Percentile rank within the file's peer class. `None` when
    /// unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percentile_peer: Option<f64>,
    /// `true` when the lane producer ran for this file. A producer that ran
    /// and found nothing emits `available = true, raw = 0`; one that did not
    /// apply emits `available = false, raw = null`. Availability is disclosure,
    /// not a promise that the lane contributes to a composite: measured-empty
    /// lanes are also renormalised out of `leverage` / `review_risk`. Their
    /// ordinary percentile rank is retained as disclosure, however.
    #[serde(default = "default_true")]
    pub available: bool,
    /// Compact, machine-readable evidence records. Bounded (top-N
    /// patterns or terms) so the envelope doesn't bloat.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<LaneEvidence>,
}

impl MetricLane {
    /// Whether this lane carries evidence into composite scoring.
    ///
    /// `available` answers whether the producer ran. Composite contribution is
    /// narrower for event-evidence lanes: the producer must also have returned
    /// a positive raw signal. Continuous distribution lanes retain their
    /// historical zero-valued participation. Keeping this predicate separate
    /// preserves measured-zero disclosure without changing the pre-disclosure
    /// composite basis.
    pub(crate) fn contributes_to_composite(&self, lane_name: &str) -> bool {
        if !self.available || self.percentile_global.is_none() {
            return false;
        }
        let evidence_gated = matches!(
            lane_name,
            lanes::LANE_CHANGE_AMPLIFICATION
                | lanes::LANE_COMMENT_CONTRACT_RISK
                | lanes::LANE_RUNTIME_RISK
                | lanes::LANE_FFI_SAFETY
                | lanes::LANE_DURABILITY_RISK
        );
        !evidence_gated || self.raw.is_some_and(|raw| raw > 0.0)
    }
}

fn default_true() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// One evidence record. Free-form by lane: the lane decides what
/// `kind` and which extra fields are populated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaneEvidence {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_lines: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branches: Option<u32>,
}

/// F697 — per-file, per-available-lane observation record. Despite the wire
/// name, a measured-empty event lane is disclosed here but does not contribute
/// to scoring.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LaneContribution {
    pub lane: String,
    /// Raw lane value for this file.
    #[serde(default)]
    pub raw: f64,
    /// Percentile rank for this file in this lane.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percentile: Option<f64>,
    /// Whether this lane was active (>= 80th percentile).
    #[serde(default)]
    pub active: bool,
    /// Whether this lane is a F696 hard corroborator.
    #[serde(default)]
    pub hard: bool,
    /// Finding ids feeding this lane on this file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
}

/// F697 — per-file, per-risk-category contribution record.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CategoryContribution {
    pub category: String,
    /// Number of findings on this file tagged with the category.
    #[serde(default)]
    pub finding_count: u32,
    /// `true` when the category corresponds to a hard corroborator
    /// active on this file.
    #[serde(default)]
    pub hard: bool,
    /// Finding ids tagged with the category on this file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
}

/// Compact ranking entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TriageHotspot {
    pub path: String,
    pub score: f64,
    /// Peer class echoed for explainability.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer_class: String,
    /// Number of active lanes (>= p80 percentile) for this file.
    #[serde(default)]
    pub active_lanes: u32,
}

#[cfg(test)]
mod tests;
