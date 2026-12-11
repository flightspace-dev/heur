//! F694 v1 semantic advisory layer.
//!
//! Strictly additive supplement to the F691 triage envelope. Computes
//! local lexical-semantic vectors for Rust function and file units,
//! detects semantic duplication, concept sprawl, taxonomy, and structural
//! zone violations, and emits **bounded** deltas that adjust the triage
//! layer's `leverage` and `review_risk` scores.
//!
//! ## Design constraints
//!
//! - **Deterministic local analysis.** TF-IDF over identifier tokens and
//!   AST-level structural zone checks are reproducible, fast, and unit-testable.
//! - **Project-agnostic source.** Project-specific doctrine lives in
//!   `.heur/semantic.toml` in the consuming repo, not in
//!   `heuristic-rs` source. See `boundary`.
//! - **Bounded by design.** Semantic-only evidence cannot push a file
//!   past review priority `P3` (capped at 50.0 of either
//!   score). Caps are auditable per-file via
//!   [`SemanticAdjustments::caps_applied`].
//! - **Auditability over cleverness.** Every adjustment exposes which
//!   signals fired, what terms / clusters were involved, and which
//!   caps applied. The aim is "where should a human look?" — not
//!   "what is the verdict?".
//!
//! ## Module layout
//!
//! - [`tokenize`] — Rust-aware identifier tokenizer + stopwords.
//! - [`units`]    — function / file unit extraction from `.rs` source.
//! - [`vector`]   — TF-IDF + cosine + rare-term blocking helpers.
//! - [`duplication`] — duplicate-cluster detection over function units.
//! - [`sprawl`]   — concept-sprawl scoring over file units.
//! - [`boundary`] — `.heur/semantic.toml` loader and suppression rules.

pub mod boolean_trap;
pub mod boundary;
mod contributions;
pub mod corpus;
pub mod duplication;
pub mod parameter_mixup;
mod pipeline;
mod priority;
pub mod sprawl;
pub mod stringly_typed;
pub mod structural;
pub mod taxonomy;
pub mod tokenize;
pub mod units;
pub mod vector;

use crate::report::RunReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use boundary::{SemanticConfig, SemanticConfigError};
pub use corpus::{collect_corpus, CorpusFile, CorpusKind, CorpusOptions};
pub use duplication::{DuplicationCluster, DuplicationParticipant};
pub use parameter_mixup::{ParameterMixup, ParameterMixupConfig};
pub use priority::{
    apply_adjustments, apply_adjustments_with_priorities, EvidenceTier, ReviewPriority,
    SemanticPriority,
};
pub use sprawl::SprawlEntry;
pub use structural::{
    evaluate_file, EvaluatedStructuralFile, StructuralConfig, StructuralFileEntry,
    StructuralTaxonomyMetrics, StructuralViolationKind, StructuralZoneRule,
    StructuralZoneViolation,
};
pub use taxonomy::{
    TaxonomyConfig, TaxonomyFileEntry, TaxonomyMetrics, TaxonomyRole, TaxonomyRoleWeight,
    TAXONOMY_SCHEMA_VERSION,
};
pub use tokenize::{tokenize_file, tokenize_function, FUNCTION_MIN_TOKENS_DEFAULT};
pub use units::{
    collect_units, collect_units_from_source, collect_units_from_source_with_filter,
    collect_units_with_filter, FileUnit, FunctionUnit,
};
pub use vector::{cosine_similarity, BlockingDisclosure, IdfStats, SparseVector};

#[cfg(test)]
use pipeline::SignalContributions;
#[cfg(test)]
use priority::{assemble_priority, signal_above_noise_floor};

/// Schema version for `metrics.semantic`. Bumped independently of the
/// outer `RunReport` schema so consumers can pin to a particular
/// semantic shape.
pub const SEMANTIC_SCHEMA_VERSION: u32 = 2;

/// Refuse a semantic envelope written by a newer build.
///
/// The version was advanced to 2 by the A-E -> P1-P5 rename and, until this
/// existed, **nothing read it**: a consumer could not tell the rename had
/// happened from the version it was handed, and a reader silently produced
/// defaults for fields it no longer recognised. That is how the corpus harness
/// went blind on the same rename — it asked for `semantic_grade` by name, got
/// nothing, and recorded zeros. Failing closed here gives any reader a loud
/// signal instead of a quiet default.
///
/// An *older* version is accepted: the serde aliases exist precisely so a v1
/// report still deserialises.
fn deserialize_semantic_schema_version<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let found = u32::deserialize(deserializer)?;
    if found > SEMANTIC_SCHEMA_VERSION {
        return Err(serde::de::Error::custom(format!(
            "unsupported semantic schema_version {found}: this build understands at most {SEMANTIC_SCHEMA_VERSION}"
        )));
    }
    Ok(found)
}

/// Cap applied when semantic evidence has no structural support
/// (`leverage_before < STRUCTURAL_SUPPORT_FLOOR_LEVERAGE` and
/// `review_risk_before < STRUCTURAL_SUPPORT_FLOOR_REVIEW_RISK`). Such
/// files cannot exceed this score after semantic adjustments — the
/// "no P1/P2 priority without structural support" rule.
pub const SEMANTIC_ONLY_MAX_SCORE: f64 = 50.0;

/// Structural-support thresholds. A file's pre-adjustment leverage or
/// review_risk being above the corresponding floor counts as
/// structural support, lifting the semantic-only cap for that score.
pub const STRUCTURAL_SUPPORT_FLOOR_LEVERAGE: f64 = 60.0;
pub const STRUCTURAL_SUPPORT_FLOOR_REVIEW_RISK: f64 = 60.0;

/// Slice 8 v1.1 — global semantic caps.
///
/// `MAX_LEVERAGE_DELTA` is the global ceiling on leverage; same as
/// v1.0. `MAX_REVIEW_RISK_DELTA` is the *critical-tier* ceiling per
/// Slice 8 — normal-tier files cap at
/// [`GLOBAL_REVIEW_RISK_CAP_NORMAL`]. These are asserted policy defaults,
/// not an empirical calibration. A future semantic corpus contract should
/// follow `scripts/verify_corpus_expectations.py` so changes are measurable.
pub const MAX_LEVERAGE_DELTA: f64 = 8.0;
pub const MAX_REVIEW_RISK_DELTA: f64 = 10.0;

/// Slice 8 — normal-tier global review-risk cap. Files only escape
/// this ceiling when they qualify for the critical tier
/// ([`EvidenceTier::Critical`]).
pub const GLOBAL_REVIEW_RISK_CAP_NORMAL: f64 = 6.0;

// Per-signal caps (Slice 8 §"Stage 3: Capped Deltas By Signal").
pub const DUPLICATION_LEVERAGE_CAP: f64 = 5.0;
/// Only fires when a duplicate cluster crosses configured peer-class
/// boundaries. Otherwise the duplication signal contributes only leverage.
pub const DUPLICATION_REVIEW_RISK_CAP: f64 = 2.0;

pub const SPRAWL_LEVERAGE_CAP: f64 = 4.0;
/// Only fires when paired with structural review-risk
/// (`base_review_risk >= STRUCTURAL_SUPPORT_FLOOR_REVIEW_RISK`).
/// Per Slice 8: "concept sprawl does not raise review-risk by itself."
pub const SPRAWL_REVIEW_RISK_CAP: f64 = 2.0;

pub const TAXONOMY_REVIEW_RISK_CAP: f64 = 3.0;

/// Slice 8 — review-risk priority ceiling for files in test/example/
/// generated/suppressed context. The numeric ceiling lines up with
/// the upper bound of priority `P4` (49) so reviewers see "low priority
/// advisory" rather than promotion to `P3` or above.
pub const TEST_CONTEXT_PRIORITY_CEILING: f64 = 49.0;

/// Slice 9 follow-up — noise floor on the combined semantic delta.
/// `compute_semantic` runs sprawl scoring on every file with enough
/// tokens, so a 21-file workspace produces 21 sprawl entries even
/// when most files don't carry actionable signal. Below this floor
/// the file's `semantic_priority` and `semantic_adjustments` are
/// suppressed unless taxonomy/boundary/duplication evidence clears it.
/// A cap is evidence of suppression, not evidence that the underlying
/// signal is strong. The aim is "show signal that warrants attention,"
/// not "stamp a priority on every file."
pub const SEMANTIC_NOISE_FLOOR: f64 = 1.0;

/// Top-level semantic metrics envelope. Attached to
/// `metrics.semantic`; omitted from JSON when empty.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SemanticMetrics {
    #[serde(default, deserialize_with = "deserialize_semantic_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub unit_counts: SemanticUnitCounts,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub duplication_clusters: Vec<DuplicationCluster>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cross_peer_class_clusters: Vec<DuplicationCluster>,
    #[serde(default, skip_serializing_if = "BlockingDisclosure::is_empty")]
    pub duplication_blocking: BlockingDisclosure,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub concept_sprawl: Vec<SprawlEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stringly_typed: Vec<stringly_typed::StringlyTypedEntry>,
    #[serde(default, skip_serializing_if = "TaxonomyMetrics::is_empty")]
    pub taxonomy: TaxonomyMetrics,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<SuppressedEntry>,
    #[serde(default, skip_serializing_if = "CorpusStats::is_empty")]
    pub corpus_stats: CorpusStats,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub engines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structural_zones: Vec<structural::StructuralZoneViolation>,
    #[serde(
        default,
        skip_serializing_if = "structural::StructuralTaxonomyMetrics::is_empty"
    )]
    pub structural_taxonomy: structural::StructuralTaxonomyMetrics,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameter_mixups: Vec<parameter_mixup::ParameterMixup>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boolean_traps: Vec<boolean_trap::BooleanTrap>,
}

impl SemanticMetrics {
    pub fn is_empty(&self) -> bool {
        self.schema_version == 0
            && !self.enabled
            && self.unit_counts.files == 0
            && self.unit_counts.functions == 0
            && self.unit_counts.vocab_terms == 0
            && self.duplication_clusters.is_empty()
            && self.cross_peer_class_clusters.is_empty()
            && self.concept_sprawl.is_empty()
            && self.stringly_typed.is_empty()
            && self.taxonomy.is_empty()
            && self.suppressed.is_empty()
            && self.corpus_stats.is_empty()
            && self.notes.is_empty()
            && self.engines.is_empty()
            && self.structural_zones.is_empty()
            && self.structural_taxonomy.is_empty()
            && self.parameter_mixups.is_empty()
            && self.boolean_traps.is_empty()
    }
}

/// F698 Phase 1 — explicit breakdown of the source corpus the
/// semantic pass scanned.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CorpusStats {
    #[serde(default)]
    pub discovered_files: u32,
    #[serde(default)]
    pub analyzed_files: u32,
    #[serde(default)]
    pub skipped_tests: u32,
    #[serde(default)]
    pub skipped_examples: u32,
    #[serde(default)]
    pub skipped_generated: u32,
    #[serde(default)]
    pub skipped_suppressed: u32,
    #[serde(default)]
    pub skipped_unreadable: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_root: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub include_tests: bool,
}

impl CorpusStats {
    pub fn is_empty(&self) -> bool {
        self.discovered_files == 0
            && self.analyzed_files == 0
            && self.skipped_tests == 0
            && self.skipped_examples == 0
            && self.skipped_generated == 0
            && self.skipped_suppressed == 0
            && self.skipped_unreadable == 0
            && self.source_root.is_empty()
            && self.scope.is_empty()
            && !self.include_tests
    }
}

fn is_false_bool(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SemanticUnitCounts {
    pub files: u32,
    pub functions: u32,
    pub vocab_terms: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32_unit")]
    pub skipped_test_function_units: u32,
}

fn is_zero_u32_unit(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SuppressedEntry {
    pub path: String,
    pub reason: String,
}

/// Machine-readable structured reason for a semantic adjustment, carrying
/// raw unrounded numeric payloads alongside the human-readable string.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StructuredReason {
    pub kind: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary_blend: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_mismatch: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_term_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concept_groups: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub similarity: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unexpected_zone_count: Option<u32>,
}

impl StructuredReason {
    pub fn new(kind: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            reason: reason.into(),
            ..Default::default()
        }
    }
}

/// Per-file semantic adjustments applied to the triage scores.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SemanticAdjustments {
    #[serde(default)]
    pub leverage_delta: f64,
    #[serde(default)]
    pub review_risk_delta: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caps_applied: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structured_reasons: Vec<StructuredReason>,
}

impl SemanticAdjustments {
    pub fn is_zero(&self) -> bool {
        self.leverage_delta == 0.0
            && self.review_risk_delta == 0.0
            && self.caps_applied.is_empty()
            && self.reasons.is_empty()
            && self.structured_reasons.is_empty()
    }
}

/// Output bundle returned by [`compute_semantic`].
#[derive(Debug, Clone, Default)]
pub struct SemanticReport {
    pub metrics: SemanticMetrics,
    pub adjustments: BTreeMap<String, SemanticAdjustments>,
    pub priorities: BTreeMap<String, SemanticPriority>,
}

impl SemanticReport {
    pub fn is_empty(&self) -> bool {
        self.metrics.is_empty() && self.adjustments.is_empty()
    }
}

/// F698 follow-up — orchestrator-side knobs that affect the
/// semantic pass beyond what the on-disk `SemanticConfig` carries.
#[derive(Debug, Clone, Default)]
pub struct SemanticPassOptions {
    pub include_tests: bool,
    pub peer_classes: BTreeMap<String, String>,
    pub mode: Option<String>,
    pub dev_only_features: Vec<String>,
    pub source_root: Option<std::path::PathBuf>,
}

/// Top-level entry point (deprecated — prefer [`compute_semantic_with_base`]).
#[deprecated(
    since = "0.2.0",
    note = "Slice 9: prefer `compute_semantic_with_base` so the structural-support \
            source is explicit at the call site. This wrapper reads \
            `report.metrics.triage` implicitly and is easy to misuse if the caller \
            forgets to attach base triage first."
)]
pub fn compute_semantic(
    report: &RunReport,
    sources: &[(String, String)],
    config: &SemanticConfig,
) -> SemanticReport {
    compute_semantic_with_base(report, &report.metrics.triage, sources, config)
}

/// F694 Slice 9 — explicit two-phase variant.
pub fn compute_semantic_with_base(
    _report: &RunReport,
    base_triage: &crate::metrics::triage::TriageMetrics,
    sources: &[(String, String)],
    config: &SemanticConfig,
) -> SemanticReport {
    compute_semantic_with_options(
        base_triage,
        sources,
        config,
        &SemanticPassOptions {
            include_tests: true,
            ..Default::default()
        },
    )
}

fn init_semantic_metrics(mode: &str) -> SemanticMetrics {
    let run_lexical = mode != "structural";
    let run_structural = mode != "lexical";
    SemanticMetrics {
        schema_version: SEMANTIC_SCHEMA_VERSION,
        enabled: true,
        mode: Some(mode.to_string()),
        engines: [
            run_lexical.then_some("lexical"),
            run_structural.then_some("structural"),
        ]
        .into_iter()
        .flatten()
        .map(str::to_string)
        .collect(),
        ..Default::default()
    }
}

/// F698 follow-up — explicit-options variant.
pub fn compute_semantic_with_options(
    base_triage: &crate::metrics::triage::TriageMetrics,
    sources: &[(String, String)],
    config: &SemanticConfig,
    options: &SemanticPassOptions,
) -> SemanticReport {
    let mode = options.mode.as_deref().unwrap_or("dual");
    let mut metrics = init_semantic_metrics(mode);

    let prod_filter = crate::cfg::ProductionFilter::new(&options.dev_only_features);
    let (kept, suppressed) =
        pipeline::partition_kept_sources(sources, config, options, &prod_filter);
    metrics.suppressed = suppressed;

    let (file_units, function_units) = pipeline::collect_units_and_source_scans(
        &kept,
        config,
        options,
        &prod_filter,
        &mut metrics,
    );
    let file_token_streams: Vec<&[String]> =
        file_units.iter().map(|f| f.tokens.as_slice()).collect();
    let idf = IdfStats::build(&file_token_streams);
    metrics.unit_counts.vocab_terms = idf.vocab_size() as u32;

    let snapshots = pipeline::build_structural_snapshots_from_triage(base_triage);
    let (dup_clusters, cross_peer_clusters, dup_blocking) =
        pipeline::detect_and_partition_duplication(
            &function_units,
            &idf,
            config,
            options,
            &snapshots,
        );
    metrics.duplication_clusters = dup_clusters;
    metrics.cross_peer_class_clusters = cross_peer_clusters;
    metrics.duplication_blocking = dup_blocking;

    let pass_ctx = pipeline::SemanticPassCtx {
        kept: &kept,
        file_units: &file_units,
        function_units: &function_units,
        idf: &idf,
        config,
        options,
        prod_filter: &prod_filter,
        mode,
    };
    pipeline::run_lexical_and_structural_passes(&pass_ctx, &mut metrics);
    let contributions =
        contributions::accumulate_all_contributions(&snapshots, config, &mut metrics);

    let (adjustments, priorities) =
        collect_final_priorities(&contributions, &snapshots, &metrics, config);

    SemanticReport {
        metrics,
        adjustments,
        priorities,
    }
}

/// Zero-reparse semantic pass entry point backed directly by
/// [`crate::source::WorkspaceSourceCache`].
pub fn compute_semantic_with_cache(
    base_triage: &crate::metrics::triage::TriageMetrics,
    cache: &crate::source::WorkspaceSourceCache,
    selected_paths: Option<&[String]>,
    config: &SemanticConfig,
    options: &SemanticPassOptions,
) -> SemanticReport {
    let mode = options.mode.as_deref().unwrap_or("dual");
    let mut metrics = init_semantic_metrics(mode);

    let prod_filter = crate::cfg::ProductionFilter::new(&options.dev_only_features);
    let test_context = crate::cfg::TestContextIndex::from_cache(cache, &prod_filter);
    let (kept, suppressed) = pipeline::partition_kept_cached(
        cache,
        selected_paths,
        config,
        options,
        &prod_filter,
        &test_context,
    );
    metrics.suppressed = suppressed;

    let (file_units, function_units) = pipeline::collect_units_and_source_scans_cached(
        &kept,
        config,
        options,
        &prod_filter,
        &mut metrics,
    );
    let file_token_streams: Vec<&[String]> =
        file_units.iter().map(|f| f.tokens.as_slice()).collect();
    let idf = IdfStats::build(&file_token_streams);
    metrics.unit_counts.vocab_terms = idf.vocab_size() as u32;

    let snapshots = pipeline::build_structural_snapshots_from_triage(base_triage);
    let (dup_clusters, cross_peer_clusters, dup_blocking) =
        pipeline::detect_and_partition_duplication(
            &function_units,
            &idf,
            config,
            options,
            &snapshots,
        );
    metrics.duplication_clusters = dup_clusters;
    metrics.cross_peer_class_clusters = cross_peer_clusters;
    metrics.duplication_blocking = dup_blocking;

    pipeline::run_lexical_and_structural_passes_cached(
        &kept,
        &file_units,
        &function_units,
        &idf,
        config,
        options,
        &prod_filter,
        &test_context,
        mode,
        &mut metrics,
    );
    let contributions =
        contributions::accumulate_all_contributions(&snapshots, config, &mut metrics);

    let (adjustments, priorities) =
        collect_final_priorities(&contributions, &snapshots, &metrics, config);

    SemanticReport {
        metrics,
        adjustments,
        priorities,
    }
}

fn collect_final_priorities(
    contributions: &BTreeMap<String, pipeline::SignalContributions>,
    snapshots: &BTreeMap<String, pipeline::StructuralSnapshot>,
    metrics: &SemanticMetrics,
    config: &SemanticConfig,
) -> (
    BTreeMap<String, SemanticAdjustments>,
    BTreeMap<String, SemanticPriority>,
) {
    let mut adjustments = BTreeMap::new();
    let mut priorities = BTreeMap::new();
    for (path, sig) in contributions {
        let snap = snapshots.get(path);
        let test_path = config.taxonomy().is_test_path(path)
            || metrics
                .taxonomy
                .per_file
                .iter()
                .any(|t| t.path == *path && t.test_path);
        let (adj, priority) = priority::assemble_priority(path, sig, snap, test_path, config);
        if !priority::signal_above_noise_floor(sig, &adj) {
            continue;
        }
        adjustments.insert(path.clone(), adj);
        priorities.insert(path.clone(), priority);
    }
    (adjustments, priorities)
}

#[cfg(test)]
mod tests;
