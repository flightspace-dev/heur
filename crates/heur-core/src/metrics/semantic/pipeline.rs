//! Corpus partitioning, unit extraction, clustering orchestration, and
//! structural snapshot helpers for the semantic advisory pipeline.

use super::{
    duplication, parameter_mixup, units, BlockingDisclosure, DuplicationCluster, FileUnit,
    FunctionUnit, IdfStats, SemanticConfig, SemanticMetrics, SemanticPassOptions, StructuredReason,
    SuppressedEntry, STRUCTURAL_SUPPORT_FLOOR_LEVERAGE, STRUCTURAL_SUPPORT_FLOOR_REVIEW_RISK,
};
use std::collections::BTreeMap;

/// Duplication-channel contributions before per-signal and global caps.
#[derive(Debug, Clone, Default)]
pub(super) struct DuplicationContributions {
    pub(super) leverage: f64,
    pub(super) review_risk: f64,
    pub(super) cross_boundary: bool,
    pub(super) reasons: Vec<String>,
    pub(super) structured_reasons: Vec<StructuredReason>,
}

/// Concept-sprawl channel contributions before per-signal and global caps.
#[derive(Debug, Clone, Default)]
pub(super) struct SprawlContributions {
    pub(super) leverage: f64,
    pub(super) review_risk: f64,
    pub(super) reasons: Vec<String>,
    pub(super) structured_reasons: Vec<StructuredReason>,
}

/// Taxonomy-role channel contributions before per-signal and global caps.
#[derive(Debug, Clone, Default)]
pub(super) struct TaxonomyContributions {
    pub(super) review_risk: f64,
    pub(super) has_conflict_terms: bool,
    pub(super) reasons: Vec<String>,
    pub(super) structured_reasons: Vec<StructuredReason>,
}

/// Slice 8 — per-signal contributions accumulated before global caps
/// and tier classification are applied.
#[derive(Debug, Clone, Default)]
pub(super) struct SignalContributions {
    pub(super) duplication: DuplicationContributions,
    pub(super) sprawl: SprawlContributions,
    pub(super) taxonomy: TaxonomyContributions,
}

impl SignalContributions {
    pub(super) fn signal_count(&self) -> u32 {
        let mut n = 0;
        if self.duplication.leverage > 0.0 || self.duplication.review_risk > 0.0 {
            n += 1;
        }
        if self.sprawl.leverage > 0.0 || self.sprawl.review_risk > 0.0 {
            n += 1;
        }
        if self.taxonomy.review_risk > 0.0 {
            n += 1;
        }
        n
    }
}

/// Slice 8 — structural snapshot for the support-gate decisions.
#[derive(Debug, Clone, Default)]
pub(super) struct StructuralSnapshot {
    pub(super) leverage: f64,
    pub(super) review_risk: f64,
    pub(super) active_lanes: u32,
    pub(super) peer_class: String,
    pub(super) boundary_friction_pct: Option<f64>,
    pub(super) control_flow_pct: Option<f64>,
    pub(super) error_contract_pct: Option<f64>,
    pub(super) change_amp_pct: Option<f64>,
    pub(super) invariant_density_pct: Option<f64>,
}

impl StructuralSnapshot {
    pub(super) fn has_support(&self) -> bool {
        if self.review_risk >= STRUCTURAL_SUPPORT_FLOOR_REVIEW_RISK
            || self.leverage >= STRUCTURAL_SUPPORT_FLOOR_LEVERAGE
            || self.active_lanes >= 2
        {
            return true;
        }
        [
            self.boundary_friction_pct,
            self.control_flow_pct,
            self.error_contract_pct,
            self.change_amp_pct,
            self.invariant_density_pct,
        ]
        .into_iter()
        .any(|pct| pct.map(|p| p >= 75.0).unwrap_or(false))
    }

    pub(super) fn has_elevated_invariant_density(&self) -> bool {
        self.invariant_density_pct
            .map(|p| p >= 75.0)
            .unwrap_or(false)
    }
}

pub(super) fn partition_kept_cached<'a>(
    cache: &'a crate::source::WorkspaceSourceCache,
    selected_paths: Option<&[String]>,
    config: &SemanticConfig,
    options: &SemanticPassOptions,
    prod_filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
) -> (Vec<&'a crate::source::CachedFile>, Vec<SuppressedEntry>) {
    let candidates: Vec<&'a crate::source::CachedFile> = match selected_paths {
        Some(paths) => paths.iter().filter_map(|p| cache.get(p)).collect(),
        None => cache.files().iter().collect(),
    };
    let mut kept = Vec::with_capacity(candidates.len());
    let mut suppressed = Vec::new();
    for cached in candidates {
        let path = &cached.relative_path;
        let is_prod_path = cached.is_production_for(prod_filter);
        if !options.include_tests && (!is_prod_path || test_context.is_test(path)) {
            continue;
        }
        if let Some(reason) = config.suppression_reason(path) {
            suppressed.push(SuppressedEntry {
                path: path.clone(),
                reason: reason.to_string(),
            });
            continue;
        }
        kept.push(cached);
    }
    (kept, suppressed)
}

pub(super) fn collect_units_and_source_scans_cached(
    kept: &[&crate::source::CachedFile],
    config: &SemanticConfig,
    options: &SemanticPassOptions,
    prod_filter: &crate::cfg::ProductionFilter,
    metrics: &mut SemanticMetrics,
) -> (Vec<FileUnit>, Vec<FunctionUnit>) {
    let mut file_units = Vec::with_capacity(kept.len());
    let mut function_units = Vec::new();
    let mut skipped_test_function_units: u32 = 0;

    for cached in kept {
        let path = &cached.relative_path;
        let src = cached.source_str();
        if let Some(ast) = cached.parsed() {
            metrics
                .stringly_typed
                .extend(config.stringly_typed().scan_ast_with_filter(
                    path,
                    &ast,
                    options.include_tests,
                    prod_filter,
                ));
            metrics
                .parameter_mixups
                .extend(parameter_mixup::scan_ast_with_filter(
                    path,
                    &ast,
                    config.parameter_mixup(),
                    options.include_tests,
                    prod_filter,
                ));
            let (fu, funs, skipped) = units::collect_units_from_cached_with_filter_and_skipped(
                path,
                src,
                &ast,
                options.include_tests,
                prod_filter,
            );
            file_units.push(fu);
            skipped_test_function_units += skipped;
            function_units.extend(funs);
        } else if options.include_tests {
            let (fu, funs) = units::collect_units_from_source_unfiltered(path, src);
            file_units.push(fu);
            function_units.extend(funs);
        } else {
            let (fu, funs, skipped) =
                units::collect_units_from_source_with_filter_and_skipped(path, src, prod_filter);
            file_units.push(fu);
            skipped_test_function_units += skipped;
            function_units.extend(funs);
        }
    }
    metrics.unit_counts.files = file_units.len() as u32;
    metrics.unit_counts.functions = function_units.len() as u32;
    metrics.unit_counts.skipped_test_function_units = skipped_test_function_units;
    (file_units, function_units)
}

pub(super) fn run_lexical_and_structural_passes_cached(
    kept: &[&crate::source::CachedFile],
    file_units: &[FileUnit],
    function_units: &[FunctionUnit],
    idf: &IdfStats,
    config: &SemanticConfig,
    options: &SemanticPassOptions,
    prod_filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
    mode: &str,
    metrics: &mut SemanticMetrics,
) {
    let run_lexical = mode != "structural";
    let run_structural = mode != "lexical";
    metrics.concept_sprawl = super::sprawl::compute_sprawl(file_units, idf);
    if run_lexical {
        metrics.taxonomy = super::taxonomy::compute_taxonomy_with_cached_files(
            file_units,
            function_units,
            kept,
            idf,
            config.taxonomy(),
            prod_filter,
            test_context,
        );
    }
    if run_structural {
        let structural_metrics = super::structural::evaluate_structural_analysis_with_cache(
            kept,
            config.structural(),
            config.taxonomy(),
            options.include_tests,
            prod_filter,
            test_context,
        );
        metrics.structural_zones = structural_metrics.violations.clone();
        metrics.structural_taxonomy = structural_metrics;
    }
}

pub(super) fn partition_kept_sources(
    sources: &[(String, String)],
    config: &SemanticConfig,
    options: &SemanticPassOptions,
    prod_filter: &crate::cfg::ProductionFilter,
) -> (Vec<(String, String)>, Vec<SuppressedEntry>) {
    let test_context = crate::cfg::TestContextIndex::from_sources_with_filter(
        sources.iter().map(|(p, s)| (p.as_str(), s.as_str())),
        prod_filter,
    );
    let mut kept = Vec::with_capacity(sources.len());
    let mut suppressed = Vec::new();
    for (path, src) in sources {
        let is_prod_path = match options.source_root.as_deref() {
            Some(root) => prod_filter.is_production_path_in_root(root, path),
            None => prod_filter.is_production_path(path),
        };
        if !options.include_tests && (!is_prod_path || test_context.is_test(path)) {
            continue;
        }
        if let Some(reason) = config.suppression_reason(path) {
            suppressed.push(SuppressedEntry {
                path: path.clone(),
                reason: reason.to_string(),
            });
            continue;
        }
        kept.push((path.clone(), src.clone()));
    }
    (kept, suppressed)
}

pub(super) fn collect_units_and_source_scans(
    kept: &[(String, String)],
    config: &SemanticConfig,
    options: &SemanticPassOptions,
    prod_filter: &crate::cfg::ProductionFilter,
    metrics: &mut SemanticMetrics,
) -> (Vec<FileUnit>, Vec<FunctionUnit>) {
    for (path, src) in kept {
        let found =
            config
                .stringly_typed()
                .scan_with_filter(path, src, options.include_tests, prod_filter);
        metrics.stringly_typed.extend(found);
    }

    let mut file_units = Vec::with_capacity(kept.len());
    let mut function_units = Vec::new();
    let mut skipped_test_function_units: u32 = 0;
    for (path, src) in kept {
        metrics
            .parameter_mixups
            .extend(parameter_mixup::scan_source_with_filter(
                path,
                src,
                config.parameter_mixup(),
                options.include_tests,
                prod_filter,
            ));
        if options.include_tests {
            let (fu, funs) = units::collect_units_from_source_unfiltered(path, src);
            file_units.push(fu);
            function_units.extend(funs);
        } else {
            let (fu, funs, skipped) =
                units::collect_units_from_source_with_filter_and_skipped(path, src, prod_filter);
            file_units.push(fu);
            skipped_test_function_units += skipped;
            function_units.extend(funs);
        }
    }
    metrics.unit_counts.files = file_units.len() as u32;
    metrics.unit_counts.functions = function_units.len() as u32;
    metrics.unit_counts.skipped_test_function_units = skipped_test_function_units;
    (file_units, function_units)
}

pub(super) fn detect_and_partition_duplication(
    function_units: &[FunctionUnit],
    idf: &IdfStats,
    config: &SemanticConfig,
    options: &SemanticPassOptions,
    snapshots: &BTreeMap<String, StructuralSnapshot>,
) -> (
    Vec<DuplicationCluster>,
    Vec<DuplicationCluster>,
    BlockingDisclosure,
) {
    let peer_class_for = |path: &str| {
        options
            .peer_classes
            .get(path)
            .cloned()
            .or_else(|| snapshots.get(path).map(|s| s.peer_class.clone()))
            .unwrap_or_else(|| "core".into())
    };
    let mut duplication_units = function_units.to_vec();
    for unit in &mut duplication_units {
        config.filter_duplication_tokens(&unit.path, &mut unit.tokens);
    }
    let (duplication_clusters, duplication_blocking) = duplication::detect_clusters_disclosed(
        &duplication_units,
        idf,
        config.function_min_tokens(),
        config.function_similarity_threshold(),
        config.duplication_cluster_min_members(),
        peer_class_for,
    );
    let (same_peer, cross_peer) = duplication_clusters.into_iter().partition(|cluster| {
        cluster
            .participants
            .iter()
            .all(|p| p.peer_class == cluster.participants[0].peer_class)
    });
    (same_peer, cross_peer, duplication_blocking)
}

/// Borrowed pass configuration and extracted corpus units shared across
/// semantic lexical and structural stages.
pub(super) struct SemanticPassCtx<'a> {
    pub(super) kept: &'a [(String, String)],
    pub(super) file_units: &'a [FileUnit],
    pub(super) function_units: &'a [FunctionUnit],
    pub(super) idf: &'a IdfStats,
    pub(super) config: &'a SemanticConfig,
    pub(super) options: &'a SemanticPassOptions,
    pub(super) prod_filter: &'a crate::cfg::ProductionFilter,
    pub(super) mode: &'a str,
}

pub(super) fn run_lexical_and_structural_passes(
    ctx: &SemanticPassCtx<'_>,
    metrics: &mut SemanticMetrics,
) {
    let run_lexical = ctx.mode != "structural";
    let run_structural = ctx.mode != "lexical";
    metrics.concept_sprawl = super::sprawl::compute_sprawl(ctx.file_units, ctx.idf);
    if run_lexical {
        let sources_by_path: BTreeMap<String, &str> = ctx
            .kept
            .iter()
            .map(|(p, src)| (p.clone(), src.as_str()))
            .collect();
        metrics.taxonomy = super::taxonomy::compute_taxonomy(
            ctx.file_units,
            ctx.function_units,
            &sources_by_path,
            ctx.idf,
            ctx.config.taxonomy(),
        );
    }
    if run_structural {
        let structural_metrics = super::structural::evaluate_structural_analysis_with_filter(
            ctx.kept,
            ctx.config.structural(),
            ctx.config.taxonomy(),
            ctx.options.include_tests,
            ctx.prod_filter,
        );
        metrics.structural_zones = structural_metrics.violations.clone();
        metrics.structural_taxonomy = structural_metrics;
    }
}

/// Slice 9 — read structural support snapshots from an explicit `&TriageMetrics`.
pub(super) fn build_structural_snapshots_from_triage(
    triage: &crate::metrics::triage::TriageMetrics,
) -> BTreeMap<String, StructuralSnapshot> {
    let mut out = BTreeMap::new();
    for f in &triage.per_file {
        let lane_pct = |name: &str| -> Option<f64> {
            f.metric_lanes
                .get(name)
                .filter(|l| l.available)
                .and_then(|l| l.percentile_global)
        };
        out.insert(
            f.path.clone(),
            StructuralSnapshot {
                leverage: f.scores.leverage.unwrap_or(0.0),
                review_risk: f.scores.review_risk.unwrap_or(0.0),
                active_lanes: f.scores.active_lanes,
                peer_class: f.peer_class.clone(),
                boundary_friction_pct: lane_pct("boundary_friction"),
                control_flow_pct: lane_pct("control_flow_burden"),
                error_contract_pct: lane_pct("error_contract_friction"),
                change_amp_pct: lane_pct("change_amplification"),
                invariant_density_pct: lane_pct("invariant_density"),
            },
        );
    }
    out
}

pub(super) fn cluster_crosses_boundary(
    cluster: &DuplicationCluster,
    config: &SemanticConfig,
) -> bool {
    let mut classes: BTreeMap<String, u32> = BTreeMap::new();
    for p in &cluster.participants {
        if p.peer_class.is_empty() {
            continue;
        }
        *classes.entry(p.peer_class.clone()).or_insert(0) += 1;
    }
    if classes.len() <= 1 {
        return false;
    }
    classes
        .keys()
        .any(|class| config.is_cross_boundary_peer_class(class))
}
