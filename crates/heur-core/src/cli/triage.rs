//! Layer A absolute assurance, density, churn, and optional semantic telemetry
//! snapshot builder using schema v2 [`WorkspaceConfigV2`] and single-parse
//! [`WorkspaceSourceCache`].
//!
//! Zero relative percentiles and zero mutable display weights are persisted
//! here (`[[HE1109]]` Part II §4).

use super::args::SemanticOptions;
use crate::clippy::ClippyCoverage;
use crate::config::WorkspaceConfigV2;
use crate::metrics::assurance::{AssuranceMetrics, HirWildcardDiscard, RecursionMetrics};
use crate::metrics::density::DensityMetrics;
use crate::metrics::semantic::corpus::{CorpusOptions, CorpusScope};
use crate::metrics::semantic::{
    collect_corpus, compute_semantic_with_cache, compute_semantic_with_options, CorpusKind,
    CorpusStats, SemanticConfig, SemanticPassOptions,
};
use crate::metrics::triage::TriageMetrics;
use crate::passes::t1_telemetry::T1Telemetry;
use crate::source::{SkipReason, SourcePathRole, WorkspaceSourceCache};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Optional Clippy artifact context carried into assurance telemetry.
#[derive(Debug, Clone, Default)]
pub(super) struct ClippySnapshotContext {
    pub(super) json_path: Option<PathBuf>,
    pub(super) coverage: Option<ClippyCoverage>,
}

/// Build the Layer A `metrics_snapshot` JSON object from single-parse `T1`
/// telemetry, optional `T2` HIR observations, and optional churn/semantic passes.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_metrics_snapshot(
    cache: &WorkspaceSourceCache,
    config: &WorkspaceConfigV2,
    telemetry: &T1Telemetry,
    hir_recursion: Option<RecursionMetrics>,
    hir_wildcard_discards: &[HirWildcardDiscard],
    hir_boolean_traps: &[crate::metrics::semantic::boolean_trap::BooleanTrap],
    clippy_ctx: &ClippySnapshotContext,
    semantic: &SemanticOptions,
    with_churn: bool,
    invocation_cwd: Option<&Path>,
    config_root: &Path,
    caller: &str,
) -> Result<Value, String> {
    let mut assurance_cfg = config.policy.to_assurance_config();
    if let Some(path) = clippy_ctx.json_path.as_ref() {
        assurance_cfg.clippy_json = Some(path.to_string_lossy().into_owned());
    }
    assurance_cfg.clippy_coverage = clippy_ctx.coverage.clone();

    let scanned_paths: Vec<String> = telemetry
        .sloc_index
        .iter()
        .map(|(p, _)| p.clone())
        .collect();
    let paths_filter = (!scanned_paths.is_empty()).then_some(scanned_paths.as_slice());

    let assurance = AssuranceMetrics::compute_for_cache_with_config_and_hir(
        cache,
        paths_filter,
        &assurance_cfg,
        hir_recursion,
        hir_wildcard_discards,
    );

    let density = DensityMetrics::from_observations(&telemetry.densities);

    let mut root = Map::new();
    root.insert(
        "sloc_scanned".to_string(),
        json!(telemetry.sloc_index.total()),
    );
    if !density.per_crate.is_empty() {
        if let Ok(val) = serde_json::to_value(&density) {
            root.insert("density".to_string(), val);
        }
    }
    if !assurance.is_empty() {
        if let Ok(val) = serde_json::to_value(&assurance) {
            root.insert("assurance".to_string(), val);
        }
    }
    if let Some(cov) = clippy_ctx.coverage.as_ref() {
        if let Ok(val) = serde_json::to_value(cov) {
            root.insert("clippy_coverage".to_string(), val);
        }
    }

    if with_churn {
        let scanned_set: BTreeSet<String> = telemetry
            .sloc_index
            .iter()
            .map(|(p, _)| crate::path_identity::normalize(p))
            .collect();
        let inquiry =
            crate::metrics::churn::collect_churn_inquiry(cache.workspace_root(), &scanned_set);
        if let Ok(val) = serde_json::to_value(&inquiry) {
            root.insert("churn_inquiry".to_string(), val);
        }
        if !matches!(
            inquiry.receipt.state,
            crate::metrics::churn::ChurnCollectionState::Failed { .. }
        ) {
            let mut per_file_churn = Map::new();
            for (path, entry) in &inquiry.files {
                per_file_churn.insert(path.clone(), json!(u64::from(entry.commits_180d)));
            }
            root.insert("per_file_churn".to_string(), Value::Object(per_file_churn));
        }
        if let Some(caveat) = inquiry.primary_legacy_caveat() {
            if let Ok(val) = serde_json::to_value(&caveat) {
                root.insert("churn_caveat".to_string(), val);
            }
        }
    }

    if semantic.enabled {
        let sem_val = compute_semantic_snapshot(
            cache,
            config,
            &scanned_paths,
            hir_boolean_traps,
            semantic,
            invocation_cwd,
            config_root,
            caller,
        )?;
        root.insert("semantic".to_string(), sem_val);
    } else if !hir_boolean_traps.is_empty() {
        let sem_metrics = crate::metrics::semantic::SemanticMetrics {
            boolean_traps: hir_boolean_traps.to_vec(),
            ..Default::default()
        };
        if let Ok(val) = serde_json::to_value(&sem_metrics) {
            root.insert("semantic".to_string(), val);
        }
    }

    Ok(Value::Object(root))
}

fn compute_semantic_snapshot(
    cache: &WorkspaceSourceCache,
    config: &WorkspaceConfigV2,
    scanned_paths: &[String],
    hir_boolean_traps: &[crate::metrics::semantic::boolean_trap::BooleanTrap],
    semantic: &SemanticOptions,
    invocation_cwd: Option<&Path>,
    config_root: &Path,
    caller: &str,
) -> Result<Value, String> {
    let sem_cfg = config
        .domain
        .to_semantic_config()
        .map_err(|e| format!("semantic config error: {e}"))?;
    let peer = config
        .domain
        .to_peer_classifier()
        .map_err(|e| format!("peer classifier error: {e}"))?;
    let scope = parse_corpus_scope(&semantic.scope, caller);
    let dev_only_features = config.policy.exclusions.dev_only_features.clone();

    let (mut sem, mut corpus_stats) = if let Some(explicit_root) = semantic.source_root.as_ref() {
        let resolved_root = if explicit_root.is_absolute() {
            explicit_root.clone()
        } else {
            invocation_cwd.unwrap_or(config_root).join(explicit_root)
        };
        let corpus_options = CorpusOptions {
            source_root: resolved_root.clone(),
            scope,
            include_tests: semantic.include_tests,
            include_examples: semantic.include_tests,
            findings_paths: scanned_paths.to_vec(),
        };
        let (corpus_files, stats) = collect_corpus(&corpus_options, &sem_cfg);
        let sources: Vec<(String, String)> = corpus_files
            .iter()
            .filter(|f| f.kind == CorpusKind::Analyzed)
            .map(|f| (f.path.clone(), f.source.clone()))
            .collect();
        let peer_classes = sources
            .iter()
            .map(|(path, _)| (path.clone(), peer.classify(path).to_string()))
            .collect();
        let sem = compute_semantic_with_options(
            &TriageMetrics::default(),
            &sources,
            &sem_cfg,
            &SemanticPassOptions {
                include_tests: semantic.include_tests,
                peer_classes,
                mode: Some(semantic.mode.to_string()),
                dev_only_features,
                source_root: Some(resolved_root),
            },
        );
        (sem, stats)
    } else {
        let findings_filter = match scope {
            CorpusScope::AllSrc => None,
            CorpusScope::FindingsOnly => Some(scanned_paths),
        };
        let (selected_paths, stats) =
            build_cached_corpus_stats(cache, findings_filter, &sem_cfg, semantic, scope);
        let peer_classes = selected_paths
            .iter()
            .map(|path| (path.clone(), peer.classify(path).to_string()))
            .collect();
        let sem = compute_semantic_with_cache(
            &TriageMetrics::default(),
            cache,
            Some(&selected_paths),
            &sem_cfg,
            &SemanticPassOptions {
                include_tests: semantic.include_tests,
                peer_classes,
                mode: Some(semantic.mode.to_string()),
                dev_only_features,
                source_root: Some(config_root.to_path_buf()),
            },
        );
        (sem, stats)
    };

    corpus_stats.analyzed_files = sem.metrics.unit_counts.files;
    sem.metrics.corpus_stats = corpus_stats;
    sem.metrics.boolean_traps = hir_boolean_traps.to_vec();
    serde_json::to_value(&sem.metrics)
        .map_err(|e| format!("failed to serialize semantic snapshot: {e}"))
}

fn build_cached_corpus_stats(
    cache: &WorkspaceSourceCache,
    selected: Option<&[String]>,
    cfg: &SemanticConfig,
    semantic: &SemanticOptions,
    scope: CorpusScope,
) -> (Vec<String>, CorpusStats) {
    let mut stats = CorpusStats {
        source_root: cache.workspace_root().display().to_string(),
        scope: match scope {
            CorpusScope::AllSrc => "all-src".to_string(),
            CorpusScope::FindingsOnly => "findings-only".to_string(),
        },
        include_tests: semantic.include_tests,
        ..Default::default()
    };

    let selected_set: Option<BTreeSet<String>> = selected.map(|list| {
        list.iter()
            .map(|p| crate::path_identity::normalize(p))
            .collect()
    });

    let mut analyzed_paths = Vec::new();
    for cached in cache.files() {
        if let Some(ref set) = selected_set {
            if !set.contains(&cached.relative_path) {
                continue;
            }
        }
        stats.discovered_files += 1;
        if !semantic.include_tests {
            match cached.path_role {
                SourcePathRole::Test | SourcePathRole::Bench => {
                    stats.skipped_tests += 1;
                    continue;
                }
                SourcePathRole::Example => {
                    stats.skipped_examples += 1;
                    continue;
                }
                _ => {}
            }
        }
        if cfg.suppression_reason(&cached.relative_path).is_some() {
            stats.skipped_suppressed += 1;
            continue;
        }
        analyzed_paths.push(cached.relative_path.clone());
    }
    for skipped in cache.skipped_files() {
        if let Some(ref set) = selected_set {
            if !set.contains(&skipped.relative_path) {
                continue;
            }
        }
        stats.discovered_files += 1;
        match skipped.reason {
            SkipReason::Generated => stats.skipped_generated += 1,
            SkipReason::ReadError { .. }
            | SkipReason::TooLarge { .. }
            | SkipReason::ParseError { .. } => stats.skipped_unreadable += 1,
        }
    }
    (analyzed_paths, stats)
}

fn parse_corpus_scope(raw: &str, caller: &str) -> CorpusScope {
    let normalised = raw.trim().to_ascii_lowercase();
    match normalised.as_str() {
        "" | "all-src" | "all" => CorpusScope::AllSrc,
        "findings-only" | "findings" => CorpusScope::FindingsOnly,
        other => {
            eprintln!("heur {caller}: unknown --semantic-scope {other:?}, defaulting to all-src");
            CorpusScope::AllSrc
        }
    }
}

pub(super) fn resolve_cli_path(raw: &Path, invocation_cwd: Option<&Path>) -> PathBuf {
    if raw.is_absolute() {
        return crate::path_identity::lexical_normalize(raw);
    }
    let base = match invocation_cwd {
        Some(cwd) if cwd.is_absolute() => cwd.to_path_buf(),
        Some(cwd) => std::env::current_dir()
            .map(|cur| cur.join(cwd))
            .unwrap_or_else(|_| cwd.to_path_buf()),
        None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    crate::path_identity::lexical_normalize(&base.join(raw))
}
