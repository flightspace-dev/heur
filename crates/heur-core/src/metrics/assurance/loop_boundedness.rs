//! Loop Boundedness & Runaway Iteration Risk (LBRIR) metric.
//!
//! Evaluates every loop construct (`for`, `while`, `loop`) in analyzed functions
//! for the presence of a statically provable upper bound (NASA/JPL Power of 10 Rule 2).
//!
//! Formula:
//! LBRIR(f) = sum(UnboundedWeight(l)) / (1 + |Loops(f)|)

mod classify;
mod counter_mutation;
mod env;
mod expr_bounds;
mod flow;
mod iter_finiteness;
mod key_escape;
mod target_mutation;
mod visitor;

#[cfg(test)]
mod tests;

use crate::metrics::assurance::AssuranceConfig;
use serde::{Deserialize, Serialize};
use std::path::Path;
use syn::visit::Visit;

use visitor::LoopAnalysisVisitor;

/// The kind of loop construct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopKind {
    For,
    While,
    Loop,
}

impl std::fmt::Display for LoopKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::For => write!(f, "for"),
            Self::While => write!(f, "while"),
            Self::Loop => write!(f, "loop"),
        }
    }
}

/// Classification of loop boundedness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopClassification {
    /// Bounded range with known end limit: `0..N`, `0..=N`.
    BoundedRange,
    /// Bounded iterator adapter: `.take(N)`, `.take_while(...)`, `.drain(...)`.
    BoundedTakeOrAdapter,
    /// Standard bounded slice or collection iteration: `&slice`, `items.iter()`.
    BoundedSliceOrCollection,
    /// Unbounded range iterator: `0..`.
    UnboundedRange,
    /// While loop with monotonic counter comparison and body step: `while i < max { i += 1 }`.
    CounterBoundedWhile,
    /// While loop shrinking a finite collection without refilling it: `while let Some(x) = vec.pop()`.
    CollectionShrinkingWhile,
    /// While loop draining a synchronous finite iterator, cursor, or visitor: `while let Some(r) = rows.next()?`.
    IteratorDrainWhile,
    /// Loop bounded by an explicit wall-clock deadline or timeout (`Instant::now() < deadline`, `start.elapsed() < timeout`).
    DeadlineBoundedLoop,
    /// While loop pulling streams or channels without explicit batch cap: `while let Some(...) = rx.recv().await`.
    StreamOrChannelWhile,
    /// While loop with dynamic condition without visible induction bound.
    DynamicConditionWhile,
    /// Bare loop explicitly exempted via `#[heur::daemon]`.
    DaemonExempt,
    /// Bare loop with induction / counter guarded break condition.
    BreakBoundedLoop,
    /// Bare loop with dynamic break condition.
    DynamicBreakLoop,
    /// Bare loop with no visible break statement (hazardous runaway).
    HazardousUnboundedLoop,
}

impl LoopClassification {
    pub fn default_weight(&self) -> f64 {
        match self {
            Self::BoundedRange => 0.0,
            Self::BoundedTakeOrAdapter => 0.0,
            Self::BoundedSliceOrCollection => 0.0,
            Self::CollectionShrinkingWhile => 0.0,
            Self::IteratorDrainWhile => 0.0,
            Self::DaemonExempt => 0.0,
            Self::CounterBoundedWhile => 0.5,
            Self::DeadlineBoundedLoop => 0.5,
            Self::BreakBoundedLoop => 1.0,
            Self::StreamOrChannelWhile => 1.0,
            Self::DynamicBreakLoop => 1.5,
            Self::DynamicConditionWhile => 1.5,
            Self::UnboundedRange => 2.0,
            Self::HazardousUnboundedLoop => 2.5,
        }
    }

    pub fn is_bounded(&self) -> bool {
        self.default_weight() <= 0.5
    }
}

/// A single loop observation or finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LoopFinding {
    pub path: String,
    pub line: usize,
    pub fn_name: String,
    pub loop_kind: LoopKind,
    pub weight: f64,
    pub classification: LoopClassification,
    pub detail: String,
}

/// Per-file loop boundedness metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FileLoopMetrics {
    pub path: String,
    pub total_loops: usize,
    pub bounded_loops: usize,
    pub unbounded_loops: usize,
    pub mean_lbrir: f64,
    pub max_lbrir: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<LoopFinding>,
}

/// Workspace-wide loop boundedness metrics envelope.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LoopBoundednessMetrics {
    pub total_loops: usize,
    pub bounded_loops: usize,
    pub unbounded_loops: usize,
    pub mean_lbrir: f64,
    pub max_lbrir: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_file: Vec<FileLoopMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspots: Vec<LoopFinding>,
}

impl LoopBoundednessMetrics {
    pub fn is_empty(&self) -> bool {
        self.total_loops == 0 && self.per_file.is_empty()
    }
}

/// Analyze Rust source code text and return file-level loop boundedness metrics
/// using the default configuration.
pub fn analyze_source(path: &str, content: &str) -> Result<FileLoopMetrics, syn::Error> {
    analyze_source_with_config(path, content, &AssuranceConfig::default())
}

/// Analyze Rust source code text and return file-level loop boundedness metrics
/// using explicit configuration (including `dev_only_features`).
pub fn analyze_source_with_config(
    path: &str,
    content: &str,
    config: &AssuranceConfig,
) -> Result<FileLoopMetrics, syn::Error> {
    let file = crate::source::parse_source_snippet(content)?;
    Ok(analyze_ast_with_config(path, &file, config))
}

/// Analyze an already-parsed [`syn::File`] AST without re-parsing.
pub fn analyze_ast_with_config(
    path: &str,
    file: &syn::File,
    config: &AssuranceConfig,
) -> FileLoopMetrics {
    let filter = config.production_filter();
    let masked = filter.masked_ranges_for_file(file);
    let mut visitor = LoopAnalysisVisitor::new(path.to_string(), filter, masked);
    visitor.visit_file(file);

    let total_loops = visitor.all_findings.len();
    let bounded_loops = visitor
        .all_findings
        .iter()
        .filter(|f| f.classification.is_bounded())
        .count();
    let unbounded_loops = total_loops.saturating_sub(bounded_loops);

    let (mean_lbrir, max_lbrir) = if visitor.fn_metrics.is_empty() {
        (0.0, 0.0)
    } else {
        let sum: f64 = visitor.fn_metrics.iter().map(|(_, score)| *score).sum();
        let max: f64 = visitor
            .fn_metrics
            .iter()
            .map(|(_, score)| *score)
            .fold(0.0, f64::max);
        (sum / visitor.fn_metrics.len() as f64, max)
    };

    FileLoopMetrics {
        path: path.to_string(),
        total_loops,
        bounded_loops,
        unbounded_loops,
        mean_lbrir,
        max_lbrir,
        findings: visitor.all_findings,
    }
}

/// Analyze cached workspace files without redundant disk reads or `syn::parse_file` calls.
pub fn analyze_cache_with_config(
    cache: &crate::source::WorkspaceSourceCache,
    paths: Option<&[String]>,
    config: &AssuranceConfig,
    test_context: &crate::cfg::TestContextIndex,
) -> LoopBoundednessMetrics {
    let filter = config.production_filter();
    let mut per_file = Vec::new();
    let mut all_findings = Vec::new();

    let selected: Vec<&crate::source::CachedFile> = match paths {
        Some(list) => list.iter().filter_map(|p| cache.get(p)).collect(),
        None => cache.files().iter().collect(),
    };
    for cached in selected {
        if !cached.is_production_for(&filter) || test_context.is_test(&cached.relative_path) {
            continue;
        }
        let Some(ast) = cached.parsed() else {
            continue;
        };
        let file_metrics = analyze_ast_with_config(&cached.relative_path, &ast, config);
        if file_metrics.total_loops > 0 {
            all_findings.extend(file_metrics.findings.clone());
            per_file.push(file_metrics);
        }
    }

    aggregate_loop_metrics(per_file, all_findings)
}

/// Analyze a list of source files relative to `source_root` and aggregate results
/// using workspace configuration or defaults.
pub fn analyze_paths(paths: &[String], source_root: &Path) -> LoopBoundednessMetrics {
    let config = AssuranceConfig::default();
    analyze_paths_with_config(paths, source_root, &config)
}

/// Analyze a list of source files relative to `source_root` and aggregate results
/// using explicit configuration.
pub fn analyze_paths_with_config(
    paths: &[String],
    source_root: &Path,
    config: &AssuranceConfig,
) -> LoopBoundednessMetrics {
    let mut per_file = Vec::new();
    let mut all_findings = Vec::new();

    let filter = config.production_filter();
    let test_context =
        crate::cfg::TestContextIndex::for_paths_with_filter(paths, source_root, &filter);
    for rel_path in paths {
        if !filter.is_production_path_in_root(source_root, rel_path)
            || test_context.is_test(rel_path)
        {
            continue;
        }
        let full_path = if Path::new(rel_path).is_absolute() {
            Path::new(rel_path).to_path_buf()
        } else {
            source_root.join(rel_path)
        };

        if let Ok(content) = std::fs::read_to_string(&full_path) {
            if let Ok(file_metrics) = analyze_source_with_config(rel_path, &content, config) {
                if file_metrics.total_loops > 0 {
                    all_findings.extend(file_metrics.findings.clone());
                    per_file.push(file_metrics);
                }
            }
        }
    }

    aggregate_loop_metrics(per_file, all_findings)
}

fn aggregate_loop_metrics(
    mut per_file: Vec<FileLoopMetrics>,
    all_findings: Vec<LoopFinding>,
) -> LoopBoundednessMetrics {
    per_file.sort_by(|a, b| {
        b.max_lbrir
            .partial_cmp(&a.max_lbrir)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });

    let total_loops: usize = per_file.iter().map(|f| f.total_loops).sum();
    let bounded_loops: usize = per_file.iter().map(|f| f.bounded_loops).sum();
    let unbounded_loops = total_loops.saturating_sub(bounded_loops);

    let (mean_lbrir, max_lbrir) = if per_file.is_empty() {
        (0.0, 0.0)
    } else {
        let sum: f64 = per_file.iter().map(|f| f.mean_lbrir).sum();
        let max: f64 = per_file.iter().map(|f| f.max_lbrir).fold(0.0, f64::max);
        (sum / per_file.len() as f64, max)
    };

    // Hotspots: top findings sorted by weight descending
    let mut hotspots: Vec<LoopFinding> = all_findings
        .into_iter()
        .filter(|f| !f.classification.is_bounded())
        .collect();
    hotspots.sort_by(|a, b| {
        b.weight
            .partial_cmp(&a.weight)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.path.cmp(&b.path))
    });
    hotspots.truncate(15);

    LoopBoundednessMetrics {
        total_loops,
        bounded_loops,
        unbounded_loops,
        mean_lbrir,
        max_lbrir,
        per_file,
        hotspots,
    }
}
