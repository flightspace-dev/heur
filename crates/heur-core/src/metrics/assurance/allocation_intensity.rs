//! Allocation Intensity on Hot Paths (AIHER) metric.
//!
//! Evaluates heap allocation frequency and loop escape intensity across analyzed functions
//! (`ItemFn`, `ImplItemFn`, `TraitItemFn`) to detect latency-hazardous dynamic memory allocations
//! on execution hot paths (NASA/JPL Power of 10 Rule 3: "Do not allocate memory dynamically after initialization").
//!
//! Formula:
//! Weight(a) = 4^(loop_depth) * BaseCost(a)
//! AIHER(f) = sum_{a in AllocSites(f)} Weight(a)

mod visitor;

use crate::metrics::assurance::AssuranceConfig;
use serde::{Deserialize, Serialize};
use std::path::Path;
use syn::visit::Visit;
use visitor::AllocIntensityVisitor;

/// The classification of an allocation event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllocKind {
    /// Macro invocation: `format!`, `vec!` (base cost 1.5)
    Macro,
    /// Heap constructor: `Vec::new`, `String::from`, `Box::new`, etc. (base cost 1.0)
    Constructor,
    /// Allocation method or clone: `.to_string()`, `.to_owned()`, `.to_vec()`, `.clone()` (base cost 1.0)
    Method,
}

impl std::fmt::Display for AllocKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Macro => write!(f, "macro"),
            Self::Constructor => write!(f, "constructor"),
            Self::Method => write!(f, "method"),
        }
    }
}

/// A single observed allocation site in a function.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AllocSiteFinding {
    pub path: String,
    pub line: usize,
    pub fn_name: String,
    pub kind: AllocKind,
    pub detail: String,
    pub loop_depth: usize,
    pub base_cost: f64,
    pub weight: f64,
}

/// Metrics for an individual function analyzed for allocation intensity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FnAllocMetrics {
    pub path: String,
    pub name: String,
    pub line: usize,
    pub total_allocs: usize,
    pub depth_0_allocs: usize,
    pub depth_1_allocs: usize,
    pub depth_2_plus_allocs: usize,
    pub max_loop_depth: usize,
    pub aiher: f64,
}

/// Per-file allocation intensity metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FileAllocMetrics {
    pub path: String,
    pub total_functions: usize,
    pub total_allocs: usize,
    pub depth_0_allocs: usize,
    pub depth_1_allocs: usize,
    pub depth_2_plus_allocs: usize,
    pub mean_aiher: f64,
    pub max_aiher: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<FnAllocMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<AllocSiteFinding>,
}

/// Workspace-wide Allocation Intensity on Hot Paths (AIHER) metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AllocationIntensityMetrics {
    pub total_functions: usize,
    pub total_allocs: usize,
    pub depth_0_allocs: usize,
    pub depth_1_allocs: usize,
    pub depth_2_plus_allocs: usize,
    pub mean_aiher: f64,
    pub max_aiher: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_file: Vec<FileAllocMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspots: Vec<FnAllocMetrics>,
}

impl AllocationIntensityMetrics {
    pub fn is_empty(&self) -> bool {
        self.total_functions == 0 && self.per_file.is_empty()
    }
}

/// Analyze Rust source code text and return file-level allocation intensity metrics using default configuration.
pub fn analyze_source(path: &str, content: &str) -> Result<FileAllocMetrics, syn::Error> {
    let default_config = AssuranceConfig::default();
    analyze_source_with_config(path, content, &default_config)
}

/// Analyze Rust source code text and return file-level allocation intensity metrics using explicit configuration.
pub fn analyze_source_with_config(
    path: &str,
    content: &str,
    config: &AssuranceConfig,
) -> Result<FileAllocMetrics, syn::Error> {
    let file = crate::source::parse_source_snippet(content)?;
    Ok(analyze_ast_with_config(path, &file, config))
}

/// Analyze an already-parsed [`syn::File`] AST without re-parsing.
pub fn analyze_ast_with_config(
    path: &str,
    file: &syn::File,
    config: &AssuranceConfig,
) -> FileAllocMetrics {
    let filter = config.production_filter();
    let masked = filter.masked_ranges_for_file(file);
    let mut visitor = AllocIntensityVisitor::new(path.to_string(), config, filter, masked);
    visitor.visit_file(file);

    let total_functions = visitor.fn_metrics.len();
    let total_allocs = visitor.all_findings.len();
    let depth_0_allocs = visitor
        .all_findings
        .iter()
        .filter(|f| f.loop_depth == 0)
        .count();
    let depth_1_allocs = visitor
        .all_findings
        .iter()
        .filter(|f| f.loop_depth == 1)
        .count();
    let depth_2_plus_allocs = visitor
        .all_findings
        .iter()
        .filter(|f| f.loop_depth >= 2)
        .count();

    let (mean_aiher, max_aiher) = if total_functions == 0 {
        (0.0, 0.0)
    } else {
        let sum: f64 = visitor.fn_metrics.iter().map(|f| f.aiher).sum();
        let max: f64 = visitor
            .fn_metrics
            .iter()
            .map(|f| f.aiher)
            .fold(0.0, f64::max);
        (sum / total_functions as f64, max)
    };

    FileAllocMetrics {
        path: path.to_string(),
        total_functions,
        total_allocs,
        depth_0_allocs,
        depth_1_allocs,
        depth_2_plus_allocs,
        mean_aiher,
        max_aiher,
        functions: visitor.fn_metrics,
        findings: visitor.all_findings,
    }
}

/// Analyze cached workspace files without redundant disk reads or `syn::parse_file` calls.
pub fn analyze_cache_with_config(
    cache: &crate::source::WorkspaceSourceCache,
    paths: Option<&[String]>,
    config: &AssuranceConfig,
    test_context: &crate::cfg::TestContextIndex,
) -> AllocationIntensityMetrics {
    let filter = config.production_filter();
    let mut per_file = Vec::new();
    let mut all_functions = Vec::new();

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
        if file_metrics.total_functions > 0 {
            all_functions.extend(file_metrics.functions.clone());
            per_file.push(file_metrics);
        }
    }

    aggregate_alloc_metrics(per_file, all_functions)
}

/// Analyze a list of source files relative to `source_root` and aggregate results using default or workspace configuration.
pub fn analyze_paths(paths: &[String], source_root: &Path) -> AllocationIntensityMetrics {
    let config = AssuranceConfig::default();
    analyze_paths_with_config(paths, source_root, &config)
}

/// Analyze a list of source files relative to `source_root` and aggregate results using explicit configuration.
pub fn analyze_paths_with_config(
    paths: &[String],
    source_root: &Path,
    config: &AssuranceConfig,
) -> AllocationIntensityMetrics {
    let mut per_file = Vec::new();
    let mut all_functions = Vec::new();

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
                if file_metrics.total_functions > 0 {
                    all_functions.extend(file_metrics.functions.clone());
                    per_file.push(file_metrics);
                }
            }
        }
    }

    aggregate_alloc_metrics(per_file, all_functions)
}

fn aggregate_alloc_metrics(
    mut per_file: Vec<FileAllocMetrics>,
    all_functions: Vec<FnAllocMetrics>,
) -> AllocationIntensityMetrics {
    per_file.sort_by(|a, b| {
        b.max_aiher
            .partial_cmp(&a.max_aiher)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.mean_aiher
                    .partial_cmp(&a.mean_aiher)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.path.cmp(&b.path))
    });

    let total_functions: usize = per_file.iter().map(|f| f.total_functions).sum();
    let total_allocs: usize = per_file.iter().map(|f| f.total_allocs).sum();
    let depth_0_allocs: usize = per_file.iter().map(|f| f.depth_0_allocs).sum();
    let depth_1_allocs: usize = per_file.iter().map(|f| f.depth_1_allocs).sum();
    let depth_2_plus_allocs: usize = per_file.iter().map(|f| f.depth_2_plus_allocs).sum();

    let (mean_aiher, max_aiher) = if total_functions == 0 {
        (0.0, 0.0)
    } else {
        let sum: f64 = all_functions.iter().map(|f| f.aiher).sum();
        let max: f64 = all_functions.iter().map(|f| f.aiher).fold(0.0, f64::max);
        (sum / total_functions as f64, max)
    };

    // Hotspots: top 10 allocation hotspot functions ranked by AIHER descending
    let mut hotspots: Vec<FnAllocMetrics> = all_functions
        .into_iter()
        .filter(|f| f.total_allocs > 0 || f.aiher > 0.0)
        .collect();
    hotspots.sort_by(|a, b| {
        b.aiher
            .partial_cmp(&a.aiher)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.max_loop_depth.cmp(&a.max_loop_depth))
            .then_with(|| b.total_allocs.cmp(&a.total_allocs))
            .then_with(|| a.name.cmp(&b.name))
    });
    hotspots.truncate(10);

    AllocationIntensityMetrics {
        total_functions,
        total_allocs,
        depth_0_allocs,
        depth_1_allocs,
        depth_2_plus_allocs,
        mean_aiher,
        max_aiher,
        per_file,
        hotspots,
    }
}

#[cfg(test)]
mod tests;
