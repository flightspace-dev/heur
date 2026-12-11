//! Invariant & Defensive Contract Density (IDCD) metric.
//!
//! Evaluates defensive programming patterns across analyzed functions (`ItemFn`, `ImplItemFn`, `TraitItemFn`)
//! for the presence of state mutations, precondition contract guards, assertion sites, and typed invariants
//! (NASA/JPL Power of 10 Rule 5).
//!
//! Formula:
//! IDCD(f) = (C_guards + A_sites + 0.5 * P_typed) / (1 + M_state)

mod visitor;

use crate::metrics::assurance::AssuranceConfig;
use serde::{Deserialize, Serialize};
use std::path::Path;
use syn::visit::Visit;
use visitor::ContractDensityVisitor;

/// The classification of a contract site or defensive programming event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractSiteKind {
    /// State mutation: direct assignment `=`, compound assignment (`+=`, `-=`, etc.), or mutating method call.
    StateMutation,
    /// Precondition contract guard: if condition terminating early via `return Err(...)`, `return None`, `panic!(...)`, or `bail!(...)`.
    ContractGuard,
    /// Assertion site: macro invocations matching `assert!`, `debug_assert!`, `assert_eq!`, `debug_assert_eq!`, `assert_ne!`, `ensure!`, etc.
    AssertionSite,
    /// Typed invariant parameter: parameter type matching `NonZero*` or validated newtypes.
    TypedInvariant,
}

impl std::fmt::Display for ContractSiteKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StateMutation => write!(f, "state_mutation"),
            Self::ContractGuard => write!(f, "contract_guard"),
            Self::AssertionSite => write!(f, "assertion_site"),
            Self::TypedInvariant => write!(f, "typed_invariant"),
        }
    }
}

/// A single observed contract site or defensive event in a function.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContractSiteFinding {
    pub path: String,
    pub line: usize,
    pub fn_name: String,
    pub kind: ContractSiteKind,
    pub detail: String,
}

/// Metrics for an individual function analyzed for defensive contracts and mutations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FnContractMetrics {
    pub path: String,
    pub name: String,
    pub line: usize,
    pub mutations: usize,
    pub guards: usize,
    pub assertions: usize,
    pub typed_invariants: usize,
    pub idcd: f64,
}

/// Per-file Invariant & Defensive Contract Density metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FileContractMetrics {
    pub path: String,
    pub total_functions: usize,
    pub total_mutations: usize,
    pub total_guards: usize,
    pub total_assertions: usize,
    pub total_typed_invariants: usize,
    pub mean_idcd: f64,
    pub min_idcd: f64,
    pub max_idcd: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<FnContractMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<ContractSiteFinding>,
}

/// Workspace-wide Invariant & Defensive Contract Density (IDCD) metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ContractDensityMetrics {
    pub total_functions: usize,
    pub total_mutations: usize,
    pub total_guards: usize,
    pub total_assertions: usize,
    pub total_typed_invariants: usize,
    pub mean_idcd: f64,
    pub min_idcd: f64,
    pub max_idcd: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_file: Vec<FileContractMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspots: Vec<FnContractMetrics>,
}

impl ContractDensityMetrics {
    pub fn is_empty(&self) -> bool {
        self.total_functions == 0 && self.per_file.is_empty()
    }
}

/// Compute file-level contract density metrics from source code.
pub use analyze_source as compute_file_contract_density;

/// Compute file-level contract density metrics from source code using the provided configuration.
pub use analyze_source_with_config as compute_file_contract_density_with_config;

/// Analyze Rust source code text and return file-level contract density metrics using default configuration.
pub fn analyze_source(path: &str, content: &str) -> Result<FileContractMetrics, syn::Error> {
    let default_config = AssuranceConfig::default();
    analyze_source_with_config(path, content, &default_config)
}

fn summarize_idcd(functions: &[FnContractMetrics]) -> (f64, f64, f64) {
    if functions.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    let sum: f64 = functions.iter().map(|f| f.idcd).sum();
    let min: f64 = functions
        .iter()
        .map(|f| f.idcd)
        .fold(f64::INFINITY, f64::min);
    let max: f64 = functions.iter().map(|f| f.idcd).fold(0.0, f64::max);
    let min = if min.is_infinite() { 0.0 } else { min };
    (sum / functions.len() as f64, min, max)
}

/// Analyze Rust source code text and return file-level contract density metrics using explicit configuration.
pub fn analyze_source_with_config(
    path: &str,
    content: &str,
    config: &AssuranceConfig,
) -> Result<FileContractMetrics, syn::Error> {
    let file = crate::source::parse_source_snippet(content)?;
    Ok(analyze_ast_with_config(path, &file, config))
}

/// Analyze an already-parsed [`syn::File`] AST without re-parsing.
pub fn analyze_ast_with_config(
    path: &str,
    file: &syn::File,
    config: &AssuranceConfig,
) -> FileContractMetrics {
    let filter = config.production_filter();
    let masked = filter.masked_ranges_for_file(file);
    let mut visitor = ContractDensityVisitor::new(path.to_string(), config, filter, masked);
    visitor.visit_file(file);

    let total_functions = visitor.fn_metrics.len();
    let count_kind = |kind| {
        visitor
            .all_findings
            .iter()
            .filter(|f| f.kind == kind)
            .count()
    };
    let (mean_idcd, min_idcd, max_idcd) = summarize_idcd(&visitor.fn_metrics);

    FileContractMetrics {
        path: path.to_string(),
        total_functions,
        total_mutations: count_kind(ContractSiteKind::StateMutation),
        total_guards: count_kind(ContractSiteKind::ContractGuard),
        total_assertions: count_kind(ContractSiteKind::AssertionSite),
        total_typed_invariants: count_kind(ContractSiteKind::TypedInvariant),
        mean_idcd,
        min_idcd,
        max_idcd,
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
) -> ContractDensityMetrics {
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

    aggregate_contract_metrics(per_file, all_functions)
}

/// Analyze a list of source files relative to `source_root` and aggregate results using default or workspace configuration.
pub fn analyze_paths(paths: &[String], source_root: &Path) -> ContractDensityMetrics {
    let config = AssuranceConfig::default();
    analyze_paths_with_config(paths, source_root, &config)
}

fn rank_contract_hotspots(all_functions: Vec<FnContractMetrics>) -> Vec<FnContractMetrics> {
    let mut hotspots: Vec<FnContractMetrics> = all_functions
        .into_iter()
        .filter(|f| f.mutations > 0)
        .collect();
    hotspots.sort_by(|a, b| {
        let deficiency_a = (a.mutations as f64) / (1.0 + a.idcd);
        let deficiency_b = (b.mutations as f64) / (1.0 + b.idcd);
        deficiency_b
            .partial_cmp(&deficiency_a)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.mutations.cmp(&a.mutations))
            .then_with(|| {
                a.idcd
                    .partial_cmp(&b.idcd)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.name.cmp(&b.name))
    });
    hotspots.truncate(10);
    hotspots
}

/// Analyze a list of source files relative to `source_root` and aggregate results using explicit configuration.
pub fn analyze_paths_with_config(
    paths: &[String],
    source_root: &Path,
    config: &AssuranceConfig,
) -> ContractDensityMetrics {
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

    aggregate_contract_metrics(per_file, all_functions)
}

fn aggregate_contract_metrics(
    mut per_file: Vec<FileContractMetrics>,
    all_functions: Vec<FnContractMetrics>,
) -> ContractDensityMetrics {
    per_file.sort_by(|a, b| {
        a.mean_idcd
            .partial_cmp(&b.mean_idcd)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.total_mutations.cmp(&a.total_mutations))
            .then_with(|| a.path.cmp(&b.path))
    });

    let (mean_idcd, min_idcd, max_idcd) = summarize_idcd(&all_functions);
    ContractDensityMetrics {
        total_functions: per_file.iter().map(|f| f.total_functions).sum(),
        total_mutations: per_file.iter().map(|f| f.total_mutations).sum(),
        total_guards: per_file.iter().map(|f| f.total_guards).sum(),
        total_assertions: per_file.iter().map(|f| f.total_assertions).sum(),
        total_typed_invariants: per_file.iter().map(|f| f.total_typed_invariants).sum(),
        mean_idcd,
        min_idcd,
        max_idcd,
        per_file,
        hotspots: rank_contract_hotspots(all_functions),
    }
}

#[cfg(test)]
mod tests;
