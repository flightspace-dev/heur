//! Macro Opacity & Expansion Multiplier (MOEM) metric.
//!
//! Evaluates macro invocations across analyzed functions (`ItemFn`, `ImplItemFn`, `TraitItemFn`)
//! for expansion complexity, hidden control flow (returns, `?`, breaks, continues),
//! and preprocessor opacity (NASA/JPL Power of 10 Rule 8).
//!
//! Formula:
//! MOEM(f) = sum(MacroFinding::opacity_weight in f) / (1.0 + |Macros(f)|)
//!
//! Hidden exits come from the `macro_rules!` definition an invocation resolves to (textual
//! scope, `#[macro_use]`, `#[macro_export]`, `use` re-exports, package-name paths; see
//! `macro_resolution`) or from the configurable exiting-macro catalogue. A transcriber's
//! exits include those of the macros it invokes, followed recursively with a cycle guard.
//! Exits typed in the invocation's own arguments are visible and count separately as
//! `argument_exits`; an invocation written inside another's arguments is recorded as an
//! invocation in its own right.

mod classify;
mod tokens;
mod transcriber;
mod walk;

pub(crate) use transcriber::scan_transcribers;

use crate::metrics::assurance::macro_resolution::SourceSet;
use crate::metrics::assurance::AssuranceConfig;
use serde::{Deserialize, Serialize};
use std::path::Path;
use walk::analyze_source_set;

/// The category of an invoked macro.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacroCategory {
    /// Standard library macros with transparent, well-specified semantics.
    StandardLibrary,
    /// Custom, procedural, or arbitrary third-party macros. Reports written before HE1038
    /// carried a separate `domain_declarative` category, now folded into this one.
    #[serde(alias = "domain_declarative")]
    ProceduralOrCustom,
}

impl std::fmt::Display for MacroCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StandardLibrary => write!(f, "standard_library"),
            Self::ProceduralOrCustom => write!(f, "procedural_or_custom"),
        }
    }
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// A single macro invocation finding within an analyzed function.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MacroFinding {
    pub path: String,
    pub line: usize,
    pub fn_name: String,
    pub macro_name: String,
    pub category: MacroCategory,
    pub token_count: usize,
    pub hidden_exits: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub argument_exits: usize,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ambiguous: bool,
    pub opacity_weight: f64,
    pub detail: String,
}

/// Metrics for an individual function analyzed for macro opacity and expansion.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FnMacroMetrics {
    pub path: String,
    pub name: String,
    pub line: usize,
    pub total_macros: usize,
    pub standard_macros: usize,
    pub custom_macros: usize,
    pub hidden_exit_macros: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hidden_exits: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub argument_exits: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ambiguous_macros: usize,
    pub moem: f64,
}

/// Per-file Macro Opacity & Expansion Multiplier metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FileMacroMetrics {
    pub path: String,
    pub total_functions: usize,
    pub total_macros: usize,
    pub standard_macros: usize,
    pub custom_macros: usize,
    pub hidden_exit_macros: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hidden_exits: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub argument_exits: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ambiguous_macros: usize,
    pub mean_moem: f64,
    pub max_moem: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<FnMacroMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<MacroFinding>,
}

/// Workspace-wide Macro Opacity & Expansion Multiplier (MOEM) metrics envelope.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct MacroOpacityMetrics {
    pub total_functions: usize,
    pub total_macros: usize,
    pub standard_macros: usize,
    pub custom_macros: usize,
    pub hidden_exit_macros: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hidden_exits: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub argument_exits: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ambiguous_macros: usize,
    pub mean_moem: f64,
    pub max_moem: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_file: Vec<FileMacroMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspots: Vec<FnMacroMetrics>,
}

impl MacroOpacityMetrics {
    pub fn is_empty(&self) -> bool {
        self.total_functions == 0 && self.per_file.is_empty()
    }
}

/// Analyze Rust source code text and return file-level macro opacity metrics using default configuration.
pub fn analyze_source(path: &str, content: &str) -> Result<FileMacroMetrics, syn::Error> {
    let default_config = AssuranceConfig::default();
    analyze_source_with_config(path, content, &default_config)
}

/// Analyze Rust source code text and return file-level macro opacity metrics using explicit configuration.
///
/// The file is analysed as its own crate root; `mod x;` declarations in it resolve to nothing.
pub fn analyze_source_with_config(
    path: &str,
    content: &str,
    config: &AssuranceConfig,
) -> Result<FileMacroMetrics, syn::Error> {
    let file = crate::source::parse_source_snippet(content)?;
    let set = SourceSet::new(vec![(path.to_string(), file)]);
    let mut per_file = analyze_source_set(&set, None, config);
    Ok(per_file.swap_remove(0))
}

/// Analyze a list of source files relative to `source_root` and aggregate results using default or workspace configuration.
pub fn analyze_paths(paths: &[String], source_root: &Path) -> MacroOpacityMetrics {
    let config = AssuranceConfig::default();
    analyze_paths_with_config(paths, source_root, &config)
}

/// Analyze cached workspace files without redundant disk reads or `syn::parse_file` calls.
pub fn analyze_cache_with_config(
    cache: &crate::source::WorkspaceSourceCache,
    paths: Option<&[String]>,
    config: &AssuranceConfig,
    test_context: &crate::cfg::TestContextIndex,
) -> MacroOpacityMetrics {
    let filter = config.production_filter();
    let selected: Vec<&crate::source::CachedFile> = match paths {
        Some(list) => list.iter().filter_map(|p| cache.get(p)).collect(),
        None => cache.files().iter().collect(),
    };
    let parsed: Vec<(String, std::sync::Arc<syn::File>)> = selected
        .into_iter()
        .filter(|c| c.is_production_for(&filter) && !test_context.is_test(&c.relative_path))
        .filter_map(|c| Some((c.relative_path.clone(), c.parsed()?)))
        .collect();
    let set = SourceSet::from_arcs(parsed);
    let per_file: Vec<FileMacroMetrics> =
        analyze_source_set(&set, Some(cache.workspace_root()), config)
            .into_iter()
            .filter(|f| f.total_functions > 0)
            .collect();
    aggregate_macro_metrics(per_file)
}

/// Analyze a list of source files relative to `source_root` and aggregate results using explicit configuration.
pub fn analyze_paths_with_config(
    paths: &[String],
    source_root: &Path,
    config: &AssuranceConfig,
) -> MacroOpacityMetrics {
    analyze_paths_inner(paths, source_root, config, true)
}

#[cfg(test)]
fn analyze_paths_unfiltered(
    paths: &[String],
    source_root: &Path,
    config: &AssuranceConfig,
) -> MacroOpacityMetrics {
    analyze_paths_inner(paths, source_root, config, false)
}

fn aggregate_macro_metrics(mut per_file: Vec<FileMacroMetrics>) -> MacroOpacityMetrics {
    let all_functions: Vec<FnMacroMetrics> = per_file
        .iter()
        .flat_map(|f| f.functions.iter().cloned())
        .collect();

    per_file.sort_by(|a, b| {
        b.max_moem
            .partial_cmp(&a.max_moem)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.mean_moem
                    .partial_cmp(&a.mean_moem)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| b.custom_macros.cmp(&a.custom_macros))
            .then_with(|| a.path.cmp(&b.path))
    });

    let total_functions: usize = per_file.iter().map(|f| f.total_functions).sum();
    let (mean_moem, max_moem) = if total_functions == 0 {
        (0.0, 0.0)
    } else {
        let sum: f64 = all_functions.iter().map(|f| f.moem).sum();
        let max: f64 = all_functions.iter().map(|f| f.moem).fold(0.0, f64::max);
        (sum / total_functions as f64, max)
    };

    let mut hotspots: Vec<FnMacroMetrics> = all_functions
        .into_iter()
        .filter(|f| f.moem > 0.0 || f.custom_macros > 0)
        .collect();
    hotspots.sort_by(|a, b| {
        b.moem
            .partial_cmp(&a.moem)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.hidden_exit_macros.cmp(&a.hidden_exit_macros))
            .then_with(|| b.custom_macros.cmp(&a.custom_macros))
            .then_with(|| a.name.cmp(&b.name))
    });
    hotspots.truncate(10);

    MacroOpacityMetrics {
        total_functions,
        total_macros: per_file.iter().map(|f| f.total_macros).sum(),
        standard_macros: per_file.iter().map(|f| f.standard_macros).sum(),
        custom_macros: per_file.iter().map(|f| f.custom_macros).sum(),
        hidden_exit_macros: per_file.iter().map(|f| f.hidden_exit_macros).sum(),
        hidden_exits: per_file.iter().map(|f| f.hidden_exits).sum(),
        argument_exits: per_file.iter().map(|f| f.argument_exits).sum(),
        ambiguous_macros: per_file.iter().map(|f| f.ambiguous_macros).sum(),
        mean_moem,
        max_moem,
        per_file,
        hotspots,
    }
}

fn analyze_paths_inner(
    paths: &[String],
    source_root: &Path,
    config: &AssuranceConfig,
    filter_non_prod_paths: bool,
) -> MacroOpacityMetrics {
    let mut parsed = Vec::new();
    let filter = config.production_filter();
    let test_context =
        crate::cfg::TestContextIndex::for_paths_with_filter(paths, source_root, &filter);
    for rel_path in paths {
        if (filter_non_prod_paths && !filter.is_production_path_in_root(source_root, rel_path))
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
            if let Ok(file) = crate::source::parse_source_snippet(&content) {
                parsed.push((rel_path.clone(), file));
            }
        }
    }
    let set = SourceSet::new(parsed);
    let per_file: Vec<FileMacroMetrics> = analyze_source_set(&set, Some(source_root), config)
        .into_iter()
        .filter(|f| f.total_functions > 0)
        .collect();
    aggregate_macro_metrics(per_file)
}

#[cfg(test)]
mod tests;
