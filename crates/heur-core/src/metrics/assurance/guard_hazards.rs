//! Guard Hazards & Lock Lifetimes metric (P10 Rule 6).
//!
//! Ingests Clippy diagnostics for lock and guard hazards across `.await` points
//! and excessive guard lifetimes:
//! - `clippy::await_holding_lock` (severity: warn)
//! - `clippy::await_holding_refcell_ref` (severity: warn)
//! - `clippy::significant_drop_tightening` (severity: advisory)
//! - `clippy::significant_drop_in_scrutinee` (severity: advisory)
//!
//! Syntactic AST analysis cannot determine type information required for lock
//! guards, so this metric ingests clippy compiler-message JSON diagnostics.
//! Suppressed sites under `#[allow(...)]` or `#![allow(...)]` are extracted
//! from AST analysis so that suppressed hazards remain durable and audited.

mod clippy_parse;
mod suppressions;

pub use clippy_parse::{find_enclosing_fn, missing_guard_hazard_lints, parse_clippy_diagnostics};
pub use suppressions::{scan_suppressions_in_source, scan_suppressions_in_source_with_filter};

use crate::clippy::Count;
use crate::metrics::assurance::AssuranceConfig;
use clippy_parse::{parse_clippy_diagnostics_detailed, ParsedGuardHazard};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use suppressions::collect_suppressions;

pub const LINT_AWAIT_HOLDING_LOCK: &str = "clippy::await_holding_lock";
pub const LINT_AWAIT_HOLDING_REFCELL_REF: &str = "clippy::await_holding_refcell_ref";
pub const LINT_SIGNIFICANT_DROP_TIGHTENING: &str = "clippy::significant_drop_tightening";
pub const LINT_SIGNIFICANT_DROP_IN_SCRUTINEE: &str = "clippy::significant_drop_in_scrutinee";

pub const GUARD_HAZARD_LINTS: [&str; 4] = [
    LINT_AWAIT_HOLDING_LOCK,
    LINT_AWAIT_HOLDING_REFCELL_REF,
    LINT_SIGNIFICANT_DROP_TIGHTENING,
    LINT_SIGNIFICANT_DROP_IN_SCRUTINEE,
];

/// Severity rating for guard hazard findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardHazardSeverity {
    Warn,
    Advisory,
}

impl std::fmt::Display for GuardHazardSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Warn => write!(f, "warn"),
            Self::Advisory => write!(f, "advisory"),
        }
    }
}

/// The AST scope in which an allow attribute suppresses a guard hazard lint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionScope {
    Fn,
    Mod,
    Impl,
    File,
}

impl std::fmt::Display for SuppressionScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fn => write!(f, "fn"),
            Self::Mod => write!(f, "mod"),
            Self::Impl => write!(f, "impl"),
            Self::File => write!(f, "file"),
        }
    }
}

/// An active guard hazard finding emitted by clippy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GuardHazardFinding {
    pub path: String,
    pub line: usize,
    pub fn_name: String,
    pub lint: String,
    pub severity: GuardHazardSeverity,
}

/// A suppression site in source code under `#[allow(...)]` or `#![allow(...)]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GuardHazardSuppression {
    pub path: String,
    pub line: usize,
    pub lint: String,
    pub scope: SuppressionScope,
}

/// Per-lint breakdown of counts.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PerLintCounts {
    pub await_holding_lock: Count,
    pub await_holding_refcell_ref: Count,
    pub significant_drop_tightening: Count,
    pub significant_drop_in_scrutinee: Count,
}

impl PerLintCounts {
    pub fn increment(&mut self, lint: &str) {
        let name = lint.strip_prefix("clippy::").unwrap_or(lint);
        match name {
            "await_holding_lock" => self.await_holding_lock.increment(),
            "await_holding_refcell_ref" => self.await_holding_refcell_ref.increment(),
            "significant_drop_tightening" => self.significant_drop_tightening.increment(),
            "significant_drop_in_scrutinee" => self.significant_drop_in_scrutinee.increment(),
            _ => {}
        }
    }
}

/// Metric envelope for guard hazards and lock lifetime assurance.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GuardHazardsMetrics {
    /// Warning-severity sites only; advisory coverage is independent.
    pub total_active: Count,
    // Keep unknown coverage explicit in JSON; old artifacts default to unknown.
    #[serde(default = "unverified_count")]
    pub total_advisory: Count,
    pub total_suppressed: usize,
    pub active_counts: PerLintCounts,
    pub suppressed_counts: PerLintCounts,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<GuardHazardFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressions: Vec<GuardHazardSuppression>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_lints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn unverified_count() -> Count {
    Count::UNVERIFIED
}

impl GuardHazardsMetrics {
    pub fn verify(&mut self, enabled: Option<&[String]>) {
        self.active_counts = PerLintCounts::default();
        for finding in &self.findings {
            self.active_counts.increment(&finding.lint);
        }
        self.total_active = Count::Measured(
            self.findings
                .iter()
                .filter(|f| f.severity == GuardHazardSeverity::Warn)
                .count(),
        );
        self.total_advisory = Count::Measured(
            self.findings
                .iter()
                .filter(|f| f.severity == GuardHazardSeverity::Advisory)
                .count(),
        );
        self.missing_lints = GUARD_HAZARD_LINTS
            .iter()
            .filter(|lint| !enabled.is_some_and(|lints| lints.iter().any(|s| s == **lint)))
            .map(|s| (*s).to_owned())
            .collect();
        self.warnings.clear();
        self.active_counts
            .await_holding_lock
            .verify("clippy::await_holding_lock", enabled);
        self.active_counts
            .await_holding_refcell_ref
            .verify("clippy::await_holding_refcell_ref", enabled);
        self.active_counts
            .significant_drop_tightening
            .verify("clippy::significant_drop_tightening", enabled);
        self.active_counts
            .significant_drop_in_scrutinee
            .verify("clippy::significant_drop_in_scrutinee", enabled);
        if self
            .missing_lints
            .iter()
            .any(|lint| GUARD_HAZARD_LINTS[..2].contains(&lint.as_str()))
        {
            self.total_active = Count::UNVERIFIED;
        }
        if self
            .missing_lints
            .iter()
            .any(|lint| GUARD_HAZARD_LINTS[2..].contains(&lint.as_str()))
        {
            self.total_advisory = Count::UNVERIFIED;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.total_active == 0
            && self.total_advisory == 0
            && self.total_suppressed == 0
            && self.missing_lints.is_empty()
    }
}

/// Match lint name to canonical name and severity.
pub fn match_target_lint(lint_name: &str) -> Option<(&'static str, GuardHazardSeverity)> {
    let name = lint_name.strip_prefix("clippy::").unwrap_or(lint_name);
    match name {
        "await_holding_lock" => Some((LINT_AWAIT_HOLDING_LOCK, GuardHazardSeverity::Warn)),
        "await_holding_refcell_ref" => {
            Some((LINT_AWAIT_HOLDING_REFCELL_REF, GuardHazardSeverity::Warn))
        }
        "significant_drop_tightening" => Some((
            LINT_SIGNIFICANT_DROP_TIGHTENING,
            GuardHazardSeverity::Advisory,
        )),
        "significant_drop_in_scrutinee" => Some((
            LINT_SIGNIFICANT_DROP_IN_SCRUTINEE,
            GuardHazardSeverity::Advisory,
        )),
        _ => None,
    }
}

fn entry_is_masked(
    entry: &ParsedGuardHazard,
    source_root: &Path,
    filter: &crate::cfg::ProductionFilter,
    mask_cache: &mut HashMap<String, Option<(String, crate::cfg::SourceMask)>>,
) -> bool {
    let f = &entry.finding;
    let cached = mask_cache.entry(f.path.clone()).or_insert_with(|| {
        let full_path = if Path::new(&f.path).is_absolute() {
            PathBuf::from(&f.path)
        } else {
            source_root.join(&f.path)
        };
        std::fs::read_to_string(&full_path).ok().map(|src| {
            let mask = filter.mask_source(&src);
            (src, mask)
        })
    });
    let Some((src, mask)) = cached.as_ref() else {
        return false;
    };
    if let Some(col) = entry.column {
        mask.is_location_masked_in_source(src, f.line, col)
    } else if let Some(byte_start) = entry.byte_start {
        mask.is_byte_masked(byte_start)
    } else {
        mask.is_line_masked(f.line)
    }
}

fn filter_production_findings(
    parsed_findings: Vec<ParsedGuardHazard>,
    source_root: &Path,
    filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
) -> Vec<GuardHazardFinding> {
    let mut mask_cache = HashMap::new();
    parsed_findings
        .into_iter()
        .filter(|entry| {
            filter.is_production_path_in_root(source_root, &entry.finding.path)
                && !test_context.is_test(&entry.finding.path)
                && !entry_is_masked(entry, source_root, filter, &mut mask_cache)
        })
        .map(|entry| entry.finding)
        .collect()
}

/// Compute GuardHazardsMetrics for the analyzed paths with the given configuration.
///
/// Returns `None` if no clippy JSON path is configured or available.
pub fn analyze_paths_with_config(
    paths: &[String],
    source_root: &Path,
    config: &AssuranceConfig,
) -> Option<GuardHazardsMetrics> {
    let clippy_json_rel = config.clippy_json.as_ref()?;
    let clippy_json_path = if Path::new(clippy_json_rel).is_absolute() {
        PathBuf::from(clippy_json_rel)
    } else {
        source_root.join(clippy_json_rel)
    };
    let Ok(json_content) = std::fs::read_to_string(&clippy_json_path) else {
        eprintln!(
            "heur: assurance guard-hazards: cannot read clippy JSON at {}",
            clippy_json_path.display()
        );
        return None;
    };

    let filter = config.production_filter();
    let parsed_findings = parse_clippy_diagnostics_detailed(&json_content, source_root);
    let lookup_paths: Vec<_> = paths
        .iter()
        .cloned()
        .chain(parsed_findings.iter().map(|e| e.finding.path.clone()))
        .collect();
    let test_context =
        crate::cfg::TestContextIndex::for_paths_with_filter(&lookup_paths, source_root, &filter);
    let findings = filter_production_findings(parsed_findings, source_root, &filter, &test_context);
    let suppressions = collect_suppressions(paths, &findings, source_root, &filter, &test_context);

    let mut suppressed_counts = PerLintCounts::default();
    for s in &suppressions {
        suppressed_counts.increment(&s.lint);
    }

    let enabled = config
        .clippy_coverage
        .as_ref()
        .map(|coverage| coverage.lints_enabled.clone())
        .unwrap_or_else(|| {
            crate::clippy::read_sidecar(&clippy_json_path).unwrap_or_else(|error| {
                eprintln!("heur: {error}; Clippy counts unverified");
                None
            })
        });

    let mut metrics = GuardHazardsMetrics {
        total_active: Count::UNVERIFIED,
        total_advisory: Count::UNVERIFIED,
        total_suppressed: suppressions.len(),
        active_counts: PerLintCounts::default(),
        suppressed_counts,
        findings,
        suppressions,
        missing_lints: Vec::new(),
        warnings: Vec::new(),
    };
    metrics.verify(enabled.as_deref());
    Some(metrics)
}

/// Cached variant of [`analyze_paths_with_config`] reusing [`WorkspaceSourceCache`].
pub fn analyze_cache_with_config(
    cache: &crate::source::WorkspaceSourceCache,
    paths: Option<&[String]>,
    config: &AssuranceConfig,
    test_context: &crate::cfg::TestContextIndex,
) -> Option<GuardHazardsMetrics> {
    let clippy_json_rel = config.clippy_json.as_ref()?;
    let source_root = cache.workspace_root();
    let clippy_json_path = if Path::new(clippy_json_rel).is_absolute() {
        PathBuf::from(clippy_json_rel)
    } else {
        source_root.join(clippy_json_rel)
    };
    let Ok(json_content) = std::fs::read_to_string(&clippy_json_path) else {
        eprintln!(
            "heur: assurance guard-hazards: cannot read clippy JSON at {}",
            clippy_json_path.display()
        );
        return None;
    };

    let filter = config.production_filter();
    let parsed_findings =
        clippy_parse::parse_clippy_diagnostics_detailed_in_cache(&json_content, cache);
    let mut mask_cache: HashMap<String, Option<crate::cfg::SourceMask>> = HashMap::new();
    let findings: Vec<GuardHazardFinding> = parsed_findings
        .into_iter()
        .filter(|entry| {
            let f = &entry.finding;
            if !filter.is_production_path_in_root(source_root, &f.path)
                || test_context.is_test(&f.path)
            {
                return false;
            }
            let Some(cached) = cache.get(&f.path) else {
                return true;
            };
            let mask_opt = mask_cache.entry(f.path.clone()).or_insert_with(|| {
                let ast = cached.parsed()?;
                Some(filter.mask_source_with_ast(cached.source_str(), &ast))
            });
            let Some(mask) = mask_opt.as_ref() else {
                return true;
            };
            let masked = if let Some(col) = entry.column {
                mask.is_location_masked_in_source(cached.source_str(), f.line, col)
            } else if let Some(byte_start) = entry.byte_start {
                mask.is_byte_masked(byte_start)
            } else {
                mask.is_line_masked(f.line)
            };
            !masked
        })
        .map(|entry| entry.finding)
        .collect();

    let suppressions =
        suppressions::collect_suppressions_in_cache(cache, paths, &findings, &filter, test_context);

    let mut suppressed_counts = PerLintCounts::default();
    for s in &suppressions {
        suppressed_counts.increment(&s.lint);
    }

    let enabled = config
        .clippy_coverage
        .as_ref()
        .map(|coverage| coverage.lints_enabled.clone())
        .unwrap_or_else(|| {
            crate::clippy::read_sidecar(&clippy_json_path).unwrap_or_else(|error| {
                eprintln!("heur: {error}; Clippy counts unverified");
                None
            })
        });

    let mut metrics = GuardHazardsMetrics {
        total_active: Count::UNVERIFIED,
        total_advisory: Count::UNVERIFIED,
        total_suppressed: suppressions.len(),
        active_counts: PerLintCounts::default(),
        suppressed_counts,
        findings,
        suppressions,
        missing_lints: Vec::new(),
        warnings: Vec::new(),
    };
    metrics.verify(enabled.as_deref());
    Some(metrics)
}

#[cfg(test)]
mod tests;
