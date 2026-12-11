//! Observational counts for selected Clippy API and safety diagnostics.
//! These findings are kept separate from the weighted heuristic risk score.

use super::AssuranceConfig;
use crate::clippy::Count;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

pub const LINTS: [&str; 5] = [
    "clippy::struct_excessive_bools",
    "clippy::fallible_impl_from",
    "clippy::undocumented_unsafe_blocks",
    "clippy::missing_safety_doc",
    "clippy::large_enum_variant",
];

/// Built-in [[HE1074]] Google Rust Style Guide observational Clippy lints.
/// Enabled by default via `[clippy_ingest] use_defaults = true`; reported in
/// `api_hygiene.additional_counts` and never scored into weighted risk or gated.
pub const DEFAULT_STYLE_LINTS: [&str; 28] = [
    "clippy::borrowed_box",
    "clippy::clone_on_ref_ptr",
    "clippy::collapsible_str_replace",
    "clippy::dbg_macro",
    "clippy::derivable_impls",
    "clippy::enum_glob_use",
    "clippy::fn_params_excessive_bools",
    "clippy::format_push_string",
    "clippy::implicit_clone",
    "clippy::inefficient_to_string",
    "clippy::len_without_is_empty",
    "clippy::match_wildcard_for_single_variants",
    "clippy::needless_for_each",
    "clippy::new_without_default",
    "clippy::panic_in_result_fn",
    "clippy::ptr_arg",
    "clippy::rc_buffer",
    "clippy::rc_mutex",
    "clippy::redundant_clone",
    "clippy::ref_option",
    "clippy::should_implement_trait",
    "clippy::string_add",
    "clippy::todo",
    "clippy::unimplemented",
    "clippy::unnecessary_unwrap",
    "clippy::unwrap_used",
    "clippy::wildcard_imports",
    "clippy::wrong_self_convention",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiHygieneFinding {
    pub lint: String,
    pub path: String,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiHygieneCounts {
    pub struct_excessive_bools: Count,
    pub fallible_impl_from: Count,
    pub undocumented_unsafe_blocks: Count,
    pub missing_safety_doc: Count,
    pub large_enum_variant: Count,
}

impl ApiHygieneCounts {
    fn increment(&mut self, lint: &str) {
        match lint {
            "clippy::struct_excessive_bools" => self.struct_excessive_bools.increment(),
            "clippy::fallible_impl_from" => self.fallible_impl_from.increment(),
            "clippy::undocumented_unsafe_blocks" => self.undocumented_unsafe_blocks.increment(),
            "clippy::missing_safety_doc" => self.missing_safety_doc.increment(),
            "clippy::large_enum_variant" => self.large_enum_variant.increment(),
            _ => {}
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiHygieneMetrics {
    pub counts: ApiHygieneCounts,
    /// Consumer additions, separate from the original five and weighted risk.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub additional_counts: BTreeMap<String, Count>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<ApiHygieneFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_lints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl ApiHygieneMetrics {
    pub fn verify(&mut self, enabled: Option<&[String]>) {
        self.counts = ApiHygieneCounts::default();
        for count in self.additional_counts.values_mut() {
            *count = Count::default();
        }
        for finding in &self.findings {
            self.counts.increment(&finding.lint);
            if let Some(count) = self.additional_counts.get_mut(&finding.lint) {
                count.increment();
            }
        }
        self.missing_lints.clear();
        self.warnings.clear();
        self.counts
            .struct_excessive_bools
            .verify("clippy::struct_excessive_bools", enabled);
        self.counts
            .fallible_impl_from
            .verify("clippy::fallible_impl_from", enabled);
        self.counts
            .undocumented_unsafe_blocks
            .verify("clippy::undocumented_unsafe_blocks", enabled);
        self.counts
            .missing_safety_doc
            .verify("clippy::missing_safety_doc", enabled);
        self.counts
            .large_enum_variant
            .verify("clippy::large_enum_variant", enabled);
        for (lint, count) in &mut self.additional_counts {
            count.verify(lint, enabled);
        }
        for lint in LINTS
            .iter()
            .copied()
            .chain(self.additional_counts.keys().map(String::as_str))
        {
            if !enabled.is_some_and(|lints| lints.iter().any(|s| s == lint)) {
                self.missing_lints.push(lint.to_owned());
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.findings.is_empty() && self.missing_lints.is_empty()
    }
}

#[derive(Deserialize)]
struct Record {
    reason: Option<String>,
    message: Option<Message>,
}

#[derive(Deserialize)]
struct Message {
    code: Option<Code>,
    spans: Option<Vec<Span>>,
}

#[derive(Deserialize)]
struct Code {
    code: Option<String>,
}

#[derive(Deserialize)]
struct Span {
    file_name: Option<String>,
    line_start: Option<usize>,
    column_start: Option<usize>,
    is_primary: Option<bool>,
}

/// Return all API-hygiene lint names that did not appear in any `compiler-message`
/// record in the given Clippy JSON stream.
pub fn missing_api_hygiene_lints(content: &str) -> Vec<&'static str> {
    missing_configured_lints(content, &LINTS)
}

fn missing_configured_lints<'a>(content: &str, lints: &[&'a str]) -> Vec<&'a str> {
    let mut seen: HashSet<&str> = HashSet::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(record) = serde_json::from_str::<Record>(line) else {
            continue;
        };
        if record.reason.as_deref() != Some("compiler-message") {
            continue;
        }
        let Some(code) = record.message.and_then(|m| m.code).and_then(|c| c.code) else {
            continue;
        };
        let name = code.strip_prefix("clippy::").unwrap_or(&code);
        if let Some(lint) = lints
            .iter()
            .copied()
            .find(|candidate| candidate.strip_prefix("clippy::") == Some(name))
        {
            seen.insert(lint);
        }
    }
    lints
        .iter()
        .copied()
        .filter(|lint| !seen.contains(lint))
        .collect()
}

pub fn parse_clippy_diagnostics(content: &str, source_root: &Path) -> ApiHygieneMetrics {
    parse_clippy_diagnostics_with_lints(content, source_root, &[])
}

/// The default list is always retained; additions are deduplicated.
/// Counts are unverified because a JSON stream carries no enabled lint set.
pub fn parse_clippy_diagnostics_with_lints(
    content: &str,
    source_root: &Path,
    additional: &[String],
) -> ApiHygieneMetrics {
    let mut metrics = parse_raw_diagnostics(content, source_root, additional);
    metrics.verify(None);
    metrics
}

fn parse_record_finding(
    line_idx: usize,
    line: &str,
    lints: &[&str],
    source_root: &Path,
) -> Option<ApiHygieneFinding> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let record = match serde_json::from_str::<Record>(line) {
        Ok(r) => r,
        Err(err) => {
            eprintln!(
                "heur: assurance api-hygiene: malformed JSON line {}: {err}",
                line_idx + 1
            );
            return None;
        }
    };
    if record.reason.as_deref() != Some("compiler-message") {
        return None;
    }
    let message = record.message?;
    let code = message.code.and_then(|code| code.code)?;
    let name = code.strip_prefix("clippy::").unwrap_or(&code);
    let lint = lints
        .iter()
        .copied()
        .find(|candidate| candidate.strip_prefix("clippy::") == Some(name))?;
    let spans = message.spans.unwrap_or_default();
    let span = spans
        .iter()
        .find(|span| span.is_primary == Some(true))
        .or_else(|| spans.first())?;
    let file_name = span.file_name.as_deref()?;
    let path = Path::new(file_name);
    let full_path = if path.is_absolute() {
        PathBuf::from(path)
    } else {
        source_root.join(path)
    };
    let full_path = full_path.canonicalize().ok()?;
    let relative_path = full_path.strip_prefix(source_root).ok()?;
    Some(ApiHygieneFinding {
        lint: lint.to_string(),
        path: relative_path.to_string_lossy().into_owned(),
        line: span.line_start.unwrap_or(1),
        column: span.column_start.unwrap_or(1),
    })
}

// Extract evidence separately from asserting enabled coverage. All public
// ingestion paths apply verification before returning a metric envelope.
fn parse_raw_diagnostics(
    content: &str,
    source_root: &Path,
    additional: &[String],
) -> ApiHygieneMetrics {
    let mut lints = LINTS.to_vec();
    for lint in additional {
        if !lints.contains(&lint.as_str()) {
            lints.push(lint);
        }
    }
    let additional_counts: BTreeMap<String, Count> = additional
        .iter()
        .filter(|s| !LINTS.contains(&s.as_str()))
        .map(|s| (s.clone(), Count::default()))
        .collect();
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    let Ok(source_root) = source_root.canonicalize() else {
        return ApiHygieneMetrics {
            counts: ApiHygieneCounts::default(),
            additional_counts,
            findings,
            missing_lints: Vec::new(),
            warnings: Vec::new(),
        };
    };
    for (line_idx, line) in content.lines().enumerate() {
        let Some(finding) = parse_record_finding(line_idx, line, &lints, &source_root) else {
            continue;
        };
        if seen.insert((
            finding.lint.clone(),
            finding.path.clone(),
            finding.line,
            finding.column,
        )) {
            findings.push(finding);
        }
    }
    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.line.cmp(&b.line))
            .then(a.column.cmp(&b.column))
            .then(a.lint.cmp(&b.lint))
    });
    ApiHygieneMetrics {
        counts: ApiHygieneCounts::default(),
        additional_counts,
        findings,
        missing_lints: Vec::new(),
        warnings: Vec::new(),
    }
}

pub fn analyze_paths_with_config(
    source_root: &Path,
    config: &AssuranceConfig,
) -> Option<ApiHygieneMetrics> {
    let clippy_json = config.clippy_json.as_deref()?;
    let path = Path::new(clippy_json);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        source_root.join(path)
    };
    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!(
                "heur: assurance api-hygiene: cannot read clippy JSON at {}: {err}",
                path.display()
            );
            return None;
        }
    };
    let effective_lints = effective_additional_lints(source_root);
    let mut metrics = parse_raw_diagnostics(&content, source_root, &effective_lints);
    let filter = config.production_filter();
    let lookup_paths: Vec<_> = metrics.findings.iter().map(|f| f.path.clone()).collect();
    let test_context =
        crate::cfg::TestContextIndex::for_paths_with_filter(&lookup_paths, source_root, &filter);
    let mut mask_cache: std::collections::HashMap<
        String,
        Option<(String, crate::cfg::SourceMask)>,
    > = std::collections::HashMap::new();
    metrics.findings.retain(|f| {
        if !filter.is_production_path_in_root(source_root, &f.path) || test_context.is_test(&f.path)
        {
            return false;
        }
        let cached = mask_cache.entry(f.path.clone()).or_insert_with(|| {
            let full = source_root.join(&f.path);
            std::fs::read_to_string(full).ok().map(|src| {
                let mask = filter.mask_source(&src);
                (src, mask)
            })
        });
        if let Some((src, mask)) = cached.as_ref() {
            if mask.is_location_masked_in_source(src, f.line, f.column) {
                return false;
            }
        }
        true
    });
    let enabled = config
        .clippy_coverage
        .as_ref()
        .map(|coverage| coverage.lints_enabled.clone())
        .unwrap_or_else(|| {
            crate::clippy::read_sidecar(&path).unwrap_or_else(|error| {
                eprintln!("heur: {error}; Clippy counts unverified");
                None
            })
        });
    metrics.verify(enabled.as_deref());
    Some(metrics)
}

fn effective_additional_lints(source_root: &Path) -> Vec<String> {
    let policy = crate::config::WorkspaceConfigV2::load(source_root)
        .map(|ws| ws.policy.clippy_ingest)
        .unwrap_or_default();
    let mut lints = Vec::new();
    if policy.use_defaults {
        lints.extend(DEFAULT_STYLE_LINTS.iter().map(|s| (*s).to_string()));
    }
    for extra in policy.lints {
        if !lints.contains(&extra) {
            lints.push(extra);
        }
    }
    lints
}

/// Cached variant of [`analyze_paths_with_config`] reusing [`WorkspaceSourceCache`].
pub fn analyze_cache_with_config(
    cache: &crate::source::WorkspaceSourceCache,
    config: &AssuranceConfig,
    test_context: &crate::cfg::TestContextIndex,
) -> Option<ApiHygieneMetrics> {
    let source_root = cache.workspace_root();
    let clippy_json = config.clippy_json.as_deref()?;
    let path = Path::new(clippy_json);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        source_root.join(path)
    };
    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!(
                "heur: assurance api-hygiene: cannot read clippy JSON at {}: {err}",
                path.display()
            );
            return None;
        }
    };
    let effective_lints = effective_additional_lints(source_root);
    let mut metrics = parse_raw_diagnostics(&content, source_root, &effective_lints);
    let filter = config.production_filter();
    let mut mask_cache: std::collections::HashMap<String, Option<crate::cfg::SourceMask>> =
        std::collections::HashMap::new();
    metrics.findings.retain(|f| {
        if !filter.is_production_path_in_root(source_root, &f.path) || test_context.is_test(&f.path)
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
        if let Some(mask) = mask_opt.as_ref() {
            if mask.is_location_masked_in_source(cached.source_str(), f.line, f.column) {
                return false;
            }
        }
        true
    });
    let enabled = config
        .clippy_coverage
        .as_ref()
        .map(|coverage| coverage.lints_enabled.clone())
        .unwrap_or_else(|| {
            crate::clippy::read_sidecar(&path).unwrap_or_else(|error| {
                eprintln!("heur: {error}; Clippy counts unverified");
                None
            })
        });
    metrics.verify(enabled.as_deref());
    Some(metrics)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingests_five_real_clippy_diagnostics() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/api_hygiene")
            .canonicalize()
            .unwrap();
        let content = std::fs::read_to_string(root.join("clippy_output.json")).unwrap();
        let mut result = parse_raw_diagnostics(&content, &root, &[]);
        result.verify(Some(&LINTS.map(str::to_string)));
        assert_eq!(
            result.counts,
            ApiHygieneCounts {
                struct_excessive_bools: Count::Measured(1),
                fallible_impl_from: Count::Measured(1),
                undocumented_unsafe_blocks: Count::Measured(1),
                missing_safety_doc: Count::Measured(1),
                large_enum_variant: Count::Measured(1),
            }
        );
        assert!(result.missing_lints.is_empty());
        assert!(result.warnings.is_empty());
    }

    #[test]
    fn bare_lint_code_matches_prefixed_code() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/api_hygiene")
            .canonicalize()
            .unwrap();
        let content = std::fs::read_to_string(root.join("clippy_output.json")).unwrap();
        let bare_content = content
            .lines()
            .map(|line| {
                let mut record: serde_json::Value = serde_json::from_str(line).unwrap();
                if let Some(code) = record["message"]["code"]["code"].as_str() {
                    if let Some(bare) = code.strip_prefix("clippy::") {
                        record["message"]["code"]["code"] =
                            serde_json::Value::String(bare.to_string());
                    }
                }
                record.to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");
        let prefixed = parse_clippy_diagnostics(&content, &root);
        let bare = parse_clippy_diagnostics(&bare_content, &root);
        assert_eq!(bare, prefixed);
    }

    #[test]
    fn excludes_real_registry_diagnostic() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/api_hygiene")
            .canonicalize()
            .unwrap();
        let content = std::fs::read_to_string(root.join("external_clippy_output.json")).unwrap();
        let mut result = parse_raw_diagnostics(&content, &root, &[]);
        result.verify(Some(&LINTS.map(str::to_string)));
        assert_eq!(result.counts, ApiHygieneCounts::default());
    }

    #[test]
    fn diagnostics_are_not_evidence_of_enabled_coverage() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/api_hygiene")
            .canonicalize()
            .unwrap();
        let content = std::fs::read_to_string(root.join("clippy_output.json")).unwrap();
        let mut result = parse_clippy_diagnostics(&content, &root);
        result.verify(None);
        assert_eq!(result.counts.struct_excessive_bools, Count::UNVERIFIED);
        assert_eq!(result.missing_lints.len(), LINTS.len());
        // Evidence remains available for inspection, separate from measurements.
        assert_eq!(result.findings.len(), 5);
    }

    #[test]
    fn default_style_lints_are_sorted_unique_and_disjoint_from_base_pools() {
        assert_eq!(DEFAULT_STYLE_LINTS.len(), 28);
        let mut sorted = DEFAULT_STYLE_LINTS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, DEFAULT_STYLE_LINTS);
        for lint in DEFAULT_STYLE_LINTS {
            assert!(
                !LINTS.contains(&lint),
                "{lint} duplicates api_hygiene::LINTS"
            );
            assert!(
                !crate::metrics::assurance::guard_hazards::GUARD_HAZARD_LINTS.contains(&lint),
                "{lint} duplicates GUARD_HAZARD_LINTS"
            );
        }
    }

    #[test]
    fn analyze_paths_applies_default_style_lints_and_honors_use_defaults_false() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn demo() {}\n").unwrap();
        let clippy_json = serde_json::json!({
            "reason": "compiler-message",
            "message": {
                "code": {"code": "clippy::ptr_arg"},
                "spans": [{"file_name": "src/lib.rs", "line_start": 1, "column_start": 1, "is_primary": true}]
            }
        })
        .to_string();
        std::fs::write(root.join("clippy.json"), &clippy_json).unwrap();
        let default_style: Vec<String> = DEFAULT_STYLE_LINTS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let all_default_enabled = crate::clippy::ingested_lints(&default_style);
        std::fs::write(
            root.join("clippy.json.lints"),
            all_default_enabled.join("\n"),
        )
        .unwrap();
        let cfg = AssuranceConfig {
            clippy_json: Some("clippy.json".into()),
            ..Default::default()
        };

        // Without .heur/policy.toml, all 28 DEFAULT_STYLE_LINTS are ingested.
        let default_metrics = analyze_paths_with_config(root, &cfg).unwrap();
        assert_eq!(default_metrics.additional_counts.len(), 28);
        assert_eq!(
            default_metrics.additional_counts["clippy::ptr_arg"],
            Count::Measured(1)
        );
        assert_eq!(
            default_metrics.additional_counts["clippy::unwrap_used"],
            Count::Measured(0)
        );
        assert!(default_metrics.missing_lints.is_empty());

        // With use_defaults = false and no explicit lints in .heur/policy.toml, additional_counts is empty.
        std::fs::create_dir_all(root.join(".heur")).unwrap();
        std::fs::write(
            root.join(".heur/policy.toml"),
            "schema_version = 2\n[tiers]\nfast = [\"T0\", \"T1\"]\nfull = [\"T0\", \"T1\", \"T2\"]\n[gate]\nfail_on_new_denies = true\nfail_on_new_hazards = true\nfail_on_new_anti_gaming = true\nfail_on_expired_exemptions = true\nsuppression_gate = \"hazard_only\"\ncoverage_floor = 80.0\n[clippy_ingest]\nuse_defaults = false\n",
        )
        .unwrap();
        let opted_out = analyze_paths_with_config(root, &cfg).unwrap();
        assert!(opted_out.additional_counts.is_empty());
        assert!(opted_out.findings.is_empty());
        assert!(opted_out.missing_lints.is_empty());
    }
}
