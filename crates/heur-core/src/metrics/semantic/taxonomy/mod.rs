//! F694 Slice 7 — taxonomy boundary grade.
//!
//! Adds a chunk-level boundary heuristic on top of the file-level
//! `boundary_leakage` signal. The empirical probe in F694 showed that
//! whole-file scoring conflated production code with inline test
//! modules and missed file-internal boundary erosion. The taxonomy
//! layer addresses both:
//!
//! 1. Inline items gated by `#[cfg(test)]` are detected and excluded
//!    from production scoring.
//! 2. Each function unit is scored against a configured role
//!    taxonomy (e.g. `authority`, `storage`, `ui`, …). A file's
//!    expected roles come from path globs; observed role weights are
//!    aggregated across the file's production chunks.
//!
//! Two derived numbers feed back as bounded `review_risk` deltas:
//!
//! - `taxonomy_boundary_blend` — Shannon entropy of role weights
//!   divided by `ln(num_roles_configured)`. Spreads the score over
//!   `[0, 1]` regardless of how many roles the consumer configured.
//! - `taxonomy_role_mismatch` — `unexpected_weight_share +
//!   top_role_unexpected_bonus`. Captures path/vocabulary
//!   disagreement separately from raw blend.
//!
//! Both numbers carry conflict-term evidence (`"ui path contains
//! authority terms: changeset, op, version"`) so reviewers can audit
//! exactly why a score fired. Per F694 Slice 7, **taxonomy evidence
//! without conflict terms must not affect triage**.
//!
//! Like the rest of `metrics::semantic`, this module is project-
//! agnostic: doctrine lives in `.heur/semantic.toml`, never in
//! `heuristic-rs` source.

mod config;
mod test_chunks;

pub(crate) use config::path_specificity;
#[cfg(test)]
pub(crate) use config::{taxonomy_from_toml, TaxonomyToml};
pub use test_chunks::{
    extract_test_chunk_ranges, extract_test_chunk_ranges_with_ast,
    extract_test_chunk_ranges_with_filter, TestChunkMap,
};

use super::units::{FileUnit, FunctionUnit};
use super::vector::IdfStats;
use globset::GlobSet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Schema version for `metrics.semantic.taxonomy`.
pub const TAXONOMY_SCHEMA_VERSION: u32 = 1;

/// Per-role weight floor for the role to count as "active".
pub const DEFAULT_MIN_ROLE_WEIGHT: f64 = 0.08;

/// Asserted default thresholds, not an empirical calibration. A future
/// semantic corpus contract should use `scripts/verify_corpus_expectations.py`
/// as the pattern for making changes measurable. Tuning happens in the
/// consumer's TOML, not in code.
pub const DEFAULT_BLEND_ADVISORY: f64 = 0.55;
pub const DEFAULT_BLEND_STRONG: f64 = 0.70;
pub const DEFAULT_MISMATCH_ADVISORY: f64 = 0.55;
pub const DEFAULT_MISMATCH_STRONG: f64 = 0.70;

/// Adapter dampener default (paths matching `adapter_globs` see their
/// computed delta multiplied by this).
pub const DEFAULT_ADAPTER_DAMPENER: f64 = 0.5;

/// Top-of-band review-risk additions. Strong tier requires
/// structural support; without support the delta degrades to the
/// advisory band per spec.
pub const TAXONOMY_ADVISORY_DELTA: f64 = 3.0;
pub const TAXONOMY_STRONG_DELTA: f64 = 6.0;

/// Maximum review-risk delta the taxonomy layer can contribute.
pub const TAXONOMY_MAX_DELTA: f64 = 8.0;

/// Reusable bonus added to mismatch when the *top* observed role is
/// not in the file's expected role set. F694: "Top observed role vs
/// expected-role weight" is one of the inputs.
pub const TOP_ROLE_UNEXPECTED_BONUS: f64 = 0.2;

/// Per-role term set, project-defined.
#[derive(Debug, Clone)]
pub struct TaxonomyRole {
    pub name: String,
    /// Lowercase, deduplicated terms.
    pub terms: BTreeSet<String>,
}

/// Path-glob → expected role names. Expectations are sorted by
/// specificity at load time, independently of TOML declaration order.
#[derive(Debug, Clone)]
pub struct PathExpectation {
    pub(super) set: GlobSet,
    pub expected_roles: Vec<String>,
    /// Echoed for explanation strings (the original glob as written
    /// in the TOML).
    pub source_glob: String,
}

impl PathExpectation {
    /// Build a path-glob expectation programmatically.
    pub fn new(
        glob: impl Into<String>,
        expected_roles: Vec<String>,
    ) -> Result<Self, crate::metrics::semantic::boundary::SemanticConfigError> {
        let source_glob = glob.into();
        let mut builder = globset::GlobSetBuilder::new();
        let compiled = globset::GlobBuilder::new(&source_glob)
            .literal_separator(true)
            .build()
            .map_err(
                |e| crate::metrics::semantic::boundary::SemanticConfigError::Glob {
                    pat: source_glob.clone(),
                    reason: e.to_string(),
                },
            )?;
        builder.add(compiled);
        let set = builder.build().map_err(|e| {
            crate::metrics::semantic::boundary::SemanticConfigError::GlobSet(e.to_string())
        })?;
        Ok(Self {
            set,
            expected_roles,
            source_glob,
        })
    }
}

/// Parsed taxonomy configuration. Wrapped by [`SemanticConfig`].
#[derive(Debug, Clone, Default)]
pub struct TaxonomyConfig {
    pub roles: Vec<TaxonomyRole>,
    pub path_expectations: Vec<PathExpectation>,
    /// Globs whose review-risk delta is multiplied by
    /// `adapter_dampener`. F694: "Adapter, facade, command, route,
    /// schema, and builder files naturally mix vocabularies and
    /// need dampening."
    pub adapter_globs: GlobSet,
    pub adapter_dampener: f64,
    /// Globs treated as test/example/bench files. Taxonomy entries
    /// are still emitted (so reviewers can see the analysis), but
    /// their `review_risk_delta` is forced to zero per spec:
    /// "Test/example/generated chunks can emit taxonomy notes but
    /// should not raise production review-risk by default."
    pub test_globs: GlobSet,
    pub min_role_weight: f64,
    pub blend_advisory_threshold: f64,
    pub blend_strong_threshold: f64,
    pub mismatch_advisory_threshold: f64,
    pub mismatch_strong_threshold: f64,
}

/// Top-level metrics envelope under `metrics.semantic.taxonomy`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaxonomyMetrics {
    #[serde(default)]
    pub schema_version: u32,
    /// Configured role names, echoed for explainability.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// `true` when at least one path-glob expectation was loaded.
    #[serde(default)]
    pub path_expectations_loaded: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_file: Vec<TaxonomyFileEntry>,
}

impl TaxonomyMetrics {
    pub fn is_empty(&self) -> bool {
        self.schema_version == 0
            && self.roles.is_empty()
            && !self.path_expectations_loaded
            && self.per_file.is_empty()
    }
}

/// Per-file taxonomy record. Joins to `metrics.per_file[]` on `path`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaxonomyFileEntry {
    pub path: String,
    /// Expected roles from the configured path expectations. Empty
    /// when no glob matched — mismatch defaults to 0 in that case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_roles: Vec<String>,
    /// Slice 8 — the path glob from `.heur/semantic.toml`'s
    /// `[taxonomy.paths]` table that produced `expected_roles`.
    /// Allows operators to audit which path rule fired without
    /// re-deriving the lookup. `None` when no rule matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_roles_source_glob: Option<String>,
    /// Observed role weight distribution, sorted descending. Sums to
    /// approximately 1.0 across the configured taxonomy (subject to
    /// floating point) when any role term fires.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_roles: Vec<TaxonomyRoleWeight>,
    pub taxonomy_boundary_blend: f64,
    pub taxonomy_role_mismatch: f64,
    /// `true` when the file matched a configured `adapter_globs`
    /// pattern and the dampener was applied to the delta.
    #[serde(default)]
    pub adapter_dampened: bool,
    /// `true` when at least one `#[cfg(test)]` item was detected
    /// and stripped from the scoring corpus.
    #[serde(default)]
    pub test_chunks_excluded: bool,
    /// `true` when the file path itself matched a test/example glob;
    /// `review_risk_delta` is forced to zero in that case.
    #[serde(default)]
    pub test_path: bool,
    /// Human-readable conflict terms. Required by F694 Slice 7:
    /// "A taxonomy score without evidence terms should not affect
    /// triage."
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_terms: Vec<String>,
    pub review_risk_delta: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caps_applied: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaxonomyRoleWeight {
    pub role: String,
    pub weight: f64,
}

/// Build per-file taxonomy entries for the supplied corpus.
pub fn compute_taxonomy(
    file_units: &[FileUnit],
    function_units: &[FunctionUnit],
    sources_by_path: &BTreeMap<String, &str>,
    idf: &IdfStats,
    config: &TaxonomyConfig,
) -> TaxonomyMetrics {
    if config.is_empty() {
        return TaxonomyMetrics::default();
    }
    let test_chunks = build_test_chunk_index(file_units, sources_by_path);
    compute_taxonomy_with_test_chunks(
        file_units,
        function_units,
        sources_by_path,
        &test_chunks,
        idf,
        config,
    )
}

/// Zero-reparse taxonomy computation backed by cached [`crate::source::CachedFile`]
/// entries and a precomputed [`crate::cfg::TestContextIndex`].
pub fn compute_taxonomy_with_cached_files(
    file_units: &[FileUnit],
    function_units: &[FunctionUnit],
    kept: &[&crate::source::CachedFile],
    idf: &IdfStats,
    config: &TaxonomyConfig,
    filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
) -> TaxonomyMetrics {
    if config.is_empty() {
        return TaxonomyMetrics::default();
    }
    let cached_by_path: BTreeMap<&str, &crate::source::CachedFile> = kept
        .iter()
        .map(|cached| (cached.relative_path.as_str(), *cached))
        .collect();
    let sources_by_path: BTreeMap<String, &str> = kept
        .iter()
        .map(|cached| (cached.relative_path.clone(), cached.source_str()))
        .collect();
    let test_chunks =
        build_test_chunk_index_cached(file_units, &cached_by_path, filter, test_context);
    compute_taxonomy_with_test_chunks(
        file_units,
        function_units,
        &sources_by_path,
        &test_chunks,
        idf,
        config,
    )
}

/// Zero-reparse taxonomy computation backed directly by
/// [`crate::source::WorkspaceSourceCache`].
pub fn compute_taxonomy_with_cache(
    file_units: &[FileUnit],
    function_units: &[FunctionUnit],
    cache: &crate::source::WorkspaceSourceCache,
    idf: &IdfStats,
    config: &TaxonomyConfig,
    filter: &crate::cfg::ProductionFilter,
) -> TaxonomyMetrics {
    if config.is_empty() {
        return TaxonomyMetrics::default();
    }
    let test_context = crate::cfg::TestContextIndex::from_cache(cache, filter);
    let kept: Vec<&crate::source::CachedFile> = cache.files().iter().collect();
    compute_taxonomy_with_cached_files(
        file_units,
        function_units,
        &kept,
        idf,
        config,
        filter,
        &test_context,
    )
}

fn compute_taxonomy_with_test_chunks(
    file_units: &[FileUnit],
    function_units: &[FunctionUnit],
    sources_by_path: &BTreeMap<String, &str>,
    test_chunks: &BTreeMap<String, TestChunkMap>,
    idf: &IdfStats,
    config: &TaxonomyConfig,
) -> TaxonomyMetrics {
    let mut by_file: BTreeMap<&str, Vec<&FunctionUnit>> = BTreeMap::new();
    for fu in function_units {
        by_file.entry(fu.path.as_str()).or_default().push(fu);
    }

    let path_expectations_loaded = !config.path_expectations.is_empty();
    let mut entries: Vec<TaxonomyFileEntry> = file_units
        .iter()
        .filter_map(|f| {
            let test_map = test_chunks.get(&f.path).cloned().unwrap_or_default();
            let funs = by_file
                .get(f.path.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let tokens = collect_scoring_tokens(f, funs, &test_map, sources_by_path)?;
            Some(score_file(&f.path, tokens, &test_map, idf, config))
        })
        .collect();
    entries.sort_by(|a, b| {
        b.review_risk_delta
            .partial_cmp(&a.review_risk_delta)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.taxonomy_boundary_blend
                    .partial_cmp(&a.taxonomy_boundary_blend)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.path.cmp(&b.path))
    });
    TaxonomyMetrics {
        schema_version: TAXONOMY_SCHEMA_VERSION,
        roles: config.role_names(),
        path_expectations_loaded,
        per_file: entries,
    }
}

fn build_test_chunk_index_cached(
    file_units: &[FileUnit],
    cached_by_path: &BTreeMap<&str, &crate::source::CachedFile>,
    filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
) -> BTreeMap<String, TestChunkMap> {
    let mut test_chunks = BTreeMap::new();
    for f in file_units {
        let Some(&cached) = cached_by_path.get(f.path.as_str()) else {
            continue;
        };
        let src = cached.source_str();
        let map = if test_context.is_test(&f.path) {
            TestChunkMap {
                byte_ranges: vec![(0, src.len())],
                line_ranges: vec![(1, u32::MAX)],
            }
        } else if let Some(ast) = cached.parsed() {
            extract_test_chunk_ranges_with_ast(src, &ast, filter)
        } else {
            extract_test_chunk_ranges_with_filter(src, filter)
        };
        test_chunks.insert(f.path.clone(), map);
    }
    test_chunks
}

fn build_test_chunk_index(
    file_units: &[FileUnit],
    sources_by_path: &BTreeMap<String, &str>,
) -> BTreeMap<String, TestChunkMap> {
    let test_context = crate::cfg::TestContextIndex::from_sources(
        sources_by_path.iter().map(|(p, s)| (p.as_str(), *s)),
    );
    let mut test_chunks = BTreeMap::new();
    for f in file_units {
        let Some(&src) = sources_by_path.get(f.path.as_str()) else {
            continue;
        };
        let map = if test_context.is_test(&f.path) {
            TestChunkMap {
                byte_ranges: vec![(0, src.len())],
                line_ranges: vec![(1, u32::MAX)],
            }
        } else {
            extract_test_chunk_ranges(src)
        };
        test_chunks.insert(f.path.clone(), map);
    }
    test_chunks
}

fn collect_scoring_tokens(
    f: &FileUnit,
    funs: &[&FunctionUnit],
    test_map: &TestChunkMap,
    sources_by_path: &BTreeMap<String, &str>,
) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut took_from_functions = false;
    for fu in funs {
        if test_map.covers_function(fu.start_line, fu.end_line) {
            continue;
        }
        tokens.extend(fu.tokens.iter().cloned());
        took_from_functions = true;
    }
    if took_from_functions {
        return Some(tokens);
    }
    let src = sources_by_path.get(f.path.as_str())?;
    let stripped = strip_byte_ranges(src, &test_map.byte_ranges);
    Some(super::tokenize_file(&stripped))
}

fn compute_role_masses(
    tokens: &[String],
    idf: &IdfStats,
    config: &TaxonomyConfig,
) -> (
    Vec<(String, f64, Vec<String>)>,
    Vec<TaxonomyRoleWeight>,
    f64,
) {
    let mut role_mass = Vec::with_capacity(config.roles.len());
    for role in &config.roles {
        let mut mass = 0.0;
        let mut hit_terms: Vec<(String, f64)> = Vec::new();
        for term in &role.terms {
            let c = super::tokenize::count_configured_term(tokens, term);
            if c == 0 {
                continue;
            }
            let term_tokens = super::tokenize::configured_term_tokens(term);
            let w = term_tokens
                .iter()
                .filter_map(|token| idf.term_id(token))
                .map(|id| idf.idf_for(id))
                .sum::<f64>()
                / term_tokens.len().max(1) as f64;
            let contrib = c as f64 * w;
            if contrib > 0.0 {
                mass += contrib;
                hit_terms.push((term.clone(), contrib));
            }
        }
        hit_terms.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.cmp(&b.0))
        });
        let top_terms = hit_terms.into_iter().take(3).map(|(t, _)| t).collect();
        role_mass.push((role.name.clone(), mass, top_terms));
    }
    let total: f64 = role_mass.iter().map(|(_, m, _)| *m).sum();
    let mut observed: Vec<TaxonomyRoleWeight> = if total > 0.0 {
        role_mass
            .iter()
            .map(|(name, m, _)| TaxonomyRoleWeight {
                role: name.clone(),
                weight: m / total,
            })
            .collect()
    } else {
        Vec::new()
    };
    observed.sort_by(|a, b| {
        b.weight
            .partial_cmp(&a.weight)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.role.cmp(&b.role))
    });
    (role_mass, observed, total)
}

fn compute_blend_and_mismatch(
    observed: &[TaxonomyRoleWeight],
    expected_roles: &[String],
    total: f64,
    n_roles_configured: usize,
) -> (f64, f64) {
    let blend = if total > 0.0 && n_roles_configured > 1 {
        let h: f64 = observed
            .iter()
            .map(|r| {
                if r.weight > 0.0 {
                    -r.weight * r.weight.ln()
                } else {
                    0.0
                }
            })
            .sum();
        (h / (n_roles_configured as f64).ln()).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let mismatch = if expected_roles.is_empty() || total <= 0.0 {
        0.0
    } else {
        let exp_set: BTreeSet<&str> = expected_roles.iter().map(String::as_str).collect();
        let unexpected_share: f64 = observed
            .iter()
            .filter(|r| !exp_set.contains(r.role.as_str()))
            .map(|r| r.weight)
            .sum();
        let top_role = observed.first().map(|r| r.role.as_str()).unwrap_or("");
        let bonus = if !top_role.is_empty() && !exp_set.contains(top_role) {
            TOP_ROLE_UNEXPECTED_BONUS
        } else {
            0.0
        };
        (unexpected_share + bonus).clamp(0.0, 1.0)
    };
    (blend, mismatch)
}

fn apply_taxonomy_delta_and_caps(
    entry: &mut TaxonomyFileEntry,
    blend: f64,
    mismatch: f64,
    adapter_match: bool,
    config: &TaxonomyConfig,
) {
    if entry.conflict_terms.is_empty() {
        return;
    }
    let band_for = |val: f64, strong: f64, advisory: f64| -> (f64, Option<&'static str>) {
        if val >= strong {
            (TAXONOMY_STRONG_DELTA, Some("strong"))
        } else if val >= advisory {
            (TAXONOMY_ADVISORY_DELTA, Some("advisory"))
        } else {
            (0.0, None)
        }
    };
    let (delta_blend, blend_band) = band_for(blend, config.blend_strong(), config.blend_advisory());
    let (delta_mismatch, mismatch_band) = band_for(
        mismatch,
        config.mismatch_strong(),
        config.mismatch_advisory(),
    );

    let mut combined = delta_blend.max(delta_mismatch);
    if combined > TAXONOMY_MAX_DELTA {
        combined = TAXONOMY_MAX_DELTA;
        entry.caps_applied.push("max_taxonomy_delta".into());
    }
    if blend_band == Some("strong") || mismatch_band == Some("strong") {
        entry
            .caps_applied
            .push("structural_support_required_for_strong".into());
    }
    if adapter_match {
        let dampener = if config.adapter_dampener > 0.0 {
            config.adapter_dampener
        } else {
            DEFAULT_ADAPTER_DAMPENER
        };
        combined *= dampener;
        entry.caps_applied.push("adapter_dampened".into());
        entry.adapter_dampened = true;
    }
    if entry.test_path {
        combined = 0.0;
        entry.caps_applied.push("test_path_zeroed".into());
    }
    entry.review_risk_delta = combined;
}

fn score_file(
    path: &str,
    tokens: Vec<String>,
    test_map: &TestChunkMap,
    idf: &IdfStats,
    config: &TaxonomyConfig,
) -> TaxonomyFileEntry {
    let (role_mass, observed, total) = compute_role_masses(&tokens, idf, config);
    let (expected_roles, expected_roles_source_glob) = config.expected_for_with_glob(path);
    let (blend, mismatch) =
        compute_blend_and_mismatch(&observed, &expected_roles, total, config.roles.len());
    let conflict_terms = build_conflict_terms(
        path,
        &expected_roles,
        &role_mass,
        total,
        config.min_role_weight(),
    );

    let mut entry = TaxonomyFileEntry {
        path: path.to_string(),
        expected_roles,
        expected_roles_source_glob,
        observed_roles: observed,
        taxonomy_boundary_blend: blend,
        taxonomy_role_mismatch: mismatch,
        adapter_dampened: false,
        test_chunks_excluded: !test_map.is_empty(),
        test_path: config.is_test_path(path),
        conflict_terms,
        review_risk_delta: 0.0,
        caps_applied: Vec::new(),
    };
    apply_taxonomy_delta_and_caps(&mut entry, blend, mismatch, config.is_adapter(path), config);
    entry
}

fn build_conflict_terms(
    path: &str,
    expected_roles: &[String],
    role_mass: &[(String, f64, Vec<String>)],
    total: f64,
    min_role_weight: f64,
) -> Vec<String> {
    if total <= 0.0 {
        return Vec::new();
    }
    let exp_set: BTreeSet<&str> = expected_roles.iter().map(|s| s.as_str()).collect();
    let path_zone = expected_roles.first().cloned();
    let mut out: Vec<String> = Vec::new();
    for (name, mass, terms) in role_mass {
        let weight = mass / total;
        if weight < min_role_weight {
            continue;
        }
        if exp_set.contains(name.as_str()) {
            continue;
        }
        if terms.is_empty() {
            continue;
        }
        let preview: Vec<String> = terms.iter().take(3).cloned().collect();
        let prefix = path_zone
            .as_deref()
            .map(|z| format!("{z} path "))
            .unwrap_or_else(|| format!("{path} "));
        out.push(format!(
            "{prefix}contains {name} terms: {}",
            preview.join(", ")
        ));
    }
    out
}

fn strip_byte_ranges(src: &str, ranges: &[(usize, usize)]) -> String {
    if ranges.is_empty() {
        return src.to_string();
    }
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut cursor = 0usize;
    let mut sorted: Vec<(usize, usize)> = ranges.to_vec();
    sorted.sort_by_key(|r| r.0);
    for (s, e) in sorted {
        let s = s.min(bytes.len());
        let e = e.min(bytes.len());
        if s > cursor {
            // SAFETY: byte slicing along ASCII boundaries plus the
            // cleaner `from_utf8_lossy` keeps multibyte characters
            // intact when the range falls between them.
            out.push_str(&String::from_utf8_lossy(&bytes[cursor..s]));
        }
        // Replace the test chunk with whitespace of the same byte
        // length so line numbers stay aligned; tokens come from
        // re-tokenisation which only sees whitespace here.
        for _ in s..e {
            out.push(' ');
        }
        cursor = e;
    }
    if cursor < bytes.len() {
        out.push_str(&String::from_utf8_lossy(&bytes[cursor..]));
    }
    out
}

#[cfg(test)]
#[path = "../taxonomy_tests.rs"]
mod tests;
