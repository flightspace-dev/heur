//! TOML config parsing and glob-specificity ranking for semantic taxonomy.

#[cfg(test)]
use super::{PathExpectation, TaxonomyRole, DEFAULT_ADAPTER_DAMPENER};
use super::{
    TaxonomyConfig, DEFAULT_BLEND_ADVISORY, DEFAULT_BLEND_STRONG, DEFAULT_MIN_ROLE_WEIGHT,
    DEFAULT_MISMATCH_ADVISORY, DEFAULT_MISMATCH_STRONG,
};
#[cfg(test)]
use crate::metrics::semantic::boundary::SemanticConfigError;
#[cfg(test)]
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
#[cfg(test)]
use serde::Deserialize;
#[cfg(test)]
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
#[derive(Debug, Deserialize)]
pub(crate) struct TaxonomyToml {
    #[serde(default)]
    pub min_role_weight: Option<f64>,
    #[serde(default)]
    pub blend_advisory: Option<f64>,
    #[serde(default)]
    pub blend_strong: Option<f64>,
    #[serde(default)]
    pub mismatch_advisory: Option<f64>,
    #[serde(default)]
    pub mismatch_strong: Option<f64>,
    #[serde(default)]
    pub adapter_dampener: Option<f64>,
    #[serde(default)]
    pub adapter_globs: Vec<String>,
    #[serde(default)]
    pub test_globs: Vec<String>,
    #[serde(default)]
    pub roles: Vec<TaxonomyRoleToml>,
    #[serde(default)]
    pub paths: BTreeMap<String, Vec<String>>,
}

#[cfg(test)]
#[derive(Debug, Deserialize)]
pub(crate) struct TaxonomyRoleToml {
    pub name: String,
    #[serde(default)]
    pub terms: Vec<String>,
}

#[cfg(test)]
pub(crate) fn taxonomy_from_toml(
    t: Option<TaxonomyToml>,
) -> Result<TaxonomyConfig, SemanticConfigError> {
    let Some(t) = t else {
        return Ok(TaxonomyConfig::default());
    };
    let roles = parse_taxonomy_roles(t.roles)?;
    let path_expectations = parse_path_expectations(t.paths, &roles)?;
    let adapter_globs = build_glob_set(&t.adapter_globs)?;
    let test_globs = build_glob_set(&t.test_globs)?;
    Ok(TaxonomyConfig {
        roles,
        path_expectations,
        adapter_globs,
        adapter_dampener: t.adapter_dampener.unwrap_or(DEFAULT_ADAPTER_DAMPENER),
        test_globs,
        min_role_weight: t.min_role_weight.unwrap_or(0.0),
        blend_advisory_threshold: t.blend_advisory.unwrap_or(0.0),
        blend_strong_threshold: t.blend_strong.unwrap_or(0.0),
        mismatch_advisory_threshold: t.mismatch_advisory.unwrap_or(0.0),
        mismatch_strong_threshold: t.mismatch_strong.unwrap_or(0.0),
    })
}

#[cfg(test)]
fn parse_taxonomy_roles(
    raw_roles: Vec<TaxonomyRoleToml>,
) -> Result<Vec<TaxonomyRole>, SemanticConfigError> {
    let mut roles = Vec::with_capacity(raw_roles.len());
    let mut role_names = BTreeSet::new();
    for r in raw_roles {
        if r.name.is_empty() {
            return Err(SemanticConfigError::EmptyZoneName);
        }
        if r.terms.is_empty() {
            return Err(SemanticConfigError::EmptyTermList(r.name));
        }
        if !role_names.insert(r.name.clone()) {
            continue;
        }
        let terms: BTreeSet<String> = r.terms.into_iter().filter(|s| !s.is_empty()).collect();
        roles.push(TaxonomyRole {
            name: r.name,
            terms,
        });
    }
    Ok(roles)
}

#[cfg(test)]
fn parse_path_expectations(
    raw_paths: BTreeMap<String, Vec<String>>,
    roles: &[TaxonomyRole],
) -> Result<Vec<PathExpectation>, SemanticConfigError> {
    let mut path_expectations = Vec::with_capacity(raw_paths.len());
    for (glob_str, expected) in raw_paths {
        let mut builder = GlobSetBuilder::new();
        let glob = GlobBuilder::new(&glob_str)
            .literal_separator(true)
            .build()
            .map_err(|e| SemanticConfigError::Glob {
                pat: glob_str.clone(),
                reason: e.to_string(),
            })?;
        builder.add(glob);
        let set = builder
            .build()
            .map_err(|e| SemanticConfigError::GlobSet(e.to_string()))?;
        for role in &expected {
            if !roles.iter().any(|r| &r.name == role) {
                return Err(SemanticConfigError::EmptyTermList(format!(
                    "path glob {glob_str:?} references unknown role {role:?}"
                )));
            }
        }
        path_expectations.push(PathExpectation {
            set,
            expected_roles: expected,
            source_glob: glob_str,
        });
    }
    path_expectations.sort_by(|a, b| {
        path_specificity(&b.source_glob)
            .cmp(&path_specificity(&a.source_glob))
            .then_with(|| a.source_glob.cmp(&b.source_glob))
    });
    Ok(path_expectations)
}

/// More fixed leading segments win, then more fixed segments overall,
/// fewer recursive wildcards, more literal bytes, and fewer remaining
/// glob metacharacters. Equal scores use lexical glob order.
pub(crate) fn path_specificity(
    pattern: &str,
) -> (
    usize,
    usize,
    std::cmp::Reverse<usize>,
    usize,
    std::cmp::Reverse<usize>,
) {
    let is_meta = |c: char| matches!(c, '*' | '?' | '[' | ']' | '{' | '}');
    let is_fixed_segment = |segment: &str| !segment.is_empty() && !segment.chars().any(is_meta);
    let fixed_prefix = pattern
        .split('/')
        .take_while(|segment| is_fixed_segment(segment))
        .count();
    let fixed_segments = pattern
        .split('/')
        .filter(|segment| is_fixed_segment(segment))
        .count();
    let recursive_wildcards = pattern.match_indices("**").count();
    let literal_bytes = pattern
        .chars()
        .filter(|c| !is_meta(*c))
        .map(char::len_utf8)
        .sum();
    let metacharacters = pattern.chars().filter(|c| is_meta(*c)).count() - 2 * recursive_wildcards;
    (
        fixed_prefix,
        fixed_segments,
        std::cmp::Reverse(recursive_wildcards),
        literal_bytes,
        std::cmp::Reverse(metacharacters),
    )
}

#[cfg(test)]
fn build_glob_set(patterns: &[String]) -> Result<GlobSet, SemanticConfigError> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        let glob = Glob::new(pat).map_err(|e| SemanticConfigError::Glob {
            pat: pat.clone(),
            reason: e.to_string(),
        })?;
        builder.add(glob);
        if let Some(extra) = anchored_variant(pat) {
            let glob_extra = Glob::new(&extra).map_err(|e| SemanticConfigError::Glob {
                pat: extra.clone(),
                reason: e.to_string(),
            })?;
            builder.add(glob_extra);
        }
    }
    builder
        .build()
        .map_err(|e| SemanticConfigError::GlobSet(e.to_string()))
}

#[cfg(test)]
fn anchored_variant(pat: &str) -> Option<String> {
    if pat.starts_with("**/") || pat.starts_with('/') {
        return None;
    }
    if let Some(first_slash) = pat.find('/') {
        let head = &pat[..first_slash];
        if head.contains('*') || head.contains('?') {
            return None;
        }
    }
    Some(format!("**/{pat}"))
}

impl TaxonomyConfig {
    pub fn is_empty(&self) -> bool {
        self.roles.is_empty()
    }

    pub fn role_names(&self) -> Vec<String> {
        self.roles.iter().map(|r| r.name.clone()).collect()
    }

    pub fn expected_for(&self, path: &str) -> Vec<String> {
        self.expected_for_with_glob(path).0
    }

    /// HE1021 Evolution 3: Automated path expectations derived from module hierarchies and filesystem paths.
    pub fn infer_role_from_path(path: &str) -> Option<(&'static str, &'static str)> {
        let normalized = format!("/{}/", path.replace('\\', "/").trim_matches('/'));
        const RULES: &[(&[&str], &str)] = &[
            (&["model", "domain"], "authority"),
            (&["store", "db", "migrate"], "storage"),
            (&["tui", "ui", "presentation"], "ui"),
            (&["mcp", "rpc", "api"], "protocol"),
            (&["comms"], "comms"),
            (&["mirror", "projection", "markdown"], "mirror_projection"),
        ];
        for &(segments, role) in RULES {
            for &seg in segments {
                if normalized.contains(&format!("/{seg}/")) {
                    return Some((role, seg));
                }
            }
        }
        None
    }

    /// Return both the most-specific matching expectation's role
    /// list and the source glob (so the JSON output can echo
    /// `expected_roles_source_glob`).
    pub fn expected_for_with_glob(&self, path: &str) -> (Vec<String>, Option<String>) {
        for exp in &self.path_expectations {
            if exp.set.is_match(path) {
                return (exp.expected_roles.clone(), Some(exp.source_glob.clone()));
            }
        }
        if let Some((role, pat)) = Self::infer_role_from_path(path) {
            if self.roles.is_empty() || self.roles.iter().any(|r| r.name == role) {
                return (vec![role.to_string()], Some(format!("auto:/{pat}/")));
            }
        }
        (Vec::new(), None)
    }

    pub fn is_adapter(&self, path: &str) -> bool {
        !self.adapter_globs.is_empty() && self.adapter_globs.is_match(path)
    }

    pub fn is_test_path(&self, path: &str) -> bool {
        !self.test_globs.is_empty() && self.test_globs.is_match(path)
    }

    pub fn min_role_weight(&self) -> f64 {
        if self.min_role_weight > 0.0 {
            self.min_role_weight
        } else {
            DEFAULT_MIN_ROLE_WEIGHT
        }
    }

    pub fn blend_advisory(&self) -> f64 {
        if self.blend_advisory_threshold > 0.0 {
            self.blend_advisory_threshold
        } else {
            DEFAULT_BLEND_ADVISORY
        }
    }

    pub fn blend_strong(&self) -> f64 {
        if self.blend_strong_threshold > 0.0 {
            self.blend_strong_threshold
        } else {
            DEFAULT_BLEND_STRONG
        }
    }

    pub fn mismatch_advisory(&self) -> f64 {
        if self.mismatch_advisory_threshold > 0.0 {
            self.mismatch_advisory_threshold
        } else {
            DEFAULT_MISMATCH_ADVISORY
        }
    }

    pub fn mismatch_strong(&self) -> f64 {
        if self.mismatch_strong_threshold > 0.0 {
            self.mismatch_strong_threshold
        } else {
            DEFAULT_MISMATCH_STRONG
        }
    }
}
