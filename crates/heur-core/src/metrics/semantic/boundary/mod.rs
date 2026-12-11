//! Runtime semantic analysis configuration derived from `.heur/domain.toml`
//! (`DomainConfig::to_semantic_config()`) (`[[HE1109]]` Part II §3).
//!
//! Zero `.heur/semantic.toml` loader: all user-authored vocabulary lives in
//! schema v2 `.heur/domain.toml`.

use super::tokenize::{configured_term_tokens, FUNCTION_MIN_TOKENS_DEFAULT};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::BTreeSet;

/// Parsed semantic runtime config plus precompiled `GlobSet`s.
#[derive(Debug)]
pub struct SemanticConfig {
    function_min_tokens: usize,
    function_similarity_threshold: f64,
    duplication_cluster_min_members: usize,
    duplication_filters: Vec<DuplicationFilter>,
    suppress: Vec<SuppressRule>,
    taxonomy: super::taxonomy::TaxonomyConfig,
    structural: super::structural::StructuralConfig,
    parameter_mixup: super::parameter_mixup::ParameterMixupConfig,
    stringly_typed: super::stringly_typed::StringlyTypedConfig,
    cross_boundary_peer_classes: BTreeSet<String>,
}

impl Default for SemanticConfig {
    fn default() -> Self {
        let suppress = DEFAULT_SUPPRESS_GLOBS
            .iter()
            .filter_map(|(pat, reason)| {
                compile_single_glob_set(pat).ok().map(|set| SuppressRule {
                    set,
                    reason: (*reason).to_string(),
                })
            })
            .collect();
        Self {
            function_min_tokens: 0,
            function_similarity_threshold: 0.0,
            duplication_cluster_min_members: 0,
            duplication_filters: Vec::new(),
            suppress,
            taxonomy: super::taxonomy::TaxonomyConfig::default(),
            structural: super::structural::StructuralConfig::automated_defaults(),
            parameter_mixup: super::parameter_mixup::ParameterMixupConfig::default(),
            stringly_typed: super::stringly_typed::StringlyTypedConfig::default(),
            cross_boundary_peer_classes: ["authority".into(), "boundary".into()]
                .into_iter()
                .collect(),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct SuppressRule {
    set: GlobSet,
    /// Stable reason string used in `suppressed[].reason`.
    reason: String,
}

#[derive(Debug)]
pub(super) struct DuplicationFilter {
    paths: GlobSet,
    terms: BTreeSet<String>,
}

fn compile_single_glob_set(pat: &str) -> Result<GlobSet, SemanticConfigError> {
    let glob = Glob::new(pat).map_err(|e| SemanticConfigError::Glob {
        pat: pat.to_string(),
        reason: e.to_string(),
    })?;
    let mut builder = GlobSetBuilder::new();
    builder.add(glob);
    builder
        .build()
        .map_err(|e| SemanticConfigError::GlobSet(e.to_string()))
}

impl SemanticConfig {
    /// Construct a runtime [`SemanticConfig`] directly from schema v2
    /// [`crate::config::DomainConfig`] components.
    pub fn from_domain(
        cross_boundary_peer_classes: BTreeSet<String>,
        duplication_filters: &[(String, Vec<String>)],
        structural: super::structural::StructuralConfig,
    ) -> Result<Self, SemanticConfigError> {
        let mut compiled_filters = Vec::with_capacity(duplication_filters.len());
        for (glob, terms) in duplication_filters {
            compiled_filters.push(DuplicationFilter {
                paths: compile_single_glob_set(glob)?,
                terms: terms
                    .iter()
                    .flat_map(|term| configured_term_tokens(term))
                    .collect(),
            });
        }
        let mut suppress = Vec::new();
        for (pat, reason) in DEFAULT_SUPPRESS_GLOBS {
            suppress.push(SuppressRule {
                set: compile_single_glob_set(pat)?,
                reason: (*reason).to_string(),
            });
        }
        Ok(Self {
            duplication_filters: compiled_filters,
            suppress,
            structural,
            cross_boundary_peer_classes,
            ..Self::default()
        })
    }

    pub fn with_function_min_tokens(mut self, min_tokens: usize) -> Self {
        self.function_min_tokens = min_tokens;
        self
    }

    pub fn with_function_similarity_threshold(mut self, threshold: f64) -> Self {
        self.function_similarity_threshold = threshold;
        self
    }

    pub fn with_duplication_cluster_min_members(mut self, min_members: usize) -> Self {
        self.duplication_cluster_min_members = min_members;
        self
    }

    pub fn with_duplication_filter(
        mut self,
        glob: &str,
        terms: &[&str],
    ) -> Result<Self, SemanticConfigError> {
        self.duplication_filters.push(DuplicationFilter {
            paths: compile_single_glob_set(glob)?,
            terms: terms
                .iter()
                .flat_map(|term| configured_term_tokens(term))
                .collect(),
        });
        Ok(self)
    }

    pub fn with_suppress_glob(
        mut self,
        glob: &str,
        reason: impl Into<String>,
    ) -> Result<Self, SemanticConfigError> {
        self.suppress.push(SuppressRule {
            set: compile_single_glob_set(glob)?,
            reason: reason.into(),
        });
        Ok(self)
    }

    pub fn with_taxonomy(mut self, taxonomy: super::taxonomy::TaxonomyConfig) -> Self {
        self.taxonomy = taxonomy;
        self
    }

    pub fn with_structural(mut self, structural: super::structural::StructuralConfig) -> Self {
        self.structural = structural;
        self
    }

    pub fn with_parameter_mixup(
        mut self,
        parameter_mixup: super::parameter_mixup::ParameterMixupConfig,
    ) -> Self {
        self.parameter_mixup = parameter_mixup;
        self
    }

    pub fn with_stringly_typed(
        mut self,
        stringly_typed: super::stringly_typed::StringlyTypedConfig,
    ) -> Self {
        self.stringly_typed = stringly_typed;
        self
    }

    pub fn with_cross_boundary_peer_classes<I, S>(mut self, classes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.cross_boundary_peer_classes = classes.into_iter().map(Into::into).collect();
        self
    }

    /// Consumer-only vocabulary filters. Applied solely to duplication units;
    /// file metrics and taxonomy keep their input.
    pub fn filter_duplication_tokens(&self, path: &str, tokens: &mut Vec<String>) {
        for rule in &self.duplication_filters {
            if rule.paths.is_match(path) {
                tokens.retain(|token| !rule.terms.contains(token));
            }
        }
    }

    pub fn empty() -> Self {
        Self::default()
    }

    pub fn function_min_tokens(&self) -> usize {
        if self.function_min_tokens == 0 {
            FUNCTION_MIN_TOKENS_DEFAULT
        } else {
            self.function_min_tokens
        }
    }

    pub fn function_similarity_threshold(&self) -> f64 {
        if self.function_similarity_threshold <= 0.0 {
            0.82
        } else {
            self.function_similarity_threshold
        }
    }

    pub fn duplication_cluster_min_members(&self) -> usize {
        if self.duplication_cluster_min_members < 2 {
            2
        } else {
            self.duplication_cluster_min_members
        }
    }

    /// Look up the suppression reason for a path. Returns `None` when
    /// the path is not suppressed.
    pub fn suppression_reason(&self, path: &str) -> Option<&str> {
        for rule in &self.suppress {
            if rule.set.is_match(path) {
                return Some(rule.reason.as_str());
            }
        }
        None
    }

    pub fn taxonomy(&self) -> &super::taxonomy::TaxonomyConfig {
        &self.taxonomy
    }

    pub fn is_cross_boundary_peer_class(&self, class: &str) -> bool {
        self.cross_boundary_peer_classes.contains(class)
    }

    /// HE1021 — Structural zone configuration.
    pub fn structural(&self) -> &super::structural::StructuralConfig {
        &self.structural
    }

    pub fn parameter_mixup(&self) -> &super::parameter_mixup::ParameterMixupConfig {
        &self.parameter_mixup
    }

    pub fn stringly_typed(&self) -> &super::stringly_typed::StringlyTypedConfig {
        &self.stringly_typed
    }

    #[cfg(test)]
    pub(crate) fn from_test_toml(text: &str) -> Result<Self, SemanticConfigError> {
        #[derive(serde::Deserialize)]
        struct TestThresholds {
            function_min_tokens: Option<usize>,
            function_similarity: Option<f64>,
            #[serde(default)]
            duplication_cluster_min_members: Option<usize>,
        }
        #[derive(serde::Deserialize)]
        struct TestSuppressEntry {
            glob: String,
            #[serde(default)]
            reason: Option<String>,
        }
        #[derive(serde::Deserialize)]
        struct TestSuppress {
            #[serde(default = "default_true_test")]
            use_defaults: bool,
            #[serde(default)]
            paths: Vec<TestSuppressEntry>,
        }
        fn default_true_test() -> bool {
            true
        }
        #[derive(serde::Deserialize)]
        struct TestSemantic {
            #[serde(default)]
            _schema_version: Option<u32>,
            #[serde(default)]
            schema_version: Option<u32>,
            #[serde(default)]
            thresholds: Option<TestThresholds>,
            #[serde(default)]
            suppress: Option<TestSuppress>,
            #[serde(default)]
            taxonomy: Option<super::taxonomy::TaxonomyToml>,
            #[serde(default)]
            structural_zones: Option<super::structural::StructuralZonesConfigToml>,
            #[serde(default)]
            parameter_mixup: Option<super::parameter_mixup::ParameterMixupConfig>,
            #[serde(default)]
            stringly_typed: Option<super::stringly_typed::StringlyTypedToml>,
            #[serde(default)]
            cross_boundary_peer_classes: Option<Vec<String>>,
        }
        let parsed: TestSemantic =
            toml::from_str(text).map_err(|e| SemanticConfigError::Parse(e.to_string()))?;
        let _ = (parsed._schema_version, parsed.schema_version);
        let mut cfg = Self::default();
        if let Some(sup) = parsed.suppress {
            if !sup.use_defaults {
                cfg.suppress.clear();
            }
            for entry in sup.paths {
                cfg = cfg.with_suppress_glob(
                    &entry.glob,
                    entry.reason.unwrap_or_else(|| "suppressed".into()),
                )?;
            }
        }
        if let Some(t) = parsed.thresholds {
            if let Some(v) = t.function_min_tokens {
                cfg = cfg.with_function_min_tokens(v);
            }
            if let Some(v) = t.function_similarity {
                cfg = cfg.with_function_similarity_threshold(v);
            }
            if let Some(v) = t.duplication_cluster_min_members {
                cfg = cfg.with_duplication_cluster_min_members(v);
            }
        }
        if let Some(tax) = parsed.taxonomy {
            cfg = cfg.with_taxonomy(super::taxonomy::taxonomy_from_toml(Some(tax))?);
        }
        if let Some(sz) = parsed.structural_zones {
            let s = super::structural::StructuralConfig::from_toml(Some(sz))
                .map_err(SemanticConfigError::Parse)?;
            if !s.is_empty() {
                cfg = cfg.with_structural(s);
            }
        }
        if let Some(pm) = parsed.parameter_mixup {
            cfg = cfg.with_parameter_mixup(pm);
        }
        if let Some(st) = parsed.stringly_typed {
            let s = super::stringly_typed::StringlyTypedConfig::from_toml(st)
                .map_err(SemanticConfigError::Parse)?;
            cfg = cfg.with_stringly_typed(s);
        }
        if let Some(cb) = parsed.cross_boundary_peer_classes {
            cfg = cfg.with_cross_boundary_peer_classes(cb);
        }
        Ok(cfg)
    }
}

/// Built-in suppression list for generated/fixture/completion files.
pub(super) const DEFAULT_SUPPRESS_GLOBS: &[(&str, &str)] = &[
    ("**/unicode_tables/**", "generated_unicode_tables"),
    ("**/generated/**", "generated_code"),
    ("**/completions/**", "shell_completions"),
    ("**/complete/**", "shell_completions"),
    ("**/testdata/**", "testdata"),
    ("**/fixtures/**", "fixtures"),
    ("**/*.zsh", "shell_completion_file"),
    ("**/*.bash", "shell_completion_file"),
    ("**/*.fish", "shell_completion_file"),
];

#[derive(Debug, Clone)]
pub enum SemanticConfigError {
    Parse(String),
    SchemaVersion { got: u32, want: u32 },
    EmptyZoneName,
    EmptyTermList(String),
    Glob { pat: String, reason: String },
    GlobSet(String),
    Io { path: String, reason: String },
}

impl std::fmt::Display for SemanticConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "semantic config error: {e}"),
            Self::SchemaVersion { got, want } => {
                write!(f, "semantic config schema_version {got}, expected {want}")
            }
            Self::EmptyZoneName => write!(f, "semantic config: zone name is required"),
            Self::EmptyTermList(name) => {
                write!(f, "semantic config: zone {name:?} has no terms")
            }
            Self::Glob { pat, reason } => write!(f, "semantic config glob {pat:?}: {reason}"),
            Self::GlobSet(e) => write!(f, "semantic config globset: {e}"),
            Self::Io { path, reason } => write!(f, "read {path}: {reason}"),
        }
    }
}

impl std::error::Error for SemanticConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplication_filters_are_scoped_normalized_additive_and_empty_by_default() {
        let cfg = SemanticConfig::empty()
            .with_duplication_filter("src/view/**", &["StyledSpan", "layout_frame"])
            .unwrap()
            .with_duplication_filter("**/dialog.rs", &["border"])
            .unwrap();
        let original =
            super::super::tokenize::tokenize_function("styled_span layout_frame border payload");
        let mut filtered = original.clone();
        cfg.filter_duplication_tokens("src/view/dialog.rs", &mut filtered);
        assert_eq!(filtered, vec!["payload"]);
        let mut outside = original.clone();
        cfg.filter_duplication_tokens("src/store.rs", &mut outside);
        assert_eq!(outside, original);
        let mut default = original.clone();
        SemanticConfig::empty().filter_duplication_tokens("src/view/dialog.rs", &mut default);
        assert_eq!(default, original);
    }

    #[test]
    fn duplication_filters_reject_invalid_globs() {
        assert!(matches!(
            SemanticConfig::empty().with_duplication_filter("[", &["layout"]),
            Err(SemanticConfigError::Glob { .. })
        ));
    }

    #[test]
    fn custom_cross_boundary_peer_classes_replace_defaults() {
        let c = SemanticConfig::empty().with_cross_boundary_peer_classes(["parser", "transport"]);
        assert!(c.is_cross_boundary_peer_class("parser"));
        assert!(!c.is_cross_boundary_peer_class("authority"));
        assert!(SemanticConfig::empty().is_cross_boundary_peer_class("authority"));
        let disabled =
            SemanticConfig::empty().with_cross_boundary_peer_classes(Vec::<String>::new());
        assert!(!disabled.is_cross_boundary_peer_class("authority"));
    }
}
