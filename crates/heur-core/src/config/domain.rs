//! `.heur/domain.toml` — Ungated advisory vocabulary & Human Review Lens display thresholds
//! (`[[HE1109]]` Part I §4.1 & Part II §3).
//!
//! Edits to `.heur/domain.toml` never alter gated Invariant Plane findings and
//! never trigger `PolicyDiff::Relaxed`.

use super::{toml_quote, ConfigError, CONFIG_SCHEMA_VERSION, DOMAIN_TOML_NAME, DOMAIN_TOML_PATH};
use crate::lint_contracts::{deep_nesting, file_loc_warn, fn_loc_warn};
use crate::metrics::semantic::structural::{
    StructuralConfig, StructuralZoneRule, StructuralZonesConfigToml,
};
use crate::metrics::semantic::SemanticConfig;
use crate::metrics::triage::{CeremonyCounter, CommentAnalyzer, InvariantCounter, PeerClassifier};
use globset::{Glob, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

pub use crate::metrics::triage::token_match::MatchMode;

/// Default peer-class labels treated as cross-boundary for advisory telemetry.
pub const DEFAULT_CROSS_BOUNDARY_PEER_CLASSES: &[&str] = &["authority", "boundary"];

/// Default normative comment-contract terms.
pub const DEFAULT_COMMENT_TERMS: &[&str] = &["must", "idempotent", "atomic", "never", "invariant"];

/// Default peer-class labels receiving authority-surface comment weighting.
pub const DEFAULT_COMMENT_CONTEXT_PEER_CLASSES: &[&str] = &["authority", "store", "protocol"];

/// Default ungated Human Review Lens display thresholds.
pub const DEFAULT_DIAGNOSTIC_FILE_LOC: usize = file_loc_warn::FILE_LOC_DEFAULT_THRESHOLD;
pub const DEFAULT_DIAGNOSTIC_FN_LOC: usize = fn_loc_warn::FN_LOC_DEFAULT_THRESHOLD;
pub const DEFAULT_DIAGNOSTIC_NESTING: usize = deep_nesting::NESTING_THRESHOLD;

/// `.heur/domain.toml` — ungated advisory vocabulary and display thresholds ONLY.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainConfig {
    /// Required schema version; must equal `2`.
    pub schema_version: u32,
    #[serde(default)]
    pub peer_classes: Vec<PeerClassRule>,
    #[serde(default = "default_cross_boundary_peer_classes")]
    pub cross_boundary_peer_classes: BTreeSet<String>,
    #[serde(default)]
    pub advisory_structural_zones: Vec<AdvisoryZoneRule>,
    #[serde(default)]
    pub duplication_filters: Vec<DuplicationFilterRule>,
    #[serde(default)]
    pub invariant_terms: Vec<InvariantTermRule>,
    #[serde(default)]
    pub ceremony_markers: Vec<String>,
    #[serde(default)]
    pub comment_rules: CommentConfig,
    #[serde(default)]
    pub diagnostic_shape: DiagnosticShapeThresholds,
}

impl Default for DomainConfig {
    fn default() -> Self {
        Self::default_v2()
    }
}

/// Maps workspace-relative file globs to a named peer class (e.g. `"authority"`, `"boundary"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerClassRule {
    pub class: String,
    #[serde(default)]
    pub globs: Vec<String>,
}

/// Advisory structural import-isolation rule (ungated Layer B telemetry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryZoneRule {
    pub name: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub disallowed_imports: Vec<String>,
    #[serde(default)]
    pub allowed_imports: Vec<String>,
    #[serde(default)]
    pub exempt_paths: Vec<String>,
}

/// Path-scoped token filter applied exclusively to advisory duplication clustering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuplicationFilterRule {
    pub glob: String,
    #[serde(default)]
    pub terms: Vec<String>,
}

/// Domain-specific invariant term counted for advisory invariant-density telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvariantTermRule {
    pub term: String,
    #[serde(default = "default_term_weight")]
    pub weight: f64,
    #[serde(default)]
    pub match_mode: MatchMode,
}

/// Comment-contract vocabulary rules (math weights removed in schema v2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommentConfig {
    #[serde(default = "default_comment_terms")]
    pub terms: BTreeSet<String>,
    #[serde(default = "default_comment_context_peer_classes")]
    pub context_peer_classes: BTreeSet<String>,
}

impl Default for CommentConfig {
    fn default() -> Self {
        Self {
            terms: default_comment_terms(),
            context_peer_classes: default_comment_context_peer_classes(),
        }
    }
}

/// Ungated Diagnostic Shape display thresholds for Human Review Lens output only.
///
/// Never alters gated axis ledgers, `GateVerdict`, or `--require-improvement`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticShapeThresholds {
    #[serde(default = "default_file_loc")]
    pub file_loc: usize,
    #[serde(default = "default_fn_loc")]
    pub fn_loc: usize,
    #[serde(default = "default_nesting")]
    pub nesting: usize,
}

impl Default for DiagnosticShapeThresholds {
    fn default() -> Self {
        Self {
            file_loc: DEFAULT_DIAGNOSTIC_FILE_LOC,
            fn_loc: DEFAULT_DIAGNOSTIC_FN_LOC,
            nesting: DEFAULT_DIAGNOSTIC_NESTING,
        }
    }
}

impl DiagnosticShapeThresholds {
    /// Validate that all thresholds are `>= 1` and fit in `u32`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        for (field, value) in [
            ("diagnostic_shape.file_loc", self.file_loc),
            ("diagnostic_shape.fn_loc", self.fn_loc),
            ("diagnostic_shape.nesting", self.nesting),
        ] {
            if value == 0 {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: field.to_owned(),
                    reason: "must be >= 1".to_owned(),
                });
            }
            if u32::try_from(value).is_err() {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: field.to_owned(),
                    reason: format!("value {value} exceeds u32::MAX"),
                });
            }
        }
        Ok(())
    }
}

impl DomainConfig {
    /// Built-in schema v2 default domain configuration.
    pub fn default_v2() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            peer_classes: Vec::new(),
            cross_boundary_peer_classes: default_cross_boundary_peer_classes(),
            advisory_structural_zones: Vec::new(),
            duplication_filters: Vec::new(),
            invariant_terms: Vec::new(),
            ceremony_markers: Vec::new(),
            comment_rules: CommentConfig::default(),
            diagnostic_shape: DiagnosticShapeThresholds::default(),
        }
    }

    /// Parse and fail-closed validate a `.heur/domain.toml` document.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let parsed: Self = toml::from_str(text).map_err(|err| ConfigError::Parse {
            file: DOMAIN_TOML_PATH.to_owned(),
            reason: err.to_string(),
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Load and validate `domain.toml` from `heur_dir` (e.g. `<workspace>/.heur`).
    ///
    /// Missing `domain.toml` returns `Ok(Self::default_v2())`.
    pub fn load_from_dir(heur_dir: &Path) -> Result<Self, ConfigError> {
        let path = heur_dir.join(DOMAIN_TOML_NAME);
        match std::fs::read_to_string(&path) {
            Ok(text) => Self::from_toml(&text),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default_v2()),
            Err(err) => Err(ConfigError::Io {
                path: path.display().to_string(),
                reason: err.to_string(),
            }),
        }
    }

    /// Load and validate an explicit `domain.toml` file path (errors if missing).
    pub fn load_file(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|err| ConfigError::Io {
            path: path.display().to_string(),
            reason: err.to_string(),
        })?;
        Self::from_toml(&text)
    }

    /// Validate all invariants of `DomainConfig` fail-closed.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::SchemaVersion {
                file: DOMAIN_TOML_PATH.to_owned(),
                got: self.schema_version,
                want: CONFIG_SCHEMA_VERSION,
            });
        }

        for (idx, rule) in self.peer_classes.iter().enumerate() {
            if rule.class.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: format!("peer_classes[{idx}].class"),
                    reason: "peer class label must not be empty".to_owned(),
                });
            }
            validate_glob_list(&format!("peer_classes[{idx}].globs"), &rule.globs)?;
        }

        for class in &self.cross_boundary_peer_classes {
            if class.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: "cross_boundary_peer_classes".to_owned(),
                    reason: "peer class entry must not be empty".to_owned(),
                });
            }
        }

        for (idx, zone) in self.advisory_structural_zones.iter().enumerate() {
            if zone.name.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: format!("advisory_structural_zones[{idx}].name"),
                    reason: "zone name must not be empty".to_owned(),
                });
            }
            if zone.paths.is_empty() {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: format!("advisory_structural_zones[{idx}].paths"),
                    reason: "zone must declare at least one path glob".to_owned(),
                });
            }
            if zone.disallowed_imports.is_empty() {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: format!("advisory_structural_zones[{idx}].disallowed_imports"),
                    reason: "zone must declare at least one disallowed import pattern".to_owned(),
                });
            }
            validate_glob_list(
                &format!("advisory_structural_zones[{idx}].paths"),
                &zone.paths,
            )?;
            validate_glob_list(
                &format!("advisory_structural_zones[{idx}].exempt_paths"),
                &zone.exempt_paths,
            )?;
            for imp in &zone.disallowed_imports {
                if imp.trim().is_empty() {
                    return Err(ConfigError::InvalidValue {
                        file: DOMAIN_TOML_PATH.to_owned(),
                        field: format!("advisory_structural_zones[{idx}].disallowed_imports"),
                        reason: "disallowed import pattern must not be empty".to_owned(),
                    });
                }
            }
            for imp in &zone.allowed_imports {
                if imp.trim().is_empty() {
                    return Err(ConfigError::InvalidValue {
                        file: DOMAIN_TOML_PATH.to_owned(),
                        field: format!("advisory_structural_zones[{idx}].allowed_imports"),
                        reason: "allowed import pattern must not be empty".to_owned(),
                    });
                }
            }
        }

        for (idx, filter) in self.duplication_filters.iter().enumerate() {
            validate_single_glob(&format!("duplication_filters[{idx}].glob"), &filter.glob)?;
            if filter.terms.is_empty() {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: format!("duplication_filters[{idx}].terms"),
                    reason: "duplication filter must specify at least one term".to_owned(),
                });
            }
            for term in &filter.terms {
                if term.trim().is_empty() {
                    return Err(ConfigError::InvalidValue {
                        file: DOMAIN_TOML_PATH.to_owned(),
                        field: format!("duplication_filters[{idx}].terms"),
                        reason: "duplication filter term must not be empty".to_owned(),
                    });
                }
            }
        }

        for (idx, term) in self.invariant_terms.iter().enumerate() {
            if term.term.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: format!("invariant_terms[{idx}].term"),
                    reason: "invariant term must not be empty".to_owned(),
                });
            }
            if !term.weight.is_finite() || term.weight <= 0.0 {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: format!("invariant_terms[{idx}].weight"),
                    reason: format!("weight {} must be finite and > 0.0", term.weight),
                });
            }
            if matches!(term.match_mode, MatchMode::Identifier)
                && !is_valid_rust_identifier(&term.term)
            {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: format!("invariant_terms[{idx}].term"),
                    reason: format!(
                        "term {:?} with match_mode = \"identifier\" must be a valid Rust identifier",
                        term.term
                    ),
                });
            }
        }

        for (idx, marker) in self.ceremony_markers.iter().enumerate() {
            if marker.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: format!("ceremony_markers[{idx}]"),
                    reason: "ceremony marker must not be empty".to_owned(),
                });
            }
        }

        for term in &self.comment_rules.terms {
            if term.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: "comment_rules.terms".to_owned(),
                    reason: "comment term must not be empty".to_owned(),
                });
            }
        }
        for class in &self.comment_rules.context_peer_classes {
            if class.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    file: DOMAIN_TOML_PATH.to_owned(),
                    field: "comment_rules.context_peer_classes".to_owned(),
                    reason: "context peer class must not be empty".to_owned(),
                });
            }
        }

        self.diagnostic_shape.validate()?;
        Ok(())
    }

    /// Bridge `peer_classes` into a compiled [`PeerClassifier`].
    pub fn to_peer_classifier(&self) -> Result<PeerClassifier, ConfigError> {
        if self.peer_classes.is_empty() {
            return Ok(PeerClassifier::empty());
        }
        let mut buf = String::from("schema_version = 1\n");
        for rule in &self.peer_classes {
            let _ = writeln!(buf, "\n[[peer_classes]]");
            let _ = writeln!(buf, "class = {}", toml_quote(&rule.class));
            write_toml_string_array(&mut buf, "globs", &rule.globs);
        }
        PeerClassifier::from_toml(&buf).map_err(|err| ConfigError::InvalidValue {
            file: DOMAIN_TOML_PATH.to_owned(),
            field: "peer_classes".to_owned(),
            reason: err.to_string(),
        })
    }

    /// Bridge `invariant_terms` into a compiled [`InvariantCounter`].
    pub fn to_invariant_counter(&self) -> Result<InvariantCounter, ConfigError> {
        if self.invariant_terms.is_empty() {
            return Ok(InvariantCounter::empty());
        }
        let mut buf = String::from("schema_version = 1\n");
        for rule in &self.invariant_terms {
            let _ = writeln!(buf, "\n[[terms]]");
            let _ = writeln!(buf, "pattern = {}", toml_quote(&rule.term));
            let _ = writeln!(buf, "weight = {}", rule.weight);
            let _ = writeln!(buf, "match = {}", toml_quote(rule.match_mode.as_str()));
        }
        InvariantCounter::from_toml(&buf).map_err(|err| ConfigError::InvalidValue {
            file: DOMAIN_TOML_PATH.to_owned(),
            field: "invariant_terms".to_owned(),
            reason: err.to_string(),
        })
    }

    /// Bridge `ceremony_markers` into a compiled [`CeremonyCounter`].
    pub fn to_ceremony_counter(&self) -> Result<CeremonyCounter, ConfigError> {
        if self.ceremony_markers.is_empty() {
            return Ok(CeremonyCounter::empty());
        }
        let mut buf = String::from(
            "schema_version = 1\n\n[[ceremony_patterns]]\nlane = \"boundary_friction\"\nfamily = \"ceremony_markers\"\nweight = 1.0\nmatch = \"token\"\n",
        );
        write_toml_string_array(&mut buf, "patterns", &self.ceremony_markers);
        CeremonyCounter::from_toml(&buf).map_err(|err| ConfigError::InvalidValue {
            file: DOMAIN_TOML_PATH.to_owned(),
            field: "ceremony_markers".to_owned(),
            reason: err.to_string(),
        })
    }

    /// Bridge `comment_rules` into a [`CommentAnalyzer`] (using fixed built-in weights).
    pub fn to_comment_analyzer(&self) -> Result<CommentAnalyzer, ConfigError> {
        Ok(CommentAnalyzer::from_domain_rules(
            &self.comment_rules.terms,
            &self.comment_rules.context_peer_classes,
        ))
    }

    /// Bridge `advisory_structural_zones` into a compiled [`StructuralConfig`].
    ///
    /// Falls back to [`StructuralConfig::automated_defaults()`] when no explicit
    /// zones are configured.
    pub fn to_structural_config(&self) -> Result<StructuralConfig, ConfigError> {
        if self.advisory_structural_zones.is_empty() {
            return Ok(StructuralConfig::automated_defaults());
        }
        let rules: Vec<StructuralZoneRule> = self
            .advisory_structural_zones
            .iter()
            .map(|zone| StructuralZoneRule {
                name: Some(zone.name.clone()),
                imports: zone.disallowed_imports.clone(),
                paths: zone.paths.clone(),
                exempt_paths: zone.exempt_paths.clone(),
                allowed_imports: zone.allowed_imports.clone(),
            })
            .collect();
        StructuralConfig::from_toml(Some(StructuralZonesConfigToml::List(rules))).map_err(|err| {
            ConfigError::InvalidValue {
                file: DOMAIN_TOML_PATH.to_owned(),
                field: "advisory_structural_zones".to_owned(),
                reason: err,
            }
        })
    }

    /// Bridge `cross_boundary_peer_classes`, `duplication_filters`, and
    /// `advisory_structural_zones` into a compiled [`SemanticConfig`].
    pub fn to_semantic_config(&self) -> Result<SemanticConfig, ConfigError> {
        let structural = self.to_structural_config()?;
        let filters: Vec<(String, Vec<String>)> = self
            .duplication_filters
            .iter()
            .map(|rule| (rule.glob.clone(), rule.terms.clone()))
            .collect();
        SemanticConfig::from_domain(
            self.cross_boundary_peer_classes.clone(),
            &filters,
            structural,
        )
        .map_err(|err| ConfigError::InvalidValue {
            file: DOMAIN_TOML_PATH.to_owned(),
            field: "semantic".to_owned(),
            reason: err.to_string(),
        })
    }
}

fn default_cross_boundary_peer_classes() -> BTreeSet<String> {
    DEFAULT_CROSS_BOUNDARY_PEER_CLASSES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn default_comment_terms() -> BTreeSet<String> {
    DEFAULT_COMMENT_TERMS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn default_comment_context_peer_classes() -> BTreeSet<String> {
    DEFAULT_COMMENT_CONTEXT_PEER_CLASSES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

const fn default_term_weight() -> f64 {
    1.0
}

const fn default_file_loc() -> usize {
    DEFAULT_DIAGNOSTIC_FILE_LOC
}

const fn default_fn_loc() -> usize {
    DEFAULT_DIAGNOSTIC_FN_LOC
}

const fn default_nesting() -> usize {
    DEFAULT_DIAGNOSTIC_NESTING
}

fn validate_single_glob(field: &str, pattern: &str) -> Result<Glob, ConfigError> {
    if pattern.trim().is_empty() {
        return Err(ConfigError::InvalidGlob {
            file: DOMAIN_TOML_PATH.to_owned(),
            field: field.to_owned(),
            pattern: pattern.to_owned(),
            reason: "glob pattern must not be empty".to_owned(),
        });
    }
    Glob::new(pattern).map_err(|err| ConfigError::InvalidGlob {
        file: DOMAIN_TOML_PATH.to_owned(),
        field: field.to_owned(),
        pattern: pattern.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_glob_list(field: &str, patterns: &[String]) -> Result<(), ConfigError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = validate_single_glob(field, pattern)?;
        builder.add(glob);
    }
    builder.build().map_err(|err| ConfigError::InvalidGlob {
        file: DOMAIN_TOML_PATH.to_owned(),
        field: field.to_owned(),
        pattern: patterns.join(", "),
        reason: err.to_string(),
    })?;
    Ok(())
}

fn is_valid_rust_identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first == b'_' || first.is_ascii_alphabetic()) {
        return false;
    }
    bytes.all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

fn write_toml_string_array(buf: &mut String, key: &str, items: &[String]) {
    let _ = write!(buf, "{key} = [");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            buf.push_str(", ");
        }
        buf.push_str(&toml_quote(item));
    }
    buf.push_str("]\n");
}
