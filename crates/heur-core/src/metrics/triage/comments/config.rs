//! TOML configuration loading and validation for [`super::CommentAnalyzer`].

use super::{CommentAnalyzer, TermRule, COMMENTS_TOML_SCHEMA_VERSION};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

impl CommentAnalyzer {
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let parsed: CommentsToml =
            toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        if parsed.schema_version != COMMENTS_TOML_SCHEMA_VERSION {
            return Err(ConfigError::SchemaVersion {
                got: parsed.schema_version,
                want: COMMENTS_TOML_SCHEMA_VERSION,
            });
        }
        let mut out = Self::default();
        if !parsed.terms.is_empty() {
            out.terms = parse_term_rules(parsed.terms)?;
        }
        out.apply_scoring_and_context(parsed.scoring, parsed.context)?;
        out.apply_grades(parsed.grades)?;
        Ok(out)
    }

    fn apply_scoring_and_context(
        &mut self,
        scoring: ScoringToml,
        context: ContextToml,
    ) -> Result<(), ConfigError> {
        if let Some(v) = scoring.doc_weight {
            validate_positive("scoring.doc_weight", v)?;
            self.doc_weight = v;
        }
        if let Some(v) = scoring.inline_weight {
            validate_positive("scoring.inline_weight", v)?;
            self.inline_weight = v;
        }
        if let Some(v) = context.multiplier {
            validate_positive("context.multiplier", v)?;
            self.context_multiplier = v;
        }
        if let Some(classes) = context.peer_classes {
            self.context_peer_classes = classes
                .into_iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
        }
        Ok(())
    }

    fn apply_grades(&mut self, grades: GradesToml) -> Result<(), ConfigError> {
        if let Some(v) = grades.min_sloc {
            self.min_sloc = v;
        }
        if let Some(v) = grades.min_evidence_hits {
            self.min_evidence_hits = v;
        }
        if let Some(v) = grades.a_density {
            validate_non_negative("grades.a_density", v)?;
            self.grade_a_density = v;
        }
        if let Some(v) = grades.b_density {
            validate_non_negative("grades.b_density", v)?;
            self.grade_b_density = v;
        }
        if let Some(v) = grades.c_density {
            validate_non_negative("grades.c_density", v)?;
            self.grade_c_density = v;
        }
        if !(self.grade_a_density >= self.grade_b_density
            && self.grade_b_density >= self.grade_c_density)
        {
            return Err(ConfigError::InvalidValue(
                "grade density thresholds must satisfy A >= B >= C".into(),
            ));
        }
        Ok(())
    }

    /// Construct a `CommentAnalyzer` directly from `.heur/domain.toml`'s
    /// `comment_rules` vocabulary (using fixed built-in math weights).
    pub fn from_domain_rules(
        terms: &BTreeSet<String>,
        context_peer_classes: &BTreeSet<String>,
    ) -> Self {
        let mut sorted_terms: Vec<TermRule> = terms
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .map(|term| TermRule { term, weight: 1.0 })
            .collect();
        sorted_terms.sort_by(|a, b| a.term.cmp(&b.term));
        let context_peer_classes = context_peer_classes
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        let defaults = Self::default();
        Self {
            terms: sorted_terms,
            context_peer_classes,
            ..defaults
        }
    }
}

fn parse_term_rules(terms: BTreeMap<String, f64>) -> Result<Vec<TermRule>, ConfigError> {
    let mut out = Vec::with_capacity(terms.len());
    for (term, weight) in terms {
        let term = term.trim().to_ascii_lowercase();
        if term.is_empty() {
            return Err(ConfigError::InvalidValue("empty contract term".into()));
        }
        validate_positive("term weight", weight)?;
        out.push(TermRule { term, weight });
    }
    Ok(out)
}

fn validate_positive(name: &str, value: f64) -> Result<(), ConfigError> {
    if value.is_finite() && value > 0.0 {
        Ok(())
    } else {
        Err(ConfigError::InvalidValue(format!(
            "{name} must be finite and greater than zero"
        )))
    }
}

fn validate_non_negative(name: &str, value: f64) -> Result<(), ConfigError> {
    if value.is_finite() && value >= 0.0 {
        Ok(())
    } else {
        Err(ConfigError::InvalidValue(format!(
            "{name} must be finite and non-negative"
        )))
    }
}

#[derive(Debug, Deserialize)]
struct CommentsToml {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    terms: BTreeMap<String, f64>,
    #[serde(default)]
    scoring: ScoringToml,
    #[serde(default)]
    context: ContextToml,
    #[serde(default)]
    grades: GradesToml,
}

#[derive(Debug, Default, Deserialize)]
struct ScoringToml {
    doc_weight: Option<f64>,
    inline_weight: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
struct ContextToml {
    multiplier: Option<f64>,
    peer_classes: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
struct GradesToml {
    min_sloc: Option<u64>,
    min_evidence_hits: Option<u64>,
    a_density: Option<f64>,
    b_density: Option<f64>,
    c_density: Option<f64>,
}

fn default_schema_version() -> u32 {
    COMMENTS_TOML_SCHEMA_VERSION
}

#[derive(Debug, Clone)]
pub enum ConfigError {
    Parse(String),
    SchemaVersion { got: u32, want: u32 },
    InvalidValue(String),
    Io { path: String, reason: String },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "comments.toml parse: {e}"),
            Self::SchemaVersion { got, want } => {
                write!(f, "comments.toml schema_version {got}, expected {want}")
            }
            Self::InvalidValue(e) => write!(f, "comments.toml invalid value: {e}"),
            Self::Io { path, reason } => write!(f, "read {path}: {reason}"),
        }
    }
}

impl std::error::Error for ConfigError {}
