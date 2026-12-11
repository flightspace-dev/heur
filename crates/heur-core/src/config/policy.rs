//! `.heur/policy.toml` — Lockable via `CODEOWNERS`; 100% canonicalized into
//! [`PolicySnapshot`](super::PolicySnapshot) with zero ungated carve-outs
//! (`[[HE1109]]` Part I §4 & Part II §3).

use super::policy_diff::PolicySnapshot;
use super::{ConfigError, CONFIG_SCHEMA_VERSION, POLICY_TOML_NAME, POLICY_TOML_PATH};
use crate::catalog::{DetectorCatalog, Tier};
use crate::cfg::ProductionFilter;
use crate::metrics::assurance::AssuranceConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Component, Path};

/// Default minimum reachable-source coverage percentage (`0.0..=100.0`).
pub const DEFAULT_COVERAGE_FLOOR: f64 = 80.0;

/// Named workflow stage in `[tiers]` (`--stage fast|full`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyStage {
    #[serde(alias = "Fast")]
    Fast,
    #[serde(alias = "Full")]
    Full,
}

impl PolicyStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Full => "full",
        }
    }
}

impl fmt::Display for PolicyStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for PolicyStage {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fast" => Ok(Self::Fast),
            "full" => Ok(Self::Full),
            other => Err(format!("unknown stage `{other}` (valid: fast, full)")),
        }
    }
}

/// Baseline-anchored suppression gating strictness (`Off < HazardOnly < All`).
///
/// Ordered from weakest to strongest so `current < baseline` detects a relaxation
/// and `current > baseline` detects a tightening.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionGateMode {
    #[serde(alias = "Off")]
    Off,
    #[default]
    #[serde(alias = "HazardOnly")]
    HazardOnly,
    #[serde(alias = "All")]
    All,
}

impl SuppressionGateMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::HazardOnly => "hazard_only",
            Self::All => "all",
        }
    }
}

impl fmt::Display for SuppressionGateMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Named workflow stage tier sets (`[tiers]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierStagesConfig {
    pub fast: Vec<Tier>,
    pub full: Vec<Tier>,
}

impl Default for TierStagesConfig {
    fn default() -> Self {
        Self {
            fast: default_fast_tiers(),
            full: default_full_tiers(),
        }
    }
}

/// Gate enforcement switches and thresholds (`[gate]`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatePolicyConfig {
    pub fail_on_new_denies: bool,
    pub fail_on_new_hazards: bool,
    pub fail_on_new_anti_gaming: bool,
    pub fail_on_expired_exemptions: bool,
    pub suppression_gate: SuppressionGateMode,
    pub coverage_floor: f64,
}

impl Default for GatePolicyConfig {
    fn default() -> Self {
        Self {
            fail_on_new_denies: true,
            fail_on_new_hazards: true,
            fail_on_new_anti_gaming: true,
            fail_on_expired_exemptions: true,
            suppression_gate: SuppressionGateMode::HazardOnly,
            coverage_floor: DEFAULT_COVERAGE_FLOOR,
        }
    }
}

/// External Clippy JSON hazard ingestion policy (`[clippy_ingest]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClippyIngestPolicy {
    /// Enables built-in `guard_hazards` + safety/correctness `api_hygiene` hazard set.
    #[serde(default = "default_true")]
    pub use_defaults: bool,
    /// Additive gated Clippy lints; rejects `DiagnosticShape` lints fail-closed.
    #[serde(default)]
    pub lints: Vec<String>,
}

impl Default for ClippyIngestPolicy {
    fn default() -> Self {
        Self {
            use_defaults: true,
            lints: Vec::new(),
        }
    }
}

impl ClippyIngestPolicy {
    /// Effective canonical set of gated Clippy hazard lints (`"clippy::<name>"`).
    pub fn effective_hazard_lints(&self) -> BTreeSet<String> {
        let catalog = DetectorCatalog::global();
        let mut lints = BTreeSet::new();
        if self.use_defaults {
            for lint in catalog.clippy_hazard_lints() {
                lints.insert(lint.to_owned());
            }
        }
        for lint in &self.lints {
            if let Ok(canonical) = catalog.validate_clippy_ingest_lint(lint) {
                lints.insert(canonical);
            }
        }
        lints
    }
}

/// Exclusions that suppress or mask gated detectors (`[exclusions]`).
///
/// Adding any entry weakens policy (`PolicyDiff::Relaxed`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExclusionPolicyConfig {
    #[serde(default)]
    pub dev_only_features: Vec<String>,
    #[serde(default)]
    pub justification_comment_markers: Vec<String>,
}

/// Vocabulary and path lists that control gated Invariant Plane triggers (`[trigger_lists]`).
///
/// - Removing from `durability_hints`, `blocking_callees`, or `unbounded_channel_paths`
///   weakens policy (`PolicyDiff::Relaxed`).
/// - Adding to `application_libraries` opts crates out of `public_error_api` and
///   weakens policy (`PolicyDiff::Relaxed`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerListConfig {
    #[serde(default)]
    pub durability_hints: Vec<String>,
    #[serde(default)]
    pub blocking_callees: Vec<String>,
    #[serde(default)]
    pub unbounded_channel_paths: Vec<String>,
    #[serde(default)]
    pub application_libraries: Vec<String>,
}

/// `.heur/policy.toml` — lockable via `CODEOWNERS`; 100% canonicalized into [`PolicySnapshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Required schema version; must equal `2`.
    pub schema_version: u32,
    pub tiers: TierStagesConfig,
    pub gate: GatePolicyConfig,
    #[serde(default)]
    pub clippy_ingest: ClippyIngestPolicy,
    #[serde(default)]
    pub exclusions: ExclusionPolicyConfig,
    #[serde(default)]
    pub trigger_lists: TriggerListConfig,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self::default_v2()
    }
}

impl PolicyConfig {
    /// Built-in fail-closed schema v2 default policy.
    pub fn default_v2() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            tiers: TierStagesConfig::default(),
            gate: GatePolicyConfig::default(),
            clippy_ingest: ClippyIngestPolicy::default(),
            exclusions: ExclusionPolicyConfig::default(),
            trigger_lists: TriggerListConfig::default(),
        }
    }

    /// Parse, validate, and normalize a `.heur/policy.toml` document fail-closed.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let raw: toml::Value = toml::from_str(text).map_err(|err| ConfigError::Parse {
            file: POLICY_TOML_PATH.to_owned(),
            reason: err.to_string(),
        })?;
        if let Some(version) = raw.get("schema_version").and_then(toml::Value::as_integer) {
            let got = u32::try_from(version).unwrap_or(u32::MAX);
            if got != CONFIG_SCHEMA_VERSION {
                return Err(ConfigError::SchemaVersion {
                    file: POLICY_TOML_PATH.to_owned(),
                    got,
                    want: CONFIG_SCHEMA_VERSION,
                });
            }
        }
        let mut parsed: Self = toml::from_str(text).map_err(|err| ConfigError::Parse {
            file: POLICY_TOML_PATH.to_owned(),
            reason: err.to_string(),
        })?;
        parsed.validate()?;
        parsed.normalize_in_place()?;
        Ok(parsed)
    }

    /// Load and validate `policy.toml` from `heur_dir` (e.g. `<workspace>/.heur`).
    ///
    /// Missing `policy.toml` returns `Ok(Self::default_v2())`.
    pub fn load_from_dir(heur_dir: &Path) -> Result<Self, ConfigError> {
        let path = heur_dir.join(POLICY_TOML_NAME);
        match std::fs::read_to_string(&path) {
            Ok(text) => Self::from_toml(&text),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default_v2()),
            Err(err) => Err(ConfigError::Io {
                path: path.display().to_string(),
                reason: err.to_string(),
            }),
        }
    }

    /// Load and validate an explicit `policy.toml` file path (errors if missing).
    pub fn load_file(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|err| ConfigError::Io {
            path: path.display().to_string(),
            reason: err.to_string(),
        })?;
        Self::from_toml(&text)
    }

    /// Validate all invariants of `PolicyConfig` fail-closed.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::SchemaVersion {
                file: POLICY_TOML_PATH.to_owned(),
                got: self.schema_version,
                want: CONFIG_SCHEMA_VERSION,
            });
        }

        if self.tiers.fast.is_empty() {
            return Err(ConfigError::InvalidValue {
                file: POLICY_TOML_PATH.to_owned(),
                field: "tiers.fast".to_owned(),
                reason: "must contain at least one tier".to_owned(),
            });
        }
        if self.tiers.full.is_empty() {
            return Err(ConfigError::InvalidValue {
                file: POLICY_TOML_PATH.to_owned(),
                field: "tiers.full".to_owned(),
                reason: "must contain at least one tier".to_owned(),
            });
        }

        validate_coverage_floor(self.gate.coverage_floor)?;

        let catalog = DetectorCatalog::global();
        for lint in &self.clippy_ingest.lints {
            catalog.validate_clippy_ingest_lint(lint).map_err(|error| {
                ConfigError::InvalidClippyIngestLint {
                    lint: lint.clone(),
                    error,
                }
            })?;
        }

        validate_non_empty_entries(
            "exclusions.dev_only_features",
            &self.exclusions.dev_only_features,
        )?;
        validate_non_empty_entries(
            "exclusions.justification_comment_markers",
            &self.exclusions.justification_comment_markers,
        )?;
        validate_non_empty_entries(
            "trigger_lists.durability_hints",
            &self.trigger_lists.durability_hints,
        )?;
        validate_non_empty_entries(
            "trigger_lists.blocking_callees",
            &self.trigger_lists.blocking_callees,
        )?;
        validate_channel_paths(&self.trigger_lists.unbounded_channel_paths)?;
        validate_non_empty_entries(
            "trigger_lists.application_libraries",
            &self.trigger_lists.application_libraries,
        )?;

        Ok(())
    }

    fn normalize_in_place(&mut self) -> Result<(), ConfigError> {
        if self.gate.coverage_floor == 0.0 {
            self.gate.coverage_floor = 0.0;
        }
        let catalog = DetectorCatalog::global();
        for lint in &mut self.clippy_ingest.lints {
            *lint = catalog.validate_clippy_ingest_lint(lint).map_err(|error| {
                ConfigError::InvalidClippyIngestLint {
                    lint: lint.clone(),
                    error,
                }
            })?;
        }
        Ok(())
    }

    /// Return the configured tiers for the given workflow stage.
    pub fn tiers_for_stage(&self, stage: PolicyStage) -> &[Tier] {
        match stage {
            PolicyStage::Fast => &self.tiers.fast,
            PolicyStage::Full => &self.tiers.full,
        }
    }

    /// Canonicalize 100% of this policy into a deterministic [`PolicySnapshot`].
    pub fn to_snapshot(&self) -> PolicySnapshot {
        PolicySnapshot::from_policy(self)
    }

    /// Build a [`ProductionFilter`] honoring `exclusions.dev_only_features`.
    pub fn to_production_filter(&self) -> ProductionFilter {
        ProductionFilter::new(self.exclusions.dev_only_features.iter().cloned())
    }

    /// Bridge `[exclusions]` into [`AssuranceConfig`] while keeping all 11 retired
    /// heuristic knobs at their built-in defaults (`[[HE1109]]` Part II §3).
    pub fn to_assurance_config(&self) -> AssuranceConfig {
        AssuranceConfig {
            dev_only_features: self.exclusions.dev_only_features.clone(),
            justification_comment_markers: self.exclusions.justification_comment_markers.clone(),
            ..AssuranceConfig::default()
        }
    }
}

/// Validate `gate.coverage_floor`: finite percentage in `0.0..=100.0`,
/// rejecting fraction-shaped `(0.0, 1.0)` values (e.g. `0.8` instead of `80.0`).
pub fn validate_coverage_floor(floor: f64) -> Result<(), ConfigError> {
    if !floor.is_finite() || !(0.0..=100.0).contains(&floor) {
        return Err(ConfigError::InvalidValue {
            file: POLICY_TOML_PATH.to_owned(),
            field: "gate.coverage_floor".to_owned(),
            reason: format!("{floor} is out of range; expected finite percentage in 0.0..=100.0"),
        });
    }
    if floor > 0.0 && floor < 1.0 {
        return Err(ConfigError::InvalidValue {
            file: POLICY_TOML_PATH.to_owned(),
            field: "gate.coverage_floor".to_owned(),
            reason: format!(
                "{floor} looks like a fraction; expected percentage in 0.0..=100.0 (e.g. 80.0 for 80%)"
            ),
        });
    }
    Ok(())
}

fn validate_non_empty_entries(field: &str, entries: &[String]) -> Result<(), ConfigError> {
    for (idx, entry) in entries.iter().enumerate() {
        if entry.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                file: POLICY_TOML_PATH.to_owned(),
                field: format!("{field}[{idx}]"),
                reason: "entry must not be empty".to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_channel_paths(paths: &[String]) -> Result<(), ConfigError> {
    for (idx, prefix) in paths.iter().enumerate() {
        let path = Path::new(prefix);
        if prefix.trim().is_empty()
            || path.is_absolute()
            || path
                .components()
                .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(ConfigError::InvalidValue {
                file: POLICY_TOML_PATH.to_owned(),
                field: format!("trigger_lists.unbounded_channel_paths[{idx}]"),
                reason: format!(
                    "path must be a non-empty relative prefix without `..`: {prefix:?}"
                ),
            });
        }
    }
    Ok(())
}

const fn default_true() -> bool {
    true
}

fn default_fast_tiers() -> Vec<Tier> {
    vec![Tier::T0, Tier::T1]
}

fn default_full_tiers() -> Vec<Tier> {
    vec![Tier::T0, Tier::T1, Tier::T2]
}
