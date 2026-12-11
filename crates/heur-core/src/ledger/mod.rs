//! Layer A immutable `ObservationLedger` (schema version `2`), `BaselineV2`,
//! and the `EvidenceGrade` non-downgrade firewall (`[[HE1109]]` Part I §§1–2, 6,
//! Part II §§4–5, Phase 4 Item 19).
//!
//! All Layer A records carry absolute, local, provenance-stamped facts with
//! zero workspace-relative percentiles and zero mutable display weights.
//! Baselines, longitudinal history, gate evaluation, and Layer B lenses read
//! exclusively from this plane.

pub mod aggregate;
pub mod baseline;
pub mod classify;

#[cfg(test)]
mod tests;

pub use crate::source::MeasurementState;
pub use crate::wire::DiagnosticShapeItem;
pub use aggregate::{
    aggregate_invocations_dir, build_observation_ledger, cap_finding_evidence, partition_findings,
    partition_findings_with_shapes, validate_invocation_schema, LedgerBuildInput,
    PartitionedFindings,
};
pub use baseline::{
    ApprovedSuppression, ApprovedSuppressionKind, BaselineEntryV2, BaselineError, BaselineV2,
    MergeStatsV2, BASELINE_SCHEMA_VERSION,
};
pub use classify::{
    classify_with_resolved, evaluate_disappearance, Ambiguity, ClassificationV2, ClassifiedStatus,
    ClassifiedV2, UnverifiedDisappearance, UnverifiedReason,
};

use crate::catalog::{DetectorPlane, EvidenceGrade, Tier, LINT_SET_VERSION};
use crate::metrics::weights::{
    axis_weight, confidence_weight, context_multiplier, excess_multiplier, severity_weight,
};
use crate::passes::t0::SuppressionSite;
use crate::wire::finding::Finding;
use crate::wire::{FileSloc, FnShape};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

/// Default relative directory holding per-run artifacts (`.heur/out/runs`).
pub const DEFAULT_RUN_DIR_ROOT: &str = ".heur/out/runs";

/// Schema version stamped on Layer A [`ObservationLedger`] and
/// [`ComparabilityTuple`] documents (`[[HE1109]]` Part II §§4–5).
pub const LEDGER_SCHEMA_VERSION: u32 = 2;

/// Hard serialized JSON byte cap per finding evidence payload (`4 KB`).
pub const EVIDENCE_MAX_BYTES: usize = 4_096;

/// Provenance record for an external static-analysis artifact ingested by `heur`
/// (e.g. `cargo clippy --message-format=json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalArtifactProvenance {
    /// External tool identifier (e.g. `"clippy"`).
    pub tool: String,
    /// Path to the ingested artifact file.
    pub source_path: String,
    /// Last-modified timestamp of the artifact in Unix epoch seconds.
    pub mtime_unix_secs: u64,
    /// Git `HEAD` SHA observed when the artifact was ingested, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_head_sha: Option<String>,
    /// `true` iff the artifact passed sidecar & freshness verification and may
    /// grant verified `Resolved` credit for its listed `lints_enabled`.
    #[serde(default)]
    pub verified: bool,
    /// Normalized `clippy::<name>` lint names verified as enabled for this artifact.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lints_enabled: Vec<String>,
    /// Normalized workspace-relative directory prefixes of workspace crates
    /// observed in production `compiler-artifact` / `compiler-message` records
    /// (`""` or `"."` = workspace root crate).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compiled_roots: Vec<String>,
    /// All normalized workspace member crate roots known at ingestion time
    /// (`""` = workspace root package). Used to identify the deepest owning
    /// crate for a path so compiling only a parent/root crate (`""`) cannot
    /// claim coverage over uncompiled member crates or nested packages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspace_roots: Vec<String>,
}

fn normalize_crate_root(root: &str) -> String {
    let normalized = crate::path_identity::normalize(root);
    let trimmed = normalized.trim_end_matches('/');
    if trimmed == "." {
        String::new()
    } else {
        trimmed.to_string()
    }
}

fn crate_root_contains_path(norm_root: &str, normalized_path: &str) -> bool {
    if normalized_path.is_empty()
        || normalized_path.starts_with('/')
        || normalized_path == ".."
        || normalized_path.starts_with("../")
    {
        return false;
    }
    if norm_root.is_empty() {
        true
    } else {
        normalized_path == norm_root || normalized_path.starts_with(&format!("{norm_root}/"))
    }
}

impl ExternalArtifactProvenance {
    /// Returns `true` iff the crate owning `rel_path` is present in
    /// `self.compiled_roots`.
    ///
    /// When `self.workspace_roots` is populated, ownership is resolved by the
    /// **deepest (longest-prefix)** workspace member root containing `rel_path`,
    /// so a root-package artifact (`""`) covers only files owned by the root
    /// package and NEVER covers uncompiled member crates or nested packages.
    ///
    /// Returns `false` fail-closed whenever `compiled_roots` is empty.
    pub fn covers_path(&self, rel_path: &str) -> bool {
        if self.compiled_roots.is_empty() {
            return false;
        }
        let normalized = crate::path_identity::normalize(rel_path);
        if !self.workspace_roots.is_empty() {
            let owning_root = self
                .workspace_roots
                .iter()
                .map(|r| normalize_crate_root(r))
                .filter(|norm_root| crate_root_contains_path(norm_root, &normalized))
                .max_by_key(String::len);
            let Some(owning_root) = owning_root else {
                return false;
            };
            return self
                .compiled_roots
                .iter()
                .any(|compiled| normalize_crate_root(compiled) == owning_root);
        }
        self.compiled_roots.iter().any(|root| {
            let norm_root = normalize_crate_root(root);
            crate_root_contains_path(&norm_root, &normalized)
        })
    }
}

fn default_policy_snapshot() -> serde_json::Value {
    serde_json::Value::Object(serde_json::Map::new())
}

/// Complete provenance tuple stamped on every Layer A [`ObservationLedger`]
/// and [`BaselineV2`] (`[[HE1109]]` Part II §5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComparabilityTuple {
    /// Must equal [`LEDGER_SCHEMA_VERSION`] (`2`); validated fail-closed on load.
    pub schema_version: u32,
    /// `heur` package version (`CARGO_PKG_VERSION`).
    pub heur_version: String,
    /// Build-time git revision from `.cargo_vcs_info.json` or `git rev-parse`,
    /// or `None` on a raw source tarball.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heur_git_sha: Option<String>,
    /// Independent detector-set version (`crate::catalog::LINT_SET_VERSION`).
    pub lint_set_version: String,
    /// Build-time `rustc -vV` reported by `heur-hir --version --json` for `T2` runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rustc_version_verbose: Option<String>,
    /// Wrapped compiler command when `T2` ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_command: Option<Vec<String>>,
    /// Active Cargo feature flags observed for this run.
    #[serde(default)]
    pub feature_flags: Vec<String>,
    /// Effective `RUSTFLAGS` stamped for auditability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rustflags: Option<String>,
    /// Repository git `HEAD` SHA observed at run time, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_head_sha: Option<String>,
    /// Provenance of any external static artifacts ingested during this run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_artifacts: Vec<ExternalArtifactProvenance>,
    /// Canonical JSON representation of `.heur/policy.toml` (`config::PolicySnapshot`).
    #[serde(default = "default_policy_snapshot")]
    pub policy_snapshot: serde_json::Value,
}

impl ComparabilityTuple {
    /// Construct a [`ComparabilityTuple`] stamped with the current build's
    /// schema version, `heur` version, `HEUR_GIT_SHA`, and `LINT_SET_VERSION`.
    pub fn current(policy_snapshot: serde_json::Value) -> Self {
        Self {
            schema_version: LEDGER_SCHEMA_VERSION,
            heur_version: env!("CARGO_PKG_VERSION").to_string(),
            heur_git_sha: option_env!("BUILD_GIT_SHA")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            lint_set_version: LINT_SET_VERSION.to_string(),
            rustc_version_verbose: None,
            wrapped_command: None,
            feature_flags: Vec::new(),
            rustflags: None,
            repo_head_sha: None,
            external_artifacts: Vec::new(),
            policy_snapshot,
        }
    }

    /// Fail-closed validation that `self.schema_version == LEDGER_SCHEMA_VERSION`.
    pub fn validate(&self) -> Result<(), LedgerError> {
        if self.schema_version != LEDGER_SCHEMA_VERSION {
            return Err(LedgerError::UnsupportedSchemaVersion {
                context: "comparability_tuple".to_string(),
                got: self.schema_version,
                want: LEDGER_SCHEMA_VERSION,
            });
        }
        Ok(())
    }

    /// Returns `true` iff an external artifact for `tool` (e.g. `"clippy"`)
    /// was ingested into this run.
    pub fn has_external_artifact(&self, tool: &str) -> bool {
        self.external_artifacts
            .iter()
            .any(|artifact| artifact.tool == tool)
    }

    /// Returns `true` iff a verified external artifact for `tool` (e.g. `"clippy"`)
    /// was ingested into this run.
    pub fn has_verified_external_artifact(&self, tool: &str) -> bool {
        self.external_artifacts
            .iter()
            .any(|artifact| artifact.tool == tool && artifact.verified)
    }

    /// Returns `true` iff a verified external artifact for `tool` (e.g. `"clippy"`)
    /// was ingested, explicitly enabled `lint` (e.g. `"clippy::unwrap_used"`), AND
    /// compiled the workspace crate covering `entry_path`.
    pub fn has_verified_external_lint(&self, tool: &str, lint: &str, entry_path: &str) -> bool {
        self.external_artifacts.iter().any(|artifact| {
            artifact.tool == tool
                && artifact.verified
                && artifact.lints_enabled.iter().any(|enabled| enabled == lint)
                && artifact.covers_path(entry_path)
        })
    }

    /// Returns `true` iff `self.feature_flags` is a semantic superset of
    /// `baseline_features` (preventing feature-hiding gaming under
    /// `--require-improvement` and `heur baseline merge`).
    ///
    /// - Dropping `--all-features` is a regression.
    /// - Adding `--no-default-features` when baseline used default features is a
    ///   regression unless `--all-features` or explicit `"default"` is active.
    /// - Unless `--all-features` is active, every explicit feature in
    ///   `baseline_features` must remain present in `self.feature_flags`.
    pub fn is_feature_superset_of(&self, baseline_features: &[String]) -> bool {
        let base_no_default = baseline_features
            .iter()
            .any(|f| f == "--no-default-features");
        let cur_no_default = self
            .feature_flags
            .iter()
            .any(|f| f == "--no-default-features");
        let base_all = baseline_features.iter().any(|f| f == "--all-features");
        let cur_all = self.feature_flags.iter().any(|f| f == "--all-features");

        if base_all && !cur_all {
            return false;
        }
        if !base_no_default && cur_no_default && !cur_all {
            let explicit_default = self.feature_flags.iter().any(|f| f == "default");
            if !explicit_default {
                return false;
            }
        }
        if cur_all {
            return true;
        }
        let active: BTreeSet<&str> = self
            .feature_flags
            .iter()
            .map(String::as_str)
            .filter(|f| *f != "--no-default-features" && *f != "--all-features")
            .collect();
        baseline_features
            .iter()
            .map(String::as_str)
            .filter(|f| *f != "--no-default-features" && *f != "--all-features")
            .all(|flag| active.contains(flag))
    }
}

/// Per-tier execution and coverage receipt (`[[HE1109]]` Part II §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierReceipt {
    pub tier: Tier,
    pub state: MeasurementState,
    pub files_measured: usize,
    pub files_total: usize,
    /// Normalized workspace-relative paths skipped when `state == Degraded`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_files: Vec<String>,
    pub duration_ms: u64,
    /// Compiler invocation count (`> 0` required when `tier == T2 && state == Measured`).
    pub invocation_count: usize,
}

impl TierReceipt {
    /// Measured coverage ratio (`files_measured / files_total`), or `None`
    /// when `files_total == 0`.
    pub fn coverage_ratio(&self) -> Option<f64> {
        if self.files_total == 0 {
            None
        } else {
            Some(self.files_measured as f64 / self.files_total as f64)
        }
    }

    /// Returns `true` iff `path` (after path normalization) appears in
    /// `self.skipped_files`.
    pub fn is_file_skipped(&self, path: &str) -> bool {
        let normalized = crate::path_identity::normalize(path);
        self.skipped_files
            .iter()
            .any(|skipped| crate::path_identity::normalize(skipped) == normalized)
    }

    /// Returns `true` iff this tier executed with sufficient coverage to verify
    /// findings in `path`.
    ///
    /// - `T2` requires `invocation_count > 0` in addition to `Measured` or `Degraded`.
    /// - `Degraded` tiers verify every path NOT present in `skipped_files`.
    /// - `Skipped`, `Unverified`, and `Failed` tiers never verify disappearances.
    pub fn verifies_path(&self, path: &str) -> bool {
        if self.tier == Tier::T2 && self.invocation_count == 0 {
            return false;
        }
        match &self.state {
            MeasurementState::Measured => true,
            MeasurementState::Degraded { .. } => !self.is_file_skipped(path),
            MeasurementState::Unverified { .. }
            | MeasurementState::Skipped { .. }
            | MeasurementState::Failed { .. } => false,
        }
    }

    /// Returns `true` iff this tier actually executed (`Measured` or `Degraded`,
    /// with `invocation_count > 0` for `T2`).
    pub fn is_active_measurement(&self) -> bool {
        if self.tier == Tier::T2 && self.invocation_count == 0 {
            return false;
        }
        matches!(
            self.state,
            MeasurementState::Measured | MeasurementState::Degraded { .. }
        )
    }
}

/// Transparent local risk-weight factor breakdown for a finding.
///
/// Computed strictly from local finding attributes (zero workspace-relative
/// percentiles and zero mutable display weights).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    pub severity_weight: f64,
    pub axis_weight: f64,
    pub context_multiplier: f64,
    pub confidence_weight: f64,
    pub excess_multiplier: f64,
    pub total: f64,
}

impl ScoreBreakdown {
    /// Compute the deterministic multiplicative breakdown for `finding`.
    pub fn from_finding(finding: &Finding) -> Self {
        let sev = severity_weight(finding.severity);
        let axis = axis_weight(finding.axis);
        let ctx = context_multiplier(finding.enclosing_owner.as_ref(), &finding.local_context);
        let conf = confidence_weight(finding);
        let excess = excess_multiplier(finding.excess.as_ref());
        let total = sev * axis * ctx * conf * excess;
        Self {
            severity_weight: sev,
            axis_weight: axis,
            context_multiplier: ctx,
            confidence_weight: conf,
            excess_multiplier: excess,
            total,
        }
    }
}

/// Layer A finding envelope stamped with detector provenance, evidence grade,
/// per-rule revision, plane, bounded evidence (`<= 4,096` bytes), and local
/// score breakdown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerFinding {
    pub finding: Finding,
    pub detector_id: String,
    pub evidence_grade: EvidenceGrade,
    pub rule_revision: u32,
    pub plane: DetectorPlane,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_breakdown: Option<ScoreBreakdown>,
}

impl LedgerFinding {
    /// Construct a [`LedgerFinding`] while enforcing the `4 KB` evidence cap
    /// on both `self.evidence` and `self.finding.evidence`.
    pub fn new(
        mut finding: Finding,
        detector_id: impl Into<String>,
        evidence_grade: EvidenceGrade,
        rule_revision: u32,
        plane: DetectorPlane,
        evidence: Option<serde_json::Value>,
        score_breakdown: Option<ScoreBreakdown>,
    ) -> Self {
        finding.path = crate::path_identity::normalize(&finding.path);
        let raw_evidence = evidence.or_else(|| finding.evidence.take());
        let capped = cap_finding_evidence(raw_evidence);
        finding.evidence = capped.clone();
        Self {
            finding,
            detector_id: detector_id.into(),
            evidence_grade,
            rule_revision,
            plane,
            evidence: capped,
            score_breakdown,
        }
    }
}

/// Ungated Layer A raw shape facts (`[[HE1109]]` Part I §4.5 & Part II §3).
///
/// All `DiagnosticShape` signals (`file_loc_warn`, `fn_loc_warn`,
/// `deep_nesting`, `single_impl_trait`, `pass_through_function`,
/// `abstraction_without_generality`, style Clippy lints, and raw `fn_shapes`)
/// live exclusively here — ZERO findings enter `ObservationLedger.findings`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiagnosticShapeSummary {
    pub file_loc_hotspots: usize,
    pub fn_loc_hotspots: usize,
    pub nesting_hotspots: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proxy_shape_notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_loc_items: Vec<DiagnosticShapeItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fn_loc_items: Vec<DiagnosticShapeItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nesting_items: Vec<DiagnosticShapeItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fn_shapes: Vec<FnShape>,
}

impl DiagnosticShapeSummary {
    /// Returns `true` when zero diagnostic shape items, notes, or function
    /// shapes were recorded.
    pub fn is_empty(&self) -> bool {
        self.file_loc_hotspots == 0
            && self.fn_loc_hotspots == 0
            && self.nesting_hotspots == 0
            && self.proxy_shape_notes.is_empty()
            && self.file_loc_items.is_empty()
            && self.fn_loc_items.is_empty()
            && self.nesting_items.is_empty()
            && self.fn_shapes.is_empty()
    }
}

/// Layer A immutable observation ledger (schema version `2`), replacing
/// `RunReport` v1 on the JSON wire (`[[HE1109]]` Part II §4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservationLedger {
    /// Must equal [`LEDGER_SCHEMA_VERSION`] (`2`).
    pub schema_version: u32,
    pub run_id: String,
    pub generated_at: String,
    pub comparability: ComparabilityTuple,
    pub tier_receipts: Vec<TierReceipt>,
    /// Advisory and GateEligible `Invariant` findings ONLY — never
    /// `DiagnosticShape`, never `Wip`.
    pub findings: Vec<LedgerFinding>,
    /// Experimental `Wip` detector output ONLY — strictly excluded from
    /// baselines and gates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub experimental: Vec<LedgerFinding>,
    /// Canonical production suppression sites recorded by `T0`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressions: Vec<SuppressionSite>,
    /// Ungated Layer A raw shape facts.
    #[serde(default)]
    pub diagnostic_shape: DiagnosticShapeSummary,
    /// Per-file physical SLOC counts keyed by normalized workspace-relative path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub per_file_sloc: BTreeMap<String, FileSloc>,
    /// Touched files from `--since <ref>`, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub touched_files: Vec<String>,
    /// Git reference passed to `--since`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ref: Option<String>,
    /// Optional absolute assurance/semantic facts (zero relative percentiles,
    /// zero mutable display weights).
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub metrics_snapshot: serde_json::Value,
}

impl ObservationLedger {
    /// Fail-closed JSON deserialization validating `schema_version == 2` and
    /// `comparability.schema_version == 2`.
    pub fn from_json(raw: &str) -> Result<Self, LedgerError> {
        let value: serde_json::Value =
            serde_json::from_str(raw).map_err(|err| LedgerError::InvalidJson {
                message: err.to_string(),
            })?;
        if let Some(version) = value.get("schema_version").and_then(|v| v.as_u64()) {
            let got = u32::try_from(version).unwrap_or(u32::MAX);
            if got != LEDGER_SCHEMA_VERSION {
                return Err(LedgerError::UnsupportedSchemaVersion {
                    context: "observation_ledger".to_string(),
                    got,
                    want: LEDGER_SCHEMA_VERSION,
                });
            }
        }
        let ledger: Self =
            serde_json::from_value(value).map_err(|err| LedgerError::InvalidJson {
                message: err.to_string(),
            })?;
        ledger.validate()?;
        Ok(ledger)
    }

    /// Load and validate an [`ObservationLedger`] from disk.
    pub fn load(path: &Path) -> Result<Self, LedgerError> {
        let raw = std::fs::read_to_string(path).map_err(|err| LedgerError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        Self::from_json(&raw)
    }

    /// Serialize this ledger as deterministic pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, LedgerError> {
        serde_json::to_string_pretty(self).map_err(|err| LedgerError::InvalidJson {
            message: err.to_string(),
        })
    }

    /// Fail-closed schema validation for an in-memory [`ObservationLedger`].
    pub fn validate(&self) -> Result<(), LedgerError> {
        if self.schema_version != LEDGER_SCHEMA_VERSION {
            return Err(LedgerError::UnsupportedSchemaVersion {
                context: "observation_ledger".to_string(),
                got: self.schema_version,
                want: LEDGER_SCHEMA_VERSION,
            });
        }
        if self.comparability.schema_version != LEDGER_SCHEMA_VERSION {
            return Err(LedgerError::ComparabilityVersionMismatch {
                ledger_version: self.schema_version,
                comparability_version: self.comparability.schema_version,
            });
        }
        Ok(())
    }

    /// Look up the [`TierReceipt`] recorded for `tier`, if present.
    pub fn tier_receipt(&self, tier: Tier) -> Option<&TierReceipt> {
        self.tier_receipts
            .iter()
            .find(|receipt| receipt.tier == tier)
    }
}

/// Fail-closed error type for Layer A [`ObservationLedger`] loading and
/// aggregation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    UnsupportedSchemaVersion {
        context: String,
        got: u32,
        want: u32,
    },
    ComparabilityVersionMismatch {
        ledger_version: u32,
        comparability_version: u32,
    },
    InvalidJson {
        message: String,
    },
    Io {
        path: String,
        message: String,
    },
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { context, got, want } => write!(
                f,
                "unsupported {context} schema_version {got} (expected {want})"
            ),
            Self::ComparabilityVersionMismatch {
                ledger_version,
                comparability_version,
            } => write!(
                f,
                "ledger schema_version ({ledger_version}) does not match comparability.schema_version ({comparability_version})"
            ),
            Self::InvalidJson { message } => write!(f, "invalid ledger JSON: {message}"),
            Self::Io { path, message } => write!(f, "ledger I/O error at {path}: {message}"),
        }
    }
}

impl std::error::Error for LedgerError {}
