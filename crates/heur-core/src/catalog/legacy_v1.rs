//! v1 `RuleCatalog` JSON projection derived directly from [`super::DetectorCatalog`].
//!
//! Preserves 100% wire compatibility for `Metrics.rule_catalog` in Phase 3
//! until Phase 4's `ObservationLedger` v2 schema cutover replaces `RunReport` v1.
//! Every entry is projected from [`DetectorCatalog::global`] so there is only
//! one canonical source of truth for detector metadata.

use super::{DetectorCatalog, DetectorSpec, PortabilityTier};
use crate::lint_contracts::BUILT_IN_LINT_CONTRACTS;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

/// Schema version of the v1 `RuleCatalog` projection.
pub const RULE_CATALOG_SCHEMA_VERSION: u32 = 1;

/// Coarse-grained editorial category used by v1 `Metrics.rule_catalog`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskCategory {
    /// Semantic Rust hazard (e.g. unwinding through `Drop`).
    SemanticHazard,
    /// Cross-platform / boundary correctness (path UTF-8 etc.).
    Portability,
    /// Async runtime interaction (Tokio block-on, detached infinite tasks).
    OperationalRuntime,
    /// FFI / dynamic library / unsafe-impl audit signals.
    FfiAudit,
    /// Durability / write-ordering / journal hazards.
    DurabilityAudit,
    /// Mechanical structural complexity (nesting, function length, file length).
    MechanicalComplexity,
}

impl RiskCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskCategory::SemanticHazard => "semantic_hazard",
            RiskCategory::Portability => "portability",
            RiskCategory::OperationalRuntime => "operational_runtime",
            RiskCategory::FfiAudit => "ffi_audit",
            RiskCategory::DurabilityAudit => "durability_audit",
            RiskCategory::MechanicalComplexity => "mechanical_complexity",
        }
    }
}

/// Per-rule metadata record projected into v1 `Metrics.rule_catalog`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMetadata {
    /// Stable lint name as it appears on emitted findings.
    pub lint: String,
    /// rustc-level lint name when it differs from `lint`; omitted when identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rustc_lint: Option<String>,
    /// Default severity string (`"deny"`, `"warn"`, `"info"`).
    pub default_severity: String,
    /// Default scoring axis string.
    pub axis: String,
    pub tier: PortabilityTier,
    pub category: RiskCategory,
    pub default_confidence: f64,
    pub hard_corroborator: bool,
    pub strict_candidate: bool,
    #[serde(default)]
    pub assumption: Cow<'static, str>,
}

/// v1 rule catalog serialized as `Metrics.rule_catalog`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleCatalog {
    pub schema_version: u32,
    pub rules: Vec<RuleMetadata>,
}

impl RuleCatalog {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Build the v1 rule catalog by projecting every built-in lint contract
    /// through [`DetectorCatalog::global`].
    pub fn built_in() -> Self {
        DetectorCatalog::global().to_v1_rule_catalog()
    }

    pub fn lookup(&self, lint: &str) -> Option<&RuleMetadata> {
        self.rules.iter().find(|r| r.lint == lint)
    }
}

impl DetectorCatalog {
    /// Project the built-in finding lints from this unified catalog into the
    /// v1 [`RuleCatalog`] JSON wire shape for Phase 3 compatibility.
    pub fn to_v1_rule_catalog(&self) -> RuleCatalog {
        let rules = BUILT_IN_LINT_CONTRACTS
            .iter()
            .filter_map(|contract| {
                let spec = self.get_by_lint_name(contract.lint)?;
                Some(rule_metadata_from_spec(spec))
            })
            .collect();
        RuleCatalog {
            schema_version: RULE_CATALOG_SCHEMA_VERSION,
            rules,
        }
    }
}

fn rule_metadata_from_spec(spec: &DetectorSpec) -> RuleMetadata {
    let lint = spec.lint_name.unwrap_or(spec.id);
    RuleMetadata {
        lint: lint.to_string(),
        rustc_lint: None,
        default_severity: spec
            .default_severity
            .map(|s| s.as_str())
            .unwrap_or("warn")
            .to_string(),
        axis: spec
            .axis
            .map(|a| a.as_str())
            .unwrap_or("complexity")
            .to_string(),
        tier: spec.portability,
        category: risk_category_for_lint(lint),
        default_confidence: spec.default_confidence.unwrap_or(0.5),
        hard_corroborator: spec.hard_corroborator,
        strict_candidate: spec.strict_candidate,
        assumption: Cow::Borrowed(spec.summary),
    }
}

fn risk_category_for_lint(lint: &str) -> RiskCategory {
    match lint {
        "cancellation_unsafe_select"
        | "io_in_constructor"
        | "unbounded_channel"
        | "blocking_call_in_async"
        | "sync_block_on_runtime"
        | "detached_infinite_task" => RiskCategory::OperationalRuntime,
        "path_to_str_unwrap" => RiskCategory::Portability,
        "unsafe_impl_send_sync" | "dynamic_library_handle_escape" => RiskCategory::FfiAudit,
        "durability_drain_before_commit" => RiskCategory::DurabilityAudit,
        "single_impl_trait"
        | "pass_through_function"
        | "deep_nesting"
        | "fn_loc_warn"
        | "file_loc_warn" => RiskCategory::MechanicalComplexity,
        _ => RiskCategory::SemanticHazard,
    }
}
