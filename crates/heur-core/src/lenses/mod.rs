//! Layer B stateless consumer lenses over Layer A [`ObservationLedger`] and
//! [`GateExplain`] (`[[HE1109]]` Part I §1, Part II §4, Phase 4 Item 20).
//!
//! All lenses in this module are pure, stateless projections:
//! - They NEVER mutate [`ObservationLedger`] (all relative ranking and
//!   display thresholds execute strictly in memory here).
//! - `--format json` ([`render_ledger_json`]) always emits the full
//!   [`ObservationLedger`] verbatim with zero truncation.
//! - `--format pretty` ([`render_human`]) enforces the `<= 35`-line default
//!   human review budget with plain-English labels (zero raw acronyms).
//! - `--format agent-json` ([`build_agent_json_envelope`] /
//!   [`render_agent_json`]) enforces hard stdout byte caps (`<= 32 KiB`
//!   summary, `<= 20 KiB` culprit IDs, `<= 256 KiB` touched-file detail).
//! - `--format sarif` ([`render_sarif`]) emits SARIF 2.1.0 for Invariant
//!   findings only.
//! - `--format fix-plan` ([`render_fix_plan`]) emits a prioritized Markdown
//!   remediation checklist for Invariant findings only.

pub mod agent;
pub mod fix_plan;
pub mod human;
pub mod sarif;

#[cfg(test)]
mod tests;

pub use agent::{
    build_agent_json_envelope, render_agent_json, AgentJsonEnvelope, AuditSummaryCompact,
    CompactFinding, TruncationNotice, AGENT_CULPRIT_IDS_MAX_BYTES, AGENT_SUMMARY_MAX_BYTES,
    AGENT_TOUCHED_DETAIL_MAX_BYTES,
};
pub use fix_plan::render_fix_plan;
pub use human::{
    rank_diagnostic_hotspots, render_human, HumanLensOptions, RankedDiagnosticHotspot,
    ACTIVE_LANE_PCT_THRESHOLD, DEFAULT_HUMAN_MAX_LINES,
};
pub use sarif::render_sarif;

use crate::catalog::{DetectorCatalog, InvariantKind};
use crate::gate::audit::invariant_kind_for_ledger_finding;
use crate::ledger::{LedgerFinding, ObservationLedger};
use std::fmt;

/// Output lens format selectable by CLI `--format`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LensFormat {
    Pretty,
    Json,
    AgentJson,
    Sarif,
    FixPlan,
}

impl LensFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pretty => "pretty",
            Self::Json => "json",
            Self::AgentJson => "agent-json",
            Self::Sarif => "sarif",
            Self::FixPlan => "fix-plan",
        }
    }
}

impl fmt::Display for LensFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for LensFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "pretty" => Ok(Self::Pretty),
            "json" => Ok(Self::Json),
            "agent-json" | "agent_json" | "agentjson" => Ok(Self::AgentJson),
            "sarif" => Ok(Self::Sarif),
            "fix-plan" | "fix_plan" | "fixplan" => Ok(Self::FixPlan),
            other => Err(format!(
                "unknown lens format `{other}` (valid: pretty, json, agent-json, sarif, fix-plan)"
            )),
        }
    }
}

/// Serialize the full Layer A [`ObservationLedger`] verbatim as pretty JSON
/// for `--format json`.
///
/// Never truncates findings, experimental items, or diagnostic shape facts.
pub fn render_ledger_json(ledger: &ObservationLedger) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(ledger)
}

/// Resolve a detector ID, lint name, or legacy assurance metric key to its
/// plain-English Layer B display label (`[[HE1109]]` Part I §1 & Part II §2).
///
/// Lookup order:
/// 1. [`DetectorCatalog::global`] (exact ID, emitted `lint_name`, or stripped
///    `hir::`/`heur::`/`heuristic::`/`t0::`/`t1::` namespace).
/// 2. Explicit plain-English fallback table for the five assurance telemetry
///    families (including legacy acronyms `LDI`/`LBRIR`, `ESPEI`, `ICD`/`IDCD`,
///    `HPAI`/`AIHER`, `CGRD`/`CGRCR`, plus `MOEM`).
/// 3. Original trimmed identifier if unrecognized.
pub fn plain_english_metric_label(id: &str) -> &str {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return "";
    }

    let catalog = DetectorCatalog::global();
    if let Some(spec) = catalog.get(trimmed) {
        return spec.plain_english_name;
    }

    if let Some(stripped) = strip_known_namespace(trimmed) {
        if let Some(spec) = catalog.get(stripped) {
            return spec.plain_english_name;
        }
        if let Some(mapped) = assurance_telemetry_label(stripped) {
            return mapped;
        }
    }

    if let Some(mapped) = assurance_telemetry_label(trimmed) {
        return mapped;
    }

    trimmed
}

fn strip_known_namespace(id: &str) -> Option<&str> {
    id.strip_prefix("hir::")
        .or_else(|| id.strip_prefix("heur::"))
        .or_else(|| id.strip_prefix("heuristic::"))
        .or_else(|| id.strip_prefix("t1::"))
        .or_else(|| id.strip_prefix("t0::"))
        .or_else(|| id.strip_prefix("t2::"))
        .or_else(|| id.strip_prefix("assurance::"))
}

fn assurance_telemetry_label(key: &str) -> Option<&'static str> {
    if key.eq_ignore_ascii_case("ldi")
        || key.eq_ignore_ascii_case("lbrir")
        || key.eq_ignore_ascii_case("loop_depth")
        || key.eq_ignore_ascii_case("loop_boundedness")
    {
        return Some("Unbounded loop risk");
    }
    if key.eq_ignore_ascii_case("espei") || key.eq_ignore_ascii_case("error_swallowing") {
        return Some("Error-swallowing risk");
    }
    if key.eq_ignore_ascii_case("icd")
        || key.eq_ignore_ascii_case("idcd")
        || key.eq_ignore_ascii_case("invariant_density")
        || key.eq_ignore_ascii_case("contract_density")
    {
        return Some("Invariant contract density");
    }
    if key.eq_ignore_ascii_case("hpai")
        || key.eq_ignore_ascii_case("aiher")
        || key.eq_ignore_ascii_case("hot_path_allocation")
        || key.eq_ignore_ascii_case("allocation_intensity")
    {
        return Some("Hot-path allocation intensity");
    }
    if key.eq_ignore_ascii_case("cgrd")
        || key.eq_ignore_ascii_case("cgrcr")
        || key.eq_ignore_ascii_case("call_graph_recursion")
    {
        return Some("Call-graph recursion risk");
    }
    if key.eq_ignore_ascii_case("moem") || key.eq_ignore_ascii_case("macro_opacity") {
        return Some("Macro opacity");
    }
    if key.eq_ignore_ascii_case("abstraction_without_generality") {
        return Some("Abstraction without generality");
    }
    None
}

/// Defense-in-depth Layer B filter matching `gate::audit`'s Two-Plane rule.
pub(crate) fn invariant_kind(lf: &LedgerFinding) -> Option<InvariantKind> {
    invariant_kind_for_ledger_finding(lf)
}

/// Deserialize `metrics_snapshot.churn_inquiry` when present, well-formed,
/// and matching [`CHURN_INQUIRY_SCHEMA_VERSION`](crate::metrics::churn::CHURN_INQUIRY_SCHEMA_VERSION).
pub(crate) fn extract_churn_inquiry(
    snapshot: &serde_json::Value,
) -> Option<crate::metrics::churn::ChurnInquiry> {
    let raw = snapshot.get("churn_inquiry")?;
    let inquiry: crate::metrics::churn::ChurnInquiry = serde_json::from_value(raw.clone()).ok()?;
    if inquiry.schema_version == crate::metrics::churn::CHURN_INQUIRY_SCHEMA_VERSION {
        Some(inquiry)
    } else {
        None
    }
}

/// Append formatted arguments directly into a `String` without allocating an
/// intermediate buffer.
#[inline]
pub(crate) fn push_fmt(out: &mut String, args: fmt::Arguments<'_>) {
    // discarded-error-ok: fmt::Write for String is infallible
    let _ = fmt::Write::write_fmt(out, args);
}
