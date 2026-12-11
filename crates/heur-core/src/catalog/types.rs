//! Core type definitions for the unified [`crate::catalog::DetectorCatalog`].
//!
//! Encodes the Part I §§2–5 and Part II §2 invariants from `[[HE1109]]`:
//! - Execution tiers (`T0`, `T1`, `T2`, `ClippyIngest`) and base tiers (`Tier`)
//! - Analysis engines (`Policy`, `SynAst`, `Statistical`, `ClippyIngest`, `RustcHir`)
//! - Evidence-Grade Non-Downgrade partial order (`CompilerProven > ExternalIngested > SyntacticApprox`,
//!   with `Statistical` incomparable with finding grades and never resolving findings)
//! - Two-Plane Split (`Invariant(Hazard | AntiGaming)` vs `DiagnosticShape`)
//! - Empirical corpus lifecycle (`Wip { expires_on }`, `Advisory`, `GateEligible`, `Retired`)
//! - Project-agnostic portability tiers (`Portable`, `Contextual`, `Configured`)

use crate::wire::finding::{Axis, Severity};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;

/// Independent detector-set version stamped in `ComparabilityTuple` (`[[HE1109]]` Part II §2).
pub const LINT_SET_VERSION: &str = "0.1.0-v2";

/// Maintainer CI environment variable enabling wall-clock `Wip` TTL expiry checks.
/// Never enabled in default `cargo test` so tagged source releases remain reproducible.
pub const WIP_TTL_ENV_VAR: &str = "HEUR_CHECK_WIP_TTL";

/// Base execution tier recorded on `TierReceipt` and `.heur/policy.toml` stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    #[serde(alias = "T0")]
    T0,
    #[serde(alias = "T1")]
    T1,
    #[serde(alias = "T2")]
    T2,
}

impl Tier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::T0 => "t0",
            Self::T1 => "t1",
            Self::T2 => "t2",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Tier {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "t0" => Ok(Self::T0),
            "t1" => Ok(Self::T1),
            "t2" => Ok(Self::T2),
            other => Err(format!("unknown tier `{other}` (valid: T0, T1, T2)")),
        }
    }
}

/// Execution lane for a cataloged detector or metric family.
///
/// Separates read-only external Clippy JSON ingestion (`ClippyIngest`, which
/// runs at `T1` cadence when `--clippy-json` is provided) from native `T0`/`T1`/`T2`
/// passes so baseline resolution can track Clippy availability independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTier {
    #[serde(alias = "T0")]
    T0,
    #[serde(alias = "T1")]
    T1,
    #[serde(alias = "T2")]
    T2,
    #[serde(alias = "ClippyIngest")]
    ClippyIngest,
}

impl ExecutionTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::T0 => "t0",
            Self::T1 => "t1",
            Self::T2 => "t2",
            Self::ClippyIngest => "clippy_ingest",
        }
    }

    /// Underlying workflow stage tier (`ClippyIngest` executes during `T1`).
    pub const fn base_tier(self) -> Tier {
        match self {
            Self::T0 => Tier::T0,
            Self::T1 | Self::ClippyIngest => Tier::T1,
            Self::T2 => Tier::T2,
        }
    }
}

impl fmt::Display for ExecutionTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single canonical analysis engine producing a detector's signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    #[serde(alias = "Policy")]
    Policy,
    #[serde(alias = "SynAst")]
    SynAst,
    #[serde(alias = "Statistical")]
    Statistical,
    #[serde(alias = "ClippyIngest")]
    ClippyIngest,
    #[serde(alias = "RustcHir")]
    RustcHir,
}

impl Engine {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::SynAst => "syn_ast",
            Self::Statistical => "statistical",
            Self::ClippyIngest => "clippy_ingest",
            Self::RustcHir => "rustc_hir",
        }
    }
}

impl fmt::Display for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Maximum proof strength of a detector's observations (`[[HE1109]]` Part I §2).
///
/// Forms a strict partial order over finding grades:
/// `CompilerProven > ExternalIngested > SyntacticApprox`.
///
/// `Statistical` is incomparable with all three finding grades (`partial_cmp`
/// returns `None` against any other variant) and never resolves finding entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceGrade {
    /// Derived from syntax-tree parsing without type or macro expansion.
    #[serde(alias = "SyntacticApprox")]
    SyntacticApprox,
    /// Distributional or density telemetry over corpus-calibrated properties.
    /// Incomparable with finding grades and never resolves baseline findings.
    #[serde(alias = "Statistical")]
    Statistical,
    /// Parsed from a verified external compiler or tool artifact (e.g. Clippy JSON).
    #[serde(alias = "ExternalIngested")]
    ExternalIngested,
    /// Resolved via compiler HIR, `DefId`, or type-checking (`heur-hir`).
    #[serde(
        alias = "CompilerProven",
        alias = "compiler_hir",
        alias = "CompilerHir"
    )]
    CompilerProven,
}

impl EvidenceGrade {
    /// Convenience alias for [`EvidenceGrade::CompilerProven`].
    pub const COMPILER_HIR: Self = Self::CompilerProven;

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SyntacticApprox => "syntactic_approx",
            Self::Statistical => "statistical",
            Self::ExternalIngested => "external_ingested",
            Self::CompilerProven => "compiler_proven",
        }
    }

    /// Rank within the totally-ordered finding-grade chain, or `None` for
    /// incomparable [`EvidenceGrade::Statistical`].
    const fn finding_rank(self) -> Option<u8> {
        match self {
            Self::SyntacticApprox => Some(0),
            Self::ExternalIngested => Some(1),
            Self::CompilerProven => Some(2),
            Self::Statistical => None,
        }
    }

    /// `true` iff `self` is strictly stronger than `other` in the evidence-grade poset.
    pub fn dominates(&self, other: &Self) -> bool {
        matches!(self.partial_cmp(other), Some(Ordering::Greater))
    }

    /// `true` iff `self` is at least as strong as `other` in the evidence-grade poset
    /// (`self >= other`). Returns `false` for incomparable pairs.
    pub fn at_least(&self, other: &Self) -> bool {
        matches!(
            self.partial_cmp(other),
            Some(Ordering::Greater | Ordering::Equal)
        )
    }

    /// Evidence-Grade Non-Downgrade firewall check for resolving a baseline finding.
    ///
    /// A run at `self` may resolve a baseline finding recorded at `baseline_grade`
    /// iff neither grade is `Statistical` and `self >= baseline_grade` under
    /// `CompilerProven > ExternalIngested > SyntacticApprox`.
    pub fn can_resolve_finding(&self, baseline_grade: &Self) -> bool {
        match (self.finding_rank(), baseline_grade.finding_rank()) {
            (Some(current), Some(baseline)) => current >= baseline,
            _ => false,
        }
    }
}

impl PartialOrd for EvidenceGrade {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        if self == other {
            return Some(Ordering::Equal);
        }
        match (self.finding_rank(), other.finding_rank()) {
            (Some(lhs), Some(rhs)) => Some(lhs.cmp(&rhs)),
            _ => None,
        }
    }
}

impl fmt::Display for EvidenceGrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Sub-classification on the gated Invariant Plane (`[[HE1109]]` Part I §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvariantKind {
    /// Compiler-proven or externally ingested safety, correctness, WCET, or
    /// soundness-bearing interface hazard.
    #[serde(alias = "Hazard")]
    Hazard,
    /// Deterministic anti-gaming invariant (e.g. baseline-anchored suppressions,
    /// fail-closed policy enforcement).
    #[serde(alias = "AntiGaming")]
    AntiGaming,
}

/// Alias matching `[[HE1109]]` Part II §2's `InvariantAxis` terminology.
pub type InvariantAxis = InvariantKind;

impl InvariantKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hazard => "hazard",
            Self::AntiGaming => "anti_gaming",
        }
    }
}

/// Two-Plane Split classification (`[[HE1107]]`, `[[HE1109]]` Part I §4.5).
///
/// - [`DetectorPlane::Invariant`] detectors may enter gated axis ledgers and
///   `heur gate` once promoted to [`LifecycleStage::GateEligible`].
/// - [`DetectorPlane::DiagnosticShape`] detectors are strictly ungated human
///   review signals and must never fail `heur gate` or serve as automated
///   improvement targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "plane", content = "kind", rename_all = "snake_case")]
pub enum DetectorPlane {
    Invariant(InvariantKind),
    DiagnosticShape,
}

impl DetectorPlane {
    pub const fn is_invariant(self) -> bool {
        matches!(self, Self::Invariant(_))
    }

    pub const fn is_hazard(self) -> bool {
        matches!(self, Self::Invariant(InvariantKind::Hazard))
    }

    pub const fn is_anti_gaming(self) -> bool {
        matches!(self, Self::Invariant(InvariantKind::AntiGaming))
    }

    pub const fn is_diagnostic_shape(self) -> bool {
        matches!(self, Self::DiagnosticShape)
    }
}

/// Empirical corpus lifecycle stage (`[[HE1109]]` Part I §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum LifecycleStage {
    /// Experimental; isolated under `ledger.experimental`, ineligible for
    /// baselines/gates, with a mandatory 90-day ISO-8601 `YYYY-MM-DD` expiry date.
    Wip { expires_on: &'static str },
    /// Measured in Layer A/B telemetry; never fails gates by default.
    Advisory,
    /// Validated against the corpus protocol; eligible for enforcement in `.heur/policy.toml`.
    GateEligible,
    /// Scheduled for deletion or removed; cannot emit active findings.
    Retired,
}

impl LifecycleStage {
    pub const fn is_wip(self) -> bool {
        matches!(self, Self::Wip { .. })
    }

    pub const fn is_advisory(self) -> bool {
        matches!(self, Self::Advisory)
    }

    pub const fn is_gate_eligible(self) -> bool {
        matches!(self, Self::GateEligible)
    }

    pub const fn is_retired(self) -> bool {
        matches!(self, Self::Retired)
    }

    pub const fn expires_on(self) -> Option<&'static str> {
        match self {
            Self::Wip { expires_on } => Some(expires_on),
            Self::Advisory | Self::GateEligible | Self::Retired => None,
        }
    }
}

/// Project-agnostic portability tier (`[[HE1024]]` Tier A/B/C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortabilityTier {
    /// Tier A: applies to any Rust codebase based purely on Rust semantics.
    #[serde(alias = "Portable")]
    Portable,
    /// Tier B: high signal under generic runtime or crate-role assumptions.
    #[serde(alias = "Contextual")]
    Contextual,
    /// Tier C: parameterized by explicit project vocabulary in `.heur/*.toml`.
    #[serde(alias = "Configured")]
    Configured,
}

impl PortabilityTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Portable => "portable",
            Self::Contextual => "contextual",
            Self::Configured => "configured",
        }
    }
}

/// Complete static specification for one cataloged detector or metric family.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct DetectorSpec {
    /// Canonical catalog identifier (e.g. `"hir::panic_in_drop"`, `"clippy::unwrap_used"`, `"t1::file_loc_warn"`).
    pub id: &'static str,
    /// Emitted `Finding.lint` name when this detector maps to a lint contract or Clippy lint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lint_name: Option<&'static str>,
    /// Human-readable plain-English label used in Layer B primary headers (never opaque acronyms).
    pub plain_english_name: &'static str,
    /// Execution lane (`T0`, `T1`, `T2`, `ClippyIngest`).
    pub tier: ExecutionTier,
    /// Single canonical analysis engine.
    pub engine: Engine,
    /// Two-Plane Split assignment (`Invariant(Hazard | AntiGaming)` vs `DiagnosticShape`).
    pub plane: DetectorPlane,
    /// `[[HE1024]]` portability tier (`Portable`, `Contextual`, `Configured`).
    pub portability: PortabilityTier,
    /// Maximum proof strength under the Evidence-Grade Non-Downgrade Invariant.
    pub evidence_grade: EvidenceGrade,
    /// Empirical corpus lifecycle stage.
    pub lifecycle: LifecycleStage,
    /// Finding scoring axis when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub axis: Option<Axis>,
    /// Default finding severity when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_severity: Option<Severity>,
    /// `true` when this detector emits gated/tracked `Finding` (or canonical suppression) records;
    /// `false` for ungated `DiagnosticShape` summaries and advisory telemetry families.
    pub emits_findings: bool,
    /// Per-rule semantic revision; bumped only on precision/meaning changes.
    pub rule_revision: u32,
    /// Default confidence weight for finding-producing lints.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_confidence: Option<f64>,
    /// `true` if promoted to `Severity::Deny` under strict mode (`STRICT_LINT_NAMES`).
    pub strict_candidate: bool,
    /// `true` if wired into operational-risk grading as a hard corroborator.
    pub hard_corroborator: bool,
    /// Concise human description of the detector's scope and assumptions.
    pub summary: &'static str,
}

impl DetectorSpec {
    /// Convenience predicate matching [`LifecycleStage::GateEligible`] on the
    /// [`DetectorPlane::Invariant`] plane.
    pub const fn is_gate_eligible(&self) -> bool {
        self.plane.is_invariant() && self.lifecycle.is_gate_eligible()
    }
}

/// Fail-closed validation error for `[clippy_ingest].lints` entries in `.heur/policy.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClippyIngestLintError {
    /// Lint name is empty or whitespace-only.
    EmptyName,
    /// Lint name contains invalid characters or an empty lint segment.
    InvalidSyntax { lint: String },
    /// Lint name specifies a non-Clippy namespace (e.g. `hir::...` or `rustc::...`).
    NonClippyNamespace { lint: String },
    /// Lint name refers to a Clippy lint group (e.g. `clippy::all`, `clippy::pedantic`).
    LintGroupForbidden { lint: String },
    /// Lint belongs to the ungated `DiagnosticShape` plane and cannot be added to hazard gating.
    DiagnosticShapeForbidden { lint: String },
    /// Lint is `Wip` or `Retired` in the catalog and cannot be gated.
    InactiveLifecycle { lint: String },
    /// Lint name is not a recognized individual hazard Clippy lint.
    UnknownLint { lint: String },
}

impl fmt::Display for ClippyIngestLintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName => write!(f, "clippy ingest lint name must not be empty"),
            Self::InvalidSyntax { lint } => {
                write!(f, "invalid clippy ingest lint identifier: `{lint}`")
            }
            Self::NonClippyNamespace { lint } => write!(
                f,
                "clippy ingest lint `{lint}` must use the `clippy::` namespace"
            ),
            Self::LintGroupForbidden { lint } => write!(
                f,
                "clippy lint group `{lint}` cannot be gated via `[clippy_ingest]`; list individual hazard lints instead"
            ),
            Self::DiagnosticShapeForbidden { lint } => write!(
                f,
                "lint `{lint}` is on the ungated DiagnosticShape plane and cannot be gated via `[clippy_ingest]`"
            ),
            Self::InactiveLifecycle { lint } => write!(
                f,
                "lint `{lint}` is not active for gating (Wip or Retired)"
            ),
            Self::UnknownLint { lint } => write!(
                f,
                "unknown or unsupported clippy_ingest lint `{lint}`"
            ),
        }
    }
}

impl std::error::Error for ClippyIngestLintError {}
