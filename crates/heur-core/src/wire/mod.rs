//! Structured reporting types.
//!
//! These are the wire types that the collector emits per rustc invocation
//! and that the orchestration layer aggregates into a Layer A
//! [`crate::ledger::ObservationLedger`]. Everything here is plain data with
//! serde — no rustc types leak out.
//!
//! `schema_version` is carried on every top-level object and on each
//! [`Finding`]. Forward-compatibility is preserved by the `ext` map on
//! [`InvocationReport`] and [`RunReport`] (unknown optional fields are
//! ignored on load; unsupported required ops fail closed).

pub mod finding;
pub mod id;

pub use finding::{
    Axis, BaselineStatus, BatchKey, EnclosingOwner, ErrKind, Finding, FindingDraft, FindingScope,
    ImplKind, LintName, LocalContext, Remediation, Severity, SpanRange, VisibilityKind,
    VisibilityKindOption,
};
pub use id::{
    compute_finding_id, dedup_findings_by_source_pos, finding_site_key, merge_same_site_finding,
    reconciliation_keys, FindingSiteKey,
};

pub use crate::metrics::assurance::call_graph_recursion::{HirCallEdge, HirFnNode};
pub use crate::metrics::assurance::error_swallowing::HirWildcardDiscard;
pub use crate::metrics::density::DensityObs;
pub use crate::metrics::semantic::boolean_trap::BooleanTrap;
pub use crate::metrics::shape::FnShape;
pub use crate::metrics::FileSloc;

use crate::metrics::Metrics;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Filename inside `$HEURISTIC_RUN_DIR` carrying resolved orchestration config
/// from `heur` to `heur-hir`.
pub const HIR_CONFIG_FILENAME: &str = "hir_config.json";

/// Structured response printed by `heur-hir --version --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HirDriverVersion {
    pub tool: String,
    pub version: String,
    pub wire_schema_version: u32,
    pub rustc_version_verbose: String,
    pub sysroot: String,
}

/// Single ungated Diagnostic Shape observation (`[[HE1109]]` Part I §4.5 &
/// Part II §3). Emitted by `T1` (`file_loc_warn`, `fn_loc_warn`,
/// `deep_nesting`) and `T2` (`single_impl_trait`, `pass_through_function`)
/// strictly outside `findings` so Diagnostic Shape items never enter
/// `ObservationLedger.findings` or `GateOutcome`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticShapeItem {
    pub detector_id: String,
    pub lint: String,
    pub path: String,
    pub line: u32,
    pub col: u32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excess: Option<finding::Excess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<finding::FindingScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
}

impl DiagnosticShapeItem {
    pub fn from_finding(detector_id: impl Into<String>, finding: &Finding) -> Self {
        Self {
            detector_id: detector_id.into(),
            lint: finding.lint.0.clone(),
            path: crate::path_identity::normalize(&finding.path),
            line: finding.line,
            col: finding.col,
            message: finding.message.clone(),
            excess: finding.excess.clone(),
            crate_name: finding.crate_name.clone(),
            owner: finding
                .enclosing_owner
                .as_ref()
                .map(|o| o.path_str().to_string()),
            scope: Some(finding.scope),
            target_kind: finding.target_kind.clone(),
        }
    }
}

/// Resolved run metadata and lint configuration written by `heur` to
/// `$HEURISTIC_RUN_DIR/hir_config.json` and read by `heur-hir`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HirConfigSnapshot {
    pub wire_schema_version: u32,
    pub run_id: String,
    #[serde(default)]
    pub strict_mode: bool,
    #[serde(default)]
    pub workspace_crates: Vec<String>,
    #[serde(default)]
    pub dev_only_features: Vec<String>,
    #[serde(default)]
    pub blocking_callees: Vec<String>,
    #[serde(default)]
    pub unbounded_channel_paths: Vec<String>,
    #[serde(default)]
    pub application_libraries: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub durability_hints: Option<Vec<String>>,
}

/// Cheap ISO-8601 UTC timestamp. Avoids pulling in a full datetime crate for
/// report timestamps.
pub fn chrono_like_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hours = rem / 3_600;
    let minutes = (rem % 3_600) / 60;
    let seconds = rem % 60;
    let (year, month, day) = days_to_ymd(days as i64);
    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}Z")
}

/// Gregorian-safe day -> (year, month, day) decomposition since 1970-01-01.
pub fn days_to_ymd(mut days: i64) -> (i32, u32, u32) {
    let mut year: i32 = 1970;
    loop {
        let year_len = if is_leap(year) { 366 } else { 365 };
        if days < year_len {
            break;
        }
        days -= year_len;
        year += 1;
    }
    let month_lens = [
        31,
        if is_leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 1u32;
    for len in month_lens {
        if days < len {
            break;
        }
        days -= len;
        month += 1;
    }
    (year, month, (days + 1) as u32)
}

fn is_leap(y: i32) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Schema version stamped on every top-level object. Bumped in lockstep with
/// any non-additive shape change. Unknown optional fields are ignored on
/// load — see `ext` below.
pub const SCHEMA_VERSION: u32 = 1;

/// `InvocationReport` is what a single rustc-wrapper invocation writes to
/// disk. It is the smallest aggregation unit.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InvocationReport {
    pub schema_version: u32,
    pub tool: String,
    pub tool_version: String,
    pub lint_set_version: String,
    pub generated_at: String,
    pub invocation: InvocationMeta,
    pub findings: Vec<Finding>,
    /// Ungated Diagnostic Shape observations emitted by `T2` (`single_impl_trait`,
    /// `pass_through_function`), kept strictly outside `findings`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostic_shapes: Vec<DiagnosticShapeItem>,
    /// Per-file SLOC counts recorded by legacy invocations, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_sloc: Vec<FileSloc>,
    /// User-source files present in rustc's source map for this invocation.
    /// This is deliberately separate from `file_sloc`: a file can be
    /// analysed even when source text was unavailable for SLOC counting.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub analyzed_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boolean_traps: Vec<crate::metrics::semantic::boolean_trap::BooleanTrap>,
    /// Per-crate density observations recorded by the density-collect
    /// pass (`#[allow]`/`#[expect]` counts, unsafe block/fn counts,
    /// distinct unsafe-touched files).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub densities: Vec<crate::metrics::density::DensityObs>,
    /// HIR `DefId`-resolved call-graph nodes collected by `CallGraphCollect`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hir_call_graph_nodes: Vec<crate::metrics::assurance::call_graph_recursion::HirFnNode>,
    /// HIR `DefId`-resolved call-graph edges collected by `CallGraphCollect`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hir_call_graph_edges: Vec<crate::metrics::assurance::call_graph_recursion::HirCallEdge>,
    /// HIR `typeck_results` wildcard-discard observations collected by
    /// `ErrorSwallowingTypeCollect`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hir_wildcard_discards: Vec<crate::metrics::assurance::error_swallowing::HirWildcardDiscard>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: BTreeMap<String, serde_json::Value>,
}

/// Metadata identifying one rustc invocation. Aggregation uses these fields
/// to deduplicate repeated findings and to attribute findings to the right
/// crate when cargo parallelises compilation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InvocationMeta {
    /// Effective frontend thread count from the compiler session. Absent
    /// on artifacts produced before HE1089.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontend_threads: Option<usize>,
    /// Orchestration-supplied run identifier (stable across wrapper invocations).
    pub run_id: Option<String>,
    /// Process id of this wrapper invocation.
    pub pid: u32,
    /// `--crate-name`, if present on the rustc command line.
    pub crate_name: Option<String>,
    /// `--target`, if present.
    pub target_triple: Option<String>,
    /// Every `--crate-type` value supplied for this compilation target.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crate_types: Vec<String>,
    /// Stable fingerprint of the rustc args (excluding environment-variant paths).
    pub rustc_args_fingerprint: Option<String>,
    /// Toolchain channel reported by `rustc -vV`.
    pub toolchain: Option<String>,
    /// Working directory at wrapper invocation time.
    pub cwd: String,
    /// Source-root heuristically resolved from rustc args, if any.
    pub source_root: Option<String>,
}

/// `RunReport` is what aggregation produces across all per-invocation
/// artifacts for a single orchestration run. It is the payload emitted by
/// `heur scan --format=json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunReport {
    pub schema_version: u32,
    pub tool: String,
    pub tool_version: String,
    pub lint_set_version: String,
    pub run_id: String,
    pub generated_at: String,
    /// Per-invocation metadata preserved for debugging and attribution.
    pub invocations: Vec<InvocationMeta>,
    /// Capture coverage. Present on every newly aggregated report so a
    /// zero-finding result can be distinguished from a zero-coverage run.
    #[serde(default)]
    pub coverage: Coverage,
    /// Exit status of the command wrapped by the orchestrator. `None` only
    /// for legacy/deserialised reports or direct library aggregation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_command: Option<WrappedCommandStatus>,
    /// All findings across invocations, deduplicated by `(id, path, span)`.
    pub findings: Vec<Finding>,
    /// Raw-count summary. Kept next to `metrics` because audits need both
    /// raw counts and weighted numbers.
    pub summary: Summary,
    /// Risk-weighted, SLOC-aware metrics. See [`crate::metrics`].
    #[serde(default)]
    pub metrics: Metrics,
    /// Paths considered "touched" for the purposes of the gate's
    /// touched-file rule. Populated from `--since <sha>`; empty if
    /// `--since` wasn't supplied (or there were no changes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub touched_files: Vec<String>,
    /// The git reference passed to `--since`, echoed back so downstream
    /// consumers can show "risk since <ref>" views without re-deriving.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ref: Option<String>,
    /// Aggregated HIR `typeck_results` wildcard-discard observations from the
    /// current run, carried in memory for `attach_assurance` without expanding
    /// the serialized `RunReport` schema.
    #[serde(skip)]
    pub hir_wildcard_discards: Vec<crate::metrics::assurance::error_swallowing::HirWildcardDiscard>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: BTreeMap<String, serde_json::Value>,
}

/// Coverage of the compiler work observed during a scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Coverage {
    /// Effective frontend thread count, present only when every captured
    /// invocation records the same count. Legacy or mixed captures omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontend_threads: Option<usize>,
    /// Provenance of the optional Clippy measurement, including zero results.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clippy: Option<crate::clippy::ClippyCoverage>,
    pub invocation_count: u32,
    /// Invocation artifacts that could not be read or decoded. A non-zero
    /// value makes the capture incomplete and must be treated fail-closed.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub unreadable_artifact_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable_artifacts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crates_compiled: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets_compiled: Vec<CoverageTarget>,
    pub files_analyzed_count: u32,
    pub files_with_sloc_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files_analyzed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files_with_sloc: Vec<String>,
    /// Files present in the scan root (plus active local path dependencies)
    /// according to the shared source-corpus walker. This is the denominator
    /// that makes compiler coverage comparable across runs.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub source_files_count: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub source_files_analyzed_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_files: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub files_not_analyzed_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files_not_analyzed: Vec<UnanalyzedFile>,
    /// SLOC is measured from compiler-loaded physical source. Inactive
    /// inline `#[cfg]` regions cannot be separated by the source-map pass,
    /// so density consumers must treat per-kSLOC values as physical-source
    /// density, not an assertion that every counted line reached HIR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sloc_basis: Option<SlocBasis>,
    /// `true` when the scan ran against an uninitialized workspace (`.heur/`
    /// missing or containing no recognized config files) via
    /// `--allow-uninitialized` or `HEUR_ALLOW_UNINITIALIZED=1`. Omitted when
    /// initialized (`false`) for backwards compatibility.
    #[serde(default, skip_serializing_if = "is_false")]
    pub uninitialized: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// One distinct rustc compilation target observed during capture.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CoverageTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crate_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_triple: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_root: Option<String>,
}

/// Why a source file did not appear in any observed rustc invocation or was
/// skipped by the `T1` source cache.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum UnanalyzedReason {
    CfgExcluded,
    TargetNotBuilt,
    PathDependencyOutsideWorkspace,
    Generated,
    Unreadable,
    NotAnalyzed,
    T1SkippedTooLarge,
    T1SkippedGenerated,
    T1SkippedParseError,
    T1SkippedReadError,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnanalyzedFile {
    pub path: String,
    pub reason: UnanalyzedReason,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SlocBasis {
    PhysicalCompilerSource,
}

/// Status of the command run under `RUSTC_WORKSPACE_WRAPPER`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WrappedCommandStatus {
    pub success: bool,
    /// Process exit code. `None` means the process terminated without a
    /// conventional code (for example, by signal on Unix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

/// Aggregate summary fed by the full finding set. The full expanded surface
/// (density, gini, hotspots, batches, baseline pending, gate verdict) lands
/// in later slices; v1 exposes the tallies an orchestration front-end needs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub total_findings: u32,
    pub by_severity: BTreeMap<String, u32>,
    pub by_lint: BTreeMap<String, u32>,
    pub by_axis: BTreeMap<String, u32>,
    pub files_affected: u32,
}

impl Summary {
    /// Build a summary from a set of findings. Independent of any rustc or
    /// collector state — pure function over finding data.
    pub fn from_findings(findings: &[Finding]) -> Self {
        use std::collections::BTreeSet;
        let mut by_severity: BTreeMap<String, u32> = BTreeMap::new();
        let mut by_lint: BTreeMap<String, u32> = BTreeMap::new();
        let mut by_axis: BTreeMap<String, u32> = BTreeMap::new();
        let mut files: BTreeSet<String> = BTreeSet::new();
        for f in findings {
            *by_severity
                .entry(f.severity.as_str().to_string())
                .or_insert(0) += 1;
            *by_lint.entry(f.lint.0.clone()).or_insert(0) += 1;
            *by_axis.entry(f.axis.as_str().to_string()).or_insert(0) += 1;
            files.insert(crate::path_identity::normalize(&f.path));
        }
        Summary {
            total_findings: findings.len() as u32,
            by_severity,
            by_lint,
            by_axis,
            files_affected: files.len() as u32,
        }
    }
}
