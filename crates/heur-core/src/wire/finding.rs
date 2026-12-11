//! `Finding`, `FindingDraft`, and associated classification enums.
//!
//! `FindingDraft` is what a lint builds at emission time inside a rustc
//! late-pass; it carries a rustc `Span` and references into `'tcx` state.
//! `Finding` is the serialisable representation that the collector resolves
//! from a draft (paths + line/col + stable IDs + reconciliation keys) and
//! writes to the invocation report.

use serde::{Deserialize, Serialize};

/// Stable lint identifier, matching the rustc lint name (e.g. `unwrap_in_result_fn`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LintName(pub String);

impl LintName {
    pub fn new(name: impl Into<String>) -> Self {
        LintName(name.into())
    }
}

/// Finding severity. Mirrors the rustc lint level but is intentionally a
/// separate vocabulary — we render `Deny`-level findings as `Error` in
/// rustc diagnostics, and keep `Info` for advisory checks that never
/// escalate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Deny,
    Warn,
    Info,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Deny => "deny",
            Severity::Warn => "warn",
            Severity::Info => "info",
        }
    }

    /// Weight used by the gate's severity-weighted net delta.
    pub fn weight(self) -> u32 {
        match self {
            Severity::Deny => 10,
            Severity::Warn => 3,
            Severity::Info => 1,
        }
    }
}

/// Classification axis. Rather than a single composite score, the design
/// slots each lint into exactly one axis so that axis-level tallies stay
/// meaningful when new lints arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Axis {
    /// Worst-case execution time / process-abort risk (e.g. `panic_in_drop`).
    Wcet,
    /// Control-flow / size complexity (e.g. `deep_nesting`).
    Complexity,
    /// Error-handling and runtime correctness (e.g. `unwrap_in_result_fn`).
    Correctness,
    /// Memory / concurrency safety (e.g. `mutable_static`).
    Safety,
    /// Interface / API surface checks — reserved for future lints.
    Interface,
}

impl Axis {
    pub fn as_str(self) -> &'static str {
        match self {
            Axis::Wcet => "wcet",
            Axis::Complexity => "complexity",
            Axis::Correctness => "correctness",
            Axis::Safety => "safety",
            Axis::Interface => "interface",
        }
    }
}

/// Error-return classification for `Result<_, E>` functions. Feeds
/// `batch_key` (so bulk fixes can group by `io`, `parse`, etc.) and
/// `LocalContext.err_kind` (so ranking can weight common `io_result`
/// patterns against rarer ones).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrKind {
    /// `std::io::Error` / `io::Result<_>`.
    Io,
    /// Domain-specific error enum (anything not in the well-known allowlist).
    Custom(String),
    /// Not a `Result`-returning function.
    NotResult,
    /// Return shape recognised as a `Result` but error type is unresolved.
    Unknown,
}

/// Visibility of the enclosing item. Used to weight `local_context` for
/// public-API surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityKind {
    Public,
    PubCrate,
    Private,
    Unknown,
}

/// Trait-impl classification for method owners. Drop impls are called out
/// so the `panic_in_drop` axis can weight methods by impl kind without
/// re-querying `tcx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImplKind {
    Inherent,
    Trait(String),
    /// `impl Drop for T`.
    Drop,
}

/// The enclosing lexical owner of a finding. Represented as data so that
/// ID construction, priority, and display all consume the same shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnclosingOwner {
    Fn {
        path: String,
        visibility: VisibilityKind,
    },
    Method {
        path: String,
        visibility: VisibilityKind,
        impl_kind: ImplKind,
    },
    Closure {
        parent_path: Option<String>,
        ordinal_in_parent: usize,
    },
    Const {
        path: String,
    },
    Static {
        path: String,
    },
    Item {
        path: String,
        item_kind: String,
    },
    Unknown,
}

impl EnclosingOwner {
    pub fn path_str(&self) -> &str {
        match self {
            EnclosingOwner::Fn { path, .. }
            | EnclosingOwner::Method { path, .. }
            | EnclosingOwner::Const { path }
            | EnclosingOwner::Static { path }
            | EnclosingOwner::Item { path, .. } => path,
            EnclosingOwner::Closure { parent_path, .. } => {
                parent_path.as_deref().unwrap_or("<closure>")
            }
            EnclosingOwner::Unknown => "<unknown>",
        }
    }

    pub fn visibility(&self) -> VisibilityKind {
        match self {
            EnclosingOwner::Fn { visibility, .. } | EnclosingOwner::Method { visibility, .. } => {
                *visibility
            }
            _ => VisibilityKind::Unknown,
        }
    }
}

/// Finding-local context: what scope the emission site sits inside. Feeds
/// `finding_priority` and per-lint auto-exemption heuristics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalContext {
    pub inside_unsafe: bool,
    pub inside_loop: bool,
    pub inside_drop: bool,
    pub visibility: VisibilityKindOption,
    pub err_kind: Option<ErrKind>,
}

/// Defaulting wrapper so missing `visibility` on legacy records deserialises
/// to `Unknown` instead of failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityKindOption {
    Public,
    PubCrate,
    Private,
    #[default]
    Unknown,
}

impl From<VisibilityKind> for VisibilityKindOption {
    fn from(v: VisibilityKind) -> Self {
        match v {
            VisibilityKind::Public => VisibilityKindOption::Public,
            VisibilityKind::PubCrate => VisibilityKindOption::PubCrate,
            VisibilityKind::Private => VisibilityKindOption::Private,
            VisibilityKind::Unknown => VisibilityKindOption::Unknown,
        }
    }
}

/// Suggested remediation — a short string + optional mechanical replacement
/// hint. Richer suggestions are deferred.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remediation {
    pub suggestion: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
}

/// Batch key — a coarse grouping handle for "top batches to fix" views.
/// Two findings with the same batch key can usually be fixed with the same
/// mechanical edit.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BatchKey(pub String);

impl BatchKey {
    pub fn new(key: impl Into<String>) -> Self {
        BatchKey(key.into())
    }
}

/// Baseline-membership status attached to a finding at report-generation
/// time. `Unbaselined` is the default before the baseline layer is applied
/// (baseline processing lands in a later slice).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineStatus {
    /// No baseline has been applied yet.
    #[default]
    Unbaselined,
    /// Present in the baseline and still within its `allowed_until`.
    Existing,
    /// Present in the baseline but its `allowed_until` has expired.
    Expired,
    /// Absent from the baseline — a new finding.
    New,
}

/// Concrete span range in user coordinates. Emitted as `[line, col]` pairs
/// because downstream tooling (SARIF, fix-plan) works more naturally with
/// line/col than with rustc byte offsets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanRange {
    pub start: (u32, u32),
    pub end: (u32, u32),
}

/// Quantified excess of a finding over its lint's threshold.
///
/// Captured at emission time so the metrics layer can scale risk weight by
/// "how far past the line is this" instead of treating every threshold
/// breach equally. See `metrics::weights::excess_multiplier`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Excess {
    NestingDepth { depth: u32, threshold: u32 },
    FnSloc { actual: u32, threshold: u32 },
    FileSloc { actual: u32, threshold: u32 },
}

/// Whether the finding's source can compile into a production target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingScope {
    #[default]
    Prod,
    Test,
}

impl FindingScope {
    pub fn from_test_context(is_test: bool) -> Self {
        if is_test {
            Self::Test
        } else {
            Self::Prod
        }
    }
}

/// The serialisable finding record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Always emitted; older artifacts without scope deserialize as production.
    #[serde(default)]
    pub scope: FindingScope,
    pub schema_version: u32,
    /// Stable primary identifier (see [`super::compute_finding_id`]).
    pub id: String,
    /// Optional reconciliation keys for cross-version baseline merge.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reconciliation_keys: Vec<String>,
    /// Crate that owns this finding. Stamped while the collector still has
    /// access to rustc's crate context. Optional so per-crate rollup can fall
    /// back to a `<unattributed>` bucket when older artifacts don't carry it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
    /// Logical Cargo target that produced this finding (`lib`, `bin`,
    /// `test`, `bench`, or `example`). This is invocation metadata, not an
    /// inference from the finding's source path. `None` identifies a legacy
    /// artifact that predates collection of the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
    pub lint: LintName,
    pub severity: Severity,
    pub axis: Axis,
    pub path: String,
    pub line: u32,
    pub col: u32,
    pub span: SpanRange,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_owner: Option<EnclosingOwner>,
    #[serde(default)]
    pub local_context: LocalContext,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
    #[serde(default)]
    pub baseline_status: BaselineStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_key: Option<BatchKey>,
    /// Quantified excess over the lint's threshold (deep nesting, fn SLOC,
    /// file SLOC). Drives the `excess_multiplier` in risk scoring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excess: Option<Excess>,
    /// Per-lint confidence in the finding (0.0–1.0). Falls back to a
    /// per-lint default in `metrics::weights::confidence_weight` when
    /// absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    /// A short tag identifying a known false-positive shape for this
    /// finding (e.g. `"ok_unit_return"`). When set, scoring collapses the
    /// confidence to 0.10 and the noise-watch lane surfaces it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub false_positive_shape: Option<String>,
    /// F697 operational-risk taxonomy. Independent of the closed `Axis`
    /// enum so detectors can self-classify into composite categories
    /// (`portability`, `runtime_concurrency`, `ffi_boundary`,
    /// `resource_lifecycle`, `durability`, `safety`) without forcing a
    /// schema break on every new category. Used by the triage layer to
    /// drive per-file `risk_categories` and the workspace-wide
    /// `by_risk_category` rollup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_category: Option<String>,
    /// Structured per-lint evidence payload carried from `FindingDraft.metadata`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<serde_json::Value>,
}

/// In-pass draft of a finding. Constructed inside a lint's `check_*` hook,
/// then handed to the collector, which resolves it into a serialisable
/// [`Finding`] while also emitting the rustc diagnostic.
///
/// `'tcx` is left implicit here because the draft carries no rustc types;
/// span/path resolution happens in the collector, where we still have the
/// `LateContext`. This keeps the draft trivially `Send`-able if we ever
/// move to a threaded collector.
#[derive(Debug, Clone)]
pub struct FindingDraft {
    pub lint: LintName,
    pub severity: Severity,
    pub axis: Axis,
    pub message: String,
    pub remediation: Option<Remediation>,
    pub enclosing_owner: Option<EnclosingOwner>,
    pub local_context: LocalContext,
    pub batch_key: Option<BatchKey>,
    pub excess: Option<Excess>,
    pub confidence: Option<f64>,
    pub false_positive_shape: Option<String>,
    pub risk_category: Option<String>,
    /// Free-form per-lint metadata preserved in the invocation artifact's
    /// `ext` bag. Kept opaque here so lint-specific fields don't bloat the
    /// shared `Finding` schema.
    pub metadata: serde_json::Value,
}

impl FindingDraft {
    pub fn new(
        lint: impl Into<String>,
        severity: Severity,
        axis: Axis,
        message: impl Into<String>,
    ) -> Self {
        FindingDraft {
            lint: LintName::new(lint),
            severity,
            axis,
            message: message.into(),
            remediation: None,
            enclosing_owner: None,
            local_context: LocalContext::default(),
            batch_key: None,
            excess: None,
            confidence: None,
            false_positive_shape: None,
            risk_category: None,
            metadata: serde_json::Value::Null,
        }
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.remediation = Some(Remediation {
            suggestion: help.into(),
            replacement: None,
        });
        self
    }

    pub fn with_enclosing_owner(mut self, owner: EnclosingOwner) -> Self {
        self.enclosing_owner = Some(owner);
        self
    }

    pub fn with_local_context(mut self, ctx: LocalContext) -> Self {
        self.local_context = ctx;
        self
    }

    pub fn with_batch_key(mut self, key: impl Into<String>) -> Self {
        self.batch_key = Some(BatchKey::new(key));
        self
    }

    pub fn with_excess(mut self, excess: Excess) -> Self {
        self.excess = Some(excess);
        self
    }

    pub fn with_confidence(mut self, confidence: f64) -> Self {
        self.confidence = Some(confidence);
        self
    }

    pub fn with_false_positive_shape(mut self, shape: impl Into<String>) -> Self {
        self.false_positive_shape = Some(shape.into());
        self
    }

    /// F697 — tag the finding with an operational-risk category. Free-form
    /// strings; the triage layer recognises a closed set today
    /// (`portability`, `runtime_concurrency`, `ffi_boundary`,
    /// `resource_lifecycle`, `durability`, `safety`) and exposes any
    /// additional categories verbatim in `by_risk_category` so new
    /// detectors don't need to coordinate a schema bump.
    pub fn with_risk_category(mut self, category: impl Into<String>) -> Self {
        self.risk_category = Some(category.into());
        self
    }
}

/// F697 operational-risk category constants. These mirror the closed
/// vocabulary the triage `by_risk_category` rollup recognises today;
/// detectors are free to emit additional values, which the rollup
/// surfaces under their own keys without a schema change.
pub mod risk_category {
    pub const PORTABILITY: &str = "portability";
    pub const RUNTIME_CONCURRENCY: &str = "runtime_concurrency";
    pub const FFI_BOUNDARY: &str = "ffi_boundary";
    pub const RESOURCE_LIFECYCLE: &str = "resource_lifecycle";
    pub const DURABILITY: &str = "durability";
    pub const SAFETY: &str = "safety";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_weights_order_correctly() {
        assert!(Severity::Deny.weight() > Severity::Warn.weight());
        assert!(Severity::Warn.weight() > Severity::Info.weight());
    }

    #[test]
    fn finding_roundtrips_through_json() {
        let finding = Finding {
            scope: Default::default(),
            schema_version: super::super::SCHEMA_VERSION,
            id: "F-demo-fn-0".to_string(),
            reconciliation_keys: vec!["rk:v1:demo:foo.rs:1".to_string()],
            crate_name: Some("demo_crate".to_string()),
            target_kind: Some("lib".to_string()),
            lint: LintName::new("demo"),
            severity: Severity::Warn,
            axis: Axis::Correctness,
            path: "src/foo.rs".to_string(),
            line: 42,
            col: 7,
            span: SpanRange {
                start: (42, 7),
                end: (42, 15),
            },
            snippet: Some("x.unwrap()".to_string()),
            message: "avoid .unwrap()".to_string(),
            enclosing_owner: Some(EnclosingOwner::Fn {
                path: "crate::foo".to_string(),
                visibility: VisibilityKind::Private,
            }),
            local_context: LocalContext::default(),
            remediation: Some(Remediation {
                suggestion: "use `?`".to_string(),
                replacement: None,
            }),
            baseline_status: BaselineStatus::Unbaselined,
            first_seen: None,
            batch_key: Some(BatchKey::new("unwrap-qmark:io_result")),
            excess: None,
            confidence: None,
            false_positive_shape: None,
            risk_category: None,
            evidence: None,
        };
        let json = serde_json::to_string(&finding).expect("serialises");
        let back: Finding = serde_json::from_str(&json).expect("deserialises");
        assert_eq!(back.id, "F-demo-fn-0");
        assert_eq!(back.lint.0, "demo");
        assert_eq!(back.target_kind.as_deref(), Some("lib"));
    }

    #[test]
    fn legacy_finding_without_target_kind_deserialises_as_absent_not_lib() {
        let json = r#"{
            "schema_version":1,
            "id":"F-demo",
            "lint":"demo",
            "severity":"warn",
            "axis":"correctness",
            "path":"src/lib.rs",
            "line":1,
            "col":0,
            "span":{"start":[1,0],"end":[1,1]},
            "message":"demo"
        }"#;
        let finding: Finding = serde_json::from_str(json).expect("legacy finding deserialises");
        assert_eq!(
            finding.target_kind, None,
            "absence must not become Some(\"lib\")"
        );
    }

    #[test]
    fn finding_with_amended_fields_roundtrips() {
        let finding = Finding {
            scope: Default::default(),
            schema_version: super::super::SCHEMA_VERSION,
            id: "F-demo-fn-0".to_string(),
            reconciliation_keys: vec![],
            crate_name: None,
            target_kind: None,
            lint: LintName::new("deep_nesting"),
            severity: Severity::Warn,
            axis: Axis::Complexity,
            path: "src/foo.rs".to_string(),
            line: 1,
            col: 1,
            span: SpanRange {
                start: (1, 1),
                end: (1, 2),
            },
            snippet: None,
            message: "m".into(),
            enclosing_owner: None,
            local_context: LocalContext::default(),
            remediation: None,
            baseline_status: BaselineStatus::Unbaselined,
            first_seen: None,
            batch_key: None,
            excess: Some(Excess::NestingDepth {
                depth: 8,
                threshold: 4,
            }),
            confidence: Some(0.65),
            false_positive_shape: Some("ok_unit_return".to_string()),
            risk_category: Some("safety".to_string()),
            evidence: None,
        };
        let json = serde_json::to_string(&finding).expect("serialises");
        let back: Finding = serde_json::from_str(&json).expect("deserialises");
        match back.excess.expect("excess survived") {
            Excess::NestingDepth { depth, threshold } => {
                assert_eq!(depth, 8);
                assert_eq!(threshold, 4);
            }
            other => panic!("unexpected excess: {other:?}"),
        }
        assert_eq!(back.confidence, Some(0.65));
        assert_eq!(back.false_positive_shape.as_deref(), Some("ok_unit_return"));
    }

    #[test]
    fn old_finding_without_amended_fields_deserialises() {
        let raw = r#"{
            "schema_version": 1,
            "id": "F-demo-foo-0",
            "lint": "demo",
            "severity": "warn",
            "axis": "correctness",
            "path": "x.rs",
            "line": 1,
            "col": 1,
            "span": { "start": [1,1], "end": [1,2] },
            "message": "m",
            "local_context": { "inside_unsafe": false, "inside_loop": false, "inside_drop": false, "visibility": "unknown" }
        }"#;
        let f: Finding = serde_json::from_str(raw).expect("deserialises old shape");
        assert_eq!(f.scope, FindingScope::Prod);
        assert_eq!(serde_json::to_value(&f).unwrap()["scope"], "prod");
        let mut test_finding = f.clone();
        test_finding.scope = FindingScope::Test;
        let value = serde_json::to_value(test_finding).unwrap();
        assert_eq!(value["scope"], "test");
        assert_eq!(
            serde_json::from_value::<Finding>(value).unwrap().scope,
            FindingScope::Test
        );
        assert!(f.excess.is_none());
        assert!(f.confidence.is_none());
        assert!(f.false_positive_shape.is_none());
    }
}
