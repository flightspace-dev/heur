//! Per-invocation finding sink + rustc-diagnostic adapter.
//!
//! Every lint emits through [`emit`]: it hands over a [`FindingDraft`], a
//! rustc `&'static Lint`, and the emission span. The collector
//!
//! 1. resolves the span into `path`, `line`, `col`, and snippet,
//! 2. assigns a stable finding ID (via [`crate::report::id`]),
//! 3. appends a [`Finding`] to the invocation's structured buffer,
//! 4. emits the corresponding rustc diagnostic through [`crate::diag::LintDiag`]
//!    so the user's `cargo check` output continues to surface the lint.
//!
//! The per-invocation buffer is flushed to disk by the `HeuristicCallbacks`
//! driver hook after analysis completes. Paths and concurrency-safety
//! semantics are documented in [`flush_invocation`].

mod flush;
mod resolve;
#[cfg(test)]
mod tests;

pub use flush::flush_invocation;
pub(crate) use resolve::current_target_kind;
pub use resolve::initialize_target_kind;

use crate::diag::LintDiag;
use heur_core::wire::{
    BooleanTrap, DensityObs, DiagnosticShapeItem, FileSloc, Finding, FindingDraft, HirCallEdge,
    HirFnNode, HirWildcardDiscard,
};
use rustc_lint::{LateContext, Lint, LintContext};
use rustc_span::Span;
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

// rustc may execute lint passes on a different worker from `after_analysis`.
// Share the wire-only buffer across the invocation so the driver's flush sees
// findings and observations recorded by every compiler worker.
static BUFFER: LazyLock<Mutex<InvocationBuffer>> =
    LazyLock::new(|| Mutex::new(InvocationBuffer::default()));

pub(super) fn with_buffer<R>(f: impl FnOnce(&mut InvocationBuffer) -> R) -> R {
    f(&mut BUFFER.lock().expect("collector buffer poisoned"))
}

#[derive(Default)]
pub(super) struct InvocationBuffer {
    pub(super) findings: Vec<Finding>,
    /// Per-owner structural-ordinal counter keyed by `(lint_name, owner_path)`.
    /// Keeps IDs stable when multiple findings for the same lint land in the
    /// same enclosing owner.
    pub(super) ordinals: HashMap<(String, String), usize>,
    /// Physical source spans already resolved for `(lint_name, owner_path,
    /// normalized_path, span.start, span.end)` in the current invocation.
    /// Prevents a nested HIR walk from re-emitting the same physical span
    /// under the same owner and shifting `ctx{ordinal}` for later sites.
    pub(super) seen_owner_sites: HashSet<(String, String, String, (u32, u32), (u32, u32))>,
    /// Per-file SLOC records fed by the metrics-collect late pass. Cleared
    /// every invocation so the next crate compile starts fresh.
    pub(super) file_sloc: Vec<FileSloc>,
    /// User-source files observed by the metrics pass, including files for
    /// which a SLOC record could not be produced.
    pub(super) analyzed_files: Vec<String>,
    /// Ungated Diagnostic Shape observations (e.g. `single_impl_trait`,
    /// `pass_through_function`). Routed exclusively to `DiagnosticShapeSummary`
    /// and never emitted into `findings`.
    pub(super) diagnostic_shapes: Vec<DiagnosticShapeItem>,
    pub(super) boolean_traps: Vec<BooleanTrap>,
    /// Per-crate allow/expect/unsafe density observations fed by the
    /// density-collect pass.
    pub(super) densities: Vec<DensityObs>,
    /// HIR DefId-resolved call-graph nodes and edges fed by `CallGraphCollect`.
    pub(super) hir_call_graph_nodes: Vec<HirFnNode>,
    pub(super) hir_call_graph_edges: Vec<HirCallEdge>,
    /// HIR `typeck_results` wildcard-discard observations fed by `ErrorSwallowingTypeCollect`.
    pub(super) hir_wildcard_discards: Vec<HirWildcardDiscard>,
}

impl InvocationBuffer {
    pub(super) fn clear_all(&mut self) {
        self.findings.clear();
        self.ordinals.clear();
        self.seen_owner_sites.clear();
        self.file_sloc.clear();
        self.analyzed_files.clear();
        self.diagnostic_shapes.clear();
        self.boolean_traps.clear();
        self.densities.clear();
        self.hir_call_graph_nodes.clear();
        self.hir_call_graph_edges.clear();
        self.hir_wildcard_discards.clear();
    }
}

/// Record a user-source file that rustc analysed in this invocation.
pub fn record_analyzed_file(path: String) {
    let normalized = heur_core::path_identity::normalize(&path);
    with_buffer(|b| {
        if !b.analyzed_files.iter().any(|p| p == &normalized) {
            b.analyzed_files.push(normalized);
        }
    });
}

/// Record a per-file SLOC entry into the current invocation's buffer.
/// Called from `metrics::collect::MetricsCollect::check_crate`.
pub fn record_file_sloc(path: String, sloc: u64, crate_name: String) {
    let normalized = heur_core::path_identity::normalize(&path);
    with_buffer(|b| {
        if !b.file_sloc.iter().any(|entry| {
            entry.path == normalized && entry.crate_name.as_deref() == Some(crate_name.as_str())
        }) {
            b.file_sloc.push(FileSloc {
                path: normalized,
                sloc,
                crate_name: Some(crate_name),
            });
        }
    });
}

/// Record a resolved call's literal boolean observation.
pub fn record_boolean_trap(observation: BooleanTrap) {
    with_buffer(|b| b.boolean_traps.push(observation));
}

/// Record a per-crate density observation. Called from
/// `hir_passes::density::DensityCollect::check_crate_post` once per
/// invocation.
pub fn record_density(obs: DensityObs) {
    with_buffer(|b| b.densities.push(obs));
}

/// Record a HIR `DefId`-resolved function node for call-graph recursion analysis.
pub fn record_hir_fn_node(mut node: HirFnNode) {
    node.path = heur_core::path_identity::normalize(&node.path);
    with_buffer(|b| b.hir_call_graph_nodes.push(node));
}

/// Record a HIR `DefId`-resolved call edge for call-graph recursion analysis.
pub fn record_hir_call_edge(edge: HirCallEdge) {
    with_buffer(|b| b.hir_call_graph_edges.push(edge));
}

/// Record a HIR `typeck_results` wildcard-discard classification.
pub fn record_hir_wildcard_discard(mut obs: HirWildcardDiscard) {
    obs.path = heur_core::path_identity::normalize(&obs.path);
    with_buffer(|b| b.hir_wildcard_discards.push(obs));
}

/// Apply the test exemption used by production-only lints at the emission
/// site as well as at their enclosing definition. Lints that retain findings
/// in tests continue to call `emit` and receive the same scope annotation.
pub fn emit_production<'tcx>(
    cx: &LateContext<'tcx>,
    lint: &'static Lint,
    span: Span,
    draft: FindingDraft,
) {
    if !crate::hir::is_test_context_at(cx.tcx, cx.last_node_with_lint_attrs, span) {
        emit(cx, lint, span, draft);
    }
}

/// Emit an ungated Diagnostic Shape observation (e.g. `single_impl_trait`,
/// `pass_through_function`).
///
/// Emits the rustc diagnostic when enabled, and records a [`DiagnosticShapeItem`]
/// in `InvocationReport.diagnostic_shapes` rather than `InvocationReport.findings`
/// so Diagnostic Shape detectors never enter the Invariant Plane (`[[HE1109]]` §2).
pub fn emit_diagnostic_shape<'tcx>(
    cx: &LateContext<'tcx>,
    lint: &'static Lint,
    span: Span,
    draft: FindingDraft,
) {
    if crate::hir::is_test_context_at(cx.tcx, cx.last_node_with_lint_attrs, span) {
        return;
    }
    let help = draft.remediation.as_ref().map(|r| r.suggestion.clone());
    let mut diag = LintDiag::new(draft.message.clone());
    if let Some(h) = help {
        diag = diag.with_help(h);
    }
    cx.opt_span_lint(lint, Some(span), diag);

    let source_map = cx.tcx.sess.source_map();
    if !lint.report_in_external_macro && span.in_external_macro(source_map) {
        return;
    }

    if let Some(finding) = resolve::resolve(cx, span, draft, false) {
        let item = DiagnosticShapeItem::from_finding(format!("hir::{}", finding.lint.0), &finding);
        with_buffer(|b| b.diagnostic_shapes.push(item));
    }
}

/// Emit a finding through both the structured buffer and the rustc
/// diagnostic stream.
pub fn emit<'tcx>(cx: &LateContext<'tcx>, lint: &'static Lint, span: Span, draft: FindingDraft) {
    let is_test = crate::hir::is_test_context_at(cx.tcx, cx.last_node_with_lint_attrs, span);
    emit_with_scope(cx, lint, span, draft, is_test);
}

/// Emit a finding anchored to a whole source file. Its display span must not
/// inherit the context of an item at that position (often a test item at line
/// 1). Reuse the declaration index used by per-file source metrics, and treat
/// test, bench and example targets as test files regardless of harness mode.
pub fn emit_file<'tcx>(
    cx: &LateContext<'tcx>,
    lint: &'static Lint,
    span: Span,
    draft: FindingDraft,
) {
    let file = cx.tcx.sess.source_map().lookup_source_file(span.lo());
    let is_test =
        !heur_core::cfg::ProductionFilter::is_production_target_kind(&current_target_kind(cx))
            || crate::hir::items::file_is_in_test_context(cx.tcx, &file.name);
    emit_with_scope(cx, lint, span, draft, is_test);
}

fn emit_with_scope<'tcx>(
    cx: &LateContext<'tcx>,
    lint: &'static Lint,
    span: Span,
    draft: FindingDraft,
    is_test: bool,
) {
    let help = draft.remediation.as_ref().map(|r| r.suggestion.clone());
    let mut diag = LintDiag::new(draft.message.clone());
    if let Some(h) = help {
        diag = diag.with_help(h);
    }
    cx.opt_span_lint(lint, Some(span), diag);

    let source_map = cx.tcx.sess.source_map();
    if !lint.report_in_external_macro && span.in_external_macro(source_map) {
        return;
    }

    if let Some(finding) = resolve::resolve(cx, span, draft, is_test) {
        with_buffer(|b| b.findings.push(finding));
    }
}
