//! Cancellation-unsafe Tokio I/O futures created in `tokio::select!`.
//! A branch expression wrapped in `tokio::time::timeout(..)` is detected:
//! dropping the timeout also drops its unfinished I/O future. An inline async
//! block containing the I/O call is detected as well. The ancestry check
//! follows only calls syntactically nested in the select branch expression;
//! a future created elsewhere and passed into the branch is outside its scope.

use crate::collector;
use crate::hir::{enclosing_owner, is_test_context};
use heur_core::wire::finding::{Axis, FindingDraft, Severity};
use rustc_hir as hir;
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};

declare_lint! {
    pub CANCELLATION_UNSAFE_SELECT,
    Warn,
    "a cancellation-unsafe Tokio I/O future is created in a select branch"
}

pub struct CancellationUnsafeSelect;
impl_lint_pass!(CancellationUnsafeSelect => [CANCELLATION_UNSAFE_SELECT]);

pub const LINT_NAME: &str = "cancellation_unsafe_select";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const AXIS: Axis = Axis::Correctness;
pub const DEFAULT_CONFIDENCE: f64 = 0.85;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

impl<'tcx> LateLintPass<'tcx> for CancellationUnsafeSelect {
    fn check_expr(&mut self, cx: &LateContext<'tcx>, ex: &'tcx hir::Expr<'tcx>) {
        let hir::ExprKind::MethodCall(_, _, _, _) = ex.kind else {
            return;
        };
        let Some(def_id) = cx.typeck_results().type_dependent_def_id(ex.hir_id) else {
            return;
        };
        let method = cx.tcx.def_path_str(def_id);
        if !matches!(
            method.as_str(),
            "tokio::io::AsyncReadExt::read_exact"
                | "tokio::io::AsyncReadExt::read_to_end"
                | "tokio::io::AsyncReadExt::read_to_string"
                | "tokio::io::AsyncWriteExt::write_all"
                | "tokio::io::AsyncWriteExt::write_all_buf"
        ) {
            return;
        }
        if is_test_context(cx.tcx, ex.hir_id.owner.def_id.to_def_id()) {
            return;
        }

        // Tokio's expansion places each branch future under a generated tuple.
        // The first generated ancestor distinguishes it from a call in a branch
        // handler, which is also inside the select expansion but runs after
        // selection and is not dropped when another branch wins.
        let mut branch_future = false;
        for (_, node) in cx.tcx.hir_parent_iter(ex.hir_id) {
            let hir::Node::Expr(parent) = node else {
                continue;
            };
            let data = parent.span.ctxt().outer_expn_data();
            let is_tokio_select = data
                .macro_def_id
                .is_some_and(|id| cx.tcx.def_path_str(id) == "tokio::select");
            if is_tokio_select {
                branch_future = matches!(parent.kind, hir::ExprKind::Tup(_));
                break;
            }
        }
        if !branch_future {
            return;
        }
        let draft = FindingDraft::new(
            LINT_NAME,
            DEFAULT_SEVERITY,
            AXIS,
            format!("{method} future can lose partial I/O when another select branch wins"),
        )
        .with_help("create and pin the future outside the select loop, then poll &mut future")
        .with_enclosing_owner(enclosing_owner(cx, ex.hir_id))
        .with_batch_key("cancellation-unsafe-select");
        collector::emit_production(cx, CANCELLATION_UNSAFE_SELECT, ex.span, draft);
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[CANCELLATION_UNSAFE_SELECT]);
    store.register_late_lint_pass(Box::new(|_| Box::new(CancellationUnsafeSelect)));
}
