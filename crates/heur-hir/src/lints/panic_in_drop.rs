//! Flag `panic!()` / `unreachable!()` / `unimplemented!()` inside `Drop::drop`.
//!
//! A panic during drop-while-unwinding aborts the whole process. Catching
//! this at lint time is strictly better than at runtime.

use crate::collector;
use crate::hir::{
    enclosing_owner, is_drop_impl_method, is_in_unsafe_scope, is_panic_macro, is_test_context,
};
use heur_core::wire::finding::{Axis, FindingDraft, LocalContext, Severity};
use rustc_hir as hir;
use rustc_hir::intravisit::{self, Visitor};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_span::Span;

declare_lint! {
    pub PANIC_IN_DROP,
    Deny,
    "panic inside `Drop::drop` aborts the process on double-unwind",
    report_in_external_macro
}

pub struct PanicInDrop;
impl_lint_pass!(PanicInDrop => [PANIC_IN_DROP]);

pub const LINT_NAME: &str = "panic_in_drop";
/// Finding severity emitted by this lint and published by the rule catalog.
pub const DEFAULT_SEVERITY: Severity = Severity::Deny;
pub const AXIS: Axis = Axis::Wcet;
pub const DEFAULT_CONFIDENCE: f64 = 1.00;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

impl<'tcx> LateLintPass<'tcx> for PanicInDrop {
    fn check_fn(
        &mut self,
        cx: &LateContext<'tcx>,
        _: hir::intravisit::FnKind<'tcx>,
        _: &'tcx hir::FnDecl<'tcx>,
        body: &'tcx hir::Body<'tcx>,
        _: Span,
        def_id: hir::def_id::LocalDefId,
    ) {
        if !is_drop_impl_method(cx, def_id) {
            return;
        }
        if is_test_context(cx.tcx, def_id.to_def_id()) {
            return;
        }

        struct Find<'a, 'tcx> {
            cx: &'a LateContext<'tcx>,
            hits: Vec<(Span, hir::HirId)>,
        }
        impl<'a, 'tcx> Visitor<'tcx> for Find<'a, 'tcx> {
            fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
                if is_panic_macro(self.cx, ex) {
                    // Record the macro-invocation site, not the internal
                    // `panic_fmt` call. This is both more user-useful AND
                    // it avoids the external-macro filter that would
                    // otherwise drop the diagnostic.
                    self.hits.push((ex.span.source_callsite(), ex.hir_id));
                }
                intravisit::walk_expr(self, ex);
            }
        }
        let mut find = Find {
            cx,
            hits: Vec::new(),
        };
        find.visit_expr(body.value);

        for (span, hir_id) in find.hits {
            let owner = enclosing_owner(cx, hir_id);
            let local_context = LocalContext {
                inside_unsafe: is_in_unsafe_scope(cx, hir_id),
                inside_loop: false,
                inside_drop: true,
                visibility: owner.visibility().into(),
                err_kind: None,
            };
            let draft = FindingDraft::new(
                LINT_NAME,
                DEFAULT_SEVERITY,
                AXIS,
                "panic inside `Drop::drop`",
            )
            .with_help("return early or log — a panic during unwind aborts the process")
            .with_enclosing_owner(owner)
            .with_local_context(local_context)
            .with_batch_key("panic-in-drop");
            collector::emit_production(cx, PANIC_IN_DROP, span, draft);
        }
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[PANIC_IN_DROP]);
    store.register_late_lint_pass(Box::new(|_| Box::new(PanicInDrop)));
}
