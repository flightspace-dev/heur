//! F697 — flag `block_in_place(.. Handle::current().block_on(..))` patterns.
//!
//! A `block_in_place` paired with `Handle::current().block_on(..)` is a
//! sync-bridge that panics on a current-thread runtime, hangs on a
//! single-threaded runtime, and only happens to work on a multi-threaded
//! runtime in the lucky case. Treat it as a runtime-concurrency hazard,
//! not idiomatic glue.
//!
//! Limitation: the inner bridge is recognised from the `current` and
//! `block_on` method segment names. A helper that performs either call (or a
//! differently named wrapper) hides the pattern, so this is a heuristic and
//! not proof that a sync bridge is absent.
//!
//! Remediation: refactor the call site to be `async`, or use
//! `tokio::task::spawn_blocking` for genuine sync work bridged into the
//! runtime.
//!
//! Axis: `correctness`. Risk category: `runtime_concurrency`.

use crate::collector;
use crate::hir::{
    enclosing_owner, is_in_drop_scope, is_in_loop_scope, is_in_unsafe_scope, is_test_context,
};
use heur_core::wire::finding::{risk_category, Axis, FindingDraft, LocalContext, Severity};
use rustc_hir::{self as hir, intravisit, intravisit::Visitor};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_span::Span;

declare_lint! {
    pub SYNC_BLOCK_ON_RUNTIME,
    Warn,
    "`block_in_place(.. Handle::current().block_on(..))` is a runtime-fragile sync bridge"
}

pub struct SyncBlockOnRuntime;
impl_lint_pass!(SyncBlockOnRuntime => [SYNC_BLOCK_ON_RUNTIME]);

/// Scoring axis emitted by this lint and published by the rule catalog.
pub const AXIS: Axis = Axis::Correctness;
pub const LINT_NAME: &str = "sync_block_on_runtime";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const DEFAULT_CONFIDENCE: f64 = 0.80;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

impl<'tcx> LateLintPass<'tcx> for SyncBlockOnRuntime {
    fn check_fn(
        &mut self,
        cx: &LateContext<'tcx>,
        _: hir::intravisit::FnKind<'tcx>,
        _: &'tcx hir::FnDecl<'tcx>,
        body: &'tcx hir::Body<'tcx>,
        _: Span,
        def_id: hir::def_id::LocalDefId,
    ) {
        if is_test_context(cx.tcx, def_id.to_def_id()) {
            return;
        }

        struct Find<'a, 'tcx> {
            cx: &'a LateContext<'tcx>,
            hits: Vec<(Span, hir::HirId)>,
        }
        impl<'a, 'tcx> Visitor<'tcx> for Find<'a, 'tcx> {
            fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
                if let Some((span, id)) = match_block_in_place_with_block_on(self.cx, ex) {
                    self.hits.push((span, id));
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
                inside_loop: is_in_loop_scope(cx, hir_id),
                inside_drop: is_in_drop_scope(cx, hir_id),
                visibility: owner.visibility().into(),
                err_kind: None,
            };
            let draft = FindingDraft::new(
                LINT_NAME,
                DEFAULT_SEVERITY,
                AXIS,
                "`block_in_place` + `Handle::current().block_on(..)` is a runtime-fragile sync bridge",
            )
            .with_help(
                "make the call site `async` or use `tokio::task::spawn_blocking` for sync work",
            )
            .with_enclosing_owner(owner)
            .with_local_context(local_context)
            .with_batch_key("sync-block-on-runtime")
            .with_risk_category(risk_category::RUNTIME_CONCURRENCY);
            collector::emit_production(cx, SYNC_BLOCK_ON_RUNTIME, span, draft);
        }
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[SYNC_BLOCK_ON_RUNTIME]);
    store.register_late_lint_pass(Box::new(|_| Box::new(SyncBlockOnRuntime)));
}

/// Match `tokio::task::block_in_place(|| <body containing block_on>)`. We
/// recognise the call by callee def-path (cheaper than name-only and
/// resilient to local re-exports) and require the closure body to contain
/// `Handle::current().block_on(..)`.
fn match_block_in_place_with_block_on<'tcx>(
    cx: &LateContext<'tcx>,
    ex: &'tcx hir::Expr<'tcx>,
) -> Option<(Span, hir::HirId)> {
    let hir::ExprKind::Call(callee, args) = &ex.kind else {
        return None;
    };
    if !is_block_in_place_callee(cx, callee) {
        return None;
    }
    let arg = args.first()?;
    let hir::ExprKind::Closure(closure) = &arg.kind else {
        return None;
    };
    let closure_body = cx.tcx.hir_body(closure.body);
    if !contains_handle_current_block_on(closure_body.value) {
        return None;
    }
    Some((ex.span, ex.hir_id))
}

fn is_block_in_place_callee<'tcx>(cx: &LateContext<'tcx>, callee: &'tcx hir::Expr<'tcx>) -> bool {
    let hir::ExprKind::Path(qpath) = &callee.kind else {
        return false;
    };
    let Some(def_id) = cx.qpath_res(qpath, callee.hir_id).opt_def_id() else {
        return false;
    };
    let path = cx.tcx.def_path_str(def_id);
    path == "tokio::task::block_in_place" || path.ends_with("::block_in_place")
}

fn receiver_calls_current(recv: &hir::Expr<'_>) -> bool {
    match &recv.kind {
        hir::ExprKind::MethodCall(rseg, _, _, _) => rseg.ident.name.as_str() == "current",
        hir::ExprKind::Call(callee, _) => matches!(
            &callee.kind,
            hir::ExprKind::Path(hir::QPath::TypeRelative(_, seg2))
                if seg2.ident.name.as_str() == "current"
        ),
        _ => false,
    }
}

fn contains_handle_current_block_on<'tcx>(ex: &'tcx hir::Expr<'tcx>) -> bool {
    struct Find {
        seen_handle_current: bool,
        seen_block_on: bool,
    }
    impl<'tcx> Visitor<'tcx> for Find {
        fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
            if let hir::ExprKind::MethodCall(seg, recv, ..) = &ex.kind {
                if seg.ident.name.as_str() == "block_on" {
                    self.seen_block_on = true;
                    if receiver_calls_current(recv) {
                        self.seen_handle_current = true;
                    }
                }
            }
            intravisit::walk_expr(self, ex);
        }
    }
    let mut f = Find {
        seen_handle_current: false,
        seen_block_on: false,
    };
    f.visit_expr(ex);
    f.seen_handle_current && f.seen_block_on
}
