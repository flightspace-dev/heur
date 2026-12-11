//! F697 — flag `tokio::spawn(async { ... pending().await ... })` whose
//! `JoinHandle` is dropped (statement-context, `let _ = ...`, or
//! `drop(spawn(...))`). Dropping a `JoinHandle` does **not** signal the
//! background task to stop, so an infinite-wait body keeps the held
//! subscription / channel / file descriptor alive indefinitely.
//!
//! Detection requires:
//!
//! - the spawn site is in **statement context** (no caller awaits or
//!   stores the handle),
//! - or the handle is bound to `let _` / `let _name`,
//! - or the handle is wrapped in `drop(tokio::spawn(...))`,
//! - and the spawned future body contains either
//!   - `pending().await` (any path ending in `pending`), or
//!   - an unbounded `loop { ... }` that contains no `break` and no
//!     visible `select` macro recognising a shutdown channel.
//!
//! Axis: `correctness`. Risk category: `resource_lifecycle`.
//!
//! ## HIR notes
//!
//! - `.await` lowers to `ExprKind::Yield(_, YieldSource::Await { .. })`,
//!   not a `MethodCall("await")`. Earlier slices keyed off the wrong
//!   shape and missed every real-world detached spawn (see F697 review).
//! - `tokio::select!` expands into a `match` over poll results, but so
//!   do many other ordinary HIR constructs (most notably `.await`
//!   itself once it's lowered). Treating any `Match` as a "shutdown
//!   selector" was unsound — we removed that gate and instead require
//!   an explicit `break` in the loop, which is what idiomatic tokio
//!   shutdown patterns produce.
//! - Spawn and non-termination evidence is still matched from resolved path
//!   suffixes and path segment names such as `spawn` and `pending`. A helper
//!   function or differently named alias can hide either side, so the lint is
//!   a heuristic rather than proof that no detached task exists.

use crate::collector;
use crate::hir::{
    enclosing_owner, is_in_drop_scope, is_in_loop_scope, is_in_unsafe_scope, is_test_context,
};
use heur_core::wire::finding::{risk_category, Axis, FindingDraft, LocalContext, Severity};
use rustc_hir::{self as hir, intravisit, intravisit::Visitor};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_span::Span;

declare_lint! {
    pub DETACHED_INFINITE_TASK,
    Warn,
    "spawned task is detached and waits forever — dropping the handle won't shut it down"
}

pub struct DetachedInfiniteTask;
impl_lint_pass!(DetachedInfiniteTask => [DETACHED_INFINITE_TASK]);

pub const LINT_NAME: &str = "detached_infinite_task";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const AXIS: Axis = Axis::Correctness;
pub const DEFAULT_CONFIDENCE: f64 = 0.70;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

impl<'tcx> LateLintPass<'tcx> for DetachedInfiniteTask {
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
            fn visit_stmt(&mut self, stmt: &'tcx hir::Stmt<'tcx>) {
                inspect_stmt(self.cx, stmt, &mut self.hits);
                intravisit::walk_stmt(self, stmt);
            }
            fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
                // `drop(tokio::spawn(...))` is an expression, not a
                // statement — visit_stmt above wouldn't see it on its
                // own. We catch it here so the bare `drop(...)` form
                // (regardless of surrounding statement) is recognised.
                if let Some((span, id)) = match_drop_of_spawn(self.cx, ex) {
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

        // Dedup by span so a `drop(tokio::spawn(...))` statement that
        // also matches via `inspect_stmt` doesn't double-fire.
        let mut seen: std::collections::BTreeSet<(u32, u32)> = std::collections::BTreeSet::new();
        for (span, hir_id) in find.hits {
            let key = (span.lo().0, span.hi().0);
            if !seen.insert(key) {
                continue;
            }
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
                "spawned task is detached and waits forever — dropping the handle won't shut it down",
            )
            .with_help(
                "store the JoinHandle and abort on shutdown, or wire a shutdown channel into the body",
            )
            .with_enclosing_owner(owner)
            .with_local_context(local_context)
            .with_batch_key("detached-infinite-task")
            .with_risk_category(risk_category::RESOURCE_LIFECYCLE);
            collector::emit_production(cx, DETACHED_INFINITE_TASK, span, draft);
        }
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[DETACHED_INFINITE_TASK]);
    store.register_late_lint_pass(Box::new(|_| Box::new(DetachedInfiniteTask)));
}

fn inspect_stmt<'tcx>(
    cx: &LateContext<'tcx>,
    stmt: &'tcx hir::Stmt<'tcx>,
    hits: &mut Vec<(Span, hir::HirId)>,
) {
    match &stmt.kind {
        // Statement-context spawn: `tokio::spawn(async { ... });`.
        hir::StmtKind::Semi(ex) | hir::StmtKind::Expr(ex) => {
            if let Some((s, id)) = match_detached_spawn(cx, ex) {
                hits.push((s, id));
            }
        }
        // `let _ = tokio::spawn(...)` / `let _name = tokio::spawn(...)`.
        hir::StmtKind::Let(local) => {
            let pat_is_wildcard_or_underscore = match &local.pat.kind {
                hir::PatKind::Wild => true,
                hir::PatKind::Binding(_, _, ident, _) => ident.as_str().starts_with('_'),
                _ => false,
            };
            if pat_is_wildcard_or_underscore {
                if let Some(init) = local.init {
                    if let Some((s, id)) = match_detached_spawn(cx, init) {
                        hits.push((s, id));
                    }
                }
            }
        }
        hir::StmtKind::Item(_) => {}
    }
}

/// `drop(tokio::spawn(...))` — visible at expression level. We treat any
/// `drop` callee whose argument is a detached-spawn expression as a hit
/// and report on the outer `drop` span so the diagnostic points at the
/// developer-visible discard.
fn match_drop_of_spawn<'tcx>(
    cx: &LateContext<'tcx>,
    ex: &'tcx hir::Expr<'tcx>,
) -> Option<(Span, hir::HirId)> {
    let hir::ExprKind::Call(callee, args) = &ex.kind else {
        return None;
    };
    if !is_drop_callee(cx, callee) {
        return None;
    }
    let arg = args.first()?;
    match_detached_spawn(cx, arg).map(|(_, _)| (ex.span, ex.hir_id))
}

fn match_detached_spawn<'tcx>(
    cx: &LateContext<'tcx>,
    ex: &'tcx hir::Expr<'tcx>,
) -> Option<(Span, hir::HirId)> {
    let hir::ExprKind::Call(callee, args) = &ex.kind else {
        return None;
    };
    if !is_tokio_spawn(cx, callee) {
        return None;
    }
    let arg = args.first()?;
    if body_has_indefinite_wait(cx, arg) {
        Some((ex.span, ex.hir_id))
    } else {
        None
    }
}

fn is_drop_callee<'tcx>(cx: &LateContext<'tcx>, callee: &'tcx hir::Expr<'tcx>) -> bool {
    let hir::ExprKind::Path(qpath) = &callee.kind else {
        return false;
    };
    let Some(def_id) = cx.qpath_res(qpath, callee.hir_id).opt_def_id() else {
        return false;
    };
    let path = cx.tcx.def_path_str(def_id);
    path == "std::mem::drop" || path == "core::mem::drop" || path.ends_with("::mem::drop")
}

fn is_tokio_spawn<'tcx>(cx: &LateContext<'tcx>, callee: &'tcx hir::Expr<'tcx>) -> bool {
    let hir::ExprKind::Path(qpath) = &callee.kind else {
        return false;
    };
    let Some(def_id) = cx.qpath_res(qpath, callee.hir_id).opt_def_id() else {
        return false;
    };
    let path = cx.tcx.def_path_str(def_id);
    // Recognise the canonical `spawn` entry points regardless of how
    // the caller spelled the import. Different tokio versions and
    // re-export paths produce slightly different `def_path_str`
    // outputs (`tokio::task::spawn`, `tokio::task::spawn::spawn`,
    // `tokio::runtime::task::spawn`). Constrain on the terminal
    // segment + a `tokio` ancestor to avoid matching unrelated
    // `spawn` functions.
    if !path.ends_with("::spawn") && path != "spawn" {
        return false;
    }
    path.split("::").any(|seg| seg == "tokio")
}

/// Heuristic: the spawned future contains either
///
/// - a `pending().await` call (`.await` lowers to
///   `ExprKind::Yield(_, YieldSource::Await { .. })`, so we look for a
///   `Yield-Await` whose value expression resolves to a call to a
///   function named `pending`), or
/// - a `loop { ... }` whose body has no `break` (idiomatic tokio
///   shutdown wiring uses `break` to exit the select-driven loop, so a
///   loop without any `break` reachable from the spawn body is treated
///   as detached infinite work).
///
/// We do not treat `Match` as a `tokio::select!` proxy — `.await` itself
/// lowers to a match, so that gate produced false negatives on every
/// async body. Idiomatic shutdown loops produce `break` regardless of
/// whether they're driven by `select!` or hand-rolled timing.
fn body_has_indefinite_wait<'tcx>(cx: &LateContext<'tcx>, ex: &'tcx hir::Expr<'tcx>) -> bool {
    let body = match &ex.kind {
        hir::ExprKind::Closure(c) => cx.tcx.hir_body(c.body).value,
        _ => ex,
    };
    struct Scan<'a, 'tcx> {
        cx: &'a LateContext<'tcx>,
        saw_pending_await: bool,
        saw_pending_call: bool,
    }
    impl<'a, 'tcx> Visitor<'tcx> for Scan<'a, 'tcx> {
        fn visit_nested_body(&mut self, body_id: hir::BodyId) {
            // Async blocks lower into a nested coroutine body whose
            // contents (including the `Yield(_, YieldSource::Await)`
            // we care about) live inside the nested body, not in the
            // surface expression tree. `intravisit` does NOT descend
            // into nested bodies by default — override so we follow
            // the async-block contents.
            let body = self.cx.tcx.hir_body(body_id);
            self.visit_expr(body.value);
        }
        fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
            match &ex.kind {
                hir::ExprKind::Yield(value, hir::YieldSource::Await { .. })
                    if expr_calls_pending(self.cx, value) =>
                {
                    self.saw_pending_await = true;
                }
                hir::ExprKind::Call(..) if expr_calls_pending(self.cx, ex) => {
                    // Fallback when the Yield wrapper isn't visible
                    // in the visible expression tree (e.g. an async
                    // closure whose await desugar lives in a
                    // separately-keyed coroutine body that
                    // `visit_nested_body` doesn't reach). Recording
                    // the bare Call is acceptable because we already
                    // know we're inside an async-block body —
                    // `pending()` outside an await is itself
                    // suspicious enough to flag.
                    self.saw_pending_call = true;
                }
                _ => {}
            }
            intravisit::walk_expr(self, ex);
        }
    }
    let mut s = Scan {
        cx,
        saw_pending_await: false,
        saw_pending_call: false,
    };
    s.visit_expr(body);
    // Top-level loop detection: walk the closure-body Block's
    // statements / trailing expression looking for an immediate
    // `loop {}` whose surface block has no `break`. We cannot trust
    // the recursive `Loop`/`Break` flags because `.await` itself
    // desugars into a poll loop with break-on-Ready, which would
    // make every async body look "loop+break".
    let saw_top_level_unbounded = top_level_unbounded_loop(body);
    s.saw_pending_await || s.saw_pending_call || saw_top_level_unbounded
}

fn top_level_unbounded_loop<'tcx>(body: &'tcx hir::Expr<'tcx>) -> bool {
    let block = match &body.kind {
        hir::ExprKind::Block(b, _) => b,
        _ => return false,
    };
    if let Some(expr) = block.expr {
        if is_loop_with_no_surface_break(expr) {
            return true;
        }
    }
    for stmt in block.stmts {
        if let hir::StmtKind::Expr(e) | hir::StmtKind::Semi(e) = &stmt.kind {
            if is_loop_with_no_surface_break(e) {
                return true;
            }
        }
    }
    false
}

fn is_loop_with_no_surface_break<'tcx>(ex: &'tcx hir::Expr<'tcx>) -> bool {
    let hir::ExprKind::Loop(loop_block, _, hir::LoopSource::Loop, _) = &ex.kind else {
        return false;
    };
    !block_has_surface_break(loop_block)
}

/// Look for an explicit `break` or `return` directly in the loop's block surface
/// (statement list or trailing expr). We deliberately do NOT recurse —
/// a break nested inside a closure / desugared `.await` poll loop
/// doesn't represent a developer-visible exit and would mask real
/// detached-infinite-loop bugs.
fn block_has_surface_break<'tcx>(block: &'tcx hir::Block<'tcx>) -> bool {
    if block.expr.is_some_and(expr_has_surface_break) {
        return true;
    }
    block.stmts.iter().any(|stmt| match &stmt.kind {
        hir::StmtKind::Expr(e) | hir::StmtKind::Semi(e) => expr_has_surface_break(e),
        _ => false,
    })
}

fn expr_has_surface_break<'tcx>(expr: &'tcx hir::Expr<'tcx>) -> bool {
    if is_surface_exit(expr) {
        return true;
    }
    match &expr.kind {
        hir::ExprKind::If(_, then_expr, else_expr) => {
            block_or_expr_has_surface_break(then_expr)
                || else_expr.is_some_and(block_or_expr_has_surface_break)
        }
        hir::ExprKind::Match(_, arms, _) => arms
            .iter()
            .any(|arm| block_or_expr_has_surface_break(arm.body)),
        _ => false,
    }
}

fn block_or_expr_has_surface_break<'tcx>(ex: &'tcx hir::Expr<'tcx>) -> bool {
    if is_surface_exit(ex) {
        return true;
    }
    if let hir::ExprKind::Block(b, _) = &ex.kind {
        return block_has_surface_break(b);
    }
    false
}

fn is_surface_exit(ex: &hir::Expr<'_>) -> bool {
    matches!(ex.kind, hir::ExprKind::Break(..) | hir::ExprKind::Ret(..))
}

/// Recognise calls of any function whose terminal segment is `pending`.
/// Covers `futures::future::pending()`, `core::future::pending()`,
/// `tokio::sync::oneshot::*::pending()`, and `pending::<T>()` typed
/// turbofish forms. We resolve through `qpath_res` when available so we
/// don't spuriously match a method named `pending` on an unrelated
/// receiver.
fn expr_calls_pending<'tcx>(cx: &LateContext<'tcx>, ex: &'tcx hir::Expr<'tcx>) -> bool {
    if let hir::ExprKind::Call(callee, _) = &ex.kind {
        if let hir::ExprKind::Path(qpath) = &callee.kind {
            if let Some(def_id) = cx.qpath_res(qpath, callee.hir_id).opt_def_id() {
                let path = cx.tcx.def_path_str(def_id);
                if path.ends_with("::pending") {
                    return true;
                }
            }
            let last_seg = match qpath {
                hir::QPath::Resolved(_, p) => p.segments.last(),
                hir::QPath::TypeRelative(_, seg) => Some(*seg),
            };
            if let Some(seg) = last_seg {
                if seg.ident.name.as_str() == "pending" {
                    return true;
                }
            }
        }
    }
    if let hir::ExprKind::MethodCall(seg, _, _, _) = &ex.kind {
        return seg.ident.name.as_str() == "pending";
    }
    false
}
