//! HIR-level call-graph resolution and dominating-guard analysis.
//!
//! Resolves direct function calls (`ExprKind::Call`) and method calls
//! (`ExprKind::MethodCall`) using rustc's `DefId` and `TypeckResults` rather
//! than syntactic leaf-name heuristics. Local bindings/closures (such as
//! `let run = |tx| ...; run(tx)`) never alias unrelated functions sharing the
//! same identifier, and method calls on distinct receiver types (such as
//! `self.inner.foo()`) resolve to their actual target `DefId` instead of
//! falsely self-recursing.

use rustc_hir as hir;
use rustc_hir::def::DefKind;
use rustc_hir::def_id::DefId;
use rustc_hir::intravisit::{self, Visitor};
use rustc_lint::LateContext;
use rustc_middle::ty;
use rustc_span::Span;

use crate::hir::is_from_macro_expansion;

/// A single HIR-resolved call site discovered inside a function body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCallSite {
    pub callee_def_id: DefId,
    pub span: Span,
    pub is_guarded: bool,
}

/// Canonical `DefId` key stable across crates and compilation targets in a workspace.
///
/// Includes the defining crate's [`rustc_span::def_id::StableCrateId`] and the
/// item's [`rustc_hir::def_id::DefPathHash`] local hash so distinct targets that
/// share a crate name (such as a package's `lib` and `bin` both named `demo`)
/// never collide, while cross-crate calls still match the defining crate's node.
pub fn canonical_def_key(tcx: ty::TyCtxt<'_>, def_id: DefId) -> String {
    let crate_name = tcx.crate_name(def_id.krate);
    let stable_crate_id = tcx.stable_crate_id(def_id.krate);
    let def_path_hash = tcx.def_path_hash(def_id);
    format!(
        "{crate_name}[{:016x}]::{:016x}",
        stable_crate_id.as_u64(),
        def_path_hash.local_hash().as_u64()
    )
}

/// Collect every resolved function/method call site within `body`, along with
/// whether the call is dominated by a control-flow / depth / visited-set guard.
///
/// Walks into nested closures and compiler-desugared `async fn` coroutine
/// bodies (using their matching `TypeckResults`), while stopping at nested
/// `Item` definitions (`fn inner() {}`, etc.), anonymous consts (`[0; N]`,
/// const generic args), and inline `const { ... }` blocks, which are either
/// compile-time constants or analysed as their own call-graph nodes with their
/// own `TypeckResults`.
pub fn collect_body_calls<'tcx>(
    cx: &LateContext<'tcx>,
    body: &'tcx hir::Body<'tcx>,
) -> Vec<ResolvedCallSite> {
    let owner_def_id = body.value.hir_id.owner.def_id;
    if !cx.tcx.has_typeck_results(owner_def_id) {
        return Vec::new();
    }
    let typeck = cx.tcx.typeck(owner_def_id);
    if body.value.hir_id.owner != typeck.hir_owner {
        return Vec::new();
    }
    let mut visitor = BodyCallCollector {
        cx,
        typeck,
        conditional_depth: 0,
        dominating_guard: false,
        calls: Vec::new(),
    };
    visitor.visit_expr(body.value);
    visitor.calls
}

struct BodyCallCollector<'a, 'tcx> {
    cx: &'a LateContext<'tcx>,
    typeck: &'tcx ty::TypeckResults<'tcx>,
    conditional_depth: usize,
    dominating_guard: bool,
    calls: Vec<ResolvedCallSite>,
}

impl<'a, 'tcx> BodyCallCollector<'a, 'tcx> {
    fn is_currently_guarded(&self) -> bool {
        self.conditional_depth > 0 || self.dominating_guard
    }

    fn resolve_call_expr(&self, expr: &'tcx hir::Expr<'tcx>) -> Option<DefId> {
        let typeck = self.typeck;
        if expr.hir_id.owner != typeck.hir_owner {
            return None;
        }
        match expr.kind {
            hir::ExprKind::Call(callee, _) => {
                if callee.hir_id.owner != typeck.hir_owner {
                    return None;
                }
                // Only `ty::FnDef` resolves to a concrete static function/method.
                // Local closures (`ty::Closure`) and `Fn` trait objects/pointers
                // intentionally return `None` so local bindings never alias
                // unrelated functions by leaf name.
                let callee_ty = typeck.expr_ty_opt(callee)?;
                let ty::FnDef(def_id, args) = callee_ty.kind() else {
                    return None;
                };
                if !matches!(
                    self.cx.tcx.def_kind(*def_id),
                    DefKind::Fn | DefKind::AssocFn
                ) {
                    return None;
                }
                let resolved = args.no_bound_vars().map_or(*def_id, |plain| {
                    self.refine_trait_impl_def_id(*def_id, plain)
                });
                Some(resolved)
            }
            hir::ExprKind::MethodCall(..) => {
                let def_id = typeck.type_dependent_def_id(expr.hir_id)?;
                if !matches!(self.cx.tcx.def_kind(def_id), DefKind::Fn | DefKind::AssocFn) {
                    return None;
                }
                let args = typeck.node_args(expr.hir_id);
                Some(self.refine_trait_impl_def_id(def_id, args))
            }
            _ => None,
        }
    }

    /// When a call targets a trait method and the receiver/type arguments are
    /// concrete enough for rustc to resolve the implementation, map to the
    /// concrete impl `DefId` so `self.inner.foo()` on `<Wrapper as Trait>::foo`
    /// resolves to `<Inner as Trait>::foo` while `self.foo()` resolves back to
    /// `<Wrapper as Trait>::foo`.
    fn refine_trait_impl_def_id(&self, def_id: DefId, args: ty::GenericArgs<'tcx>) -> DefId {
        if self.cx.tcx.def_kind(def_id) != DefKind::AssocFn {
            return def_id;
        }
        if self.cx.tcx.trait_of_assoc(def_id).is_none() {
            return def_id;
        }
        let typing_env = self.cx.typing_env();
        let Ok(Some(instance)) = ty::Instance::try_resolve(self.cx.tcx, typing_env, def_id, args)
        else {
            return def_id;
        };
        match instance.def {
            ty::InstanceKind::Item(resolved) => resolved,
            _ => def_id,
        }
    }
}

impl<'a, 'tcx> Visitor<'tcx> for BodyCallCollector<'a, 'tcx> {
    fn visit_nested_body(&mut self, body_id: hir::BodyId) {
        // Only walk into closures and compiler-desugared coroutine bodies;
        // anonymous consts (`AnonConst`), inline `const { ... }` blocks, and
        // nested items have independent owners/const-eval semantics and must
        // never be queried against the enclosing function's `TypeckResults`.
        let body_owner = self.cx.tcx.hir_body_owner_def_id(body_id);
        if !matches!(
            self.cx.tcx.def_kind(body_owner),
            DefKind::Closure | DefKind::SyntheticCoroutineBody
        ) {
            return;
        }
        let body = self.cx.tcx.hir_body(body_id);
        let prev_typeck = self.typeck;
        if body.value.hir_id.owner != self.typeck.hir_owner {
            if !self.cx.tcx.has_typeck_results(body_owner) {
                return;
            }
            let nested_typeck = self.cx.tcx.typeck_body(body_id);
            if nested_typeck.hir_owner != body.value.hir_id.owner {
                return;
            }
            self.typeck = nested_typeck;
        }
        // Save/restore `dominating_guard` so guards inside a closure do not
        // leak out to statements after the closure definition, while preserving
        // any guard that already dominated the closure's creation.
        let prev_guard = self.dominating_guard;
        self.visit_expr(body.value);
        self.dominating_guard = prev_guard;
        self.typeck = prev_typeck;
    }

    fn visit_anon_const(&mut self, _anon_const: &'tcx hir::AnonConst) {
        // Anonymous consts (array repeat lengths `[0; N]`, array type lengths,
        // const generic arguments) are independently typechecked compile-time
        // bodies, not runtime calls of the enclosing function.
    }

    fn visit_nested_item(&mut self, _id: hir::ItemId) {
        // Nested `fn` / `impl` / `const` / `static` items are analysed
        // independently by `check_fn` with their own `TypeckResults`.
    }

    fn visit_nested_trait_item(&mut self, _id: hir::TraitItemId) {}

    fn visit_nested_impl_item(&mut self, _id: hir::ImplItemId) {}

    fn visit_nested_foreign_item(&mut self, _id: hir::ForeignItemId) {}

    fn visit_block(&mut self, block: &'tcx hir::Block<'tcx>) {
        let prev_guard = self.dominating_guard;
        for stmt in block.stmts {
            self.visit_stmt(stmt);
            if stmt_establishes_dominating_guard(self.cx, self.typeck, stmt) {
                self.dominating_guard = true;
            }
        }
        if let Some(tail) = block.expr {
            self.visit_expr(tail);
        }
        self.dominating_guard = prev_guard;
    }

    fn visit_expr(&mut self, expr: &'tcx hir::Expr<'tcx>) {
        if matches!(expr.kind, hir::ExprKind::ConstBlock(_)) {
            // Inline `const { ... }` blocks are compile-time evaluated bodies
            // with their own owner boundary; do not traverse them as runtime
            // calls under the enclosing function's `TypeckResults`.
            return;
        }
        if !is_from_macro_expansion(expr.span) {
            if let Some(callee_def_id) = self.resolve_call_expr(expr) {
                self.calls.push(ResolvedCallSite {
                    callee_def_id,
                    span: expr.span,
                    is_guarded: self.is_currently_guarded(),
                });
            }
        }

        match expr.kind {
            hir::ExprKind::If(cond, then_expr, else_expr) => {
                self.visit_expr(cond);
                let is_trivially_true = is_bool_literal_true(cond);
                if !is_trivially_true {
                    self.conditional_depth += 1;
                }
                self.visit_expr(then_expr);
                if let Some(else_expr) = else_expr {
                    self.visit_expr(else_expr);
                }
                if !is_trivially_true {
                    self.conditional_depth -= 1;
                }
            }
            hir::ExprKind::Match(scrutinee, arms, source) => {
                self.visit_expr(scrutinee);
                // Only programmer-written `match` expressions establish a
                // conditional branch guard. Lowered `for` loops, `?`, and
                // `.await` matches must NOT mark an unguarded recursive call
                // inside a `for` loop as guarded.
                let is_source_match =
                    matches!(source, hir::MatchSource::Normal | hir::MatchSource::Postfix);
                if is_source_match {
                    self.conditional_depth += 1;
                }
                for arm in arms {
                    self.visit_arm(arm);
                }
                if is_source_match {
                    self.conditional_depth -= 1;
                }
            }
            hir::ExprKind::Loop(block, _, _, _) => {
                // Bare `loop` and desugared `for` loops do not themselves bound
                // recursion; guards inside the loop block (e.g., `if depth >= MAX
                // { break; }` or `if !visited.insert(x) { continue; }`) establish
                // dominance via `visit_block`.
                self.visit_block(block);
            }
            hir::ExprKind::Block(block, _) => {
                self.visit_block(block);
            }
            _ => intravisit::walk_expr(self, expr),
        }
    }
}

fn is_bool_literal_true(expr: &hir::Expr<'_>) -> bool {
    matches!(
        expr.kind,
        hir::ExprKind::Lit(lit) if matches!(lit.node, rustc_ast::LitKind::Bool(true))
    )
}

/// Returns `true` when `stmt` conditionally exits the enclosing function or
/// loop (`return`, `break`, `continue`, `panic!`, `bail!`, `let ... else`),
/// thereby dominating all subsequent statements in the same block.
fn stmt_establishes_dominating_guard<'tcx>(
    cx: &LateContext<'tcx>,
    typeck: &'tcx ty::TypeckResults<'tcx>,
    stmt: &'tcx hir::Stmt<'tcx>,
) -> bool {
    match stmt.kind {
        hir::StmtKind::Let(local) => local.els.is_some(),
        hir::StmtKind::Expr(expr) | hir::StmtKind::Semi(expr) => {
            expr_establishes_dominating_guard(cx, typeck, expr)
        }
        hir::StmtKind::Item(_) => false,
    }
}

fn expr_establishes_dominating_guard<'tcx>(
    cx: &LateContext<'tcx>,
    typeck: &'tcx ty::TypeckResults<'tcx>,
    expr: &'tcx hir::Expr<'tcx>,
) -> bool {
    match expr.kind {
        hir::ExprKind::If(cond, then_expr, else_expr) => {
            if is_bool_literal_true(cond) {
                return false;
            }
            expr_always_terminates(cx, typeck, then_expr)
                || else_expr.is_some_and(|e| expr_always_terminates(cx, typeck, e))
        }
        hir::ExprKind::Match(_, arms, hir::MatchSource::Normal | hir::MatchSource::Postfix) => {
            let any_terminates = arms
                .iter()
                .any(|arm| expr_always_terminates(cx, typeck, arm.body));
            let any_continues = arms
                .iter()
                .any(|arm| !expr_always_terminates(cx, typeck, arm.body));
            any_terminates && any_continues
        }
        hir::ExprKind::DropTemps(inner) => expr_establishes_dominating_guard(cx, typeck, inner),
        _ => false,
    }
}

fn expr_always_terminates<'tcx>(
    cx: &LateContext<'tcx>,
    typeck: &'tcx ty::TypeckResults<'tcx>,
    expr: &'tcx hir::Expr<'tcx>,
) -> bool {
    match expr.kind {
        hir::ExprKind::Ret(..) | hir::ExprKind::Break(..) | hir::ExprKind::Continue(..) => true,
        hir::ExprKind::Block(block, _) => {
            block.stmts.iter().any(|stmt| match stmt.kind {
                hir::StmtKind::Expr(e) | hir::StmtKind::Semi(e) => {
                    expr_always_terminates(cx, typeck, e)
                }
                hir::StmtKind::Let(local) => local
                    .init
                    .is_some_and(|init| expr_always_terminates(cx, typeck, init)),
                hir::StmtKind::Item(_) => false,
            }) || block
                .expr
                .is_some_and(|tail| expr_always_terminates(cx, typeck, tail))
        }
        hir::ExprKind::DropTemps(inner) => expr_always_terminates(cx, typeck, inner),
        hir::ExprKind::Call(..) => {
            crate::hir::is_panic_macro(cx, expr) || is_never_typed(typeck, expr)
        }
        _ => is_never_typed(typeck, expr),
    }
}

fn is_never_typed<'tcx>(
    typeck: &'tcx ty::TypeckResults<'tcx>,
    expr: &'tcx hir::Expr<'tcx>,
) -> bool {
    if expr.hir_id.owner != typeck.hir_owner {
        return false;
    }
    typeck.expr_ty_opt(expr).is_some_and(|t| t.is_never())
}
