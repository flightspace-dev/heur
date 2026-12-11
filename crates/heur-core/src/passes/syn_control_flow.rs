//! Pure-syntactic control-flow & signature complexity analysis over `syn` AST.
//!
//! Implements the exact `[[HE1043]]`/`[[HE1044]]` source-level nesting depth,
//! statement count, explicit return count, assertion sites, cyclomatic
//! complexity, `?` count, `.unwrap()`/`.expect()` count, and signature
//! complexity metrics previously computed via nightly HIR desugaring.
//!
//! Because `syn` operates on written source syntax before rustc desugaring:
//! - `for`, `while`, `while let`, and `loop` each add exactly 1 nesting level.
//! - `if` / `if let` adds 1 level, and `else if` / `else { if ... }` continues
//!   at the same depth without double-counting.
//! - `match` adds 1 level for each arm body.
//! - `.await`, `?`, `let ... else { ... }`, plain/unsafe/async blocks, and
//!   macro invocations add 0 nesting levels.
//! - Nested closures and nested `fn` items are NOT descended into when
//!   measuring an enclosing body; they are analyzed as independent bodies.

use syn::{
    BinOp, Block, Expr, GenericParam, Generics, Signature, Stmt, TypeParamBound, WherePredicate,
};

/// Structural control-flow metrics for a single function or closure body.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ControlFlowMetrics {
    pub nesting_depth: usize,
    pub statement_count: usize,
    pub explicit_return_count: usize,
    pub assertion_sites: usize,
    pub cyclomatic: usize,
    pub question_mark_count: usize,
    pub unwrap_expect_count: usize,
}

/// Signature complexity metrics mirroring HIR's `SignatureComplexity`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SignatureComplexity {
    pub param_count: u32,
    pub generic_param_count: u32,
    pub lifetime_count: u32,
    pub where_predicate_count: u32,
    pub trait_bound_total: u32,
}

/// Analyze a `syn::Block` (function body) for control-flow metrics.
pub(crate) fn analyze_block(block: &Block) -> ControlFlowMetrics {
    let mut metrics = ControlFlowMetrics {
        cyclomatic: 1,
        ..ControlFlowMetrics::default()
    };
    visit_block(block, 0, &mut metrics);
    metrics
}

/// Analyze a `syn::Expr` (closure body) for control-flow metrics.
pub(crate) fn analyze_expr(expr: &Expr) -> ControlFlowMetrics {
    let mut metrics = ControlFlowMetrics {
        cyclomatic: 1,
        ..ControlFlowMetrics::default()
    };
    match expr {
        Expr::Block(eb) => visit_block(&eb.block, 0, &mut metrics),
        other => visit_expr(other, 0, &mut metrics),
    }
    metrics
}

/// Compute [`SignatureComplexity`] from a `syn::Signature`.
pub(crate) fn analyze_signature(sig: &Signature) -> SignatureComplexity {
    let param_count = sig.inputs.len() as u32;
    let generics = &sig.generics;
    let (generic_param_count, lifetime_count, where_predicate_count, trait_bound_total) =
        analyze_generics(generics);
    SignatureComplexity {
        param_count,
        generic_param_count,
        lifetime_count,
        where_predicate_count,
        trait_bound_total,
    }
}

fn analyze_generics(generics: &Generics) -> (u32, u32, u32, u32) {
    let mut generic_param_count = 0u32;
    let mut lifetime_count = 0u32;
    let mut predicate_count = 0u32;
    let mut trait_bound_total = 0u32;

    for param in &generics.params {
        match param {
            GenericParam::Type(tp) => {
                generic_param_count = generic_param_count.saturating_add(1);
                if !tp.bounds.is_empty() {
                    predicate_count = predicate_count.saturating_add(1);
                    trait_bound_total =
                        trait_bound_total.saturating_add(count_type_bounds(&tp.bounds));
                }
            }
            GenericParam::Const(_) => {
                generic_param_count = generic_param_count.saturating_add(1);
            }
            GenericParam::Lifetime(lp) => {
                lifetime_count = lifetime_count.saturating_add(1);
                if !lp.bounds.is_empty() {
                    predicate_count = predicate_count.saturating_add(1);
                    trait_bound_total = trait_bound_total.saturating_add(lp.bounds.len() as u32);
                }
            }
        }
    }

    if let Some(where_clause) = &generics.where_clause {
        for pred in &where_clause.predicates {
            predicate_count = predicate_count.saturating_add(1);
            match pred {
                WherePredicate::Type(pt) => {
                    trait_bound_total =
                        trait_bound_total.saturating_add(count_type_bounds(&pt.bounds));
                }
                WherePredicate::Lifetime(pl) => {
                    trait_bound_total = trait_bound_total.saturating_add(pl.bounds.len() as u32);
                }
                _ => {}
            }
        }
    }

    (
        generic_param_count,
        lifetime_count,
        predicate_count,
        trait_bound_total,
    )
}

fn count_type_bounds(bounds: &syn::punctuated::Punctuated<TypeParamBound, syn::Token![+]>) -> u32 {
    bounds
        .iter()
        .filter(|b| matches!(b, TypeParamBound::Trait(_) | TypeParamBound::Lifetime(_)))
        .count() as u32
}

fn visit_block(block: &Block, depth: usize, m: &mut ControlFlowMetrics) {
    m.nesting_depth = m.nesting_depth.max(depth);
    let len = block.stmts.len();
    for (idx, stmt) in block.stmts.iter().enumerate() {
        let is_tail_expr = idx + 1 == len && matches!(stmt, Stmt::Expr(_, None));
        if !is_tail_expr {
            m.statement_count += 1;
        }
        match stmt {
            Stmt::Local(local) => {
                if let Some(init) = &local.init {
                    visit_expr(&init.expr, depth, m);
                    if let Some((_, diverge)) = &init.diverge {
                        // `let ... else { ... }`: does not add a nesting level
                        // per HE1044 (`let_else_one` == depth 0), but still
                        // traverse inside for statements/returns/assertions.
                        visit_expr(diverge, depth, m);
                    }
                }
            }
            Stmt::Item(_) => {
                // Nested items (fn, struct, etc.) are analyzed independently.
            }
            Stmt::Expr(expr, _) => {
                visit_expr(expr, depth, m);
            }
            Stmt::Macro(stmt_macro) => {
                if is_assertion_macro(&stmt_macro.mac.path) {
                    m.assertion_sites += 1;
                }
            }
        }
    }
}

fn else_if_continuation(expr: &Expr) -> Option<&syn::ExprIf> {
    match expr {
        Expr::If(if_expr) => Some(if_expr),
        Expr::Block(eb) if eb.attrs.is_empty() && eb.label.is_none() => {
            if let [Stmt::Expr(Expr::If(if_expr), _)] = eb.block.stmts.as_slice() {
                Some(if_expr)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn visit_if(if_expr: &syn::ExprIf, depth: usize, m: &mut ControlFlowMetrics) {
    m.cyclomatic += 1;
    visit_expr(&if_expr.cond, depth, m);
    let child_depth = depth + 1;
    m.nesting_depth = m.nesting_depth.max(child_depth);
    visit_block(&if_expr.then_branch, child_depth, m);
    if let Some((_, else_expr)) = &if_expr.else_branch {
        if let Some(next_if) = else_if_continuation(else_expr) {
            visit_if(next_if, depth, m);
        } else {
            visit_expr(else_expr, child_depth, m);
        }
    }
}

fn visit_expr(expr: &Expr, depth: usize, m: &mut ControlFlowMetrics) {
    m.nesting_depth = m.nesting_depth.max(depth);
    match expr {
        Expr::If(if_expr) => {
            visit_if(if_expr, depth, m);
        }
        Expr::Match(match_expr) => {
            if !match_expr.arms.is_empty() {
                m.cyclomatic += match_expr.arms.len().saturating_sub(1);
            }
            visit_expr(&match_expr.expr, depth, m);
            let child_depth = depth + 1;
            m.nesting_depth = m.nesting_depth.max(child_depth);
            for arm in &match_expr.arms {
                if let Some((_, guard)) = &arm.guard {
                    visit_expr(guard, depth, m);
                }
                visit_expr(&arm.body, child_depth, m);
            }
        }
        Expr::Loop(loop_expr) => {
            m.cyclomatic += 1;
            let child_depth = depth + 1;
            m.nesting_depth = m.nesting_depth.max(child_depth);
            visit_block(&loop_expr.body, child_depth, m);
        }
        Expr::While(while_expr) => {
            m.cyclomatic += 1;
            visit_expr(&while_expr.cond, depth, m);
            let child_depth = depth + 1;
            m.nesting_depth = m.nesting_depth.max(child_depth);
            visit_block(&while_expr.body, child_depth, m);
        }
        Expr::ForLoop(for_expr) => {
            m.cyclomatic += 1;
            visit_expr(&for_expr.expr, depth, m);
            let child_depth = depth + 1;
            m.nesting_depth = m.nesting_depth.max(child_depth);
            visit_block(&for_expr.body, child_depth, m);
        }
        Expr::Block(eb) => {
            visit_block(&eb.block, depth, m);
        }
        Expr::Unsafe(eu) => {
            visit_block(&eu.block, depth, m);
        }
        Expr::Async(ea) => {
            visit_block(&ea.block, depth, m);
        }
        Expr::TryBlock(et) => {
            visit_block(&et.block, depth, m);
        }
        Expr::Const(ec) => {
            visit_block(&ec.block, depth, m);
        }
        Expr::Try(try_expr) => {
            m.question_mark_count += 1;
            visit_expr(&try_expr.expr, depth, m);
        }
        Expr::Await(await_expr) => {
            visit_expr(&await_expr.base, depth, m);
        }
        Expr::Return(ret_expr) => {
            if let Some(val) = &ret_expr.expr {
                m.explicit_return_count += 1;
                visit_expr(val, depth, m);
            }
        }
        Expr::Break(brk) => {
            if let Some(val) = &brk.expr {
                visit_expr(val, depth, m);
            }
        }
        Expr::Binary(bin) => {
            if matches!(bin.op, BinOp::And(_) | BinOp::Or(_)) {
                m.cyclomatic += 1;
            }
            visit_expr(&bin.left, depth, m);
            visit_expr(&bin.right, depth, m);
        }
        Expr::Unary(un) => visit_expr(&un.expr, depth, m),
        Expr::Assign(assign) => {
            visit_expr(&assign.left, depth, m);
            visit_expr(&assign.right, depth, m);
        }
        Expr::Call(call) => {
            visit_expr(&call.func, depth, m);
            for arg in &call.args {
                visit_expr(arg, depth, m);
            }
        }
        Expr::MethodCall(mc) => {
            let name = mc.method.to_string();
            if name == "unwrap" || name == "expect" {
                m.unwrap_expect_count += 1;
            }
            visit_expr(&mc.receiver, depth, m);
            for arg in &mc.args {
                visit_expr(arg, depth, m);
            }
        }
        Expr::Macro(em) => {
            if is_assertion_macro(&em.mac.path) {
                m.assertion_sites += 1;
            }
        }
        Expr::Let(el) => visit_expr(&el.expr, depth, m),
        Expr::Paren(ep) => visit_expr(&ep.expr, depth, m),
        Expr::Group(eg) => visit_expr(&eg.expr, depth, m),
        Expr::Reference(er) => visit_expr(&er.expr, depth, m),
        Expr::Cast(ec) => visit_expr(&ec.expr, depth, m),
        Expr::Field(ef) => visit_expr(&ef.base, depth, m),
        Expr::Index(ei) => {
            visit_expr(&ei.expr, depth, m);
            visit_expr(&ei.index, depth, m);
        }
        Expr::Range(er) => {
            if let Some(start) = &er.start {
                visit_expr(start, depth, m);
            }
            if let Some(end) = &er.end {
                visit_expr(end, depth, m);
            }
        }
        Expr::Tuple(et) => {
            for elem in &et.elems {
                visit_expr(elem, depth, m);
            }
        }
        Expr::Array(ea) => {
            for elem in &ea.elems {
                visit_expr(elem, depth, m);
            }
        }
        Expr::Repeat(er) => {
            visit_expr(&er.expr, depth, m);
            visit_expr(&er.len, depth, m);
        }
        Expr::Struct(es) => {
            for field in &es.fields {
                visit_expr(&field.expr, depth, m);
            }
            if let Some(rest) = &es.rest {
                visit_expr(rest, depth, m);
            }
        }
        Expr::Yield(ey) => {
            if let Some(val) = &ey.expr {
                visit_expr(val, depth, m);
            }
        }
        // Closures are analyzed as their own bodies so outer fn metrics do not
        // double-count closure control flow (matching HIR `ExprKind::Closure => Leaf`).
        Expr::Closure(_) => {}
        _ => {}
    }
}

fn is_assertion_macro(path: &syn::Path) -> bool {
    let Some(last) = path.segments.last() else {
        return false;
    };
    matches!(
        last.ident.to_string().as_str(),
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
    )
}
