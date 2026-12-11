//! Control-flow structural analysis.
//!
//! Counters and detectors that walk a block or body's control flow: nesting
//! depth, statement / return / assertion counts, and loop-bound visibility.
//! Every function here is a recursive tree walk; type-context queries are
//! limited to what's needed to prove a loop's iterator receiver is bounded.

mod reducers;

use rustc_hir::{BinOpKind, Block, Expr, ExprKind, LoopSource, MatchSource, StmtKind};
use rustc_lint::LateContext;
use rustc_middle::ty::{Ty, TyKind};
use rustc_span::{DesugaringKind, ExpnKind, MacroKind, Span};
use std::collections::HashSet;

use super::expr::is_from_macro_expansion;
use reducers::{
    cyclomatic_complexity, explicit_returns, nesting_depth, nesting_depth_roots, statement_count,
    structural_counts,
};

/// Compiler-independent mirror of the HIR shapes used by the structural
/// counters below. `from_expr` is the thin rustc adapter; all decisions are
/// made by the reducers over this plain tree so `cargo test --lib` can test
/// them without starting a compiler.
#[derive(Debug)]
pub(super) enum StructuralExpr {
    If {
        condition: Box<StructuralExpr>,
        then_expr: Box<StructuralExpr>,
        else_expr: Option<Box<StructuralExpr>>,
        source_level: bool,
    },
    Match {
        scrutinee: Box<StructuralExpr>,
        arms: Vec<StructuralArm>,
        try_desugar: bool,
        source_level: bool,
    },
    Loop(StructuralBlock, bool),
    Block(StructuralBlock),
    Call {
        assertion: bool,
        callee: Box<StructuralExpr>,
        args: Vec<StructuralExpr>,
    },
    MethodCall {
        unwrap_or_expect: bool,
        receiver: Box<StructuralExpr>,
        args: Vec<StructuralExpr>,
    },
    Return(Option<Box<StructuralExpr>>),
    Binary {
        short_circuit: bool,
        counter_bound: bool,
        lhs: Box<StructuralExpr>,
        rhs: Box<StructuralExpr>,
    },
    Leaf,
}

#[derive(Debug)]
pub(super) struct StructuralArm {
    pub(super) guard: Option<StructuralExpr>,
    pub(super) body: StructuralExpr,
}

#[derive(Debug)]
pub(super) enum StructuralStmt {
    Expr(StructuralExpr),
    LetInit(StructuralExpr),
    Other,
}

#[derive(Debug)]
pub(super) struct StructuralBlock {
    pub(super) statements: Vec<StructuralStmt>,
    pub(super) tail: Option<Box<StructuralExpr>>,
}

/// Structural measurements computed from one shared HIR-to-plain-tree
/// conversion. The individual reducers then walk that plain tree separately.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControlFlowMetrics {
    pub nesting_depth: usize,
    pub statement_count: usize,
    pub explicit_return_count: usize,
    pub assertion_sites: usize,
    pub cyclomatic: usize,
    pub question_mark_count: usize,
    pub unwrap_expect_count: usize,
}

pub fn analyze_body(body: &rustc_hir::Body<'_>) -> ControlFlowMetrics {
    let root = from_expr(body.value);
    let (nesting_depth, explicit_return_count) = match &root {
        StructuralExpr::Block(block) => (nesting_depth(block), explicit_returns(block)),
        _ => (nesting_depth_roots(std::iter::once(&root)), 0),
    };
    let counts = structural_counts(&root);
    ControlFlowMetrics {
        nesting_depth,
        statement_count: statement_count(&root),
        explicit_return_count,
        assertion_sites: counts.assertions,
        cyclomatic: cyclomatic_complexity(&root),
        question_mark_count: counts.question_marks,
        unwrap_expect_count: counts.unwrap_expect,
    }
}

impl StructuralBlock {
    pub(super) fn expression_children(&self) -> impl Iterator<Item = &StructuralExpr> {
        self.statements
            .iter()
            .filter_map(|stmt| match stmt {
                StructuralStmt::Expr(expr) | StructuralStmt::LetInit(expr) => Some(expr),
                StructuralStmt::Other => None,
            })
            .chain(self.tail.as_deref())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IfLowering {
    Source,
    WhileDesugar,
}

fn from_block(block: &Block<'_>) -> StructuralBlock {
    from_block_inner(block, &mut HashSet::new())
}

fn from_block_inner(
    block: &Block<'_>,
    assertion_sites: &mut HashSet<(u32, u32)>,
) -> StructuralBlock {
    from_block_inner_with_context(block, assertion_sites, IfLowering::Source)
}

fn from_block_inner_with_context(
    block: &Block<'_>,
    assertion_sites: &mut HashSet<(u32, u32)>,
    if_lowering: IfLowering,
) -> StructuralBlock {
    StructuralBlock {
        statements: block
            .stmts
            .iter()
            .map(|stmt| match &stmt.kind {
                StmtKind::Expr(expr) | StmtKind::Semi(expr) => StructuralStmt::Expr(
                    from_expr_inner_with_context(expr, assertion_sites, if_lowering),
                ),
                StmtKind::Let(local) => local
                    .init
                    .map(|expr| from_expr_inner(expr, assertion_sites))
                    .map(StructuralStmt::LetInit)
                    .unwrap_or(StructuralStmt::Other),
                StmtKind::Item(_) => StructuralStmt::Other,
            })
            .collect(),
        tail: block
            .expr
            .map(|expr| from_expr_inner_with_context(expr, assertion_sites, if_lowering))
            .map(Box::new),
    }
}

fn from_expr(expr: &Expr<'_>) -> StructuralExpr {
    from_expr_inner(expr, &mut HashSet::new())
}

fn from_expr_inner(expr: &Expr<'_>, assertion_sites: &mut HashSet<(u32, u32)>) -> StructuralExpr {
    from_expr_inner_with_context(expr, assertion_sites, IfLowering::Source)
}

fn from_macro_expansion_expr(
    span: Span,
    assertion_sites: &mut HashSet<(u32, u32)>,
) -> StructuralExpr {
    let callsite = span.source_callsite();
    let assertion =
        is_assertion_expansion(span) && assertion_sites.insert((callsite.lo().0, callsite.hi().0));
    if assertion {
        StructuralExpr::Call {
            assertion: true,
            callee: Box::new(StructuralExpr::Leaf),
            args: Vec::new(),
        }
    } else {
        StructuralExpr::Leaf
    }
}

fn from_match_expr(
    scrutinee: &Expr<'_>,
    arms: &[rustc_hir::Arm<'_>],
    source: MatchSource,
    assertion_sites: &mut HashSet<(u32, u32)>,
) -> StructuralExpr {
    StructuralExpr::Match {
        scrutinee: Box::new(from_expr_inner(scrutinee, assertion_sites)),
        arms: arms
            .iter()
            .map(|arm| {
                let mut body = from_expr_inner(arm.body, assertion_sites);
                // rustc inserts an unreachable `loop {}` for a never-pattern
                // arm without a body; it has no written loop syntax.
                if let (true, StructuralExpr::Loop(_, source_level)) =
                    (arm.pat.is_never_pattern(), &mut body)
                {
                    *source_level = false;
                }
                StructuralArm {
                    guard: arm.guard.map(|expr| from_expr_inner(expr, assertion_sites)),
                    body,
                }
            })
            .collect(),
        try_desugar: matches!(source, MatchSource::TryDesugar(_)),
        // Only written matches (including postfix `.match`) add a level.
        // Lowered `for`, `?`, `.await`, and formatting matches remain
        // traversable, but their syntax supplies no `match` level.
        source_level: matches!(source, MatchSource::Normal | MatchSource::Postfix),
    }
}

fn from_expr_inner_with_context(
    expr: &Expr<'_>,
    assertion_sites: &mut HashSet<(u32, u32)>,
    if_lowering: IfLowering,
) -> StructuralExpr {
    // Structural metrics are described in source-language terms. A macro is
    // one source expression, not the control-flow tree of its implementation.
    // Keep assertion macros as one explicit source site, but never recurse
    // through generated children. This single adapter boundary protects every
    // reducer below (nesting, statements, returns, assertions/error paths,
    // and cyclomatic complexity).
    if is_from_macro_expansion(expr.span) {
        return from_macro_expansion_expr(expr.span, assertion_sites);
    }
    match &expr.kind {
        ExprKind::If(condition, then_expr, else_expr) => StructuralExpr::If {
            condition: Box::new(from_expr_inner(condition, assertion_sites)),
            then_expr: Box::new(from_expr_inner(then_expr, assertion_sites)),
            else_expr: else_expr
                .map(|expr| from_expr_inner(expr, assertion_sites))
                .map(Box::new),
            // `while` lowers to `loop { if cond { body } else { break } }`.
            // The surrounding LoopSource::While is the one source construct;
            // its direct generated `if` must remain traversable but adds no
            // second source level.
            source_level: if_lowering != IfLowering::WhileDesugar,
        },
        ExprKind::Match(scrutinee, arms, source) => {
            from_match_expr(scrutinee, arms, *source, assertion_sites)
        }
        ExprKind::Loop(block, _, source, _) => StructuralExpr::Loop(
            from_block_inner_with_context(
                block,
                assertion_sites,
                if matches!(source, LoopSource::While) {
                    IfLowering::WhileDesugar
                } else {
                    IfLowering::Source
                },
            ),
            // Await lowers to a LoopSource::Loop. Its desugaring span
            // distinguishes it from a programmer-written `loop`.
            expr.span.desugaring_kind() != Some(DesugaringKind::Await),
        ),
        // `DropTemps` is a transparent drop-scope wrapper with no source syntax
        // of its own, so it must pass through rather than terminate the walk.
        // rustc wraps the `for`-loop desugaring in one, and falling to the
        // `_ => Leaf` arm below therefore made **every `for` loop and its entire
        // body invisible** to all structural counters — nesting, statements,
        // returns, assertions, error paths and cyclomatic complexity alike.
        // Measured: three nested `if`s inside a `for` reported depth 0 while the
        // same three inside a bare `loop` reported 4. Predates HE1008; found by
        // executing a fixture rather than by reading, because the shape is
        // invisible in the source of both the lint and the reducer.
        ExprKind::DropTemps(inner) => from_expr_inner(inner, assertion_sites),
        ExprKind::Block(block, _) => {
            StructuralExpr::Block(from_block_inner(block, assertion_sites))
        }
        ExprKind::Call(callee, args) => {
            // Assertion macros do not survive in HIR as calls named
            // `assert*`. Their expanded calls retain macro provenance.
            // Deduplicate the calls produced by one macro invocation.
            let callsite = expr.span.source_callsite();
            let assertion = is_assertion_expansion(expr.span)
                && assertion_sites.insert((callsite.lo().0, callsite.hi().0));
            StructuralExpr::Call {
                assertion,
                callee: Box::new(from_expr_inner(callee, assertion_sites)),
                args: args
                    .iter()
                    .map(|arg| from_expr_inner(arg, assertion_sites))
                    .collect(),
            }
        }
        ExprKind::MethodCall(path, receiver, args, _) => StructuralExpr::MethodCall {
            unwrap_or_expect: matches!(path.ident.name.as_str(), "unwrap" | "expect"),
            receiver: Box::new(from_expr_inner(receiver, assertion_sites)),
            args: args
                .iter()
                .map(|arg| from_expr_inner(arg, assertion_sites))
                .collect(),
        },
        ExprKind::Ret(value) => StructuralExpr::Return(
            value
                .map(|expr| from_expr_inner(expr, assertion_sites))
                .map(Box::new),
        ),
        ExprKind::Binary(op, lhs, rhs) => StructuralExpr::Binary {
            short_circuit: matches!(op.node, BinOpKind::And | BinOpKind::Or),
            counter_bound: matches!(op.node, BinOpKind::Lt | BinOpKind::Le),
            lhs: Box::new(from_expr_inner(lhs, assertion_sites)),
            rhs: Box::new(from_expr_inner(rhs, assertion_sites)),
        },
        _ => StructuralExpr::Leaf,
    }
}

fn is_assertion_expansion(span: Span) -> bool {
    span.macro_backtrace().any(|data| {
        matches!(
            data.kind,
            ExpnKind::Macro(MacroKind::Bang, name)
                if matches!(
                    name.as_str(),
                    "assert"
                        | "assert_eq"
                        | "assert_ne"
                        | "debug_assert"
                        | "debug_assert_eq"
                        | "debug_assert_ne"
                )
        )
    })
}

/// Calculate the maximum nesting depth of control-flow constructs in a block.
pub fn calculate_nesting_depth(block: &Block<'_>) -> usize {
    nesting_depth(&from_block(block))
}

/// Count explicit `return` statements in a block. Advisory — P10 single-exit
/// relaxed to a threshold rather than strict single-return.
pub fn count_explicit_returns(block: &Block<'_>) -> usize {
    explicit_returns(&from_block(block))
}

/// Check if a loop header expresses a statically-visible bound (P10 rule 2).
pub fn has_visible_bound<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) -> bool {
    match &expr.kind {
        // `for _ in iter` desugars to a match; the match scrutinee is the iter.
        ExprKind::Match(iter_expr, ..) => is_bounded_iterator(cx, iter_expr),
        // `while cond { ... }` desugars to `loop { if !cond { break } ... }`.
        ExprKind::Loop(block, ..) => has_counter_bound(block),
        _ => false,
    }
}

/// Conservative allowlist of iterator sources we can prove are bounded at
/// loop entry. Accepts:
///   - Ranges with both endpoints visible (`a..b`, `a..=b`, `..b`, `..=b`).
///     `a..` (RangeFrom) is unbounded and rejected.
///   - `.take(_)` / `.take_while(_)` adapters — bound any upstream.
///   - `.iter() / .iter_mut() / .into_iter() / .keys() / .values() / .drain() /
///     .chars() / .bytes()` on known-finite types (arrays, slices, str, `Vec`,
///     `String`, `VecDeque`, `BTreeMap`/`Set`, `HashMap`/`Set`).
///   - Anything else → unbounded (conservative).
fn is_bounded_iterator<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) -> bool {
    match &expr.kind {
        // Struct literals for ranges: check the typeck'd type against the set
        // of bounded range ADTs. `RangeFrom` (a..) and `RangeFull` (..) are
        // *unbounded* and deliberately excluded.
        ExprKind::Struct(..) => {
            let ty = cx.typeck_results().expr_ty(expr).peel_refs();
            is_bounded_range_type(cx, ty)
        }
        ExprKind::MethodCall(path, receiver, _, _) => {
            let method = path.ident.name.as_str();
            if matches!(method, "take" | "take_while") {
                return true;
            }
            if !matches!(
                method,
                "iter" | "iter_mut" | "into_iter" | "keys" | "values" | "drain" | "chars" | "bytes"
            ) {
                return false;
            }
            let ty = cx.typeck_results().expr_ty_adjusted(receiver).peel_refs();
            ty.is_array() || ty.is_slice() || ty.is_str() || is_finite_collection_type(cx, ty)
        }
        _ => false,
    }
}

fn is_bounded_range_type<'tcx>(cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> bool {
    let TyKind::Adt(def, _) = ty.kind() else {
        return false;
    };
    let did = def.did();
    let items = cx.tcx.lang_items();
    Some(did) == items.range_struct()
        || Some(did) == items.range_inclusive_struct()
        || Some(did) == items.range_to_struct()
        || Some(did) == items.range_to_inclusive_struct()
}

fn is_finite_collection_type<'tcx>(cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> bool {
    let Some(def) = ty.ty_adt_def() else {
        return false;
    };
    let path = cx.tcx.def_path_str(def.did());
    matches!(
        path.as_str(),
        "alloc::vec::Vec"
            | "alloc::string::String"
            | "alloc::collections::VecDeque"
            | "alloc::collections::BTreeMap"
            | "alloc::collections::BTreeSet"
            | "std::collections::HashMap"
            | "std::collections::HashSet"
            | "std::collections::VecDeque"
            | "std::collections::BTreeMap"
            | "std::collections::BTreeSet"
    )
}

fn has_counter_bound(block: &Block<'_>) -> bool {
    fn check_expr(expr: &StructuralExpr) -> bool {
        match expr {
            StructuralExpr::Binary { counter_bound, .. } => *counter_bound,
            StructuralExpr::If { condition, .. } => check_expr(condition),
            StructuralExpr::Block(inner_block) => check_block(inner_block),
            _ => false,
        }
    }
    fn check_block(block: &StructuralBlock) -> bool {
        block.expression_children().any(check_expr)
    }

    // Route through the shared adapter so macro-generated loop-header HIR is
    // pruned by the same `is_from_macro_expansion` guard as every structural
    // metric. A separate raw-HIR walker was the last unguarded path.
    check_block(&from_block(block))
}

/// Structural statement count over a function body — a cheap, gameable-less
/// proxy for "lines of code" that feeds a future P10 rule 4 ("≤60 LoC per
/// function") lint.
pub fn count_statements(body: &rustc_hir::Body<'_>) -> usize {
    statement_count(&from_expr(body.value))
}

/// Count assertion-macro sites (`assert!`, `assert_eq!`, `assert_ne!`, and
/// their `debug_*` variants). Error-propagation (`?`) and unwrap/expect
/// methods are tracked separately — see [`count_question_marks`] and
/// [`count_unwrap_expect`]. Splitting these apart keeps the error-path
/// shape distinguishable from runtime assertions.
pub fn count_assertion_sites<'tcx>(body: &'tcx rustc_hir::Body<'tcx>) -> usize {
    structural_counts(&from_expr(body.value)).assertions
}

/// Count `?`-operator sites in a function body. `?` lowers to
/// `Match(_, _, MatchSource::TryDesugar(_))`; everything else is traversal.
pub fn count_question_marks<'tcx>(body: &'tcx rustc_hir::Body<'tcx>) -> usize {
    structural_counts(&from_expr(body.value)).question_marks
}

/// Count `unwrap()` / `expect(...)` method-call sites in a function body.
/// Matches the receiver-agnostic method name — this is a shape metric, not
/// a type-directed lint (see `unwrap_in_result` for the contextual version).
pub fn count_unwrap_expect<'tcx>(body: &'tcx rustc_hir::Body<'tcx>) -> usize {
    structural_counts(&from_expr(body.value)).unwrap_expect
}

/// McCabe cyclomatic complexity for a function body.
///
/// Counts decision points: `if`, every `match` arm after the first, `&&` and
/// `||` short-circuit operators, and any loop header. Returns `1 +
/// decision_points`, so a straight-line fn has CC = 1.
///
/// Complements [`calculate_nesting_depth`]: CC distinguishes "20 flat arms"
/// (low nesting, high CC) from "one deep branch" (high nesting, low CC),
/// which nesting alone collapses. Recognised match sources are ordinary
/// pattern matches and the `if let` / `while let` desugarings; `?`
/// propagation is tracked as error-path shape, not as CC (see
/// [`count_question_marks`]).
pub fn count_cyclomatic_complexity(body: &rustc_hir::Body<'_>) -> usize {
    cyclomatic_complexity(&from_expr(body.value))
}
