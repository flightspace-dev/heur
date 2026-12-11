//! Small forward proofs for unwrap preconditions. Facts are local to a body,
//! intersect at joins, and are discarded on escapes, unknown mutation and loops.
//! This deliberately does not infer arbitrary application invariants.

mod helpers;
mod static_lookup;

use std::collections::{HashMap, HashSet};

use rustc_hir::{
    self as hir,
    intravisit::{self, Visitor},
    Expr, ExprKind, HirId,
};
use rustc_lint::LateContext;

use helpers::{
    call_path, collection, collection_method, definition_path, expr_is_never, is_adt, len_receiver,
    local, method_path, pattern_has_guard, pattern_one, stable_condition, string_literal,
};
use static_lookup::{derived_object, static_map_get, table_accessor, table_find};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fact {
    Object,
    ObjectResult,
    Some,
    NonEmpty,
    NonEmptyIter,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Assumption {
    Truthy,
    Falsy,
}

impl Assumption {
    fn negate(self) -> Self {
        match self {
            Self::Truthy => Self::Falsy,
            Self::Falsy => Self::Truthy,
        }
    }

    fn is_truthy(self) -> bool {
        self == Self::Truthy
    }
}

type Facts = HashMap<HirId, Fact>;

pub fn proven_unwraps<'tcx>(cx: &LateContext<'tcx>, body: &'tcx hir::Body<'tcx>) -> HashSet<HirId> {
    if super::scope::is_unsafe_fn_owner(cx, body.value.hir_id) {
        return HashSet::new();
    }
    let mut proof = Proof {
        cx,
        facts: Facts::new(),
        proven: HashSet::new(),
    };
    proof.eval(body.value);
    proof.proven
}

struct Proof<'a, 'tcx> {
    cx: &'a LateContext<'tcx>,
    facts: Facts,
    proven: HashSet<HirId>,
}

impl<'tcx> Proof<'_, 'tcx> {
    fn eval(&mut self, ex: &'tcx Expr<'tcx>) -> Option<Fact> {
        match ex.kind {
            ExprKind::Path(_) => local(ex).and_then(|id| self.facts.get(&id).copied()),
            ExprKind::Block(block, _) => self.eval_block(block),
            ExprKind::MethodCall(_, recv, args, _) => self.eval_method_call(ex, recv, args),
            ExprKind::Call(callee, args) => self.eval_call(callee, args),
            ExprKind::Match(scrutinee, _, hir::MatchSource::TryDesugar(_)) => {
                self.eval_try_desugar(scrutinee)
            }
            ExprKind::If(cond, yes, no) => self.eval_if(cond, yes, no),
            ExprKind::Match(scrutinee, arms, _) => self.eval_match(scrutinee, arms),
            ExprKind::Let(binding) => {
                let result = self.eval(binding.init);
                if pattern_has_guard(binding.pat) {
                    self.facts.clear();
                }
                result
            }
            ExprKind::Binary(op, lhs, rhs)
                if matches!(op.node, hir::BinOpKind::And | hir::BinOpKind::Or) =>
            {
                self.eval(lhs);
                let base = self.facts.clone();
                let branch = if op.node == hir::BinOpKind::And {
                    Assumption::Truthy
                } else {
                    Assumption::Falsy
                };
                self.assume(lhs, branch);
                self.eval(rhs);
                self.facts.retain(|id, fact| base.get(id) == Some(fact));
                None
            }
            ExprKind::AssignOp(..) => {
                // Primitive and overloaded compound assignments have different
                // operand evaluation orders. Leave both operands unproven.
                self.facts.clear();
                None
            }
            ExprKind::Assign(lhs, rhs, _) => self.eval_assign(lhs, rhs),
            ExprKind::AddrOf(_, mutability, value) => {
                let fact = self.eval(value);
                if mutability == hir::Mutability::Mut {
                    self.invalidate(value);
                }
                fact
            }
            ExprKind::Unary(hir::UnOp::Deref, value) => self.eval(value),
            ExprKind::Closure(closure) => {
                self.facts.clear();
                self.eval(self.cx.tcx.hir_body(closure.body).value);
                // Captured mutable references may escape through a closure.
                self.facts.clear();
                None
            }
            ExprKind::Loop(..) => {
                self.facts.clear();
                intravisit::walk_expr(self, ex);
                self.facts.clear();
                None
            }
            _ => {
                intravisit::walk_expr(self, ex);
                None
            }
        }
    }

    fn eval_block(&mut self, block: &'tcx hir::Block<'tcx>) -> Option<Fact> {
        if matches!(block.rules, hir::BlockCheckMode::UnsafeBlock(_)) {
            // Raw aliases can invalidate facts without mentioning the
            // original local. Leave the entire unsafe block unproven.
            self.facts.clear();
            return None;
        }
        for stmt in block.stmts {
            match stmt.kind {
                hir::StmtKind::Let(binding) => self.eval_let_stmt(binding),
                hir::StmtKind::Expr(e) | hir::StmtKind::Semi(e) => {
                    self.eval(e);
                }
                hir::StmtKind::Item(_) => {}
            }
        }
        block.expr.and_then(|tail| self.eval(tail))
    }

    fn eval_let_stmt(&mut self, binding: &'tcx hir::LetStmt<'tcx>) {
        let fact = binding.init.and_then(|init| self.eval(init));
        if let hir::PatKind::Binding(_, id, _, None) = binding.pat.kind {
            self.facts.remove(&id);
            if let Some(fact) = fact {
                self.facts.insert(id, fact);
            }
        }
        if let Some(otherwise) = binding.els {
            let saved = self.facts.clone();
            self.block(otherwise);
            self.facts = saved;
        }
    }

    fn eval_method_call(
        &mut self,
        ex: &'tcx Expr<'tcx>,
        recv: &'tcx Expr<'tcx>,
        args: &'tcx [Expr<'tcx>],
    ) -> Option<Fact> {
        let fact = self.eval(recv);
        for arg in args {
            self.eval(arg);
        }
        let path = method_path(self.cx, ex);
        let name = path.rsplit("::").next().unwrap_or("");
        // Resolve the method, not merely its spelling. Consumer methods
        // called `is_some`, `as_ref`, etc. carry no such guarantees.
        let option = is_adt(self.cx, recv, "core", "Option") && path.starts_with("core::");
        let json = is_adt(self.cx, recv, "serde_json", "Value") && path.starts_with("serde_json::");
        let vec = collection(self.cx, recv);
        let iterator = path == "core::iter::traits::iterator::Iterator::next"
            || path.starts_with("alloc::vec::into_iter::");

        let result = if option && matches!(name, "unwrap" | "expect") {
            if fact == Some(Fact::Some) {
                self.proven.insert(ex.hir_id);
            }
            None
        } else if json
            && matches!(name, "as_object" | "as_object_mut")
            && fact == Some(Fact::Object)
        {
            Some(Fact::Some)
        } else if option && matches!(name, "as_ref" | "as_mut") {
            fact.filter(|f| *f == Fact::Some)
        } else if name == "into_iter"
            && path == "core::iter::traits::collect::IntoIterator::into_iter"
            && vec
            && fact == Some(Fact::NonEmpty)
        {
            Some(Fact::NonEmptyIter)
        } else if name == "next" && iterator && fact == Some(Fact::NonEmptyIter) {
            self.invalidate(recv); // a second next() is no longer proven
            Some(Fact::Some)
        } else if table_find(self.cx, ex, None, None) || static_map_get(self.cx, ex, None, None) {
            Some(Fact::Some)
        } else if is_adt(self.cx, recv, "core", "Result")
            && path.starts_with("core::")
            && name == "map_err"
        {
            fact.filter(|f| *f == Fact::ObjectResult)
        } else {
            if !(option && matches!(name, "is_none" | "is_some"))
                && !(vec && matches!(name, "is_empty" | "len"))
            {
                self.invalidate(recv);
            }
            None
        };
        for arg in args {
            self.invalidate(arg);
        }
        result
    }

    fn eval_call(&mut self, callee: &'tcx Expr<'tcx>, args: &'tcx [Expr<'tcx>]) -> Option<Fact> {
        self.eval(callee);
        for arg in args {
            self.eval(arg);
        }
        let path = call_path(self.cx, callee);
        let fact = if path == "serde_json::value::to_value" || path == "serde_json::to_value" {
            args.first()
                .filter(|arg| derived_object(self.cx, arg))
                .map(|_| Fact::ObjectResult)
        } else if path == "serde_json::value::Value::Object::{constructor#0}" {
            Some(Fact::Object)
        } else if path == "core::option::Option::Some::{constructor#0}" {
            Some(Fact::Some)
        } else if table_accessor(self.cx, callee, args) {
            Some(Fact::Some)
        } else {
            None
        };
        for arg in args {
            self.invalidate(arg);
        }
        fact
    }

    fn eval_try_desugar(&mut self, scrutinee: &'tcx Expr<'tcx>) -> Option<Fact> {
        // Visit the operand once. The residual arm is compiler-generated
        // and returns; only the successful value carries an object proof.
        if let ExprKind::Call(_, [operand]) = scrutinee.kind {
            return (self.eval(operand) == Some(Fact::ObjectResult)).then_some(Fact::Object);
        }
        self.eval(scrutinee);
        None
    }

    fn eval_if(
        &mut self,
        cond: &'tcx Expr<'tcx>,
        yes: &'tcx Expr<'tcx>,
        no: Option<&'tcx Expr<'tcx>>,
    ) -> Option<Fact> {
        self.eval(cond);
        let base = self.facts.clone();
        self.assume(cond, Assumption::Truthy);
        let a = self.eval(yes);
        let yes_facts = self.facts.clone();
        self.facts = base;
        self.assume(cond, Assumption::Falsy);
        let b = no.and_then(|e| self.eval(e));
        if expr_is_never(self.cx, yes) {
            return b;
        }
        if no.is_some_and(|e| expr_is_never(self.cx, e)) {
            self.facts = yes_facts;
            return a;
        }
        self.facts
            .retain(|id, fact| yes_facts.get(id) == Some(fact));
        (a == b).then_some(a).flatten()
    }

    fn eval_match(
        &mut self,
        scrutinee: &'tcx Expr<'tcx>,
        arms: &'tcx [hir::Arm<'tcx>],
    ) -> Option<Fact> {
        self.eval(scrutinee);
        // A failed earlier guard can mutate locals before a later arm.
        // Do not reuse scrutinee facts or branch refinements there.
        let guarded = arms
            .iter()
            .any(|arm| arm.guard.is_some() || pattern_has_guard(arm.pat));
        if guarded {
            self.facts.clear();
        }
        let base = self.facts.clone();
        let mut joined: Option<Facts> = None;
        for arm in arms {
            self.facts = base.clone();
            if !guarded {
                self.refine_arm_facts(scrutinee, arm);
            }
            if let Some(guard) = arm.guard {
                self.eval(guard);
            }
            self.eval(arm.body);
            if let Some(joined) = &mut joined {
                joined.retain(|id, fact| self.facts.get(id) == Some(fact));
            } else {
                joined = Some(self.facts.clone());
            }
        }
        self.facts = joined.unwrap_or(base);
        if guarded {
            self.facts.clear();
        }
        None
    }

    fn refine_arm_facts(&mut self, scrutinee: &'tcx Expr<'tcx>, arm: &'tcx hir::Arm<'tcx>) {
        if let Some(id) = len_receiver(self.cx, scrutinee) {
            if pattern_one(arm.pat) {
                self.facts.insert(id, Fact::NonEmpty);
            }
        }
        let (Some(id), hir::PatKind::TupleStruct(ref path, _, _)) =
            (local(scrutinee), arm.pat.kind)
        else {
            return;
        };
        let res = self
            .cx
            .tcx
            .typeck(arm.pat.hir_id.owner.def_id)
            .qpath_res(path, arm.pat.hir_id);
        if res.opt_def_id().is_some_and(|did| {
            definition_path(self.cx, did) == "core::option::Option::Some::{constructor#0}"
        }) {
            self.facts.insert(id, Fact::Some);
        }
    }

    fn eval_assign(&mut self, lhs: &'tcx Expr<'tcx>, rhs: &'tcx Expr<'tcx>) -> Option<Fact> {
        let fact = self.eval(rhs);
        self.eval(lhs);
        let object_index = if let ExprKind::Index(base, index, _) = lhs.kind {
            local(base).filter(|id| {
                string_literal(index).is_some() && self.facts.get(id) == Some(&Fact::Object)
            })
        } else {
            None
        };
        self.invalidate(lhs);
        if let Some(id) = object_index {
            self.facts.insert(id, Fact::Object);
        }
        if let (Some(id), Some(fact)) = (local(lhs), fact) {
            self.facts.insert(id, fact);
        }
        None
    }

    fn block(&mut self, block: &'tcx hir::Block<'tcx>) {
        intravisit::walk_block(self, block);
    }

    fn invalidate(&mut self, ex: &'tcx Expr<'tcx>) {
        struct Uses<'a, 'b, 'tcx> {
            proof: &'a mut Proof<'b, 'tcx>,
        }
        impl<'tcx> Visitor<'tcx> for Uses<'_, '_, 'tcx> {
            fn visit_expr(&mut self, ex: &'tcx Expr<'tcx>) {
                if let ExprKind::MethodCall(_, recv, [], _) = ex.kind {
                    let path = method_path(self.proof.cx, ex);
                    if local(recv)
                        .is_some_and(|id| self.proof.facts.get(&id) == Some(&Fact::Object))
                        && is_adt(self.proof.cx, recv, "serde_json", "Value")
                        && (path.ends_with("::as_object") || path.ends_with("::as_object_mut"))
                    {
                        // Escaping a map projection cannot replace its enclosing
                        // Value's object discriminant.
                        return;
                    }
                }
                if let Some(id) = local(ex) {
                    self.proof.facts.remove(&id);
                }
                intravisit::walk_expr(self, ex);
            }
        }
        Uses { proof: self }.visit_expr(ex);
    }

    fn assume(&mut self, cond: &'tcx Expr<'tcx>, assumption: Assumption) {
        // Reject compound conditions containing calls that could invalidate a
        // fact established by an earlier short-circuit operand.
        if !stable_condition(self.cx, cond) {
            return;
        }
        let truth = assumption.is_truthy();
        match cond.kind {
            ExprKind::Unary(hir::UnOp::Not, inner) => self.assume(inner, assumption.negate()),
            ExprKind::Binary(op, a, b)
                if (op.node == hir::BinOpKind::Or && !truth)
                    || (op.node == hir::BinOpKind::And && truth) =>
            {
                self.assume(a, assumption);
                self.assume(b, assumption);
            }
            ExprKind::MethodCall(_, recv, [], _) => {
                let path = method_path(self.cx, cond);
                let some = is_adt(self.cx, recv, "core", "Option")
                    && path.starts_with("core::")
                    && (path.ends_with("::is_some") && truth
                        || path.ends_with("::is_none") && !truth);
                let nonempty = collection_method(self.cx, cond, "is_empty") && !truth;
                if let Some(id) = local(recv) {
                    if some {
                        self.facts.insert(id, Fact::Some);
                    }
                    if nonempty {
                        self.facts.insert(id, Fact::NonEmpty);
                    }
                }
            }
            _ => {}
        }
    }
}

impl<'tcx> Visitor<'tcx> for Proof<'_, 'tcx> {
    fn visit_expr(&mut self, ex: &'tcx Expr<'tcx>) {
        self.eval(ex);
    }
}
