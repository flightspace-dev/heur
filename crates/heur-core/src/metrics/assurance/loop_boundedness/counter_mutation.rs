use crate::metrics::assurance::pat_idents::collect_pat_idents;
use syn::visit::Visit;

use super::env::{
    assign_lhs_mentions_key, conjuncts_bind_ident, extract_pat_ident, pat_binds_ident, ShadowStack,
    WhileCondScope,
};
use super::expr_bounds::{
    expr_steps_ident_in_method, extract_bound_target_keys, is_positive_step_rhs,
    step_op_matches_rhs, unwrap_parens, BoundArgPass, BoundKey, StepDirection, StepOpKind,
};
use super::flow::eval_flow_block;
use super::key_escape::expr_passes_key;
use super::target_mutation::{block_mutates_target, ArgEscapePolicy, TargetMethodPolicy};

fn expr_is_monotonic_counter_step(
    expr: &syn::Expr,
    ident: &str,
    dir: StepDirection,
    checked_next_var: Option<&str>,
) -> bool {
    match unwrap_parens(expr) {
        syn::Expr::Assign(assign) => assign_is_monotonic_step(assign, ident, dir, checked_next_var),
        syn::Expr::Binary(bin) => compound_assign_is_monotonic_step(bin, ident, dir),
        _ => false,
    }
}

fn assign_is_monotonic_step(
    assign: &syn::ExprAssign,
    ident: &str,
    dir: StepDirection,
    checked_next_var: Option<&str>,
) -> bool {
    let syn::Expr::Path(p) = unwrap_parens(&assign.left) else {
        return false;
    };
    if !p.path.is_ident(ident) {
        return false;
    }
    let rhs = unwrap_parens(&assign.right);
    if expr_steps_ident_in_method(rhs, ident, dir) {
        return true;
    }
    checked_next_var
        .is_some_and(|next_var| matches!(rhs, syn::Expr::Path(rp) if rp.path.is_ident(next_var)))
}

fn compound_assign_is_monotonic_step(
    bin: &syn::ExprBinary,
    ident: &str,
    dir: StepDirection,
) -> bool {
    let syn::Expr::Path(p) = unwrap_parens(&bin.left) else {
        return false;
    };
    if !p.path.is_ident(ident) {
        return false;
    }
    let kind = match bin.op {
        syn::BinOp::AddAssign(_) => StepOpKind::Add,
        syn::BinOp::SubAssign(_) => StepOpKind::Sub,
        syn::BinOp::MulAssign(_) => StepOpKind::Mul,
        syn::BinOp::DivAssign(_) => StepOpKind::Div,
        syn::BinOp::ShlAssign(_) => StepOpKind::Shl,
        syn::BinOp::ShrAssign(_) => StepOpKind::Shr,
        _ => return false,
    };
    step_op_matches_rhs(dir, kind, &bin.right)
}

pub(super) fn is_compound_assign_op(op: syn::BinOp) -> bool {
    matches!(
        op,
        syn::BinOp::AddAssign(_)
            | syn::BinOp::SubAssign(_)
            | syn::BinOp::MulAssign(_)
            | syn::BinOp::DivAssign(_)
            | syn::BinOp::RemAssign(_)
            | syn::BinOp::BitXorAssign(_)
            | syn::BinOp::BitAndAssign(_)
            | syn::BinOp::BitOrAssign(_)
            | syn::BinOp::ShlAssign(_)
            | syn::BinOp::ShrAssign(_)
    )
}

pub(super) fn call_is_mem_replace_or_swap(call: &syn::ExprCall) -> bool {
    if let syn::Expr::Path(p) = unwrap_parens(&call.func) {
        if let Some(last) = p.path.segments.last() {
            let name = last.ident.to_string();
            return matches!(name.as_str(), "replace" | "swap" | "take");
        }
    }
    false
}

struct CounterMutationChecker<'a> {
    ident: &'a str,
    dir: StepDirection,
    checked_next_var: Option<&'a str>,
    shadows: ShadowStack,
    invalid: bool,
}

impl CounterMutationChecker<'_> {
    fn lhs_touches_key(&self, lhs: &syn::Expr, key: &str) -> bool {
        assign_lhs_mentions_key(lhs, key) || expr_passes_key(lhs, key, &self.shadows)
    }

    fn expr_touches_tracked(
        &self,
        expr: &syn::Expr,
        ident_active: bool,
        active_next: Option<&str>,
    ) -> bool {
        (ident_active && expr_passes_key(expr, self.ident, &self.shadows))
            || active_next.is_some_and(|nv| expr_passes_key(expr, nv, &self.shadows))
    }

    fn check_assign_lhs(
        &mut self,
        lhs: &syn::Expr,
        full_expr: &syn::Expr,
        ident_active: bool,
        active_next: Option<&str>,
    ) -> bool {
        if ident_active
            && self.lhs_touches_key(lhs, self.ident)
            && !expr_is_monotonic_counter_step(full_expr, self.ident, self.dir, active_next)
        {
            self.invalid = true;
            return true;
        }
        if active_next.is_some_and(|nv| self.lhs_touches_key(lhs, nv)) {
            self.invalid = true;
            return true;
        }
        false
    }
}

impl<'ast> Visit<'ast> for CounterMutationChecker<'_> {
    fn visit_item_fn(&mut self, _i: &'ast syn::ItemFn) {}

    fn visit_block(&mut self, i: &'ast syn::Block) {
        if self.invalid {
            return;
        }
        self.shadows.push_scope();
        syn::visit::visit_block(self, i);
        self.shadows.pop_scope();
    }

    fn visit_local(&mut self, i: &'ast syn::Local) {
        if self.invalid {
            return;
        }
        if let Some(init) = &i.init {
            self.visit_expr(&init.expr);
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
            }
        }
        self.shadows.shadow_pat(&i.pat);
    }

    fn visit_expr_let(&mut self, i: &'ast syn::ExprLet) {
        if self.invalid {
            return;
        }
        self.visit_expr(&i.expr);
        self.shadows.shadow_pat(&i.pat);
    }

    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        if self.invalid {
            return;
        }
        self.shadows.push_scope();
        self.visit_expr(&i.cond);
        self.visit_block(&i.then_branch);
        self.shadows.pop_scope();
        if let Some((_, else_expr)) = &i.else_branch {
            self.visit_expr(else_expr);
        }
    }

    fn visit_expr_while(&mut self, i: &'ast syn::ExprWhile) {
        if self.invalid {
            return;
        }
        self.shadows.push_scope();
        self.visit_expr(&i.cond);
        self.visit_block(&i.body);
        self.shadows.pop_scope();
    }

    fn visit_expr_for_loop(&mut self, i: &'ast syn::ExprForLoop) {
        if self.invalid {
            return;
        }
        self.visit_expr(&i.expr);
        self.shadows.push_scope();
        self.shadows.shadow_pat(&i.pat);
        self.visit_block(&i.body);
        self.shadows.pop_scope();
    }

    fn visit_arm(&mut self, i: &'ast syn::Arm) {
        if self.invalid {
            return;
        }
        self.shadows.push_scope();
        self.shadows.shadow_pat(&i.pat);
        if let Some((_, guard)) = &i.guard {
            self.visit_expr(guard);
        }
        self.visit_expr(&i.body);
        self.shadows.pop_scope();
    }

    fn visit_expr_closure(&mut self, i: &'ast syn::ExprClosure) {
        if self.invalid {
            return;
        }
        self.shadows.push_scope();
        for pat in &i.inputs {
            self.shadows.shadow_pat(pat);
        }
        self.visit_expr(&i.body);
        self.shadows.pop_scope();
    }

    fn visit_expr(&mut self, i: &'ast syn::Expr) {
        if self.invalid {
            return;
        }
        let ident_active = !self.shadows.is_shadowed(self.ident);
        let active_next = self
            .checked_next_var
            .filter(|nv| !self.shadows.is_shadowed(nv));
        match i {
            syn::Expr::Assign(assign) => {
                if self.check_assign_lhs(&assign.left, i, ident_active, active_next) {
                    return;
                }
            }
            syn::Expr::Binary(bin) if is_compound_assign_op(bin.op) => {
                if self.check_assign_lhs(&bin.left, i, ident_active, active_next) {
                    return;
                }
            }
            syn::Expr::Reference(r)
                if r.mutability.is_some()
                    && self.expr_touches_tracked(&r.expr, ident_active, active_next) =>
            {
                self.invalid = true;
                return;
            }
            syn::Expr::RawAddr(r)
                if matches!(r.mutability, syn::PointerMutability::Mut(_))
                    && self.expr_touches_tracked(&r.expr, ident_active, active_next) =>
            {
                self.invalid = true;
                return;
            }
            syn::Expr::Call(call)
                if call_is_mem_replace_or_swap(call)
                    && call
                        .args
                        .iter()
                        .any(|arg| self.expr_touches_tracked(arg, ident_active, active_next)) =>
            {
                self.invalid = true;
                return;
            }
            _ => {}
        }
        syn::visit::visit_expr(self, i);
    }
}

fn block_has_non_monotonic_counter_mutation(
    block: &syn::Block,
    ident: &str,
    dir: StepDirection,
    checked_next_var: Option<&str>,
    cond_scope: &WhileCondScope<'_>,
) -> bool {
    let mut checker = CounterMutationChecker {
        ident,
        dir,
        checked_next_var,
        shadows: ShadowStack::default(),
        invalid: false,
    };
    checker.shadows.push_scope();
    for (idx, conj) in cond_scope.conjuncts.iter().enumerate() {
        if cond_scope.skip_conjunct == Some(idx) {
            if let syn::Expr::Let(l) = unwrap_parens(conj) {
                checker.shadows.shadow_pat_except(&l.pat, checked_next_var);
            }
            continue;
        }
        checker.visit_expr(conj);
        if checker.invalid {
            return true;
        }
    }
    checker.shadows = ShadowStack::from_initial_idents(cond_scope.initial_shadows);
    checker.visit_block(block);
    checker.invalid
}

fn block_mutates_any_bound_key(
    block: &syn::Block,
    bound_keys: &[BoundKey],
    cond_scope: &WhileCondScope<'_>,
) -> bool {
    if bound_keys.is_empty() {
        return false;
    }
    let body_only_scope = WhileCondScope {
        conjuncts: &[],
        skip_conjunct: None,
        initial_shadows: cond_scope.initial_shadows,
    };
    bound_keys.iter().any(|bk| {
        let escape = match bk.arg_pass {
            BoundArgPass::ByValueAllowed => ArgEscapePolicy::Allow,
            BoundArgPass::MustFlag => ArgEscapePolicy::Flag,
        };
        block_mutates_target(
            block,
            &bk.key,
            TargetMethodPolicy::Collection,
            escape,
            &body_only_scope,
        )
    })
}

pub(super) fn block_unconditionally_steps_counter(
    block: &syn::Block,
    ident: &str,
    dir: StepDirection,
    bound_expr: Option<&syn::Expr>,
    checked_next_var: Option<&str>,
    loop_label: Option<&str>,
    cond_scope: &WhileCondScope<'_>,
) -> bool {
    if dir == StepDirection::Either {
        return block_unconditionally_steps_counter(
            block,
            ident,
            StepDirection::Increasing,
            bound_expr,
            checked_next_var,
            loop_label,
            cond_scope,
        ) || block_unconditionally_steps_counter(
            block,
            ident,
            StepDirection::Decreasing,
            bound_expr,
            checked_next_var,
            loop_label,
            cond_scope,
        );
    }

    if block_has_non_monotonic_counter_mutation(block, ident, dir, checked_next_var, cond_scope) {
        return false;
    }

    if let Some(bound) = bound_expr {
        let bound_keys = extract_bound_target_keys(bound, ident);
        if block_mutates_any_bound_key(block, &bound_keys, cond_scope) {
            return false;
        }
    }

    let mut shadows = ShadowStack::from_initial_idents(cond_scope.initial_shadows);
    let outcome = eval_flow_block(block, loop_label, &mut shadows, &|expr, sh| {
        if sh.is_shadowed(ident) {
            return false;
        }
        let active_next = checked_next_var.filter(|nv| !sh.is_shadowed(nv));
        expr_is_monotonic_counter_step(expr, ident, dir, active_next)
    });

    outcome.saw_progress
        && !outcome.unprogressed_continue
        && (!outcome.can_fallthrough() || outcome.progressed_on_fallthrough())
}

fn extract_some_pat_ident(pat: &syn::Pat) -> Option<String> {
    match pat {
        syn::Pat::TupleStruct(ts) => {
            let is_some = ts.path.segments.last().is_some_and(|s| s.ident == "Some");
            if is_some && ts.elems.len() == 1 {
                extract_pat_ident(&ts.elems[0])
            } else {
                None
            }
        }
        syn::Pat::Paren(p) => extract_some_pat_ident(&p.pat),
        _ => None,
    }
}

/// Recognize `while let Some(next) = idx.checked_add(1) { ... idx = next; }` or `checked_sub(1)`.
pub(super) fn extract_checked_counter_let(
    cond: &syn::Expr,
    all_conjuncts: &[&syn::Expr],
    c_idx: usize,
    body: &syn::Block,
    loop_label: Option<&str>,
) -> Option<String> {
    let syn::Expr::Let(expr_let) = unwrap_parens(cond) else {
        return None;
    };
    let syn::Expr::MethodCall(mc) = unwrap_parens(&expr_let.expr) else {
        return None;
    };
    let dir = match mc.method.to_string().as_str() {
        "checked_add" => StepDirection::Increasing,
        "checked_sub" => StepDirection::Decreasing,
        _ => return None,
    };
    if !mc.args.first().is_some_and(is_positive_step_rhs) {
        return None;
    }
    let syn::Expr::Path(p) = unwrap_parens(&mc.receiver) else {
        return None;
    };
    let ident = p.path.get_ident()?.to_string();
    if pat_binds_ident(&expr_let.pat, &ident)
        || conjuncts_bind_ident(&all_conjuncts[..c_idx], &ident)
        || conjuncts_bind_ident(&all_conjuncts[c_idx + 1..], &ident)
    {
        return None;
    }
    let next_var = extract_some_pat_ident(&expr_let.pat);
    let initial_shadows = collect_checked_let_shadows(all_conjuncts, c_idx, next_var.as_deref());
    let cond_scope = WhileCondScope {
        conjuncts: all_conjuncts,
        skip_conjunct: Some(c_idx),
        initial_shadows: &initial_shadows,
    };
    block_unconditionally_steps_counter(
        body,
        &ident,
        dir,
        None,
        next_var.as_deref(),
        loop_label,
        &cond_scope,
    )
    .then_some(ident)
}

fn collect_checked_let_shadows(
    all_conjuncts: &[&syn::Expr],
    c_idx: usize,
    next_var: Option<&str>,
) -> Vec<String> {
    let mut initial_shadows = Vec::new();
    for (idx, conj) in all_conjuncts.iter().enumerate() {
        let syn::Expr::Let(l) = unwrap_parens(conj) else {
            continue;
        };
        let mut ids = Vec::new();
        collect_pat_idents(&l.pat, &mut ids);
        for id in ids {
            if idx <= c_idx && next_var == Some(id.as_str()) {
                continue;
            }
            initial_shadows.push(id);
        }
    }
    initial_shadows
}
