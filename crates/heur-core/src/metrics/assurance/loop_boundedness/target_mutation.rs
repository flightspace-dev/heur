use syn::visit::Visit;

use super::counter_mutation::{call_is_mem_replace_or_swap, is_compound_assign_op};
use super::env::{
    assign_lhs_mentions_key, keys_overlap, receiver_key, ShadowStack, WhileCondScope,
};
use super::expr_bounds::{expr_contains_await, is_zero_literal, unwrap_parens};
use super::flow::eval_flow_block;
use super::key_escape::expr_passes_key;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ArgEscapePolicy {
    Flag,
    Allow,
}

impl ArgEscapePolicy {
    fn flags_escape(self) -> bool {
        self == Self::Flag
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TargetMethodPolicy {
    Collection,
    Iterator,
    CursorVisitor,
}

impl TargetMethodPolicy {
    fn is_allowed(self, method: &str) -> bool {
        match self {
            Self::Collection => is_collection_allowed_read_or_shrink_method(method),
            Self::Iterator => is_iterator_base_allowed_method(method),
            Self::CursorVisitor => {
                is_iterator_base_allowed_method(method) || is_cursor_allowed_method(method)
            }
        }
    }
}

fn is_collection_shrink_method(method: &str) -> bool {
    matches!(
        method,
        "pop"
            | "pop_front"
            | "pop_back"
            | "pop_first"
            | "pop_last"
            | "remove"
            | "swap_remove"
            | "remove_entry"
    )
}

fn is_collection_allowed_read_or_shrink_method(method: &str) -> bool {
    matches!(
        method,
        "len"
            | "is_empty"
            | "capacity"
            | "first"
            | "last"
            | "front"
            | "back"
            | "peek"
            | "get"
            | "contains"
            | "contains_key"
            | "iter"
            | "keys"
            | "values"
            | "pop"
            | "pop_front"
            | "pop_back"
            | "pop_first"
            | "pop_last"
            | "remove"
            | "swap_remove"
            | "remove_entry"
            | "clear"
            | "truncate"
            | "drain"
    )
}

fn is_iterator_base_allowed_method(method: &str) -> bool {
    matches!(
        method,
        "next"
            | "next_back"
            | "next_if"
            | "next_if_eq"
            | "peek"
            | "peek_mut"
            | "size_hint"
            | "len"
            | "is_empty"
            | "as_slice"
            | "as_str"
    )
}

fn is_cursor_allowed_method(method: &str) -> bool {
    matches!(
        method,
        "next_key"
            | "next_key_seed"
            | "next_value"
            | "next_value_seed"
            | "next_entry"
            | "next_entry_seed"
            | "next_element"
            | "next_element_seed"
            | "next_row"
            | "next_record"
            | "next_line"
            | "next_chunk"
            | "next_token"
    )
}

pub(super) fn extract_collection_shrink_let(cond: &syn::Expr) -> Option<(String, String)> {
    let syn::Expr::Let(expr_let) = unwrap_parens(cond) else {
        return None;
    };
    if expr_contains_await(&expr_let.expr) {
        return None;
    }
    let mut rhs = unwrap_parens(&expr_let.expr);
    while let syn::Expr::Try(t) = rhs {
        rhs = unwrap_parens(&t.expr);
    }
    let syn::Expr::MethodCall(mc) = rhs else {
        return None;
    };
    let method = mc.method.to_string();
    if !is_collection_shrink_method(&method) {
        return None;
    }
    let recv = receiver_key(&mc.receiver)?;
    Some((recv, method))
}

pub(super) fn extract_non_empty_collection_check(cond: &syn::Expr) -> Option<String> {
    match unwrap_parens(cond) {
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Not(_)) => {
            let syn::Expr::MethodCall(mc) = unwrap_parens(&u.expr) else {
                return None;
            };
            (mc.method == "is_empty")
                .then(|| receiver_key(&mc.receiver))
                .flatten()
        }
        syn::Expr::Binary(bin) => {
            let len_expr = match bin.op {
                syn::BinOp::Gt(_) if is_zero_literal(&bin.right) => &bin.left,
                syn::BinOp::Lt(_) if is_zero_literal(&bin.left) => &bin.right,
                _ => return None,
            };
            let syn::Expr::MethodCall(mc) = unwrap_parens(len_expr) else {
                return None;
            };
            (mc.method == "len")
                .then(|| receiver_key(&mc.receiver))
                .flatten()
        }
        _ => None,
    }
}

struct TargetMutationVisitor<'a> {
    recv_key: &'a str,
    policy: TargetMethodPolicy,
    escape: ArgEscapePolicy,
    shadows: ShadowStack,
    mutated: bool,
}

impl TargetMutationVisitor<'_> {
    fn key_escapes_in(&self, expr: &syn::Expr) -> bool {
        self.escape.flags_escape()
            && !self.shadows.is_key_shadowed(self.recv_key)
            && expr_passes_key(expr, self.recv_key, &self.shadows)
    }

    fn handle_active_method_call(&mut self, i: &syn::ExprMethodCall) -> bool {
        if self.escape.flags_escape()
            && i.args
                .iter()
                .any(|arg| expr_passes_key(arg, self.recv_key, &self.shadows))
        {
            self.mutated = true;
            return true;
        }
        if let Some(k) = receiver_key(&i.receiver) {
            if !keys_overlap(&k, self.recv_key) {
                return false;
            }
            let method = i.method.to_string();
            if k == self.recv_key && self.policy.is_allowed(&method) {
                for arg in &i.args {
                    self.visit_expr(arg);
                }
                return true;
            }
            self.mutated = true;
            return true;
        }
        if expr_passes_key(&i.receiver, self.recv_key, &self.shadows) {
            let method = i.method.to_string();
            if !self.policy.is_allowed(&method) {
                self.mutated = true;
                return true;
            }
        }
        false
    }
}

impl<'ast> Visit<'ast> for TargetMutationVisitor<'_> {
    fn visit_item_fn(&mut self, _i: &'ast syn::ItemFn) {}

    fn visit_block(&mut self, i: &'ast syn::Block) {
        if self.mutated {
            return;
        }
        self.shadows.push_scope();
        syn::visit::visit_block(self, i);
        self.shadows.pop_scope();
    }

    fn visit_local(&mut self, i: &'ast syn::Local) {
        if self.mutated {
            return;
        }
        if let Some(init) = &i.init {
            if self.key_escapes_in(&init.expr) {
                self.mutated = true;
                return;
            }
            self.visit_expr(&init.expr);
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
            }
        }
        self.shadows.shadow_pat(&i.pat);
    }

    fn visit_expr_let(&mut self, i: &'ast syn::ExprLet) {
        if self.mutated {
            return;
        }
        if self.key_escapes_in(&i.expr) {
            self.mutated = true;
            return;
        }
        self.visit_expr(&i.expr);
        self.shadows.shadow_pat(&i.pat);
    }

    fn visit_expr_match(&mut self, i: &'ast syn::ExprMatch) {
        if self.mutated {
            return;
        }
        if self.key_escapes_in(&i.expr) {
            self.mutated = true;
            return;
        }
        syn::visit::visit_expr_match(self, i);
    }

    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        if self.mutated {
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
        if self.mutated {
            return;
        }
        self.shadows.push_scope();
        self.visit_expr(&i.cond);
        self.visit_block(&i.body);
        self.shadows.pop_scope();
    }

    fn visit_expr_for_loop(&mut self, i: &'ast syn::ExprForLoop) {
        if self.mutated {
            return;
        }
        self.visit_expr(&i.expr);
        self.shadows.push_scope();
        self.shadows.shadow_pat(&i.pat);
        self.visit_block(&i.body);
        self.shadows.pop_scope();
    }

    fn visit_arm(&mut self, i: &'ast syn::Arm) {
        if self.mutated {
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
        if self.mutated {
            return;
        }
        self.shadows.push_scope();
        for pat in &i.inputs {
            self.shadows.shadow_pat(pat);
        }
        self.visit_expr(&i.body);
        self.shadows.pop_scope();
    }

    fn visit_expr_assign(&mut self, i: &'ast syn::ExprAssign) {
        if self.mutated {
            return;
        }
        if !self.shadows.is_key_shadowed(self.recv_key)
            && (assign_lhs_mentions_key(&i.left, self.recv_key)
                || expr_passes_key(&i.left, self.recv_key, &self.shadows)
                || (self.escape.flags_escape()
                    && expr_passes_key(&i.right, self.recv_key, &self.shadows)))
        {
            self.mutated = true;
            return;
        }
        syn::visit::visit_expr_assign(self, i);
    }

    fn visit_expr_binary(&mut self, i: &'ast syn::ExprBinary) {
        if self.mutated {
            return;
        }
        if is_compound_assign_op(i.op)
            && !self.shadows.is_key_shadowed(self.recv_key)
            && (assign_lhs_mentions_key(&i.left, self.recv_key)
                || expr_passes_key(&i.left, self.recv_key, &self.shadows))
        {
            self.mutated = true;
            return;
        }
        syn::visit::visit_expr_binary(self, i);
    }

    fn visit_expr_reference(&mut self, i: &'ast syn::ExprReference) {
        if self.mutated {
            return;
        }
        if i.mutability.is_some()
            && !self.shadows.is_key_shadowed(self.recv_key)
            && expr_passes_key(&i.expr, self.recv_key, &self.shadows)
        {
            self.mutated = true;
            return;
        }
        syn::visit::visit_expr_reference(self, i);
    }

    fn visit_expr_raw_addr(&mut self, i: &'ast syn::ExprRawAddr) {
        if self.mutated {
            return;
        }
        if matches!(i.mutability, syn::PointerMutability::Mut(_))
            && !self.shadows.is_key_shadowed(self.recv_key)
            && expr_passes_key(&i.expr, self.recv_key, &self.shadows)
        {
            self.mutated = true;
            return;
        }
        syn::visit::visit_expr_raw_addr(self, i);
    }

    fn visit_expr_call(&mut self, i: &'ast syn::ExprCall) {
        if self.mutated {
            return;
        }
        if !self.shadows.is_key_shadowed(self.recv_key)
            && (self.escape.flags_escape() || call_is_mem_replace_or_swap(i))
            && (expr_passes_key(&i.func, self.recv_key, &self.shadows)
                || i.args
                    .iter()
                    .any(|arg| expr_passes_key(arg, self.recv_key, &self.shadows)))
        {
            self.mutated = true;
            return;
        }
        syn::visit::visit_expr_call(self, i);
    }

    fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
        if self.mutated {
            return;
        }
        if !self.shadows.is_key_shadowed(self.recv_key) && self.handle_active_method_call(i) {
            return;
        }
        syn::visit::visit_expr_method_call(self, i);
    }
}

pub(super) fn block_mutates_target(
    block: &syn::Block,
    recv_key: &str,
    policy: TargetMethodPolicy,
    escape: ArgEscapePolicy,
    cond_scope: &WhileCondScope<'_>,
) -> bool {
    let mut visitor = TargetMutationVisitor {
        recv_key,
        policy,
        escape,
        shadows: ShadowStack::default(),
        mutated: false,
    };
    visitor.shadows.push_scope();
    for (idx, conj) in cond_scope.conjuncts.iter().enumerate() {
        if cond_scope.skip_conjunct == Some(idx) {
            if let syn::Expr::Let(l) = unwrap_parens(conj) {
                visitor.shadows.shadow_pat(&l.pat);
            }
            continue;
        }
        visitor.visit_expr(conj);
        if visitor.mutated {
            return true;
        }
    }
    visitor.shadows = ShadowStack::from_initial_idents(cond_scope.initial_shadows);
    visitor.visit_block(block);
    visitor.mutated
}

fn expr_shrinks_collection(expr: &syn::Expr, recv_key: &str) -> bool {
    if let syn::Expr::MethodCall(mc) = unwrap_parens(expr) {
        let method = mc.method.to_string();
        return (is_collection_shrink_method(&method) || method == "clear" || method == "truncate")
            && receiver_key(&mc.receiver).as_deref() == Some(recv_key);
    }
    false
}

pub(super) fn block_unconditionally_shrinks_collection(
    block: &syn::Block,
    recv_key: &str,
    loop_label: Option<&str>,
    initial_shadows: &[String],
) -> bool {
    let mut shadows = ShadowStack::from_initial_idents(initial_shadows);
    let outcome = eval_flow_block(block, loop_label, &mut shadows, &|expr, sh| {
        !sh.is_key_shadowed(recv_key) && expr_shrinks_collection(expr, recv_key)
    });
    outcome.saw_progress
        && !outcome.unprogressed_continue
        && (!outcome.can_fallthrough() || outcome.progressed_on_fallthrough())
}
