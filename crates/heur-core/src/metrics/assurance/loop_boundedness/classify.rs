use syn::visit::Visit;

use super::counter_mutation::{block_unconditionally_steps_counter, extract_checked_counter_let};
use super::env::{
    collect_cond_let_idents_from_conjuncts, conjuncts_bind_ident, root_ident_of_key, BindingEnv,
    WhileCondScope,
};
use super::expr_bounds::{
    extract_bound_target_keys, extract_counter_bounds, extract_counter_ident,
    is_break_deadline_expiry, is_stream_or_channel, is_while_deadline_bound, split_conjuncts,
};
use super::iter_finiteness::extract_finite_iterator_drain;
use super::target_mutation::{
    block_mutates_target, block_unconditionally_shrinks_collection, extract_collection_shrink_let,
    extract_non_empty_collection_check, ArgEscapePolicy, TargetMethodPolicy,
};
use super::LoopClassification;

pub(super) fn classify_for_loop(expr: &syn::Expr) -> (LoopClassification, String) {
    if has_take_adapter(expr) {
        return (
            LoopClassification::BoundedTakeOrAdapter,
            "bounded iterator via .take() or adapter".to_string(),
        );
    }

    let root = get_adapter_chain_root(expr);
    if let syn::Expr::Range(r) = root {
        if r.end.is_none() {
            return (
                LoopClassification::UnboundedRange,
                "unbounded range [start..] with no upper limit".to_string(),
            );
        } else {
            return (
                LoopClassification::BoundedRange,
                "bounded range [..end]".to_string(),
            );
        }
    } else if is_repeat_root(root) {
        return (
            LoopClassification::HazardousUnboundedLoop,
            "infinite repeat iterator chain without .take() adapter".to_string(),
        );
    }

    match root {
        syn::Expr::MethodCall(mc) => (
            LoopClassification::BoundedSliceOrCollection,
            format!("container iterator .{}()", mc.method),
        ),
        syn::Expr::Reference(_) | syn::Expr::Path(_) => (
            LoopClassification::BoundedSliceOrCollection,
            "finite collection / slice reference".to_string(),
        ),
        _ => (
            LoopClassification::BoundedSliceOrCollection,
            "iterable expression".to_string(),
        ),
    }
}

fn get_adapter_chain_root(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        match expr {
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Group(g) => expr = &g.expr,
            syn::Expr::MethodCall(mc) => {
                let m = mc.method.to_string();
                if matches!(
                    m.as_str(),
                    "map"
                        | "filter"
                        | "filter_map"
                        | "enumerate"
                        | "cloned"
                        | "copied"
                        | "step_by"
                        | "zip"
                        | "inspect"
                        | "peekable"
                        | "fuse"
                        | "skip"
                        | "skip_while"
                        | "flatten"
                        | "flat_map"
                        | "cycle"
                        | "by_ref"
                        | "into_iter"
                        | "iter"
                ) {
                    expr = &mc.receiver;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    expr
}

fn is_repeat_root(mut expr: &syn::Expr) -> bool {
    loop {
        match expr {
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Group(g) => expr = &g.expr,
            _ => break,
        }
    }
    if let syn::Expr::Call(call) = expr {
        if let syn::Expr::Path(p) = &*call.func {
            if let Some(last) = p.path.segments.last() {
                let name = last.ident.to_string();
                return matches!(name.as_str(), "repeat" | "repeat_with" | "from_fn");
            }
        }
    }
    false
}

fn has_take_adapter(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            if m == "take" || m == "take_while" || m == "drain" {
                return true;
            }
            has_take_adapter(&mc.receiver)
        }
        syn::Expr::Paren(p) => has_take_adapter(&p.expr),
        syn::Expr::Group(g) => has_take_adapter(&g.expr),
        _ => false,
    }
}

pub(super) fn classify_while_loop(
    cond: &syn::Expr,
    body: &syn::Block,
    loop_label: Option<&str>,
    env: &BindingEnv,
) -> (LoopClassification, String) {
    let conjuncts = split_conjuncts(cond);
    let cond_let_idents = collect_cond_let_idents_from_conjuncts(&conjuncts);

    // 1. Explicit deadline / timeout conjunct.
    if conjuncts.iter().any(|c| is_while_deadline_bound(c)) {
        return (
            LoopClassification::DeadlineBoundedLoop,
            "while loop bounded by explicit deadline/timeout".to_string(),
        );
    }

    // 2. Monotonic counter bound or checked monotonic counter `while let`.
    if let Some(res) = try_counter_bounded_while(&conjuncts, &cond_let_idents, body, loop_label) {
        return res;
    }

    // 3. Uncapped stream/channel drain loops MUST remain flagged (`StreamOrChannelWhile`).
    if is_stream_or_channel(cond) {
        return (
            LoopClassification::StreamOrChannelWhile,
            "stream/channel recv loop without visible batch cap".to_string(),
        );
    }

    // 4. Finite collection shrinking without refilling/replacing/escaping that collection.
    if let Some(res) =
        try_collection_shrinking_while(&conjuncts, &cond_let_idents, body, loop_label)
    {
        return res;
    }

    // 5. Provably finite synchronous iterator / cursor / visitor drains without reset.
    if let Some(res) = try_iterator_drain_while(&conjuncts, &cond_let_idents, body, env) {
        return res;
    }

    (
        LoopClassification::DynamicConditionWhile,
        "dynamic while condition without visible induction bound".to_string(),
    )
}

fn try_counter_bounded_while(
    conjuncts: &[&syn::Expr],
    cond_let_idents: &[String],
    body: &syn::Block,
    loop_label: Option<&str>,
) -> Option<(LoopClassification, String)> {
    for (c_idx, c) in conjuncts.iter().enumerate() {
        let earlier = &conjuncts[..c_idx];
        let cond_scope = WhileCondScope {
            conjuncts,
            skip_conjunct: Some(c_idx),
            initial_shadows: cond_let_idents,
        };
        for bound in extract_counter_bounds(c) {
            if conjuncts_bind_ident(earlier, &bound.ident) {
                continue;
            }
            let bound_keys = extract_bound_target_keys(bound.bound_expr, &bound.ident);
            if bound_keys
                .iter()
                .any(|bk| conjuncts_bind_ident(earlier, root_ident_of_key(&bk.key)))
            {
                continue;
            }
            if block_unconditionally_steps_counter(
                body,
                &bound.ident,
                bound.dir,
                Some(bound.bound_expr),
                None,
                loop_label,
                &cond_scope,
            ) {
                return Some((
                    LoopClassification::CounterBoundedWhile,
                    format!("monotonic counter-bounded while loop on `{}`", bound.ident),
                ));
            }
        }
    }

    for (c_idx, c) in conjuncts.iter().enumerate() {
        if let Some(ident) = extract_checked_counter_let(c, conjuncts, c_idx, body, loop_label) {
            return Some((
                LoopClassification::CounterBoundedWhile,
                format!("checked monotonic counter-bounded while loop on `{ident}`"),
            ));
        }
    }
    None
}

fn try_collection_shrinking_while(
    conjuncts: &[&syn::Expr],
    cond_let_idents: &[String],
    body: &syn::Block,
    loop_label: Option<&str>,
) -> Option<(LoopClassification, String)> {
    for (c_idx, c) in conjuncts.iter().enumerate() {
        let earlier = &conjuncts[..c_idx];
        let cond_scope = WhileCondScope {
            conjuncts,
            skip_conjunct: Some(c_idx),
            initial_shadows: cond_let_idents,
        };
        if let Some((recv, method)) = extract_collection_shrink_let(c) {
            if !conjuncts_bind_ident(earlier, root_ident_of_key(&recv))
                && !block_mutates_target(
                    body,
                    &recv,
                    TargetMethodPolicy::Collection,
                    ArgEscapePolicy::Flag,
                    &cond_scope,
                )
            {
                return Some((
                    LoopClassification::CollectionShrinkingWhile,
                    format!("finite collection shrinking via `{recv}.{method}()` without refill"),
                ));
            }
        }
        if let Some(recv) = extract_non_empty_collection_check(c) {
            if !conjuncts_bind_ident(earlier, root_ident_of_key(&recv))
                && block_unconditionally_shrinks_collection(
                    body,
                    &recv,
                    loop_label,
                    cond_let_idents,
                )
                && !block_mutates_target(
                    body,
                    &recv,
                    TargetMethodPolicy::Collection,
                    ArgEscapePolicy::Flag,
                    &cond_scope,
                )
            {
                return Some((
                    LoopClassification::CollectionShrinkingWhile,
                    format!("finite collection shrinking loop on `{recv}` without refill"),
                ));
            }
        }
    }
    None
}

fn try_iterator_drain_while(
    conjuncts: &[&syn::Expr],
    cond_let_idents: &[String],
    body: &syn::Block,
    env: &BindingEnv,
) -> Option<(LoopClassification, String)> {
    for (c_idx, c) in conjuncts.iter().enumerate() {
        let cond_scope = WhileCondScope {
            conjuncts,
            skip_conjunct: Some(c_idx),
            initial_shadows: cond_let_idents,
        };
        if let Some(method) =
            extract_finite_iterator_drain(c, &conjuncts[..c_idx], body, env, &cond_scope)
        {
            return Some((
                LoopClassification::IteratorDrainWhile,
                format!("finite iterator/cursor drain via `.{method}()`"),
            ));
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BreakGuard {
    None,
    Direct,
    Dynamic,
    Counter,
    Deadline,
}

struct BreakVisitor {
    guard: BreakGuard,
}

impl<'ast> Visit<'ast> for BreakVisitor {
    fn visit_expr_break(&mut self, _i: &'ast syn::ExprBreak) {
        self.guard = self.guard.max(BreakGuard::Direct);
    }

    fn visit_expr_return(&mut self, i: &'ast syn::ExprReturn) {
        self.guard = self.guard.max(BreakGuard::Direct);
        syn::visit::visit_expr_return(self, i);
    }

    fn visit_expr_try(&mut self, i: &'ast syn::ExprTry) {
        self.guard = self.guard.max(BreakGuard::Direct);
        syn::visit::visit_expr_try(self, i);
    }

    fn visit_macro(&mut self, i: &'ast syn::Macro) {
        let name = i
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        if matches!(
            name.as_str(),
            "panic" | "bail" | "todo" | "unreachable" | "exit"
        ) {
            self.guard = self.guard.max(BreakGuard::Direct);
        }
        syn::visit::visit_macro(self, i);
    }

    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        // Check if this `if` contains a break or exit
        let mut inner = BreakVisitor {
            guard: BreakGuard::None,
        };
        inner.visit_block(&i.then_branch);
        if let Some((_, else_expr)) = &i.else_branch {
            inner.visit_expr(else_expr);
        }

        if inner.guard != BreakGuard::None {
            let branch_guard = if is_break_deadline_expiry(&i.cond) {
                BreakGuard::Deadline
            } else if extract_counter_ident(&i.cond).is_some() {
                BreakGuard::Counter
            } else {
                BreakGuard::Dynamic
            };
            self.guard = self.guard.max(branch_guard);
        }

        syn::visit::visit_expr_if(self, i);
    }

    // Do not recurse into nested loops or closures when searching for breaks of THIS loop
    fn visit_expr_loop(&mut self, _i: &'ast syn::ExprLoop) {}
    fn visit_expr_while(&mut self, _i: &'ast syn::ExprWhile) {}
    fn visit_expr_for_loop(&mut self, _i: &'ast syn::ExprForLoop) {}
    fn visit_expr_closure(&mut self, _i: &'ast syn::ExprClosure) {}
    fn visit_item_fn(&mut self, _i: &'ast syn::ItemFn) {}
}

pub(super) fn classify_bare_loop(body: &syn::Block) -> (LoopClassification, String) {
    let mut visitor = BreakVisitor {
        guard: BreakGuard::None,
    };
    visitor.visit_block(body);

    match visitor.guard {
        BreakGuard::None => (
            LoopClassification::HazardousUnboundedLoop,
            "bare loop with no break statement (hazardous unbounded)".to_string(),
        ),
        BreakGuard::Deadline => (
            LoopClassification::DeadlineBoundedLoop,
            "bare loop bounded by explicit deadline/timeout break guard".to_string(),
        ),
        BreakGuard::Counter => (
            LoopClassification::BreakBoundedLoop,
            "bare loop with counter-guarded break condition".to_string(),
        ),
        BreakGuard::Dynamic => (
            LoopClassification::DynamicBreakLoop,
            "bare loop with dynamic break condition".to_string(),
        ),
        BreakGuard::Direct => (
            LoopClassification::BreakBoundedLoop,
            "bare loop with direct break path".to_string(),
        ),
    }
}
