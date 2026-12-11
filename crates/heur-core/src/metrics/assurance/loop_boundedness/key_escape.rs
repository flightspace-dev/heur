use syn::visit::Visit;

use super::env::{
    cond_binds_ident, keys_overlap, pat_binds_ident, receiver_key, root_ident_of_key, ShadowStack,
};
use super::expr_bounds::unwrap_parens;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnlabeledBreakPolicy {
    Ignore,
    Match,
}

struct BreakKeyFinder<'a> {
    target_label: Option<&'a str>,
    unlabeled: UnlabeledBreakPolicy,
    target_key: &'a str,
    loop_depth: usize,
    shadows: ShadowStack,
    found: bool,
}

impl<'ast> Visit<'ast> for BreakKeyFinder<'_> {
    fn visit_item_fn(&mut self, _i: &'ast syn::ItemFn) {}
    fn visit_expr_closure(&mut self, _i: &'ast syn::ExprClosure) {}

    fn visit_block(&mut self, i: &'ast syn::Block) {
        if self.found {
            return;
        }
        self.shadows.push_scope();
        syn::visit::visit_block(self, i);
        self.shadows.pop_scope();
    }

    fn visit_local(&mut self, i: &'ast syn::Local) {
        if self.found {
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
        if self.found {
            return;
        }
        self.visit_expr(&i.expr);
        self.shadows.shadow_pat(&i.pat);
    }

    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        if self.found {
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

    fn visit_arm(&mut self, i: &'ast syn::Arm) {
        if self.found {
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

    fn visit_expr_loop(&mut self, i: &'ast syn::ExprLoop) {
        if self.found {
            return;
        }
        self.loop_depth += 1;
        self.visit_block(&i.body);
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, i: &'ast syn::ExprWhile) {
        if self.found {
            return;
        }
        self.shadows.push_scope();
        self.visit_expr(&i.cond);
        self.loop_depth += 1;
        self.visit_block(&i.body);
        self.loop_depth -= 1;
        self.shadows.pop_scope();
    }

    fn visit_expr_for_loop(&mut self, i: &'ast syn::ExprForLoop) {
        if self.found {
            return;
        }
        self.visit_expr(&i.expr);
        self.shadows.push_scope();
        self.shadows.shadow_pat(&i.pat);
        self.loop_depth += 1;
        self.visit_block(&i.body);
        self.loop_depth -= 1;
        self.shadows.pop_scope();
    }

    fn visit_expr_break(&mut self, i: &'ast syn::ExprBreak) {
        if self.found {
            return;
        }
        let targets = match (&i.label, self.target_label) {
            (Some(l), Some(t)) => l.ident == t,
            (None, _) => self.unlabeled == UnlabeledBreakPolicy::Match && self.loop_depth == 0,
            _ => false,
        };
        if targets
            && i.expr
                .as_deref()
                .is_some_and(|val| expr_passes_key(val, self.target_key, &self.shadows))
        {
            self.found = true;
            return;
        }
        syn::visit::visit_expr_break(self, i);
    }
}

fn block_breaks_with_key(
    block: &syn::Block,
    target_label: Option<&str>,
    unlabeled: UnlabeledBreakPolicy,
    target_key: &str,
    shadows: &ShadowStack,
) -> bool {
    let mut finder = BreakKeyFinder {
        target_label,
        unlabeled,
        target_key,
        loop_depth: 0,
        shadows: shadows.clone(),
        found: false,
    };
    finder.visit_block(block);
    finder.found
}

fn cond_let_passes_key(cond: &syn::Expr, target_key: &str, shadows: &ShadowStack) -> bool {
    let root = root_ident_of_key(target_key);
    match unwrap_parens(cond) {
        syn::Expr::Let(l) => expr_passes_key(&l.expr, target_key, shadows),
        syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::And(_)) => {
            cond_let_passes_key(&bin.left, target_key, shadows)
                || (!cond_binds_ident(&bin.left, root)
                    && cond_let_passes_key(&bin.right, target_key, shadows))
        }
        _ => false,
    }
}

fn block_passes_key(
    block: &syn::Block,
    label: Option<&str>,
    target_key: &str,
    shadows: &ShadowStack,
) -> bool {
    if shadows.is_key_shadowed(target_key) {
        return false;
    }
    if let Some(lbl) = label {
        if block_breaks_with_key(
            block,
            Some(lbl),
            UnlabeledBreakPolicy::Ignore,
            target_key,
            shadows,
        ) {
            return true;
        }
    }
    let root = root_ident_of_key(target_key);
    for stmt in block.stmts.iter().take(block.stmts.len().saturating_sub(1)) {
        if let syn::Stmt::Local(local) = stmt {
            if pat_binds_ident(&local.pat, root) {
                return false;
            }
        }
    }
    block.stmts.last().is_some_and(|stmt| match stmt {
        syn::Stmt::Expr(inner, None) => expr_passes_key(inner, target_key, shadows),
        _ => false,
    })
}

pub(super) fn expr_passes_key(expr: &syn::Expr, target_key: &str, shadows: &ShadowStack) -> bool {
    if shadows.is_key_shadowed(target_key) {
        return false;
    }
    let e = unwrap_parens(expr);
    if let Some(k) = receiver_key(e) {
        return keys_overlap(&k, target_key);
    }
    match e {
        syn::Expr::Reference(r) => expr_passes_key(&r.expr, target_key, shadows),
        syn::Expr::RawAddr(r) => expr_passes_key(&r.expr, target_key, shadows),
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => {
            expr_passes_key(&u.expr, target_key, shadows)
        }
        syn::Expr::Cast(c) => expr_passes_key(&c.expr, target_key, shadows),
        syn::Expr::Try(t) => expr_passes_key(&t.expr, target_key, shadows),
        syn::Expr::Await(a) => expr_passes_key(&a.base, target_key, shadows),
        syn::Expr::Field(f) => expr_passes_key(&f.base, target_key, shadows),
        syn::Expr::Index(idx) => {
            if receiver_key(unwrap_parens(&idx.expr)).is_some_and(|k| keys_overlap(&k, target_key))
            {
                false
            } else {
                expr_passes_key(&idx.expr, target_key, shadows)
            }
        }
        _ => expr_passes_key_compound(e, target_key, shadows),
    }
}

fn expr_passes_key_compound(expr: &syn::Expr, target_key: &str, shadows: &ShadowStack) -> bool {
    let root = root_ident_of_key(target_key);
    match expr {
        syn::Expr::Tuple(t) => t
            .elems
            .iter()
            .any(|el| expr_passes_key(el, target_key, shadows)),
        syn::Expr::Array(a) => a
            .elems
            .iter()
            .any(|el| expr_passes_key(el, target_key, shadows)),
        syn::Expr::Repeat(r) => expr_passes_key(&r.expr, target_key, shadows),
        syn::Expr::Struct(s) => {
            s.fields
                .iter()
                .any(|f| expr_passes_key(&f.expr, target_key, shadows))
                || s.rest
                    .as_deref()
                    .is_some_and(|r| expr_passes_key(r, target_key, shadows))
        }
        syn::Expr::Call(c) => {
            expr_passes_key(&c.func, target_key, shadows)
                || c.args
                    .iter()
                    .any(|a| expr_passes_key(a, target_key, shadows))
        }
        syn::Expr::Closure(cl) => {
            !cl.inputs.iter().any(|pat| pat_binds_ident(pat, root))
                && expr_passes_key(&cl.body, target_key, shadows)
        }
        _ => expr_passes_key_control_flow(expr, target_key, root, shadows),
    }
}

fn expr_passes_key_control_flow(
    expr: &syn::Expr,
    target_key: &str,
    root: &str,
    shadows: &ShadowStack,
) -> bool {
    match expr {
        syn::Expr::Block(b) => {
            let lbl = b.label.as_ref().map(|l| l.name.ident.to_string());
            block_passes_key(&b.block, lbl.as_deref(), target_key, shadows)
        }
        syn::Expr::Unsafe(u) => block_passes_key(&u.block, None, target_key, shadows),
        syn::Expr::Async(a) => block_passes_key(&a.block, None, target_key, shadows),
        syn::Expr::TryBlock(tb) => block_passes_key(&tb.block, None, target_key, shadows),
        syn::Expr::Const(c) => block_passes_key(&c.block, None, target_key, shadows),
        syn::Expr::Loop(l) => {
            let lbl = l.label.as_ref().map(|lb| lb.name.ident.to_string());
            block_breaks_with_key(
                &l.body,
                lbl.as_deref(),
                UnlabeledBreakPolicy::Match,
                target_key,
                shadows,
            )
        }
        syn::Expr::If(i) => {
            if cond_let_passes_key(&i.cond, target_key, shadows) {
                return true;
            }
            let then_passes = !cond_binds_ident(&i.cond, root)
                && block_passes_key(&i.then_branch, None, target_key, shadows);
            let else_passes = i
                .else_branch
                .as_ref()
                .is_some_and(|(_, e)| expr_passes_key(e, target_key, shadows));
            then_passes || else_passes
        }
        syn::Expr::Match(m) => {
            if expr_passes_key(&m.expr, target_key, shadows) {
                return true;
            }
            m.arms.iter().any(|arm| {
                !pat_binds_ident(&arm.pat, root) && expr_passes_key(&arm.body, target_key, shadows)
            })
        }
        _ => false,
    }
}

struct LabelBreakFinder<'a> {
    label: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for LabelBreakFinder<'_> {
    fn visit_expr_break(&mut self, i: &'ast syn::ExprBreak) {
        if i.label.as_ref().is_some_and(|l| l.ident == self.label) {
            self.found = true;
        }
        syn::visit::visit_expr_break(self, i);
    }

    fn visit_item_fn(&mut self, _i: &'ast syn::ItemFn) {}
}

pub(super) fn block_has_break_to_label(block: &syn::Block, label: &str) -> bool {
    let mut f = LabelBreakFinder {
        label,
        found: false,
    };
    f.visit_block(block);
    f.found
}
