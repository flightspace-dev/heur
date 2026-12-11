use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;

use super::classify::{classify_bare_loop, classify_for_loop, classify_while_loop};
use super::env::{
    collect_assign_lhs_idents, extract_pat_ident, BindingClass, BindingEnv, IterFiniteness,
};
use super::expr_bounds::unwrap_parens;
use super::iter_finiteness::{classify_expr_binding, classify_type_binding};
use super::{LoopClassification, LoopFinding, LoopKind};

struct FnContext {
    name: String,
    is_daemon: bool,
    loops: Vec<LoopFinding>,
}

pub(super) struct LoopAnalysisVisitor {
    pub(super) path: String,
    current_fn: Option<FnContext>,
    pub(super) fn_metrics: Vec<(String, f64)>,
    pub(super) all_findings: Vec<LoopFinding>,
    env: BindingEnv,
    filter: crate::cfg::ProductionFilter,
    masked: Vec<(usize, usize)>,
}

impl LoopAnalysisVisitor {
    pub(super) fn new(
        path: String,
        filter: crate::cfg::ProductionFilter,
        masked: Vec<(usize, usize)>,
    ) -> Self {
        Self {
            path,
            current_fn: None,
            fn_metrics: Vec::new(),
            all_findings: Vec::new(),
            env: BindingEnv::default(),
            filter,
            masked,
        }
    }

    fn is_span_masked(&self, span: Span) -> bool {
        let range = span.byte_range();
        crate::cfg::range_is_masked(&self.masked, range.start, range.end)
    }

    fn bind_fn_params(&mut self, sig: &syn::Signature) {
        for arg in &sig.inputs {
            if let syn::FnArg::Typed(pat_type) = arg {
                if let Some(ident) = extract_pat_ident(&pat_type.pat) {
                    let class = classify_type_binding(&pat_type.ty);
                    self.env.shadow_pat(&pat_type.pat);
                    self.env.bind(ident, class);
                } else {
                    self.env.shadow_pat(&pat_type.pat);
                }
            }
        }
    }

    fn enter_fn(&mut self, name: String, attrs: &[syn::Attribute]) {
        let is_daemon = has_daemon_attr(attrs);
        self.current_fn = Some(FnContext {
            name,
            is_daemon,
            loops: Vec::new(),
        });
    }

    fn exit_fn(&mut self) {
        if let Some(ctx) = self.current_fn.take() {
            let loop_count = ctx.loops.len();
            if loop_count > 0 {
                let weight_sum: f64 = ctx.loops.iter().map(|l| l.weight).sum();
                // Formula: LBRIR(f) = sum(W) / (1 + |Loops|)
                let lbrir = weight_sum / (1.0 + loop_count as f64);
                self.fn_metrics.push((ctx.name.clone(), lbrir));
                self.all_findings.extend(ctx.loops);
            }
        }
    }

    fn with_fn_scope(
        &mut self,
        attrs: &[syn::Attribute],
        sig: &syn::Signature,
        visit: impl FnOnce(&mut Self),
    ) {
        if self.filter.is_dev_only_attrs(attrs) {
            return;
        }
        let name = sig.ident.to_string();
        let saved_env = std::mem::take(&mut self.env);
        self.enter_fn(name, attrs);
        self.env.push_scope();
        self.bind_fn_params(sig);
        visit(self);
        self.env.pop_scope();
        self.exit_fn();
        self.env = saved_env;
    }

    fn record_loop(
        &mut self,
        span: Span,
        loop_kind: LoopKind,
        classification: LoopClassification,
        detail: String,
    ) {
        let line = span.start().line;
        let fn_name = self
            .current_fn
            .as_ref()
            .map(|c| c.name.clone())
            .unwrap_or_else(|| "<anonymous>".to_string());
        let weight = classification.default_weight();

        let finding = LoopFinding {
            path: self.path.clone(),
            line,
            fn_name,
            loop_kind,
            weight,
            classification,
            detail,
        };

        if let Some(ctx) = self.current_fn.as_mut() {
            ctx.loops.push(finding);
        } else {
            self.all_findings.push(finding);
        }
    }
}

impl<'ast> Visit<'ast> for LoopAnalysisVisitor {
    fn visit_file(&mut self, i: &'ast syn::File) {
        if self.filter.is_dev_only_attrs(&i.attrs) {
            return;
        }
        syn::visit::visit_file(self, i);
    }

    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        if self.filter.is_dev_only_mod(i) {
            return;
        }
        syn::visit::visit_item_mod(self, i);
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        if self.filter.is_dev_only_attrs(&i.attrs) {
            return;
        }
        syn::visit::visit_item_impl(self, i);
    }

    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        self.with_fn_scope(&i.attrs, &i.sig, |this| {
            syn::visit::visit_item_fn(this, i);
        });
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        self.with_fn_scope(&i.attrs, &i.sig, |this| {
            syn::visit::visit_impl_item_fn(this, i);
        });
    }

    fn visit_trait_item_fn(&mut self, i: &'ast syn::TraitItemFn) {
        self.with_fn_scope(&i.attrs, &i.sig, |this| {
            syn::visit::visit_trait_item_fn(this, i);
        });
    }

    fn visit_stmt(&mut self, i: &'ast syn::Stmt) {
        if self.is_span_masked(i.span()) {
            return;
        }
        syn::visit::visit_stmt(self, i);
    }

    fn visit_expr_block(&mut self, i: &'ast syn::ExprBlock) {
        if self.filter.is_dev_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        syn::visit::visit_expr_block(self, i);
    }

    fn visit_block(&mut self, i: &'ast syn::Block) {
        self.env.push_scope();
        syn::visit::visit_block(self, i);
        self.env.pop_scope();
    }

    fn visit_local(&mut self, i: &'ast syn::Local) {
        if let Some(init) = &i.init {
            self.visit_expr(&init.expr);
            if let Some((_, diverge)) = &init.diverge {
                self.visit_expr(diverge);
            }
        }
        if let Some(ident) = extract_pat_ident(&i.pat) {
            let mut class = i
                .init
                .as_ref()
                .map(|init| classify_expr_binding(&init.expr, &self.env))
                .unwrap_or(BindingClass::Iter(IterFiniteness::Unknown));
            if class == BindingClass::Iter(IterFiniteness::Unknown) {
                if let syn::Pat::Type(pt) = &i.pat {
                    class = classify_type_binding(&pt.ty);
                }
            }
            self.env.shadow_pat(&i.pat);
            self.env.bind(ident, class);
        } else {
            self.env.shadow_pat(&i.pat);
        }
    }

    fn visit_expr_assign(&mut self, i: &'ast syn::ExprAssign) {
        self.visit_expr(&i.right);
        self.visit_expr(&i.left);
        if let syn::Expr::Path(p) = unwrap_parens(&i.left) {
            if let Some(id) = p.path.get_ident() {
                let class = classify_expr_binding(&i.right, &self.env);
                self.env.update_assignment(&id.to_string(), class);
                return;
            }
        }
        let mut lhs_idents = Vec::new();
        collect_assign_lhs_idents(&i.left, &mut lhs_idents);
        for id in lhs_idents {
            self.env
                .update_assignment(&id, BindingClass::Iter(IterFiniteness::Unknown));
        }
    }

    fn visit_expr_let(&mut self, i: &'ast syn::ExprLet) {
        self.visit_expr(&i.expr);
        self.env.shadow_pat(&i.pat);
    }

    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        self.env.push_scope();
        self.visit_expr(&i.cond);
        self.visit_block(&i.then_branch);
        self.env.pop_scope();
        if let Some((_, else_expr)) = &i.else_branch {
            self.visit_expr(else_expr);
        }
    }

    fn visit_arm(&mut self, i: &'ast syn::Arm) {
        self.env.push_scope();
        self.env.shadow_pat(&i.pat);
        if let Some((_, guard)) = &i.guard {
            self.visit_expr(guard);
        }
        self.visit_expr(&i.body);
        self.env.pop_scope();
    }

    fn visit_expr_closure(&mut self, i: &'ast syn::ExprClosure) {
        self.env.push_scope();
        for pat in &i.inputs {
            if let Some(ident) = extract_pat_ident(pat) {
                let class = if let syn::Pat::Type(pt) = pat {
                    classify_type_binding(&pt.ty)
                } else {
                    BindingClass::Iter(IterFiniteness::Unknown)
                };
                self.env.shadow_pat(pat);
                self.env.bind(ident, class);
            } else {
                self.env.shadow_pat(pat);
            }
        }
        self.visit_expr(&i.body);
        self.env.pop_scope();
    }

    fn visit_expr_for_loop(&mut self, i: &'ast syn::ExprForLoop) {
        if self.filter.is_dev_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        let span = i.for_token.span;
        let (classification, detail) = classify_for_loop(&i.expr);
        self.record_loop(span, LoopKind::For, classification, detail);

        self.visit_expr(&i.expr);
        self.env.push_scope();
        self.env.shadow_pat(&i.pat);
        self.visit_block(&i.body);
        self.env.pop_scope();
    }

    fn visit_expr_while(&mut self, i: &'ast syn::ExprWhile) {
        if self.filter.is_dev_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        let span = i.while_token.span;
        let loop_label = i.label.as_ref().map(|l| l.name.ident.to_string());
        let (classification, detail) =
            classify_while_loop(&i.cond, &i.body, loop_label.as_deref(), &self.env);
        self.record_loop(span, LoopKind::While, classification, detail);

        self.env.push_scope();
        self.visit_expr(&i.cond);
        self.visit_block(&i.body);
        self.env.pop_scope();
    }

    fn visit_expr_loop(&mut self, i: &'ast syn::ExprLoop) {
        if self.filter.is_dev_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        let span = i.loop_token.span;
        let is_daemon = has_daemon_attr(&i.attrs)
            || self
                .current_fn
                .as_ref()
                .map(|c| c.is_daemon)
                .unwrap_or(false);

        let (classification, detail) = if is_daemon {
            (
                LoopClassification::DaemonExempt,
                "loop annotated with #[heur::daemon]".to_string(),
            )
        } else {
            classify_bare_loop(&i.body)
        };

        self.record_loop(span, LoopKind::Loop, classification, detail);

        syn::visit::visit_expr_loop(self, i);
    }
}

fn has_daemon_attr(attrs: &[syn::Attribute]) -> bool {
    for attr in attrs {
        let path = attr.path();
        if path.is_ident("daemon") {
            return true;
        }
        let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        if segments.join("::") == "heur::daemon" {
            return true;
        }
        if path.is_ident("allow") {
            if let syn::Meta::List(list) = &attr.meta {
                let s = list.tokens.to_string();
                if s.contains("daemon") || s.contains("unbounded_loop") {
                    return true;
                }
            }
        }
    }
    false
}
