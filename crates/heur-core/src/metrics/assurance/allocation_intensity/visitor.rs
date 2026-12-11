//! AST visitor and classifiers for Allocation Intensity on Hot Paths (AIHER).

use super::{AllocKind, AllocSiteFinding, FnAllocMetrics};
use crate::metrics::assurance::AssuranceConfig;
use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;

struct FnContext {
    name: String,
    line: usize,
    prev_loop_depth: usize,
    sites: Vec<AllocSiteFinding>,
}

pub(super) struct AllocIntensityVisitor<'a> {
    pub(super) path: String,
    pub(super) loop_depth: usize,
    pub(super) test_depth: usize,
    fn_stack: Vec<FnContext>,
    pub(super) fn_metrics: Vec<FnAllocMetrics>,
    pub(super) all_findings: Vec<AllocSiteFinding>,
    pub(super) config: &'a AssuranceConfig,
    pub(super) filter: crate::cfg::ProductionFilter,
    pub(super) masked: Vec<(usize, usize)>,
}

impl<'a> AllocIntensityVisitor<'a> {
    pub(super) fn new(
        path: String,
        config: &'a AssuranceConfig,
        filter: crate::cfg::ProductionFilter,
        masked: Vec<(usize, usize)>,
    ) -> Self {
        Self {
            path,
            loop_depth: 0,
            test_depth: 0,
            fn_stack: Vec::new(),
            fn_metrics: Vec::new(),
            all_findings: Vec::new(),
            config,
            filter,
            masked,
        }
    }

    fn is_in_test(&self) -> bool {
        self.test_depth > 0
    }

    fn is_span_masked(&self, span: Span) -> bool {
        let range = span.byte_range();
        crate::cfg::range_is_masked(&self.masked, range.start, range.end)
    }

    fn enter_fn(&mut self, name: String, line: usize) {
        let prev_loop_depth = self.loop_depth;
        self.loop_depth = 0;
        self.fn_stack.push(FnContext {
            name,
            line,
            prev_loop_depth,
            sites: Vec::new(),
        });
    }

    fn exit_fn(&mut self) {
        let Some(ctx) = self.fn_stack.pop() else {
            return;
        };
        self.loop_depth = ctx.prev_loop_depth;

        let total_allocs = ctx.sites.len();
        let mut depth_0_allocs = 0;
        let mut depth_1_allocs = 0;
        let mut depth_2_plus_allocs = 0;
        let mut max_loop_depth = 0;
        let mut aiher = 0.0;

        for site in &ctx.sites {
            match site.loop_depth {
                0 => depth_0_allocs += 1,
                1 => depth_1_allocs += 1,
                _ => depth_2_plus_allocs += 1,
            }
            if site.loop_depth > max_loop_depth {
                max_loop_depth = site.loop_depth;
            }
            aiher += site.weight;
        }

        self.fn_metrics.push(FnAllocMetrics {
            path: self.path.clone(),
            name: ctx.name,
            line: ctx.line,
            total_allocs,
            depth_0_allocs,
            depth_1_allocs,
            depth_2_plus_allocs,
            max_loop_depth,
            aiher,
        });
        self.all_findings.extend(ctx.sites);
    }

    fn record_site(&mut self, span: Span, kind: AllocKind, detail: String, base_cost: f64) {
        if self.is_in_test() || self.is_span_masked(span) {
            return;
        }
        let line = span.start().line;
        let fn_name = self
            .fn_stack
            .last()
            .map(|c| c.name.clone())
            .unwrap_or_else(|| "<anonymous>".to_string());
        let loop_depth = self.loop_depth;
        let weight = 4.0_f64.powi(loop_depth as i32) * base_cost;

        let finding = AllocSiteFinding {
            path: self.path.clone(),
            line,
            fn_name,
            kind,
            detail,
            loop_depth,
            base_cost,
            weight,
        };

        if let Some(ctx) = self.fn_stack.last_mut() {
            ctx.sites.push(finding);
        } else {
            self.all_findings.push(finding);
        }
    }

    fn with_fn_scope(
        &mut self,
        attrs: &[syn::Attribute],
        sig: Option<&syn::Signature>,
        walk: impl FnOnce(&mut Self),
    ) {
        let is_test = self.filter.is_dev_only_attrs(attrs);
        if is_test {
            self.test_depth += 1;
        }
        if !self.is_in_test() {
            if let Some(sig) = sig {
                let name = sig.ident.to_string();
                let line = sig.ident.span().start().line;
                self.enter_fn(name, line);
                walk(self);
                self.exit_fn();
            } else {
                walk(self);
            }
        } else {
            walk(self);
        }
        if is_test {
            self.test_depth -= 1;
        }
    }
}

impl<'ast, 'a> Visit<'ast> for AllocIntensityVisitor<'a> {
    fn visit_file(&mut self, i: &'ast syn::File) {
        if self.filter.is_dev_only_attrs(&i.attrs) {
            return;
        }
        syn::visit::visit_file(self, i);
    }

    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        let is_test = self.filter.is_dev_only_mod(i);
        if is_test {
            self.test_depth += 1;
        }
        syn::visit::visit_item_mod(self, i);
        if is_test {
            self.test_depth -= 1;
        }
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        let is_test = self.filter.is_dev_only_attrs(&i.attrs);
        if is_test {
            self.test_depth += 1;
        }
        syn::visit::visit_item_impl(self, i);
        if is_test {
            self.test_depth -= 1;
        }
    }

    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        self.with_fn_scope(&i.attrs, Some(&i.sig), |v| syn::visit::visit_item_fn(v, i));
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        self.with_fn_scope(&i.attrs, Some(&i.sig), |v| {
            syn::visit::visit_impl_item_fn(v, i)
        });
    }

    fn visit_trait_item_fn(&mut self, i: &'ast syn::TraitItemFn) {
        self.with_fn_scope(&i.attrs, i.default.as_ref().map(|_| &i.sig), |v| {
            syn::visit::visit_trait_item_fn(v, i)
        });
    }

    fn visit_stmt(&mut self, i: &'ast syn::Stmt) {
        if self.is_span_masked(i.span()) {
            return;
        }
        syn::visit::visit_stmt(self, i);
    }

    fn visit_expr_loop(&mut self, i: &'ast syn::ExprLoop) {
        self.loop_depth += 1;
        syn::visit::visit_expr_loop(self, i);
        self.loop_depth -= 1;
    }

    fn visit_expr_while(&mut self, i: &'ast syn::ExprWhile) {
        self.loop_depth += 1;
        syn::visit::visit_expr_while(self, i);
        self.loop_depth -= 1;
    }

    fn visit_expr_for_loop(&mut self, i: &'ast syn::ExprForLoop) {
        // Evaluate the iterator expression at the outer loop depth
        for attr in &i.attrs {
            self.visit_attribute(attr);
        }
        self.visit_pat(&i.pat);
        self.visit_expr(&i.expr);

        // Body runs inside the loop
        self.loop_depth += 1;
        self.visit_block(&i.body);
        self.loop_depth -= 1;
    }

    fn visit_macro(&mut self, i: &'ast syn::Macro) {
        if let Some((macro_name, base_cost)) = check_alloc_macro(&i.path) {
            self.record_site(
                i.path.span(),
                AllocKind::Macro,
                format!("{macro_name}!(...)"),
                base_cost,
            );
        }
        syn::visit::visit_macro(self, i);
    }

    fn visit_expr_call(&mut self, i: &'ast syn::ExprCall) {
        if let syn::Expr::Path(p) = &*i.func {
            if let Some((detail, base_cost)) =
                check_constructor_call(&p.path, &self.config.zero_cost_clones)
            {
                self.record_site(p.span(), AllocKind::Constructor, detail, base_cost);
            }
        }
        syn::visit::visit_expr_call(self, i);
    }

    fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
        let method_name = i.method.to_string();
        if let Some((detail, base_cost)) =
            check_alloc_method(&method_name, &self.config.zero_cost_clones)
        {
            self.record_site(
                i.method.span(),
                AllocKind::Method,
                detail.to_string(),
                base_cost,
            );
        }
        syn::visit::visit_expr_method_call(self, i);
    }
}

fn path_ends_with(p: &syn::Path, ident: &str) -> bool {
    p.segments.last().is_some_and(|seg| seg.ident == ident)
}

fn check_alloc_macro(path: &syn::Path) -> Option<(&'static str, f64)> {
    if path_ends_with(path, "format") {
        Some(("format", 1.5))
    } else if path_ends_with(path, "vec") {
        Some(("vec", 1.5))
    } else {
        None
    }
}

fn check_constructor_call(path: &syn::Path, custom_zero_cost: &[String]) -> Option<(String, f64)> {
    let segs = &path.segments;
    if segs.len() < 2 {
        return None;
    }
    let last = segs.last()?.ident.to_string();
    let penultimate = segs.iter().rev().nth(1)?.ident.to_string();

    if last == "clone"
        && (penultimate == "Arc"
            || penultimate == "Rc"
            || custom_zero_cost
                .iter()
                .any(|c| c == &penultimate || c == &format!("{penultimate}::clone")))
    {
        return Some((format!("{penultimate}::clone"), 0.0));
    }

    match (penultimate.as_str(), last.as_str()) {
        ("Vec" | "String" | "HashMap" | "BTreeMap" | "HashSet" | "BTreeSet", "new") => {
            Some((format!("{penultimate}::new"), 0.0))
        }
        ("Vec" | "String" | "HashMap" | "HashSet", "with_capacity") => {
            Some((format!("{penultimate}::with_capacity"), 1.0))
        }
        ("String", "from") => Some(("String::from".to_string(), 1.0)),
        ("Box" | "Arc" | "Rc", "new") => Some((format!("{penultimate}::new"), 1.0)),
        ("Arc" | "Rc", "clone") => Some((format!("{penultimate}::clone"), 0.0)),
        _ => None,
    }
}

fn check_alloc_method(name: &str, custom_zero_cost: &[String]) -> Option<(&'static str, f64)> {
    if name == "clone"
        && custom_zero_cost
            .iter()
            .any(|c| c == "clone" || c == ".clone()")
    {
        return Some((".clone()", 0.0));
    }
    match name {
        "to_string" => Some((".to_string()", 1.0)),
        "to_owned" => Some((".to_owned()", 1.0)),
        "to_vec" => Some((".to_vec()", 1.0)),
        "clone" => Some((".clone()", 1.0)),
        "Arc::clone" => Some(("Arc::clone", 0.0)),
        "Rc::clone" => Some(("Rc::clone", 0.0)),
        _ => None,
    }
}
