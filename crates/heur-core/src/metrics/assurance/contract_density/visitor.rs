//! AST visitor and contract classifiers for Invariant & Defensive Contract Density (IDCD).

use super::{ContractSiteFinding, ContractSiteKind, FnContractMetrics};
use crate::metrics::assurance::AssuranceConfig;
use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;

struct FnContext {
    name: String,
    line: usize,
    mutations: usize,
    guards: usize,
    assertions: usize,
    typed_invariants: usize,
    stmt_count: usize,
    sites: Vec<ContractSiteFinding>,
}

pub(super) struct ContractDensityVisitor<'a> {
    path: String,
    fn_stack: Vec<FnContext>,
    pub(super) fn_metrics: Vec<FnContractMetrics>,
    pub(super) all_findings: Vec<ContractSiteFinding>,
    test_depth: usize,
    config: &'a AssuranceConfig,
    filter: crate::cfg::ProductionFilter,
    masked: Vec<(usize, usize)>,
}

impl<'a> ContractDensityVisitor<'a> {
    pub(super) fn new(
        path: String,
        config: &'a AssuranceConfig,
        filter: crate::cfg::ProductionFilter,
        masked: Vec<(usize, usize)>,
    ) -> Self {
        Self {
            path,
            fn_stack: Vec::new(),
            fn_metrics: Vec::new(),
            all_findings: Vec::new(),
            test_depth: 0,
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

    fn enter_fn(
        &mut self,
        name: String,
        line: usize,
        inputs: &syn::punctuated::Punctuated<syn::FnArg, syn::token::Comma>,
    ) {
        self.fn_stack.push(FnContext {
            name,
            line,
            mutations: 0,
            guards: 0,
            assertions: 0,
            typed_invariants: 0,
            stmt_count: 0,
            sites: Vec::new(),
        });

        for arg in inputs {
            if let syn::FnArg::Typed(pat_type) = arg {
                let mut idents = Vec::new();
                extract_type_idents(&pat_type.ty, &mut idents);
                if let Some(matched) = idents
                    .into_iter()
                    .find(|id| is_typed_invariant(id, &self.config.typed_invariant_patterns))
                {
                    let span = pat_type.ty.span();
                    self.record_site(
                        span,
                        ContractSiteKind::TypedInvariant,
                        format!("typed invariant `{matched}`"),
                    );
                }
            }
        }
    }

    fn exit_fn(&mut self) {
        let Some(ctx) = self.fn_stack.pop() else {
            return;
        };
        let numerator =
            (ctx.guards as f64) + (ctx.assertions as f64) + 0.5 * (ctx.typed_invariants as f64);
        let denominator = 1.0
            + ((ctx.stmt_count as f64) * 0.1).min(10.0)
            + ((ctx.mutations as f64) * 0.05).min(5.0);
        let idcd = numerator / denominator;

        self.fn_metrics.push(FnContractMetrics {
            path: self.path.clone(),
            name: ctx.name,
            line: ctx.line,
            mutations: ctx.mutations,
            guards: ctx.guards,
            assertions: ctx.assertions,
            typed_invariants: ctx.typed_invariants,
            idcd,
        });
        self.all_findings.extend(ctx.sites);
    }

    fn record_site(&mut self, span: Span, kind: ContractSiteKind, detail: String) {
        if self.is_in_test() || self.is_span_masked(span) {
            return;
        }
        let line = span.start().line;
        let fn_name = self
            .fn_stack
            .last()
            .map(|c| c.name.clone())
            .unwrap_or_else(|| "<anonymous>".to_string());
        let finding = ContractSiteFinding {
            path: self.path.clone(),
            line,
            fn_name,
            kind,
            detail,
        };
        if let Some(ctx) = self.fn_stack.last_mut() {
            match kind {
                ContractSiteKind::StateMutation => ctx.mutations += 1,
                ContractSiteKind::ContractGuard => ctx.guards += 1,
                ContractSiteKind::AssertionSite => ctx.assertions += 1,
                ContractSiteKind::TypedInvariant => ctx.typed_invariants += 1,
            }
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
                self.enter_fn(name, line, &sig.inputs);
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

impl<'ast, 'a> Visit<'ast> for ContractDensityVisitor<'a> {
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
        if !self.is_in_test() {
            if let Some(ctx) = self.fn_stack.last_mut() {
                ctx.stmt_count += 1;
            }
        }
        syn::visit::visit_stmt(self, i);
    }

    fn visit_expr_assign(&mut self, i: &'ast syn::ExprAssign) {
        self.record_site(i.span(), ContractSiteKind::StateMutation, "=".to_string());
        syn::visit::visit_expr_assign(self, i);
    }

    fn visit_expr_binary(&mut self, i: &'ast syn::ExprBinary) {
        if let Some(op_sym) = is_compound_assign_op(&i.op) {
            self.record_site(
                i.span(),
                ContractSiteKind::StateMutation,
                op_sym.to_string(),
            );
        }
        syn::visit::visit_expr_binary(self, i);
    }

    fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
        let method_name = i.method.to_string();
        if is_mutating_method(&method_name) {
            self.record_site(
                i.method.span(),
                ContractSiteKind::StateMutation,
                format!(".{method_name}()"),
            );
        }
        syn::visit::visit_expr_method_call(self, i);
    }

    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        if let Some(detail) = check_contract_guard(i) {
            self.record_site(i.if_token.span, ContractSiteKind::ContractGuard, detail);
        }
        syn::visit::visit_expr_if(self, i);
    }

    fn visit_macro(&mut self, i: &'ast syn::Macro) {
        if let Some(assert_kind) = check_assertion_macro(&i.path, &self.config.assertion_macros) {
            self.record_site(
                i.path.span(),
                ContractSiteKind::AssertionSite,
                format!("{assert_kind}!(...)"),
            );
        }
        syn::visit::visit_macro(self, i);
    }
}

fn path_ends_with(p: &syn::Path, ident: &str) -> bool {
    p.segments.last().is_some_and(|seg| seg.ident == ident)
}

fn is_compound_assign_op(op: &syn::BinOp) -> Option<&'static str> {
    match op {
        syn::BinOp::AddAssign(_) => Some("+="),
        syn::BinOp::SubAssign(_) => Some("-="),
        syn::BinOp::MulAssign(_) => Some("*="),
        syn::BinOp::DivAssign(_) => Some("/="),
        syn::BinOp::RemAssign(_) => Some("%="),
        syn::BinOp::BitXorAssign(_) => Some("^="),
        syn::BinOp::BitAndAssign(_) => Some("&="),
        syn::BinOp::BitOrAssign(_) => Some("|="),
        syn::BinOp::ShlAssign(_) => Some("<<="),
        syn::BinOp::ShrAssign(_) => Some(">>="),
        _ => None,
    }
}

fn is_mutating_method(name: &str) -> bool {
    matches!(
        name,
        "push"
            | "push_str"
            | "insert"
            | "remove"
            | "pop"
            | "clear"
            | "retain"
            | "truncate"
            | "extend"
            | "append"
            | "swap"
            | "replace"
            | "drain"
            | "write"
            | "write_all"
            | "flush"
    ) || name.starts_with("set_")
        || name.starts_with("update_")
        || name == "update"
        || name.starts_with("modify_")
        || name == "modify"
        || name.starts_with("mutate_")
        || name == "mutate"
        || name.starts_with("add_")
        || name.starts_with("increment_")
        || name.starts_with("decrement_")
        || name.starts_with("reset_")
        || name.ends_with("_mut")
}

const BUILTIN_ASSERTION_MACROS: &[&str] = &[
    "assert",
    "debug_assert",
    "assert_eq",
    "debug_assert_eq",
    "assert_ne",
    "debug_assert_ne",
    "assert_matches",
    "debug_assert_matches",
    "ensure",
    "check",
    "claim",
    "require",
    "invariant",
    "precondition",
    "postcondition",
    "verify",
];

fn check_assertion_macro(path: &syn::Path, custom_macros: &[String]) -> Option<String> {
    for custom in custom_macros {
        if path_ends_with(path, custom) {
            return Some(custom.clone());
        }
    }
    for &builtin in BUILTIN_ASSERTION_MACROS {
        if path_ends_with(path, builtin) {
            return Some(builtin.to_string());
        }
    }
    None
}

fn check_contract_guard(expr_if: &syn::ExprIf) -> Option<String> {
    for stmt in &expr_if.then_branch.stmts {
        if let Some(detail) = check_early_termination_stmt(stmt) {
            return Some(format!("guard ({detail})"));
        }
    }
    None
}

fn check_early_termination_stmt(stmt: &syn::Stmt) -> Option<String> {
    match stmt {
        syn::Stmt::Expr(expr, _) => check_early_termination_expr(expr),
        syn::Stmt::Macro(sm) => check_early_termination_macro(&sm.mac),
        _ => None,
    }
}

fn check_early_termination_macro(mac: &syn::Macro) -> Option<String> {
    if path_ends_with(&mac.path, "panic") {
        Some("panic!(...)".to_string())
    } else if path_ends_with(&mac.path, "bail") {
        Some("bail!(...)".to_string())
    } else {
        None
    }
}

fn check_early_termination_expr(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Return(ret) => ret
            .expr
            .as_deref()
            .and_then(check_early_termination_return_val),
        syn::Expr::Macro(m) => check_early_termination_macro(&m.mac),
        syn::Expr::Block(b) => b.block.stmts.iter().find_map(check_early_termination_stmt),
        _ => None,
    }
}

fn check_early_termination_return_val(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Call(call) => {
            if let syn::Expr::Path(p) = &*call.func {
                if path_ends_with(&p.path, "Err") {
                    return Some("return Err(...)".to_string());
                }
            }
            None
        }
        syn::Expr::Path(p) => path_ends_with(&p.path, "None").then(|| "return None".to_string()),
        syn::Expr::Try(t) => check_early_termination_return_val(&t.expr),
        _ => None,
    }
}

fn extract_path_type_idents(path: &syn::Path, idents: &mut Vec<String>) {
    for seg in &path.segments {
        idents.push(seg.ident.to_string());
        let syn::PathArguments::AngleBracketed(ab) = &seg.arguments else {
            continue;
        };
        for arg in &ab.args {
            if let syn::GenericArgument::Type(inner) = arg {
                extract_type_idents(inner, idents);
            }
        }
    }
}

fn extract_type_idents(ty: &syn::Type, idents: &mut Vec<String>) {
    match ty {
        syn::Type::Path(tp) => extract_path_type_idents(&tp.path, idents),
        syn::Type::Reference(tr) => extract_type_idents(&tr.elem, idents),
        syn::Type::Slice(ts) => extract_type_idents(&ts.elem, idents),
        syn::Type::Array(ta) => extract_type_idents(&ta.elem, idents),
        syn::Type::Paren(tp) => extract_type_idents(&tp.elem, idents),
        syn::Type::Group(tg) => extract_type_idents(&tg.elem, idents),
        _ => {}
    }
}

fn is_typed_invariant(ident: &str, custom_patterns: &[String]) -> bool {
    if ident.starts_with("Validator") || ident == "Validation" {
        return false;
    }
    for pat in custom_patterns {
        if ident == pat || ident.starts_with(pat) || ident.ends_with(pat) || ident.contains(pat) {
            return true;
        }
    }
    matches!(
        ident,
        "NonNull" | "Wrapping" | "Saturating" | "Pin" | "SocketAddr" | "Ipv4Addr" | "Ipv6Addr"
    ) || ident.starts_with("NonZero")
        || ident.starts_with("NonEmpty")
        || ident.starts_with("Positive")
        || ident.starts_with("Bounded")
        || ident.starts_with("Validated")
        || ident.ends_with("Validated")
        || ident.starts_with("Sanitized")
        || ident.starts_with("Checked")
        || ident.starts_with("Safe")
        || ident.starts_with("Valid")
}
