//! `syn::visit::Visit` implementation and statement-discard checks for `ErrorSwallowingVisitor`.

use super::analysis::ErrorSwallowingVisitor;
use super::inference::LocalTypeInfo;
use super::patterns::{
    check_match_handled, expr_span, is_guard_call, is_ok_wildcard_pattern, is_poison_recovery,
    is_wildcard_pat, path_ends_with, poison_if, poison_match,
};
use super::type_index::{extract_pat_ident, extract_type_name};
use super::{is_panic_method, ErrorHandlingKind};
use proc_macro2::Span;
use syn::spanned::Spanned;
use syn::visit::Visit;

impl<'a> ErrorSwallowingVisitor<'a> {
    fn check_stmt_ok_discard(&mut self, expr: &syn::Expr, semi: &syn::token::Semi) {
        if !self.expr_ends_in_result_ok(expr) {
            return;
        }
        let span = expr_span(expr);
        let kind =
            if self.has_configured_marker_reason(expr.span().start().line, semi.span.end(), &[]) {
                ErrorHandlingKind::Acknowledged
            } else {
                ErrorHandlingKind::Swallowed
            };
        self.record_site(span, kind, ".ok() statement discard".to_string());
    }

    fn record_local_binding_type(&mut self, local: &syn::Local) {
        if is_wildcard_pat(&local.pat) {
            return;
        }
        if let syn::Pat::Type(pat_type) = &local.pat {
            if let Some(ident) = extract_pat_ident(&pat_type.pat) {
                let (is_non_result, type_name) = self.classify_syn_type(&pat_type.ty);
                self.set_local_type(
                    ident,
                    Some(LocalTypeInfo {
                        type_name,
                        is_non_result,
                    }),
                );
            }
            return;
        }
        if let Some(ident) = extract_pat_ident(&local.pat) {
            let inferred = local
                .init
                .as_ref()
                .and_then(|init| self.infer_expr_type(&init.expr));
            self.set_local_type(ident, inferred);
        }
    }
}

impl<'ast, 'a> Visit<'ast> for ErrorSwallowingVisitor<'a> {
    fn visit_file(&mut self, i: &'ast syn::File) {
        if self.filter.is_dev_only_attrs(&i.attrs) {
            return;
        }
        syn::visit::visit_file(self, i);
    }

    fn visit_block(&mut self, i: &'ast syn::Block) {
        let saved = self.fn_stack.last().map(|c| c.local_types.clone());
        syn::visit::visit_block(self, i);
        if let (Some(ctx), Some(saved_types)) = (self.fn_stack.last_mut(), saved) {
            ctx.local_types = saved_types;
        }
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
        if let Some(ty) = extract_type_name(&i.self_ty, self.current_self_type()) {
            self.impl_self_stack.push(ty);
            syn::visit::visit_item_impl(self, i);
            self.impl_self_stack.pop();
        } else {
            syn::visit::visit_item_impl(self, i);
        }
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

    fn visit_stmt(&mut self, s: &'ast syn::Stmt) {
        if self.is_span_masked(s.span()) {
            return;
        }
        let saved_reason = self.statement_reason;
        self.statement_reason = match s {
            syn::Stmt::Local(local) => self.has_justification(local),
            syn::Stmt::Expr(expr, semi) => self.has_reason(
                expr.span().start().line,
                semi.as_ref().map_or(expr.span().end(), |s| s.span.end()),
                &[],
            ),
            _ => false,
        };
        if let syn::Stmt::Expr(expr, Some(semi)) = s {
            self.check_stmt_ok_discard(expr, semi);
        }
        syn::visit::visit_stmt(self, s);
        self.statement_reason = saved_reason;
        if let syn::Stmt::Local(local) = s {
            self.record_local_binding_type(local);
        }
    }

    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        if poison_if(i) {
            self.record_poison(i.if_token.span);
        }
        if i.else_branch.is_none() {
            if let syn::Expr::Let(expr_let) = &*i.cond {
                if is_ok_wildcard_pattern(&expr_let.pat) {
                    self.record_site(
                        i.if_token.span,
                        ErrorHandlingKind::Swallowed,
                        "if let Ok(_) without else".to_string(),
                    );
                }
            }
        }
        syn::visit::visit_expr_if(self, i);
    }

    fn visit_expr_method_call(&mut self, i: &'ast syn::ExprMethodCall) {
        let method_name = i.method.to_string();
        if method_name == "unwrap_or_else"
            && is_guard_call(&i.receiver)
            && i.args.len() == 1
            && i.args.first().is_some_and(is_poison_recovery)
        {
            self.record_poison(i.method.span());
            syn::visit::visit_expr_method_call(self, i);
            return;
        }
        match method_name.as_str() {
            "unwrap_or_default" | "unwrap_or" => {
                self.record_site(
                    i.method.span(),
                    ErrorHandlingKind::BlindDefault,
                    format!(".{method_name}()"),
                );
            }
            name if is_panic_method(name) => {
                self.record_site(
                    i.method.span(),
                    ErrorHandlingKind::Panic,
                    format!(".{method_name}()"),
                );
            }
            "map_err" | "and_then" | "unwrap_or_else" => {
                self.record_site(
                    i.method.span(),
                    ErrorHandlingKind::Handled,
                    format!(".{method_name}()"),
                );
            }
            _ => {}
        }
        syn::visit::visit_expr_method_call(self, i);
    }

    fn visit_expr_match(&mut self, i: &'ast syn::ExprMatch) {
        if poison_match(i) {
            self.record_poison(i.match_token.span);
        } else if let Some(detail) = check_match_handled(i) {
            self.record_site(i.match_token.span, ErrorHandlingKind::Handled, detail);
        }
        syn::visit::visit_expr_match(self, i);
    }

    fn visit_expr_try(&mut self, i: &'ast syn::ExprTry) {
        self.record_site(
            i.question_token.span,
            ErrorHandlingKind::Handled,
            "?".to_string(),
        );
        syn::visit::visit_expr_try(self, i);
    }

    fn visit_macro(&mut self, i: &'ast syn::Macro) {
        if path_ends_with(&i.path, "panic") {
            let span = i
                .path
                .segments
                .last()
                .map(|s| s.ident.span())
                .unwrap_or_else(Span::call_site);
            self.record_site(span, ErrorHandlingKind::Panic, "panic!()".to_string());
        }
        syn::visit::visit_macro(self, i);
    }
}
