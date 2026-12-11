//! `syn::visit::Visit` implementation for `AstAnalyzer`.

use super::analyzer::{AstAnalyzer, StaticDecl};
use super::classify::classify_type;
use super::modules::{collect_use_tree, UseVisibility};
use super::{GlobalStateKind, GlobalStateScope, GlobalStateVisibility};
use crate::report::finding::Severity;
use syn::spanned::Spanned;
use syn::visit::Visit;

impl<'a, 'ast> Visit<'ast> for AstAnalyzer<'a> {
    fn visit_file(&mut self, i: &'ast syn::File) {
        if let Some(ref filter) = self.filter {
            if filter.is_dev_feature_only_attrs(&i.attrs) {
                return;
            }
            self.masked = filter.dev_feature_masked_ranges_for_file(i);
        }
        self.register_module_items(&i.items);
        syn::visit::visit_file(self, i);
    }

    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        self.module_stack.push(i.ident.to_string());
        self.known_modules.insert(self.current_module());
        let saved_scopes = std::mem::take(&mut self.scope_stack);
        let saved_fns = std::mem::take(&mut self.fn_stack);
        if let Some((_, ref items)) = i.content {
            self.register_module_items(items);
            for item in items {
                self.visit_item(item);
            }
        }
        self.scope_stack = saved_scopes;
        self.fn_stack = saved_fns;
        self.module_stack.pop();
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        syn::visit::visit_item_impl(self, i);
    }

    fn visit_item_static(&mut self, i: &'ast syn::ItemStatic) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        let is_fn_local = !self.fn_stack.is_empty();
        let scope = if is_fn_local {
            GlobalStateScope::FnLocal
        } else {
            GlobalStateScope::Module
        };
        let name = i.ident.to_string();
        let cur_mod = self.current_module();
        let qid = self.static_qid(&name);
        let line = i.ident.span().start().line;
        let vis = if is_fn_local {
            GlobalStateVisibility::Private
        } else {
            GlobalStateVisibility::from_syn(&i.vis)
        };

        let (kind, severity) = if matches!(i.mutability, syn::StaticMutability::Mut(_)) {
            (GlobalStateKind::StaticMut, Severity::Deny)
        } else if let Some(kind) = classify_type(&i.ty, self.config) {
            (kind, Severity::Info)
        } else {
            return;
        };

        self.statics.push(StaticDecl {
            crate_name: self.crate_name.clone(),
            qualified_id: qid,
            name,
            module: cur_mod,
            calling_fn: self.current_function(),
            path: self.file_path.to_string(),
            line,
            visibility: vis,
            kind,
            scope,
            severity,
        });
    }

    fn visit_item_macro(&mut self, i: &'ast syn::ItemMacro) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        self.record_macro_statics(&i.mac);
    }

    fn visit_stmt_macro(&mut self, i: &'ast syn::StmtMacro) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        if self.macro_static_names(&i.mac).is_empty() {
            syn::visit::visit_stmt_macro(self, i);
        } else {
            self.record_macro_statics(&i.mac);
        }
    }

    fn visit_item_use(&mut self, i: &'ast syn::ItemUse) {
        if self.is_dev_feature_only_attrs(&i.attrs)
            || self.is_span_masked(i.span())
            || !self.scope_stack.is_empty()
        {
            return;
        }
        let cur_mod = self.current_module();
        let entry = self.module_imports.entry(cur_mod).or_default();
        let mut prefix = Vec::new();
        collect_use_tree(
            &i.tree,
            &mut prefix,
            UseVisibility::from_syn(&i.vis),
            &mut entry.aliases,
            &mut entry.globs,
        );
    }

    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        self.visit_fn_item(&i.attrs, i.span(), &i.sig, |v| {
            syn::visit::visit_item_fn(v, i)
        });
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        self.visit_fn_item(&i.attrs, i.span(), &i.sig, |v| {
            syn::visit::visit_impl_item_fn(v, i)
        });
    }

    fn visit_trait_item_fn(&mut self, i: &'ast syn::TraitItemFn) {
        self.visit_fn_item(&i.attrs, i.span(), &i.sig, |v| {
            syn::visit::visit_trait_item_fn(v, i)
        });
    }

    fn visit_stmt(&mut self, i: &'ast syn::Stmt) {
        let masked = match i {
            syn::Stmt::Local(l) => {
                self.is_dev_feature_only_attrs(&l.attrs) || self.is_span_masked(l.span())
            }
            syn::Stmt::Macro(m) => {
                self.is_dev_feature_only_attrs(&m.attrs) || self.is_span_masked(m.span())
            }
            syn::Stmt::Expr(e, _) => self.is_span_masked(e.span()),
            syn::Stmt::Item(item) => self.is_span_masked(item.span()),
        };
        if masked {
            return;
        }
        syn::visit::visit_stmt(self, i);
    }

    fn visit_block(&mut self, i: &'ast syn::Block) {
        self.push_scope();
        for stmt in &i.stmts {
            let bindings = match stmt {
                syn::Stmt::Item(item) if !self.is_span_masked(item.span()) => {
                    self.item_value_bindings(item)
                }
                syn::Stmt::Macro(m)
                    if !self.is_dev_feature_only_attrs(&m.attrs)
                        && !self.is_span_masked(m.span()) =>
                {
                    self.macro_bindings(&m.mac)
                }
                _ => Vec::new(),
            };
            for (name, b) in bindings {
                self.bind(name, b);
            }
        }
        syn::visit::visit_block(self, i);
        self.pop_scope();
    }

    fn visit_local(&mut self, i: &'ast syn::Local) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        if let Some(ref init) = i.init {
            self.visit_expr(&init.expr);
            if let Some((_, ref diverge)) = init.diverge {
                self.visit_expr(diverge);
            }
        }
        self.bind_pat_locals(&i.pat);
    }

    fn visit_expr_closure(&mut self, i: &'ast syn::ExprClosure) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        self.push_scope();
        for input in &i.inputs {
            self.bind_pat_locals(input);
        }
        syn::visit::visit_expr_closure(self, i);
        self.pop_scope();
    }

    fn visit_arm(&mut self, i: &'ast syn::Arm) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        self.push_scope();
        self.bind_pat_locals(&i.pat);
        if let Some((_, ref guard)) = i.guard {
            self.visit_expr(guard);
        }
        self.visit_expr(&i.body);
        self.pop_scope();
    }

    fn visit_expr_for_loop(&mut self, i: &'ast syn::ExprForLoop) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        self.visit_expr(&i.expr);
        self.push_scope();
        self.bind_pat_locals(&i.pat);
        self.visit_block(&i.body);
        self.pop_scope();
    }

    fn visit_expr_if(&mut self, i: &'ast syn::ExprIf) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        if let syn::Expr::Let(ref l) = *i.cond {
            self.visit_expr(&l.expr);
            self.push_scope();
            self.bind_pat_locals(&l.pat);
            self.visit_block(&i.then_branch);
            self.pop_scope();
            if let Some((_, ref else_branch)) = i.else_branch {
                self.visit_expr(else_branch);
            }
        } else {
            syn::visit::visit_expr_if(self, i);
        }
    }

    fn visit_expr_while(&mut self, i: &'ast syn::ExprWhile) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        if let syn::Expr::Let(ref l) = *i.cond {
            self.visit_expr(&l.expr);
            self.push_scope();
            self.bind_pat_locals(&l.pat);
            self.visit_block(&i.body);
            self.pop_scope();
        } else {
            syn::visit::visit_expr_while(self, i);
        }
    }

    fn visit_expr_path(&mut self, i: &'ast syn::ExprPath) {
        if self.is_dev_feature_only_attrs(&i.attrs) || self.is_span_masked(i.span()) {
            return;
        }
        if let Some(cf) = self.current_function() {
            let segs: Vec<String> = i
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if !segs.is_empty() {
                let line = i
                    .path
                    .segments
                    .first()
                    .map(|s| s.ident.span().start().line)
                    .unwrap_or(0);
                self.push_reference(cf, segs, line);
            }
        }
        syn::visit::visit_expr_path(self, i);
    }

    fn visit_macro(&mut self, i: &'ast syn::Macro) {
        if self.is_span_masked(i.span()) {
            return;
        }
        if self.current_function().is_some() {
            self.scan_token_stream_for_refs(&i.tokens);
        }
        syn::visit::visit_macro(self, i);
    }
}
