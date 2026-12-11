//! Per-file AST analyzer state and lexical value-namespace tracking for GMSF.

use super::classify::{classify_type, parse_lazy_static_tokens, parse_thread_local_tokens};
use super::modules::{collect_use_tree, UseVisibility};
use super::{GlobalStateKind, GlobalStateScope, GlobalStateVisibility, ModuleImports};
use crate::metrics::assurance::pat_idents::collect_pat_idents;
use crate::metrics::assurance::AssuranceConfig;
use crate::report::finding::Severity;
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(super) struct StaticDecl {
    pub(super) crate_name: String,
    pub(super) qualified_id: String,
    pub(super) name: String,
    pub(super) module: String,
    pub(super) calling_fn: Option<String>,
    pub(super) path: String,
    pub(super) line: usize,
    pub(super) visibility: GlobalStateVisibility,
    pub(super) kind: GlobalStateKind,
    pub(super) scope: GlobalStateScope,
    pub(super) severity: Severity,
}

pub(super) struct RawReference {
    pub(super) calling_fn: String,
    pub(super) calling_mod: String,
    #[allow(dead_code)]
    pub(super) crate_name: String,
    pub(super) path_segments: Vec<String>,
    pub(super) file_path: String,
    pub(super) line: usize,
    pub(super) pre_resolved: Option<String>,
    pub(super) import_alias: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ValueBinding {
    Local,
    Item,
    Static(String),
    Import(Vec<String>),
}

#[derive(Debug, Default)]
pub(super) struct LexicalScope {
    pub(super) bindings: HashMap<String, ValueBinding>,
    pub(super) fn_boundary: bool,
}

pub(super) enum LexicalLookup {
    NotAReference,
    Static(String),
    Path(Vec<String>),
    Module,
}

/// Collects statics, imports and expression references for one file.
///
/// This resolver is deliberately separate from the local-module scoping in
/// `metrics::semantic::structural` (`AstReferenceExtractor::is_local`). That
/// scoper keeps one file-wide set of module *names* to label a path local or
/// external; it has no module paths, no import graph and no lexical scopes.
/// Fan-in needs value-namespace resolution: the innermost binding wins
/// (locals and parameters, then items and `use`s of each enclosing block,
/// then the module's items, then its imports and glob imports), so a local
/// `fn`, `const` or unit/tuple `struct` named like a static is not a
/// reference to it. Glob `use`s inside a block are not modelled.
pub(super) struct AstAnalyzer<'a> {
    pub(super) file_path: &'a str,
    pub(super) crate_name: String,
    pub(super) module_stack: Vec<String>,
    pub(super) fn_stack: Vec<String>,
    pub(super) scope_stack: Vec<LexicalScope>,
    pub(super) statics: Vec<StaticDecl>,
    pub(super) module_imports: HashMap<String, ModuleImports>,
    pub(super) module_value_items: HashMap<String, HashSet<String>>,
    pub(super) known_modules: HashSet<String>,
    pub(super) references: Vec<RawReference>,
    pub(super) config: &'a AssuranceConfig,
    pub(super) filter: Option<crate::cfg::ProductionFilter>,
    pub(super) masked: Vec<(usize, usize)>,
}

impl<'a> AstAnalyzer<'a> {
    pub(super) fn with_filter(
        file_path: &'a str,
        crate_name: String,
        root_mod: &str,
        config: &'a AssuranceConfig,
        filter: Option<crate::cfg::ProductionFilter>,
    ) -> Self {
        let mut known_modules = HashSet::new();
        known_modules.insert(root_mod.to_string());
        Self {
            file_path,
            crate_name,
            module_stack: vec![root_mod.to_string()],
            fn_stack: Vec::new(),
            scope_stack: Vec::new(),
            statics: Vec::new(),
            module_imports: HashMap::new(),
            module_value_items: HashMap::new(),
            known_modules,
            references: Vec::new(),
            config,
            filter,
            masked: Vec::new(),
        }
    }

    pub(super) fn is_dev_feature_only_attrs(&self, attrs: &[syn::Attribute]) -> bool {
        self.filter
            .as_ref()
            .is_some_and(|f| f.is_dev_feature_only_attrs(attrs))
    }

    pub(super) fn is_span_masked(&self, span: proc_macro2::Span) -> bool {
        if self.masked.is_empty() {
            return false;
        }
        let range = span.byte_range();
        crate::cfg::range_is_masked(&self.masked, range.start, range.end)
    }

    pub(super) fn current_module(&self) -> String {
        self.module_stack.join("::")
    }

    pub(super) fn current_function(&self) -> Option<String> {
        let name = self.fn_stack.last()?;
        Some(format!("{}::{}", self.current_module(), name))
    }

    fn lookup_value(&self, ident: &str) -> Option<&ValueBinding> {
        let mut crossed_fn = false;
        for scope in self.scope_stack.iter().rev() {
            if let Some(b) = scope.bindings.get(ident) {
                if !(crossed_fn && *b == ValueBinding::Local) {
                    return Some(b);
                }
            }
            if scope.fn_boundary {
                crossed_fn = true;
            }
        }
        None
    }

    fn lookup_import(&self, ident: &str) -> Option<&Vec<String>> {
        self.scope_stack
            .iter()
            .rev()
            .find_map(|scope| match scope.bindings.get(ident) {
                Some(ValueBinding::Import(target)) => Some(target),
                _ => None,
            })
    }

    fn lookup_path(&self, segs: &[String]) -> LexicalLookup {
        if segs.len() == 1 {
            return match self.lookup_value(&segs[0]) {
                Some(ValueBinding::Local) | Some(ValueBinding::Item) => {
                    LexicalLookup::NotAReference
                }
                Some(ValueBinding::Static(qid)) => LexicalLookup::Static(qid.clone()),
                Some(ValueBinding::Import(target)) => LexicalLookup::Path(target.clone()),
                None => LexicalLookup::Module,
            };
        }
        match self.lookup_import(&segs[0]) {
            Some(target) => {
                let mut rewritten = target.clone();
                rewritten.extend(segs[1..].iter().cloned());
                LexicalLookup::Path(rewritten)
            }
            None => LexicalLookup::Module,
        }
    }

    pub(super) fn push_scope(&mut self) {
        self.scope_stack.push(LexicalScope::default());
    }

    pub(super) fn push_fn_scope(&mut self) {
        self.scope_stack.push(LexicalScope {
            bindings: HashMap::new(),
            fn_boundary: true,
        });
    }

    pub(super) fn pop_scope(&mut self) {
        self.scope_stack.pop();
    }

    pub(super) fn bind(&mut self, ident: String, binding: ValueBinding) {
        if let Some(scope) = self.scope_stack.last_mut() {
            scope.bindings.insert(ident, binding);
        }
    }

    pub(super) fn bind_pat_locals(&mut self, pat: &syn::Pat) {
        let mut bindings = BTreeSet::new();
        collect_pat_idents(pat, &mut bindings);
        for b in bindings {
            self.bind(b, ValueBinding::Local);
        }
    }

    pub(super) fn visit_fn_item(
        &mut self,
        attrs: &[syn::Attribute],
        span: proc_macro2::Span,
        sig: &syn::Signature,
        walk: impl FnOnce(&mut Self),
    ) {
        if self.is_dev_feature_only_attrs(attrs) || self.is_span_masked(span) {
            return;
        }
        self.fn_stack.push(sig.ident.to_string());
        self.push_fn_scope();
        for input in &sig.inputs {
            if let syn::FnArg::Typed(pt) = input {
                self.bind_pat_locals(&pt.pat);
            }
        }
        walk(self);
        self.pop_scope();
        self.fn_stack.pop();
    }

    pub(super) fn static_qid(&self, name: &str) -> String {
        match self.current_function() {
            Some(cf) => format!("{}::{cf}::{name}", self.crate_name),
            None => format!("{}::{}::{name}", self.crate_name, self.current_module()),
        }
    }

    fn is_tracked_static(&self, i: &syn::ItemStatic) -> bool {
        matches!(i.mutability, syn::StaticMutability::Mut(_))
            || classify_type(&i.ty, self.config).is_some()
    }

    pub(super) fn macro_static_names(&self, mac: &syn::Macro) -> Vec<(String, bool)> {
        let mac_name = mac
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        let decls = match mac_name.as_str() {
            "lazy_static" => parse_lazy_static_tokens(&mac.tokens),
            "thread_local" => parse_thread_local_tokens(&mac.tokens),
            _ => return Vec::new(),
        };
        decls
            .into_iter()
            .map(|d| {
                let tracked = classify_type(&d.ty, self.config).is_some();
                (d.ident.to_string(), tracked)
            })
            .collect()
    }

    pub(super) fn item_value_bindings(&self, item: &syn::Item) -> Vec<(String, ValueBinding)> {
        match item {
            syn::Item::Fn(f) => vec![(f.sig.ident.to_string(), ValueBinding::Item)],
            syn::Item::Const(c) => vec![(c.ident.to_string(), ValueBinding::Item)],
            syn::Item::Static(st) => {
                let name = st.ident.to_string();
                let b = if self.is_tracked_static(st) {
                    ValueBinding::Static(self.static_qid(&name))
                } else {
                    ValueBinding::Item
                };
                vec![(name, b)]
            }
            syn::Item::Struct(st) if !matches!(st.fields, syn::Fields::Named(_)) => {
                vec![(st.ident.to_string(), ValueBinding::Item)]
            }
            syn::Item::ForeignMod(fm) => fm
                .items
                .iter()
                .filter_map(|fi| match fi {
                    syn::ForeignItem::Fn(f) => Some(f.sig.ident.to_string()),
                    syn::ForeignItem::Static(st) => Some(st.ident.to_string()),
                    _ => None,
                })
                .map(|n| (n, ValueBinding::Item))
                .collect(),
            syn::Item::Macro(m) => self.macro_bindings(&m.mac),
            syn::Item::Use(u) => {
                let mut aliases = HashMap::new();
                let mut globs = Vec::new();
                collect_use_tree(
                    &u.tree,
                    &mut Vec::new(),
                    UseVisibility::Private,
                    &mut aliases,
                    &mut globs,
                );
                aliases
                    .into_iter()
                    .map(|(name, entry)| {
                        let target = entry.target_path.split("::").map(String::from).collect();
                        (name, ValueBinding::Import(target))
                    })
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    pub(super) fn macro_bindings(&self, mac: &syn::Macro) -> Vec<(String, ValueBinding)> {
        self.macro_static_names(mac)
            .into_iter()
            .map(|(name, tracked)| {
                let b = if tracked {
                    ValueBinding::Static(self.static_qid(&name))
                } else {
                    ValueBinding::Item
                };
                (name, b)
            })
            .collect()
    }

    pub(super) fn register_module_items(&mut self, items: &[syn::Item]) {
        let module = self.current_module();
        let mut names = Vec::new();
        for item in items {
            if matches!(item, syn::Item::Use(_))
                || self.is_span_masked(syn::spanned::Spanned::span(item))
            {
                continue;
            }
            for (name, b) in self.item_value_bindings(item) {
                if b == ValueBinding::Item {
                    names.push(name);
                }
            }
        }
        self.module_value_items
            .entry(module)
            .or_default()
            .extend(names);
    }

    pub(super) fn push_reference(&mut self, calling_fn: String, segs: Vec<String>, line: usize) {
        let alias = (segs.len() == 1).then(|| segs[0].clone());
        let (path_segments, pre_resolved, import_alias) = match self.lookup_path(&segs) {
            LexicalLookup::NotAReference => return,
            LexicalLookup::Static(qid) => (segs, Some(qid), None),
            LexicalLookup::Path(rewritten) => (rewritten, None, alias),
            LexicalLookup::Module => (segs, None, None),
        };
        self.references.push(RawReference {
            calling_fn,
            calling_mod: self.current_module(),
            crate_name: self.crate_name.clone(),
            path_segments,
            file_path: self.file_path.to_string(),
            line,
            pre_resolved,
            import_alias,
        });
    }

    pub(super) fn record_macro_statics(&mut self, mac: &syn::Macro) {
        let is_fn_local = !self.fn_stack.is_empty();
        let scope = if is_fn_local {
            GlobalStateScope::FnLocal
        } else {
            GlobalStateScope::Module
        };
        let mac_name = mac
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        let cur_mod = self.current_module();
        let (decls, forced_kind) = match mac_name.as_str() {
            "lazy_static" => (parse_lazy_static_tokens(&mac.tokens), None),
            "thread_local" => (
                parse_thread_local_tokens(&mac.tokens),
                Some(GlobalStateKind::ThreadLocal),
            ),
            _ => return,
        };
        for d in decls {
            let Some(kind) = classify_type(&d.ty, self.config) else {
                continue;
            };
            let name = d.ident.to_string();
            let vis = if is_fn_local {
                GlobalStateVisibility::Private
            } else {
                GlobalStateVisibility::from_syn(&d.vis)
            };
            self.statics.push(StaticDecl {
                crate_name: self.crate_name.clone(),
                qualified_id: self.static_qid(&name),
                name,
                module: cur_mod.clone(),
                calling_fn: self.current_function(),
                path: self.file_path.to_string(),
                line: d.line,
                visibility: vis,
                kind: forced_kind.unwrap_or(kind),
                scope,
                severity: Severity::Info,
            });
        }
    }

    pub(super) fn scan_token_stream_for_refs(&mut self, tokens: &proc_macro2::TokenStream) {
        let tokens = tokens.clone().into_iter().collect::<Vec<_>>();
        let mut cursor = 0;
        while let Some(tt) = tokens.get(cursor) {
            cursor += 1;
            match tt {
                proc_macro2::TokenTree::Ident(id) => {
                    let mut segs = vec![id.to_string()];
                    while let [proc_macro2::TokenTree::Punct(a), proc_macro2::TokenTree::Punct(b), proc_macro2::TokenTree::Ident(next), ..] =
                        &tokens[cursor..]
                    {
                        if a.as_char() != ':' || b.as_char() != ':' {
                            break;
                        }
                        segs.push(next.to_string());
                        cursor += 3;
                    }
                    if let Some(cf) = self.current_function() {
                        self.push_reference(cf, segs, id.span().start().line);
                    }
                }
                proc_macro2::TokenTree::Group(g) => self.scan_token_stream_for_refs(&g.stream()),
                _ => {}
            }
        }
    }
}
