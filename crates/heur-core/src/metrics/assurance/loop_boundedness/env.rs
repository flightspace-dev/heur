use crate::metrics::assurance::pat_idents::collect_pat_idents;
use std::collections::HashMap;

use super::expr_bounds::unwrap_parens;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IterFiniteness {
    Finite,
    Infinite,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BindingClass {
    Iter(IterFiniteness),
    FiniteContainer,
}

#[derive(Default)]
pub(super) struct BindingEnv {
    scopes: Vec<HashMap<String, BindingClass>>,
}

impl BindingEnv {
    pub(super) fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    pub(super) fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    pub(super) fn bind(&mut self, name: String, class: BindingClass) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, class);
        }
    }

    pub(super) fn shadow_pat(&mut self, pat: &syn::Pat) {
        let mut idents = Vec::new();
        collect_pat_idents(pat, &mut idents);
        for id in idents {
            self.bind(id, BindingClass::Iter(IterFiniteness::Unknown));
        }
    }

    pub(super) fn update_assignment(&mut self, name: &str, class: BindingClass) {
        let current_depth = self.scopes.len();
        for (idx, scope) in self.scopes.iter_mut().enumerate().rev() {
            let Some(slot) = scope.get_mut(name) else {
                continue;
            };
            if idx + 1 == current_depth {
                *slot = class;
            } else {
                // Assignment inside a nested branch/block cannot safely
                // upgrade an outer binding to Finite, but can downgrade it.
                *slot = merge_nested_assignment(*slot, class);
            }
            return;
        }
    }

    pub(super) fn get_class(&self, name: &str) -> BindingClass {
        for scope in self.scopes.iter().rev() {
            if let Some(&c) = scope.get(name) {
                return c;
            }
        }
        BindingClass::Iter(IterFiniteness::Unknown)
    }

    pub(super) fn get(&self, name: &str) -> IterFiniteness {
        match self.get_class(name) {
            BindingClass::Iter(f) => f,
            BindingClass::FiniteContainer => IterFiniteness::Unknown,
        }
    }
}

fn merge_nested_assignment(existing: BindingClass, assigned: BindingClass) -> BindingClass {
    match (existing, assigned) {
        (BindingClass::FiniteContainer, BindingClass::FiniteContainer) => {
            BindingClass::FiniteContainer
        }
        (
            BindingClass::Iter(IterFiniteness::Finite),
            BindingClass::Iter(IterFiniteness::Finite),
        ) => BindingClass::Iter(IterFiniteness::Finite),
        (BindingClass::Iter(IterFiniteness::Infinite), _)
        | (_, BindingClass::Iter(IterFiniteness::Infinite)) => {
            BindingClass::Iter(IterFiniteness::Infinite)
        }
        _ => BindingClass::Iter(IterFiniteness::Unknown),
    }
}

#[derive(Default, Clone)]
pub(super) struct ShadowStack {
    scopes: Vec<Vec<String>>,
}

impl ShadowStack {
    pub(super) fn from_initial_idents(idents: &[String]) -> Self {
        if idents.is_empty() {
            Self::default()
        } else {
            Self {
                scopes: vec![idents.to_vec()],
            }
        }
    }

    pub(super) fn push_scope(&mut self) {
        self.scopes.push(Vec::new());
    }

    pub(super) fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    pub(super) fn shadow_pat(&mut self, pat: &syn::Pat) {
        if let Some(scope) = self.scopes.last_mut() {
            collect_pat_idents(pat, scope);
        }
    }

    pub(super) fn shadow_pat_except(&mut self, pat: &syn::Pat, skip_ident: Option<&str>) {
        let mut ids = Vec::new();
        collect_pat_idents(pat, &mut ids);
        let Some(scope) = self.scopes.last_mut() else {
            return;
        };
        for id in ids {
            if skip_ident != Some(id.as_str()) {
                scope.push(id);
            }
        }
    }

    pub(super) fn is_shadowed(&self, name: &str) -> bool {
        self.scopes
            .iter()
            .rev()
            .any(|scope| scope.iter().any(|id| id == name))
    }

    pub(super) fn is_key_shadowed(&self, key: &str) -> bool {
        self.is_shadowed(root_ident_of_key(key))
    }
}

pub(super) struct WhileCondScope<'a> {
    pub(super) conjuncts: &'a [&'a syn::Expr],
    pub(super) skip_conjunct: Option<usize>,
    pub(super) initial_shadows: &'a [String],
}

pub(super) fn collect_cond_let_idents_from_conjuncts(conjuncts: &[&syn::Expr]) -> Vec<String> {
    let mut out = Vec::new();
    for c in conjuncts {
        if let syn::Expr::Let(expr_let) = unwrap_parens(c) {
            collect_pat_idents(&expr_let.pat, &mut out);
        }
    }
    out
}

pub(super) fn conjuncts_bind_ident(conjuncts: &[&syn::Expr], name: &str) -> bool {
    conjuncts.iter().any(|c| {
        matches!(unwrap_parens(c), syn::Expr::Let(expr_let) if pat_binds_ident(&expr_let.pat, name))
    })
}

pub(super) fn pat_binds_ident(pat: &syn::Pat, name: &str) -> bool {
    let mut idents = Vec::new();
    collect_pat_idents(pat, &mut idents);
    idents.iter().any(|id| id == name)
}

pub(super) fn extract_pat_ident(pat: &syn::Pat) -> Option<String> {
    match pat {
        syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
        syn::Pat::Type(pt) => extract_pat_ident(&pt.pat),
        syn::Pat::Reference(pr) => extract_pat_ident(&pr.pat),
        syn::Pat::Paren(pp) => extract_pat_ident(&pp.pat),
        _ => None,
    }
}

pub(super) fn root_ident_of_key(key: &str) -> &str {
    key.split('.').next().unwrap_or(key)
}

pub(super) fn key_matches_or_encloses(candidate: &str, target: &str) -> bool {
    candidate == target
        || target
            .strip_prefix(candidate)
            .is_some_and(|rest| rest.starts_with('.'))
}

pub(super) fn keys_overlap(a: &str, b: &str) -> bool {
    key_matches_or_encloses(a, b) || key_matches_or_encloses(b, a)
}

pub(super) fn receiver_key(expr: &syn::Expr) -> Option<String> {
    match unwrap_parens(expr) {
        syn::Expr::Path(p) => {
            let segs: Vec<String> = p
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            (!segs.is_empty()).then(|| segs.join("::"))
        }
        syn::Expr::Field(f) => {
            let base = receiver_key(&f.base)?;
            let member = match &f.member {
                syn::Member::Named(id) => id.to_string(),
                syn::Member::Unnamed(idx) => idx.index.to_string(),
            };
            Some(format!("{base}.{member}"))
        }
        syn::Expr::Reference(r) => receiver_key(&r.expr),
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => receiver_key(&u.expr),
        _ => None,
    }
}

pub(super) fn assign_lhs_mentions_key(lhs: &syn::Expr, target_key: &str) -> bool {
    let e = unwrap_parens(lhs);
    if let Some(k) = receiver_key(e) {
        return keys_overlap(&k, target_key);
    }
    match e {
        syn::Expr::Tuple(t) => t
            .elems
            .iter()
            .any(|el| assign_lhs_mentions_key(el, target_key)),
        syn::Expr::Array(a) => a
            .elems
            .iter()
            .any(|el| assign_lhs_mentions_key(el, target_key)),
        syn::Expr::Struct(s) => {
            s.fields
                .iter()
                .any(|f| assign_lhs_mentions_key(&f.expr, target_key))
                || s.rest
                    .as_deref()
                    .is_some_and(|r| assign_lhs_mentions_key(r, target_key))
        }
        syn::Expr::Call(c) => c
            .args
            .iter()
            .any(|arg| assign_lhs_mentions_key(arg, target_key)),
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => {
            assign_lhs_mentions_key(&u.expr, target_key)
        }
        syn::Expr::Field(f) => assign_lhs_mentions_key(&f.base, target_key),
        _ => false,
    }
}

pub(super) fn collect_assign_lhs_idents(lhs: &syn::Expr, out: &mut Vec<String>) {
    let e = unwrap_parens(lhs);
    if let Some(k) = receiver_key(e) {
        let root = root_ident_of_key(&k).to_string();
        if !out.contains(&root) {
            out.push(root);
        }
        return;
    }
    match e {
        syn::Expr::Tuple(t) => {
            for el in &t.elems {
                collect_assign_lhs_idents(el, out);
            }
        }
        syn::Expr::Array(a) => {
            for el in &a.elems {
                collect_assign_lhs_idents(el, out);
            }
        }
        syn::Expr::Struct(s) => {
            for f in &s.fields {
                collect_assign_lhs_idents(&f.expr, out);
            }
            if let Some(rest) = &s.rest {
                collect_assign_lhs_idents(rest, out);
            }
        }
        syn::Expr::Call(c) => {
            for arg in &c.args {
                collect_assign_lhs_idents(arg, out);
            }
        }
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => {
            collect_assign_lhs_idents(&u.expr, out);
        }
        syn::Expr::Field(f) => collect_assign_lhs_idents(&f.base, out),
        _ => {}
    }
}

pub(super) fn cond_binds_ident(cond: &syn::Expr, ident: &str) -> bool {
    match unwrap_parens(cond) {
        syn::Expr::Let(l) => pat_binds_ident(&l.pat, ident),
        syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::And(_)) => {
            cond_binds_ident(&bin.left, ident) || cond_binds_ident(&bin.right, ident)
        }
        _ => false,
    }
}
