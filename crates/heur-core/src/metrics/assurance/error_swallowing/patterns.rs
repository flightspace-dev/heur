//! AST pattern, comment-justification, and lock-poison recovery helpers for ESPEI.

use super::type_index::extract_pat_ident;
use proc_macro2::Span;
use syn::visit::Visit;

pub(super) fn line_comment(line: &str) -> Option<&str> {
    if line.starts_with("///") || line.starts_with("//!") {
        None
    } else {
        line.strip_prefix("//")
    }
}

pub(super) fn comment_matches_marker(comments: &[&str], markers: &[String]) -> bool {
    if markers.is_empty() || comments.is_empty() {
        return false;
    }
    for raw_marker in markers {
        let trimmed = raw_marker.trim();
        let normalized = trimmed.strip_prefix("//").unwrap_or(trimmed).trim();
        if normalized.is_empty() {
            continue;
        }
        if comments.iter().any(|c| c.contains(normalized)) {
            return true;
        }
    }
    false
}

pub(super) fn comment_has_reason(comments: &[&str]) -> bool {
    let words: Vec<String> = comments
        .iter()
        .flat_map(|line| line.split_whitespace())
        .map(|word| {
            word.trim_matches(|c: char| !c.is_alphabetic())
                .to_ascii_lowercase()
        })
        .filter(|word| !word.is_empty())
        .collect();
    words.len() >= 4
        && words.iter().any(|word| {
            matches!(
                word.as_str(),
                "because"
                    | "since"
                    | "if"
                    | "when"
                    | "may"
                    | "might"
                    | "can"
                    | "could"
                    | "after"
                    | "before"
                    | "due"
            )
        })
}

pub(super) fn is_wildcard_pat(pat: &syn::Pat) -> bool {
    match pat {
        syn::Pat::Wild(_) => true,
        syn::Pat::Type(pt) => is_wildcard_pat(&pt.pat),
        syn::Pat::Reference(pr) => is_wildcard_pat(&pr.pat),
        syn::Pat::Paren(pp) => is_wildcard_pat(&pp.pat),
        _ => false,
    }
}

pub(super) fn is_ok_wildcard_pattern(pat: &syn::Pat) -> bool {
    match pat {
        syn::Pat::TupleStruct(pts) => {
            path_ends_with(&pts.path, "Ok")
                && (pts.elems.is_empty()
                    || pts
                        .elems
                        .iter()
                        .all(|elem| matches!(elem, syn::Pat::Wild(_))))
        }
        syn::Pat::Type(pt) => is_ok_wildcard_pattern(&pt.pat),
        syn::Pat::Reference(pr) => is_ok_wildcard_pattern(&pr.pat),
        syn::Pat::Paren(pp) => is_ok_wildcard_pattern(&pp.pat),
        _ => false,
    }
}

pub(super) fn path_ends_with(p: &syn::Path, ident: &str) -> bool {
    p.segments.last().is_some_and(|seg| seg.ident == ident)
}

pub(super) fn expr_span(expr: &syn::Expr) -> Span {
    match expr {
        syn::Expr::MethodCall(mc) => mc.method.span(),
        syn::Expr::Call(c) => match &*c.func {
            syn::Expr::Path(p) => p
                .path
                .segments
                .last()
                .map(|s| s.ident.span())
                .unwrap_or_else(Span::call_site),
            _ => Span::call_site(),
        },
        syn::Expr::Await(aw) => expr_span(&aw.base),
        syn::Expr::Reference(r) => expr_span(&r.expr),
        syn::Expr::Paren(p) => expr_span(&p.expr),
        syn::Expr::Group(g) => expr_span(&g.expr),
        _ => Span::call_site(),
    }
}

#[derive(Default)]
struct MatchConstructMask(u8);

impl MatchConstructMask {
    const OK: u8 = 1 << 0;
    const ERR: u8 = 1 << 1;
    const SOME: u8 = 1 << 2;
    const NONE: u8 = 1 << 3;

    fn set(&mut self, bit: u8) {
        self.0 |= bit;
    }

    fn has_all(&self, bits: u8) -> bool {
        (self.0 & bits) == bits
    }
}

pub(super) fn check_match_handled(i: &syn::ExprMatch) -> Option<String> {
    let mut mask = MatchConstructMask::default();
    for arm in &i.arms {
        check_pat_for_constructs(&arm.pat, &mut mask);
    }
    if mask.has_all(MatchConstructMask::OK | MatchConstructMask::ERR) {
        Some("match Ok/Err".to_string())
    } else if mask.has_all(MatchConstructMask::SOME | MatchConstructMask::NONE) {
        Some("match Some/None".to_string())
    } else {
        None
    }
}

fn check_pat_for_constructs(pat: &syn::Pat, mask: &mut MatchConstructMask) {
    match pat {
        syn::Pat::TupleStruct(pts) => {
            if path_ends_with(&pts.path, "Ok") {
                mask.set(MatchConstructMask::OK);
            } else if path_ends_with(&pts.path, "Err") {
                mask.set(MatchConstructMask::ERR);
            } else if path_ends_with(&pts.path, "Some") {
                mask.set(MatchConstructMask::SOME);
            }
        }
        syn::Pat::Path(pp) => {
            if path_ends_with(&pp.path, "None") {
                mask.set(MatchConstructMask::NONE);
            } else if path_ends_with(&pp.path, "Ok") {
                mask.set(MatchConstructMask::OK);
            } else if path_ends_with(&pp.path, "Err") {
                mask.set(MatchConstructMask::ERR);
            }
        }
        syn::Pat::Ident(pi) => {
            if pi.ident == "None" {
                mask.set(MatchConstructMask::NONE);
            }
        }
        syn::Pat::Or(po) => {
            for case in &po.cases {
                check_pat_for_constructs(case, mask);
            }
        }
        syn::Pat::Reference(pr) => check_pat_for_constructs(&pr.pat, mask),
        syn::Pat::Type(pt) => check_pat_for_constructs(&pt.pat, mask),
        syn::Pat::Paren(pp) => check_pat_for_constructs(&pp.pat, mask),
        _ => {}
    }
}

pub(super) fn unwrapped_expr(expr: &syn::Expr) -> &syn::Expr {
    match expr {
        syn::Expr::Paren(p) => unwrapped_expr(&p.expr),
        syn::Expr::Group(g) => unwrapped_expr(&g.expr),
        syn::Expr::Block(b) if b.block.stmts.len() == 1 => match &b.block.stmts[0] {
            syn::Stmt::Expr(e, None) => unwrapped_expr(e),
            _ => expr,
        },
        _ => expr,
    }
}

pub(super) fn is_guard_call(expr: &syn::Expr) -> bool {
    matches!(
        unwrapped_expr(expr),
        syn::Expr::MethodCall(m)
            if m.args.is_empty() && matches!(m.method.to_string().as_str(), "lock" | "read" | "write")
    )
}

fn into_inner_of(expr: &syn::Expr, param: &str) -> bool {
    matches!(
        unwrapped_expr(expr),
        syn::Expr::MethodCall(m)
            if m.method == "into_inner"
                && m.args.is_empty()
                && matches!(
                    unwrapped_expr(&m.receiver),
                    syn::Expr::Path(p) if p.qself.is_none() && p.path.is_ident(param)
                )
    )
}

pub(super) fn is_poison_recovery(expr: &syn::Expr) -> bool {
    match unwrapped_expr(expr) {
        syn::Expr::Path(p) => {
            let segments: Vec<_> = p.path.segments.iter().collect();
            segments.len() >= 2
                && segments[segments.len() - 2].ident == "PoisonError"
                && segments[segments.len() - 1].ident == "into_inner"
        }
        syn::Expr::Closure(c) if c.inputs.len() == 1 => c
            .inputs
            .first()
            .and_then(extract_pat_ident)
            .is_some_and(|p| into_inner_of(&c.body, &p)),
        _ => false,
    }
}

fn variant_binding(pat: &syn::Pat, variant: &str) -> Option<String> {
    match pat {
        syn::Pat::TupleStruct(p) if path_ends_with(&p.path, variant) && p.elems.len() == 1 => {
            p.elems.first().and_then(extract_pat_ident)
        }
        _ => None,
    }
}

pub(super) fn poison_match(expr: &syn::ExprMatch) -> bool {
    is_guard_call(&expr.expr)
        && expr.arms.iter().any(|arm| {
            arm.guard.is_none()
                && variant_binding(&arm.pat, "Err").is_some_and(|p| into_inner_of(&arm.body, &p))
        })
}

pub(super) fn poison_if(expr: &syn::ExprIf) -> bool {
    let syn::Expr::Let(cond) = unwrapped_expr(&expr.cond) else {
        return false;
    };
    if !is_guard_call(&cond.expr) {
        return false;
    }
    let Some(param) = variant_binding(&cond.pat, "Err") else {
        return false;
    };
    struct Recovery<'a> {
        param: &'a str,
        found: bool,
    }
    impl<'ast> Visit<'ast> for Recovery<'_> {
        fn visit_expr(&mut self, e: &'ast syn::Expr) {
            self.found |= into_inner_of(e, self.param);
            syn::visit::visit_expr(self, e);
        }
        fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
        fn visit_item(&mut self, _: &'ast syn::Item) {}
    }
    let mut visitor = Recovery {
        param: &param,
        found: false,
    };
    visitor.visit_block(&expr.then_branch);
    visitor.found
}
