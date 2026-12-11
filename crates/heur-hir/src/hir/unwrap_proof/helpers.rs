//! Pure HIR inspection helpers for [`super::proven_unwraps`].

use rustc_ast::LitKind;
use rustc_hir::{
    self as hir,
    def::Res,
    intravisit::{self, Visitor},
    Expr, ExprKind, HirId,
};
use rustc_lint::LateContext;
use rustc_middle::ty;
use rustc_span::Symbol;

pub(super) fn expr_is_never(cx: &LateContext<'_>, ex: &Expr<'_>) -> bool {
    cx.tcx.typeck(ex.hir_id.owner.def_id).expr_ty(ex).is_never()
}

pub(super) fn local(ex: &Expr<'_>) -> Option<HirId> {
    match ex.kind {
        ExprKind::Path(hir::QPath::Resolved(_, path)) => {
            if let Res::Local(id) = path.res {
                Some(id)
            } else {
                None
            }
        }
        ExprKind::Unary(hir::UnOp::Deref, inner) => local(inner),
        _ => None,
    }
}

pub(super) fn method_path(cx: &LateContext<'_>, ex: &Expr<'_>) -> String {
    cx.tcx
        .typeck(ex.hir_id.owner.def_id)
        .type_dependent_def_id(ex.hir_id)
        .map(|id| definition_path(cx, id))
        .unwrap_or_default()
}

pub(super) fn call_path(cx: &LateContext<'_>, callee: &Expr<'_>) -> String {
    if let ExprKind::Path(ref qpath) = callee.kind {
        return cx
            .tcx
            .typeck(callee.hir_id.owner.def_id)
            .qpath_res(qpath, callee.hir_id)
            .opt_def_id()
            .map(|id| definition_path(cx, id))
            .unwrap_or_default();
    }
    String::new()
}

pub(super) fn collection_method(cx: &LateContext<'_>, ex: &Expr<'_>, name: &str) -> bool {
    let path = method_path(cx, ex);
    if let ExprKind::MethodCall(_, recv, [], _) = ex.kind {
        return collection(cx, recv)
            && (path.starts_with("core::") || path.starts_with("alloc::"))
            && path.ends_with(&format!("::{name}"));
    }
    false
}

pub(super) fn len_receiver(cx: &LateContext<'_>, ex: &Expr<'_>) -> Option<HirId> {
    if let ExprKind::MethodCall(_, recv, [], _) = ex.kind {
        if collection_method(cx, ex, "len") {
            return local(recv);
        }
    }
    None
}

pub(super) fn stable_condition(cx: &LateContext<'_>, ex: &Expr<'_>) -> bool {
    match ex.kind {
        ExprKind::Path(_) | ExprKind::Lit(_) => true,
        ExprKind::Unary(hir::UnOp::Not, inner) => stable_condition(cx, inner),
        ExprKind::Binary(op, a, b)
            if matches!(op.node, hir::BinOpKind::Or | hir::BinOpKind::And) =>
        {
            stable_condition(cx, a) && stable_condition(cx, b)
        }
        ExprKind::MethodCall(_, recv, [], _) if local(recv).is_some() => {
            let path = method_path(cx, ex);
            is_adt(cx, recv, "core", "Option")
                && path.starts_with("core::")
                && (path.ends_with("::is_none") || path.ends_with("::is_some"))
                || collection_method(cx, ex, "is_empty")
        }
        _ => false,
    }
}

pub(super) fn pattern_one(pat: &hir::Pat<'_>) -> bool {
    matches!(pat.kind, hir::PatKind::Expr(hir::PatExpr { kind: hir::PatExprKind::Lit { lit: hir::Lit { node: LitKind::Int(n, _), .. }, negated: false }, .. }) if n.get() == 1)
}

pub(super) fn string_literal(ex: &Expr<'_>) -> Option<Symbol> {
    if let ExprKind::Lit(hir::Lit {
        node: LitKind::Str(value, _),
        ..
    }) = ex.kind
    {
        Some(value)
    } else {
        None
    }
}

// def_path_str may select a visible re-export (std::prelude::v1::Some,
// serde::Serialize). Use the definition's crate and untrimmed path instead.
pub(super) fn definition_path(cx: &LateContext<'_>, id: hir::def_id::DefId) -> String {
    format!(
        "{}::{}",
        cx.tcx.crate_name(id.krate),
        cx.tcx
            .def_path(id)
            .to_string_no_crate_verbose()
            .trim_start_matches("::")
    )
}

pub(super) fn is_adt(cx: &LateContext<'_>, ex: &Expr<'_>, krate: &str, name: &str) -> bool {
    let ty = cx
        .tcx
        .typeck(ex.hir_id.owner.def_id)
        .expr_ty(ex)
        .peel_refs();
    matches!(ty.kind(), ty::Adt(adt, _) if cx.tcx.crate_name(adt.did().krate).as_str() == krate && cx.tcx.item_name(adt.did()).as_str() == name)
}

pub(super) fn collection(cx: &LateContext<'_>, ex: &Expr<'_>) -> bool {
    let ty = cx
        .tcx
        .typeck(ex.hir_id.owner.def_id)
        .expr_ty(ex)
        .peel_refs();
    matches!(ty.kind(), ty::Slice(_) | ty::Array(..)) || is_adt(cx, ex, "alloc", "Vec")
}

pub(super) fn pattern_has_guard(pat: &hir::Pat<'_>) -> bool {
    struct Guards(bool);
    impl<'tcx> Visitor<'tcx> for Guards {
        fn visit_pat(&mut self, pat: &'tcx hir::Pat<'tcx>) {
            self.0 |= matches!(pat.kind, hir::PatKind::Guard(..));
            intravisit::walk_pat(self, pat);
        }
    }
    let mut guards = Guards(false);
    guards.visit_pat(pat);
    guards.0
}
