//! Static table, LazyLock map, and derived-Serialize shape proofs for
//! [`super::proven_unwraps`].

use rustc_hir::{self as hir, def::Res, Expr, ExprKind, HirId};
use rustc_lint::LateContext;
use rustc_middle::ty;
use rustc_span::Symbol;

use super::helpers::{
    call_path, collection_method, definition_path, is_adt, local, method_path, string_literal,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum TypeAdjust {
    Adjusted,
    Unadjusted,
}

/// A named struct's derived Serialize impl emits an object on success. A
/// manual impl or container-level serde customization is not a shape proof.
/// This says nothing about to_value itself succeeding (field serializers may fail).
pub(super) fn derived_object(cx: &LateContext<'_>, arg: &Expr<'_>) -> bool {
    let ty = cx
        .tcx
        .typeck(arg.hir_id.owner.def_id)
        .expr_ty(arg)
        .peel_refs();
    let ty::Adt(adt, _) = ty.kind() else {
        return false;
    };
    let Some(local) = adt.did().as_local() else {
        return false;
    };
    let hir::Node::Item(item) = cx.tcx.hir_node_by_def_id(local) else {
        return false;
    };
    if !matches!(
        item.kind,
        hir::ItemKind::Struct(_, _, hir::VariantData::Struct { .. })
    ) {
        return false;
    }
    if cx.tcx.hir_attrs(item.hir_id()).iter().any(|attr| {
        matches!(attr, rustc_attr_ir::Attribute::DeriveHelper(helper) if *helper.path.segments == [Symbol::intern("serde")])
    }) {
        return false;
    }
    cx.tcx
        .all_local_trait_impls(())
        .iter()
        .any(|(trait_id, impls)| {
            let path = definition_path(cx, *trait_id);
            (path == "serde::ser::Serialize" || path == "serde_core::ser::Serialize")
                && impls.iter().any(|id| {
                    cx.tcx.is_automatically_derived(id.to_def_id())
                        && cx.tcx.def_span(*id).macro_backtrace().any(|expansion| {
                            expansion.macro_def_id.is_some_and(|macro_id| {
                                cx.tcx.crate_name(macro_id.krate).as_str() == "serde_derive"
                            })
                        })
                        && matches!(
                            cx.tcx.type_of(*id).instantiate_identity().skip_norm_wip().kind(),
                            ty::Adt(other, _) if other.did() == adt.did()
                        )
                })
        })
}

/// Recognize only a local, single-expression table accessor:
/// `TABLE.iter().find(|row| row.field == key)`. The literal must occur in
/// that exact field in an immutable static/const array. Merely being static
/// does not prove that a lookup succeeds. No consumer names are involved.
/// Unknown callees stay fallible.
pub(super) fn table_accessor<'tcx>(
    cx: &LateContext<'tcx>,
    callee: &'tcx Expr<'tcx>,
    args: &'tcx [Expr<'tcx>],
) -> bool {
    let [arg] = args else {
        return false;
    };
    let Some(key) = string_literal(arg) else {
        return false;
    };
    let ExprKind::Path(ref qpath) = callee.kind else {
        return false;
    };
    let Some(id) = cx
        .tcx
        .typeck(callee.hir_id.owner.def_id)
        .qpath_res(qpath, callee.hir_id)
        .opt_def_id()
        .and_then(|id| id.as_local())
    else {
        return false;
    };
    let Some(body) = cx.tcx.hir_maybe_body_owned_by(id) else {
        return false;
    };
    let [param] = body.params else {
        return false;
    };
    let hir::PatKind::Binding(_, key_id, _, None) = param.pat.kind else {
        return false;
    };
    table_find(cx, tail(body.value), Some(key), Some(key_id))
        || static_map_get(cx, tail(body.value), Some(key), Some(key_id))
}

pub(super) fn table_find<'tcx>(
    cx: &LateContext<'tcx>,
    ex: &'tcx Expr<'tcx>,
    key: Option<Symbol>,
    key_id: Option<HirId>,
) -> bool {
    let ExprKind::MethodCall(_, iter, [predicate], _) = ex.kind else {
        return false;
    };
    if method_path(cx, ex) != "core::iter::traits::iterator::Iterator::find" {
        return false;
    }
    let ExprKind::MethodCall(_, table, [], _) = iter.kind else {
        return false;
    };
    if !collection_method(cx, iter, "iter") {
        return false;
    }
    let ExprKind::Closure(closure) = predicate.kind else {
        return false;
    };
    let predicate_body = cx.tcx.hir_body(closure.body);
    let [row] = predicate_body.params else {
        return false;
    };
    let hir::PatKind::Binding(_, row_id, _, None) = row.pat.kind else {
        return false;
    };
    let ExprKind::Binary(op, a, b) = tail(predicate_body.value).kind else {
        return false;
    };
    if op.node != hir::BinOpKind::Eq {
        return false;
    }
    let (field_expr, key_expr) = if field_of(a, row_id).is_some() {
        (a, b)
    } else {
        (b, a)
    };
    let Some(field) = field_of(field_expr, row_id) else {
        return false;
    };
    let key = resolve_lookup_key(key_expr, key, key_id);
    let Some(key) = key else {
        return false;
    };
    static_rows(cx, table).is_some_and(|rows| {
        rows.iter().any(|row| {
            if let ExprKind::Struct(_, fields, _) = row.kind {
                fields
                    .iter()
                    .any(|f| f.ident.name == field && string_literal(f.expr) == Some(key))
            } else {
                false
            }
        })
    })
}

fn resolve_lookup_key(
    expr: &Expr<'_>,
    key: Option<Symbol>,
    key_id: Option<HirId>,
) -> Option<Symbol> {
    if let Some(id) = key_id {
        if local(expr) != Some(id) {
            return None;
        }
        key
    } else {
        string_literal(expr)
    }
}

fn tail<'tcx>(ex: &'tcx Expr<'tcx>) -> &'tcx Expr<'tcx> {
    if let ExprKind::Block(block, _) = ex.kind {
        if block.stmts.is_empty() {
            if let Some(tail_expr) = block.expr {
                return tail(tail_expr);
            }
        }
    }
    ex
}

fn field_of(ex: &Expr<'_>, row: HirId) -> Option<Symbol> {
    if let ExprKind::Field(base, field) = ex.kind {
        if local(base) == Some(row) {
            return Some(field.name);
        }
    }
    None
}

fn static_rows<'tcx>(cx: &LateContext<'tcx>, ex: &'tcx Expr<'tcx>) -> Option<&'tcx [Expr<'tcx>]> {
    let ExprKind::Path(ref qpath) = ex.kind else {
        return None;
    };
    let res = cx
        .tcx
        .typeck(ex.hir_id.owner.def_id)
        .qpath_res(qpath, ex.hir_id);
    let Res::Def(kind, id) = res else {
        return None;
    };
    if !matches!(
        kind,
        hir::def::DefKind::Const
            | hir::def::DefKind::AssocConst
            | hir::def::DefKind::Static {
                mutability: hir::Mutability::Not,
                ..
            }
    ) {
        return None;
    }
    let body = cx.tcx.hir_maybe_body_owned_by(id.as_local()?)?;
    let mut value = tail(body.value);
    if let ExprKind::AddrOf(_, hir::Mutability::Not, inner) = value.kind {
        value = inner;
    }
    if let ExprKind::Array(rows) = value.kind {
        Some(rows)
    } else {
        None
    }
}

/// Native maps in an immutable LazyLock, initialized from literal pairs.
/// Neither the map's name nor an accessor's name is evidence of membership.
pub(super) fn static_map_get<'tcx>(
    cx: &LateContext<'tcx>,
    ex: &'tcx Expr<'tcx>,
    key: Option<Symbol>,
    key_id: Option<HirId>,
) -> bool {
    let ExprKind::MethodCall(_, receiver, [argument], _) = ex.kind else {
        return false;
    };
    let path = method_path(cx, ex);
    if !path.ends_with("::get")
        || !native_map(cx, receiver, TypeAdjust::Adjusted)
        || !(path.starts_with("alloc::collections::btree::")
            || path.starts_with("std::collections::hash::"))
    {
        return false;
    }
    let Some(key) = resolve_lookup_key(argument, key, key_id) else {
        return false;
    };
    let Some(pairs) = lazy_lock_map_pairs(cx, receiver) else {
        return false;
    };
    pairs
        .iter()
        .any(|pair| matches!(pair.kind, ExprKind::Tup([k, _]) if string_literal(k) == Some(key)))
}

fn lazy_lock_map_pairs<'tcx>(
    cx: &LateContext<'tcx>,
    receiver: &'tcx Expr<'tcx>,
) -> Option<&'tcx [Expr<'tcx>]> {
    let ExprKind::Path(ref qpath) = receiver.kind else {
        return None;
    };
    let Res::Def(
        hir::def::DefKind::Static {
            mutability: hir::Mutability::Not,
            ..
        },
        id,
    ) = cx
        .tcx
        .typeck(receiver.hir_id.owner.def_id)
        .qpath_res(qpath, receiver.hir_id)
    else {
        return None;
    };
    let body = cx.tcx.hir_maybe_body_owned_by(id.as_local()?)?;
    let initializer = tail(body.value);
    let ExprKind::Call(new, [closure]) = initializer.kind else {
        return None;
    };
    let path = call_path(cx, new);
    if !path.starts_with("std::sync::lazy_lock::")
        || !path.ends_with("::new")
        || !is_adt(cx, initializer, "std", "LazyLock")
    {
        return None;
    }
    let ExprKind::Closure(closure) = closure.kind else {
        return None;
    };
    let initializer_body = cx.tcx.hir_body(closure.body);
    if !initializer_body.params.is_empty() {
        return None;
    }
    let map = tail(initializer_body.value);
    let ExprKind::Call(from, [pairs]) = map.kind else {
        return None;
    };
    if call_path(cx, from) != "core::convert::From::from"
        || !native_map(cx, map, TypeAdjust::Unadjusted)
    {
        return None;
    }
    if let ExprKind::Array(pairs) = pairs.kind {
        Some(pairs)
    } else {
        None
    }
}

fn native_map(cx: &LateContext<'_>, ex: &Expr<'_>, adjust: TypeAdjust) -> bool {
    let typeck = cx.tcx.typeck(ex.hir_id.owner.def_id);
    let ty = match adjust {
        TypeAdjust::Adjusted => typeck.expr_ty_adjusted(ex),
        TypeAdjust::Unadjusted => typeck.expr_ty(ex),
    }
    .peel_refs();
    matches!(ty.kind(), ty::Adt(adt, _) if
        (cx.tcx.crate_name(adt.did().krate).as_str() == "alloc" && cx.tcx.item_name(adt.did()).as_str() == "BTreeMap")
        || (cx.tcx.crate_name(adt.did().krate).as_str() == "std" && cx.tcx.item_name(adt.did()).as_str() == "HashMap"))
}
