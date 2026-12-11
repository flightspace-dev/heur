//! HIR scope primitives — "where is this node, structurally?"
//!
//! The primitives here walk up the HIR parent map and answer three kinds of
//! question:
//!
//!   - **Owner resolution.** [`enclosing_owner`] returns the nearest
//!     function / method / closure / const / static that lexically contains
//!     the given `HirId`.
//!   - **Scope membership.** [`is_in_unsafe_scope`], [`is_in_loop_scope`],
//!     [`is_in_drop_scope`] answer whether the node lies inside an `unsafe`
//!     block / loop / `impl Drop for T { fn drop(..) }`.
//! Parent walks stop at the nearest owner boundary unless the predicate
//! says otherwise; if owner resolution is genuinely uncertain, we return
//! [`EnclosingOwner::Unknown`] rather than synthesising a misleading path.

use heur_core::wire::finding::{EnclosingOwner, ImplKind, VisibilityKind};
use rustc_hir as hir;
use rustc_hir::def_id::LocalDefId;
use rustc_hir::{HirId, ItemKind, Node};
use rustc_lint::LateContext;

/// Return the [`EnclosingOwner`] for a HIR node.
///
/// We walk the HIR parent chain and classify the first owner we hit. The
/// rustc `OwnerNode` concept already represents one unit of ownership
/// (fn body, impl item, closure body, etc.), which lines up with the data
/// shape consumers want.
pub fn enclosing_owner<'tcx>(cx: &LateContext<'tcx>, hir_id: HirId) -> EnclosingOwner {
    let tcx = cx.tcx;
    walk_to_enclosing_owner(
        hir_id.owner.def_id,
        |def_id| {
            let parent = tcx.parent(def_id.to_def_id());
            parent.as_local().filter(|parent| parent != &def_id)
        },
        |def_id| classify_owner(cx, def_id),
    )
    .unwrap_or(EnclosingOwner::Unknown)
}

fn walk_to_enclosing_owner<Id, Owner>(
    start: Id,
    mut parent: impl FnMut(Id) -> Option<Id>,
    mut classify: impl FnMut(Id) -> Option<Owner>,
) -> Option<Owner>
where
    Id: Copy,
{
    let mut current = Some(start);
    while let Some(id) = current {
        if let Some(owner) = classify(id) {
            return Some(owner);
        }
        current = parent(id);
    }
    None
}

fn classify_owner<'tcx>(cx: &LateContext<'tcx>, def_id: LocalDefId) -> Option<EnclosingOwner> {
    let tcx = cx.tcx;
    let path = tcx.def_path_str(def_id.to_def_id());
    match tcx.hir_node_by_def_id(def_id) {
        Node::Item(item) => Some(match &item.kind {
            ItemKind::Fn { .. } => EnclosingOwner::Fn {
                path,
                visibility: crate::hir::items::enclosing_fn_visibility(cx, def_id),
            },
            ItemKind::Const(..) => EnclosingOwner::Const { path },
            ItemKind::Static(..) => EnclosingOwner::Static { path },
            other => EnclosingOwner::Item {
                path,
                item_kind: format!("{:?}", std::mem::discriminant(other)),
            },
        }),
        Node::ImplItem(impl_item) => Some(match impl_item.kind {
            hir::ImplItemKind::Fn(..) => EnclosingOwner::Method {
                path,
                visibility: crate::hir::items::enclosing_fn_visibility(cx, def_id),
                impl_kind: classify_impl_kind(cx, def_id),
            },
            hir::ImplItemKind::Const(..) => EnclosingOwner::Const { path },
            hir::ImplItemKind::Type(..) => EnclosingOwner::Item {
                path,
                item_kind: "assoc_type".to_string(),
            },
        }),
        Node::TraitItem(trait_item) => Some(match trait_item.kind {
            hir::TraitItemKind::Fn(..) => EnclosingOwner::Method {
                path,
                visibility: VisibilityKind::Public,
                impl_kind: ImplKind::Trait(tcx.def_path_str(tcx.parent(def_id.to_def_id()))),
            },
            hir::TraitItemKind::Const(..) => EnclosingOwner::Const { path },
            hir::TraitItemKind::Type(..) => EnclosingOwner::Item {
                path,
                item_kind: "trait_assoc_type".to_string(),
            },
        }),
        Node::Expr(expr) => {
            if let hir::ExprKind::Closure(closure) = expr.kind {
                let parent_def_id = tcx.parent(closure.def_id.to_def_id()).as_local();
                let parent_path = parent_def_id.map(|ld| tcx.def_path_str(ld.to_def_id()));
                Some(EnclosingOwner::Closure {
                    parent_path,
                    ordinal_in_parent: 0,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn classify_impl_kind<'tcx>(cx: &LateContext<'tcx>, def_id: LocalDefId) -> ImplKind {
    // Only trait-impl methods can have a trait_item_def_id. Inherent methods
    // and free fns return None — short-circuit via the HIR node kind so
    // `associated_item` never panics.
    if !matches!(
        cx.tcx.hir_node_by_def_id(def_id),
        Node::ImplItem(_) | Node::TraitItem(_)
    ) {
        return ImplKind::Inherent;
    }
    let assoc = cx.tcx.associated_item(def_id.to_def_id());
    let Some(trait_item) = assoc.trait_item_def_id() else {
        return ImplKind::Inherent;
    };
    let trait_def_id = cx.tcx.parent(trait_item);
    if Some(trait_def_id) == cx.tcx.lang_items().drop_trait() {
        ImplKind::Drop
    } else {
        ImplKind::Trait(cx.tcx.def_path_str(trait_def_id))
    }
}

/// True when any ancestor of `hir_id` is an `unsafe { .. }` block.
///
/// Walks the HIR parent chain, stopping at the owner boundary. We do NOT
/// cross into an `unsafe fn`'s body scope automatically; call sites interested
/// in "inside an unsafe fn OR unsafe block" compose this with
/// [`is_unsafe_fn_owner`].
pub fn is_in_unsafe_scope<'tcx>(cx: &LateContext<'tcx>, hir_id: HirId) -> bool {
    for (_, node) in cx.tcx.hir_parent_iter(hir_id) {
        match node {
            Node::Block(block) => {
                if matches!(block.rules, hir::BlockCheckMode::UnsafeBlock(_)) {
                    return true;
                }
            }
            Node::Item(_) | Node::ImplItem(_) | Node::TraitItem(_) => {
                // Owner boundary — stop the walk.
                return false;
            }
            _ => {}
        }
    }
    false
}

/// True when the owning function of `hir_id` has unsafe in its header.
pub fn is_unsafe_fn_owner<'tcx>(cx: &LateContext<'tcx>, hir_id: HirId) -> bool {
    let tcx = cx.tcx;
    let def_id = hir_id.owner.def_id;
    let node = tcx.hir_node_by_def_id(def_id);
    let header = match node {
        Node::Item(item) => match &item.kind {
            ItemKind::Fn { sig, .. } => Some(sig.header),
            _ => None,
        },
        Node::ImplItem(ii) => match &ii.kind {
            hir::ImplItemKind::Fn(sig, _) => Some(sig.header),
            _ => None,
        },
        Node::TraitItem(ti) => match &ti.kind {
            hir::TraitItemKind::Fn(sig, _) => Some(sig.header),
            _ => None,
        },
        _ => None,
    };
    header.is_some_and(|h| matches!(h.safety, hir::HeaderSafety::Normal(hir::Safety::Unsafe)))
}

/// True when any ancestor of `hir_id` is a `loop` / `while` / `for`
/// construct, up to the nearest owner boundary.
pub fn is_in_loop_scope<'tcx>(cx: &LateContext<'tcx>, hir_id: HirId) -> bool {
    for (_, node) in cx.tcx.hir_parent_iter(hir_id) {
        match node {
            Node::Expr(expr) => {
                if matches!(expr.kind, hir::ExprKind::Loop(..)) {
                    return true;
                }
            }
            Node::Item(_) | Node::ImplItem(_) | Node::TraitItem(_) => return false,
            _ => {}
        }
    }
    false
}

/// True when the owner fn of `hir_id` is a `Drop::drop` method.
///
/// This is a convenience wrapper over [`crate::hir::items::is_drop_impl_method`].
/// Kept here because most consumers want owner + drop-membership together.
pub fn is_in_drop_scope<'tcx>(cx: &LateContext<'tcx>, hir_id: HirId) -> bool {
    crate::hir::items::is_drop_impl_method(cx, hir_id.owner.def_id)
}

/// Structural ordinal within the owner. The caller maintains a per-owner
/// counter; this helper just exposes the owner's `DefId` in string form so
/// collectors can key their counters on it.
pub fn owner_def_path<'tcx>(cx: &LateContext<'tcx>, hir_id: HirId) -> String {
    cx.tcx.def_path_str(hir_id.owner.def_id.to_def_id())
}

/// True when `def_id` is the compiler-desugared coroutine body of an `async fn`
/// (or `async gen fn`).
///
/// Rustc visits both the outer `FnKind::ItemFn`/`Method` and its inner
/// desugared `CoroutineSource::Fn` closure via `LateLintPass::check_fn`.
/// Callers that measure whole-function properties (such as SLOC) skip the
/// desugared coroutine so an `async fn` is measured once.
pub fn is_desugared_async_fn_body(tcx: rustc_middle::ty::TyCtxt<'_>, def_id: LocalDefId) -> bool {
    let Node::Expr(expr) = tcx.hir_node_by_def_id(def_id) else {
        return false;
    };
    let hir::ExprKind::Closure(closure) = expr.kind else {
        return false;
    };
    matches!(
        closure.kind,
        hir::ClosureKind::Coroutine(hir::CoroutineKind::Desugared(_, hir::CoroutineSource::Fn))
    )
}

/// True when `def_id` is strictly nested inside an enclosing named function or
/// method (`ItemKind::Fn`, `ImplItemKind::Fn`, or `TraitItemKind::Fn`).
///
/// Used by `fn_loc_warn` to avoid emitting duplicate overlapping findings for
/// inner closures or `async { ... }` blocks whose lines are already counted in
/// their enclosing function's body.
pub fn has_enclosing_fn(tcx: rustc_middle::ty::TyCtxt<'_>, def_id: LocalDefId) -> bool {
    let mut current = tcx.opt_parent(def_id.to_def_id());
    while let Some(parent) = current {
        if let Some(local) = parent.as_local() {
            match tcx.hir_node_by_def_id(local) {
                Node::Item(item) if matches!(item.kind, ItemKind::Fn { .. }) => return true,
                Node::ImplItem(item) if matches!(item.kind, hir::ImplItemKind::Fn(..)) => {
                    return true;
                }
                Node::TraitItem(item) if matches!(item.kind, hir::TraitItemKind::Fn(..)) => {
                    return true;
                }
                _ => {}
            }
        }
        let next = tcx.opt_parent(parent);
        if next == Some(parent) {
            break;
        }
        current = next;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::walk_to_enclosing_owner;

    #[test]
    fn owner_walk_uses_nearest_classifiable_ancestor() {
        let owner = walk_to_enclosing_owner(
            3_u8,
            |id| id.checked_sub(1),
            |id| match id {
                2 => Some("method"),
                1 => Some("module"),
                _ => None,
            },
        );
        assert_eq!(owner, Some("method"));
    }

    #[test]
    fn owner_walk_reports_unknown_when_chain_has_no_owner() {
        let owner = walk_to_enclosing_owner(2_u8, |id| id.checked_sub(1), |_| None::<&str>);
        assert_eq!(owner, None);
    }
}
