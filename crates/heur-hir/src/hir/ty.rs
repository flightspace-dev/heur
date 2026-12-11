//! Function-signature and type-level introspection.
//!
//! Predicates answering "what does this function sign up for?" — does it
//! return `Result`, does a type embed indirect calls (`dyn Trait`, bare `fn`
//! pointers), and how `Result` error types are classified.

use heur_core::wire::finding::ErrKind;
use rustc_attr_ir::LangItem;
use rustc_hir as hir;
use rustc_hir::def_id::LocalDefId;
use rustc_hir::{
    FnDecl, FnRetTy, GenericArg, GenericBound, GenericParamKind, Generics, Node, QPath, Ty, TyKind,
    WherePredicateKind,
};
use rustc_lint::LateContext;

/// Return true if a function signature's return type is `Result<_, _>`.
/// Checks the syntactic last path segment (cheap) and the resolved def path
/// (robust to aliased / re-exported `Result`).
pub fn fn_returns_result<'tcx>(cx: &LateContext<'tcx>, decl: &'tcx FnDecl<'tcx>) -> bool {
    !matches!(
        describe_result_return(cx, decl),
        ResultDescriptor::NotResult
    )
}

#[derive(Debug, PartialEq, Eq)]
enum ResultDescriptor {
    NotResult,
    Result { err_path: Option<String> },
}

fn describe_result_return<'tcx>(
    cx: &LateContext<'tcx>,
    decl: &'tcx FnDecl<'tcx>,
) -> ResultDescriptor {
    let FnRetTy::Return(ty) = decl.output else {
        return ResultDescriptor::NotResult;
    };
    if ty_is_result(cx, ty) {
        return describe_result_ty(cx, ty);
    }
    future_output_result(cx, ty).unwrap_or(ResultDescriptor::NotResult)
}

/// Find `Future<Output = Result<_, _>>` through return-type wrappers.
///
/// Native `async fn` uses an opaque Future, while attribute macros commonly
/// rewrite it to `Pin<Box<dyn Future<Output = Result<_, _>> + Send + '_>>`.
/// Both still express the same error contract. Recurse only through type
/// arguments until a Future trait bound is found; a merely nested `Result`
/// (for example `Box<Result<..>>`) is not enough.
fn future_output_result<'tcx>(
    cx: &LateContext<'tcx>,
    ty: &'tcx Ty<'tcx>,
) -> Option<ResultDescriptor> {
    match &ty.kind {
        TyKind::OpaqueDef(opaque) => opaque.bounds.iter().find_map(|bound| {
            let GenericBound::Trait(poly_trait_ref) = bound else {
                return None;
            };
            future_trait_output_result(cx, poly_trait_ref)
        }),
        TyKind::TraitObject(bounds, ..) => bounds
            .iter()
            .find_map(|bound| future_trait_output_result(cx, bound)),
        TyKind::Path(QPath::Resolved(_, path)) => path.segments.iter().find_map(|segment| {
            segment.args.and_then(|args| {
                args.args.iter().find_map(|arg| match arg {
                    GenericArg::Type(inner) => future_output_result(cx, inner.as_unambig_ty()),
                    _ => None,
                })
            })
        }),
        _ => None,
    }
}

fn future_trait_output_result<'tcx>(
    cx: &LateContext<'tcx>,
    poly_trait_ref: &'tcx hir::PolyTraitRef<'tcx>,
) -> Option<ResultDescriptor> {
    let path = poly_trait_ref.trait_ref.path;
    let is_future = path
        .segments
        .last()
        .is_some_and(|seg| seg.ident.name.as_str() == "Future")
        || path
            .res
            .opt_def_id()
            .is_some_and(|did| cx.tcx.is_lang_item(did, LangItem::Future));
    if !is_future {
        return None;
    }
    path.segments
        .last()
        .and_then(|segment| segment.args)
        .and_then(|args| {
            args.constraints.iter().find_map(|constraint| {
                let output = constraint.ty()?;
                (constraint.ident.name.as_str() == "Output" && ty_is_result(cx, output))
                    .then(|| describe_result_ty(cx, output))
            })
        })
}

fn describe_result_ty<'tcx>(cx: &LateContext<'tcx>, ty: &'tcx Ty<'tcx>) -> ResultDescriptor {
    let TyKind::Path(QPath::Resolved(_, path)) = &ty.kind else {
        return ResultDescriptor::NotResult;
    };
    let err_path = path
        .segments
        .last()
        .and_then(|segment| segment.args)
        .and_then(|args| {
            args.args
                .iter()
                .filter_map(|arg| match arg {
                    GenericArg::Type(ty) => Some(ty.as_unambig_ty()),
                    _ => None,
                })
                .nth(1)
        })
        .and_then(|err_ty| match &err_ty.kind {
            TyKind::Path(QPath::Resolved(_, path)) => path
                .res
                .opt_def_id()
                .map(|def_id| cx.tcx.def_path_str(def_id)),
            _ => None,
        });
    ResultDescriptor::Result { err_path }
}

fn ty_is_result<'tcx>(cx: &LateContext<'tcx>, ty: &'tcx Ty<'tcx>) -> bool {
    let TyKind::Path(QPath::Resolved(_, path)) = &ty.kind else {
        return false;
    };
    if let Some(seg) = path.segments.last() {
        if seg.ident.name.as_str() == "Result" {
            return true;
        }
    }
    if let Some(def_id) = path.res.opt_def_id() {
        let full = cx.tcx.def_path_str(def_id);
        return full == "core::result::Result" || full == "std::result::Result";
    }
    false
}

/// Detect `dyn Trait` / bare-fn types as written in HIR. Useful for a future
/// P10-rule-9 ("limit indirect calls") lint — flagged in storage positions
/// (struct fields, associated types), not at every call site.
pub fn is_indirect_call_ty<'tcx>(ty: &'tcx Ty<'tcx>) -> bool {
    matches!(ty.kind, TyKind::TraitObject(..) | TyKind::FnPtr(..))
}

/// Classify the error type of a `Result<_, E>`-returning function.
///
/// The classification is syntactic (looks at the HIR of the declared return
/// type, not the resolved type). Returns [`ErrKind::NotResult`] for
/// non-`Result` signatures so callers can gate on a single kind check.
pub fn classify_err_type<'tcx>(cx: &LateContext<'tcx>, decl: &'tcx FnDecl<'tcx>) -> ErrKind {
    classify_result_descriptor(describe_result_return(cx, decl))
}

fn classify_result_descriptor(descriptor: ResultDescriptor) -> ErrKind {
    match descriptor {
        ResultDescriptor::NotResult => ErrKind::NotResult,
        ResultDescriptor::Result { err_path: None } => ErrKind::Unknown,
        ResultDescriptor::Result {
            err_path: Some(path),
        } if path == "std::io::Error" || path == "std::io::error::Error" => ErrKind::Io,
        ResultDescriptor::Result {
            err_path: Some(path),
        } => ErrKind::Custom(path),
    }
}

/// Per-signature structural counts. A purely syntactic summary: nothing
/// here resolves to a type, so cost is dominated by iterating the HIR
/// `Generics` once.
///
/// - `param_count` — declared parameter types on the `FnDecl` (includes the
///   implicit `self` parameter when present).
/// - `generic_param_count` — non-lifetime generic parameters (type and
///   const). Synthetic `impl Trait` parameters are counted (they still
///   increase coupling pressure at call sites).
/// - `lifetime_count` — explicit lifetime parameters only; elided lifetimes
///   inserted by rustc are excluded.
/// - `where_predicate_count` — total `where`-clause predicates (bound,
///   region, and eq predicates combined).
/// - `trait_bound_total` — sum of trait/outlives bounds across all generic
///   params AND where predicates. Mirrors what a human would count as
///   "bound pressure" on a signature.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignatureComplexity {
    pub param_count: u32,
    pub generic_param_count: u32,
    pub lifetime_count: u32,
    pub where_predicate_count: u32,
    pub trait_bound_total: u32,
}

/// Extract the `SignatureComplexity` bundle for a fn-like owner.
///
/// Returns `None` for owners that are not fn-shaped (closures at the item
/// level, consts, statics, non-assoc items). Callers that need to record a
/// zero bundle should substitute `Default::default()` themselves.
pub fn signature_complexity<'tcx>(
    cx: &LateContext<'tcx>,
    def_id: LocalDefId,
) -> Option<SignatureComplexity> {
    let tcx = cx.tcx;
    let node = tcx.hir_node_by_def_id(def_id);
    let (decl, generics): (&FnDecl<'_>, &Generics<'_>) = match node {
        Node::Item(item) => match &item.kind {
            hir::ItemKind::Fn { sig, generics, .. } => (sig.decl, generics),
            _ => return None,
        },
        Node::ImplItem(impl_item) => match &impl_item.kind {
            hir::ImplItemKind::Fn(sig, _) => (sig.decl, impl_item.generics),
            _ => return None,
        },
        Node::TraitItem(trait_item) => match &trait_item.kind {
            hir::TraitItemKind::Fn(sig, _) => (sig.decl, trait_item.generics),
            _ => return None,
        },
        _ => return None,
    };
    let param_shapes = generics.params.iter().map(|param| match param.kind {
        GenericParamKind::Type { .. } | GenericParamKind::Const { .. } => {
            GenericParamShape::TypeOrConst
        }
        GenericParamKind::Lifetime {
            kind: hir::LifetimeParamKind::Explicit,
        } => GenericParamShape::ExplicitLifetime,
        GenericParamKind::Lifetime { .. } => GenericParamShape::OtherLifetime,
    });
    Some(summarize_signature(
        decl.inputs.len() as u32,
        param_shapes,
        generics.predicates.len() as u32,
        count_trait_bounds(generics),
    ))
}

#[derive(Clone, Copy)]
enum GenericParamShape {
    TypeOrConst,
    ExplicitLifetime,
    OtherLifetime,
}

fn summarize_signature(
    param_count: u32,
    param_shapes: impl IntoIterator<Item = GenericParamShape>,
    where_predicate_count: u32,
    trait_bound_total: u32,
) -> SignatureComplexity {
    let mut summary = SignatureComplexity {
        param_count,
        where_predicate_count,
        trait_bound_total,
        ..SignatureComplexity::default()
    };
    for shape in param_shapes {
        match shape {
            GenericParamShape::TypeOrConst => summary.generic_param_count += 1,
            GenericParamShape::ExplicitLifetime => summary.lifetime_count += 1,
            GenericParamShape::OtherLifetime => {}
        }
    }
    summary
}

fn count_trait_bounds(generics: &Generics<'_>) -> u32 {
    let is_real =
        |b: &GenericBound<'_>| matches!(b, GenericBound::Trait(_) | GenericBound::Outlives(_));
    let mut total: u32 = 0;
    for predicate in generics.predicates {
        match predicate.kind {
            WherePredicateKind::BoundPredicate(bp) => {
                total =
                    total.saturating_add(bp.bounds.iter().filter(|b| is_real(b)).count() as u32);
            }
            WherePredicateKind::RegionPredicate(rp) => {
                total =
                    total.saturating_add(rp.bounds.iter().filter(|b| is_real(b)).count() as u32);
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_descriptor_classifies_known_and_non_result_returns() {
        let direct = ResultDescriptor::Result {
            err_path: Some("std::io::Error".into()),
        };
        let async_output = ResultDescriptor::Result {
            err_path: Some("crate::DomainError".into()),
        };
        assert!(!matches!(direct, ResultDescriptor::NotResult));
        assert!(!matches!(async_output, ResultDescriptor::NotResult));
        assert_eq!(classify_result_descriptor(direct), ErrKind::Io);
        assert_eq!(
            classify_result_descriptor(async_output),
            ErrKind::Custom("crate::DomainError".into())
        );
        assert_eq!(
            classify_result_descriptor(ResultDescriptor::NotResult),
            ErrKind::NotResult
        );
    }

    #[test]
    fn unresolved_result_error_is_unknown_not_not_result() {
        assert_eq!(
            classify_result_descriptor(ResultDescriptor::Result { err_path: None }),
            ErrKind::Unknown
        );
    }

    #[test]
    fn signature_complexity_separates_generics_and_explicit_lifetimes() {
        let summary = summarize_signature(
            3,
            [
                GenericParamShape::TypeOrConst,
                GenericParamShape::TypeOrConst,
                GenericParamShape::ExplicitLifetime,
                GenericParamShape::OtherLifetime,
            ],
            2,
            5,
        );
        assert_eq!(
            summary,
            SignatureComplexity {
                param_count: 3,
                generic_param_count: 2,
                lifetime_count: 1,
                where_predicate_count: 2,
                trait_bound_total: 5,
            }
        );
    }
}

/// Ignore fields proven to occupy no storage. Unknown generic layouts remain
/// potentially nonzero; PhantomData is zero-sized even when its parameter is unsized.
pub fn is_known_zst<'tcx>(cx: &LateContext<'tcx>, ty: rustc_middle::ty::Ty<'tcx>) -> bool {
    if let rustc_middle::ty::Adt(def, _) = ty.kind() {
        if def.is_phantom_data() {
            return true;
        }
    }
    cx.tcx
        .layout_of(cx.typing_env().as_query_input(ty))
        .is_ok_and(|layout| layout.size.bytes() == 0)
}

/// True when `ty` (after peeling references) is `core::result::Result` /
/// `std::result::Result`.
pub fn middle_ty_is_result<'tcx>(
    tcx: rustc_middle::ty::TyCtxt<'tcx>,
    ty: rustc_middle::ty::Ty<'tcx>,
) -> bool {
    let rustc_middle::ty::Adt(adt, _) = ty.peel_refs().kind() else {
        return false;
    };
    if tcx.is_diagnostic_item(rustc_span::sym::Result, adt.did()) {
        return true;
    }
    matches!(
        tcx.def_path_str(adt.did()).as_str(),
        "core::result::Result" | "std::result::Result"
    )
}

/// True when `expr` in `let _ = expr;` discards a `Result<_, _>` value (either
/// directly via its HIR `typeck_results` type, or via `Result::ok()`).
///
/// Expressions of non-`Result` types (`bool`, `u64`, `Vec<_>`, `Option<_>` from
/// non-`Result::ok` sources, `()`, etc.) return `false`.
pub fn hir_expr_discards_result<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx hir::Expr<'tcx>) -> bool {
    if expr_has_result_type(cx, expr) {
        return true;
    }
    // `let _ = res.ok();` has type `Option<T>`, but discards the `Err` of a `Result`.
    let inner = peel_hir_wrappers(expr);
    let hir::ExprKind::MethodCall(path, receiver, args, _) = inner.kind else {
        return false;
    };
    path.ident.name.as_str() == "ok" && args.is_empty() && expr_has_result_type(cx, receiver)
}

fn expr_has_result_type<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx hir::Expr<'tcx>) -> bool {
    let Some(typeck) = typeck_for_expr(cx, expr) else {
        return false;
    };
    typeck
        .expr_ty_opt(expr)
        .is_some_and(|ty| middle_ty_is_result(cx.tcx, ty))
}

fn typeck_for_expr<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &'tcx hir::Expr<'tcx>,
) -> Option<&'tcx rustc_middle::ty::TypeckResults<'tcx>> {
    let owner_def_id = expr.hir_id.owner.def_id;
    if !cx.tcx.has_typeck_results(owner_def_id) {
        return None;
    }
    let typeck = cx.tcx.typeck(owner_def_id);
    (typeck.hir_owner == expr.hir_id.owner).then_some(typeck)
}

fn peel_hir_wrappers<'tcx>(mut expr: &'tcx hir::Expr<'tcx>) -> &'tcx hir::Expr<'tcx> {
    loop {
        match expr.kind {
            hir::ExprKind::DropTemps(inner) | hir::ExprKind::AddrOf(_, _, inner) => expr = inner,
            hir::ExprKind::Block(block, _) if block.stmts.is_empty() => {
                if let Some(tail) = block.expr {
                    expr = tail;
                } else {
                    return expr;
                }
            }
            _ => return expr,
        }
    }
}
