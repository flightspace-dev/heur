//! F697 — flag `unsafe impl Send for T` / `unsafe impl Sync for T` on
//! types that contain raw pointers, bare function pointers, or fields
//! whose type names suggest FFI vtables. The unsafe trait declaration
//! signals the author is making a thread-safety claim the compiler can't
//! verify; when the type's storage is built from FFI primitives the
//! claim is exactly the kind of contract we want auditors to revisit.
//!
//! Limitation: beyond raw pointers and bare function pointers (including
//! those reached through type aliases), FFI evidence comes from a fixed list
//! of field type segment names. A project-specific wrapper name can hide that
//! evidence, so a non-finding is not proof that an unsafe `Send`/`Sync`
//! contract is sound.
//!
//! Remediation: document the ownership / threading invariant on the
//! type, or wrap the FFI primitive in a `Send + Sync`-checked
//! abstraction.
//!
//! Axis: `safety`. Risk category: `ffi_boundary`.

use crate::collector;
use crate::hir::{enclosing_owner, is_test_context};
use heur_core::wire::finding::{
    risk_category, Axis, EnclosingOwner, FindingDraft, LocalContext, Severity,
};
use rustc_hir::{self as hir, def::Res};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};

declare_lint! {
    pub UNSAFE_IMPL_SEND_SYNC,
    Warn,
    "`unsafe impl Send/Sync` on a type with raw-pointer or FFI fields needs an audited contract"
}

pub struct UnsafeImplSendSync;
impl_lint_pass!(UnsafeImplSendSync => [UNSAFE_IMPL_SEND_SYNC]);

pub const LINT_NAME: &str = "unsafe_impl_send_sync";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const AXIS: Axis = Axis::Safety;
pub const DEFAULT_CONFIDENCE: f64 = 0.70;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

impl<'tcx> LateLintPass<'tcx> for UnsafeImplSendSync {
    fn check_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx hir::Item<'tcx>) {
        if is_test_context(cx.tcx, item.owner_id.to_def_id()) {
            return;
        }
        let hir::ItemKind::Impl(impl_block) = &item.kind else {
            return;
        };
        let Some(header) = impl_block.of_trait.as_ref() else {
            return;
        };
        if header.safety != hir::Safety::Unsafe {
            return;
        }
        let trait_name = match trait_path_terminal(&header.trait_ref) {
            Some(name) => name,
            None => return,
        };
        if trait_name != "Send" && trait_name != "Sync" {
            return;
        }
        if !self_ty_has_ffi_evidence(cx, impl_block.self_ty) {
            return;
        }

        let owner = enclosing_owner(cx, item.hir_id());
        let local_context = LocalContext {
            inside_unsafe: false,
            inside_loop: false,
            inside_drop: false,
            visibility: match &owner {
                EnclosingOwner::Fn { visibility, .. }
                | EnclosingOwner::Method { visibility, .. } => (*visibility).into(),
                _ => Default::default(),
            },
            err_kind: None,
        };
        let draft = FindingDraft::new(
            LINT_NAME,
            DEFAULT_SEVERITY,
            AXIS,
            format!("`unsafe impl {trait_name}` on a type with raw-pointer / FFI fields"),
        )
        .with_help(
            "document the threading invariant on the type or hide the FFI primitive behind an audited wrapper",
        )
        .with_enclosing_owner(owner)
        .with_local_context(local_context)
        .with_batch_key("unsafe-impl-send-sync")
        .with_risk_category(risk_category::FFI_BOUNDARY);
        collector::emit_production(cx, UNSAFE_IMPL_SEND_SYNC, item.span, draft);
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[UNSAFE_IMPL_SEND_SYNC]);
    store.register_late_lint_pass(Box::new(|_| Box::new(UnsafeImplSendSync)));
}

fn trait_path_terminal<'tcx>(of_trait: &'tcx hir::TraitRef<'tcx>) -> Option<String> {
    let path = of_trait.path;
    let last = path.segments.last()?;
    Some(last.ident.name.to_string())
}

fn self_ty_has_ffi_evidence<'tcx>(cx: &LateContext<'tcx>, ty: &'tcx hir::Ty<'tcx>) -> bool {
    let Some(adt_def_id) = resolve_adt_def_id(ty) else {
        return false;
    };
    let Some(local) = adt_def_id.as_local() else {
        // Foreign type with `unsafe impl Send` is itself a strong FFI
        // signal; we still want to surface it.
        return true;
    };
    let node = cx.tcx.hir_node_by_def_id(local);
    let hir::Node::Item(item) = node else {
        return false;
    };
    match &item.kind {
        hir::ItemKind::Struct(_, _, variant) => variant_has_ffi_field(cx, variant),
        hir::ItemKind::Union(_, _, variant) => variant_has_ffi_field(cx, variant),
        hir::ItemKind::Enum(_, _, def) => def
            .variants
            .iter()
            .any(|v| variant_has_ffi_field(cx, &v.data)),
        _ => false,
    }
}

fn resolve_adt_def_id<'tcx>(ty: &'tcx hir::Ty<'tcx>) -> Option<hir::def_id::DefId> {
    let hir::TyKind::Path(qpath) = &ty.kind else {
        return None;
    };
    let hir::QPath::Resolved(_, path) = qpath else {
        return None;
    };
    match path.res {
        Res::Def(_, def_id) => Some(def_id),
        _ => None,
    }
}

fn variant_has_ffi_field<'tcx>(
    cx: &LateContext<'tcx>,
    variant: &'tcx hir::VariantData<'tcx>,
) -> bool {
    let fields = match variant {
        hir::VariantData::Struct { fields, .. } => *fields,
        hir::VariantData::Tuple(fields, _, _) => *fields,
        hir::VariantData::Unit(..) => return false,
    };
    fields.iter().any(|field| {
        let resolved = cx
            .tcx
            .type_of(field.def_id)
            .instantiate_identity()
            .skip_norm_wip();
        resolved_ty_is_ffi_evidence(cx, resolved) || field_ty_is_ffi_evidence(field.ty)
    })
}

fn resolved_ty_is_ffi_evidence<'tcx>(
    cx: &LateContext<'tcx>,
    ty: rustc_middle::ty::Ty<'tcx>,
) -> bool {
    match ty.kind() {
        rustc_middle::ty::TyKind::RawPtr(..) | rustc_middle::ty::TyKind::FnPtr(..) => true,
        rustc_middle::ty::TyKind::Adt(def, args) => {
            if cx.tcx.item_name(def.did()).as_str() == "PhantomData" {
                return false;
            }
            matches!(
                cx.tcx.item_name(def.did()).as_str(),
                "Library"
                    | "Symbol"
                    | "Container"
                    | "Vtable"
                    | "VTable"
                    | "RawHandle"
                    | "HMODULE"
                    | "HANDLE"
                    | "NonNull"
                    | "AtomicPtr"
            ) || args
                .types()
                .any(|inner| resolved_ty_is_ffi_evidence(cx, inner))
        }
        rustc_middle::ty::TyKind::Array(inner, _) | rustc_middle::ty::TyKind::Slice(inner) => {
            resolved_ty_is_ffi_evidence(cx, *inner)
        }
        rustc_middle::ty::TyKind::Ref(_, inner, _) => resolved_ty_is_ffi_evidence(cx, *inner),
        rustc_middle::ty::TyKind::Tuple(tys) => tys
            .iter()
            .any(|inner| resolved_ty_is_ffi_evidence(cx, inner)),
        _ => false,
    }
}

fn field_ty_is_ffi_evidence<'tcx>(ty: &'tcx hir::Ty<'tcx>) -> bool {
    match &ty.kind {
        hir::TyKind::Ptr(..) => true,
        hir::TyKind::FnPtr(_) => true,
        hir::TyKind::Path(qpath) => {
            let hir::QPath::Resolved(_, path) = qpath else {
                return false;
            };
            let Some(seg) = path.segments.last() else {
                return false;
            };
            let name = seg.ident.name.as_str();
            // `PhantomData<T>` records type-system ownership but stores no
            // `T`; treating its argument as an FFI field would claim storage
            // evidence that is not present.
            if name == "PhantomData" {
                return false;
            }
            // Common FFI / vtable / handle indicators.
            matches!(
                name,
                "Library"
                    | "Symbol"
                    | "Container"
                    | "Vtable"
                    | "VTable"
                    | "RawHandle"
                    | "HMODULE"
                    | "HANDLE"
                    | "NonNull"
                    | "AtomicPtr"
            ) || seg.args.is_some_and(|args| {
                args.args.iter().any(|arg| match arg {
                    hir::GenericArg::Type(inner) => field_ty_is_ffi_evidence(inner.as_unambig_ty()),
                    _ => false,
                })
            })
        }
        // Recurse into wrappers like `Option<*mut T>`, `[*mut T; N]`,
        // `*const Foo`-shaped tuple components, and reference fields whose
        // pointee carries the FFI primitive.
        hir::TyKind::Array(inner, _) => field_ty_is_ffi_evidence(inner),
        hir::TyKind::Slice(inner) => field_ty_is_ffi_evidence(inner),
        hir::TyKind::Ref(_, ty, _) => field_ty_is_ffi_evidence(ty),
        hir::TyKind::Tup(tys) => tys.iter().any(|t| field_ty_is_ffi_evidence(t)),
        _ => false,
    }
}
