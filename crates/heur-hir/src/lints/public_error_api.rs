//! Advisory lint for erased error types in exported library APIs.
use crate::collector;
use crate::hir::enclosing_owner;
use heur_core::wire::finding::{Axis, FindingDraft, Severity};
use rustc_hir::{self as hir, def_id::LocalDefId};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_middle::ty::{self, Ty};
use rustc_span::Span;

pub const LINT_NAME: &str = "public_error_api";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const AXIS: Axis = Axis::Interface;
pub const DEFAULT_CONFIDENCE: f64 = 0.9;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

declare_lint! {
    pub PUBLIC_ERROR_API,
    Warn,
    "exported library API exposes an erased error type"
}
pub struct PublicErrorApi;
impl_lint_pass!(PublicErrorApi => [PUBLIC_ERROR_API]);

impl<'tcx> LateLintPass<'tcx> for PublicErrorApi {
    fn check_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx hir::Item<'tcx>) {
        if !enabled(cx) || !exported(cx, item.owner_id.def_id) {
            return;
        }
        match &item.kind {
            hir::ItemKind::Fn { .. } => self.inspect_fn(cx, item.owner_id.def_id, item.span),
            hir::ItemKind::Struct(_, _, data) | hir::ItemKind::Union(_, _, data) => {
                for field in data.fields() {
                    if exported(cx, field.def_id) {
                        self.inspect_ty(
                            cx,
                            field.def_id,
                            field.span,
                            cx.tcx
                                .type_of(field.def_id)
                                .instantiate_identity()
                                .skip_normalization(),
                        );
                    }
                }
            }
            hir::ItemKind::Enum(_, _, data) => {
                for variant in data.variants {
                    for field in variant.data.fields() {
                        if exported(cx, field.def_id) {
                            self.inspect_ty(
                                cx,
                                field.def_id,
                                field.span,
                                cx.tcx
                                    .type_of(field.def_id)
                                    .instantiate_identity()
                                    .skip_normalization(),
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn check_trait_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx hir::TraitItem<'tcx>) {
        if enabled(cx)
            && exported(cx, item.owner_id.def_id)
            && matches!(item.kind, hir::TraitItemKind::Fn(..))
        {
            self.inspect_fn(cx, item.owner_id.def_id, item.span);
        }
    }

    fn check_impl_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx hir::ImplItem<'tcx>) {
        if enabled(cx)
            && exported(cx, item.owner_id.def_id)
            && matches!(item.kind, hir::ImplItemKind::Fn(..))
        {
            self.inspect_fn(cx, item.owner_id.def_id, item.span);
        }
    }
}

impl PublicErrorApi {
    fn inspect_fn<'tcx>(&self, cx: &LateContext<'tcx>, id: LocalDefId, span: Span) {
        let sig = cx.tcx.fn_sig(id).instantiate_identity();
        let output = sig.skip_binder().output();
        self.inspect_ty(cx, id, span, output);
    }

    fn inspect_ty<'tcx>(&self, cx: &LateContext<'tcx>, id: LocalDefId, span: Span, ty: Ty<'tcx>) {
        if let Some(kind) = erased_error(cx, ty) {
            let draft = FindingDraft::new(
                LINT_NAME,
                DEFAULT_SEVERITY,
                AXIS,
                format!("exported API exposes {kind}"),
            )
            .with_help("return a named error type so callers can handle variants")
            .with_enclosing_owner(enclosing_owner(cx, cx.tcx.local_def_id_to_hir_id(id)))
            .with_batch_key("public-error-api");
            collector::emit(cx, PUBLIC_ERROR_API, span, draft);
        }
    }
}

fn enabled(cx: &LateContext<'_>) -> bool {
    use rustc_structures::CrateType;
    if !cx.tcx.crate_types().iter().any(|k| {
        matches!(
            k,
            CrateType::Rlib | CrateType::Dylib | CrateType::StaticLib | CrateType::Cdylib
        )
    }) {
        return false;
    }
    let crate_symbol = cx.tcx.crate_name(rustc_hir::def_id::LOCAL_CRATE);
    let crate_name = crate_symbol.as_str();
    !crate::hir_config::application_libraries()
        .iter()
        .any(|name| name == crate_name)
}

fn exported(cx: &LateContext<'_>, id: LocalDefId) -> bool {
    cx.tcx.effective_visibilities(()).is_exported(id)
}

fn is_boxed_dyn_error<'tcx>(cx: &LateContext<'tcx>, inner: Ty<'tcx>) -> bool {
    let ty::Dynamic(predicates, _) = inner.kind() else {
        return false;
    };
    let Some(principal) = predicates.principal() else {
        return false;
    };
    let trait_id = principal.skip_binder().def_id;
    cx.tcx.crate_name(trait_id.krate).as_str() == "core"
        && cx.tcx.def_path_str(trait_id).ends_with("error::Error")
}

fn erased_error<'tcx>(cx: &LateContext<'tcx>, ty: Ty<'tcx>) -> Option<&'static str> {
    match ty.kind() {
        ty::Adt(def, args) => {
            let crate_symbol = cx.tcx.crate_name(def.did().krate);
            let crate_name = crate_symbol.as_str();
            let name_symbol = cx.tcx.item_name(def.did());
            let name = name_symbol.as_str();
            if crate_name == "anyhow" && name == "Error" {
                return Some("anyhow::Error");
            }
            if crate_name == "eyre" && name == "Report" {
                return Some("eyre::Report");
            }
            if (crate_name == "alloc" || crate_name == "std")
                && name == "Box"
                && is_boxed_dyn_error(cx, args.type_at(0))
            {
                return Some("Box<dyn Error>");
            }
            args.types().find_map(|arg| erased_error(cx, arg))
        }
        ty::Ref(_, inner, _) => erased_error(cx, *inner),
        ty::Tuple(items) => items.iter().find_map(|item| erased_error(cx, item)),
        _ => None,
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[PUBLIC_ERROR_API]);
    store.register_late_lint_pass(Box::new(|_| Box::new(PublicErrorApi)));
}
