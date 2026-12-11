//! Advisory: inheriting one field's API through Deref on a multi-field struct.
use crate::collector;
use crate::hir::{enclosing_owner, is_test_context};
use heur_core::wire::finding::{Axis, FindingDraft, Severity};
use rustc_hir as hir;
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_middle::ty;

pub const LINT_NAME: &str = "deref_polymorphism";
pub const DEFAULT_SEVERITY: Severity = Severity::Info;
pub const AXIS: Axis = Axis::Interface;
pub const DEFAULT_CONFIDENCE: f64 = 0.6;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};
declare_lint! { pub DEREF_POLYMORPHISM, Warn, "multi-field struct exposes one field's API via Deref" }
pub struct DerefPolymorphism;
impl_lint_pass!(DerefPolymorphism => [DEREF_POLYMORPHISM]);

impl<'tcx> LateLintPass<'tcx> for DerefPolymorphism {
    fn check_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx hir::Item<'tcx>) {
        if is_test_context(cx.tcx, item.owner_id.to_def_id()) {
            return;
        }
        let hir::ItemKind::Impl(_) = item.kind else {
            return;
        };
        let Some(trait_ref) = cx.tcx.impl_opt_trait_ref(item.owner_id.def_id) else {
            return;
        };
        let trait_ref = trait_ref.instantiate_identity().skip_normalization();
        // DerefMut inherits Target from Deref. Report once on Deref rather than
        // twice on the same type when it also exposes mutable access.
        if Some(trait_ref.def_id) != cx.tcx.lang_items().deref_trait() {
            return;
        }
        let ty::Adt(adt, args) = trait_ref.self_ty().kind() else {
            return;
        };
        if !adt.is_struct() || adt.repr().transparent() || adt.has_dtor(cx.tcx) {
            return;
        }
        let fields: Vec<_> = adt
            .non_enum_variant()
            .fields
            .iter()
            .map(|f| {
                cx.tcx
                    .normalize_erasing_regions(cx.typing_env(), f.ty(cx.tcx, *args))
            })
            .collect();
        if fields
            .iter()
            .filter(|&&field| !crate::hir::ty::is_known_zst(cx, field))
            .count()
            <= 1
        {
            return;
        }
        let Some(target) = cx
            .tcx
            .associated_items(item.owner_id.def_id)
            .in_definition_order()
            .find(|assoc| matches!(assoc.kind, ty::AssocKind::Type { .. }))
        else {
            return;
        };
        let target = cx.tcx.type_of(target.def_id).instantiate_identity();
        let target = cx.tcx.normalize_erasing_regions(cx.typing_env(), target);
        if !fields.iter().any(|&field| field == target) {
            return;
        }
        let draft = FindingDraft::new(
            LINT_NAME,
            DEFAULT_SEVERITY,
            AXIS,
            "multi-field struct dereferences to one of its fields; this can hide API inheritance",
        )
        .with_help(
            "expose the field or explicit forwarding methods; reserve Deref for pointer-like types",
        )
        .with_enclosing_owner(enclosing_owner(cx, item.hir_id()))
        .with_batch_key("deref-polymorphism");
        collector::emit_production(cx, DEREF_POLYMORPHISM, item.span, draft);
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[DEREF_POLYMORPHISM]);
    store.register_late_lint_pass(Box::new(|_| Box::new(DerefPolymorphism)));
}
