//! Advisory for platform initializer sections and ctor/dtor hooks.
use crate::collector;
use crate::hir::{enclosing_owner, is_test_context};
use heur_core::wire::finding::{Axis, FindingDraft, Severity};
use rustc_hir::{
    self as hir,
    intravisit::{self, Visitor},
};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use std::collections::HashSet;

pub const LINT_NAME: &str = "code_before_main";
pub const DEFAULT_SEVERITY: Severity = Severity::Info;
pub const AXIS: Axis = Axis::Correctness;
pub const DEFAULT_CONFIDENCE: f64 = 0.6;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};
declare_lint! {
    pub CODE_BEFORE_MAIN,
    Warn,
    "code registered to run outside main via initializer sections or ctor/dtor",
    report_in_external_macro
}
#[derive(Default)]
pub struct CodeBeforeMain {
    attributes: crate::hir::startup::StartupAttributes,
}
impl_lint_pass!(CodeBeforeMain => [CODE_BEFORE_MAIN]);

impl<'tcx> LateLintPass<'tcx> for CodeBeforeMain {
    fn check_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx hir::Item<'tcx>) {
        if !matches!(
            item.kind,
            hir::ItemKind::Static(..) | hir::ItemKind::Fn { .. }
        ) || is_test_context(cx.tcx, item.owner_id.to_def_id())
        {
            return;
        }
        let Some(hook) = self.attributes.hook_for(cx, item) else {
            return;
        };
        let mut panic = PanicSites {
            cx,
            seen: HashSet::new(),
            found: false,
        };
        panic.inspect(item.owner_id.def_id);
        let message = if panic.found {
            format!("{hook} registers code outside main with a visible panic site")
        } else {
            format!("{hook} registers code to run outside main")
        };
        let mut draft = FindingDraft::new(LINT_NAME, DEFAULT_SEVERITY, AXIS, message)
            .with_help(
                "initialize explicitly from main so ordering and failure handling are visible",
            )
            .with_enclosing_owner(enclosing_owner(cx, item.hir_id()))
            .with_batch_key("code-before-main");
        // Stronger evidence raises risk while retaining advisory severity.
        if panic.found {
            draft = draft.with_confidence(1.0);
        }
        collector::emit_production(cx, CODE_BEFORE_MAIN, item.span.source_callsite(), draft);
    }
}

struct PanicSites<'a, 'tcx> {
    cx: &'a LateContext<'tcx>,
    seen: HashSet<hir::def_id::LocalDefId>,
    found: bool,
}
impl<'tcx> PanicSites<'_, 'tcx> {
    fn inspect(&mut self, id: hir::def_id::LocalDefId) {
        if self.seen.insert(id) {
            if let Some(body) = self.cx.tcx.hir_maybe_body_owned_by(id) {
                self.visit_expr(body.value);
            }
        }
    }
}
impl<'tcx> Visitor<'tcx> for PanicSites<'_, 'tcx> {
    fn visit_expr(&mut self, expr: &'tcx hir::Expr<'tcx>) {
        self.found |=
            crate::hir::is_unwrap_or_expect(expr) || crate::hir::is_panic_macro(self.cx, expr);
        if let hir::ExprKind::Path(hir::QPath::Resolved(_, path)) = expr.kind {
            if let Some(id) = path.res.opt_def_id().and_then(|id| id.as_local()) {
                if matches!(
                    self.cx.tcx.def_kind(id),
                    hir::def::DefKind::Fn | hir::def::DefKind::AssocFn
                ) {
                    self.inspect(id);
                }
            }
        }
        if !self.found {
            intravisit::walk_expr(self, expr);
        }
    }
}
pub fn register(store: &mut LintStore) {
    store.register_lints(&[CODE_BEFORE_MAIN]);
    store.register_late_lint_pass(Box::new(|_| Box::new(CodeBeforeMain::default())));
}
