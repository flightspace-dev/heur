//! Observational HIR `typeck_results` wildcard-discard pass (`ErrorSwallowingTypeCollect`).

use heur_core::wire::HirWildcardDiscard;
use rustc_hir as hir;
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};

declare_lint! {
    pub ERROR_SWALLOWING_TYPE_COLLECT,
    Warn,
    "internal marker for heuristic-rs HIR error-swallowing type analysis (not a diagnostic)"
}

pub struct ErrorSwallowingTypeCollect;
impl_lint_pass!(ErrorSwallowingTypeCollect => [ERROR_SWALLOWING_TYPE_COLLECT]);

impl<'tcx> LateLintPass<'tcx> for ErrorSwallowingTypeCollect {
    fn check_stmt(&mut self, cx: &LateContext<'tcx>, stmt: &'tcx hir::Stmt<'tcx>) {
        let hir::StmtKind::Let(local) = stmt.kind else {
            return;
        };
        if !matches!(local.pat.kind, hir::PatKind::Wild) {
            return;
        }
        let Some(init) = local.init else {
            return;
        };
        if !heur_core::cfg::ProductionFilter::is_production_target_kind(
            &crate::collector::current_target_kind(cx),
        ) {
            return;
        }
        if crate::hir::is_from_macro_expansion(local.span)
            || crate::hir::is_test_context_at(cx.tcx, local.hir_id, local.span)
        {
            return;
        }
        let source_map = cx.tcx.sess.source_map();
        let lo = source_map.lookup_char_pos(local.span.lo());
        let path_str = match &lo.file.name {
            rustc_span::FileName::Real(real) => real
                .local_path()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            _ => return,
        };
        if path_str.is_empty()
            || path_str.contains("/.cargo/registry/")
            || path_str.contains("/.rustup/")
            || path_str.contains("/target/")
        {
            return;
        }
        let is_result = crate::hir::hir_expr_discards_result(cx, init);
        crate::collector::record_hir_wildcard_discard(HirWildcardDiscard {
            path: path_str,
            line: lo.line,
            col: lo.col.0,
            is_result,
        });
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[ERROR_SWALLOWING_TYPE_COLLECT]);
    store.register_late_lint_pass(Box::new(|_| Box::new(ErrorSwallowingTypeCollect)));
}
