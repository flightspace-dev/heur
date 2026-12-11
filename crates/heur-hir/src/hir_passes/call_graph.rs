//! Observational HIR DefId-resolved call-graph pass (`CallGraphCollect`).

use heur_core::wire::{HirCallEdge, HirFnNode};
use rustc_hir as hir;
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_span::Span;

declare_lint! {
    pub CALL_GRAPH_COLLECT,
    Warn,
    "internal marker for heuristic-rs HIR call-graph recursion analysis (not a diagnostic)"
}

pub struct CallGraphCollect;
impl_lint_pass!(CallGraphCollect => [CALL_GRAPH_COLLECT]);

impl<'tcx> LateLintPass<'tcx> for CallGraphCollect {
    fn check_fn(
        &mut self,
        cx: &LateContext<'tcx>,
        fn_kind: hir::intravisit::FnKind<'tcx>,
        _: &'tcx hir::FnDecl<'tcx>,
        body: &'tcx hir::Body<'tcx>,
        fn_span: Span,
        def_id: hir::def_id::LocalDefId,
    ) {
        if matches!(fn_kind, hir::intravisit::FnKind::Closure) {
            return;
        }
        if !heur_core::cfg::ProductionFilter::is_production_target_kind(
            &crate::collector::current_target_kind(cx),
        ) {
            return;
        }
        if crate::hir::is_test_context(cx.tcx, def_id.to_def_id()) || fn_span.from_expansion() {
            return;
        }
        let source_map = cx.tcx.sess.source_map();
        let lo = source_map.lookup_char_pos(fn_span.lo());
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

        let caller_key = crate::hir::call_graph::canonical_def_key(cx.tcx, def_id.to_def_id());
        let name = cx.tcx.def_path_str(def_id.to_def_id());
        crate::collector::record_hir_fn_node(HirFnNode {
            def_key: caller_key.clone(),
            name,
            path: path_str,
            line: lo.line,
        });

        for call in crate::hir::call_graph::collect_body_calls(cx, body) {
            if crate::hir::items::span_is_in_test_context(cx.tcx, call.span) {
                continue;
            }
            let callee_key = crate::hir::call_graph::canonical_def_key(cx.tcx, call.callee_def_id);
            let call_line = source_map.lookup_char_pos(call.span.lo()).line;
            crate::collector::record_hir_call_edge(HirCallEdge {
                caller_key: caller_key.clone(),
                callee_key,
                line: call_line,
                is_guarded: call.is_guarded,
            });
        }
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[CALL_GRAPH_COLLECT]);
    store.register_late_lint_pass(Box::new(|_| Box::new(CallGraphCollect)));
}
