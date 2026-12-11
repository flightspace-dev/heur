//! Advisory unbounded-channel constructor detection, scoped by consumer paths.

use crate::collector;
use crate::hir::{enclosing_owner, is_test_context};
use heur_core::wire::finding::{Axis, FindingDraft, Severity};
use rustc_hir::{self as hir, intravisit, intravisit::Visitor};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use std::sync::OnceLock;

declare_lint! {
    pub UNBOUNDED_CHANNEL,
    Warn,
    "unbounded channel constructor in a configured source path"
}

pub struct UnboundedChannel;
impl_lint_pass!(UnboundedChannel => [UNBOUNDED_CHANNEL]);

pub const LINT_NAME: &str = "unbounded_channel";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const AXIS: Axis = Axis::Correctness;
pub const DEFAULT_CONFIDENCE: f64 = 0.95;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

fn configured_paths() -> &'static [String] {
    static PATHS: OnceLock<Vec<String>> = OnceLock::new();
    PATHS.get_or_init(|| {
        crate::hir_config::unbounded_channel_paths()
            .into_iter()
            .map(|p| heur_core::path_identity::normalize(&p))
            .collect()
    })
}

fn path_is_configured(path: &str, prefixes: &[String]) -> bool {
    let path = heur_core::path_identity::normalize(path);
    prefixes.iter().any(|prefix| {
        let prefix = prefix.trim_end_matches('/');
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|tail| tail.starts_with('/'))
    })
}

fn constructor(path: &str) -> bool {
    matches!(
        path,
        "tokio::sync::mpsc::unbounded_channel"
            | "std::sync::mpsc::channel"
            | "crossbeam_channel::unbounded"
            | "futures_channel::mpsc::unbounded"
            | "futures::futures_channel::mpsc::unbounded"
            | "flume::unbounded"
    )
}

impl<'tcx> LateLintPass<'tcx> for UnboundedChannel {
    fn check_fn(
        &mut self,
        cx: &LateContext<'tcx>,
        _: hir::intravisit::FnKind<'tcx>,
        _: &'tcx hir::FnDecl<'tcx>,
        body: &'tcx hir::Body<'tcx>,
        _: rustc_span::Span,
        def_id: hir::def_id::LocalDefId,
    ) {
        if configured_paths().is_empty() || is_test_context(cx.tcx, def_id.to_def_id()) {
            return;
        }
        struct Find<'a, 'tcx> {
            cx: &'a LateContext<'tcx>,
            body: &'tcx hir::Body<'tcx>,
            hits: Vec<(rustc_span::Span, hir::HirId)>,
        }
        impl<'a, 'tcx> Visitor<'tcx> for Find<'a, 'tcx> {
            fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
                if let Some(callsite) = configured_unbounded_channel_hit(self.cx, ex, self.body) {
                    self.hits.push((callsite, ex.hir_id));
                }
                intravisit::walk_expr(self, ex);
            }
        }
        let mut find = Find {
            cx,
            body,
            hits: Vec::new(),
        };
        find.visit_expr(body.value);
        for (span, hir_id) in find.hits {
            let draft = FindingDraft::new(
                LINT_NAME,
                DEFAULT_SEVERITY,
                AXIS,
                "unbounded channel can grow without limit when producers outpace consumers",
            )
            .with_help("consider a bounded channel and an explicit backpressure policy")
            .with_enclosing_owner(enclosing_owner(cx, hir_id))
            .with_batch_key("unbounded-channel");
            collector::emit_production(cx, UNBOUNDED_CHANNEL, span, draft);
        }
    }
}

fn configured_unbounded_channel_hit<'tcx>(
    cx: &LateContext<'tcx>,
    ex: &'tcx hir::Expr<'tcx>,
    body: &'tcx hir::Body<'tcx>,
) -> Option<rustc_span::Span> {
    let hir::ExprKind::Call(callee, _) = &ex.kind else {
        return None;
    };
    let hir::ExprKind::Path(qpath) = &callee.kind else {
        return None;
    };
    let def_id = cx.qpath_res(qpath, callee.hir_id).opt_def_id()?;
    let path = cx.tcx.def_path_str(def_id);
    if !constructor(&path) {
        return None;
    }
    let callsite = ex.span.source_callsite();
    let file = cx.tcx.sess.source_map().lookup_source_file(callsite.lo());
    let rustc_span::FileName::Real(real) = &file.name else {
        return None;
    };
    let local_path = real.local_path()?;
    if !path_is_configured(&local_path.to_string_lossy(), configured_paths()) {
        return None;
    }
    (!is_receiver_unused(cx, ex, body)).then_some(callsite)
}

fn is_receiver_unused<'tcx>(
    cx: &LateContext<'tcx>,
    ex: &'tcx hir::Expr<'tcx>,
    body: &'tcx hir::Body<'tcx>,
) -> bool {
    let Some(receiver_pat) = find_receiver_pattern(cx, ex) else {
        return false;
    };
    match &receiver_pat.kind {
        hir::PatKind::Wild => true,
        hir::PatKind::Binding(_, binding_hir_id, _, _) => {
            !has_non_drop_uses(cx, *binding_hir_id, body)
        }
        _ => false,
    }
}

fn find_receiver_pattern<'tcx>(
    cx: &LateContext<'tcx>,
    ex: &'tcx hir::Expr<'tcx>,
) -> Option<&'tcx hir::Pat<'tcx>> {
    let (_, node) = cx.tcx.hir_parent_iter(ex.hir_id).next()?;
    match node {
        hir::Node::LetStmt(local) if local.init.is_some_and(|init| init.hir_id == ex.hir_id) => {
            receiver_from_let_pat(local.pat)
        }
        hir::Node::Stmt(stmt) => {
            if let hir::StmtKind::Let(local) = stmt.kind {
                if local.init.is_some_and(|init| init.hir_id == ex.hir_id) {
                    return receiver_from_let_pat(local.pat);
                }
            }
            None
        }
        _ => None,
    }
}

fn receiver_from_let_pat<'tcx>(pat: &'tcx hir::Pat<'tcx>) -> Option<&'tcx hir::Pat<'tcx>> {
    let hir::PatKind::Tuple(elements, ..) = &pat.kind else {
        return None;
    };
    if elements.len() != 2 {
        return None;
    }
    Some(&elements[1])
}

fn has_non_drop_uses<'tcx>(
    cx: &LateContext<'tcx>,
    target_id: hir::HirId,
    body: &'tcx hir::Body<'tcx>,
) -> bool {
    struct UsageFinder<'a, 'tcx> {
        cx: &'a LateContext<'tcx>,
        target_id: hir::HirId,
        has_non_drop_uses: bool,
    }

    impl<'a, 'tcx> Visitor<'tcx> for UsageFinder<'a, 'tcx> {
        fn visit_nested_body(&mut self, body_id: hir::BodyId) {
            let body = self.cx.tcx.hir_body(body_id);
            self.visit_expr(body.value);
        }

        fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
            if self.has_non_drop_uses {
                return;
            }
            if let hir::ExprKind::Path(qpath) = &ex.kind {
                if self.cx.qpath_res(qpath, ex.hir_id) == hir::def::Res::Local(self.target_id) {
                    if !is_sole_arg_of_drop(self.cx, ex) {
                        self.has_non_drop_uses = true;
                        return;
                    }
                }
            }
            intravisit::walk_expr(self, ex);
        }
    }

    let mut finder = UsageFinder {
        cx,
        target_id,
        has_non_drop_uses: false,
    };
    finder.visit_expr(body.value);
    finder.has_non_drop_uses
}

fn is_sole_arg_of_drop<'tcx>(cx: &LateContext<'tcx>, ex: &'tcx hir::Expr<'tcx>) -> bool {
    let Some((_, hir::Node::Expr(parent_expr))) = cx.tcx.hir_parent_iter(ex.hir_id).next() else {
        return false;
    };
    let hir::ExprKind::Call(callee, args) = &parent_expr.kind else {
        return false;
    };
    is_drop_callee(cx, callee) && args.len() == 1 && args[0].hir_id == ex.hir_id
}

fn is_drop_callee<'tcx>(cx: &LateContext<'tcx>, callee: &'tcx hir::Expr<'tcx>) -> bool {
    let hir::ExprKind::Path(qpath) = &callee.kind else {
        return false;
    };
    let Some(def_id) = cx.qpath_res(qpath, callee.hir_id).opt_def_id() else {
        return false;
    };
    let path = cx.tcx.def_path_str(def_id);
    path == "std::mem::drop" || path == "core::mem::drop" || path.ends_with("::mem::drop")
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[UNBOUNDED_CHANNEL]);
    store.register_late_lint_pass(Box::new(|_| Box::new(UnboundedChannel)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_paths_have_component_boundaries() {
        let paths = vec!["src/service".to_string()];
        assert!(path_is_configured("src/service/channel.rs", &paths));
        assert!(!path_is_configured("src/service_extra/channel.rs", &paths));
    }

    #[test]
    fn constructor_set_excludes_bounded_and_same_named_user_functions() {
        assert!(constructor("std::sync::mpsc::channel"));
        assert!(constructor("futures_channel::mpsc::unbounded"));
        assert!(!constructor("tokio::sync::mpsc::channel"));
        assert!(!constructor("my_crate::unbounded"));
    }
}
