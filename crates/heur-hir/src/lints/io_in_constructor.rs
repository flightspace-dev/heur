//! Advisory: constructors should make filesystem and network effects explicit.
//! An inline-invoked closure is part of the constructor body. Closures passed
//! elsewhere (stored, spawned, or returned) are outside this lint's scope.

use crate::collector;
use crate::hir::{enclosing_owner, is_test_context};
use heur_core::wire::finding::{Axis, FindingDraft, Severity};
use rustc_hir::{self as hir, intravisit, intravisit::Visitor};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_span::Span;

declare_lint! {
    pub IO_IN_CONSTRUCTOR,
    Warn,
    "constructor performs filesystem or network I/O"
}

pub struct IoInConstructor;
impl_lint_pass!(IoInConstructor => [IO_IN_CONSTRUCTOR]);

pub const LINT_NAME: &str = "io_in_constructor";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const AXIS: Axis = Axis::Interface;
pub const DEFAULT_CONFIDENCE: f64 = 0.8;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

impl<'tcx> LateLintPass<'tcx> for IoInConstructor {
    fn check_fn(
        &mut self,
        cx: &LateContext<'tcx>,
        _: hir::intravisit::FnKind<'tcx>,
        _: &'tcx hir::FnDecl<'tcx>,
        body: &'tcx hir::Body<'tcx>,
        _: Span,
        def_id: hir::def_id::LocalDefId,
    ) {
        if is_test_context(cx.tcx, def_id.to_def_id()) || !is_constructor(cx, def_id) {
            return;
        }
        struct Scan<'a, 'tcx> {
            cx: &'a LateContext<'tcx>,
            hits: Vec<(Span, hir::HirId)>,
        }
        impl<'a, 'tcx> Visitor<'tcx> for Scan<'a, 'tcx> {
            fn visit_expr(&mut self, expr: &'tcx hir::Expr<'tcx>) {
                if let hir::ExprKind::Closure(..) = expr.kind {
                    return;
                }
                let def_id = match &expr.kind {
                    hir::ExprKind::Call(callee, _) => match &callee.kind {
                        hir::ExprKind::Path(qpath) => {
                            self.cx.qpath_res(qpath, callee.hir_id).opt_def_id()
                        }
                        _ => None,
                    },
                    hir::ExprKind::MethodCall(..) => {
                        self.cx.typeck_results().type_dependent_def_id(expr.hir_id)
                    }
                    _ => None,
                };
                if def_id.is_some_and(|id| is_io_callee(&self.cx.tcx.def_path_str(id))) {
                    self.hits.push((expr.span.source_callsite(), expr.hir_id));
                }
                if let hir::ExprKind::Call(callee, _) = &expr.kind {
                    if let hir::ExprKind::Closure(closure) = callee.kind {
                        self.visit_expr(self.cx.tcx.hir_body(closure.body).value);
                    }
                }
                intravisit::walk_expr(self, expr);
            }
        }
        let mut scan = Scan {
            cx,
            hits: Vec::new(),
        };
        scan.visit_expr(body.value);
        for (span, id) in scan.hits {
            let draft = FindingDraft::new(
                LINT_NAME,
                DEFAULT_SEVERITY,
                AXIS,
                "constructor performs filesystem or network I/O",
            )
            .with_help("inject the I/O result or give the function an effect-bearing name")
            .with_enclosing_owner(enclosing_owner(cx, id))
            .with_batch_key("io-in-constructor");
            collector::emit_production(cx, IO_IN_CONSTRUCTOR, span, draft);
        }
    }
}

fn is_constructor<'tcx>(cx: &LateContext<'tcx>, def_id: hir::def_id::LocalDefId) -> bool {
    let hir::Node::ImplItem(method) = cx.tcx.hir_node_by_def_id(def_id) else {
        return false;
    };
    let hir::ImplItemKind::Fn(sig, _) = method.kind else {
        return false;
    };
    let parent = cx.tcx.parent(def_id.to_def_id());
    let Some(local_parent) = parent.as_local() else {
        return false;
    };
    let hir::Node::Item(item) = cx.tcx.hir_node_by_def_id(local_parent) else {
        return false;
    };
    let hir::ItemKind::Impl(impl_block) = item.kind else {
        return false;
    };
    let name = method.ident.name.as_str();
    if name == "default" {
        return impl_block.of_trait.is_some_and(|tr| {
            tr.trait_ref.path.res.opt_def_id().is_some_and(|id| {
                matches!(
                    cx.tcx.def_path_str(id).as_str(),
                    "core::default::Default" | "std::default::Default"
                )
            })
        });
    }
    if impl_block.of_trait.is_some() || !(name == "new" || name.starts_with("with_")) {
        return false;
    }
    if sig.decl.implicit_self() != hir::ImplicitSelfKind::None {
        return false;
    }
    let hir::FnRetTy::Return(output) = sig.decl.output else {
        return false;
    };
    returns_self(cx, output, impl_block.self_ty, true)
}

fn returns_self<'tcx>(
    cx: &LateContext<'tcx>,
    output: &'tcx hir::Ty<'tcx>,
    self_ty: &'tcx hir::Ty<'tcx>,
    allow_wrapper: bool,
) -> bool {
    let hir::TyKind::Path(hir::QPath::Resolved(_, path)) = output.kind else {
        return false;
    };
    if path
        .segments
        .last()
        .is_some_and(|seg| seg.ident.name.as_str() == "Self")
    {
        return true;
    }
    if let hir::TyKind::Path(hir::QPath::Resolved(_, self_path)) = self_ty.kind {
        if same_resolved_type(path, self_path) {
            return true;
        }
    }
    if !allow_wrapper {
        return false;
    }
    let Some(wrapper_id) = path.res.opt_def_id() else {
        return false;
    };
    let wrapper = cx.tcx.def_path_str(wrapper_id);
    let is_wrapper = matches!(
        wrapper.as_str(),
        "core::result::Result"
            | "std::result::Result"
            | "std::io::error::Result"
            | "std::io::Result"
            | "core::option::Option"
            | "std::option::Option"
            | "alloc::boxed::Box"
            | "std::boxed::Box"
            | "alloc::sync::Arc"
            | "std::sync::Arc"
            | "alloc::rc::Rc"
            | "std::rc::Rc"
    );
    if !is_wrapper {
        return false;
    }
    path.segments
        .last()
        .and_then(|seg| seg.args)
        .and_then(|args| {
            args.args.iter().find_map(|arg| match arg {
                hir::GenericArg::Type(ty) => Some(ty.as_unambig_ty()),
                _ => None,
            })
        })
        .is_some_and(|inner| returns_self(cx, inner, self_ty, false))
}

fn same_resolved_type<'tcx>(left: &hir::Path<'tcx>, right: &hir::Path<'tcx>) -> bool {
    if left.res.opt_def_id().is_none() || left.res.opt_def_id() != right.res.opt_def_id() {
        return false;
    }
    let left_args = left.segments.last().and_then(|seg| seg.args);
    let right_args = right.segments.last().and_then(|seg| seg.args);
    match (left_args, right_args) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.args.len() == b.args.len()
                && a.args.iter().zip(b.args).all(|(a, b)| match (a, b) {
                    (hir::GenericArg::Type(a), hir::GenericArg::Type(b)) => {
                        match (a.as_unambig_ty().kind, b.as_unambig_ty().kind) {
                            (
                                hir::TyKind::Path(hir::QPath::Resolved(_, a)),
                                hir::TyKind::Path(hir::QPath::Resolved(_, b)),
                            ) => same_resolved_type(a, b),
                            _ => false,
                        }
                    }
                    _ => false,
                })
        }
        _ => false,
    }
}

fn is_io_callee(path: &str) -> bool {
    let Some((owner, operation)) = path.rsplit_once("::") else {
        return false;
    };
    // Resolve the defining item, not merely a method name: `OpenOptions::read`
    // configures a flag while `OpenOptions::open` performs the operation.
    if matches!(owner, "std::fs::OpenOptions" | "tokio::fs::OpenOptions") {
        return operation == "open";
    }
    if matches!(owner, "std::fs::DirBuilder" | "tokio::fs::DirBuilder") {
        return operation == "create";
    }
    if path.starts_with("std::fs::") || path.starts_with("tokio::fs::") {
        return matches!(
            operation,
            "read"
                | "read_to_string"
                | "write"
                | "copy"
                | "rename"
                | "remove_file"
                | "remove_dir"
                | "remove_dir_all"
                | "create_dir"
                | "create_dir_all"
                | "read_dir"
                | "metadata"
                | "symlink_metadata"
                | "canonicalize"
                | "hard_link"
                | "symlink"
                | "set_permissions"
                | "open"
                | "create"
                | "create_new"
                | "sync_all"
                | "sync_data"
                | "set_len"
        );
    }
    if path.starts_with("std::net::") || path.starts_with("tokio::net::") {
        return matches!(
            operation,
            "connect"
                | "connect_timeout"
                | "bind"
                | "accept"
                | "send"
                | "send_to"
                | "recv"
                | "recv_from"
                | "peek"
                | "peek_from"
                | "read"
                | "write"
                | "shutdown"
                | "take_error"
        );
    }
    false
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[IO_IN_CONSTRUCTOR]);
    store.register_late_lint_pass(Box::new(|_| Box::new(IoInConstructor)));
}

#[cfg(test)]
mod tests {
    use super::is_io_callee;

    #[test]
    fn dir_builder_only_create_is_io() {
        for owner in ["std::fs::DirBuilder", "tokio::fs::DirBuilder"] {
            assert!(is_io_callee(&format!("{owner}::create")));
            assert!(!is_io_callee(&format!("{owner}::recursive")));
            assert!(!is_io_callee(&format!("{owner}::open")));
        }
        assert!(is_io_callee("tokio::fs::File::open"));
    }
}
