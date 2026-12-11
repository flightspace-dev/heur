//! Blocking standard-library operations performed on an async executor thread.
use crate::collector;
use crate::hir::{
    enclosing_owner, is_in_drop_scope, is_in_loop_scope, is_in_unsafe_scope, is_test_context,
};
use heur_core::wire::finding::{risk_category, Axis, FindingDraft, LocalContext, Severity};
use rustc_hir::{self as hir, Node};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_middle::ty;
use std::sync::OnceLock;

declare_lint! {
    pub BLOCKING_CALL_IN_ASYNC,
    Warn,
    "blocking standard-library call in async code"
}
pub struct BlockingCallInAsync;
impl_lint_pass!(BlockingCallInAsync => [BLOCKING_CALL_IN_ASYNC]);
pub const LINT_NAME: &str = "blocking_call_in_async";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const AXIS: Axis = Axis::Correctness;
pub const DEFAULT_CONFIDENCE: f64 = 0.9;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

impl<'tcx> LateLintPass<'tcx> for BlockingCallInAsync {
    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx hir::Expr<'tcx>) {
        if expr.span.from_expansion()
            || is_test_context(cx.tcx, expr.hir_id.owner.def_id.to_def_id())
            || !in_async_context(cx, expr.hir_id)
        {
            return;
        }
        let Some(path) = callee_path(cx, expr) else {
            return;
        };
        if !is_blocking(cx, expr, &path) {
            return;
        }
        let owner = enclosing_owner(cx, expr.hir_id);
        let local_context = LocalContext {
            inside_unsafe: is_in_unsafe_scope(cx, expr.hir_id),
            inside_loop: is_in_loop_scope(cx, expr.hir_id),
            inside_drop: is_in_drop_scope(cx, expr.hir_id),
            visibility: owner.visibility().into(),
            err_kind: None,
        };
        let draft = FindingDraft::new(
            LINT_NAME,
            DEFAULT_SEVERITY,
            AXIS,
            format!("blocking `{path}` call in async code"),
        )
        .with_help("use an async API or move the blocking operation to a dedicated blocking thread")
        .with_enclosing_owner(owner)
        .with_local_context(local_context)
        .with_batch_key("blocking-call-in-async")
        .with_risk_category(risk_category::RUNTIME_CONCURRENCY);
        collector::emit_production(cx, BLOCKING_CALL_IN_ASYNC, expr.span, draft);
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[BLOCKING_CALL_IN_ASYNC]);
    store.register_late_lint_pass(Box::new(|_| Box::new(BlockingCallInAsync)));
}

fn callee_path<'tcx>(cx: &LateContext<'tcx>, expr: &hir::Expr<'tcx>) -> Option<String> {
    let def_id = match &expr.kind {
        hir::ExprKind::Call(callee, _) => match &callee.kind {
            hir::ExprKind::Path(qpath) => cx.qpath_res(qpath, callee.hir_id).opt_def_id()?,
            _ => return None,
        },
        hir::ExprKind::MethodCall(_, _, _, _) => {
            cx.typeck_results().type_dependent_def_id(expr.hir_id)?
        }
        _ => return None,
    };
    Some(cx.tcx.def_path_str(def_id))
}

fn is_blocking<'tcx>(cx: &LateContext<'tcx>, expr: &hir::Expr<'tcx>, path: &str) -> bool {
    if matches!(
        path,
        "std::io::Stdin::read_line" | "std::io::Stdin::lines" | "std::io::Stdin::read_to_string"
    ) {
        return true;
    }
    if matches!(
        path,
        "std::io::Read::read_to_string" | "std::io::BufRead::lines"
    ) {
        let receiver = match &expr.kind {
            hir::ExprKind::MethodCall(_, receiver, _, _) => Some(*receiver),
            hir::ExprKind::Call(_, args) => args.first(),
            _ => None,
        };
        if let Some(receiver) = receiver {
            if let ty::Adt(adt, _) = cx.typeck_results().expr_ty(receiver).peel_refs().kind() {
                return matches!(
                    cx.tcx.def_path_str(adt.did()).as_str(),
                    "std::io::Stdin" | "std::io::StdinLock"
                );
            }
        }
    }
    if path == "std::io::Read::read"
        || path == "std::io::Write::write"
        || path == "std::io::Write::flush"
        || path == "std::io::Seek::seek"
    {
        let receiver = match &expr.kind {
            hir::ExprKind::MethodCall(_, receiver, _, _) => Some(*receiver),
            hir::ExprKind::Call(_, args) => args.first(),
            _ => None,
        };
        if let Some(receiver) = receiver {
            if let ty::Adt(adt, _) = cx.typeck_results().expr_ty(receiver).peel_refs().kind() {
                if cx.tcx.def_path_str(adt.did()) == "std::fs::File" {
                    return true;
                }
            }
        }
    }
    path.starts_with("std::fs::")
        || path == "std::thread::sleep"
        || matches!(
            path,
            "std::net::TcpStream::connect"
                | "std::net::TcpListener::accept"
                | "std::sync::mpsc::Receiver::<T>::recv"
                | "std::process::Command::output"
                | "std::process::Command::status"
                | "std::process::Child::wait"
        )
        || configured_callees().iter().any(|callee| callee == path)
}

/// Consumers can add exact resolved DefId paths in `.heur/policy.toml`
/// (`[trigger_lists].blocking_callees`).
fn configured_callees() -> &'static [String] {
    static CALLEES: OnceLock<Vec<String>> = OnceLock::new();
    CALLEES.get_or_init(crate::hir_config::blocking_callees)
}

fn in_async_context<'tcx>(cx: &LateContext<'tcx>, id: hir::HirId) -> bool {
    for (_, node) in cx.tcx.hir_parent_iter(id) {
        match node {
            Node::Expr(expr) => {
                if let hir::ExprKind::Closure(closure) = &expr.kind {
                    if matches!(closure.kind, hir::ClosureKind::Coroutine(..)) {
                        return true;
                    }
                    if closure_is_offloaded(cx, expr.hir_id) {
                        return false;
                    }
                }
            }
            Node::Item(item) => {
                if let hir::ItemKind::Fn { sig, .. } = &item.kind {
                    return sig.header.asyncness.is_async();
                }
                return false;
            }
            Node::ImplItem(item) => {
                if let hir::ImplItemKind::Fn(sig, _) = &item.kind {
                    return sig.header.asyncness.is_async();
                }
                return false;
            }
            Node::TraitItem(item) => {
                if let hir::TraitItemKind::Fn(sig, _) = &item.kind {
                    return sig.header.asyncness.is_async();
                }
                return false;
            }
            _ => {}
        }
    }
    false
}

fn closure_is_offloaded<'tcx>(cx: &LateContext<'tcx>, id: hir::HirId) -> bool {
    for (_, node) in cx.tcx.hir_parent_iter(id) {
        if let Node::Expr(expr) = node {
            if let hir::ExprKind::Call(callee, args) = &expr.kind {
                if !args.iter().any(|arg| arg.hir_id == id) {
                    continue;
                }
                let hir::ExprKind::Path(qpath) = &callee.kind else {
                    return false;
                };
                let Some(def_id) = cx.qpath_res(qpath, callee.hir_id).opt_def_id() else {
                    return false;
                };
                let path = cx.tcx.def_path_str(def_id);
                return matches!(
                    path.as_str(),
                    "tokio::task::spawn_blocking"
                        | "tokio::task::block_in_place"
                        | "std::thread::spawn"
                        | "rayon::spawn"
                        | "rayon::scope"
                );
            }
        }
    }
    false
}
