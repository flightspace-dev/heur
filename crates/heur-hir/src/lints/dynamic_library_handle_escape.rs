//! F697 — flag `Library::new(..)` plus a symbol-derived call where the
//! library handle is stored separately and storage failure is ignored.
//!
//! Shape we surface:
//!
//! ```text
//! let library = Library::new(path)?;
//! let plugin = library.get::<...>(b"create")?;
//! if let Ok(mut lib) = self.loaded_libraries.lock() { ... }
//! // missing else branch — library handle silently dropped on poisoning
//! ```
//!
//! When the `Library` handle isn't visibly retained alongside the plugin
//! object, an unloaded library can leave dangling code pointers behind.
//!
//! Detection is structural and conservative: we fire when a fn body
//! contains
//!
//! - a call whose callee resolves to `*::Library::new`, AND
//! - a `lock()` followed by `if let Ok(..)` / `if let Err(..)` without a
//!   matching else / fallback branch, AND
//! - the fn lives in a module path that suggests dynamic loading
//!   (`loader`, `plugin`, `dylib`, `library`).
//!
//! Limitation: `Library::new`, `lock`, and the loader-module hints are
//! recognised from path or method segment names. Type aliases and helper
//! functions can hide any of those names, so a non-finding is not a lifetime
//! proof.
//!
//! Axis: `safety`. Risk category: `resource_lifecycle`.

use crate::collector;
use crate::hir::{
    enclosing_owner, is_in_drop_scope, is_in_loop_scope, is_in_unsafe_scope, is_test_context,
};
use heur_core::wire::finding::{risk_category, Axis, FindingDraft, LocalContext, Severity};
use rustc_hir::{self as hir, intravisit, intravisit::Visitor};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_span::Span;

declare_lint! {
    pub DYNAMIC_LIBRARY_HANDLE_ESCAPE,
    Warn,
    "library handle storage may be skipped on lock failure — dynamic library can unload while plugin code is live"
}

pub struct DynamicLibraryHandleEscape;
impl_lint_pass!(DynamicLibraryHandleEscape => [DYNAMIC_LIBRARY_HANDLE_ESCAPE]);

pub const LINT_NAME: &str = "dynamic_library_handle_escape";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const AXIS: Axis = Axis::Safety;
pub const DEFAULT_CONFIDENCE: f64 = 0.75;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

const LOADER_MODULE_HINTS: &[&str] = &["loader", "plugin", "dylib", "library", "ffi", "extension"];

impl<'tcx> LateLintPass<'tcx> for DynamicLibraryHandleEscape {
    fn check_fn(
        &mut self,
        cx: &LateContext<'tcx>,
        _: hir::intravisit::FnKind<'tcx>,
        _: &'tcx hir::FnDecl<'tcx>,
        body: &'tcx hir::Body<'tcx>,
        _: Span,
        def_id: hir::def_id::LocalDefId,
    ) {
        if is_test_context(cx.tcx, def_id.to_def_id()) {
            return;
        }
        let owner_path = cx.tcx.def_path_str(def_id.to_def_id());
        if !owner_path
            .split("::")
            .any(|seg| LOADER_MODULE_HINTS.contains(&seg))
        {
            return;
        }

        struct Scan {
            saw_library_new: bool,
            partial_lock_branch: Option<(Span, hir::HirId)>,
        }
        impl<'tcx> Visitor<'tcx> for Scan {
            fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
                if expr_is_library_new(ex) {
                    self.saw_library_new = true;
                }
                if let Some((s, id)) = expr_is_partial_lock_branch(ex) {
                    if self.partial_lock_branch.is_none() {
                        self.partial_lock_branch = Some((s, id));
                    }
                }
                intravisit::walk_expr(self, ex);
            }
        }
        let mut scan = Scan {
            saw_library_new: false,
            partial_lock_branch: None,
        };
        scan.visit_expr(body.value);

        if !scan.saw_library_new {
            return;
        }
        let Some((span, hir_id)) = scan.partial_lock_branch else {
            return;
        };

        let owner = enclosing_owner(cx, hir_id);
        let local_context = LocalContext {
            inside_unsafe: is_in_unsafe_scope(cx, hir_id),
            inside_loop: is_in_loop_scope(cx, hir_id),
            inside_drop: is_in_drop_scope(cx, hir_id),
            visibility: owner.visibility().into(),
            err_kind: None,
        };
        let draft = FindingDraft::new(
            LINT_NAME,
            DEFAULT_SEVERITY,
            AXIS,
            "library handle storage may be skipped on lock failure — dynamic library can unload while plugin code is live",
        )
        .with_help(
            "co-locate the `Arc<Library>` with the trait object so the lifetime is structurally enforced, or fail hard on lock poisoning",
        )
        .with_enclosing_owner(owner)
        .with_local_context(local_context)
        .with_batch_key("dynamic-library-handle-escape")
        .with_risk_category(risk_category::RESOURCE_LIFECYCLE);
        collector::emit_production(cx, DYNAMIC_LIBRARY_HANDLE_ESCAPE, span, draft);
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[DYNAMIC_LIBRARY_HANDLE_ESCAPE]);
    store.register_late_lint_pass(Box::new(|_| Box::new(DynamicLibraryHandleEscape)));
}

fn expr_is_library_new<'tcx>(ex: &'tcx hir::Expr<'tcx>) -> bool {
    let hir::ExprKind::Call(callee, _) = &ex.kind else {
        return false;
    };
    let hir::ExprKind::Path(qpath) = &callee.kind else {
        return false;
    };
    let last_two = match qpath {
        hir::QPath::Resolved(_, path) => {
            let segs = path.segments;
            if segs.len() < 2 {
                return false;
            }
            (
                segs[segs.len() - 2].ident.name.to_string(),
                segs[segs.len() - 1].ident.name.to_string(),
            )
        }
        hir::QPath::TypeRelative(self_ty, seg) => {
            let hir::TyKind::Path(hir::QPath::Resolved(_, path)) = &self_ty.kind else {
                return false;
            };
            let Some(last) = path.segments.last() else {
                return false;
            };
            (last.ident.name.to_string(), seg.ident.name.to_string())
        }
    };
    last_two.0 == "Library" && last_two.1 == "new"
}

/// `if let Ok(..) = something.lock() { ... }` (or `Err(..)`) with no
/// `else` branch is the canonical "skip storage when lock is poisoned"
/// shape. We return the span of the `if let` so the diagnostic points at
/// the missing-else site rather than the `Library::new` call.
fn expr_is_partial_lock_branch<'tcx>(ex: &'tcx hir::Expr<'tcx>) -> Option<(Span, hir::HirId)> {
    let hir::ExprKind::If(cond, _, else_expr) = &ex.kind else {
        return None;
    };
    if else_expr.is_some() {
        return None;
    }
    let hir::ExprKind::Let(let_expr) = &cond.kind else {
        return None;
    };
    if !lock_call_in_init(let_expr.init) {
        return None;
    }
    Some((ex.span, ex.hir_id))
}

fn lock_call_in_init<'tcx>(ex: &'tcx hir::Expr<'tcx>) -> bool {
    struct Find {
        saw_lock: bool,
    }
    impl<'tcx> Visitor<'tcx> for Find {
        fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
            if let hir::ExprKind::MethodCall(seg, _, _, _) = &ex.kind {
                if matches!(
                    seg.ident.name.as_str(),
                    "lock" | "try_lock" | "write" | "read"
                ) {
                    self.saw_lock = true;
                }
            }
            intravisit::walk_expr(self, ex);
        }
    }
    let mut f = Find { saw_lock: false };
    f.visit_expr(ex);
    f.saw_lock
}
