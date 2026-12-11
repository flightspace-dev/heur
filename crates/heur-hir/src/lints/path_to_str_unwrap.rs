//! F697 — flag `<path-like>.to_str().unwrap()` / `.expect(..)` chains.
//!
//! `Path::to_str` / `OsStr::to_str` return `Option<&str>` because not every
//! filesystem path is valid UTF-8. Production code that unwraps through
//! these adapters at a runtime boundary (command args, loader, update,
//! orchestration, rollback / compensation) panics on the first non-UTF-8
//! path the user feeds in.
//!
//! Remediation: prefer passing `Path` / `OsStr` directly into APIs that
//! accept them (`Command::arg`, `std::fs::*`), or propagate a typed error
//! when a string form is unavoidable.
//!
//! Axis: `correctness`. Risk category: `portability`. Invalid UTF-8 is a
//! recoverable input condition; this is a panic/error-handling defect, not a
//! memory- or concurrency-safety violation. The detector intentionally
//! ignores `#[cfg(test)]` items.

use crate::collector;
use crate::hir::{
    enclosing_owner, is_in_drop_scope, is_in_loop_scope, is_in_unsafe_scope, is_test_context,
};
use heur_core::wire::finding::{risk_category, Axis, FindingDraft, LocalContext, Severity};
use rustc_hir::{self as hir, intravisit, intravisit::Visitor};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_span::Span;

declare_lint! {
    pub PATH_TO_STR_UNWRAP,
    Warn,
    "`<path-like>.to_str().unwrap()` panics on non-UTF-8 paths"
}

pub struct PathToStrUnwrap;
impl_lint_pass!(PathToStrUnwrap => [PATH_TO_STR_UNWRAP]);

/// Scoring axis emitted by this lint and published by the rule catalog.
pub const AXIS: Axis = Axis::Correctness;
pub const LINT_NAME: &str = "path_to_str_unwrap";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const DEFAULT_CONFIDENCE: f64 = 0.85;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

impl<'tcx> LateLintPass<'tcx> for PathToStrUnwrap {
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

        struct Find<'a, 'tcx> {
            cx: &'a LateContext<'tcx>,
            hits: Vec<(Span, hir::HirId)>,
        }
        impl<'a, 'tcx> Visitor<'tcx> for Find<'a, 'tcx> {
            fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
                if let Some((span, id)) = match_path_to_str_unwrap(self.cx, ex) {
                    self.hits.push((span, id));
                }
                intravisit::walk_expr(self, ex);
            }
        }
        let mut find = Find {
            cx,
            hits: Vec::new(),
        };
        find.visit_expr(body.value);

        for (span, hir_id) in find.hits {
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
                "`<path-like>.to_str().unwrap()` panics on non-UTF-8 paths",
            )
            .with_help("pass `Path` / `OsStr` directly, or propagate via `?` instead of unwrap")
            .with_enclosing_owner(owner)
            .with_local_context(local_context)
            .with_batch_key("path-to-str-unwrap")
            .with_risk_category(risk_category::PORTABILITY);
            collector::emit_production(cx, PATH_TO_STR_UNWRAP, span, draft);
        }
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[PATH_TO_STR_UNWRAP]);
    store.register_late_lint_pass(Box::new(|_| Box::new(PathToStrUnwrap)));
}

/// Match the shape `<receiver>.to_str().unwrap()` / `.expect(..)` where the
/// receiver of `to_str` is a `Path` / `PathBuf` / `OsStr` / `OsString`. The
/// type check is the cheap guard against unrelated `to_str` adapters.
fn match_path_to_str_unwrap<'tcx>(
    cx: &LateContext<'tcx>,
    ex: &'tcx hir::Expr<'tcx>,
) -> Option<(Span, hir::HirId)> {
    let hir::ExprKind::MethodCall(seg, recv, _, _) = &ex.kind else {
        return None;
    };
    let name = seg.ident.name.as_str();
    if name != "unwrap" && name != "expect" {
        return None;
    }
    let hir::ExprKind::MethodCall(inner_seg, inner_recv, _, _) = &recv.kind else {
        return None;
    };
    if inner_seg.ident.name.as_str() != "to_str" {
        return None;
    }
    let inner_ty = cx.typeck_results().expr_ty_adjusted(inner_recv).peel_refs();
    let ty_str = inner_ty.to_string();
    if !is_path_like_ty(&ty_str) {
        return None;
    }
    Some((ex.span, ex.hir_id))
}

/// True for the closed set of std path / OS-string types whose `to_str`
/// returns `Option<&str>`, plus common wrappers (`Cow<_, Path>`,
/// `Box<Path>`, etc.) that auto-deref to one of those types.
///
/// F699 Phase 6 — pre-F699 this was an exact-string match against
/// the four canonical names. That misses real usages: `Cow<'_, Path>`
/// printed as the qualified type name, `Box<PathBuf>` after a
/// `.to_str()` deref, and crate-aliased paths printed with the
/// alias prefix. The widened check uses identifier-bounded
/// containment so wrapper types are caught while unrelated types
/// (`HashMap`, `String`, …) still reject.
///
/// The bounded check is required: a naive `ty_str.contains("Path")`
/// would match `PathBuf` (good) AND `LookupPath` and `XPath` (bad).
fn is_path_like_ty(ty_str: &str) -> bool {
    const NAMES: &[&str] = &["Path", "PathBuf", "OsStr", "OsString"];
    NAMES.iter().any(|name| has_identifier_token(ty_str, name))
}

/// Identifier-bounded substring check: `name` appears in `ty_str`
/// with non-identifier characters (or string boundaries) on each
/// side. Keeps `PathBuf` distinct from `LookupPathBuf` while still
/// matching wrapper types like `std::borrow::Cow<'_, std::path::Path>`.
fn has_identifier_token(haystack: &str, name: &str) -> bool {
    let bytes = haystack.as_bytes();
    let pat = name.as_bytes();
    if pat.is_empty() || bytes.len() < pat.len() {
        return false;
    }
    let mut i = 0usize;
    while i + pat.len() <= bytes.len() {
        if &bytes[i..i + pat.len()] == pat {
            let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let after = i + pat.len();
            let right_ok = after == bytes.len() || !is_ident_byte(bytes[after]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphanumeric()
}

#[cfg(test)]
mod tests {
    use super::is_path_like_ty;

    #[test]
    fn recognises_std_path_types() {
        assert!(is_path_like_ty("std::path::Path"));
        assert!(is_path_like_ty("std::path::PathBuf"));
        assert!(is_path_like_ty("std::ffi::OsStr"));
        assert!(is_path_like_ty("std::ffi::OsString"));
    }

    #[test]
    fn rejects_unrelated_types() {
        assert!(!is_path_like_ty("std::collections::HashMap"));
        assert!(!is_path_like_ty("&str"));
        assert!(!is_path_like_ty("String"));
    }

    /// F699 Phase 6 — wrapper types containing one of the path
    /// names should be recognised. Pre-F699 this missed real
    /// boundary code that handed off `Cow<Path>` / `Box<PathBuf>` /
    /// `Arc<OsStr>` and unwrapped through `to_str().unwrap()`.
    #[test]
    fn recognises_wrapper_types() {
        assert!(is_path_like_ty("std::borrow::Cow<'_, std::path::Path>"));
        assert!(is_path_like_ty("std::boxed::Box<std::path::PathBuf>"));
        assert!(is_path_like_ty("std::sync::Arc<std::ffi::OsStr>"));
        assert!(is_path_like_ty("std::rc::Rc<std::ffi::OsString>"));
        assert!(is_path_like_ty("Cow<'a, Path>"));
        assert!(is_path_like_ty("Box<PathBuf>"));
    }

    /// F699 Phase 6 — identifier boundary keeps unrelated names
    /// containing the substring `Path` (e.g. `LookupPathBuf`,
    /// `XPath`) from matching. `PathBuf` is a distinct identifier
    /// token and must still match.
    #[test]
    fn rejects_substring_collisions() {
        assert!(!is_path_like_ty("LookupPathBuilder"));
        assert!(!is_path_like_ty("XPath"));
        assert!(!is_path_like_ty("OsStringer"));
        // But the genuine type still matches.
        assert!(is_path_like_ty("PathBuf"));
        assert!(is_path_like_ty("foo::OsString"));
    }
}
