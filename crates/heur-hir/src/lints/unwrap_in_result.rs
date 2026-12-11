//! Flag `.unwrap()`, `.expect(..)`, and `unreachable!()` inside a
//! `Result`-returning function.
//!
//! Remediation: propagate with `?` or return an `Err(...)`.

use crate::collector;
use crate::hir::{
    classify_err_type, enclosing_owner, fn_returns_result, is_from_macro_expansion,
    is_in_drop_scope, is_in_loop_scope, is_in_unsafe_scope, is_panic_macro, is_test_context,
};
use heur_core::wire::finding::{Axis, ErrKind, FindingDraft, LocalContext, Severity};
use rustc_hir as hir;
use rustc_hir::intravisit::{self, Visitor};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_span::{ExpnKind, MacroKind, Span};
use std::collections::HashSet;

declare_lint! {
    pub UNWRAP_IN_RESULT_FN,
    Warn,
    "avoid `.unwrap()`, `.expect(..)`, or `unreachable!()` inside a `Result`-returning function"
}

pub struct UnwrapInResultFn;
impl_lint_pass!(UnwrapInResultFn => [UNWRAP_IN_RESULT_FN]);

pub const LINT_NAME: &str = "unwrap_in_result_fn";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const AXIS: Axis = Axis::Correctness;
pub const DEFAULT_CONFIDENCE: f64 = 0.90;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

enum HitKind {
    Method { method_span: Span, method: String },
    UnreachableMacro,
}

struct UnwrapFinder<'a, 'tcx> {
    cx: &'a LateContext<'tcx>,
    hits: Vec<(Span, hir::HirId, HitKind)>,
    proven: HashSet<hir::HirId>,
    seen_unreachable_spans: HashSet<Span>,
}

impl<'a, 'tcx> Visitor<'tcx> for UnwrapFinder<'a, 'tcx> {
    fn visit_nested_body(&mut self, body_id: hir::BodyId) {
        // Attribute macros can place the user's body beneath more
        // than one generated closure. `walk_expr` deliberately
        // delegates closure bodies here, so recurse explicitly
        // instead of stopping after the async-fn surface body.
        let body = self.cx.tcx.hir_body(body_id);
        self.visit_expr(body.value);
    }

    fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
        // `LateLintPass::check_fn` visits closures separately as
        // `FnKind::Closure`. When a nested closure declares its own
        // `Result` return type, `check_fn` will inspect that closure
        // body directly — do not also walk into it from the outer
        // function, which would emit a second finding for the same
        // physical `.unwrap()` / `.expect(..)` / `unreachable!()` site
        // and shift `ctx` ordinals on subsequent sites in the outer owner.
        if let hir::ExprKind::Closure(closure) = &ex.kind {
            if fn_returns_result(self.cx, closure.fn_decl) {
                return;
            }
        }
        // Attribute and bang macros can inject unwraps while locating
        // their spans at a user token. Skip the generated node but
        // continue walking so source macro arguments remain visible.
        if !is_from_macro_expansion(ex.span) {
            if let hir::ExprKind::MethodCall(path, ..) = &ex.kind {
                let method = path.ident.name.as_str();
                if matches!(method, "unwrap" | "expect") && !self.proven.contains(&ex.hir_id) {
                    self.hits.push((
                        ex.span,
                        ex.hir_id,
                        HitKind::Method {
                            method_span: path.ident.span,
                            method: method.to_string(),
                        },
                    ));
                }
            }
        } else if let Some(call_site) = unreachable_macro_callsite(self.cx, ex) {
            if self.seen_unreachable_spans.insert(call_site) {
                self.hits
                    .push((call_site, ex.hir_id, HitKind::UnreachableMacro));
            }
        }
        intravisit::walk_expr(self, ex);
    }
}

impl<'tcx> LateLintPass<'tcx> for UnwrapInResultFn {
    fn check_fn(
        &mut self,
        cx: &LateContext<'tcx>,
        _: hir::intravisit::FnKind<'tcx>,
        decl: &'tcx hir::FnDecl<'tcx>,
        body: &'tcx hir::Body<'tcx>,
        _: Span,
        def_id: hir::def_id::LocalDefId,
    ) {
        if is_test_context(cx.tcx, def_id.to_def_id()) || !fn_returns_result(cx, decl) {
            return;
        }
        let err_kind = classify_err_type(cx, decl);
        let mut find = UnwrapFinder {
            cx,
            hits: Vec::new(),
            proven: crate::hir::unwrap_proof::proven_unwraps(cx, body),
            seen_unreachable_spans: HashSet::new(),
        };
        // A native async fn's surface body is the generated coroutine closure.
        // Start at that nested body's value; `visit_nested_body` then follows
        // any further closure layers introduced by attribute macros.
        let value = match &body.value.kind {
            hir::ExprKind::Closure(closure) => cx.tcx.hir_body(closure.body).value,
            _ => body.value,
        };
        find.visit_expr(value);

        let source_map = cx.tcx.sess.source_map();
        for (span, hir_id, kind) in find.hits {
            match kind {
                HitKind::Method {
                    method_span,
                    method,
                } => {
                    // The HIR MethodCall path is authoritative about which method was
                    // invoked; expression-snippet text is not, because comments and
                    // raw identifiers can split or spell the source tokens. We still
                    // corroborate the method's *identifier span* against source: some
                    // proc macros (notably `#[tokio::main]`) give generated calls a
                    // root-context span at an unrelated source token, which structural
                    // matching alone cannot distinguish from user code. Both halves
                    // are therefore necessary, but the snippet has only this narrow
                    // provenance-checking role.
                    let Ok(method_snippet) = source_map.span_to_snippet(method_span) else {
                        continue;
                    };
                    if !source_ident_matches_method(&method_snippet, &method) {
                        continue;
                    }
                    let Ok(snippet) = source_map.span_to_snippet(span) else {
                        continue;
                    };
                    emit_unwrap_finding(cx, span, hir_id, &snippet, &err_kind);
                }
                HitKind::UnreachableMacro => {
                    let Ok(snippet) = source_map.span_to_snippet(span) else {
                        continue;
                    };
                    if !source_macro_is_unreachable(&snippet) {
                        continue;
                    }
                    emit_unreachable_finding(cx, span, hir_id, &err_kind);
                }
            }
        }
    }
}

fn is_panicking_callee<'tcx>(cx: &LateContext<'tcx>, ex: &'tcx hir::Expr<'tcx>) -> bool {
    if is_panic_macro(cx, ex) {
        return true;
    }
    if let hir::ExprKind::Call(callee, _) = &ex.kind {
        if let hir::ExprKind::Path(hir::QPath::Resolved(_, path)) = &callee.kind {
            if let Some(def_id) = path.res.opt_def_id() {
                let krate = cx.tcx.crate_name(def_id.krate);
                if matches!(krate.as_str(), "core" | "std") {
                    let def_path = cx.tcx.def_path_str(def_id);
                    if def_path.contains("panicking::") || def_path.contains("::rt::panic") {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// If `ex` is a panicking call expanded directly from a user-written
/// `unreachable!(...)` / `core::unreachable!(...)` / `std::unreachable!(...)`
/// invocation, return the user call-site span. Returns `None` for other panic
/// macros (`panic!`, `todo!`, `unimplemented!`, `assert!`) and for
/// `unreachable!()` synthesized inside another macro's expansion.
fn unreachable_macro_callsite<'tcx>(
    cx: &LateContext<'tcx>,
    ex: &'tcx hir::Expr<'tcx>,
) -> Option<Span> {
    if !is_panicking_callee(cx, ex) {
        return None;
    }
    let outermost_macro = ex
        .span
        .macro_backtrace()
        .filter(|data| matches!(data.kind, ExpnKind::Macro(MacroKind::Bang, _)))
        .last()?;
    let ExpnKind::Macro(MacroKind::Bang, name) = outermost_macro.kind else {
        return None;
    };
    if let Some(macro_def_id) = outermost_macro.macro_def_id {
        let krate = cx.tcx.crate_name(macro_def_id.krate);
        if !matches!(krate.as_str(), "core" | "std") {
            return None;
        }
        if cx.tcx.item_name(macro_def_id).as_str() != "unreachable" {
            return None;
        }
    } else if name.as_str().rsplit("::").next() != Some("unreachable") {
        return None;
    }
    let call_site = outermost_macro.call_site;
    if is_from_macro_expansion(call_site) {
        return None;
    }
    Some(call_site)
}

fn err_kind_suffix(err_kind: &ErrKind) -> String {
    match err_kind {
        ErrKind::Io => "io_result".to_string(),
        ErrKind::Custom(name) => name.clone(),
        ErrKind::Unknown => "unknown".to_string(),
        ErrKind::NotResult => "notresult".to_string(),
    }
}

fn emit_unwrap_finding<'tcx>(
    cx: &LateContext<'tcx>,
    span: Span,
    hir_id: hir::HirId,
    snippet: &str,
    err_kind: &ErrKind,
) {
    let owner = enclosing_owner(cx, hir_id);
    let local_context = LocalContext {
        inside_unsafe: is_in_unsafe_scope(cx, hir_id),
        inside_loop: is_in_loop_scope(cx, hir_id),
        inside_drop: is_in_drop_scope(cx, hir_id),
        visibility: owner.visibility().into(),
        err_kind: Some(err_kind.clone()),
    };
    let batch_key = format!("unwrap-qmark:{}", err_kind_suffix(err_kind));
    let mut draft = FindingDraft::new(
        LINT_NAME,
        DEFAULT_SEVERITY,
        AXIS,
        "avoid `.unwrap()` / `.expect(..)` inside a `Result`-returning function",
    )
    .with_help("use the `?` operator to propagate the error")
    .with_enclosing_owner(owner)
    .with_local_context(local_context)
    .with_batch_key(batch_key);
    // F691 noise watch: `Ok(()).unwrap()` is a known false-positive
    // shape (e.g. `main` glue that returns `Result<(), _>` and
    // hand-rolls a unit-result). Tag so scoring can collapse the
    // confidence to 0.10 and the noise lane can surface it.
    if is_ok_unit_unwrap(snippet) {
        draft = draft.with_false_positive_shape("ok_unit_return");
    }
    collector::emit_production(cx, UNWRAP_IN_RESULT_FN, span, draft);
}

fn emit_unreachable_finding<'tcx>(
    cx: &LateContext<'tcx>,
    span: Span,
    hir_id: hir::HirId,
    err_kind: &ErrKind,
) {
    let owner = enclosing_owner(cx, hir_id);
    let local_context = LocalContext {
        inside_unsafe: is_in_unsafe_scope(cx, hir_id),
        inside_loop: is_in_loop_scope(cx, hir_id),
        inside_drop: is_in_drop_scope(cx, hir_id),
        visibility: owner.visibility().into(),
        err_kind: Some(err_kind.clone()),
    };
    let batch_key = format!("unreachable-in-result:{}", err_kind_suffix(err_kind));
    let draft = FindingDraft::new(
        LINT_NAME,
        DEFAULT_SEVERITY,
        AXIS,
        "avoid `unreachable!()` inside a `Result`-returning function",
    )
    .with_help("return an `Err(...)` instead of panicking on an unexpected branch")
    .with_enclosing_owner(owner)
    .with_local_context(local_context)
    .with_batch_key(batch_key);
    collector::emit_production(cx, UNWRAP_IN_RESULT_FN, span, draft);
}

fn source_ident_matches_method(snippet: &str, method: &str) -> bool {
    snippet
        .trim()
        .strip_prefix("r#")
        .unwrap_or_else(|| snippet.trim())
        == method
}

fn source_macro_is_unreachable(snippet: &str) -> bool {
    let Some((prefix, _)) = snippet.split_once('!') else {
        return false;
    };
    let compact: String = prefix.chars().filter(|c| !c.is_whitespace()).collect();
    let trimmed = compact.strip_prefix("::").unwrap_or(&compact);
    matches!(
        trimmed,
        "unreachable"
            | "r#unreachable"
            | "core::unreachable"
            | "core::r#unreachable"
            | "std::unreachable"
            | "std::r#unreachable"
    )
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[UNWRAP_IN_RESULT_FN]);
    store.register_late_lint_pass(Box::new(|_| Box::new(UnwrapInResultFn)));
}

/// Recognise the `Ok(()).unwrap()` / `Ok(()).expect(...)` shape after
/// stripping whitespace. The classic false positive is a `main`-style
/// `Result<(), _>` glue function that hand-rolls a unit-result and then
/// `.unwrap()`s it: the call is structurally a no-op and the lint's
/// remediation does not apply.
///
/// Also matches the typed turbofish form `Ok::<(), io::Error>(()).unwrap()`
/// — any `Ok::<...>(())` followed by `.unwrap()` / `.expect(` is the same
/// no-op shape, regardless of the explicit error parameter.
fn is_ok_unit_unwrap(snippet: &str) -> bool {
    let no_ws: String = snippet.chars().filter(|c| !c.is_whitespace()).collect();
    let after_ok = if let Some(rest) = no_ws.strip_prefix("Ok::<") {
        // Skip the turbofish `<...>` block, accounting for nested angle
        // brackets so types like `Ok::<(), Vec<u8>>(...)` are handled.
        let mut depth = 1usize;
        let mut idx = 0usize;
        for ch in rest.chars() {
            idx += ch.len_utf8();
            match ch {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
        if depth != 0 {
            return false;
        }
        &rest[idx..]
    } else if let Some(rest) = no_ws.strip_prefix("Ok") {
        rest
    } else {
        return false;
    };
    let after_payload = match after_ok.strip_prefix("(())") {
        Some(rest) => rest,
        None => return false,
    };
    after_payload.contains(".unwrap()") || after_payload.contains(".expect(")
}

#[cfg(test)]
mod tests {
    use super::{is_ok_unit_unwrap, source_ident_matches_method, source_macro_is_unreachable};

    #[test]
    fn cited_identifier_must_name_the_structural_method() {
        assert!(source_ident_matches_method("unwrap", "unwrap"));
        assert!(source_ident_matches_method(" r#expect ", "expect"));
        assert!(!source_ident_matches_method("Ok", "unwrap"));
    }

    #[test]
    fn source_macro_recognises_unreachable_variants_only() {
        assert!(source_macro_is_unreachable("unreachable!()"));
        assert!(source_macro_is_unreachable("unreachable!(\"unexpected\")"));
        assert!(source_macro_is_unreachable("unreachable!(\"bad: {}\", x)"));
        assert!(source_macro_is_unreachable("std::unreachable!()"));
        assert!(source_macro_is_unreachable("core::unreachable!(\"x\")"));
        assert!(source_macro_is_unreachable("::std::unreachable!()"));
        assert!(source_macro_is_unreachable("::core::unreachable![]"));
        assert!(source_macro_is_unreachable(" core :: unreachable ! ()"));
        assert!(!source_macro_is_unreachable("panic!(\"boom\")"));
        assert!(!source_macro_is_unreachable("todo!()"));
        assert!(!source_macro_is_unreachable("unimplemented!()"));
        assert!(!source_macro_is_unreachable("my_macro!()"));
        assert!(!source_macro_is_unreachable("my_crate::unreachable!()"));
        assert!(!source_macro_is_unreachable("unreachable"));
    }

    #[test]
    fn ok_unit_unwrap_recognised() {
        assert!(is_ok_unit_unwrap("Ok(()).unwrap()"));
        assert!(is_ok_unit_unwrap("Ok(()) .unwrap()"));
        assert!(is_ok_unit_unwrap("Ok(()).expect(\"impossible\")"));
        assert!(is_ok_unit_unwrap("Ok( () ) . unwrap()"));
    }

    #[test]
    fn typed_ok_unit_unwrap_recognised() {
        // F695 anchor correction: the compilable form of the no-op shape
        // requires an explicit error type; the recognizer must accept it.
        assert!(is_ok_unit_unwrap("Ok::<(), io::Error>(()).unwrap()"));
        assert!(is_ok_unit_unwrap("Ok::<(),io::Error>(()).unwrap()"));
        assert!(is_ok_unit_unwrap(
            "Ok ::< () , io :: Error > ( () ) . unwrap()"
        ));
        assert!(is_ok_unit_unwrap("Ok::<(), MyErr>(()).expect(\"x\")"));
        // Nested angle brackets in the error type are still matched.
        assert!(is_ok_unit_unwrap("Ok::<(), Vec<u8>>(()).unwrap()"));
    }

    #[test]
    fn other_unwraps_not_misclassified() {
        assert!(!is_ok_unit_unwrap("ret.unwrap()"));
        assert!(!is_ok_unit_unwrap("Ok(value).unwrap()"));
        assert!(!is_ok_unit_unwrap("Ok(()).map(|x| x)"));
        assert!(!is_ok_unit_unwrap("Err(()).unwrap()"));
        // Typed Ok with non-unit payload must NOT be classified as no-op.
        assert!(!is_ok_unit_unwrap("Ok::<u32, io::Error>(0).unwrap()"));
        // Unbalanced turbofish — reject rather than match speculatively.
        assert!(!is_ok_unit_unwrap("Ok::<(), io::Error(()).unwrap()"));
    }
}
