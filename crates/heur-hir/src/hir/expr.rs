//! Expression-shape predicates.
//!
//! "Given an `Expr`, does it match a specific shape?" Each predicate is a
//! structural match on `ExprKind`, optionally resolving a `DefId` via the
//! provided `LateContext` when the shape alone isn't enough (e.g. to confirm
//! a call target's item name).

use rustc_hir::{Expr, ExprKind, QPath};
use rustc_lint::LateContext;
use rustc_span::{ExpnKind, Span};

/// Whether this node was synthesized by a macro rather than written as a
/// source expression.
///
/// `Span::from_expansion()` also covers compiler desugarings such as `?` and
/// `await`, which remain source-visible operations for the shape counters.
/// Macro backtraces make the narrower distinction needed by source-structure
/// analysis: prune generated macro children while retaining compiler-lowered
/// forms of programmer-written syntax.
pub fn is_from_macro_expansion(span: Span) -> bool {
    span.macro_backtrace()
        .any(|data| matches!(data.kind, ExpnKind::Macro(..)))
}

/// Check if an expression is a method call with a specific name.
pub fn is_method_call<'tcx>(expr: &'tcx Expr<'tcx>, method_name: &str) -> bool {
    if let ExprKind::MethodCall(path, ..) = &expr.kind {
        path.ident.name.as_str() == method_name
    } else {
        false
    }
}

/// Check if an expression is `unwrap()` or `expect(..)`.
pub fn is_unwrap_or_expect<'tcx>(expr: &'tcx Expr<'tcx>) -> bool {
    matches!(&expr.kind, ExprKind::MethodCall(path, ..) if heur_core::metrics::assurance::error_swallowing::is_panic_method(path.ident.name.as_str()))
}

/// Check if an expression is a `panic!` / `unreachable!` / `unimplemented!`
/// macro call.
///
/// The lowering of these macros has changed across nightlies: a plain
/// `panic!("literal")` on recent compilers expands through
/// `std::rt::panic_fmt` / `core::panicking::panic_fmt` rather than the
/// older `core::panicking::panic`. The allowlist below covers the set of
/// item names the panic/unreachable family lowers to today.
pub fn is_panic_macro<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) -> bool {
    if let ExprKind::Call(callee, _) = &expr.kind {
        if let ExprKind::Path(QPath::Resolved(_, path)) = &callee.kind {
            if let Some(def_id) = path.res.opt_def_id() {
                let item_name = cx.tcx.item_name(def_id);
                return matches!(
                    item_name.as_str(),
                    "panic"
                        | "panic_fmt"
                        | "panic_nounwind"
                        | "panic_nounwind_fmt"
                        | "begin_panic"
                        | "unreachable"
                        | "unreachable_display"
                        | "unimplemented"
                );
            }
        }
    }
    false
}

/// Heuristic detection of heap-allocation sites — `Box::new`, `Vec::new`,
/// `Vec::with_capacity`, `String::new` / `with_capacity` / `from`,
/// `HashMap::new`, plus method-form allocations (`to_vec`, `to_string`,
/// `into_boxed_slice`, `into_boxed_str`).
///
/// Conservative allowlist; false negatives are preferable to false positives
/// for the eventual "no dynamic alloc after init" lint.
pub fn is_heap_allocation<'tcx>(cx: &LateContext<'tcx>, expr: &'tcx Expr<'tcx>) -> bool {
    if let ExprKind::Call(callee, _) = &expr.kind {
        if let ExprKind::Path(QPath::Resolved(_, path)) = &callee.kind {
            if let Some(def_id) = path.res.opt_def_id() {
                let full = cx.tcx.def_path_str(def_id);
                if matches!(
                    full.as_str(),
                    "alloc::boxed::Box::<T>::new"
                        | "alloc::vec::Vec::<T>::new"
                        | "alloc::vec::Vec::<T>::with_capacity"
                        | "alloc::string::String::new"
                        | "alloc::string::String::with_capacity"
                        | "alloc::string::String::from"
                        | "std::collections::HashMap::<K, V>::new"
                        | "std::collections::HashMap::<K, V>::with_capacity"
                ) {
                    return true;
                }
            }
        }
    }
    if let ExprKind::MethodCall(path, ..) = &expr.kind {
        return matches!(
            path.ident.name.as_str(),
            "to_vec" | "to_string" | "into_boxed_slice" | "into_boxed_str"
        );
    }
    false
}
