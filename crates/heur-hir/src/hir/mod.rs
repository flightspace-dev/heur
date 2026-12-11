//! HIR primitives layer.
//!
//! Topic-specific submodules, each answering one narrow question about a
//! HIR node. No single file accretes unrelated helpers.
//!
//!   - [`expr`] — expression-shape predicates (method calls, panic macros,
//!     unwrap/expect, heap allocations).
//!   - [`control_flow`] — structural counters and loop-bound detection
//!     (nesting depth, return/statement/assertion counts, visible bounds).
//!   - [`ty`] — function-signature and type-level introspection.
//!   - [`items`] — item-level metadata (drop impls, test context).
//!
//! Everything here is pure — no filesystem, no git, no output formatting.
//! Non-HIR concerns belong in sibling crate modules (`report`, `sloc`,
//! `metrics`, `baseline`, `gate`, `format`, ...).
//!
//! Re-exports flatten the public surface so callers write `crate::hir::foo`
//! without caring which topic file hosts `foo`. Use `crate::hir::expr::foo`
//! only when you need to be specific about the topic.

pub mod call_args;
pub mod call_graph;
pub mod control_flow;
pub mod expr;
pub mod items;
pub mod scope;
pub mod startup;
pub mod ty;
pub mod unwrap_proof;

pub use control_flow::{
    analyze_body, calculate_nesting_depth, count_assertion_sites, count_cyclomatic_complexity,
    count_explicit_returns, count_question_marks, count_statements, count_unwrap_expect,
    has_visible_bound, ControlFlowMetrics,
};
pub use expr::{
    is_from_macro_expansion, is_heap_allocation, is_method_call, is_panic_macro,
    is_unwrap_or_expect,
};
pub use items::{
    enclosing_fn_visibility, is_drop_impl_method, is_test_context, is_test_context_at,
};
pub use scope::{
    enclosing_owner, has_enclosing_fn, is_desugared_async_fn_body, is_in_drop_scope,
    is_in_loop_scope, is_in_unsafe_scope, is_unsafe_fn_owner, owner_def_path,
};
pub use ty::{
    classify_err_type, fn_returns_result, hir_expr_discards_result, is_indirect_call_ty,
    middle_ty_is_result, signature_complexity, SignatureComplexity,
};
