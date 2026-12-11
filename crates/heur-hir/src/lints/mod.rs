//! HIR lint implementations.
//!
//! Each submodule owns one lint and exposes a `register(&mut LintStore)`
//! function consumed by [`crate::register_lints`]. Pure-data contracts,
//! strict-mode helpers, and built-in thresholds live in
//! [`heur_core::lint_contracts`] and are re-exported here.

pub mod abstraction_without_generality;
pub mod blocking_call_in_async;
pub mod cancellation_unsafe_select;
pub mod code_before_main;
pub mod deref_polymorphism;
pub mod detached_infinite_task;
pub mod durability_drain_before_commit;
pub mod dynamic_library_handle_escape;
pub mod io_in_constructor;
pub mod panic_in_drop;
pub mod path_to_str_unwrap;
pub mod public_error_api;
pub mod sync_block_on_runtime;
pub mod unbounded_channel;
pub mod unsafe_impl_send_sync;
pub mod unwrap_in_result;

pub use heur_core::lint_contracts::{
    apply_default_demotion, apply_strict_promotion, LintContract, BUILT_IN_LINT_CONTRACTS,
    STRICT_LINT_NAMES,
};
