//! `heur-hir` — floating-nightly `rustc_private` HIR analysis companion for `heur`.
//!
//! Exposes [`register_lints`] for the `heur-hir` rustc driver binary (Mode 1
//! direct driver and Mode 2 `RUSTC_WORKSPACE_WRAPPER`), communicating with the
//! stable `heur` CLI exclusively through `$HEURISTIC_RUN_DIR/hir_config.json`
//! and `InvocationReport` wire artifacts.

#![feature(rustc_private)]
// `declare_lint!` uses defaults on rustc's `Lint` fields.
#![feature(default_field_values)]

extern crate rustc_ast;
extern crate rustc_attr_ir;
extern crate rustc_driver;
extern crate rustc_errors;
extern crate rustc_hir;
extern crate rustc_interface;
extern crate rustc_lint;
extern crate rustc_middle;
#[cfg(test)]
extern crate rustc_parse;
extern crate rustc_session;
extern crate rustc_span;
extern crate rustc_structures;

pub mod cfg_hir;
pub mod collector;
pub mod diag;
pub mod hir;
pub mod hir_config;
pub mod hir_passes;
pub mod lints;

use rustc_lint::LintStore;

/// Compile-time `rustc -vV` output captured by `build.rs`.
pub fn rustc_version_verbose() -> String {
    option_env!("HIR_BUILD_RUSTC_VERSION_VERBOSE")
        .unwrap_or("")
        .replace("\\n", "\n")
}

/// Compile-time `rustc --print sysroot` path captured by `build.rs`.
pub fn sysroot() -> &'static str {
    option_env!("HIR_BUILD_SYSROOT").unwrap_or("")
}

/// Structured version payload emitted by `heur-hir --version --json`.
pub fn driver_version() -> heur_core::wire::HirDriverVersion {
    heur_core::wire::HirDriverVersion {
        tool: "heur-hir".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        wire_schema_version: heur_core::wire::SCHEMA_VERSION,
        rustc_version_verbose: rustc_version_verbose(),
        sysroot: sysroot().to_string(),
    }
}

/// Register every lint and observational HIR pass in this crate with `LintStore`.
pub fn register_lints(store: &mut LintStore) {
    lints::cancellation_unsafe_select::register(store);
    lints::unwrap_in_result::register(store);
    lints::abstraction_without_generality::register(store);
    lints::panic_in_drop::register(store);
    lints::path_to_str_unwrap::register(store);
    lints::sync_block_on_runtime::register(store);
    lints::blocking_call_in_async::register(store);
    lints::unsafe_impl_send_sync::register(store);
    lints::durability_drain_before_commit::register(store);
    lints::detached_infinite_task::register(store);
    lints::dynamic_library_handle_escape::register(store);
    lints::code_before_main::register(store);
    lints::deref_polymorphism::register(store);
    lints::public_error_api::register(store);
    lints::io_in_constructor::register(store);
    lints::unbounded_channel::register(store);
    // Observational HIR passes (`analyzed_files` + 3 type-dependent passes).
    hir_passes::analyzed_files::register(store);
    hir_passes::boolean_trap::register(store);
    hir_passes::call_graph::register(store);
    hir_passes::error_swallowing::register(store);
}
