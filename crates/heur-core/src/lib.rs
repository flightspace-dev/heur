//! `heur-core` (published on crates.io as `heur`) — stable Rust static analysis
//! orchestrator, assurance metrics, semantic advisory analysis, baseline
//! diffing, CI gate evaluator, and report renderer.
//!
//! Zero `rustc_private` dependencies: compiles and tests cleanly on stable Rust.
//! Optional compiler HIR analysis is provided by the companion `heur-hir` binary
//! over the `$HEURISTIC_RUN_DIR/hir_config.json` + `InvocationReport` wire contract.

pub mod catalog;
pub mod cfg;
pub mod cli;
pub mod clippy;
pub mod config;
pub mod frontend;
pub mod gate;
pub mod git;
pub mod init;
pub mod ledger;
pub mod lenses;
pub mod lint_contracts;
pub mod metrics;
pub mod passes;
pub mod path_identity;
pub mod sloc;
pub mod source;
pub mod wire;

/// Compatibility alias preserving `heur_core::report::*` paths across the
/// mechanical Phase 2 crate split.
pub use crate::wire as report;
