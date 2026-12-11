//! Observational HIR late passes (non-finding collectors).
//!
//! Only compiler-coverage (`analyzed_files`) and the 3 type-dependent passes
//! (`boolean_trap`, `call_graph`, `error_swallowing` wildcard discards) remain
//! in `heur-hir`; pure-syntactic SLOC, shape, and density telemetry live in
//! `heur-core::passes::t1_telemetry`.

pub mod analyzed_files;
pub mod boolean_trap;
pub mod call_graph;
pub mod error_swallowing;
