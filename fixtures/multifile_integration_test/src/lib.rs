//! HE1070 multi-file integration-test context fixture.
//!
//! `tests_dir` lives at `src/tests/mod.rs` on disk, so its path contains a
//! `tests` directory component inside `src/`, while its HIR module name is
//! `tests_dir` (not `tests` / `test` / `*_tests`) and it is not gated by
//! `#[cfg(test)]`. Production lints (`fn_loc_warn`, `unwrap_in_result_fn`)
//! must still fire on `src/tests/mod.rs`, including under `--test`.

#![allow(dead_code, unused_must_use)]

#[path = "tests/mod.rs"]
pub mod tests_dir;
