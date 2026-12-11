//! F695 anchor fixture.
//!
//! Each item below is one anchor whose expected `heur scan --format
//! json` envelope is documented in the comment above it. `verify.sh`
//! runs `cargo clean && heur scan` against this crate and asserts the
//! observed counts and weighted totals match.
//!
//! Edit policy: do NOT trim, reorder, or refactor anchors casually —
//! the verify script keys assertions to lint name + line number. Add
//! new anchors at the end of the file.
//!
//! Build command (manual / debugging):
//! ```text
//! cd heuristic-rs/fixtures/anchor
//! cargo clean
//! ../../target/debug/heur scan --format json -- cargo +nightly check
//! ```

#![allow(dead_code, unused_must_use, clippy::let_unit_value)]

use std::io;

// -----------------------------------------------------------------
// A1 — public unwrap inside `Result<(), io::Error>`. Score 16.2.
//   3 (warn) * 4 (correctness) * 1.5 (public fn) * 0.90 (conf) = 16.2.
// -----------------------------------------------------------------
pub fn anchor_a1_public_unwrap() -> Result<(), io::Error> {
    let r: Result<(), io::Error> = produce_io();
    r.unwrap();
    Ok(())
}

// Helper that produces a non-trivial `Result<(), io::Error>` — the
// `Ok(())`-returning shape would otherwise be tagged as the
// `ok_unit_return` false-positive shape and pulled out of the Tier-A
// score envelope.
fn produce_io() -> Result<(), io::Error> {
    Err(io::Error::new(io::ErrorKind::Other, "anchor"))
}

// -----------------------------------------------------------------
// A2 — nested-private unwrap = 8.64.
//   3 * 4 * 0.8 (private fn) * 0.90 = 8.64.
// Putting the fn inside a non-`pub` module makes its visibility
// resolve as `Private` rather than `PubCrate` (the bare-crate-root
// case observed empirically).
// -----------------------------------------------------------------
mod nested_private_a2 {
    use std::io;

    fn anchor_a2_nested_private_unwrap() -> Result<(), io::Error> {
        let r: Result<(), io::Error> = super::produce_io();
        r.unwrap();
        Ok(())
    }

    pub(super) fn caller() -> Result<(), io::Error> {
        anchor_a2_nested_private_unwrap()
    }
}

// Re-export so dead-code analysis stays quiet and rustc keeps the
// nested fn live for the lint pass.
pub fn a2_caller_bridge() -> Result<(), io::Error> {
    nested_private_a2::caller()
}

// -----------------------------------------------------------------
// A3 — public unwrap inside a loop scope = 21.06.
//   3 * 4 * 1.5 (public) * 1.3 (loop) * 0.90 = 21.06.
// -----------------------------------------------------------------
pub fn anchor_a3_public_loop_unwrap() -> Result<(), io::Error> {
    for _ in 0..1 {
        let r: Result<(), io::Error> = produce_io();
        r.unwrap();
    }
    Ok(())
}

// -----------------------------------------------------------------
// A4 — typed `Ok::<(), io::Error>(()).unwrap()` false-positive shape.
// Recognized after F695: confidence collapses to 0.10.
//   3 * 4 * 1.5 (public) * 0.10 = 1.8.
// The recognizer matches the turbofish form, so this finding carries
// `false_positive_shape: "ok_unit_return"`.
// -----------------------------------------------------------------
pub fn anchor_a4_typed_ok_unit_unwrap() -> Result<(), io::Error> {
    Ok::<(), io::Error>(()).unwrap();
    Ok(())
}

// -----------------------------------------------------------------
// B1 — `panic_in_drop` on a public Drop method. Score 225.
//   10 (deny) * 5 (wcet) * 3 (drop) * 1.5 (public method) * 1.0 (conf) = 225.
// Empirically the `Drop::drop` method is emitted with `Public`
// visibility regardless of the dropped type's visibility.
// -----------------------------------------------------------------
pub struct AnchorB1DropPanic;
impl Drop for AnchorB1DropPanic {
    fn drop(&mut self) {
        panic!("anchor b1");
    }
}

// -----------------------------------------------------------------
// B2 — `panic_in_drop` inside an `unsafe` block. Score 450.
//   10 * 5 * 3 (drop) * 2 (unsafe) * 1.5 (public) * 1.0 = 450.
// -----------------------------------------------------------------
pub struct AnchorB2UnsafeDropPanic;
impl Drop for AnchorB2UnsafeDropPanic {
    fn drop(&mut self) {
        // The unsafe block needs at least one unsafe operation or
        // rustc emits `unused_unsafe`. `from_utf8_unchecked` on
        // known-ASCII input is the smallest benign unsafe call.
        // SAFETY: `b"anchor"` is valid UTF-8 by construction.
        unsafe {
            let _ok = std::str::from_utf8_unchecked(b"anchor");
            panic!("anchor b2");
        }
    }
}

// -----------------------------------------------------------------
// C1 — deep_nesting at depth 6 (the verifier reads the shipped threshold).
//   3 (warn) * 2 (complexity) * 1 (pub_crate — no public bump)
//     * 0.65 (deep_nesting default conf)
//     * the production excess multiplier.
// Six nested `if` expressions emit source-visible depth 6 under
// `calculate_nesting_depth`. The exact emitted depth is pinned so
// expanded or desugared HIR cannot inflate the source-level claim;
// verify.sh asserts
// `Excess::NestingDepth { depth: 6 }` first, then the weighted score.
//
// The fn is **not** `pub` so its visibility resolves as `PubCrate`,
// which does not pick up the public bump. A `pub` deep-nesting anchor would
// still be valid under a different number, but would test a different context.
// -----------------------------------------------------------------
fn anchor_c1_deep_nesting(flag: bool) -> i32 {
    if flag {
        if flag {
            if flag {
                if flag {
                    if flag {
                        if flag {
                            return 1;
                        }
                    }
                }
            }
        }
    }
    0
}

// Keep C1 alive against rustc's dead-code analysis (private fn at
// crate root would otherwise be flagged unused, which doesn't
// affect lint emission but does add diagnostic noise).
pub fn c1_keepalive() -> i32 {
    anchor_c1_deep_nesting(false)
}

// -----------------------------------------------------------------
// S1 — end-to-end structural-counter traversal probe.
// Exercises a `?` and unwrap in let initializers, an assertion macro,
// and an unwrap below a binary comparison. Match-guard traversal is
// covered by the compiler-independent reducer tests.
// -----------------------------------------------------------------
#[cfg(feature = "shape-probe")]
pub fn structural_counter_probe() -> Option<()> {
    let _propagated = Some(())?;
    let _from_let = Some(42).unwrap();
    let _asserted = assert_eq!(1, 1);
    let _comparison = Some(42).unwrap() == 42;
    Some(())
}

// -----------------------------------------------------------------
// F1 — test-context suppression empirical anchor.
//
// Both helper fns and `#[test]` fns inside this `#[cfg(test)] mod
// tests` block must be suppressed under `cargo +nightly test
// --no-run`. Pre-F695, suppression failed because:
//   - cfg(test) is consumed by macro expansion before LateLintPass.
//   - is_test_context only inspected the item's own attrs.
//
// Post-F695: is_test_context walks the parent chain AND falls back
// to a `tests` / `test` module-name heuristic in `--test` builds.
//
// `verify.sh` runs `cargo +nightly test --no-run` against this crate
// and asserts the only emitted unwrap_in_result_fn finding lives in
// production code (the A1/A2/A3/A4 anchors above), NOT in this test
// module.
// -----------------------------------------------------------------
#[cfg(test)]
mod tests {
    use std::io;

    // Plain helper inside the cfg-test module. Pre-F695 emitted a
    // finding under `cargo test --no-run`; post-F695 the module-name
    // heuristic catches it.
    fn cfg_test_helper_unwrap_is_suppressed() -> Result<(), io::Error> {
        let r: Result<(), io::Error> = super::produce_io();
        r.unwrap();
        Ok(())
    }

    // `#[test]` fn. The `#[test]` attribute is preserved through
    // expansion as `#[rustc_test_marker]` on the wrapper fn — the
    // F695 walk-the-parent-chain check picks both up.
    #[test]
    fn test_unwrap_is_suppressed() {
        let r: Result<(), io::Error> = super::produce_io();
        let _ = r.unwrap();
    }
}

// HE1009 — suffix-shaped test modules must be suppressed, while a shipped
// module whose name merely contains `test` must keep producing findings.
// Each function has a Result unwrap so the empirical verifier can address
// the module shapes independently.
#[cfg(test)]
mod outline_tests {
    #[test]
    fn suffix_test_context_outline() -> Result<(), std::io::Error> {
        super::produce_io().unwrap();
        Ok(())
    }
}

#[cfg(test)]
mod snapshot_tests {
    #[test]
    fn suffix_test_context_snapshot() -> Result<(), std::io::Error> {
        super::produce_io().unwrap();
        Ok(())
    }
}

#[cfg(test)]
mod participant_patch_tests {
    #[test]
    fn suffix_test_context_participant_patch() -> Result<(), std::io::Error> {
        super::produce_io().unwrap();
        Ok(())
    }
}

// HE1009 round 2 — compound cfg predicates use the same conservative
// semantics in the HIR and source-text tiers. The module name intentionally
// avoids the `*_tests` fallback, so only `cfg(all(test, ...))` can classify
// its helper/items as test context.
#[cfg(all(test, feature = "test-context-production-guard"))]
mod compound_context {
    struct TestOnlyDrop;
    impl Drop for TestOnlyDrop {
        fn drop(&mut self) {
            panic!("test-only drop panic");
        }
    }

    fn compound_cfg_unwrap_is_suppressed() -> Result<(), std::io::Error> {
        super::produce_io().unwrap();
        Ok(())
    }

    #[test]
    fn compound_cfg_test_context_is_compiled() {
        let _ = TestOnlyDrop;
        let _ = compound_cfg_unwrap_is_suppressed();
    }
}

#[cfg(feature = "test-context-production-guard")]
pub mod testing_infrastructure {
    pub fn production_name_contains_test() -> Result<(), std::io::Error> {
        super::produce_io().unwrap();
        Ok(())
    }
}
