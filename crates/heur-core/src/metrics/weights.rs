//! Scoring weights for the risk-weighted finding score.
//!
//! Five multiplicative components:
//!
//! ```text
//! risk = severity_weight * axis_weight * context_multiplier
//!      * confidence_weight * excess_multiplier
//! ```
//!
//! The weights live in one module so an auditor can read them all at once,
//! and so future tuning is a single-file diff. The defaults reflect the
//! agreed starting point; when we surface these in a config file later,
//! `WeightTable` is the struct that gets serialised.

use crate::report::finding::{
    Axis, EnclosingOwner, Excess, Finding, LocalContext, Severity, VisibilityKind,
    VisibilityKindOption,
};

/// Severity → weight.
///
/// Deny-level findings are intentionally ten times a warn because they
/// represent something the baseline / gate slice will never allow to be
/// offset by unrelated cleanup. Info-level findings stay near zero so they
/// can be flipped on safely without swamping the score.
pub const fn severity_weight(s: Severity) -> f64 {
    match s {
        Severity::Deny => 10.0,
        Severity::Warn => 3.0,
        Severity::Info => 1.0,
    }
}

/// Axis → weight.
///
/// WCET and safety tie at the top (process-abort and memory/concurrency
/// risk) with correctness just below. Interface is a mid-weight axis
/// reserved for later lints on public-API shape. Complexity is the lowest
/// weight — it's a refactor signal, not a correctness problem, and
/// weighting it below correctness keeps "a thousand deep-nesting nits"
/// from drowning out a single `panic_in_drop`.
pub const fn axis_weight(a: Axis) -> f64 {
    match a {
        Axis::Wcet => 5.0,
        Axis::Safety => 5.0,
        Axis::Correctness => 4.0,
        Axis::Interface => 3.0,
        Axis::Complexity => 2.0,
    }
}

/// Multiplier applied to `severity * axis` based on where the finding sits.
///
/// The multipliers compose multiplicatively: a public `unsafe` Drop method
/// picks up `3 * 2 * 1.5 = 9`× on top of the base weight. That deliberately
/// stacks hard for the rare intersections where we really want attention.
///
/// Per the Slice A decision the "public API" bump applies only to findings
/// whose enclosing owner is `Fn` or `Method` with `Public` visibility.
/// `Static`, `Const`, `Item`, and file-level findings never pick up the
/// public bump in v1 — those are not semantically "public API" in the way
/// an exported function is.
///
/// The "private leaf / helper" discount is applied to every private
/// `Fn`/`Method`. Identifying "leaf" would need a call graph; until that
/// lands, blanket-discounting private fns is consistent with the intent
/// (private helpers are cheaper to refactor than public contracts).
pub fn context_multiplier(owner: Option<&EnclosingOwner>, ctx: &LocalContext) -> f64 {
    let mut m = 1.0;
    if ctx.inside_drop {
        m *= 3.0;
    }
    if ctx.inside_unsafe {
        m *= 2.0;
    }
    if ctx.inside_loop {
        m *= 1.3;
    }

    match public_visibility_kind(owner, ctx) {
        Some(VisibilityKind::Public) => m *= 1.5,
        Some(VisibilityKind::Private) => m *= 0.8,
        _ => {}
    }
    m
}

/// Resolve the visibility we use for the public/private multipliers.
///
/// Per the Slice A rules: only `Fn` and `Method` owners contribute. We
/// prefer the owner's visibility; falling back to `LocalContext.visibility`
/// is a last resort if the owner didn't populate it.
fn public_visibility_kind(
    owner: Option<&EnclosingOwner>,
    ctx: &LocalContext,
) -> Option<VisibilityKind> {
    let fn_or_method_vis = match owner? {
        EnclosingOwner::Fn { visibility, .. } => Some(*visibility),
        EnclosingOwner::Method { visibility, .. } => Some(*visibility),
        _ => None,
    };
    if let Some(v) = fn_or_method_vis {
        return Some(v);
    }
    match ctx.visibility {
        VisibilityKindOption::Public => Some(VisibilityKind::Public),
        VisibilityKindOption::PubCrate => Some(VisibilityKind::PubCrate),
        VisibilityKindOption::Private => Some(VisibilityKind::Private),
        VisibilityKindOption::Unknown => None,
    }
}

/// Per-lint default confidence used when a finding does not carry an
/// explicit `confidence` field. These are asserted defaults, not calibrated
/// estimates. Their corpus-visible effects are pinned by
/// `scripts/verify_corpus_expectations.py`; structural complexity lints are
/// intentionally scored below high-confidence correctness/safety lints.
///
/// A `false_positive_shape` short-circuits all of this and collapses
/// confidence to `0.10` so the noise-watch lane can recover the cost
/// without inflating the score.
pub fn confidence_weight(f: &Finding) -> f64 {
    if f.false_positive_shape.is_some() {
        return 0.10;
    }
    if let Some(c) = f.confidence {
        return c;
    }
    match f.lint.0.as_str() {
        crate::lint_contracts::code_before_main::LINT_NAME => {
            crate::lint_contracts::code_before_main::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::deref_polymorphism::LINT_NAME => {
            crate::lint_contracts::deref_polymorphism::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::panic_in_drop::LINT_NAME => {
            crate::lint_contracts::panic_in_drop::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::unwrap_in_result::LINT_NAME => {
            crate::lint_contracts::unwrap_in_result::DEFAULT_CONFIDENCE
        }
        // F699 Phase 2a — explicit confidence for the F697 operational-risk
        // and portability detectors. Without these arms the lints fall
        // through to the generic 0.60 default, which underweights precise
        // findings (e.g. a `block_on_runtime` hit is a real evidence
        // point, not a 60-confident guess). Asserted ordering (the corpus
        // expectation harness makes changes to these constants visible):
        //
        // - `path_to_str_unwrap`: exact-string type match → high confidence.
        // - `sync_block_on_runtime`: named-method match → high confidence
        //   (Tokio assumption is documented in the rule catalog).
        // - `dynamic_library_handle_escape`: pattern-specific but precise
        //   when it fires.
        // - `unsafe_impl_send_sync`: heuristic field-name evidence — kept
        //   below the precise detectors above.
        // - `detached_infinite_task`: pattern-shape match with a few
        //   moving parts; medium-high.
        // - `durability_drain_before_commit`: module-name hint plus
        //   ordering — keep below the type/method-precise detectors.
        crate::lint_contracts::path_to_str_unwrap::LINT_NAME => {
            crate::lint_contracts::path_to_str_unwrap::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::blocking_call_in_async::LINT_NAME => {
            crate::lint_contracts::blocking_call_in_async::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::sync_block_on_runtime::LINT_NAME => {
            crate::lint_contracts::sync_block_on_runtime::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::unbounded_channel::LINT_NAME => {
            crate::lint_contracts::unbounded_channel::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::dynamic_library_handle_escape::LINT_NAME => {
            crate::lint_contracts::dynamic_library_handle_escape::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::unsafe_impl_send_sync::LINT_NAME => {
            crate::lint_contracts::unsafe_impl_send_sync::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::detached_infinite_task::LINT_NAME => {
            crate::lint_contracts::detached_infinite_task::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::cancellation_unsafe_select::LINT_NAME => {
            crate::lint_contracts::cancellation_unsafe_select::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::durability_drain_before_commit::LINT_NAME => {
            crate::lint_contracts::durability_drain_before_commit::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::public_error_api::LINT_NAME => {
            crate::lint_contracts::public_error_api::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::deep_nesting::LINT_NAME => {
            crate::lint_contracts::deep_nesting::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::fn_loc_warn::LINT_NAME => {
            crate::lint_contracts::fn_loc_warn::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::file_loc_warn::LINT_NAME => {
            crate::lint_contracts::file_loc_warn::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::io_in_constructor::LINT_NAME => {
            crate::lint_contracts::io_in_constructor::DEFAULT_CONFIDENCE
        }
        crate::lint_contracts::abstraction_without_generality::SINGLE_IMPL_NAME
        | crate::lint_contracts::abstraction_without_generality::PASS_THROUGH_NAME => {
            crate::lint_contracts::abstraction_without_generality::DEFAULT_CONFIDENCE
        }
        _ => 0.60,
    }
}

/// Excess multiplier — scales risk by how far past the lint's threshold a
/// finding sits. Findings without a quantified excess (or lints that don't
/// emit one) score `1.0`, preserving the pre-F691 weighting.
///
/// Caps:
///
/// - `NestingDepth`: linear in depth-over-threshold ratio, capped at 3.0.
///   Hits 2.0 at 2× threshold and the 3.0 cap by 3× threshold.
/// - `FnSloc`: `1 + 0.5 * log2(actual / threshold)`, capped at 2.5. Hits 1.5
///   at 2× threshold, 2.0 at 4× threshold, and the 2.5 cap at 8× threshold.
/// - `FileSloc`: `1 + 0.25 * log2(actual / threshold)`, capped at 1.8.
///   Hits 1.25 at 2× threshold, 1.8 at ~25× threshold. The shallower
///   curve reflects that a 1500-SLOC file is not 5× as dangerous as a
///   500-SLOC file in the way that a 16-deep nest is dangerous.
pub fn excess_multiplier(excess: Option<&Excess>) -> f64 {
    match excess {
        None => 1.0,
        Some(Excess::NestingDepth { depth, threshold }) => {
            if *threshold == 0 {
                return 1.0;
            }
            let raw = 1.0 + (depth.saturating_sub(*threshold)) as f64 / *threshold as f64;
            raw.min(3.0)
        }
        Some(Excess::FnSloc { actual, threshold }) => log2_excess(*actual, *threshold, 0.5, 2.5),
        Some(Excess::FileSloc { actual, threshold }) => log2_excess(*actual, *threshold, 0.25, 1.8),
    }
}

fn log2_excess(actual: u32, threshold: u32, slope: f64, cap: f64) -> f64 {
    if threshold == 0 || actual <= threshold {
        return 1.0;
    }
    let ratio = actual as f64 / threshold as f64;
    (1.0 + slope * ratio.log2()).min(cap)
}

/// Compute the risk weight for a finding. Pure function over the finding
/// schema — intentionally side-effect-free so tests can cover it without
/// a full `RunReport`.
pub fn risk_weight(f: &Finding) -> f64 {
    severity_weight(f.severity)
        * axis_weight(f.axis)
        * context_multiplier(f.enclosing_owner.as_ref(), &f.local_context)
        * confidence_weight(f)
        * excess_multiplier(f.excess.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::finding::{
        BaselineStatus, BatchKey, Finding, ImplKind, LintName, LocalContext, SpanRange,
        VisibilityKind,
    };

    fn blank_finding() -> Finding {
        Finding {
            scope: Default::default(),
            schema_version: crate::report::SCHEMA_VERSION,
            id: "test".into(),
            reconciliation_keys: vec![],
            crate_name: None,
            target_kind: None,
            lint: LintName::new("test"),
            severity: Severity::Warn,
            axis: Axis::Correctness,
            path: "foo.rs".into(),
            line: 1,
            col: 1,
            span: SpanRange {
                start: (1, 1),
                end: (1, 2),
            },
            snippet: None,
            message: "m".into(),
            enclosing_owner: None,
            local_context: LocalContext::default(),
            remediation: None,
            baseline_status: BaselineStatus::Unbaselined,
            first_seen: None,
            batch_key: Some(BatchKey::new("b")),
            // Pin confidence so context-multiplier tests below stay focused
            // on severity × axis × context. Excess defaults to None → 1.0.
            excess: None,
            confidence: Some(1.0),
            false_positive_shape: None,
            risk_category: None,
            evidence: None,
        }
    }

    #[test]
    fn base_risk_is_severity_times_axis() {
        let f = blank_finding();
        // warn * correctness = 3 * 4 = 12
        assert_eq!(risk_weight(&f), 12.0);
    }

    #[test]
    fn inside_drop_triples_risk() {
        let mut f = blank_finding();
        f.local_context.inside_drop = true;
        assert_eq!(risk_weight(&f), 12.0 * 3.0);
    }

    #[test]
    fn public_fn_bumps_by_one_point_five() {
        let mut f = blank_finding();
        f.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "foo::bar".into(),
            visibility: VisibilityKind::Public,
        });
        assert_eq!(risk_weight(&f), 12.0 * 1.5);
    }

    #[test]
    fn private_fn_discounts_by_zero_point_eight() {
        let mut f = blank_finding();
        f.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "foo::bar".into(),
            visibility: VisibilityKind::Private,
        });
        assert!((risk_weight(&f) - 12.0 * 0.8).abs() < 1e-9);
    }

    #[test]
    fn static_owner_never_triggers_public_multiplier() {
        let mut f = blank_finding();
        f.enclosing_owner = Some(EnclosingOwner::Static { path: "FOO".into() });
        // Even though statics can be `pub`, Slice A specifies the
        // multiplier applies only to Fn/Method. Weight stays unchanged.
        assert_eq!(risk_weight(&f), 12.0);
    }

    #[test]
    fn confidence_defaults_match_per_lint_table() {
        let table = [
            ("panic_in_drop", 1.00),
            ("unwrap_in_result_fn", 0.90),
            // F699 Phase 2a — F697 operational-risk detectors have
            // explicit defaults rather than the 0.60 fallback.
            ("path_to_str_unwrap", 0.85),
            ("sync_block_on_runtime", 0.80),
            ("dynamic_library_handle_escape", 0.75),
            ("unsafe_impl_send_sync", 0.70),
            ("detached_infinite_task", 0.70),
            ("durability_drain_before_commit", 0.65),
            ("deep_nesting", 0.65),
            ("fn_loc_warn", 0.40),
            ("file_loc_warn", 0.35),
            ("some_unknown_lint", 0.60),
        ];
        for (lint, expected) in table {
            let mut f = blank_finding();
            f.lint = LintName::new(lint);
            f.confidence = None; // exercise the default arm
            assert!(
                (confidence_weight(&f) - expected).abs() < 1e-9,
                "lint {lint}: got {} want {expected}",
                confidence_weight(&f)
            );
        }
    }

    #[test]
    fn explicit_confidence_overrides_lint_default() {
        let mut f = blank_finding();
        f.lint = LintName::new("deep_nesting");
        f.confidence = Some(0.42);
        assert!((confidence_weight(&f) - 0.42).abs() < 1e-9);
    }

    #[test]
    fn false_positive_shape_collapses_confidence_to_one_tenth() {
        let mut f = blank_finding();
        f.lint = LintName::new("unwrap_in_result_fn");
        f.confidence = Some(0.95);
        f.false_positive_shape = Some("ok_unit_return".into());
        assert!((confidence_weight(&f) - 0.10).abs() < 1e-9);
    }

    #[test]
    fn excess_multiplier_baseline_is_one() {
        assert_eq!(excess_multiplier(None), 1.0);
        let at_threshold = Excess::NestingDepth {
            depth: 4,
            threshold: 4,
        };
        assert!((excess_multiplier(Some(&at_threshold)) - 1.0).abs() < 1e-9);
        let fn_at = Excess::FnSloc {
            actual: 80,
            threshold: 80,
        };
        assert!((excess_multiplier(Some(&fn_at)) - 1.0).abs() < 1e-9);
        let file_at = Excess::FileSloc {
            actual: 500,
            threshold: 500,
        };
        assert!((excess_multiplier(Some(&file_at)) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn excess_multiplier_two_x_threshold() {
        let nest = Excess::NestingDepth {
            depth: 8,
            threshold: 4,
        };
        assert!((excess_multiplier(Some(&nest)) - 2.0).abs() < 1e-9);
        let fn_2x = Excess::FnSloc {
            actual: 160,
            threshold: 80,
        };
        assert!((excess_multiplier(Some(&fn_2x)) - 1.5).abs() < 1e-9);
        let fn_4x = Excess::FnSloc {
            actual: 320,
            threshold: 80,
        };
        assert!((excess_multiplier(Some(&fn_4x)) - 2.0).abs() < 1e-9);
        let fn_8x = Excess::FnSloc {
            actual: 640,
            threshold: 80,
        };
        assert!((excess_multiplier(Some(&fn_8x)) - 2.5).abs() < 1e-9);
        let file_2x = Excess::FileSloc {
            actual: 1000,
            threshold: 500,
        };
        assert!((excess_multiplier(Some(&file_2x)) - 1.25).abs() < 1e-9);
    }

    #[test]
    fn excess_multiplier_clamps_at_caps() {
        let nest = Excess::NestingDepth {
            depth: 40,
            threshold: 4,
        };
        assert!((excess_multiplier(Some(&nest)) - 3.0).abs() < 1e-9);
        let fn_huge = Excess::FnSloc {
            actual: 8000,
            threshold: 80,
        };
        assert!((excess_multiplier(Some(&fn_huge)) - 2.5).abs() < 1e-9);
        let file_huge = Excess::FileSloc {
            actual: 50_000,
            threshold: 500,
        };
        assert!((excess_multiplier(Some(&file_huge)) - 1.8).abs() < 1e-9);
    }

    #[test]
    fn risk_weight_includes_confidence_and_excess() {
        let mut f = blank_finding();
        f.lint = LintName::new("deep_nesting");
        f.severity = Severity::Warn;
        f.axis = Axis::Complexity;
        f.confidence = None; // pick up the 0.65 default
        f.excess = Some(Excess::NestingDepth {
            depth: 8,
            threshold: 4,
        });
        // 3 (warn) * 2 (complexity) * 1 (no context) * 0.65 * 2.0 = 7.8
        let got = risk_weight(&f);
        assert!((got - 7.8).abs() < 1e-9, "got {got}");
    }

    /// Independent arithmetic anchors for the published five-factor formula.
    /// Expected values are deliberately literal: changing a resolver must
    /// require an explicit review of these observed outputs.
    #[test]
    fn five_factor_formula_has_literal_output_anchors() {
        let mut base = blank_finding();
        base.confidence = Some(0.5);

        let mut drop_public = blank_finding();
        drop_public.severity = Severity::Deny;
        drop_public.axis = Axis::Wcet;
        drop_public.confidence = Some(1.0);
        drop_public.local_context.inside_drop = true;
        drop_public.enclosing_owner = Some(EnclosingOwner::Method {
            path: "T::drop".into(),
            visibility: VisibilityKind::Public,
            impl_kind: ImplKind::Drop,
        });

        let mut nested_loop = blank_finding();
        nested_loop.axis = Axis::Complexity;
        nested_loop.confidence = Some(0.65);
        nested_loop.local_context.inside_loop = true;
        nested_loop.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "private_helper".into(),
            visibility: VisibilityKind::Private,
        });
        nested_loop.excess = Some(Excess::NestingDepth {
            depth: 8,
            threshold: 4,
        });

        let mut large_public_file = blank_finding();
        large_public_file.axis = Axis::Complexity;
        large_public_file.confidence = Some(0.35);
        large_public_file.local_context.inside_unsafe = true;
        large_public_file.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "public_api".into(),
            visibility: VisibilityKind::Public,
        });
        large_public_file.excess = Some(Excess::FileSloc {
            actual: 1_000,
            threshold: 500,
        });

        let cases = [
            ("warn/correctness/base/0.5/no-excess", base, 6.0),
            ("deny/wcet/drop+public/1.0/no-excess", drop_public, 225.0),
            (
                "warn/complexity/loop+private/0.65/nesting-2x",
                nested_loop,
                8.112,
            ),
            (
                "warn/complexity/unsafe+public/0.35/file-2x",
                large_public_file,
                7.875,
            ),
        ];
        for (name, finding, expected) in cases {
            assert_eq!(risk_weight(&finding), expected, "{name}");
        }
    }

    #[test]
    fn fn_loc_warn_scoring_uses_recalibrated_confidence_and_excess_curve() {
        let mut f = blank_finding();
        f.lint = LintName::new("fn_loc_warn");
        f.severity = Severity::Warn;
        f.axis = Axis::Complexity;
        f.confidence = None; // pick up the 0.40 default
        f.excess = Some(Excess::FnSloc {
            actual: 160,
            threshold: 80,
        });
        // 3 (warn) * 2 (complexity) * 1 (no context) * 0.40 * 1.5 = 3.6
        let got = risk_weight(&f);
        assert!((got - 3.6).abs() < 1e-9, "got {got}");

        f.excess = Some(Excess::FnSloc {
            actual: 640,
            threshold: 80,
        });
        // 3 * 2 * 1 * 0.40 * 2.5 = 6.0 (cap reached at 8x)
        let got_cap = risk_weight(&f);
        assert!((got_cap - 6.0).abs() < 1e-9, "got {got_cap}");
    }

    #[test]
    fn multipliers_stack_multiplicatively() {
        let mut f = blank_finding();
        f.severity = Severity::Deny;
        f.axis = Axis::Wcet;
        f.local_context.inside_drop = true;
        f.local_context.inside_unsafe = true;
        f.enclosing_owner = Some(EnclosingOwner::Method {
            path: "T::drop".into(),
            visibility: VisibilityKind::Public,
            impl_kind: ImplKind::Drop,
        });
        // 10 * 5 * 3 * 2 * 1.5 = 450
        assert!((risk_weight(&f) - 450.0).abs() < 1e-9);
    }
}
