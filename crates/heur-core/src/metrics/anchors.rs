//! Arithmetic anchor grading for fixture-backed scoring (F695).
//!
//! Each [`AnchorExpectation`] couples a hand-built [`Finding`] to a
//! [`AnchorGrade`] judging the strength of evidence behind it, plus an
//! optional expected weighted score. The intent is to make the
//! evidentiary tier of every fixture explicit: an `A` anchor's input shape
//! has been reproduced and its score is hand-computable; an `F`
//! anchor is documented as currently invalid under scanner semantics
//! and must not be treated as expected-pass.
//!
//! The grades are documented inline so future fixture authors can
//! distinguish "this score should never drift" from "this fixture
//! captures a known mismatch, fix the scanner first".
//!
//! This module is pure over the [`Finding`] schema — it never invokes
//! rustc. It complements the source-fixture smoke workflow rather
//! than replacing it.
//!
//! The companion source-fixture crate at `fixtures/anchor/` plus
//! `fixtures/anchor/verify.sh` exercises every anchor against the
//! actual `heur scan --format json` output. The expected scores below are
//! hand-written results of the documented formula, while `check_anchor`
//! obtains the observed score from the production `risk_weight`
//! implementation. A changed production constant can therefore disagree
//! with—and fail against—the independent literal. The fixture additionally
//! pins the emission contract (HIR resolution and `--test` suppression). Run
//! `fixtures/anchor/verify.sh` after any change to lint emission or
//! `is_test_context`.

use crate::metrics::weights::risk_weight;
use crate::report::finding::{Axis, Finding, LintName, Severity, VisibilityKind};

/// Evidentiary strength of an anchor fixture.
///
/// The grade is a contract about how the anchor should be tested:
///
/// - `A` / `B` / `C`: tests must fail on drift (the score, or the
///   asserted shape fields, are stable observations).
/// - `D`: tests assert the current mismatch and document the target
///   fix; the anchor is intentionally fragile so scanner regressions
///   surface.
/// - `F`: tests must not assert pass — the anchor is currently invalid
///   under scanner semantics. Either reclassify after fixing the
///   scanner or omit from the passing fixture set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorGrade {
    /// Hand-computable from reproduced input fields. Exact finding
    /// fields and exact weighted score are asserted.
    A,
    /// Hand-computable after asserting scanner-resolved metadata.
    /// Exact score depends on emitted owner/context fields that are
    /// non-obvious but stable once asserted.
    B,
    /// Metric-shape anchor where exact source syntax is HIR-sensitive.
    /// Assert emitted `excess` / shape fields first, then assert
    /// derived weight.
    C,
    /// Drift detector for known implementation mismatch. The fixture
    /// is useful, but current behaviour contradicts intended policy.
    D,
    /// Proposed anchor is invalid under current scanner semantics and
    /// should not be added as expected-pass.
    F,
}

impl AnchorGrade {
    /// True for grades that should fail-on-drift (`A`, `B`, `C`).
    pub fn is_strict(self) -> bool {
        matches!(self, AnchorGrade::A | AnchorGrade::B | AnchorGrade::C)
    }
}

/// One anchor's expectation envelope. The fields mirror the
/// hand-checkable observations from a real `heur scan --format json`
/// run — `lint`, `severity`, `axis`, owner visibility, and (for
/// shape-metric anchors) `excess`.
#[derive(Debug, Clone)]
pub struct AnchorExpectation {
    pub name: &'static str,
    pub grade: AnchorGrade,
    pub lint: &'static str,
    pub severity: Severity,
    pub axis: Axis,
    /// Expected enclosing-owner visibility, when load-bearing on the
    /// score. `None` means "do not check" — typically used by `D`/`F`
    /// drift detectors that intentionally assert only one part of the
    /// score envelope.
    pub visibility: Option<VisibilityKind>,
    /// Expected weighted score. Required for `A`/`B`/`C` anchors.
    /// Optional for `D` (which often wants to assert the *wrong*
    /// score so a fix is detectable) and `F`.
    pub expected_weighted: Option<f64>,
    /// Free-form note documenting the input or arithmetic represented
    /// by this anchor. Carried into test failure messages so drift
    /// reports point at the intent.
    pub notes: &'static str,
}

/// Validate a constructed `Finding` against an anchor expectation.
/// Pure assert helper — returns `Ok(())` on match, `Err(message)`
/// otherwise. Tests forward the `Err` into a `panic!` so output
/// stays specific.
pub fn check_anchor(finding: &Finding, expect: &AnchorExpectation) -> Result<(), String> {
    if finding.lint != LintName::new(expect.lint) {
        return Err(format!(
            "anchor {}: lint mismatch (got {:?}, want {:?})",
            expect.name, finding.lint, expect.lint
        ));
    }
    if finding.severity != expect.severity {
        return Err(format!(
            "anchor {}: severity mismatch (got {:?}, want {:?})",
            expect.name, finding.severity, expect.severity
        ));
    }
    if finding.axis != expect.axis {
        return Err(format!(
            "anchor {}: axis mismatch (got {:?}, want {:?})",
            expect.name, finding.axis, expect.axis
        ));
    }
    if let Some(want_vis) = expect.visibility {
        let observed = finding
            .enclosing_owner
            .as_ref()
            .map(|o| o.visibility())
            .unwrap_or(VisibilityKind::Unknown);
        if observed != want_vis {
            return Err(format!(
                "anchor {}: owner visibility mismatch (got {observed:?}, want {want_vis:?})",
                expect.name
            ));
        }
    }
    if let Some(want) = expect.expected_weighted {
        let got = risk_weight(finding);
        if (got - want).abs() > 1e-6 {
            return Err(format!(
                "anchor {}: weighted score drift (got {got}, want {want}) — {}",
                expect.name, expect.notes
            ));
        }
    } else if expect.grade.is_strict() {
        return Err(format!(
            "anchor {}: grade {:?} requires expected_weighted",
            expect.name, expect.grade
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::finding::{
        BaselineStatus, BatchKey, EnclosingOwner, ErrKind, Excess, ImplKind, LintName,
        LocalContext, SpanRange, VisibilityKindOption,
    };

    /// Build a baseline `Finding` with the lint/severity/axis already
    /// set. Each anchor mutates it to express the empirical shape
    /// observed under `heur scan --format json`.
    fn anchor_finding(lint: &str, severity: Severity, axis: Axis) -> Finding {
        Finding {
            scope: Default::default(),
            schema_version: crate::report::SCHEMA_VERSION,
            id: "anchor".into(),
            reconciliation_keys: vec![],
            crate_name: None,
            target_kind: None,
            lint: LintName::new(lint),
            severity,
            axis,
            path: "anchor.rs".into(),
            line: 1,
            col: 1,
            span: SpanRange {
                start: (1, 1),
                end: (1, 2),
            },
            snippet: None,
            message: "anchor".into(),
            enclosing_owner: None,
            local_context: LocalContext::default(),
            remediation: None,
            baseline_status: BaselineStatus::Unbaselined,
            first_seen: None,
            batch_key: Some(BatchKey::new("anchor")),
            excess: None,
            confidence: None,
            false_positive_shape: None,
            risk_category: None,
            evidence: None,
        }
    }

    /// Tier A: public direct `Result<(), io::Error>` unwrap.
    /// 3 (warn) * 4 (correctness) * 1.5 (public fn) * 0.90 = 16.2.
    #[test]
    fn anchor_a_public_unwrap_io_result_scores_16_2() {
        let mut f = anchor_finding("unwrap_in_result_fn", Severity::Warn, Axis::Correctness);
        f.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "crate::run".into(),
            visibility: VisibilityKind::Public,
        });
        f.local_context = LocalContext {
            visibility: VisibilityKindOption::Public,
            err_kind: Some(ErrKind::Io),
            ..LocalContext::default()
        };
        let expect = AnchorExpectation {
            name: "tier_a_public_unwrap_io_result",
            grade: AnchorGrade::A,
            lint: "unwrap_in_result_fn",
            severity: Severity::Warn,
            axis: Axis::Correctness,
            visibility: Some(VisibilityKind::Public),
            expected_weighted: Some(16.2),
            notes: "warn(3) * correctness(4) * public(1.5) * conf(0.90) = 16.2",
        };
        check_anchor(&f, &expect).unwrap();
    }

    /// Tier A: nested-private direct `Result<(), io::Error>` unwrap.
    /// True private-fn shape (a free fn nested inside a private
    /// module) — the original "crate-root private fn" claim came
    /// through as `pub_crate` and missed the 0.8 discount.
    /// 3 * 4 * 0.8 * 0.90 = 8.64.
    #[test]
    fn anchor_a_nested_private_unwrap_io_result_scores_8_64() {
        let mut f = anchor_finding("unwrap_in_result_fn", Severity::Warn, Axis::Correctness);
        f.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "crate::nested::helper".into(),
            visibility: VisibilityKind::Private,
        });
        f.local_context = LocalContext {
            visibility: VisibilityKindOption::Private,
            err_kind: Some(ErrKind::Io),
            ..LocalContext::default()
        };
        let expect = AnchorExpectation {
            name: "tier_a_nested_private_unwrap_io_result",
            grade: AnchorGrade::A,
            lint: "unwrap_in_result_fn",
            severity: Severity::Warn,
            axis: Axis::Correctness,
            visibility: Some(VisibilityKind::Private),
            expected_weighted: Some(8.64),
            notes: "warn(3) * correctness(4) * private(0.8) * conf(0.90) = 8.64",
        };
        check_anchor(&f, &expect).unwrap();
    }

    /// Tier A: public unwrap inside a loop scope.
    /// 3 * 4 * 1.5 (public) * 1.3 (loop) * 0.90 = 21.06.
    #[test]
    fn anchor_a_public_unwrap_in_loop_scores_21_06() {
        let mut f = anchor_finding("unwrap_in_result_fn", Severity::Warn, Axis::Correctness);
        f.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "crate::run_loop".into(),
            visibility: VisibilityKind::Public,
        });
        f.local_context = LocalContext {
            inside_loop: true,
            visibility: VisibilityKindOption::Public,
            err_kind: Some(ErrKind::Io),
            ..LocalContext::default()
        };
        let expect = AnchorExpectation {
            name: "tier_a_public_unwrap_in_loop",
            grade: AnchorGrade::A,
            lint: "unwrap_in_result_fn",
            severity: Severity::Warn,
            axis: Axis::Correctness,
            visibility: Some(VisibilityKind::Public),
            expected_weighted: Some(21.06),
            notes: "warn(3) * correctness(4) * public(1.5) * loop(1.3) * conf(0.90) = 21.06",
        };
        check_anchor(&f, &expect).unwrap();
    }

    /// Tier B: public-method `Drop::drop` panic on a private type.
    /// Empirical observation: rustc emits the Drop method's
    /// visibility as `Public` even when the dropped type is private.
    /// Fixtures that asserted "private Drop scores 120" were
    /// mis-keyed — this anchor documents the actually-emitted
    /// visibility and the resulting score.
    /// 10 * 5 * 3 (drop) * 1.5 (public) * 1.0 (panic_in_drop conf) = 225.
    #[test]
    fn anchor_b_drop_panic_public_method_scores_225() {
        let mut f = anchor_finding("panic_in_drop", Severity::Deny, Axis::Wcet);
        f.enclosing_owner = Some(EnclosingOwner::Method {
            path: "PrivateType::drop".into(),
            visibility: VisibilityKind::Public,
            impl_kind: ImplKind::Drop,
        });
        f.local_context = LocalContext {
            inside_drop: true,
            visibility: VisibilityKindOption::Public,
            ..LocalContext::default()
        };
        let expect = AnchorExpectation {
            name: "tier_b_drop_panic_public_method",
            grade: AnchorGrade::B,
            lint: "panic_in_drop",
            severity: Severity::Deny,
            axis: Axis::Wcet,
            visibility: Some(VisibilityKind::Public),
            expected_weighted: Some(225.0),
            notes: "deny(10) * wcet(5) * drop(3) * public(1.5) * conf(1.0) = 225",
        };
        check_anchor(&f, &expect).unwrap();
    }

    /// Tier B: unsafe Drop panic.
    /// 10 * 5 * 3 (drop) * 2 (unsafe) * 1.5 (public) * 1.0 = 450.
    #[test]
    fn anchor_b_drop_panic_unsafe_scores_450() {
        let mut f = anchor_finding("panic_in_drop", Severity::Deny, Axis::Wcet);
        f.enclosing_owner = Some(EnclosingOwner::Method {
            path: "PrivateType::drop".into(),
            visibility: VisibilityKind::Public,
            impl_kind: ImplKind::Drop,
        });
        f.local_context = LocalContext {
            inside_drop: true,
            inside_unsafe: true,
            visibility: VisibilityKindOption::Public,
            ..LocalContext::default()
        };
        let expect = AnchorExpectation {
            name: "tier_b_drop_panic_unsafe",
            grade: AnchorGrade::B,
            lint: "panic_in_drop",
            severity: Severity::Deny,
            axis: Axis::Wcet,
            visibility: Some(VisibilityKind::Public),
            expected_weighted: Some(450.0),
            notes: "deny(10) * wcet(5) * drop(3) * unsafe(2) * public(1.5) * conf(1.0) = 450",
        };
        check_anchor(&f, &expect).unwrap();
    }

    /// Tier C: deep nesting at depth 6 (threshold 4).
    /// Empirically the nested-block syntax originally proposed for
    /// "depth 5" emits depth 6 — assert the emitted `excess` first,
    /// then derive the weight.
    /// nest_excess = 1 + (6-4)/4 = 1.5; conf default 0.65.
    /// 3 * 2 (complexity) * 1 (no context) * 0.65 * 1.5 = 5.85.
    #[test]
    fn anchor_c_deep_nesting_depth_6_scores_5_85() {
        let mut f = anchor_finding("deep_nesting", Severity::Warn, Axis::Complexity);
        f.excess = Some(Excess::NestingDepth {
            depth: 6,
            threshold: 4,
        });
        let expect = AnchorExpectation {
            name: "tier_c_deep_nesting_depth_6",
            grade: AnchorGrade::C,
            lint: "deep_nesting",
            severity: Severity::Warn,
            axis: Axis::Complexity,
            visibility: None,
            expected_weighted: Some(5.85),
            notes: "warn(3) * complexity(2) * conf(0.65) * excess(1.5 from depth 6/4) = 5.85",
        };
        check_anchor(&f, &expect).unwrap();
    }

    /// Tier A: false-positive `Ok::<(), io::Error>(()).unwrap()`
    /// shape collapses confidence to 0.10. Public fn variant.
    /// 3 * 4 * 1.5 * 0.10 = 1.8.
    #[test]
    fn anchor_a_false_positive_shape_collapses_score() {
        let mut f = anchor_finding("unwrap_in_result_fn", Severity::Warn, Axis::Correctness);
        f.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "crate::main_glue".into(),
            visibility: VisibilityKind::Public,
        });
        f.local_context = LocalContext {
            visibility: VisibilityKindOption::Public,
            err_kind: Some(ErrKind::Io),
            ..LocalContext::default()
        };
        f.false_positive_shape = Some("ok_unit_return".into());
        let expect = AnchorExpectation {
            name: "tier_a_false_positive_shape",
            grade: AnchorGrade::A,
            lint: "unwrap_in_result_fn",
            severity: Severity::Warn,
            axis: Axis::Correctness,
            visibility: Some(VisibilityKind::Public),
            expected_weighted: Some(1.8),
            notes: "fp_shape collapses conf to 0.10 → 3 * 4 * 1.5 * 0.10 = 1.8",
        };
        check_anchor(&f, &expect).unwrap();
    }

    /// Tier F (pure-logic side): test-context suppression cannot be
    /// asserted from the [`Finding`] schema alone — it is the
    /// *absence* of findings under `cargo test --no-run` that proves
    /// `is_test_context` works. The pure-logic harness here cannot
    /// run rustc, so the anchor stays `F` for this layer.
    ///
    /// Empirical proof lives at `fixtures/anchor/verify.sh`: under
    /// `cargo +nightly test --no-run` the only `unwrap_in_result_fn`
    /// findings are A1-A4 (production code); the
    /// `tests::cfg_test_helper_unwrap_is_suppressed` and
    /// `tests::test_unwrap_is_suppressed` fns inside the
    /// `#[cfg(test)] mod tests` block emit zero findings. Run the
    /// fixture after any change to `hir::items::is_test_context`.
    #[test]
    fn anchor_f_test_context_suppression_is_documented_only() {
        let expect = AnchorExpectation {
            name: "tier_f_test_context_suppression",
            grade: AnchorGrade::F,
            lint: "unwrap_in_result_fn",
            severity: Severity::Warn,
            axis: Axis::Correctness,
            visibility: None,
            expected_weighted: None,
            notes:
                "pure-logic anchor cannot run rustc; empirical proof at fixtures/anchor/verify.sh",
        };
        // F-grade anchors must NOT carry a strict expected_weighted —
        // the absence-of-findings contract is empirical, not pure-logic.
        assert!(!expect.grade.is_strict());
        assert!(expect.expected_weighted.is_none());
    }

    /// `check_anchor` rejects strict grades that omit
    /// `expected_weighted` so authors can't accidentally promote a
    /// `D`/`F` to passing without supplying the score.
    #[test]
    fn check_anchor_requires_score_for_strict_grades() {
        let f = anchor_finding("unwrap_in_result_fn", Severity::Warn, Axis::Correctness);
        let expect = AnchorExpectation {
            name: "missing_score",
            grade: AnchorGrade::A,
            lint: "unwrap_in_result_fn",
            severity: Severity::Warn,
            axis: Axis::Correctness,
            visibility: None,
            expected_weighted: None,
            notes: "intentional missing score",
        };
        let err = check_anchor(&f, &expect).unwrap_err();
        assert!(err.contains("requires expected_weighted"), "got: {err}");
    }
}
