//! Tiered v2 gate engine (`[[HE1109]]` Part I §6, Part II §§3–5, Phase 4 Item 20).
//!
//! - [`audit`] — Two-Plane [`AuditMetrics`], [`AxisLedger`], [`FileAxisDelta`],
//!   and baseline-anchored [`SuppressionSummary`].
//! - [`v2`] — 3-state [`GateOutcome`], typed [`GateRefusal`],
//!   [`GateFailureReason`], [`GateExplain`], `--require-improvement`, and
//!   [`evaluate_v2`].

pub mod audit;
pub mod v2;

#[cfg(test)]
mod tests;

pub use audit::{
    classify_suppression_bucket, compute_audit_v2, compute_audit_v2_detailed,
    compute_suppression_summary, compute_suppression_summary_detailed, is_hazard_suppression_lint,
    AuditComputation, AuditMetrics, AxisLedger, FileAxisDelta, NonAttrSuppressionSite,
    SuppressionAuditResult, SuppressionBucket, SuppressionSummary,
};
pub use v2::{
    evaluate_v2, GateEvalInput, GateExplain, GateFailureReason, GateOutcome, GateRefusal,
};
