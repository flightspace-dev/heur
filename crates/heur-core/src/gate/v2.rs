//! Tiered v2 Gate Evaluator, 3-state [`GateOutcome`], typed [`GateRefusal`],
//! `--require-improvement` enforcement, and self-explaining [`GateExplain`]
//! (`[[HE1109]]` Part I §6, Part II §§3–5, Phase 4 Item 20).

use super::audit::{
    compute_audit_v2_detailed, AuditComputation, AuditMetrics, NonAttrSuppressionSite,
};
use crate::catalog::Tier;
use crate::config::{
    check_forbidden_env_vars, check_process_env_vars, PolicyConfig, PolicyDiff, PolicyRelaxation,
    PolicySnapshot, PolicyStage, SuppressionGateMode,
};
use crate::ledger::{BaselineV2, MeasurementState, ObservationLedger, TierReceipt};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Floating-point tolerance for percentage coverage floor comparisons (`0.0..=100.0`).
const COVERAGE_PCT_EPSILON: f64 = 1e-9;

/// Floating-point tolerance for coverage ratio comparisons (`0.0..=1.0`).
const COVERAGE_RATIO_EPSILON: f64 = 1e-9;

/// Typed fail-closed refusal reasons for v2 `heur gate` (exit code `2`,
/// distinct from code-regression failure `1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GateRefusal {
    /// Forbidden `HEUR_*` or `HEURISTIC_*` environment variable(s) set.
    EnvOverrideForbidden { vars: Vec<String> },
    /// `.heur/policy.toml` was relaxed relative to `.heur/baseline.json`.
    PolicyRelaxed { relaxations: Vec<PolicyRelaxation> },
    /// A tier required by the active `--stage` did not execute successfully.
    MissingRequiredTier { tier: Tier, reason: String },
    /// `heur-hir` dynamic loader (`dyld`/`ld.so`) `librustc_driver` ABI drift.
    NightlyAbiDrift {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_rustc: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rebuild_command: Option<String>,
        detail: String,
    },
    /// Workspace-wide required tier (`T1`, or `T2` in `--stage full`) reported
    /// `files_total == 0` or coverage below `policy.gate.coverage_floor`.
    InsufficientCoverage {
        tier: Tier,
        measured: usize,
        total: usize,
        coverage_pct: f64,
        required_floor_pct: f64,
        reason: String,
    },
    /// Malformed or schema-invalid policy or ledger input.
    InvalidConfig { detail: String },
    /// Missing baseline (when `--require-improvement` is set), schema-incompatible
    /// (e.g. legacy v1), or policy-snapshot-corrupted baseline. Without
    /// `--require-improvement`, a missing baseline warns and treats all findings as new.
    BaselineIncompatible { detail: String },
}

impl fmt::Display for GateRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EnvOverrideForbidden { vars } => write!(
                f,
                "forbidden HEUR_*/HEURISTIC_* environment variable(s) set: [{}]",
                vars.join(", ")
            ),
            Self::PolicyRelaxed { relaxations } => {
                let summary: Vec<String> = relaxations.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "policy was relaxed relative to baseline ({} change(s)): {}",
                    relaxations.len(),
                    summary.join("; ")
                )
            }
            Self::MissingRequiredTier { tier, reason } => {
                write!(f, "required tier `{tier}` unavailable: {reason}")
            }
            Self::NightlyAbiDrift {
                expected_rustc,
                rebuild_command,
                detail,
            } => match (expected_rustc, rebuild_command) {
                (Some(rustc), Some(cmd)) => write!(
                    f,
                    "heur-hir nightly ABI drift (expected {rustc}): {detail}; rebuild with: {cmd}"
                ),
                _ => write!(f, "heur-hir nightly ABI drift: {detail}"),
            },
            Self::InsufficientCoverage { reason, .. } => f.write_str(reason),
            Self::InvalidConfig { detail } => write!(f, "invalid gate configuration: {detail}"),
            Self::BaselineIncompatible { detail } => {
                write!(f, "incompatible baseline: {detail}")
            }
        }
    }
}

impl std::error::Error for GateRefusal {}

/// 3-state v2 gate verdict (`[[HE1109]]` Part I §6 & Part II §5).
///
/// Maps deterministically to CLI exit codes:
/// - `Pass` -> `0`
/// - `Fail` -> `1` (code regressed or `--require-improvement` unmet; retains `run_dir`)
/// - `Refused(_)` -> `2` (env, policy, tier, coverage, ABI, config, or baseline refusal; retains `run_dir`)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", content = "refusal", rename_all = "snake_case")]
pub enum GateOutcome {
    Pass,
    Fail,
    Refused(GateRefusal),
}

impl GateOutcome {
    /// Mandated CLI exit code (`0` = pass, `1` = fail, `2` = refused).
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Fail => 1,
            Self::Refused(_) => 2,
        }
    }

    pub const fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }

    pub const fn is_fail(&self) -> bool {
        matches!(self, Self::Fail)
    }

    pub const fn is_refused(&self) -> bool {
        matches!(self, Self::Refused(_))
    }
}

/// Structured failure cause attached to [`GateExplain`] when
/// `outcome == GateOutcome::Fail`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GateFailureReason {
    NewDenies {
        count: usize,
        finding_ids: Vec<String>,
    },
    NewHazards {
        count: usize,
        finding_ids: Vec<String>,
    },
    NewAntiGaming {
        count: usize,
        finding_ids: Vec<String>,
    },
    ExpiredExemptions {
        count: usize,
        ids: Vec<String>,
    },
    NewHazardSuppressions {
        count: usize,
    },
    NewNonHazardSuppressions {
        count: usize,
    },
    RequireImprovementNotMet {
        reason: String,
    },
}

impl fmt::Display for GateFailureReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NewDenies { count, .. } => write!(f, "{count} new deny-level finding(s)"),
            Self::NewHazards { count, .. } => write!(f, "{count} new invariant hazard finding(s)"),
            Self::NewAntiGaming { count, .. } => {
                write!(f, "{count} new anti-gaming finding(s)")
            }
            Self::ExpiredExemptions { count, .. } => {
                write!(f, "{count} expired baseline exemption(s) still present")
            }
            Self::NewHazardSuppressions { count } => {
                write!(f, "{count} new unbaselined hazard suppression(s)")
            }
            Self::NewNonHazardSuppressions { count } => {
                write!(f, "{count} new unbaselined non-hazard suppression(s)")
            }
            Self::RequireImprovementNotMet { reason } => {
                write!(f, "--require-improvement not met: {reason}")
            }
        }
    }
}

/// Self-explaining v2 gate verdict (`[[HE1109]]` Part I §6 & Phase 4 Item 20).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateExplain {
    pub outcome: GateOutcome,
    pub stage: PolicyStage,
    pub required_tiers: Vec<Tier>,
    pub tier_receipts: Vec<TierReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_diff: Option<PolicyDiff>,
    pub audit: AuditMetrics,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<GateFailureReason>,
    pub require_improvement: bool,
    /// Retained run artifact directory path on `Fail` or `Refused(_)`; always
    /// `None` on `Pass`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_run_dir: Option<String>,
    /// Deterministic prioritized IDs of findings/exemptions triggering failure.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub culprit_finding_ids: Vec<String>,
}

impl GateExplain {
    /// Mandated CLI exit code (`0` = pass, `1` = fail, `2` = refused).
    pub const fn exit_code(&self) -> u8 {
        self.outcome.exit_code()
    }

    /// Construct a fail-closed refused explanation directly (e.g. for
    /// pre-evaluation CLI refusals such as config load failure or ABI drift).
    pub fn refused(
        refusal: GateRefusal,
        stage: PolicyStage,
        required_tiers: Vec<Tier>,
        tier_receipts: Vec<TierReceipt>,
        require_improvement: bool,
        run_dir: Option<String>,
    ) -> Self {
        Self {
            outcome: GateOutcome::Refused(refusal),
            stage,
            required_tiers,
            tier_receipts,
            policy_diff: None,
            audit: AuditMetrics::default(),
            failures: Vec::new(),
            require_improvement,
            retained_run_dir: run_dir,
            culprit_finding_ids: Vec::new(),
        }
    }
}

/// Complete input bundle for [`evaluate_v2`].
#[derive(Debug, Clone)]
pub struct GateEvalInput<'a> {
    pub ledger: &'a ObservationLedger,
    pub policy: &'a PolicyConfig,
    pub stage: PolicyStage,
    pub baseline: Option<&'a BaselineV2>,
    /// ISO-8601 UTC date (`YYYY-MM-DD`) used for exemption expiry comparisons.
    pub today: String,
    pub require_improvement: bool,
    /// Environment variable keys observed for the run (validated via
    /// [`crate::config::check_forbidden_env_vars`]).
    pub env_var_names: Vec<String>,
    /// Optional run artifact directory path retained whenever `outcome != Pass`.
    pub run_dir: Option<String>,
    /// Optional non-attribute suppression sites (`DevOnlyFeature`,
    /// `JustificationComment`) evaluated alongside `ledger.suppressions`.
    pub extra_suppressions: Vec<NonAttrSuppressionSite>,
}

impl<'a> GateEvalInput<'a> {
    /// Construct a [`GateEvalInput`] with empty `env_var_names` and today's UTC
    /// date (suitable for deterministic evaluation and unit testing).
    pub fn new(
        ledger: &'a ObservationLedger,
        policy: &'a PolicyConfig,
        stage: PolicyStage,
    ) -> Self {
        Self {
            ledger,
            policy,
            stage,
            baseline: None,
            today: crate::catalog::today_utc_ymd(),
            require_improvement: false,
            env_var_names: Vec::new(),
            run_dir: None,
            extra_suppressions: Vec::new(),
        }
    }

    /// Populate `env_var_names` from the current process environment's
    /// forbidden `HEUR_*` / `HEURISTIC_*` variables.
    pub fn with_process_env(mut self) -> Self {
        self.env_var_names = check_process_env_vars();
        self
    }
}

/// Evaluate the v2 tiered gate contract fail-closed (`[[HE1109]]` Part II §§3–5).
///
/// Evaluation order (fail-closed refusals ALWAYS precede pass/fail judgement):
/// 1. `HEUR_*` / `HEURISTIC_*` env-var ban (`EnvOverrideForbidden`).
/// 2. Policy & ledger schema validation (`InvalidConfig`).
/// 3. Baseline schema validation & 100% set-inclusion `PolicyDiff` (`BaselineIncompatible`, `PolicyRelaxed`).
/// 4. Required `--stage` `TierReceipt` verification & workspace-wide `coverage_floor`
///    strictly on `T1` (and `T2` when required) (`MissingRequiredTier`, `NightlyAbiDrift`,
///    `InsufficientCoverage`; `files_total == 0` always refuses).
/// 5. `--require-improvement` baseline presence check (`BaselineIncompatible`).
/// 6. Two-Plane `AuditMetrics` + baseline-anchored `SuppressionSummary`.
/// 7. Standard gate failure rules + `--require-improvement` conservation checks.
/// 8. Populate `culprit_finding_ids` and retain `run_dir` iff `outcome != Pass`.
pub fn evaluate_v2(input: &GateEvalInput<'_>) -> GateExplain {
    let required_tiers = dedup_tiers(input.policy.tiers_for_stage(input.stage));
    let tier_receipts = input.ledger.tier_receipts.clone();

    let make_refused = |refusal: GateRefusal, policy_diff: Option<PolicyDiff>| GateExplain {
        outcome: GateOutcome::Refused(refusal),
        stage: input.stage,
        required_tiers: required_tiers.clone(),
        tier_receipts: tier_receipts.clone(),
        policy_diff,
        audit: AuditMetrics::default(),
        failures: Vec::new(),
        require_improvement: input.require_improvement,
        retained_run_dir: input.run_dir.clone(),
        culprit_finding_ids: Vec::new(),
    };

    // 1. Fail-closed environment-variable ban (allowing only HEURISTIC_RUN_DIR & HEUR_HIR_BIN).
    let forbidden_vars = check_forbidden_env_vars(&input.env_var_names);
    if !forbidden_vars.is_empty() {
        return make_refused(
            GateRefusal::EnvOverrideForbidden {
                vars: forbidden_vars,
            },
            None,
        );
    }

    // 2. Fail-closed policy & ledger validation.
    if let Err(err) = input.policy.validate() {
        return make_refused(
            GateRefusal::InvalidConfig {
                detail: err.to_string(),
            },
            None,
        );
    }
    if let Err(err) = input.ledger.validate() {
        return make_refused(
            GateRefusal::InvalidConfig {
                detail: err.to_string(),
            },
            None,
        );
    }

    // 3. Baseline schema check & 100% set-inclusion PolicyDiff partial order.
    let policy_diff = if let Some(baseline) = input.baseline {
        if let Err(err) = baseline.validate() {
            return make_refused(
                GateRefusal::BaselineIncompatible {
                    detail: err.to_string(),
                },
                None,
            );
        }
        let baseline_snapshot: PolicySnapshot =
            match serde_json::from_value(baseline.comparability.policy_snapshot.clone()) {
                Ok(snapshot) => snapshot,
                Err(err) => {
                    return make_refused(
                        GateRefusal::BaselineIncompatible {
                            detail: format!(
                            "baseline comparability.policy_snapshot is missing or invalid: {err}"
                        ),
                        },
                        None,
                    );
                }
            };
        let current_snapshot = input.policy.to_snapshot();
        let diff = baseline_snapshot.diff(&current_snapshot);
        if let PolicyDiff::Relaxed(ref relaxations) = diff {
            return make_refused(
                GateRefusal::PolicyRelaxed {
                    relaxations: relaxations.clone(),
                },
                Some(diff),
            );
        }
        Some(diff)
    } else {
        None
    };

    // 4. Required stage TierReceipt verification & workspace-wide coverage_floor.
    if let Err(refusal) = verify_required_tiers(input.ledger, input.policy, &required_tiers) {
        return make_refused(refusal, policy_diff);
    }

    // 5. `--require-improvement` requires a valid schema v2 baseline.
    if input.require_improvement && input.baseline.is_none() {
        return make_refused(
            GateRefusal::BaselineIncompatible {
                detail: "--require-improvement requires a schema v2 baseline".to_owned(),
            },
            policy_diff,
        );
    }

    // 6. Compute Two-Plane AuditMetrics & baseline-anchored SuppressionSummary.
    let today = if input.today.is_empty() {
        crate::catalog::today_utc_ymd()
    } else {
        input.today.clone()
    };
    let comp = compute_audit_v2_detailed(
        input.ledger,
        input.baseline,
        input.policy,
        &today,
        &input.extra_suppressions,
    );

    // 7. Evaluate standard gate failure rules.
    let mut failures = collect_standard_failures(&comp, input.policy);

    // 8. Evaluate `--require-improvement` invariants.
    if input.require_improvement {
        if let Some(baseline) = input.baseline {
            collect_require_improvement_failures(
                &comp.audit,
                input.ledger,
                baseline,
                input.policy,
                &required_tiers,
                &mut failures,
            );
        }
    }

    let culprit_finding_ids = collect_culprit_finding_ids(&comp, &failures);

    if failures.is_empty() {
        GateExplain {
            outcome: GateOutcome::Pass,
            stage: input.stage,
            required_tiers,
            tier_receipts,
            policy_diff,
            audit: comp.audit,
            failures,
            require_improvement: input.require_improvement,
            retained_run_dir: None,
            culprit_finding_ids,
        }
    } else {
        GateExplain {
            outcome: GateOutcome::Fail,
            stage: input.stage,
            required_tiers,
            tier_receipts,
            policy_diff,
            audit: comp.audit,
            failures,
            require_improvement: input.require_improvement,
            retained_run_dir: input.run_dir.clone(),
            culprit_finding_ids,
        }
    }
}

fn dedup_tiers(tiers: &[Tier]) -> Vec<Tier> {
    let mut out = Vec::with_capacity(tiers.len());
    for &tier in tiers {
        if !out.contains(&tier) {
            out.push(tier);
        }
    }
    out
}

fn verify_required_tiers(
    ledger: &ObservationLedger,
    policy: &PolicyConfig,
    required_tiers: &[Tier],
) -> Result<(), GateRefusal> {
    for &req_tier in required_tiers {
        let Some(receipt) = ledger.tier_receipt(req_tier) else {
            return Err(GateRefusal::MissingRequiredTier {
                tier: req_tier,
                reason: format!("no tier receipt recorded for required tier `{req_tier}`"),
            });
        };

        match &receipt.state {
            MeasurementState::Failed { reason } => {
                if is_nightly_abi_drift_reason(reason) {
                    return Err(GateRefusal::NightlyAbiDrift {
                        expected_rustc: None,
                        rebuild_command: None,
                        detail: reason.clone(),
                    });
                }
                return Err(GateRefusal::MissingRequiredTier {
                    tier: req_tier,
                    reason: reason.clone(),
                });
            }
            MeasurementState::Skipped { reason } | MeasurementState::Unverified { reason } => {
                return Err(GateRefusal::MissingRequiredTier {
                    tier: req_tier,
                    reason: reason.clone(),
                });
            }
            MeasurementState::Measured | MeasurementState::Degraded { .. } => {
                if req_tier == Tier::T2 && receipt.invocation_count == 0 {
                    return Err(GateRefusal::MissingRequiredTier {
                        tier: Tier::T2,
                        reason: "T2 measured zero rustc invocations".to_owned(),
                    });
                }
            }
        }

        // Workspace-wide `coverage_floor` applies strictly to required `T1` and
        // `T2` tiers — NEVER diff-scoped `T0` and NEVER `Skipped` tiers.
        if matches!(req_tier, Tier::T1 | Tier::T2) {
            verify_workspace_tier_coverage(req_tier, receipt, policy.gate.coverage_floor)?;
        }
    }
    Ok(())
}

fn verify_workspace_tier_coverage(
    tier: Tier,
    receipt: &TierReceipt,
    required_floor_pct: f64,
) -> Result<(), GateRefusal> {
    // `files_total == 0` ALWAYS refuses with `InsufficientCoverage`, even when
    // `coverage_floor == 0.0` (`[[HE1109]]` Part II §5).
    if receipt.files_total == 0 {
        return Err(GateRefusal::InsufficientCoverage {
            tier,
            measured: receipt.files_measured,
            total: 0,
            coverage_pct: 0.0,
            required_floor_pct,
            reason: format!(
                "tier `{tier}` reported files_total == 0 (unmeasurable workspace coverage)"
            ),
        });
    }

    let coverage_pct = (receipt.files_measured as f64 / receipt.files_total as f64) * 100.0;
    if coverage_pct + COVERAGE_PCT_EPSILON < required_floor_pct {
        return Err(GateRefusal::InsufficientCoverage {
            tier,
            measured: receipt.files_measured,
            total: receipt.files_total,
            coverage_pct,
            required_floor_pct,
            reason: format!(
                "tier `{tier}` coverage {coverage_pct:.1}% ({}/{}) is below configured floor {required_floor_pct:.1}%",
                receipt.files_measured, receipt.files_total
            ),
        });
    }

    Ok(())
}

fn is_nightly_abi_drift_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("abi drift")
        || lower.contains("nightly_abi_drift")
        || lower.contains("librustc_driver")
        || lower.contains("dyld")
        || lower.contains("ld.so")
}

fn collect_standard_failures(
    comp: &AuditComputation,
    policy: &PolicyConfig,
) -> Vec<GateFailureReason> {
    let mut failures = Vec::new();
    let audit = &comp.audit;

    if policy.gate.fail_on_new_denies && audit.new_denies > 0 {
        failures.push(GateFailureReason::NewDenies {
            count: audit.new_denies,
            finding_ids: comp.new_deny_ids.clone(),
        });
    }
    if policy.gate.fail_on_new_hazards && audit.hazard.new_count > 0 {
        failures.push(GateFailureReason::NewHazards {
            count: audit.hazard.new_count,
            finding_ids: comp.new_hazard_ids.clone(),
        });
    }
    if policy.gate.fail_on_new_anti_gaming && audit.anti_gaming.new_count > 0 {
        failures.push(GateFailureReason::NewAntiGaming {
            count: audit.anti_gaming.new_count,
            finding_ids: comp.new_anti_gaming_ids.clone(),
        });
    }
    if policy.gate.fail_on_expired_exemptions && audit.expired_exemptions > 0 {
        failures.push(GateFailureReason::ExpiredExemptions {
            count: audit.expired_exemptions,
            ids: comp.expired_exemption_ids.clone(),
        });
    }

    match policy.gate.suppression_gate {
        SuppressionGateMode::Off => {}
        SuppressionGateMode::HazardOnly => {
            if audit.suppressions.hazard_unbaselined_new > 0 {
                failures.push(GateFailureReason::NewHazardSuppressions {
                    count: audit.suppressions.hazard_unbaselined_new,
                });
            }
        }
        SuppressionGateMode::All => {
            if audit.suppressions.hazard_unbaselined_new > 0 {
                failures.push(GateFailureReason::NewHazardSuppressions {
                    count: audit.suppressions.hazard_unbaselined_new,
                });
            }
            if audit.suppressions.non_hazard_unbaselined_new > 0 {
                failures.push(GateFailureReason::NewNonHazardSuppressions {
                    count: audit.suppressions.non_hazard_unbaselined_new,
                });
            }
        }
    }

    failures
}

fn collect_require_improvement_failures(
    audit: &AuditMetrics,
    ledger: &ObservationLedger,
    baseline: &BaselineV2,
    policy: &PolicyConfig,
    required_tiers: &[Tier],
    failures: &mut Vec<GateFailureReason>,
) {
    // 1. Verified hazard reduction (zero credit from unverified_disappearances
    //    and zero credit from DiagnosticShape).
    if !audit.hazard.has_verified_improvement() {
        failures.push(GateFailureReason::RequireImprovementNotMet {
            reason: format!(
                "verified hazard count did not decrease (baseline={}, current={}, new={}, resolved={}, unverified_disappearances={})",
                audit.hazard.baseline_count,
                audit.hazard.current_count,
                audit.hazard.new_count,
                audit.hazard.resolved_count,
                audit.hazard.unverified_disappearances,
            ),
        });
    }

    // 2. Independent Safety conservation (cannot trade Safety regression for Wcet/Correctness fix).
    if audit.safety.new_count > 0 {
        failures.push(GateFailureReason::RequireImprovementNotMet {
            reason: format!(
                "safety axis regressed with {} new safety finding(s); non-safety fixes cannot offset safety regressions",
                audit.safety.new_count
            ),
        });
    }

    // 3. Zero new denies.
    if audit.new_denies > 0 {
        failures.push(GateFailureReason::RequireImprovementNotMet {
            reason: format!("{} new deny-level finding(s) introduced", audit.new_denies),
        });
    }

    // 4. Zero new anti-gaming findings.
    if audit.anti_gaming.new_count > 0 {
        failures.push(GateFailureReason::RequireImprovementNotMet {
            reason: format!(
                "{} new anti-gaming finding(s) introduced",
                audit.anti_gaming.new_count
            ),
        });
    }

    // 5. Active suppression_gate mode conserved.
    match policy.gate.suppression_gate {
        SuppressionGateMode::Off => {}
        SuppressionGateMode::HazardOnly => {
            if audit.suppressions.hazard_unbaselined_new > 0 {
                failures.push(GateFailureReason::RequireImprovementNotMet {
                    reason: format!(
                        "{} new unbaselined hazard suppression(s) introduced under suppression_gate=hazard_only",
                        audit.suppressions.hazard_unbaselined_new
                    ),
                });
            }
        }
        SuppressionGateMode::All => {
            if audit.suppressions.hazard_unbaselined_new > 0
                || audit.suppressions.non_hazard_unbaselined_new > 0
            {
                failures.push(GateFailureReason::RequireImprovementNotMet {
                    reason: format!(
                        "{} new unbaselined suppression(s) (hazard={}, non_hazard={}) introduced under suppression_gate=all",
                        audit.suppressions.hazard_unbaselined_new
                            + audit.suppressions.non_hazard_unbaselined_new,
                        audit.suppressions.hazard_unbaselined_new,
                        audit.suppressions.non_hazard_unbaselined_new,
                    ),
                });
            }
        }
    }

    // 6. Coverage-ratio non-regression from persisted `BaselineV2.tier_receipts`
    //    for every required workspace-wide tier (`T1`, and `T2` in `--stage full`).
    for &req_tier in required_tiers {
        if !matches!(req_tier, Tier::T1 | Tier::T2) {
            continue;
        }
        let Some(base_ratio) = baseline.baseline_coverage_ratio(req_tier) else {
            failures.push(GateFailureReason::RequireImprovementNotMet {
                reason: format!(
                    "baseline is missing a valid coverage receipt for required tier `{req_tier}`; recapture baseline with `heur baseline capture`"
                ),
            });
            continue;
        };
        let Some(cur_ratio) = ledger
            .tier_receipt(req_tier)
            .and_then(TierReceipt::coverage_ratio)
        else {
            failures.push(GateFailureReason::RequireImprovementNotMet {
                reason: format!(
                    "current ledger is missing a valid coverage receipt for required tier `{req_tier}`"
                ),
            });
            continue;
        };
        if cur_ratio + COVERAGE_RATIO_EPSILON < base_ratio {
            failures.push(GateFailureReason::RequireImprovementNotMet {
                reason: format!(
                    "tier `{req_tier}` coverage ratio regressed ({:.2}% < baseline {:.2}%)",
                    cur_ratio * 100.0,
                    base_ratio * 100.0
                ),
            });
        }
    }

    // 7. `ComparabilityTuple.feature_flags` must be a superset of baseline's active features.
    if !ledger
        .comparability
        .is_feature_superset_of(&baseline.comparability.feature_flags)
    {
        let current_set: BTreeSet<&str> = ledger
            .comparability
            .feature_flags
            .iter()
            .map(String::as_str)
            .collect();
        let mut details: Vec<String> = baseline
            .comparability
            .feature_flags
            .iter()
            .map(String::as_str)
            .filter(|feat| *feat != "--no-default-features" && !current_set.contains(feat))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let base_no_default = baseline
            .comparability
            .feature_flags
            .iter()
            .any(|f| f == "--no-default-features");
        let cur_no_default = current_set.contains("--no-default-features");
        if !base_no_default && cur_no_default && !current_set.contains("--all-features") {
            details.push("default (disabled by --no-default-features)".to_owned());
        }
        failures.push(GateFailureReason::RequireImprovementNotMet {
            reason: format!(
                "feature_flags regressed relative to baseline; missing feature(s): [{}]",
                details.join(", ")
            ),
        });
    }
}

fn collect_culprit_finding_ids(
    comp: &AuditComputation,
    failures: &[GateFailureReason],
) -> Vec<String> {
    if failures.is_empty() {
        return Vec::new();
    }

    let mut seen = BTreeSet::new();
    let mut ordered = Vec::new();

    // Priority order: Denies -> Safety -> Remaining Hazards -> AntiGaming -> Expired Exemptions.
    let mut push_slice = |ids: &[String]| {
        for id in ids {
            if seen.insert(id.clone()) {
                ordered.push(id.clone());
            }
        }
    };

    let has_require_improvement_fail = failures
        .iter()
        .any(|f| matches!(f, GateFailureReason::RequireImprovementNotMet { .. }));

    if has_require_improvement_fail
        || failures
            .iter()
            .any(|f| matches!(f, GateFailureReason::NewDenies { .. }))
    {
        push_slice(&comp.new_deny_ids);
    }
    if has_require_improvement_fail
        || failures
            .iter()
            .any(|f| matches!(f, GateFailureReason::NewHazards { .. }))
    {
        push_slice(&comp.new_safety_ids);
        push_slice(&comp.new_hazard_ids);
    }
    if has_require_improvement_fail
        || failures
            .iter()
            .any(|f| matches!(f, GateFailureReason::NewAntiGaming { .. }))
    {
        push_slice(&comp.new_anti_gaming_ids);
    }
    if failures
        .iter()
        .any(|f| matches!(f, GateFailureReason::ExpiredExemptions { .. }))
    {
        push_slice(&comp.expired_exemption_ids);
    }

    ordered
}
