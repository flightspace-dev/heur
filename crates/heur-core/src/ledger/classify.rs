//! Finding ↔ `BaselineV2` classification enforcing the `EvidenceGrade`
//! Non-Downgrade Firewall (`[[HE1109]]` Part I §2 & Part II §5).
//!
//! A baseline entry absent from `ledger.findings` may ONLY be marked
//! `Resolved` when ALL of the following hold:
//! 1. The tier covering `entry.detector_id` executed in `Measured` or
//!    `Degraded` state (with `invocation_count > 0` for `T2`, and for
//!    `ClippyIngest` an ingested `"clippy"` artifact in
//!    `ledger.comparability.external_artifacts`).
//! 2. If the executing native tier is `Degraded`, `entry.path` is NOT in that
//!    tier's `skipped_files` (while `ClippyIngest` runs via external `rustc`
//!    JSON and resolves independently of `WorkspaceSourceCache` `syn` skips).
//! 3. `executing_grade.can_resolve_finding(&entry.evidence_grade)` is `true`
//!    (`CompilerProven > ExternalIngested > SyntacticApprox`; `Statistical`
//!    never resolves any finding).
//! 4. `entry.rule_revision` matches the detector's current `rule_revision`.
//!
//! Otherwise, the absent baseline entry routes strictly to
//! `unverified_disappearances` (retained on merge, zero resolved credit).

use super::aggregate::resolve_detector_spec;
use super::baseline::{BaselineEntryV2, BaselineV2};
use super::{LedgerFinding, MeasurementState, ObservationLedger};
use crate::catalog::{DetectorCatalog, EvidenceGrade, ExecutionTier, Tier};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Classification status of a finding against [`BaselineV2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassifiedStatus {
    New,
    Existing,
    Expired,
    Resolved,
}

/// One classified current [`LedgerFinding`].
#[derive(Debug, Clone)]
pub struct ClassifiedV2<'a> {
    pub finding: &'a LedgerFinding,
    pub status: ClassifiedStatus,
    pub matched_baseline_id: Option<String>,
}

/// Ambiguous reconciliation match where a current finding matches multiple
/// distinct baseline sites.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ambiguity {
    pub finding_id: String,
    pub candidate_baseline_ids: Vec<String>,
}

/// Typed explanation for why an absent baseline entry cannot be granted
/// verified `Resolved` credit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum UnverifiedReason {
    /// Required tier did not execute (missing receipt, `Skipped`, `Unverified`,
    /// `Failed`, or `T2` with `invocation_count == 0`).
    TierNotMeasured {
        required_tier: ExecutionTier,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        observed_state: Option<MeasurementState>,
    },
    /// Executing tier was `Degraded` and `path` was in its `skipped_files`.
    FileSkippedInDegradedTier { tier: Tier, path: String },
    /// Executing tier's proof strength is weaker than or incomparable with the
    /// baseline entry's `evidence_grade`.
    InsufficientEvidenceGrade {
        executing: EvidenceGrade,
        baseline: EvidenceGrade,
    },
    /// Detector's `rule_revision` changed since the baseline entry was captured.
    RuleRevisionChanged {
        baseline_revision: u32,
        current_revision: u32,
    },
    /// Detector is `Wip`, `Retired`, or `DiagnosticShape` and cannot resolve
    /// baseline entries.
    NonResolvableDetector { detector_id: String },
}

/// Structured audit record for an absent baseline entry routed to
/// `unverified_disappearances`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnverifiedDisappearance {
    pub baseline_id: String,
    pub detector_id: String,
    pub path: String,
    pub reason: UnverifiedReason,
}

/// Complete finding and disappearance classification for an
/// [`ObservationLedger`] against a [`BaselineV2`].
#[derive(Debug, Clone)]
pub struct ClassificationV2<'a> {
    pub per_finding: Vec<ClassifiedV2<'a>>,
    pub resolved_baseline_ids: Vec<String>,
    pub unverified_disappearance_ids: Vec<String>,
    pub unverified_disappearances: Vec<UnverifiedDisappearance>,
    pub ambiguities: Vec<Ambiguity>,
}

/// Determine the strongest finding-capable [`EvidenceGrade`] actively measured
/// by `ledger` (used by [`BaselineV2::capture`]'s `--replace-tiers` guard).
pub(crate) fn strongest_measured_grade(ledger: &ObservationLedger) -> Option<EvidenceGrade> {
    if ledger
        .tier_receipt(Tier::T2)
        .is_some_and(super::TierReceipt::is_active_measurement)
    {
        return Some(EvidenceGrade::CompilerProven);
    }
    let t1_active = ledger
        .tier_receipt(Tier::T1)
        .is_some_and(super::TierReceipt::is_active_measurement);
    if t1_active
        && ledger
            .comparability
            .has_verified_external_artifact("clippy")
    {
        return Some(EvidenceGrade::ExternalIngested);
    }
    let t0_active = ledger
        .tier_receipt(Tier::T0)
        .is_some_and(super::TierReceipt::is_active_measurement);
    if t1_active || t0_active {
        return Some(EvidenceGrade::SyntacticApprox);
    }
    None
}

/// Core `EvidenceGrade` Non-Downgrade firewall check for an absent
/// [`BaselineEntryV2`].
///
/// Returns `Ok(())` iff the entry's disappearance is genuinely verified by
/// `ledger`, or `Err(UnverifiedReason)` if it MUST be retained as an
/// unverified disappearance with zero resolved credit.
pub fn evaluate_disappearance(
    entry: &BaselineEntryV2,
    ledger: &ObservationLedger,
) -> Result<(), UnverifiedReason> {
    let catalog = DetectorCatalog::global();
    let spec = resolve_detector_spec(catalog, &entry.detector_id)
        .or_else(|| resolve_detector_spec(catalog, &entry.lint));

    let (required_tier, current_rule_revision, detector_grade) = if let Some(spec) = spec {
        if spec.lifecycle.is_wip()
            || spec.lifecycle.is_retired()
            || spec.plane.is_diagnostic_shape()
        {
            return Err(UnverifiedReason::NonResolvableDetector {
                detector_id: entry.detector_id.clone(),
            });
        }
        (spec.tier, spec.rule_revision, spec.evidence_grade)
    } else if entry.detector_id.starts_with("clippy::") || entry.lint.starts_with("clippy::") {
        (
            ExecutionTier::ClippyIngest,
            1,
            EvidenceGrade::ExternalIngested,
        )
    } else {
        match entry.evidence_grade {
            EvidenceGrade::CompilerProven => (ExecutionTier::T2, 1, EvidenceGrade::CompilerProven),
            EvidenceGrade::ExternalIngested => (
                ExecutionTier::ClippyIngest,
                1,
                EvidenceGrade::ExternalIngested,
            ),
            EvidenceGrade::SyntacticApprox => {
                (ExecutionTier::T1, 1, EvidenceGrade::SyntacticApprox)
            }
            EvidenceGrade::Statistical => {
                return Err(UnverifiedReason::InsufficientEvidenceGrade {
                    executing: EvidenceGrade::Statistical,
                    baseline: entry.evidence_grade,
                });
            }
        }
    };

    // 1. Per-rule revision guard: revision bumps invalidate disappearance credit.
    if entry.rule_revision != current_rule_revision {
        return Err(UnverifiedReason::RuleRevisionChanged {
            baseline_revision: entry.rule_revision,
            current_revision: current_rule_revision,
        });
    }

    // 2. Verify tier execution and Degraded skipped_files coverage.
    let executing_grade = match required_tier {
        ExecutionTier::ClippyIngest => {
            let t1_receipt = ledger.tier_receipt(Tier::T1);
            let t1_active = t1_receipt.is_some_and(super::TierReceipt::is_active_measurement);
            if !t1_active {
                return Err(UnverifiedReason::TierNotMeasured {
                    required_tier: ExecutionTier::ClippyIngest,
                    observed_state: t1_receipt.map(|r| r.state.clone()),
                });
            }
            let clippy_lint = if entry.lint.starts_with("clippy::") {
                entry.lint.clone()
            } else if entry.detector_id.starts_with("clippy::") {
                entry.detector_id.clone()
            } else {
                format!("clippy::{}", entry.lint)
            };
            if ledger
                .comparability
                .has_verified_external_lint("clippy", &clippy_lint, &entry.path)
            {
                // Verified Clippy artifact (valid `.lints` sidecar enabling this exact
                // lint, successful build covering `entry.path`'s crate, and fresh
                // provenance/mtime) resolves independently of `syn` skips.
                EvidenceGrade::ExternalIngested
            } else {
                // Unverified, stale, missing-lint, uncompiled-crate, or absent Clippy
                // artifact cannot resolve ExternalIngested baseline entries.
                EvidenceGrade::SyntacticApprox
            }
        }
        ExecutionTier::T0 | ExecutionTier::T1 | ExecutionTier::T2 => {
            let base_tier = required_tier.base_tier();
            let Some(receipt) = ledger.tier_receipt(base_tier) else {
                return Err(UnverifiedReason::TierNotMeasured {
                    required_tier,
                    observed_state: None,
                });
            };
            if base_tier == Tier::T2 && receipt.invocation_count == 0 {
                return Err(UnverifiedReason::TierNotMeasured {
                    required_tier,
                    observed_state: Some(receipt.state.clone()),
                });
            }
            if !receipt.verifies_path(&entry.path) {
                if matches!(receipt.state, MeasurementState::Degraded { .. }) {
                    return Err(UnverifiedReason::FileSkippedInDegradedTier {
                        tier: base_tier,
                        path: crate::path_identity::normalize(&entry.path),
                    });
                }
                return Err(UnverifiedReason::TierNotMeasured {
                    required_tier,
                    observed_state: Some(receipt.state.clone()),
                });
            }
            if detector_grade == EvidenceGrade::Statistical {
                EvidenceGrade::Statistical
            } else {
                match base_tier {
                    Tier::T0 | Tier::T1 => EvidenceGrade::SyntacticApprox,
                    Tier::T2 => EvidenceGrade::CompilerProven,
                }
            }
        }
    };

    // 3. Evidence-Grade Non-Downgrade Invariant:
    //    CompilerProven > ExternalIngested > SyntacticApprox; Statistical never resolves.
    if !executing_grade.can_resolve_finding(&entry.evidence_grade) {
        return Err(UnverifiedReason::InsufficientEvidenceGrade {
            executing: executing_grade,
            baseline: entry.evidence_grade,
        });
    }

    Ok(())
}

/// Classify every finding in `ledger.findings` against `baseline` as of `today`,
/// partitioning absent baseline entries into verified `resolved_baseline_ids`
/// and `unverified_disappearances` via the `EvidenceGrade` firewall.
///
/// Strictly ignores `ledger.experimental` (`Wip`) and `ledger.diagnostic_shape`.
pub fn classify_with_resolved<'a>(
    ledger: &'a ObservationLedger,
    baseline: &BaselineV2,
    today: &str,
) -> ClassificationV2<'a> {
    let index = BaselineIndexV2::build(baseline);
    let current_ids: BTreeSet<&str> = ledger
        .findings
        .iter()
        .map(|lf| lf.finding.id.as_str())
        .collect();
    let mut matched_entry_ids = BTreeSet::new();
    let mut per_finding = Vec::with_capacity(ledger.findings.len());
    let mut ambiguities = Vec::new();

    for lf in &ledger.findings {
        if let Some(entry) = index.by_id.get(lf.finding.id.as_str()) {
            index.mark_matched_with_siblings(entry, &current_ids, &mut matched_entry_ids);
            per_finding.push(classified_from_entry(lf, entry, today));
            continue;
        }
        let candidates = index.rkey_candidates(lf);
        per_finding.push(classify_rkey_candidates(
            lf,
            &candidates,
            &index,
            &current_ids,
            today,
            &mut matched_entry_ids,
            &mut ambiguities,
        ));
    }

    let mut resolved_baseline_ids = Vec::new();
    let mut unverified_disappearance_ids = Vec::new();
    let mut unverified_disappearances = Vec::new();

    for entry in &baseline.entries {
        if matched_entry_ids.contains(entry.id.as_str()) {
            continue;
        }
        match evaluate_disappearance(entry, ledger) {
            Ok(()) => resolved_baseline_ids.push(entry.id.clone()),
            Err(reason) => {
                unverified_disappearance_ids.push(entry.id.clone());
                unverified_disappearances.push(UnverifiedDisappearance {
                    baseline_id: entry.id.clone(),
                    detector_id: entry.detector_id.clone(),
                    path: crate::path_identity::normalize(&entry.path),
                    reason,
                });
            }
        }
    }

    ClassificationV2 {
        per_finding,
        resolved_baseline_ids,
        unverified_disappearance_ids,
        unverified_disappearances,
        ambiguities,
    }
}

// ---------------------------------------------------------------------------
// Same-site duplicate collapsing & reconciliation-key lookup (HE1071 parity)
// ---------------------------------------------------------------------------

type BaselineSiteKey = (String, String, String, String);

fn parse_v1_location_key(norm_key: &str) -> Option<(String, String)> {
    let rest = norm_key.strip_prefix("rk:v1:")?;
    if norm_key.ends_with(":owner") {
        return None;
    }
    let (lint, path_line) = rest.split_once(':')?;
    let (_path, line) = path_line.rsplit_once(':')?;
    line.parse::<u32>().ok()?;
    Some((lint.to_string(), norm_key.to_string()))
}

fn parse_v3_owner_parts(norm_key: &str) -> Option<(&str, &str, &str, &str)> {
    let rest = norm_key.strip_prefix("rk:v3:")?;
    let without_owner = rest.strip_suffix(":owner")?;
    let mut parts = without_owner.splitn(4, ':');
    Some((parts.next()?, parts.next()?, parts.next()?, parts.next()?))
}

fn parse_id_crate_target(entry_id: &str, lint: &str) -> Option<(String, String)> {
    let prefix = format!("F-{lint}-");
    let rest = entry_id.strip_prefix(&prefix)?;
    let (before_ctx, ordinal) = rest.rsplit_once("-ctx")?;
    ordinal.parse::<usize>().ok()?;
    let mut parts = before_ctx.splitn(3, '-');
    let crate_name = parts.next()?;
    let target_kind = parts.next()?;
    let _owner = parts.next()?;
    Some((crate_name.to_string(), target_kind.to_string()))
}

fn parse_v1_owner_key(norm_key: &str) -> Option<&str> {
    let rest = norm_key.strip_prefix("rk:v1:")?;
    let without_owner = rest.strip_suffix(":owner")?;
    let (_lint, owner) = without_owner.split_once(':')?;
    Some(owner)
}

fn parse_id_owner(entry_id: &str) -> Option<String> {
    let (before_ctx, ord) = entry_id.rsplit_once("-ctx")?;
    ord.parse::<usize>().ok()?;
    let rest = before_ctx.strip_prefix("F-")?;
    let mut parts = rest.splitn(4, '-');
    let (_lint, _crate_name, _target_kind, owner) =
        (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    Some(owner.to_string())
}

fn entry_site_identity(entry: &BaselineEntryV2) -> Option<BaselineSiteKey> {
    let mut loc_key: Option<(String, String)> = None;
    let mut crate_target: Option<(String, String)> = None;

    for raw in &entry.reconciliation_keys {
        let k = crate::path_identity::normalize_reconciliation_key(raw);
        if let Some(parsed) = parse_v1_location_key(&k) {
            loc_key = Some(parsed);
        } else if let Some((_lint, crate_name, target_kind, _owner)) = parse_v3_owner_parts(&k) {
            crate_target = Some((crate_name.to_string(), target_kind.to_string()));
        }
    }

    let (lint, norm_v1) = loc_key?;
    let (crate_name, target_kind) =
        crate_target.or_else(|| parse_id_crate_target(&entry.id, &lint))?;
    Some((lint, crate_name, target_kind, norm_v1))
}

fn entry_module_leaf_and_ordinal(
    entry: &BaselineEntryV2,
) -> Option<(String, String, Option<String>)> {
    let ordinal = entry
        .id
        .rsplit_once("-ctx")
        .filter(|(_, ord)| ord.parse::<usize>().is_ok())
        .map(|(_, ord)| ord.to_string());

    let mut owner_path: Option<String> = None;
    for raw in &entry.reconciliation_keys {
        let k = crate::path_identity::normalize_reconciliation_key(raw);
        if let Some((_, _, _, owner)) = parse_v3_owner_parts(&k) {
            owner_path = Some(owner.to_string());
            break;
        }
        if let Some(owner) = parse_v1_owner_key(&k) {
            owner_path = Some(owner.to_string());
            break;
        }
    }

    let owner = owner_path.or_else(|| parse_id_owner(&entry.id))?;
    let (module_prefix, item_leaf) = owner.rsplit_once("::")?;
    if module_prefix.is_empty() || item_leaf.is_empty() {
        return None;
    }
    Some((module_prefix.to_string(), item_leaf.to_string(), ordinal))
}

pub(crate) fn is_same_site_duplicate_entry(
    primary: &BaselineEntryV2,
    sibling: &BaselineEntryV2,
) -> bool {
    if std::ptr::eq(primary as *const _, sibling as *const _) {
        return true;
    }
    let Some(site_a) = entry_site_identity(primary) else {
        return false;
    };
    let Some(site_b) = entry_site_identity(sibling) else {
        return false;
    };
    if site_a != site_b {
        return false;
    }
    let Some((mod_a, leaf_a, ord_a)) = entry_module_leaf_and_ordinal(primary) else {
        return false;
    };
    let Some((mod_b, leaf_b, ord_b)) = entry_module_leaf_and_ordinal(sibling) else {
        return false;
    };
    mod_a != mod_b && leaf_a == leaf_b && ord_a == ord_b
}

struct BaselineIndexV2<'b> {
    by_id: BTreeMap<&'b str, &'b BaselineEntryV2>,
    by_rkey: BTreeMap<String, Vec<&'b BaselineEntryV2>>,
    by_site: BTreeMap<BaselineSiteKey, Vec<&'b BaselineEntryV2>>,
}

impl<'b> BaselineIndexV2<'b> {
    fn build(baseline: &'b BaselineV2) -> Self {
        let mut by_id = BTreeMap::new();
        let mut by_rkey: BTreeMap<String, Vec<&'b BaselineEntryV2>> = BTreeMap::new();
        let mut by_site: BTreeMap<BaselineSiteKey, Vec<&'b BaselineEntryV2>> = BTreeMap::new();
        for e in &baseline.entries {
            by_id.insert(e.id.as_str(), e);
            for k in &e.reconciliation_keys {
                by_rkey
                    .entry(crate::path_identity::normalize_reconciliation_key(k))
                    .or_default()
                    .push(e);
            }
            if let Some(site_key) = entry_site_identity(e) {
                by_site.entry(site_key).or_default().push(e);
            }
        }
        Self {
            by_id,
            by_rkey,
            by_site,
        }
    }

    fn mark_matched_with_siblings(
        &self,
        entry: &BaselineEntryV2,
        current_ids: &BTreeSet<&str>,
        matched: &mut BTreeSet<String>,
    ) {
        matched.insert(entry.id.clone());
        let Some(site_key) = entry_site_identity(entry) else {
            return;
        };
        let Some(siblings) = self.by_site.get(&site_key) else {
            return;
        };
        for sib in siblings {
            if sib.id != entry.id
                && !current_ids.contains(sib.id.as_str())
                && is_same_site_duplicate_entry(entry, sib)
            {
                matched.insert(sib.id.clone());
            }
        }
    }

    fn rkey_candidates(&self, lf: &LedgerFinding) -> Vec<&'b BaselineEntryV2> {
        let mut candidates: Vec<&'b BaselineEntryV2> = Vec::new();
        for k in &lf.finding.reconciliation_keys {
            let key = crate::path_identity::normalize_reconciliation_key(k);
            let Some(list) = self.by_rkey.get(&key) else {
                continue;
            };
            for &entry in list {
                if !candidates
                    .iter()
                    .any(|&c| std::ptr::eq(c as *const _, entry as *const _))
                {
                    candidates.push(entry);
                }
            }
        }
        candidates
    }
}

fn classified_from_entry<'a>(
    finding: &'a LedgerFinding,
    entry: &BaselineEntryV2,
    today: &str,
) -> ClassifiedV2<'a> {
    ClassifiedV2 {
        finding,
        status: if entry.is_expired(today) {
            ClassifiedStatus::Expired
        } else {
            ClassifiedStatus::Existing
        },
        matched_baseline_id: Some(entry.id.clone()),
    }
}

fn classify_rkey_candidates<'a>(
    finding: &'a LedgerFinding,
    candidates: &[&BaselineEntryV2],
    index: &BaselineIndexV2<'_>,
    current_ids: &BTreeSet<&str>,
    today: &str,
    matched_entry_ids: &mut BTreeSet<String>,
    ambiguities: &mut Vec<Ambiguity>,
) -> ClassifiedV2<'a> {
    match candidates {
        [] => ClassifiedV2 {
            finding,
            status: ClassifiedStatus::New,
            matched_baseline_id: None,
        },
        [entry] => {
            index.mark_matched_with_siblings(entry, current_ids, matched_entry_ids);
            classified_from_entry(finding, entry, today)
        }
        [first, rest @ ..] => {
            let all_same_site = entry_site_identity(first).is_some()
                && rest.iter().all(|c| is_same_site_duplicate_entry(first, c));
            if all_same_site {
                let canonical = candidates
                    .iter()
                    .copied()
                    .min_by(|a, b| a.id.cmp(&b.id))
                    .unwrap_or(first);
                for c in candidates {
                    index.mark_matched_with_siblings(c, current_ids, matched_entry_ids);
                }
                classified_from_entry(finding, canonical, today)
            } else {
                ambiguities.push(Ambiguity {
                    finding_id: finding.finding.id.clone(),
                    candidate_baseline_ids: candidates.iter().map(|e| e.id.clone()).collect(),
                });
                ClassifiedV2 {
                    finding,
                    status: ClassifiedStatus::New,
                    matched_baseline_id: None,
                }
            }
        }
    }
}
