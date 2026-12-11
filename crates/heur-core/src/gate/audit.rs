//! Two-Plane `AuditMetrics` and baseline-anchored `SuppressionSummary`
//! (`[[HE1109]]` Part I §§4.5–4.6, Part II §3, Phase 4 Item 20).
//!
//! Enforces strict Two-Plane separation:
//! - Only gated `Invariant(Hazard)` and `Invariant(AntiGaming)` findings enter
//!   `safety`, `hazard`, `anti_gaming`, `new_denies`, `expired_exemptions`, and
//!   `per_file_deltas`.
//! - `DiagnosticShape` items live strictly inside ungated `diagnostic_shape`
//!   with ZERO weight in `GateOutcome` or `--require-improvement`.
//! - `Wip` (`ledger.experimental`) findings are completely excluded.
//! - Unverified disappearances (`unverified_disappearances` from
//!   [`crate::ledger::classify::classify_with_resolved`]) are carried forward
//!   in `AxisLedger.current_count` and NEVER credited as `resolved_count`.

use crate::catalog::{DetectorCatalog, DetectorPlane, InvariantKind};
use crate::config::PolicyConfig;
use crate::ledger::baseline::{
    ApprovedSuppression, ApprovedSuppressionKind, BaselineEntryV2, BaselineV2,
};
use crate::ledger::classify::{classify_with_resolved, ClassifiedStatus};
use crate::ledger::{DiagnosticShapeSummary, LedgerFinding, ObservationLedger};
use crate::passes::t0::SuppressionSite;
use crate::wire::finding::{Axis, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Non-fungible per-axis finding accounting (`[[HE1109]]` Part II §3).
///
/// `current_count` carries forward `unverified_disappearances`
/// (`observed_count + unverified_disappearances`) so an unmeasured tier,
/// `Degraded` skipped file, weaker `EvidenceGrade`, or bumped `rule_revision`
/// can NEVER make `current_count < baseline_count` or spoof
/// `--require-improvement`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxisLedger {
    pub baseline_count: usize,
    pub current_count: usize,
    pub new_count: usize,
    pub resolved_count: usize,
    pub unverified_disappearances: usize,
}

impl AxisLedger {
    /// Count of findings directly observed in the current `ObservationLedger`,
    /// excluding carried-forward `unverified_disappearances`.
    pub const fn observed_count(&self) -> usize {
        self.current_count
            .saturating_sub(self.unverified_disappearances)
    }

    /// Net verified change (`new_count - resolved_count`), excluding unverified
    /// disappearances. Negative values indicate genuine verified reduction.
    pub const fn verified_net_delta(&self) -> isize {
        self.new_count as isize - self.resolved_count as isize
    }

    /// Returns `true` iff this axis achieved genuine verified reduction:
    /// `current_count < baseline_count` (with zero credit from
    /// `unverified_disappearances`) AND `resolved_count > new_count` (so
    /// duplicate collapsing cannot spoof improvement).
    pub const fn has_verified_improvement(&self) -> bool {
        self.current_count < self.baseline_count && self.resolved_count > self.new_count
    }
}

/// Partition bucket for an unbaselined production suppression site
/// (`[[HE1109]]` Part II §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionBucket {
    /// Targets an `Invariant(Hazard)` / `Invariant(AntiGaming)` lint, an
    /// explicit `[[HE1107]]` anti-gaming allow (`clippy::too_many_arguments`,
    /// blanket `warnings`, `clippy::all`), a `dev_only_features` exclusion,
    /// or a `justification_comment_markers` comment.
    Hazard,
    /// Benign style / `DiagnosticShape` allow (e.g. `clippy::too_many_lines`,
    /// `clippy::struct_excessive_bools`, `dead_code`, `unused_variables`).
    NonHazard,
}

/// Baseline-anchored production suppression summary (`[[HE1109]]` Part II §3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionSummary {
    pub hazard_unbaselined_new: usize,
    pub non_hazard_unbaselined_new: usize,
    pub baseline_approved: usize,
}

/// Structured non-attribute suppression site (e.g. `dev_only_features`
/// exclusion or `justification_comment_markers` comment) evaluated alongside
/// canonical `T0` [`SuppressionSite`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonAttrSuppressionSite {
    pub path: String,
    pub line: usize,
    pub kind: ApprovedSuppressionKind,
    pub lint_or_feature: String,
}

/// Detailed result of [`compute_suppression_summary_detailed`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SuppressionAuditResult {
    pub summary: SuppressionSummary,
    /// Identifiers of expired baseline suppression approvals whose underlying
    /// suppression is still present in production code.
    pub expired_approval_ids: Vec<String>,
}

/// Per-file Invariant Plane delta breakdown (`[[HE1109]]` Part II §3).
///
/// Only verified `New` and `Resolved` gated Invariant findings appear here;
/// `DiagnosticShape`, `Wip`, and `unverified_disappearances` never contribute.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAxisDelta {
    pub path: String,
    pub safety_new: usize,
    pub safety_resolved: usize,
    pub hazard_new: usize,
    pub hazard_resolved: usize,
    pub anti_gaming_new: usize,
    pub anti_gaming_resolved: usize,
}

impl FileAxisDelta {
    fn is_zero(&self) -> bool {
        self.safety_new == 0
            && self.safety_resolved == 0
            && self.hazard_new == 0
            && self.hazard_resolved == 0
            && self.anti_gaming_new == 0
            && self.anti_gaming_resolved == 0
    }
}

/// Two-Plane `AuditMetrics` (`[[HE1109]]` Part II §3).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditMetrics {
    /// Safety slice of `Invariant(Hazard)` — conserved independently under
    /// `--require-improvement`.
    pub safety: AxisLedger,
    /// All `Invariant(Hazard)` findings (`Safety + Correctness + Wcet + gated Interface`).
    pub hazard: AxisLedger,
    /// Gated `Invariant(AntiGaming)` findings.
    pub anti_gaming: AxisLedger,
    /// Baseline-anchored production suppression accounting.
    pub suppressions: SuppressionSummary,
    /// Ungated Diagnostic Shape telemetry for Layer B lenses ONLY; ZERO weight
    /// in `GateOutcome` or `--require-improvement`.
    pub diagnostic_shape: DiagnosticShapeSummary,
    /// Deterministic per-file Invariant Plane delta list (sorted by path).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_file_deltas: Vec<FileAxisDelta>,
    /// Count of `New` gated Invariant findings at `Severity::Deny`.
    pub new_denies: usize,
    /// Count of expired baseline finding exemptions and expired baseline
    /// suppression approvals still present in the codebase.
    pub expired_exemptions: usize,
}

/// Full output of [`compute_audit_v2_detailed`], bundling [`AuditMetrics`]
/// with deterministic sorted culprit IDs for [`crate::gate::v2::GateExplain`].
#[derive(Debug, Clone, Default)]
pub struct AuditComputation {
    pub audit: AuditMetrics,
    pub new_deny_ids: Vec<String>,
    pub new_hazard_ids: Vec<String>,
    pub new_safety_ids: Vec<String>,
    pub new_anti_gaming_ids: Vec<String>,
    pub expired_exemption_ids: Vec<String>,
}

/// Classify a suppression site into [`SuppressionBucket::Hazard`] vs.
/// [`SuppressionBucket::NonHazard`] per `[[HE1109]]` Part II §3.
pub fn classify_suppression_bucket(
    kind: ApprovedSuppressionKind,
    lint_or_feature: &str,
    policy: &PolicyConfig,
) -> SuppressionBucket {
    if matches!(
        kind,
        ApprovedSuppressionKind::DevOnlyFeature | ApprovedSuppressionKind::JustificationComment
    ) {
        return SuppressionBucket::Hazard;
    }
    if is_hazard_suppression_lint(lint_or_feature, policy) {
        SuppressionBucket::Hazard
    } else {
        SuppressionBucket::NonHazard
    }
}

/// Returns `true` iff a lint or marker string belongs to the `hazard`
/// suppression bucket under `[[HE1109]]` Part II §3 and `[[HE1107]]`:
///
/// 1. Targets an `Invariant(Hazard)` or `Invariant(AntiGaming)` detector
///    (`heur::*`, `clippy::guard_hazards`, safety/correctness `api_hygiene`,
///    or any lint in `policy.clippy_ingest.effective_hazard_lints()`).
/// 2. Targets an explicit `[[HE1107]]` anti-gaming allow (`clippy::too_many_arguments`),
///    blanket `warnings`, or any Clippy lint group in [`crate::catalog::CLIPPY_LINT_GROUPS`]
///    (`all`, `cargo`, `complexity`, `correctness`, `nursery`, `pedantic`, `perf`,
///    `restriction`, `style`, `suspicious`).
/// 3. Matches a configured `dev_only_features` exclusion or
///    `justification_comment_markers` marker (including `"discarded-error-ok:"`).
pub fn is_hazard_suppression_lint(raw_lint: &str, policy: &PolicyConfig) -> bool {
    let lint = raw_lint.trim();
    if lint.is_empty() {
        return false;
    }

    // Explicit [[HE1107]] anti-gaming, blanket warning, and Clippy group suppressions
    // covering any gated hazard lint.
    if crate::catalog::is_hazard_covering_suppression_group(lint) {
        return true;
    }

    // Exclusion features & justification comment markers.
    if lint.contains("discarded-error-ok:")
        || policy
            .exclusions
            .dev_only_features
            .iter()
            .any(|feat| feat == lint)
        || policy
            .exclusions
            .justification_comment_markers
            .iter()
            .any(|marker| !marker.is_empty() && (lint == marker || lint.contains(marker.as_str())))
    {
        return true;
    }

    let catalog = DetectorCatalog::global();

    // `heur::*` / `heuristic::*` / `hir::*` suppressions default to hazard unless
    // explicitly cataloged as `DiagnosticShape`.
    if let Some(stripped) = lint
        .strip_prefix("heur::")
        .or_else(|| lint.strip_prefix("heuristic::"))
        .or_else(|| lint.strip_prefix("hir::"))
    {
        if let Some(spec) = catalog
            .get(stripped)
            .or_else(|| catalog.get(&format!("hir::{stripped}")))
        {
            return spec.plane.is_invariant();
        }
        return true;
    }

    // Catalog lookup (exact or bare Clippy name).
    if let Some(spec) = catalog.get(lint) {
        return spec.plane.is_invariant();
    }
    if !lint.contains("::") {
        let clippy_name = format!("clippy::{lint}");
        if let Some(spec) = catalog.get(&clippy_name) {
            return spec.plane.is_invariant();
        }
    }

    // Effective gated Clippy hazard lints from `.heur/policy.toml` (defaults + additive).
    let effective_clippy = policy.clippy_ingest.effective_hazard_lints();
    if effective_clippy.contains(lint) {
        return true;
    }
    if !lint.contains("::") && effective_clippy.contains(&format!("clippy::{lint}")) {
        return true;
    }

    false
}

/// Compute baseline-anchored [`SuppressionSummary`] over canonical `T0`
/// production [`SuppressionSite`]s and optional non-attribute suppression sites.
pub fn compute_suppression_summary(
    sites: &[SuppressionSite],
    extra_sites: &[NonAttrSuppressionSite],
    approved: &[ApprovedSuppression],
    policy: &PolicyConfig,
    today: &str,
) -> SuppressionSummary {
    compute_suppression_summary_detailed(sites, extra_sites, approved, policy, today).summary
}

/// Detailed baseline-anchored suppression accounting returning both
/// [`SuppressionSummary`] and any expired baseline approval identifiers whose
/// underlying suppression is still present.
pub fn compute_suppression_summary_detailed(
    sites: &[SuppressionSite],
    extra_sites: &[NonAttrSuppressionSite],
    approved: &[ApprovedSuppression],
    policy: &PolicyConfig,
    today: &str,
) -> SuppressionAuditResult {
    let mut ctx = SuppressionAuditCtx {
        approved,
        remaining: approved.iter().map(|a| a.count).collect(),
        policy,
        today,
        summary: SuppressionSummary::default(),
        expired_ids: BTreeSet::new(),
    };

    for site in sites {
        let norm_path = crate::path_identity::normalize(&site.path);
        let kind = ApprovedSuppressionKind::from(site.kind);
        ctx.account(&norm_path, kind, &site.lint);
    }

    for extra in extra_sites {
        let norm_path = crate::path_identity::normalize(&extra.path);
        ctx.account(&norm_path, extra.kind, &extra.lint_or_feature);
    }

    SuppressionAuditResult {
        summary: ctx.summary,
        expired_approval_ids: ctx.expired_ids.into_iter().collect(),
    }
}

struct SuppressionAuditCtx<'a> {
    approved: &'a [ApprovedSuppression],
    remaining: Vec<usize>,
    policy: &'a PolicyConfig,
    today: &'a str,
    summary: SuppressionSummary,
    expired_ids: BTreeSet<String>,
}

impl SuppressionAuditCtx<'_> {
    fn account(&mut self, norm_path: &str, kind: ApprovedSuppressionKind, lint_or_feature: &str) {
        let mut active_idx: Option<usize> = None;
        let mut expired_idx: Option<usize> = None;

        for (idx, approval) in self.approved.iter().enumerate() {
            if self.remaining[idx] == 0 {
                continue;
            }
            let approval_path = crate::path_identity::normalize(&approval.path);
            if approval_path == norm_path
                && approval.kind == kind
                && approval.lint_or_feature == lint_or_feature
            {
                if approval.is_expired(self.today) {
                    if expired_idx.is_none() {
                        expired_idx = Some(idx);
                    }
                } else {
                    active_idx = Some(idx);
                    break;
                }
            }
        }

        if let Some(idx) = active_idx {
            self.remaining[idx] -= 1;
            self.summary.baseline_approved += 1;
            return;
        }

        if let Some(idx) = expired_idx {
            self.remaining[idx] -= 1;
            self.expired_ids
                .insert(format!("suppression:{norm_path}:{lint_or_feature}"));
            return;
        }

        match classify_suppression_bucket(kind, lint_or_feature, self.policy) {
            SuppressionBucket::Hazard => self.summary.hazard_unbaselined_new += 1,
            SuppressionBucket::NonHazard => self.summary.non_hazard_unbaselined_new += 1,
        }
    }
}

/// Compute Two-Plane [`AuditMetrics`] for `ledger` against an optional
/// [`BaselineV2`] as of `today`.
pub fn compute_audit_v2(
    ledger: &ObservationLedger,
    baseline: Option<&BaselineV2>,
    policy: &PolicyConfig,
    today: &str,
    extra_suppressions: &[NonAttrSuppressionSite],
) -> AuditMetrics {
    compute_audit_v2_detailed(ledger, baseline, policy, today, extra_suppressions).audit
}

/// Compute Two-Plane [`AuditMetrics`] plus deterministic sorted culprit IDs.
pub fn compute_audit_v2_detailed(
    ledger: &ObservationLedger,
    baseline: Option<&BaselineV2>,
    policy: &PolicyConfig,
    today: &str,
    extra_suppressions: &[NonAttrSuppressionSite],
) -> AuditComputation {
    let mut safety = AxisLedger::default();
    let mut hazard = AxisLedger::default();
    let mut anti_gaming = AxisLedger::default();
    let mut per_file: BTreeMap<String, FileAxisDelta> = BTreeMap::new();

    let mut new_deny_ids = BTreeSet::new();
    let mut new_hazard_ids = BTreeSet::new();
    let mut new_safety_ids = BTreeSet::new();
    let mut new_anti_gaming_ids = BTreeSet::new();
    let mut expired_exemption_ids = BTreeSet::new();

    if let Some(base) = baseline {
        let mut entry_by_id: BTreeMap<&str, &BaselineEntryV2> = BTreeMap::new();
        for entry in &base.entries {
            entry_by_id.insert(entry.id.as_str(), entry);
            if let Some(kind) = invariant_kind_for_baseline_entry(entry) {
                match kind {
                    InvariantKind::Hazard => {
                        hazard.baseline_count += 1;
                        if entry.axis == Axis::Safety {
                            safety.baseline_count += 1;
                        }
                    }
                    InvariantKind::AntiGaming => {
                        anti_gaming.baseline_count += 1;
                    }
                }
            }
        }

        let classification = classify_with_resolved(ledger, base, today);

        for classified in &classification.per_finding {
            let Some(kind) = invariant_kind_for_ledger_finding(classified.finding) else {
                continue;
            };
            let finding = &classified.finding.finding;
            let norm_path = crate::path_identity::normalize(&finding.path);

            match kind {
                InvariantKind::Hazard => {
                    hazard.current_count += 1;
                    if finding.axis == Axis::Safety {
                        safety.current_count += 1;
                    }
                }
                InvariantKind::AntiGaming => {
                    anti_gaming.current_count += 1;
                }
            }

            match classified.status {
                ClassifiedStatus::New => {
                    if finding.severity == Severity::Deny {
                        new_deny_ids.insert(finding.id.clone());
                    }
                    let file_delta = file_delta_entry(&mut per_file, &norm_path);
                    match kind {
                        InvariantKind::Hazard => {
                            hazard.new_count += 1;
                            file_delta.hazard_new += 1;
                            new_hazard_ids.insert(finding.id.clone());
                            if finding.axis == Axis::Safety {
                                safety.new_count += 1;
                                file_delta.safety_new += 1;
                                new_safety_ids.insert(finding.id.clone());
                            }
                        }
                        InvariantKind::AntiGaming => {
                            anti_gaming.new_count += 1;
                            file_delta.anti_gaming_new += 1;
                            new_anti_gaming_ids.insert(finding.id.clone());
                        }
                    }
                }
                ClassifiedStatus::Expired => {
                    expired_exemption_ids.insert(finding.id.clone());
                }
                ClassifiedStatus::Existing | ClassifiedStatus::Resolved => {}
            }
        }

        for resolved_id in &classification.resolved_baseline_ids {
            let Some(&entry) = entry_by_id.get(resolved_id.as_str()) else {
                continue;
            };
            let Some(kind) = invariant_kind_for_baseline_entry(entry) else {
                continue;
            };
            let norm_path = crate::path_identity::normalize(&entry.path);
            let file_delta = file_delta_entry(&mut per_file, &norm_path);
            match kind {
                InvariantKind::Hazard => {
                    hazard.resolved_count += 1;
                    file_delta.hazard_resolved += 1;
                    if entry.axis == Axis::Safety {
                        safety.resolved_count += 1;
                        file_delta.safety_resolved += 1;
                    }
                }
                InvariantKind::AntiGaming => {
                    anti_gaming.resolved_count += 1;
                    file_delta.anti_gaming_resolved += 1;
                }
            }
        }

        // Unverified disappearances: NEVER credit as resolved, and carry forward
        // into `current_count` so `current_count < baseline_count` cannot be
        // satisfied by skipping a tier or degrading coverage.
        for unverified_id in &classification.unverified_disappearance_ids {
            let Some(&entry) = entry_by_id.get(unverified_id.as_str()) else {
                continue;
            };
            let Some(kind) = invariant_kind_for_baseline_entry(entry) else {
                continue;
            };
            match kind {
                InvariantKind::Hazard => {
                    hazard.unverified_disappearances += 1;
                    hazard.current_count += 1;
                    if entry.axis == Axis::Safety {
                        safety.unverified_disappearances += 1;
                        safety.current_count += 1;
                    }
                }
                InvariantKind::AntiGaming => {
                    anti_gaming.unverified_disappearances += 1;
                    anti_gaming.current_count += 1;
                }
            }
        }
    } else {
        // Without a baseline, every gated Invariant finding is `New`.
        for lf in &ledger.findings {
            let Some(kind) = invariant_kind_for_ledger_finding(lf) else {
                continue;
            };
            let finding = &lf.finding;
            let norm_path = crate::path_identity::normalize(&finding.path);
            if finding.severity == Severity::Deny {
                new_deny_ids.insert(finding.id.clone());
            }
            let file_delta = file_delta_entry(&mut per_file, &norm_path);
            match kind {
                InvariantKind::Hazard => {
                    hazard.current_count += 1;
                    hazard.new_count += 1;
                    file_delta.hazard_new += 1;
                    new_hazard_ids.insert(finding.id.clone());
                    if finding.axis == Axis::Safety {
                        safety.current_count += 1;
                        safety.new_count += 1;
                        file_delta.safety_new += 1;
                        new_safety_ids.insert(finding.id.clone());
                    }
                }
                InvariantKind::AntiGaming => {
                    anti_gaming.current_count += 1;
                    anti_gaming.new_count += 1;
                    file_delta.anti_gaming_new += 1;
                    new_anti_gaming_ids.insert(finding.id.clone());
                }
            }
        }
    }

    let approved_suppressions = baseline
        .map(|b| b.approved_suppressions.as_slice())
        .unwrap_or(&[]);
    let supp_audit = compute_suppression_summary_detailed(
        &ledger.suppressions,
        extra_suppressions,
        approved_suppressions,
        policy,
        today,
    );
    for expired_supp in supp_audit.expired_approval_ids {
        expired_exemption_ids.insert(expired_supp);
    }

    let per_file_deltas: Vec<FileAxisDelta> = per_file
        .into_values()
        .filter(|delta| !delta.is_zero())
        .collect();

    let new_deny_vec: Vec<String> = new_deny_ids.into_iter().collect();
    let new_hazard_vec: Vec<String> = new_hazard_ids.into_iter().collect();
    let new_safety_vec: Vec<String> = new_safety_ids.into_iter().collect();
    let new_anti_gaming_vec: Vec<String> = new_anti_gaming_ids.into_iter().collect();
    let expired_vec: Vec<String> = expired_exemption_ids.into_iter().collect();

    let audit = AuditMetrics {
        safety,
        hazard,
        anti_gaming,
        suppressions: supp_audit.summary,
        diagnostic_shape: ledger.diagnostic_shape.clone(),
        per_file_deltas,
        new_denies: new_deny_vec.len(),
        expired_exemptions: expired_vec.len(),
    };

    AuditComputation {
        audit,
        new_deny_ids: new_deny_vec,
        new_hazard_ids: new_hazard_vec,
        new_safety_ids: new_safety_vec,
        new_anti_gaming_ids: new_anti_gaming_vec,
        expired_exemption_ids: expired_vec,
    }
}

fn file_delta_entry<'a>(
    per_file: &'a mut BTreeMap<String, FileAxisDelta>,
    norm_path: &str,
) -> &'a mut FileAxisDelta {
    per_file
        .entry(norm_path.to_owned())
        .or_insert_with(|| FileAxisDelta {
            path: norm_path.to_owned(),
            ..FileAxisDelta::default()
        })
}

/// Defense-in-depth Two-Plane filter for a [`LedgerFinding`].
///
/// Returns `None` for any `DiagnosticShape`, `Wip`, or `Retired` detector so
/// ungated signals can NEVER leak into `AxisLedger` or `GateOutcome`.
pub(crate) fn invariant_kind_for_ledger_finding(lf: &LedgerFinding) -> Option<InvariantKind> {
    if lf.plane.is_diagnostic_shape() {
        return None;
    }
    let catalog = DetectorCatalog::global();
    let spec = lookup_catalog_spec(catalog, &lf.detector_id)
        .or_else(|| lookup_catalog_spec(catalog, &lf.finding.lint.0));
    if let Some(spec) = spec {
        if spec.lifecycle.is_wip()
            || spec.lifecycle.is_retired()
            || spec.plane.is_diagnostic_shape()
        {
            return None;
        }
    }
    if lf.detector_id == "hir::abstraction_without_generality"
        || lf.finding.lint.0 == "abstraction_without_generality"
    {
        return None;
    }
    match lf.plane {
        DetectorPlane::Invariant(kind) => Some(kind),
        DetectorPlane::DiagnosticShape => None,
    }
}

/// Defense-in-depth Two-Plane resolver for a [`BaselineEntryV2`].
pub(crate) fn invariant_kind_for_baseline_entry(entry: &BaselineEntryV2) -> Option<InvariantKind> {
    if entry.detector_id == "hir::abstraction_without_generality"
        || entry.lint == "abstraction_without_generality"
    {
        return None;
    }
    let catalog = DetectorCatalog::global();
    if let Some(spec) = lookup_catalog_spec(catalog, &entry.detector_id)
        .or_else(|| lookup_catalog_spec(catalog, &entry.lint))
    {
        if spec.lifecycle.is_wip()
            || spec.lifecycle.is_retired()
            || spec.plane.is_diagnostic_shape()
        {
            return None;
        }
        return match spec.plane {
            DetectorPlane::Invariant(kind) => Some(kind),
            DetectorPlane::DiagnosticShape => None,
        };
    }
    Some(InvariantKind::Hazard)
}

fn lookup_catalog_spec(
    catalog: &'static DetectorCatalog,
    id_or_lint: &str,
) -> Option<&'static crate::catalog::DetectorSpec> {
    if let Some(spec) = catalog.get(id_or_lint) {
        return Some(spec);
    }
    let stripped = id_or_lint
        .strip_prefix("hir::")
        .or_else(|| id_or_lint.strip_prefix("heur::"))
        .or_else(|| id_or_lint.strip_prefix("heuristic::"))?;
    catalog.get(stripped)
}
