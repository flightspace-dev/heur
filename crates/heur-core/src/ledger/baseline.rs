//! Layer A `BaselineV2` persistence, `--replace-tiers` capture guard, and
//! `EvidenceGrade`-enforced ledger merge (`[[HE1109]]` Part I §2 & Part II §5).

use super::classify::{
    evaluate_disappearance, is_same_site_duplicate_entry, strongest_measured_grade,
};
use super::{
    ComparabilityTuple, LedgerError, LedgerFinding, ObservationLedger, TierReceipt,
    LEDGER_SCHEMA_VERSION,
};
use crate::catalog::{EvidenceGrade, Tier};
use crate::metrics::weights::risk_weight;
use crate::passes::t0::{SuppressionKind, SuppressionSite};
use crate::wire::finding::{Axis, Severity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// Schema version stamped on Layer A `.heur/baseline.json` v2 documents.
pub const BASELINE_SCHEMA_VERSION: u32 = 2;

/// Suppression mechanism approved inside `.heur/baseline.json` (`[[HE1109]]`
/// Part I §4.6 & Part II §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovedSuppressionKind {
    Allow,
    Expect,
    DevOnlyFeature,
    JustificationComment,
}

impl From<SuppressionKind> for ApprovedSuppressionKind {
    fn from(kind: SuppressionKind) -> Self {
        match kind {
            SuppressionKind::Allow => Self::Allow,
            SuppressionKind::Expect => Self::Expect,
        }
    }
}

const fn default_approval_count() -> usize {
    1
}

/// Human-reviewed baseline approval for a production suppression site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedSuppression {
    pub path: String,
    pub kind: ApprovedSuppressionKind,
    pub lint_or_feature: String,
    /// Exact multiplicity of approved suppression sites matching `(path, kind, lint_or_feature)`.
    /// Prevents a single baseline approval from whitelisting unlimited new suppressions in the same file.
    #[serde(default = "default_approval_count")]
    pub count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_until: Option<String>,
}

impl ApprovedSuppression {
    /// Returns `true` iff `allowed_until` is set and `today >= allowed_until`.
    pub fn is_expired(&self, today: &str) -> bool {
        self.allowed_until
            .as_deref()
            .is_some_and(|date| today >= date)
    }

    /// Returns `true` iff this approval covers the given canonical `T0`
    /// [`SuppressionSite`].
    pub fn matches_site(&self, site: &SuppressionSite) -> bool {
        let norm_self = crate::path_identity::normalize(&self.path);
        let norm_site = crate::path_identity::normalize(&site.path);
        norm_self == norm_site
            && self.kind == ApprovedSuppressionKind::from(site.kind)
            && self.lint_or_feature == site.lint
    }
}

/// One Layer A finding row inside [`BaselineV2`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineEntryV2 {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reconciliation_keys: Vec<String>,
    pub detector_id: String,
    pub lint: String,
    pub path: String,
    pub line: u32,
    pub severity: Severity,
    pub axis: Axis,
    pub evidence_grade: EvidenceGrade,
    pub rule_revision: u32,
    pub first_seen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_review: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_weight: Option<f64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ext: BTreeMap<String, serde_json::Value>,
}

impl BaselineEntryV2 {
    /// Create a grandfathered baseline entry from a Layer A [`LedgerFinding`].
    pub fn from_ledger_finding(lf: &LedgerFinding, today: &str) -> Self {
        let weight = lf
            .score_breakdown
            .as_ref()
            .map(|b| b.total)
            .unwrap_or_else(|| risk_weight(&lf.finding));
        Self {
            id: lf.finding.id.clone(),
            reconciliation_keys: lf.finding.reconciliation_keys.clone(),
            detector_id: lf.detector_id.clone(),
            lint: lf.finding.lint.0.clone(),
            path: crate::path_identity::normalize(&lf.finding.path),
            line: lf.finding.line,
            severity: lf.finding.severity,
            axis: lf.finding.axis,
            evidence_grade: lf.evidence_grade,
            rule_revision: lf.rule_revision,
            first_seen: today.to_string(),
            last_seen: Some(today.to_string()),
            allowed_until: None,
            rationale: None,
            owner_review: None,
            accepted_weight: Some(weight),
            ext: BTreeMap::new(),
        }
    }

    /// Returns `true` iff `allowed_until` is set and `today >= allowed_until`.
    pub fn is_expired(&self, today: &str) -> bool {
        self.allowed_until
            .as_deref()
            .is_some_and(|date| today >= date)
    }

    /// Entries marked `preserve: true` in `ext` are retained across merges
    /// even when absent from the current scan.
    pub fn is_preserved(&self) -> bool {
        self.ext
            .get("preserve")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }
}

/// Summary statistics returned by [`BaselineV2::merge_ledger`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeStatsV2 {
    pub matched_by_id: usize,
    pub matched_by_rkey: usize,
    pub added: usize,
    pub resolved: usize,
    pub unverified_disappearances: usize,
}

/// Fail-closed error type for [`BaselineV2`] load, save, and capture operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaselineError {
    /// Baseline file uses an unsupported schema version (e.g. legacy v1).
    /// Maps to exit code `2` with actionable recapture guidance.
    UnsupportedVersion {
        got: u32,
        want: u32,
        guidance: String,
    },
    /// `comparability.schema_version` does not match `schema_version`.
    ComparabilityVersionMismatch {
        baseline_version: u32,
        comparability_version: u32,
    },
    /// Attempted to overwrite an existing baseline containing stronger-tier
    /// entries without `--replace-tiers`. Maps to exit code `2`.
    StrongerTierReplacementRefused {
        stronger_entry_count: usize,
        strongest_existing_grade: EvidenceGrade,
        strongest_ledger_grade: Option<EvidenceGrade>,
        guidance: String,
    },
    /// Attempted to merge a ledger produced under a relaxed policy snapshot. Maps to exit code `2`.
    PolicyRelaxed { detail: String },
    /// Attempted to merge a ledger whose feature flags regressed relative to baseline. Maps to exit code `2`.
    FeatureFlagsRegressed { detail: String },
    /// Underlying ledger failed fail-closed schema validation.
    InvalidLedger(LedgerError),
    /// Malformed baseline JSON. Maps to exit code `2`.
    InvalidJson { message: String },
    /// Filesystem I/O failure.
    Io { path: String, message: String },
}

impl BaselineError {
    /// CLI exit code mandated by `[[HE1109]]` Part I §6 & Part II §5:
    /// `2` for fail-closed schema/policy/capture refusals, `3` for I/O crashes.
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::UnsupportedVersion { .. }
            | Self::ComparabilityVersionMismatch { .. }
            | Self::StrongerTierReplacementRefused { .. }
            | Self::PolicyRelaxed { .. }
            | Self::FeatureFlagsRegressed { .. }
            | Self::InvalidLedger(_)
            | Self::InvalidJson { .. } => 2,
            Self::Io { .. } => 3,
        }
    }
}

impl fmt::Display for BaselineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion {
                got,
                want,
                guidance,
            } => write!(
                f,
                "unsupported baseline schema version {got} (expected {want}): {guidance}"
            ),
            Self::ComparabilityVersionMismatch {
                baseline_version,
                comparability_version,
            } => write!(
                f,
                "baseline schema_version ({baseline_version}) does not match comparability.schema_version ({comparability_version})"
            ),
            Self::StrongerTierReplacementRefused {
                stronger_entry_count,
                strongest_existing_grade,
                strongest_ledger_grade,
                guidance,
            } => write!(
                f,
                "refused to replace {stronger_entry_count} baseline entries at stronger grade `{strongest_existing_grade}` using ledger grade `{}`: {guidance}",
                strongest_ledger_grade
                    .map(|g| g.as_str())
                    .unwrap_or("none")
            ),
            Self::PolicyRelaxed { detail } => {
                write!(f, "refused to merge ledger with relaxed policy: {detail}")
            }
            Self::FeatureFlagsRegressed { detail } => {
                write!(
                    f,
                    "refused to merge ledger with regressed feature flags: {detail}"
                )
            }
            Self::InvalidLedger(err) => write!(f, "invalid source ledger: {err}"),
            Self::InvalidJson { message } => write!(f, "invalid baseline JSON: {message}"),
            Self::Io { path, message } => write!(f, "baseline I/O error at {path}: {message}"),
        }
    }
}

impl std::error::Error for BaselineError {}

impl From<LedgerError> for BaselineError {
    fn from(err: LedgerError) -> Self {
        Self::InvalidLedger(err)
    }
}

/// Layer A schema version `2` baseline document (`.heur/baseline.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineV2 {
    pub schema_version: u32,
    pub comparability: ComparabilityTuple,
    /// Per-tier coverage receipts persisted so `--require-improvement` can
    /// compute `baseline_coverage_ratio = files_measured / files_total`.
    #[serde(default)]
    pub tier_receipts: Vec<TierReceipt>,
    /// Tracked `Invariant` finding entries (never `DiagnosticShape`, never `Wip`).
    #[serde(default)]
    pub entries: Vec<BaselineEntryV2>,
    /// Baseline-anchored suppression approvals (`[[HE1107]]`, `[[HE1109]]` §4.6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_suppressions: Vec<ApprovedSuppression>,
}

impl BaselineV2 {
    /// Fail-closed JSON parser that refuses v1 baselines (or any version `!= 2`)
    /// with [`BaselineError::UnsupportedVersion`] instructing the operator to
    /// run `heur baseline capture`.
    pub fn from_json(raw: &str) -> Result<Self, BaselineError> {
        let value: serde_json::Value =
            serde_json::from_str(raw).map_err(|err| BaselineError::InvalidJson {
                message: err.to_string(),
            })?;

        let raw_version = value
            .get("schema_version")
            .or_else(|| value.get("version"))
            .and_then(|v| v.as_u64());
        match raw_version {
            Some(version) => {
                let got = u32::try_from(version).unwrap_or(u32::MAX);
                if got != BASELINE_SCHEMA_VERSION {
                    return Err(unsupported_version_error(got));
                }
            }
            None if value.is_object() => {
                return Err(unsupported_version_error(0));
            }
            None => {}
        }

        let baseline: Self =
            serde_json::from_value(value).map_err(|err| BaselineError::InvalidJson {
                message: err.to_string(),
            })?;
        baseline.validate()?;
        Ok(baseline)
    }

    /// Load and fail-closed validate a [`BaselineV2`] document from `path`.
    pub fn load(path: &Path) -> Result<Self, BaselineError> {
        let raw = std::fs::read_to_string(path).map_err(|err| BaselineError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        Self::from_json(&raw)
    }

    /// Persist this baseline atomically via sibling `.tmp` + rename.
    pub fn save(&self, path: &Path) -> Result<(), BaselineError> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| BaselineError::Io {
                path: parent.display().to_string(),
                message: err.to_string(),
            })?;
        }
        let tmp = with_suffix(path, ".tmp");
        let json = serde_json::to_vec_pretty(self).map_err(|err| BaselineError::InvalidJson {
            message: err.to_string(),
        })?;
        std::fs::write(&tmp, &json).map_err(|err| BaselineError::Io {
            path: tmp.display().to_string(),
            message: err.to_string(),
        })?;
        std::fs::rename(&tmp, path).map_err(|err| BaselineError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        Ok(())
    }

    /// Fail-closed validation of `schema_version` and
    /// `comparability.schema_version`.
    pub fn validate(&self) -> Result<(), BaselineError> {
        if self.schema_version != BASELINE_SCHEMA_VERSION {
            return Err(unsupported_version_error(self.schema_version));
        }
        if self.comparability.schema_version != LEDGER_SCHEMA_VERSION {
            return Err(BaselineError::ComparabilityVersionMismatch {
                baseline_version: self.schema_version,
                comparability_version: self.comparability.schema_version,
            });
        }
        for approval in &self.approved_suppressions {
            if approval.count == 0 {
                return Err(BaselineError::InvalidJson {
                    message: format!(
                        "approved_suppressions entry for {}:{} has invalid count 0 (must be >= 1)",
                        approval.path, approval.lint_or_feature
                    ),
                });
            }
        }
        Ok(())
    }

    /// Compute persisted `baseline_coverage_ratio = files_measured / files_total`
    /// for `tier`, or `None` when no receipt exists or `files_total == 0`.
    pub fn baseline_coverage_ratio(&self, tier: Tier) -> Option<f64> {
        self.tier_receipts
            .iter()
            .find(|receipt| receipt.tier == tier)
            .and_then(TierReceipt::coverage_ratio)
    }

    /// Capture a fresh [`BaselineV2`] from `ledger` (`[[HE1109]]` Part I §2 &
    /// Phase 4 Item 19).
    ///
    /// - Enforces the `--replace-tiers` guard: if `existing` contains entries
    ///   whose `evidence_grade` is strictly stronger than the tiers measured in
    ///   `ledger` (for example, `existing` has `CompilerProven` `T2` entries
    ///   while `ledger` only measured `T0,T1`), returns
    ///   [`BaselineError::StrongerTierReplacementRefused`] unless
    ///   `replace_tiers == true`.
    /// - Captures ONLY `ledger.findings` (never `ledger.experimental` `Wip`
    ///   records and never ungated `ledger.diagnostic_shape` items).
    /// - Records `ledger.suppressions` as grandfathered `approved_suppressions`,
    ///   preserving any existing `rationale` / `allowed_until` metadata.
    pub fn capture(
        ledger: &ObservationLedger,
        existing: Option<&BaselineV2>,
        replace_tiers: bool,
    ) -> Result<Self, BaselineError> {
        Self::capture_with_extra_suppressions(ledger, existing, replace_tiers, &[])
    }

    /// Capture a fresh [`BaselineV2`] from `ledger` plus non-attribute suppression
    /// sites (`dev_only_features`, `justification_comment_markers`) extracted in `T0`.
    pub fn capture_with_extra_suppressions(
        ledger: &ObservationLedger,
        existing: Option<&BaselineV2>,
        replace_tiers: bool,
        extra_suppressions: &[(String, ApprovedSuppressionKind, String)],
    ) -> Result<Self, BaselineError> {
        ledger.validate()?;

        if let Some(prev) = existing {
            if !replace_tiers {
                check_replace_tiers_guard(ledger, prev)?;
            }
        }

        let today = today_utc();
        let entries = ledger
            .findings
            .iter()
            .map(|lf| BaselineEntryV2::from_ledger_finding(lf, &today))
            .collect();

        let approved_suppressions =
            capture_approved_suppressions(ledger, existing, extra_suppressions);

        Ok(Self {
            schema_version: BASELINE_SCHEMA_VERSION,
            comparability: ledger.comparability.clone(),
            tier_receipts: ledger.tier_receipts.clone(),
            entries,
            approved_suppressions,
        })
    }

    /// Merge `ledger` into this baseline under the `EvidenceGrade` Non-Downgrade
    /// firewall (`[[HE1109]]` Part I §2 & Part II §5):
    ///
    /// - Matches `ledger.findings` against `self.entries` by primary ID, then
    ///   reconciliation keys, preserving `first_seen`, `allowed_until`,
    ///   `rationale`, `owner_review`, and `accepted_weight`.
    /// - Never imports `ledger.experimental` (`Wip`) or `ledger.diagnostic_shape`.
    /// - Unmatched existing entries are checked via
    ///   [`evaluate_disappearance`]:
    ///   - Verified disappearances are pruned unless `keep_resolved == true` or
    ///     `preserve: true` is set in `ext`.
    ///   - Unverified disappearances (unmeasured/skipped stronger tier, file in
    ///     `Degraded` tier's `skipped_files`, `rule_revision` change, or weaker
    ///     `EvidenceGrade`) are RETAINED intact and counted in
    ///     `MergeStatsV2.unverified_disappearances` with ZERO resolved credit.
    pub fn merge_ledger(
        &mut self,
        ledger: &ObservationLedger,
        keep_resolved: bool,
    ) -> Result<MergeStatsV2, BaselineError> {
        ledger.validate()?;
        check_merge_comparability(&self.comparability, &ledger.comparability)?;

        let today = today_utc();
        let mut stats = MergeStatsV2::default();
        let original_len = self.entries.len();
        let (lookup_by_id, lookup_by_rkey) = build_merge_lookups(&self.entries);
        let current_ids: BTreeSet<&str> = ledger
            .findings
            .iter()
            .map(|lf| lf.finding.id.as_str())
            .collect();
        let mut matched = vec![false; original_len];
        let mut collapsed_duplicate = vec![false; original_len];

        for lf in &ledger.findings {
            if let Some(&idx) = lookup_by_id
                .get(&lf.finding.id)
                .filter(|&&i| !collapsed_duplicate[i])
            {
                matched[idx] = true;
                collapse_site_siblings(
                    &mut self.entries[..original_len],
                    idx,
                    &current_ids,
                    &matched,
                    &mut collapsed_duplicate,
                );
                refresh_matched_entry(&mut self.entries[idx], lf, &today);
                stats.matched_by_id += 1;
                continue;
            }
            if let Some(idx) = find_rkey_match(
                lf,
                &lookup_by_rkey,
                &self.entries,
                &current_ids,
                &matched,
                &collapsed_duplicate,
            ) {
                matched[idx] = true;
                collapse_site_siblings(
                    &mut self.entries[..original_len],
                    idx,
                    &current_ids,
                    &matched,
                    &mut collapsed_duplicate,
                );
                self.entries[idx].id = lf.finding.id.clone();
                refresh_matched_entry(&mut self.entries[idx], lf, &today);
                stats.matched_by_rkey += 1;
                continue;
            }
            self.entries
                .push(BaselineEntryV2::from_ledger_finding(lf, &today));
            stats.added += 1;
        }

        remove_collapsed_duplicates(&mut self.entries, &mut matched, &collapsed_duplicate);

        let mut idx = 0;
        while idx < self.entries.len() {
            let is_unmatched = !matched.get(idx).copied().unwrap_or(true);
            if !is_unmatched {
                idx += 1;
                continue;
            }
            match evaluate_disappearance(&self.entries[idx], ledger) {
                Ok(()) => {
                    if !keep_resolved && !self.entries[idx].is_preserved() {
                        self.entries.remove(idx);
                        if idx < matched.len() {
                            matched.remove(idx);
                        }
                        stats.resolved += 1;
                    } else {
                        idx += 1;
                    }
                }
                Err(_) => {
                    // EvidenceGrade firewall: retain unverified disappearances
                    // intact and grant zero resolved credit.
                    stats.unverified_disappearances += 1;
                    idx += 1;
                }
            }
        }

        self.comparability = ledger.comparability.clone();
        merge_tier_receipts(&mut self.tier_receipts, &ledger.tier_receipts);
        Ok(stats)
    }
}

fn check_merge_comparability(
    baseline: &ComparabilityTuple,
    incoming: &ComparabilityTuple,
) -> Result<(), BaselineError> {
    let base_has_policy = baseline
        .policy_snapshot
        .as_object()
        .is_some_and(|obj| !obj.is_empty());
    let incoming_has_policy = incoming
        .policy_snapshot
        .as_object()
        .is_some_and(|obj| !obj.is_empty());

    if base_has_policy || incoming_has_policy {
        let base_snap: crate::config::PolicySnapshot =
            serde_json::from_value(baseline.policy_snapshot.clone()).map_err(|err| {
                BaselineError::PolicyRelaxed {
                    detail: format!("baseline comparability.policy_snapshot is invalid: {err}"),
                }
            })?;
        let cur_snap: crate::config::PolicySnapshot =
            serde_json::from_value(incoming.policy_snapshot.clone()).map_err(|err| {
                BaselineError::PolicyRelaxed {
                    detail: format!(
                        "incoming ledger comparability.policy_snapshot is missing or invalid: {err}"
                    ),
                }
            })?;
        if let crate::config::PolicyDiff::Relaxed(relaxations) = base_snap.diff(&cur_snap) {
            let summary: Vec<String> = relaxations.iter().map(ToString::to_string).collect();
            return Err(BaselineError::PolicyRelaxed {
                detail: format!(
                    "incoming ledger relaxed {} policy field(s): {}",
                    relaxations.len(),
                    summary.join("; ")
                ),
            });
        }
    }

    if !incoming.is_feature_superset_of(&baseline.feature_flags) {
        return Err(BaselineError::FeatureFlagsRegressed {
            detail: format!(
                "incoming feature_flags {:?} is not a superset of baseline feature_flags {:?}",
                incoming.feature_flags, baseline.feature_flags
            ),
        });
    }

    Ok(())
}

fn unsupported_version_error(got: u32) -> BaselineError {
    BaselineError::UnsupportedVersion {
        got,
        want: BASELINE_SCHEMA_VERSION,
        guidance: format!(
            "Baseline schema version {got} is no longer supported (expected version {BASELINE_SCHEMA_VERSION}). Run `heur baseline capture` to create a schema v{BASELINE_SCHEMA_VERSION} baseline."
        ),
    }
}

fn check_replace_tiers_guard(
    ledger: &ObservationLedger,
    existing: &BaselineV2,
) -> Result<(), BaselineError> {
    let ledger_grade = strongest_measured_grade(ledger);
    let mut unverified_count = 0usize;
    let mut strongest_existing: Option<EvidenceGrade> = None;

    for entry in &existing.entries {
        if entry.evidence_grade == EvidenceGrade::Statistical {
            continue;
        }
        let unverified = matches!(
            evaluate_disappearance(entry, ledger),
            Err(super::classify::UnverifiedReason::TierNotMeasured { .. }
                | super::classify::UnverifiedReason::FileSkippedInDegradedTier { .. }
                | super::classify::UnverifiedReason::InsufficientEvidenceGrade { .. })
        );
        if unverified {
            unverified_count += 1;
            strongest_existing = match strongest_existing {
                None => Some(entry.evidence_grade),
                Some(prev) if entry.evidence_grade.dominates(&prev) => Some(entry.evidence_grade),
                Some(prev) => Some(prev),
            };
        }
    }

    if unverified_count > 0 {
        let strongest_existing_grade = strongest_existing.unwrap_or(EvidenceGrade::CompilerProven);
        return Err(BaselineError::StrongerTierReplacementRefused {
            stronger_entry_count: unverified_count,
            strongest_existing_grade,
            strongest_ledger_grade: ledger_grade,
            guidance: "Pass `--replace-tiers` to `heur baseline capture` if you intend to replace unverified or stronger-tier baseline entries (e.g. T2, ClippyIngest, or files skipped in a Degraded tier), or run all required tiers/artifacts before capturing.".to_string(),
        });
    }
    Ok(())
}

fn capture_approved_suppressions(
    ledger: &ObservationLedger,
    existing: Option<&BaselineV2>,
    extra_suppressions: &[(String, ApprovedSuppressionKind, String)],
) -> Vec<ApprovedSuppression> {
    let mut out: Vec<ApprovedSuppression> = Vec::new();
    let mut index_by_key: BTreeMap<(String, ApprovedSuppressionKind, String), usize> =
        BTreeMap::new();

    for site in &ledger.suppressions {
        let path = crate::path_identity::normalize(&site.path);
        let kind = ApprovedSuppressionKind::from(site.kind);
        let key = (path.clone(), kind, site.lint.clone());
        if let Some(&idx) = index_by_key.get(&key) {
            out[idx].count += 1;
            continue;
        }
        let prev = existing.and_then(|b| {
            b.approved_suppressions
                .iter()
                .find(|s| s.matches_site(site))
        });
        let idx = out.len();
        index_by_key.insert(key, idx);
        out.push(ApprovedSuppression {
            path,
            kind,
            lint_or_feature: site.lint.clone(),
            count: 1,
            rationale: prev.and_then(|s| s.rationale.clone()),
            allowed_until: prev.and_then(|s| s.allowed_until.clone()),
        });
    }

    for (raw_path, kind, lint_or_feature) in extra_suppressions {
        let path = crate::path_identity::normalize(raw_path);
        let key = (path.clone(), *kind, lint_or_feature.clone());
        if let Some(&idx) = index_by_key.get(&key) {
            out[idx].count += 1;
            continue;
        }
        let prev = existing.and_then(|b| {
            b.approved_suppressions.iter().find(|s| {
                crate::path_identity::normalize(&s.path) == path
                    && s.kind == *kind
                    && s.lint_or_feature == *lint_or_feature
            })
        });
        let idx = out.len();
        index_by_key.insert(key, idx);
        out.push(ApprovedSuppression {
            path,
            kind: *kind,
            lint_or_feature: lint_or_feature.clone(),
            count: 1,
            rationale: prev.and_then(|s| s.rationale.clone()),
            allowed_until: prev.and_then(|s| s.allowed_until.clone()),
        });
    }
    out
}

fn merge_tier_receipts(existing: &mut Vec<TierReceipt>, incoming: &[TierReceipt]) {
    for receipt in incoming {
        if let Some(slot) = existing.iter_mut().find(|r| r.tier == receipt.tier) {
            if receipt.is_active_measurement() || !slot.is_active_measurement() {
                *slot = receipt.clone();
            }
        } else {
            existing.push(receipt.clone());
        }
    }
    existing.sort_by_key(|receipt| receipt.tier);
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

type MergeLookups = (BTreeMap<String, usize>, BTreeMap<String, Vec<usize>>);

fn build_merge_lookups(entries: &[BaselineEntryV2]) -> MergeLookups {
    let by_id: BTreeMap<String, usize> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.id.clone(), i))
        .collect();
    let mut by_rkey: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, e) in entries.iter().enumerate() {
        for k in &e.reconciliation_keys {
            by_rkey
                .entry(crate::path_identity::normalize_reconciliation_key(k))
                .or_default()
                .push(i);
        }
    }
    (by_id, by_rkey)
}

fn collapse_site_siblings(
    entries: &mut [BaselineEntryV2],
    primary_idx: usize,
    current_ids: &BTreeSet<&str>,
    matched_flags: &[bool],
    collapsed_flags: &mut [bool],
) {
    let primary_snapshot = entries[primary_idx].clone();
    let mut extra_rkeys = Vec::new();
    let mut earliest_first_seen = primary_snapshot.first_seen.clone();
    for j in 0..entries.len() {
        if j == primary_idx
            || matched_flags[j]
            || collapsed_flags[j]
            || current_ids.contains(entries[j].id.as_str())
        {
            continue;
        }
        if !is_same_site_duplicate_entry(&primary_snapshot, &entries[j]) {
            continue;
        }
        collapsed_flags[j] = true;
        if entries[j].first_seen < earliest_first_seen {
            earliest_first_seen = entries[j].first_seen.clone();
        }
        for k in &entries[j].reconciliation_keys {
            if !extra_rkeys.contains(k) {
                extra_rkeys.push(k.clone());
            }
        }
    }
    entries[primary_idx].first_seen = earliest_first_seen;
    for k in extra_rkeys {
        if !entries[primary_idx].reconciliation_keys.contains(&k) {
            entries[primary_idx].reconciliation_keys.push(k);
        }
    }
}

fn refresh_matched_entry(entry: &mut BaselineEntryV2, lf: &LedgerFinding, today: &str) {
    entry.last_seen = Some(today.to_string());
    entry.path = crate::path_identity::normalize(&lf.finding.path);
    entry.line = lf.finding.line;
    entry.severity = lf.finding.severity;
    entry.axis = lf.finding.axis;
    entry.detector_id = lf.detector_id.clone();
    entry.lint = lf.finding.lint.0.clone();
    // Never silently downgrade an entry's recorded evidence grade on merge.
    if lf.evidence_grade.dominates(&entry.evidence_grade) {
        entry.evidence_grade = lf.evidence_grade;
    }
    entry.rule_revision = lf.rule_revision;
    for k in &lf.finding.reconciliation_keys {
        if !entry.reconciliation_keys.contains(k) {
            entry.reconciliation_keys.push(k.clone());
        }
    }
}

fn find_rkey_match(
    lf: &LedgerFinding,
    lookup_by_rkey: &BTreeMap<String, Vec<usize>>,
    entries: &[BaselineEntryV2],
    current_ids: &BTreeSet<&str>,
    matched: &[bool],
    collapsed_duplicate: &[bool],
) -> Option<usize> {
    lf.finding.reconciliation_keys.iter().find_map(|k| {
        let norm = crate::path_identity::normalize_reconciliation_key(k);
        lookup_by_rkey.get(&norm).and_then(|indices| {
            indices.iter().copied().find(|&idx| {
                !matched[idx]
                    && !collapsed_duplicate[idx]
                    && !current_ids.contains(entries[idx].id.as_str())
            })
        })
    })
}

fn remove_collapsed_duplicates(
    entries: &mut Vec<BaselineEntryV2>,
    matched: &mut Vec<bool>,
    collapsed_duplicate: &[bool],
) {
    let mut idx = 0;
    let mut orig_idx = 0;
    while orig_idx < collapsed_duplicate.len() && idx < entries.len() {
        if collapsed_duplicate[orig_idx] {
            entries.remove(idx);
            matched.remove(idx);
        } else {
            idx += 1;
        }
        orig_idx += 1;
    }
}

pub(crate) fn today_utc() -> String {
    let iso = crate::wire::chrono_like_now();
    iso.split('T').next().unwrap_or("").to_string()
}
