//! Bounded Agentic Diff Lens (`--format agent-json`) (`[[HE1109]]` Part II §4,
//! Non-Functional Requirements, Phase 4 Item 20).
//!
//! Produces a single deterministic JSON stdout [`AgentJsonEnvelope`] with hard
//! serialized byte caps:
//! - `culprit_finding_ids` JSON array `<= AGENT_CULPRIT_IDS_MAX_BYTES` (`20 KiB`)
//! - Summary envelope (without `touched_findings`) `<= AGENT_SUMMARY_MAX_BYTES` (`32 KiB`)
//! - Full touched-file detail envelope `<= AGENT_TOUCHED_DETAIL_MAX_BYTES` (`256 KiB`)
//!
//! Strictly excludes `DiagnosticShape` and `Wip` (`ledger.experimental`) items
//! and prioritizes `Hazard + Deny` findings first.

use super::invariant_kind;
use crate::catalog::InvariantKind;
use crate::gate::{AxisLedger, GateExplain, GateOutcome, GateRefusal, SuppressionSummary};
use crate::ledger::{
    LedgerFinding, MeasurementState, ObservationLedger, TierReceipt, LEDGER_SCHEMA_VERSION,
};
use crate::wire::finding::{Axis, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Hard maximum serialized byte size for summary-only `AgentJsonEnvelope` (`32 KiB`).
pub const AGENT_SUMMARY_MAX_BYTES: usize = 32 * 1024;

/// Hard maximum serialized byte size for the `culprit_finding_ids` JSON array (`20 KiB`).
pub const AGENT_CULPRIT_IDS_MAX_BYTES: usize = 20 * 1024;

/// Hard maximum serialized byte size for full touched-detail `AgentJsonEnvelope` (`256 KiB`).
pub const AGENT_TOUCHED_DETAIL_MAX_BYTES: usize = 256 * 1024;

/// Compact Invariant Plane audit summary carried on [`AgentJsonEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSummaryCompact {
    pub safety: AxisLedger,
    pub hazard: AxisLedger,
    pub anti_gaming: AxisLedger,
    pub suppressions: SuppressionSummary,
    pub new_denies: usize,
    pub expired_exemptions: usize,
}

/// Compact Invariant finding projection carried inside
/// [`AgentJsonEnvelope::touched_findings`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompactFinding {
    pub id: String,
    pub detector_id: String,
    pub lint: String,
    /// `"invariant_hazard"` or `"invariant_anti_gaming"`.
    pub plane: String,
    pub severity: String,
    pub axis: String,
    pub path: String,
    pub line: usize,
    pub col: usize,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<serde_json::Value>,
}

/// Deterministic truncation pointer emitted whenever any culprit ID or finding
/// was omitted to respect the hard stdout byte budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TruncationNotice {
    pub omitted_count: usize,
    pub full_ledger_path: Option<String>,
}

/// Bounded JSON stdout contract for `--format agent-json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentJsonEnvelope {
    pub schema_version: u32,
    pub outcome: GateOutcome,
    pub tier_receipts: Vec<TierReceipt>,
    pub audit_summary: AuditSummaryCompact,
    pub culprit_finding_ids: Vec<String>,
    pub omitted_culprit_count: usize,
    pub touched_findings: Vec<CompactFinding>,
    pub truncated: Option<TruncationNotice>,
    pub retained_run_dir: Option<String>,
}

/// Build a bounded, deterministic [`AgentJsonEnvelope`] from immutable Layer A
/// (`ledger`) and gate verdict (`gate`).
///
/// - `touched_paths == Some(empty)`: emits a summary-only envelope guaranteed
///   `<= AGENT_SUMMARY_MAX_BYTES` (`32 KiB`).
/// - `touched_paths == Some(non_empty)`: includes prioritized Invariant
///   findings matching those normalized paths up to `<= AGENT_TOUCHED_DETAIL_MAX_BYTES`
///   (`256 KiB`).
/// - `touched_paths == None`: includes prioritized Invariant findings across
///   the ledger up to `<= AGENT_TOUCHED_DETAIL_MAX_BYTES` (`256 KiB`).
pub fn build_agent_json_envelope(
    ledger: &ObservationLedger,
    gate: &GateExplain,
    touched_paths: Option<&BTreeSet<String>>,
    full_ledger_path: Option<String>,
) -> AgentJsonEnvelope {
    let audit_summary = AuditSummaryCompact {
        safety: gate.audit.safety.clone(),
        hazard: gate.audit.hazard.clone(),
        anti_gaming: gate.audit.anti_gaming.clone(),
        suppressions: gate.audit.suppressions.clone(),
        new_denies: gate.audit.new_denies,
        expired_exemptions: gate.audit.expired_exemptions,
    };

    let tier_receipts = if gate.tier_receipts.is_empty() {
        ledger.tier_receipts.clone()
    } else {
        gate.tier_receipts.clone()
    };

    // 1. Cap culprit_finding_ids strictly <= AGENT_CULPRIT_IDS_MAX_BYTES (20 KiB).
    let (culprit_finding_ids, omitted_culprit_count) =
        cap_culprit_ids(&gate.culprit_finding_ids, AGENT_CULPRIT_IDS_MAX_BYTES);

    let initial_truncated = if omitted_culprit_count > 0 {
        Some(TruncationNotice {
            omitted_count: omitted_culprit_count,
            full_ledger_path: full_ledger_path.clone(),
        })
    } else {
        None
    };

    let mut envelope = AgentJsonEnvelope {
        schema_version: LEDGER_SCHEMA_VERSION,
        outcome: gate.outcome.clone(),
        tier_receipts,
        audit_summary,
        culprit_finding_ids,
        omitted_culprit_count,
        touched_findings: Vec::new(),
        truncated: initial_truncated,
        retained_run_dir: gate.retained_run_dir.clone(),
    };

    // 2. Enforce summary-only envelope cap <= AGENT_SUMMARY_MAX_BYTES (32 KiB)
    //    BEFORE appending any touched_findings.
    let (summary_omitted_receipts, dropped_ledger_path) =
        enforce_summary_cap(&mut envelope, full_ledger_path.as_deref());
    let effective_ledger_path = if dropped_ledger_path {
        None
    } else {
        full_ledger_path.as_deref()
    };

    // 3. Select and prioritize Invariant findings (zero DiagnosticShape / zero Wip).
    let normalized_touched: Option<BTreeSet<String>> = touched_paths.map(|set| {
        set.iter()
            .map(|p| crate::path_identity::normalize(p))
            .collect()
    });

    if normalized_touched.as_ref().is_some_and(BTreeSet::is_empty) {
        return envelope;
    }

    let mut candidates: Vec<(FindingPriorityKey, CompactFinding)> = ledger
        .findings
        .iter()
        .filter_map(|lf| {
            let kind = invariant_kind(lf)?;
            let norm_path = crate::path_identity::normalize(&lf.finding.path);
            if let Some(ref touched) = normalized_touched {
                if !touched.contains(&norm_path) {
                    return None;
                }
            }
            let key = FindingPriorityKey::from_finding(kind, lf, &norm_path);
            let compact = compact_finding_from_ledger(lf, kind, norm_path);
            Some((key, compact))
        })
        .collect();

    candidates.sort_by(|a, b| a.0.cmp(&b.0));

    let total_candidates = candidates.len();
    let mut omitted_findings: usize = 0;

    // Account for worst-case TruncationNotice byte delta so adding the notice
    // upon truncation never pushes the final JSON over 256 KiB.
    let base_bytes = serialized_byte_len(&envelope);
    let truncation_reserve = truncation_notice_overhead(
        &envelope,
        envelope
            .omitted_culprit_count
            .saturating_add(total_candidates),
        effective_ledger_path,
    );

    let mut running_bytes = base_bytes;

    for (idx, (_, compact)) in candidates.into_iter().enumerate() {
        let item_bytes = serialized_byte_len(&compact);
        let delta = if envelope.touched_findings.is_empty() {
            item_bytes
        } else {
            item_bytes + 1 // comma separator
        };
        let remaining_after = total_candidates - idx - 1;
        let reserve = if remaining_after > 0 || envelope.omitted_culprit_count > 0 {
            truncation_reserve
        } else {
            0
        };

        if running_bytes + delta + reserve <= AGENT_TOUCHED_DETAIL_MAX_BYTES {
            envelope.touched_findings.push(compact);
            running_bytes += delta;
        } else {
            omitted_findings = total_candidates - idx;
            break;
        }
    }

    update_truncation_notice(
        &mut envelope,
        omitted_findings.saturating_add(summary_omitted_receipts),
        effective_ledger_path,
    );

    // Final exact verification loop against serde_json::to_vec output.
    while serialized_byte_len(&envelope) > AGENT_TOUCHED_DETAIL_MAX_BYTES
        && !envelope.touched_findings.is_empty()
    {
        envelope.touched_findings.pop();
        omitted_findings += 1;
        update_truncation_notice(
            &mut envelope,
            omitted_findings.saturating_add(summary_omitted_receipts),
            effective_ledger_path,
        );
    }

    envelope
}

/// Serialize an [`AgentJsonEnvelope`] as compact JSON.
pub fn render_agent_json(envelope: &AgentJsonEnvelope) -> Result<String, serde_json::Error> {
    serde_json::to_string(envelope)
}

fn cap_culprit_ids(ids: &[String], max_bytes: usize) -> (Vec<String>, usize) {
    let mut kept = Vec::new();
    let mut array_bytes: usize = 2; // "[]"

    for (idx, id) in ids.iter().enumerate() {
        let item_bytes = serialized_byte_len(id);
        let delta = if kept.is_empty() {
            item_bytes
        } else {
            item_bytes + 1
        };
        if array_bytes + delta <= max_bytes {
            kept.push(id.clone());
            array_bytes += delta;
        } else {
            return (kept, ids.len() - idx);
        }
    }

    (kept, 0)
}

fn enforce_summary_cap(
    envelope: &mut AgentJsonEnvelope,
    full_ledger_path: Option<&str>,
) -> (usize, bool) {
    // Pass 1: drop culprit IDs from the tail if summary exceeds 32 KiB.
    while serialized_byte_len(envelope) > AGENT_SUMMARY_MAX_BYTES
        && !envelope.culprit_finding_ids.is_empty()
    {
        envelope.culprit_finding_ids.pop();
        envelope.omitted_culprit_count += 1;
        update_truncation_notice(envelope, 0, full_ledger_path);
    }

    // Pass 2: trim skipped_files in envelope's tier_receipts copy (never mutates ledger).
    if serialized_byte_len(envelope) > AGENT_SUMMARY_MAX_BYTES {
        for idx in 0..envelope.tier_receipts.len() {
            if !envelope.tier_receipts[idx].skipped_files.is_empty() {
                let count = envelope.tier_receipts[idx].skipped_files.len();
                envelope.tier_receipts[idx].skipped_files.clear();
                envelope.tier_receipts[idx]
                    .skipped_files
                    .push(format!("<{count} skipped file(s) omitted for summary cap>"));
                if serialized_byte_len(envelope) <= AGENT_SUMMARY_MAX_BYTES {
                    return (0, false);
                }
            }
        }
    }

    // Pass 3: shrink verbose reason strings inside envelope copy if still over cap.
    if serialized_byte_len(envelope) > AGENT_SUMMARY_MAX_BYTES {
        for receipt in &mut envelope.tier_receipts {
            shrink_measurement_state(&mut receipt.state, 128);
        }
        if let GateOutcome::Refused(ref mut refusal) = envelope.outcome {
            shrink_refusal(refusal, 256);
        }
    }

    // Pass 4: strict guarantee that the serialized summary envelope never exceeds
    // AGENT_SUMMARY_MAX_BYTES (32 KiB) even with pathological refusal payloads.
    let mut dropped_ledger_path = false;
    if serialized_byte_len(envelope) > AGENT_SUMMARY_MAX_BYTES {
        for receipt in &mut envelope.tier_receipts {
            receipt.skipped_files.clear();
            shrink_measurement_state(&mut receipt.state, 64);
        }
        if let GateOutcome::Refused(ref mut refusal) = envelope.outcome {
            shrink_refusal_hard(refusal);
        }
    }
    if serialized_byte_len(envelope) > AGENT_SUMMARY_MAX_BYTES {
        if let Some(ref mut path) = envelope.retained_run_dir {
            truncate_in_place(path, 256);
        }
        if let Some(ref mut notice) = envelope.truncated {
            if let Some(ref mut path) = notice.full_ledger_path {
                truncate_in_place(path, 256);
            }
        }
    }
    let mut popped_receipts = 0usize;
    while serialized_byte_len(envelope) > AGENT_SUMMARY_MAX_BYTES
        && !envelope.tier_receipts.is_empty()
    {
        envelope.tier_receipts.pop();
        popped_receipts += 1;
    }
    if popped_receipts > 0 {
        let mut notice_path = full_ledger_path.map(str::to_owned);
        if let Some(ref mut path) = notice_path {
            truncate_in_place(path, 256);
        }
        let total_omitted = envelope
            .omitted_culprit_count
            .saturating_add(popped_receipts);
        envelope.truncated = Some(TruncationNotice {
            omitted_count: total_omitted,
            full_ledger_path: notice_path,
        });
        if serialized_byte_len(envelope) > AGENT_SUMMARY_MAX_BYTES {
            if let Some(ref mut notice) = envelope.truncated {
                notice.full_ledger_path = None;
                dropped_ledger_path = true;
            }
        }
        while serialized_byte_len(envelope) > AGENT_SUMMARY_MAX_BYTES
            && !envelope.tier_receipts.is_empty()
        {
            envelope.tier_receipts.pop();
            popped_receipts += 1;
            if let Some(ref mut notice) = envelope.truncated {
                notice.omitted_count = envelope
                    .omitted_culprit_count
                    .saturating_add(popped_receipts);
            }
        }
    }
    (popped_receipts, dropped_ledger_path)
}

fn shrink_measurement_state(state: &mut MeasurementState, max_chars: usize) {
    match state {
        MeasurementState::Measured => {}
        MeasurementState::Unverified { reason }
        | MeasurementState::Skipped { reason }
        | MeasurementState::Degraded { reason }
        | MeasurementState::Failed { reason } => truncate_in_place(reason, max_chars),
    }
}

fn shrink_refusal(refusal: &mut GateRefusal, max_chars: usize) {
    match refusal {
        GateRefusal::EnvOverrideForbidden { vars } => {
            if vars.len() > 16 {
                let total = vars.len();
                vars.truncate(16);
                vars.push(format!("... (+{} more)", total - 16));
            }
            for var in vars.iter_mut() {
                truncate_in_place(var, 64);
            }
        }
        GateRefusal::PolicyRelaxed { relaxations } => {
            if relaxations.len() > 8 {
                relaxations.truncate(8);
            }
            for rel in relaxations.iter_mut() {
                shrink_policy_relaxation(rel, 128);
            }
        }
        GateRefusal::MissingRequiredTier { reason, .. } => truncate_in_place(reason, max_chars),
        GateRefusal::NightlyAbiDrift {
            expected_rustc,
            rebuild_command,
            detail,
        } => {
            if let Some(s) = expected_rustc {
                truncate_in_place(s, 128);
            }
            if let Some(s) = rebuild_command {
                truncate_in_place(s, 256);
            }
            truncate_in_place(detail, max_chars);
        }
        GateRefusal::InsufficientCoverage { reason, .. } => truncate_in_place(reason, max_chars),
        GateRefusal::InvalidConfig { detail } => truncate_in_place(detail, max_chars),
        GateRefusal::BaselineIncompatible { detail } => truncate_in_place(detail, max_chars),
    }
}

fn shrink_refusal_hard(refusal: &mut GateRefusal) {
    match refusal {
        GateRefusal::EnvOverrideForbidden { vars } => {
            vars.truncate(4);
            for var in vars.iter_mut() {
                truncate_in_place(var, 32);
            }
        }
        GateRefusal::PolicyRelaxed { relaxations } => {
            relaxations.truncate(2);
            for rel in relaxations.iter_mut() {
                shrink_policy_relaxation(rel, 48);
            }
        }
        GateRefusal::MissingRequiredTier { reason, .. } => truncate_in_place(reason, 64),
        GateRefusal::NightlyAbiDrift {
            expected_rustc,
            rebuild_command,
            detail,
        } => {
            *expected_rustc = None;
            *rebuild_command = None;
            truncate_in_place(detail, 64);
        }
        GateRefusal::InsufficientCoverage { reason, .. } => truncate_in_place(reason, 64),
        GateRefusal::InvalidConfig { detail } => truncate_in_place(detail, 64),
        GateRefusal::BaselineIncompatible { detail } => truncate_in_place(detail, 64),
    }
}

fn shrink_policy_relaxation(rel: &mut crate::config::PolicyRelaxation, max_chars: usize) {
    use crate::config::PolicyRelaxation;
    match rel {
        PolicyRelaxation::TierRemoved { stage, .. } => truncate_in_place(stage, max_chars),
        PolicyRelaxation::GateSwitchDisabled { field } => truncate_in_place(field, max_chars),
        PolicyRelaxation::ClippyLintRemoved { lint } => truncate_in_place(lint, max_chars),
        PolicyRelaxation::ExclusionAdded { field, entry }
        | PolicyRelaxation::TriggerEntryRemoved { field, entry } => {
            truncate_in_place(field, max_chars);
            truncate_in_place(entry, max_chars);
        }
        PolicyRelaxation::SchemaVersionChanged { .. }
        | PolicyRelaxation::SuppressionGateWeakened { .. }
        | PolicyRelaxation::CoverageFloorLowered { .. }
        | PolicyRelaxation::ClippyDefaultsDisabled => {}
    }
}

fn truncate_in_place(s: &mut String, max_chars: usize) {
    if s.chars().count() <= max_chars {
        return;
    }
    let prefix: String = s.chars().take(max_chars.saturating_sub(3)).collect();
    s.clear();
    s.push_str(&prefix);
    s.push_str("...");
}

fn update_truncation_notice(
    envelope: &mut AgentJsonEnvelope,
    omitted_findings: usize,
    full_ledger_path: Option<&str>,
) {
    let total_omitted = envelope.omitted_culprit_count + omitted_findings;
    envelope.truncated = if total_omitted > 0 {
        Some(TruncationNotice {
            omitted_count: total_omitted,
            full_ledger_path: full_ledger_path.map(str::to_owned),
        })
    } else {
        None
    };
}

fn truncation_notice_overhead(
    envelope: &AgentJsonEnvelope,
    worst_case_omitted: usize,
    full_ledger_path: Option<&str>,
) -> usize {
    let current = serialized_byte_len(&envelope.truncated);
    let candidate = Some(TruncationNotice {
        omitted_count: worst_case_omitted.max(1),
        full_ledger_path: full_ledger_path.map(str::to_owned),
    });
    serialized_byte_len(&candidate).saturating_sub(current)
}

fn serialized_byte_len<T: Serialize>(value: &T) -> usize {
    serde_json::to_vec(value).map_or(0, |buf| buf.len())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FindingPriorityKey {
    bucket: u8,
    path: String,
    line: u32,
    col: u32,
    id: String,
}

impl FindingPriorityKey {
    fn from_finding(kind: InvariantKind, lf: &LedgerFinding, norm_path: &str) -> Self {
        let f = &lf.finding;
        // Priority:
        // 0: Deny + Hazard
        // 1: Hazard + Safety
        // 2: Hazard (other)
        // 3: AntiGaming + Deny
        // 4: AntiGaming (other)
        let bucket = match (kind, f.severity, f.axis) {
            (InvariantKind::Hazard, Severity::Deny, _) => 0,
            (InvariantKind::Hazard, _, Axis::Safety) => 1,
            (InvariantKind::Hazard, _, _) => 2,
            (InvariantKind::AntiGaming, Severity::Deny, _) => 3,
            (InvariantKind::AntiGaming, _, _) => 4,
        };
        Self {
            bucket,
            path: norm_path.to_owned(),
            line: f.line,
            col: f.col,
            id: f.id.clone(),
        }
    }
}

fn compact_finding_from_ledger(
    lf: &LedgerFinding,
    kind: InvariantKind,
    norm_path: String,
) -> CompactFinding {
    let f = &lf.finding;
    let plane = match kind {
        InvariantKind::Hazard => "invariant_hazard",
        InvariantKind::AntiGaming => "invariant_anti_gaming",
    };
    CompactFinding {
        id: f.id.clone(),
        detector_id: lf.detector_id.clone(),
        lint: f.lint.0.clone(),
        plane: plane.to_owned(),
        severity: f.severity.as_str().to_owned(),
        axis: f.axis.as_str().to_owned(),
        path: norm_path,
        line: f.line as usize,
        col: f.col as usize,
        message: f.message.clone(),
        remediation: f.remediation.as_ref().map(|r| r.suggestion.clone()),
        evidence: lf.evidence.clone().or_else(|| f.evidence.clone()),
    }
}
