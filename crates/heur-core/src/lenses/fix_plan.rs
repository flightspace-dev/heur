//! Stateless Markdown fix-plan lens over Layer A [`ObservationLedger`] and
//! optional [`GateExplain`] (`[[HE1109]]` Phase 4 Item 20).
//!
//! Renders a concise, prioritized Markdown checklist of culprit/new Invariant
//! findings grouped strictly by priority:
//! `Deny` -> `Safety` -> `Hazard` -> `Anti-gaming`.
//!
//! Never mixes `DiagnosticShape` or `Wip` (`ledger.experimental`) into
//! required fix items.

use super::{extract_churn_inquiry, invariant_kind, plain_english_metric_label, push_fmt};
use crate::catalog::InvariantKind;
use crate::gate::{GateExplain, GateOutcome};
use crate::ledger::{LedgerFinding, ObservationLedger};
use crate::metrics::churn::{classify_activity, ChurnActivityState};
use crate::wire::finding::{Axis, Severity};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FixGroup {
    Deny,
    Safety,
    Hazard,
    AntiGaming,
}

impl FixGroup {
    const fn heading(self) -> &'static str {
        match self {
            Self::Deny => "Deny",
            Self::Safety => "Safety",
            Self::Hazard => "Hazard",
            Self::AntiGaming => "Anti-gaming",
        }
    }

    fn classify(kind: InvariantKind, lf: &LedgerFinding) -> Self {
        if lf.finding.severity == Severity::Deny {
            return Self::Deny;
        }
        match kind {
            InvariantKind::Hazard if lf.finding.axis == Axis::Safety => Self::Safety,
            InvariantKind::Hazard => Self::Hazard,
            InvariantKind::AntiGaming => Self::AntiGaming,
        }
    }
}

/// Render a concise prioritized Markdown fix checklist for Invariant findings.
///
/// - When `gate` carries non-empty `culprit_finding_ids`, the checklist focuses
///   strictly on those culprit findings (plus any non-finding culprit IDs such
///   as expired suppression approvals).
/// - When `gate` is `Some` with `GateOutcome::Refused`, the refusal is reported
///   clearly at the top.
/// - When `gate` is `None`, all Invariant findings in `ledger.findings` are
///   included and grouped by priority.
/// - `DiagnosticShape` and `Wip` (`ledger.experimental`) items are ALWAYS
///   excluded from required fix items.
pub fn render_fix_plan(ledger: &ObservationLedger, gate: Option<&GateExplain>) -> String {
    let mut out = String::new();
    let header_badge = match gate {
        Some(g) => match &g.outcome {
            GateOutcome::Pass => format!("stage {} — PASS", g.stage),
            GateOutcome::Fail => format!("stage {} — FAIL", g.stage),
            GateOutcome::Refused(_) => format!("stage {} — REFUSED", g.stage),
        },
        None => "scan".to_owned(),
    };
    push_fmt(
        &mut out,
        format_args!(
            "# heur fix plan — run `{}` ({header_badge})\n\n",
            ledger.run_id
        ),
    );

    if let Some(g) = gate {
        if let GateOutcome::Refused(ref refusal) = g.outcome {
            push_fmt(&mut out, format_args!("**Gate refused:** {refusal}\n\n"));
            if let Some(ref dir) = g.retained_run_dir {
                push_fmt(&mut out, format_args!("Retained `run_dir`: `{dir}`\n"));
            }
            return out;
        }
    }

    let culprit_set: BTreeSet<&str> = gate
        .map(|g| g.culprit_finding_ids.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let restrict_to_culprits = gate.is_some();

    let mut matched_culprits: BTreeSet<&str> = BTreeSet::new();
    let mut excluded_non_invariant_ids: BTreeSet<&str> = ledger
        .experimental
        .iter()
        .map(|lf| lf.finding.id.as_str())
        .collect();
    let mut items: Vec<(FixGroup, String, &LedgerFinding)> = Vec::new();

    for lf in &ledger.findings {
        let Some(kind) = invariant_kind(lf) else {
            excluded_non_invariant_ids.insert(lf.finding.id.as_str());
            continue;
        };
        if restrict_to_culprits {
            if !culprit_set.contains(lf.finding.id.as_str()) {
                continue;
            }
            matched_culprits.insert(lf.finding.id.as_str());
        }
        let group = FixGroup::classify(kind, lf);
        let norm_path = crate::path_identity::normalize(&lf.finding.path);
        items.push((group, norm_path, lf));
    }

    items.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.finding.line.cmp(&b.2.finding.line))
            .then_with(|| a.2.finding.col.cmp(&b.2.finding.col))
            .then_with(|| a.2.finding.id.cmp(&b.2.finding.id))
    });

    let unmatched_culprits: Vec<&str> = culprit_set
        .iter()
        .copied()
        .filter(|id| !matched_culprits.contains(id) && !excluded_non_invariant_ids.contains(id))
        .collect();

    if items.is_empty() && unmatched_culprits.is_empty() {
        out.push_str("_No required invariant fixes._\n");
        if let Some(dir) = gate.and_then(|g| g.retained_run_dir.as_deref()) {
            push_fmt(&mut out, format_args!("\nRetained `run_dir`: `{dir}`\n"));
        }
        return out;
    }

    push_fmt(
        &mut out,
        format_args!(
            "**{} required invariant fix item(s)** (Diagnostic Shape & Wip excluded)\n\n",
            items.len() + unmatched_culprits.len()
        ),
    );

    let churn_inquiry = extract_churn_inquiry(&ledger.metrics_snapshot);

    for group in [
        FixGroup::Deny,
        FixGroup::Safety,
        FixGroup::Hazard,
        FixGroup::AntiGaming,
    ] {
        let group_items: Vec<&(FixGroup, String, &LedgerFinding)> =
            items.iter().filter(|row| row.0 == group).collect();
        if group_items.is_empty() {
            continue;
        }

        push_fmt(
            &mut out,
            format_args!("## {} ({})\n\n", group.heading(), group_items.len()),
        );
        for (_, norm_path, lf) in group_items {
            let f = &lf.finding;
            let label = plain_english_label_for_finding(lf);
            let active_churn_suffix = churn_inquiry
                .as_ref()
                .and_then(|inq| inq.files.get(norm_path))
                .filter(|entry| classify_activity(entry) == ChurnActivityState::Active)
                .map(|entry| {
                    let unit = if entry.commits_30d == 1 {
                        "commit"
                    } else {
                        "commits"
                    };
                    format!(" [active churn: {} {unit} in 30d]", entry.commits_30d)
                })
                .unwrap_or_default();
            push_fmt(
                &mut out,
                format_args!(
                    "- [ ] **{label}** (`{norm_path}:{}`) — {} (`{}`){active_churn_suffix}\n",
                    f.line,
                    single_line(&f.message),
                    f.id,
                ),
            );
            if let Some(ref rem) = f.remediation {
                push_fmt(
                    &mut out,
                    format_args!("  - Remediation: {}\n", single_line(&rem.suggestion)),
                );
            }
        }
        out.push('\n');
    }

    if !unmatched_culprits.is_empty() {
        push_fmt(
            &mut out,
            format_args!("## Other Gate Culprits ({})\n\n", unmatched_culprits.len()),
        );
        for id in unmatched_culprits {
            push_fmt(&mut out, format_args!("- [ ] `{id}`\n"));
        }
        out.push('\n');
    }

    if let Some(dir) = gate.and_then(|g| g.retained_run_dir.as_deref()) {
        push_fmt(&mut out, format_args!("Retained `run_dir`: `{dir}`\n"));
    }

    out
}

fn plain_english_label_for_finding(lf: &LedgerFinding) -> &str {
    let primary = if lf.detector_id.trim().is_empty() {
        lf.finding.lint.0.as_str()
    } else {
        lf.detector_id.as_str()
    };
    let resolved = plain_english_metric_label(primary);
    if resolved == primary && !lf.finding.lint.0.is_empty() {
        plain_english_metric_label(&lf.finding.lint.0)
    } else {
        resolved
    }
}

fn single_line(text: &str) -> String {
    text.replace(['\r', '\n'], " ")
}
