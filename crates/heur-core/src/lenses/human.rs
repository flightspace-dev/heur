//! Stateless Human Review Lens (`--format pretty`) (`[[HE1109]]` Part I §1,
//! Part II §4, Phase 4 Item 20).
//!
//! Enforces three strict invariants:
//! 1. **Stateless relative ranking:** [`ACTIVE_LANE_PCT_THRESHOLD`] (`80.0`)
//!    executes strictly inside this lens and NEVER mutates
//!    [`ObservationLedger`].
//! 2. **Hard default line budget:** `verbose == false` ALWAYS renders
//!    `<= opts.max_default_lines` (default `35`) lines even on huge ledgers.
//! 3. **Plain-English vocabulary:** Default output NEVER prints opaque raw
//!    telemetry acronyms (`LDI`, `ESPEI`, `ICD`, `HPAI`, `CGRD`).

use super::{invariant_kind, plain_english_metric_label, push_fmt};
use crate::catalog::InvariantKind;
use crate::gate::{AxisLedger, GateExplain, GateOutcome};
use crate::ledger::{
    DiagnosticShapeItem, LedgerFinding, MeasurementState, ObservationLedger, TierReceipt,
};
use crate::wire::finding::{Axis, Excess, Severity};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

/// Hard maximum line count for default (`verbose == false`) human review output.
pub const DEFAULT_HUMAN_MAX_LINES: usize = 35;

/// Stateless 80th-percentile threshold marking an active Diagnostic Shape
/// hotspot inside Layer B (never persisted or mutated onto Layer A).
pub const ACTIVE_LANE_PCT_THRESHOLD: f64 = 80.0;

/// Rendering options for [`render_human`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HumanLensOptions {
    pub verbose: bool,
    pub top_hotspots: usize,
    pub max_default_lines: usize,
}

impl Default for HumanLensOptions {
    fn default() -> Self {
        Self {
            verbose: false,
            top_hotspots: 5,
            max_default_lines: DEFAULT_HUMAN_MAX_LINES,
        }
    }
}

/// Stateless per-file Diagnostic Shape hotspot computed purely in Layer B.
#[derive(Debug, Clone, PartialEq)]
pub struct RankedDiagnosticHotspot {
    pub path: String,
    pub primary_label: String,
    pub item_count: usize,
    pub churn_weight: f64,
    pub weighted_score: f64,
    pub percentile: f64,
    pub active_lane: bool,
    pub touched: bool,
}

/// Render a human-readable review summary over an immutable
/// [`ObservationLedger`] and optional [`GateExplain`].
pub fn render_human(
    ledger: &ObservationLedger,
    gate: Option<&GateExplain>,
    opts: &HumanLensOptions,
) -> String {
    if opts.verbose {
        render_verbose(ledger, gate, opts)
    } else {
        render_default(ledger, gate, opts)
    }
}

/// Compute churn-weighted Diagnostic Shape hotspots and stateless
/// 80th-percentile ranks purely from `&ObservationLedger` (zero mutation).
pub fn rank_diagnostic_hotspots(ledger: &ObservationLedger) -> Vec<RankedDiagnosticHotspot> {
    let touched_set: BTreeSet<String> = ledger
        .touched_files
        .iter()
        .map(|p| crate::path_identity::normalize(p))
        .collect();

    let churn_map = extract_per_file_churn(&ledger.metrics_snapshot);

    #[derive(Default)]
    struct FileAcc {
        item_count: usize,
        raw_pressure: f64,
        best_item_pressure: f64,
        primary_label: String,
    }

    let mut by_file: BTreeMap<String, FileAcc> = BTreeMap::new();

    let all_items = ledger
        .diagnostic_shape
        .file_loc_items
        .iter()
        .chain(ledger.diagnostic_shape.fn_loc_items.iter())
        .chain(ledger.diagnostic_shape.nesting_items.iter());

    for item in all_items {
        let path = crate::path_identity::normalize(&item.path);
        let item_pressure = diagnostic_item_pressure(item);
        let label = diagnostic_item_label(item);
        let entry = by_file.entry(path).or_default();
        entry.item_count += 1;
        entry.raw_pressure += item_pressure;
        if item_pressure > entry.best_item_pressure || entry.primary_label.is_empty() {
            entry.best_item_pressure = item_pressure;
            entry.primary_label = label;
        }
    }

    // Fallback: if no DiagnosticShapeItems were populated, surface heavy fn_shapes.
    if by_file.is_empty() {
        for shape in &ledger.diagnostic_shape.fn_shapes {
            let path = crate::path_identity::normalize(&shape.path);
            let pressure = (shape.fn_sloc as f64 / 50.0).max(0.25);
            let entry = by_file.entry(path).or_default();
            entry.item_count += 1;
            entry.raw_pressure += pressure;
            if entry.primary_label.is_empty() {
                entry.primary_label = "Function structural shape".to_owned();
            }
        }
    }

    if by_file.is_empty() {
        return Vec::new();
    }

    let mut preliminary: Vec<(String, String, usize, f64, f64, bool)> = by_file
        .into_iter()
        .map(|(path, acc)| {
            let touched = touched_set.contains(&path);
            let churn_commits = churn_map.get(&path).copied().unwrap_or(0);
            let base_churn = if churn_commits > 0 {
                1.0 + (churn_commits as f64).ln_1p()
            } else {
                1.0
            };
            let churn_weight = if touched {
                base_churn * 1.5
            } else {
                base_churn
            };
            let weighted_score = acc.raw_pressure * churn_weight;
            (
                path,
                acc.primary_label,
                acc.item_count,
                churn_weight,
                weighted_score,
                touched,
            )
        })
        .collect();

    let n = preliminary.len();
    let scores: Vec<f64> = preliminary.iter().map(|row| row.4).collect();

    let mut ranked: Vec<RankedDiagnosticHotspot> = preliminary
        .drain(..)
        .map(
            |(path, primary_label, item_count, churn_weight, weighted_score, touched)| {
                let percentile = if n <= 1 {
                    100.0
                } else {
                    let strictly_less = scores
                        .iter()
                        .filter(|&&other| other + 1e-12 < weighted_score)
                        .count();
                    (strictly_less as f64 / (n - 1) as f64) * 100.0
                };
                let active_lane = percentile + 1e-9 >= ACTIVE_LANE_PCT_THRESHOLD;
                RankedDiagnosticHotspot {
                    path,
                    primary_label,
                    item_count,
                    churn_weight,
                    weighted_score,
                    percentile,
                    active_lane,
                    touched,
                }
            },
        )
        .collect();

    ranked.sort_by(|a, b| {
        b.active_lane
            .cmp(&a.active_lane)
            .then_with(|| {
                b.weighted_score
                    .partial_cmp(&a.weighted_score)
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| b.item_count.cmp(&a.item_count))
            .then_with(|| a.path.cmp(&b.path))
    });

    ranked
}

fn diagnostic_item_pressure(item: &DiagnosticShapeItem) -> f64 {
    let excess_ratio = match &item.excess {
        Some(Excess::FileSloc { actual, threshold })
        | Some(Excess::FnSloc { actual, threshold }) => {
            if *threshold == 0 {
                1.0
            } else {
                (*actual as f64 / *threshold as f64).max(1.0)
            }
        }
        Some(Excess::NestingDepth { depth, threshold }) => {
            if *threshold == 0 {
                1.0
            } else {
                (*depth as f64 / *threshold as f64).max(1.0)
            }
        }
        None => 1.0,
    };
    1.0 + excess_ratio
}

fn diagnostic_item_label(item: &DiagnosticShapeItem) -> String {
    let raw = if !item.detector_id.trim().is_empty() {
        plain_english_metric_label(&item.detector_id)
    } else {
        plain_english_metric_label(&item.lint)
    };
    let resolved = if raw == item.detector_id.trim() && !item.lint.trim().is_empty() {
        plain_english_metric_label(&item.lint)
    } else {
        raw
    };
    sanitize_plain_english(resolved)
}

fn extract_per_file_churn(metrics_snapshot: &serde_json::Value) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let Some(obj) = metrics_snapshot.as_object() else {
        return out;
    };
    for key in ["per_file_churn", "churn"] {
        if let Some(map) = obj.get(key).and_then(|v| v.as_object()) {
            for (path, val) in map {
                if let Some(count) = val.as_u64() {
                    out.insert(crate::path_identity::normalize(path), count);
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LinePriority {
    /// Never dropped unless `max_default_lines == 0`.
    Critical,
    /// Kept before diagnostic shape extras.
    High,
    /// Trimmed first if line budget is tight.
    Normal,
}

struct BudgetLine {
    priority: LinePriority,
    text: String,
}

impl BudgetLine {
    fn new(priority: LinePriority, text: impl Into<String>) -> Self {
        Self {
            priority,
            text: single_line(&text.into()),
        }
    }
}

fn render_default(
    ledger: &ObservationLedger,
    gate: Option<&GateExplain>,
    opts: &HumanLensOptions,
) -> String {
    let mut lines: Vec<BudgetLine> = Vec::with_capacity(opts.max_default_lines);

    // 1. Comparability header + outcome badge.
    lines.push(BudgetLine::new(
        LinePriority::Critical,
        format_header_line(ledger, gate),
    ));
    if let Some(env_line) = format_env_line(ledger) {
        lines.push(BudgetLine::new(LinePriority::Normal, env_line));
    }

    // 2. TierReceipt summary.
    let receipts = effective_tier_receipts(ledger, gate);
    lines.push(BudgetLine::new(
        LinePriority::High,
        format!("Tiers ({}):", receipts.len()),
    ));
    if receipts.is_empty() {
        lines.push(BudgetLine::new(LinePriority::High, "  (none recorded)"));
    } else {
        for receipt in receipts.iter().take(3) {
            lines.push(BudgetLine::new(
                LinePriority::High,
                format_tier_receipt_short(receipt),
            ));
        }
        if receipts.len() > 3 {
            lines.push(BudgetLine::new(
                LinePriority::Normal,
                format!("  ... (+{} more tiers)", receipts.len() - 3),
            ));
        }
    }

    // 3. Invariant Plane deltas (omitted on gate Refusal so zeroed AuditMetrics
    //    never look like a clean measured scan).
    if let Some(g) = gate {
        if !g.outcome.is_refused() {
            lines.push(BudgetLine::new(LinePriority::Critical, "Invariant Plane:"));
            lines.push(BudgetLine::new(
                LinePriority::Critical,
                format_axis_delta_line("Safety", &g.audit.safety),
            ));
            lines.push(BudgetLine::new(
                LinePriority::Critical,
                format_axis_delta_line("Hazards", &g.audit.hazard),
            ));
            lines.push(BudgetLine::new(
                LinePriority::Critical,
                format_axis_delta_line("Anti-gaming", &g.audit.anti_gaming),
            ));
            lines.push(BudgetLine::new(
                LinePriority::High,
                format!(
                    "  Suppressions: hazard +{}, non-hazard +{}, approved {}",
                    g.audit.suppressions.hazard_unbaselined_new,
                    g.audit.suppressions.non_hazard_unbaselined_new,
                    g.audit.suppressions.baseline_approved,
                ),
            ));
            let req_imp = if g.require_improvement {
                let met = g.outcome.is_pass();
                if met {
                    ", require-improvement: MET"
                } else {
                    ", require-improvement: UNMET"
                }
            } else {
                ""
            };
            lines.push(BudgetLine::new(
                LinePriority::High,
                format!(
                    "  Gate checks:  new denies {}, expired exemptions {}{}",
                    g.audit.new_denies, g.audit.expired_exemptions, req_imp
                ),
            ));
        }
    } else {
        lines.push(BudgetLine::new(LinePriority::Critical, "Invariant Plane:"));
        let counts = count_ledger_invariants(ledger);
        lines.push(BudgetLine::new(
            LinePriority::Critical,
            format!("  Safety:       {} observed", counts.safety),
        ));
        lines.push(BudgetLine::new(
            LinePriority::Critical,
            format!("  Hazards:      {} observed", counts.hazard),
        ));
        lines.push(BudgetLine::new(
            LinePriority::Critical,
            format!("  Anti-gaming:  {} observed", counts.anti_gaming),
        ));
        lines.push(BudgetLine::new(
            LinePriority::High,
            format!(
                "  Suppressions: {} production site(s)",
                ledger.suppressions.len()
            ),
        ));
        lines.push(BudgetLine::new(
            LinePriority::High,
            format!("  Deny-level:   {} observed", counts.denies),
        ));
    }

    // 4. Concise refusal or failure reasons (if gate != Pass).
    if let Some(g) = gate {
        match &g.outcome {
            GateOutcome::Pass => {}
            GateOutcome::Refused(refusal) => {
                lines.push(BudgetLine::new(
                    LinePriority::Critical,
                    format!(
                        "Refusal: {}",
                        truncate_chars(&single_line(&refusal.to_string()), 160)
                    ),
                ));
            }
            GateOutcome::Fail => {
                lines.push(BudgetLine::new(
                    LinePriority::Critical,
                    format!("Failures ({}):", g.failures.len()),
                ));
                let max_failures = 3usize;
                for reason in g.failures.iter().take(max_failures) {
                    lines.push(BudgetLine::new(
                        LinePriority::High,
                        format!(
                            "  - {}",
                            truncate_chars(&single_line(&reason.to_string()), 140)
                        ),
                    ));
                }
                if g.failures.len() > max_failures {
                    lines.push(BudgetLine::new(
                        LinePriority::Normal,
                        format!(
                            "  ... (+{} more failure(s); pass --verbose for details)",
                            g.failures.len() - max_failures
                        ),
                    ));
                }
            }
        }
    }

    // 5. Top churn-weighted Diagnostic Shape hotspots (stateless 80th-percentile ranking).
    let hotspots = rank_diagnostic_hotspots(ledger);
    let show_n = opts.top_hotspots.min(hotspots.len());
    if hotspots.is_empty() {
        lines.push(BudgetLine::new(
            LinePriority::Normal,
            "Diagnostic Shape Hotspots (ungated): none",
        ));
    } else {
        lines.push(BudgetLine::new(
            LinePriority::Normal,
            format!(
                "Diagnostic Shape Hotspots (ungated, top {show_n} of {}, >=p{:.0} active):",
                hotspots.len(),
                ACTIVE_LANE_PCT_THRESHOLD,
            ),
        ));
        for (idx, spot) in hotspots.iter().take(show_n).enumerate() {
            let active_tag = if spot.active_lane { " [active]" } else { "" };
            let touched_tag = if spot.touched { " [touched]" } else { "" };
            lines.push(BudgetLine::new(
                LinePriority::Normal,
                format!(
                    "  {}. {} — {} ({} item(s), p{:.0}){}{}",
                    idx + 1,
                    spot.path,
                    sanitize_plain_english(&spot.primary_label),
                    spot.item_count,
                    spot.percentile,
                    active_tag,
                    touched_tag,
                ),
            ));
        }
    }

    // 6. Experimental summary pointer (one concise line if non-empty).
    if !ledger.experimental.is_empty() {
        lines.push(BudgetLine::new(
            LinePriority::Normal,
            format!(
                "Experimental (Wip — ungated): {} item(s) (pass --verbose to inspect)",
                ledger.experimental.len()
            ),
        ));
    }

    // 7. Retained run_dir line (CRITICAL whenever present on Fail/Refused).
    if let Some(dir) = gate.and_then(|g| g.retained_run_dir.as_deref()) {
        lines.push(BudgetLine::new(
            LinePriority::Critical,
            format!("Retained run_dir: {dir}"),
        ));
    }

    enforce_line_budget(lines, opts.max_default_lines)
}

fn enforce_line_budget(mut lines: Vec<BudgetLine>, max_lines: usize) -> String {
    if max_lines == 0 {
        return String::new();
    }
    while lines.len() > max_lines {
        if let Some(pos) = lines
            .iter()
            .rposition(|line| line.priority == LinePriority::Normal)
        {
            lines.remove(pos);
            continue;
        }
        if let Some(pos) = lines
            .iter()
            .rposition(|line| line.priority == LinePriority::High)
        {
            lines.remove(pos);
            continue;
        }
        // Only Critical lines remain; preserve first (header) and last (retained_run_dir / refusal).
        if lines.len() > 2 {
            lines.remove(lines.len() - 2);
        } else {
            lines.pop();
        }
    }
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&line.text);
    }
    out
}

fn render_verbose(
    ledger: &ObservationLedger,
    gate: Option<&GateExplain>,
    opts: &HumanLensOptions,
) -> String {
    let mut out = String::new();

    // 1. Comparability header & provenance.
    push_fmt(
        &mut out,
        format_args!("{}\n", format_header_line(ledger, gate)),
    );
    if let Some(env_line) = format_env_line(ledger) {
        push_fmt(&mut out, format_args!("{env_line}\n"));
    }
    push_fmt(
        &mut out,
        format_args!(
            "Run ID: {} | Generated: {} | Schema: v{}\n",
            ledger.run_id, ledger.generated_at, ledger.schema_version
        ),
    );
    if !ledger.comparability.feature_flags.is_empty() {
        push_fmt(
            &mut out,
            format_args!(
                "Features: {}\n",
                ledger.comparability.feature_flags.join(", ")
            ),
        );
    }
    if let Some(rf) = ledger.comparability.rustflags.as_deref() {
        push_fmt(&mut out, format_args!("RUSTFLAGS: {rf}\n"));
    }

    // 2. TierReceipt details.
    let receipts = effective_tier_receipts(ledger, gate);
    push_fmt(&mut out, format_args!("\nTiers ({}):\n", receipts.len()));
    for receipt in receipts {
        push_fmt(
            &mut out,
            format_args!("{}\n", format_tier_receipt_short(receipt)),
        );
        if !receipt.skipped_files.is_empty() {
            push_fmt(
                &mut out,
                format_args!("    skipped: {}\n", receipt.skipped_files.join(", ")),
            );
        }
    }

    // 3. Invariant Plane deltas & gate failure/refusal details.
    if let Some(g) = gate {
        if !g.outcome.is_refused() {
            out.push_str("\nInvariant Plane:\n");
            push_fmt(
                &mut out,
                format_args!("{}\n", format_axis_delta_line("Safety", &g.audit.safety)),
            );
            push_fmt(
                &mut out,
                format_args!("{}\n", format_axis_delta_line("Hazards", &g.audit.hazard)),
            );
            push_fmt(
                &mut out,
                format_args!(
                    "{}\n",
                    format_axis_delta_line("Anti-gaming", &g.audit.anti_gaming)
                ),
            );
            push_fmt(
                &mut out,
                format_args!(
                    "  Suppressions: hazard +{}, non-hazard +{}, approved {}\n",
                    g.audit.suppressions.hazard_unbaselined_new,
                    g.audit.suppressions.non_hazard_unbaselined_new,
                    g.audit.suppressions.baseline_approved,
                ),
            );
            push_fmt(
                &mut out,
                format_args!(
                    "  Gate checks:  new denies {}, expired exemptions {}, require-improvement: {}\n",
                    g.audit.new_denies, g.audit.expired_exemptions, g.require_improvement,
                ),
            );
        }

        match &g.outcome {
            GateOutcome::Pass => {}
            GateOutcome::Refused(refusal) => {
                push_fmt(&mut out, format_args!("\nRefusal:\n  {refusal}\n"));
            }
            GateOutcome::Fail => {
                push_fmt(
                    &mut out,
                    format_args!("\nFailures ({}):\n", g.failures.len()),
                );
                for reason in &g.failures {
                    push_fmt(&mut out, format_args!("  - {reason}\n"));
                }
                if !g.culprit_finding_ids.is_empty() {
                    push_fmt(
                        &mut out,
                        format_args!(
                            "  Culprit IDs ({}): {}\n",
                            g.culprit_finding_ids.len(),
                            g.culprit_finding_ids.join(", ")
                        ),
                    );
                }
            }
        }

        // 4. Per-file Invariant Plane deltas.
        if !g.audit.per_file_deltas.is_empty() {
            push_fmt(
                &mut out,
                format_args!(
                    "\nPer-File Invariant Deltas ({}):\n",
                    g.audit.per_file_deltas.len()
                ),
            );
            for delta in &g.audit.per_file_deltas {
                push_fmt(
                    &mut out,
                    format_args!(
                        "  {} | safety +{}/-{} | hazard +{}/-{} | anti-gaming +{}/-{}\n",
                        delta.path,
                        delta.safety_new,
                        delta.safety_resolved,
                        delta.hazard_new,
                        delta.hazard_resolved,
                        delta.anti_gaming_new,
                        delta.anti_gaming_resolved,
                    ),
                );
            }
        }
    } else {
        out.push_str("\nInvariant Plane:\n");
        let counts = count_ledger_invariants(ledger);
        push_fmt(
            &mut out,
            format_args!(
                "  Safety: {} | Hazards: {} | Anti-gaming: {} | Deny-level: {} | Suppressions: {}\n",
                counts.safety,
                counts.hazard,
                counts.anti_gaming,
                counts.denies,
                ledger.suppressions.len()
            ),
        );
    }

    // 5. Detailed Invariant findings.
    let mut invariant_findings: Vec<&LedgerFinding> = ledger
        .findings
        .iter()
        .filter(|lf| invariant_kind(lf).is_some())
        .collect();
    invariant_findings.sort_by(|a, b| {
        severity_rank(a.finding.severity)
            .cmp(&severity_rank(b.finding.severity))
            .then_with(|| a.finding.path.cmp(&b.finding.path))
            .then_with(|| a.finding.line.cmp(&b.finding.line))
            .then_with(|| a.finding.id.cmp(&b.finding.id))
    });
    if !invariant_findings.is_empty() {
        push_fmt(
            &mut out,
            format_args!("\nInvariant Findings ({}):\n", invariant_findings.len()),
        );
        for lf in &invariant_findings {
            let f = &lf.finding;
            let label = plain_english_metric_label(&lf.detector_id);
            push_fmt(
                &mut out,
                format_args!(
                    "  [{}|{}] {} ({}:{}:{}) — {}\n",
                    f.severity.as_str(),
                    f.axis.as_str(),
                    label,
                    f.path,
                    f.line,
                    f.col,
                    single_line(&f.message),
                ),
            );
            if let Some(rem) = &f.remediation {
                push_fmt(
                    &mut out,
                    format_args!("      remediation: {}\n", single_line(&rem.suggestion)),
                );
            }
            if let Some(ev) = lf.evidence.as_ref().or(f.evidence.as_ref()) {
                let preview = serde_json::to_string(ev).unwrap_or_default();
                push_fmt(
                    &mut out,
                    format_args!("      evidence: {}\n", truncate_chars(&preview, 180)),
                );
            }
        }
    }

    // 6. Diagnostic Shape hotspots & notes.
    let hotspots = rank_diagnostic_hotspots(ledger);
    push_fmt(
        &mut out,
        format_args!(
            "\nDiagnostic Shape (ungated; file_loc={}, fn_loc={}, nesting={}, fn_shapes={}):\n",
            ledger.diagnostic_shape.file_loc_hotspots,
            ledger.diagnostic_shape.fn_loc_hotspots,
            ledger.diagnostic_shape.nesting_hotspots,
            ledger.diagnostic_shape.fn_shapes.len(),
        ),
    );
    if hotspots.is_empty() {
        out.push_str("  (no hotspots)\n");
    } else {
        let cap = opts.top_hotspots.max(hotspots.len());
        for (idx, spot) in hotspots.iter().take(cap).enumerate() {
            push_fmt(
                &mut out,
                format_args!(
                    "  {}. {} — {} ({} item(s), weight {:.2}, p{:.0}{})\n",
                    idx + 1,
                    spot.path,
                    spot.primary_label,
                    spot.item_count,
                    spot.weighted_score,
                    spot.percentile,
                    if spot.active_lane { ", active" } else { "" },
                ),
            );
        }
    }
    if !ledger.diagnostic_shape.proxy_shape_notes.is_empty() {
        out.push_str("  Notes:\n");
        for note in &ledger.diagnostic_shape.proxy_shape_notes {
            push_fmt(&mut out, format_args!("    - {}\n", single_line(note)));
        }
    }

    // 7. Explicitly labeled Experimental (Wip — ungated) section.
    push_fmt(
        &mut out,
        format_args!(
            "\nExperimental (Wip — ungated) ({}):\n",
            ledger.experimental.len()
        ),
    );
    if ledger.experimental.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for lf in &ledger.experimental {
            let f = &lf.finding;
            let label = plain_english_metric_label(&lf.detector_id);
            push_fmt(
                &mut out,
                format_args!(
                    "  - {} ({}:{}) — {}\n",
                    label,
                    f.path,
                    f.line,
                    single_line(&f.message),
                ),
            );
        }
    }

    // 8. Retained run_dir.
    if let Some(dir) = gate.and_then(|g| g.retained_run_dir.as_deref()) {
        push_fmt(&mut out, format_args!("\nRetained run_dir: {dir}\n"));
    }

    out.trim_end_matches('\n').to_owned()
}

fn format_header_line(ledger: &ObservationLedger, gate: Option<&GateExplain>) -> String {
    let comp = &ledger.comparability;
    let short_head: String = comp
        .repo_head_sha
        .as_deref()
        .map(|sha| sha.chars().take(12).collect())
        .unwrap_or_else(|| "none".to_owned());
    let badge = match gate {
        Some(g) => {
            let verdict = match &g.outcome {
                GateOutcome::Pass => "PASS",
                GateOutcome::Fail => "FAIL",
                GateOutcome::Refused(_) => "REFUSED",
            };
            format!("stage {} | {verdict}", g.stage)
        }
        None => "scan".to_owned(),
    };
    format!(
        "heur v{} | lints {} | head {} | {}",
        comp.heur_version, comp.lint_set_version, short_head, badge
    )
}

fn format_env_line(ledger: &ObservationLedger) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(rustc) = ledger.comparability.rustc_version_verbose.as_deref() {
        let first = rustc.lines().next().unwrap_or(rustc).trim();
        if !first.is_empty() {
            parts.push(format!("rustc: {}", truncate_chars(first, 60)));
        }
    }
    if let Some(since) = ledger.since_ref.as_deref() {
        parts.push(format!("since: {since}"));
    }
    if !ledger.comparability.external_artifacts.is_empty() {
        let tools: Vec<&str> = ledger
            .comparability
            .external_artifacts
            .iter()
            .map(|a| a.tool.as_str())
            .collect();
        parts.push(format!("external: {}", tools.join(",")));
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!("env: {}", parts.join(" | ")))
    }
}

fn effective_tier_receipts<'a>(
    ledger: &'a ObservationLedger,
    gate: Option<&'a GateExplain>,
) -> &'a [TierReceipt] {
    match gate {
        Some(g) if !g.tier_receipts.is_empty() => &g.tier_receipts,
        _ => &ledger.tier_receipts,
    }
}

fn format_tier_receipt_short(receipt: &TierReceipt) -> String {
    let tier_label = match receipt.tier {
        crate::catalog::Tier::T0 => "T0",
        crate::catalog::Tier::T1 => "T1",
        crate::catalog::Tier::T2 => "T2",
    };
    let state_label = match &receipt.state {
        MeasurementState::Measured => "Measured".to_owned(),
        MeasurementState::Degraded { .. } => {
            if receipt.skipped_files.is_empty() {
                "Degraded".to_owned()
            } else {
                format!("Degraded ({} skipped)", receipt.skipped_files.len())
            }
        }
        MeasurementState::Skipped { reason } => {
            format!("Skipped ({})", truncate_chars(&single_line(reason), 48))
        }
        MeasurementState::Unverified { reason } => {
            format!("Unverified ({})", truncate_chars(&single_line(reason), 48))
        }
        MeasurementState::Failed { reason } => {
            format!("Failed ({})", truncate_chars(&single_line(reason), 48))
        }
    };
    if receipt.tier == crate::catalog::Tier::T2 && receipt.invocation_count > 0 {
        format!(
            "  {tier_label}: {state_label} | {}/{} files, {} inv, {}ms",
            receipt.files_measured,
            receipt.files_total,
            receipt.invocation_count,
            receipt.duration_ms
        )
    } else {
        format!(
            "  {tier_label}: {state_label} | {}/{} files, {}ms",
            receipt.files_measured, receipt.files_total, receipt.duration_ms
        )
    }
}

fn format_axis_delta_line(label: &str, axis: &AxisLedger) -> String {
    let unverified = if axis.unverified_disappearances > 0 {
        format!(", {} unverified", axis.unverified_disappearances)
    } else {
        String::new()
    };
    format!(
        "  {label:<12} {} (base {}, +{} / -{}{unverified})",
        axis.current_count, axis.baseline_count, axis.new_count, axis.resolved_count
    )
}

#[derive(Default)]
struct InvariantCounts {
    safety: usize,
    hazard: usize,
    anti_gaming: usize,
    denies: usize,
}

fn count_ledger_invariants(ledger: &ObservationLedger) -> InvariantCounts {
    let mut counts = InvariantCounts::default();
    for lf in &ledger.findings {
        let Some(kind) = invariant_kind(lf) else {
            continue;
        };
        if lf.finding.severity == Severity::Deny {
            counts.denies += 1;
        }
        match kind {
            InvariantKind::Hazard => {
                counts.hazard += 1;
                if lf.finding.axis == Axis::Safety {
                    counts.safety += 1;
                }
            }
            InvariantKind::AntiGaming => {
                counts.anti_gaming += 1;
            }
        }
    }
    counts
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Deny => 0,
        Severity::Warn => 1,
        Severity::Info => 2,
    }
}

/// Ensure raw telemetry acronyms never appear in default human lens labels.
fn sanitize_plain_english(text: &str) -> String {
    let mut out = text.to_owned();
    for (acronym, replacement) in [
        ("LDI", "Unbounded loop risk"),
        ("ESPEI", "Error-swallowing risk"),
        ("ICD", "Invariant contract density"),
        ("HPAI", "Hot-path allocation intensity"),
        ("CGRD", "Call-graph recursion risk"),
    ] {
        if out.contains(acronym) {
            out = out.replace(acronym, replacement);
        }
    }
    out
}

fn single_line(text: &str) -> String {
    text.replace(['\r', '\n'], " ")
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut s: String = text.chars().take(max_chars - 3).collect();
    s.push_str("...");
    s
}
