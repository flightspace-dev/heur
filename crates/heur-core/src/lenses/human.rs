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

use super::{extract_churn_inquiry, invariant_kind, plain_english_metric_label, push_fmt};
use crate::catalog::InvariantKind;
use crate::gate::{AxisLedger, GateExplain, GateOutcome};
use crate::ledger::{
    DiagnosticShapeItem, LedgerFinding, MeasurementState, ObservationLedger, TierReceipt,
};
use crate::metrics::churn::{
    active_mass, classify_activity, ChurnActivityState, ChurnCaveat, ChurnCollectionState,
    ChurnInquiry, ChurnInquiryCaveat, FileChurnInquiry, TruncationReason,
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
    pub churn_inquiry: Option<FileChurnInquiry>,
    pub churn_activity: Option<ChurnActivityState>,
    pub active_mass: Option<f64>,
    pub raw_pressure: f64,
    pub cohort_size: usize,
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
///
/// Ranks only files carrying `DiagnosticShapeItem`s (or `fn_shapes` fallback
/// when no shape items exist); actively churning files without structural
/// shape issues are surfaced in `--verbose` and `--format json` rather than
/// injected into the default 35-line hotspot list.
pub fn rank_diagnostic_hotspots(ledger: &ObservationLedger) -> Vec<RankedDiagnosticHotspot> {
    let touched_set: BTreeSet<String> = ledger
        .touched_files
        .iter()
        .map(|p| crate::path_identity::normalize(p))
        .collect();

    let inquiry = extract_churn_inquiry(&ledger.metrics_snapshot);
    let legacy_churn_map = if inquiry.is_none() {
        extract_per_file_churn(&ledger.metrics_snapshot)
    } else {
        BTreeMap::new()
    };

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

    struct PreliminaryHotspot {
        path: String,
        primary_label: String,
        item_count: usize,
        raw_pressure: f64,
        churn_weight: f64,
        weighted_score: f64,
        touched: bool,
        churn_inquiry: Option<FileChurnInquiry>,
        churn_activity: Option<ChurnActivityState>,
        active_mass: Option<f64>,
    }

    let mut preliminary: Vec<PreliminaryHotspot> = by_file
        .into_iter()
        .map(|(path, acc)| {
            let touched = touched_set.contains(&path);
            let touched_mult = if touched { 1.5 } else { 1.0 };
            let (base_churn, file_inquiry, activity, mass_opt) = if let Some(ref inq) = inquiry {
                if let Some(entry) = inq.files.get(&path) {
                    let mass = active_mass(entry);
                    let state = classify_activity(entry);
                    (
                        1.0 + mass.ln_1p(),
                        Some(entry.clone()),
                        Some(state),
                        Some(mass),
                    )
                } else {
                    (1.0, None, None, Some(0.0))
                }
            } else {
                let churn_commits = legacy_churn_map.get(&path).copied().unwrap_or(0);
                let base = if churn_commits > 0 {
                    1.0 + (churn_commits as f64).ln_1p()
                } else {
                    1.0
                };
                (base, None, None, None)
            };
            let churn_weight = base_churn * touched_mult;
            let weighted_score = acc.raw_pressure * churn_weight;
            PreliminaryHotspot {
                path,
                primary_label: acc.primary_label,
                item_count: acc.item_count,
                raw_pressure: acc.raw_pressure,
                churn_weight,
                weighted_score,
                touched,
                churn_inquiry: file_inquiry,
                churn_activity: activity,
                active_mass: mass_opt,
            }
        })
        .collect();

    let n = preliminary.len();
    let scores: Vec<f64> = preliminary.iter().map(|row| row.weighted_score).collect();

    let mut ranked: Vec<RankedDiagnosticHotspot> = preliminary
        .drain(..)
        .map(|row| {
            let percentile = if n <= 1 {
                100.0
            } else {
                let strictly_less = scores
                    .iter()
                    .filter(|&&other| other + 1e-12 < row.weighted_score)
                    .count();
                (strictly_less as f64 / (n - 1) as f64) * 100.0
            };
            let active_lane = percentile + 1e-9 >= ACTIVE_LANE_PCT_THRESHOLD;
            RankedDiagnosticHotspot {
                path: row.path,
                primary_label: row.primary_label,
                item_count: row.item_count,
                churn_weight: row.churn_weight,
                weighted_score: row.weighted_score,
                percentile,
                active_lane,
                touched: row.touched,
                churn_inquiry: row.churn_inquiry,
                churn_activity: row.churn_activity,
                active_mass: row.active_mass,
                raw_pressure: row.raw_pressure,
                cohort_size: n,
            }
        })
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

    // 5. Optional single-line churn caveat + churn-weighted Diagnostic Shape hotspots.
    let churn_inquiry = extract_churn_inquiry(&ledger.metrics_snapshot);
    if let Some(caveat_line) =
        format_default_churn_caveat_line(churn_inquiry.as_ref(), &ledger.metrics_snapshot)
    {
        lines.push(caveat_line);
    }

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
            let churn_tag = format_inline_churn_tag(spot);
            lines.push(BudgetLine::new(
                LinePriority::Normal,
                format!(
                    "  {}. {} — {} ({} item(s), p{:.0}){}{}{}",
                    idx + 1,
                    spot.path,
                    sanitize_plain_english(&spot.primary_label),
                    spot.item_count,
                    spot.percentile,
                    active_tag,
                    touched_tag,
                    churn_tag,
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

    // 6. Churn Receipt (when churn_inquiry present) + Diagnostic Shape hotspots & notes.
    let churn_inquiry = extract_churn_inquiry(&ledger.metrics_snapshot);
    if let Some(ref inquiry) = churn_inquiry {
        render_verbose_churn_receipt(&mut out, inquiry);
    }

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
            let churn_tag = format_inline_churn_tag(spot);
            push_fmt(
                &mut out,
                format_args!(
                    "  {}. {} — {} ({} item(s), weight {:.2}, p{:.0}{}){}\n",
                    idx + 1,
                    spot.path,
                    spot.primary_label,
                    spot.item_count,
                    spot.weighted_score,
                    spot.percentile,
                    if spot.active_lane { ", active" } else { "" },
                    churn_tag,
                ),
            );
            if churn_inquiry.is_some() {
                render_verbose_hotspot_churn_detail(&mut out, spot);
            }
        }
    }
    if let Some(ref inquiry) = churn_inquiry {
        render_verbose_outside_hotspots(&mut out, inquiry, &hotspots);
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

fn format_inline_churn_tag(spot: &RankedDiagnosticHotspot) -> String {
    match (&spot.churn_activity, &spot.churn_inquiry) {
        (Some(ChurnActivityState::Active), Some(entry)) => {
            format!(" [churn: {}/30d]", entry.commits_30d)
        }
        (Some(ChurnActivityState::Cooling), _) => " [cooling]".to_owned(),
        _ => String::new(),
    }
}

fn caveat_precedence(caveat: &ChurnInquiryCaveat) -> u8 {
    match caveat {
        ChurnInquiryCaveat::GitUnavailable { .. } => 0,
        ChurnInquiryCaveat::Truncated { .. } => 1,
        ChurnInquiryCaveat::ShallowHistory => 2,
        ChurnInquiryCaveat::NoRows => 3,
        ChurnInquiryCaveat::LowClassificationConfidence { .. } => 4,
    }
}

fn format_churn_inquiry_caveat_summary(caveat: &ChurnInquiryCaveat) -> String {
    match caveat {
        ChurnInquiryCaveat::GitUnavailable { reason } => {
            format!(
                "git unavailable ({})",
                truncate_chars(&single_line(reason), 120)
            )
        }
        ChurnInquiryCaveat::Truncated {
            reason,
            limit_value,
            unit,
        } => match reason {
            TruncationReason::Timeout => {
                format!("git log timed out at {limit_value}{unit} (partial churn discarded)")
            }
            TruncationReason::MaxCommits => {
                format!("git log capped at {limit_value} {unit}")
            }
        },
        ChurnInquiryCaveat::ShallowHistory => {
            "shallow git history (older commits unavailable)".to_owned()
        }
        ChurnInquiryCaveat::NoRows => "no matching Rust commits in 180d window".to_owned(),
        ChurnInquiryCaveat::LowClassificationConfidence {
            bugfix_matched,
            commits_scanned,
            bugfix_rate,
        } => format!(
            "low bugfix subject match rate ({bugfix_matched}/{commits_scanned}, {:.1}%)",
            bugfix_rate * 100.0
        ),
    }
}

fn format_default_churn_caveat_line(
    inquiry: Option<&ChurnInquiry>,
    metrics_snapshot: &serde_json::Value,
) -> Option<BudgetLine> {
    if let Some(inq) = inquiry {
        let primary = inq
            .receipt
            .caveats
            .iter()
            .min_by_key(|c| caveat_precedence(c))?;
        let is_failed = matches!(inq.receipt.state, ChurnCollectionState::Failed { .. });
        let priority = if is_failed
            || matches!(
                primary,
                ChurnInquiryCaveat::GitUnavailable { .. }
                    | ChurnInquiryCaveat::Truncated { .. }
                    | ChurnInquiryCaveat::ShallowHistory
            ) {
            LinePriority::High
        } else {
            LinePriority::Normal
        };
        let extra = if inq.receipt.caveats.len() > 1 {
            format!(" (+{} more; run --verbose)", inq.receipt.caveats.len() - 1)
        } else {
            String::new()
        };
        return Some(BudgetLine::new(
            priority,
            format!(
                "Churn caveat: {}{extra}",
                format_churn_inquiry_caveat_summary(primary)
            ),
        ));
    }

    let legacy: ChurnCaveat =
        serde_json::from_value(metrics_snapshot.get("churn_caveat")?.clone()).ok()?;
    let (priority, summary) = match &legacy {
        ChurnCaveat::GitUnavailable { reason } => (
            LinePriority::High,
            format!(
                "git unavailable ({})",
                truncate_chars(&single_line(reason), 120)
            ),
        ),
        ChurnCaveat::ShallowHistory => (
            LinePriority::High,
            "shallow git history (older commits unavailable)".to_owned(),
        ),
        ChurnCaveat::NoRows => (
            LinePriority::Normal,
            "no matching commits in churn window".to_owned(),
        ),
    };
    Some(BudgetLine::new(
        priority,
        format!("Churn caveat: {summary}"),
    ))
}

fn render_verbose_churn_receipt(out: &mut String, inquiry: &ChurnInquiry) {
    let r = &inquiry.receipt;
    let state_label = match &r.state {
        ChurnCollectionState::Measured => "Measured".to_owned(),
        ChurnCollectionState::Degraded => "Degraded".to_owned(),
        ChurnCollectionState::Failed {
            exit_code,
            stderr_excerpt,
        } => {
            let code_str = exit_code
                .map(|c| format!("exit {c}"))
                .unwrap_or_else(|| "spawn/io error".to_owned());
            if stderr_excerpt.is_empty() {
                format!("Failed ({code_str})")
            } else {
                format!(
                    "Failed ({code_str}: {})",
                    truncate_chars(&single_line(stderr_excerpt), 120)
                )
            }
        }
    };
    let span_str = r
        .history_span_days
        .map(|d| format!("{d}d"))
        .unwrap_or_else(|| "none".to_owned());
    push_fmt(
        out,
        format_args!(
            "\nChurn Receipt:\n  state: {state_label} | span: {span_str} | commits_scanned: {} | files_matched: {} | shallow: {}\n",
            r.commits_scanned,
            inquiry.files.len(),
            r.is_shallow,
        ),
    );
    push_fmt(
        out,
        format_args!(
            "  bugfix_matched: {}/{} ({:.1}%) | invalid_ts: {} | clock_skew: {} | unmatched_paths: {}\n",
            r.bugfix_matched_commits,
            r.commits_scanned,
            r.bugfix_rate * 100.0,
            r.invalid_timestamp_commits,
            r.clock_skew_commits,
            r.unmatched_churn_paths,
        ),
    );
    if !r.caveats.is_empty() {
        out.push_str("  caveats:\n");
        for caveat in &r.caveats {
            push_fmt(
                out,
                format_args!("    - {}\n", format_churn_inquiry_caveat_summary(caveat)),
            );
        }
    }
}

fn render_verbose_hotspot_churn_detail(out: &mut String, spot: &RankedDiagnosticHotspot) {
    let mass = spot.active_mass.unwrap_or(0.0);
    let touched_mult = if spot.touched { 1.5 } else { 1.0 };
    push_fmt(
        out,
        format_args!(
            "      churn: raw_pressure={:.2}, active_mass={:.3}, churn_weight={:.2}, touched_mult={:.1}x, cohort n={}\n",
            spot.raw_pressure, mass, spot.churn_weight, touched_mult, spot.cohort_size,
        ),
    );
    if let Some(ref entry) = spot.churn_inquiry {
        if !entry.recent_commits.is_empty() {
            out.push_str("      recent commits: ");
            for (idx, ptr) in entry.recent_commits.iter().take(3).enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                let unit = if ptr.files_touched == 1 {
                    "file"
                } else {
                    "files"
                };
                push_fmt(
                    out,
                    format_args!(
                        "{} ({}d ago, {} {unit})",
                        ptr.short_sha, ptr.age_days, ptr.files_touched
                    ),
                );
            }
            out.push('\n');
        }
    }
}

fn render_verbose_outside_hotspots(
    out: &mut String,
    inquiry: &ChurnInquiry,
    hotspots: &[RankedDiagnosticHotspot],
) {
    let hotspot_paths: BTreeSet<&str> = hotspots.iter().map(|h| h.path.as_str()).collect();
    let mut outside: Vec<(&str, &FileChurnInquiry, f64)> = inquiry
        .files
        .iter()
        .filter(|(path, entry)| {
            !hotspot_paths.contains(path.as_str())
                && classify_activity(entry) == ChurnActivityState::Active
        })
        .map(|(path, entry)| (path.as_str(), entry, active_mass(entry)))
        .collect();
    outside.sort_by(|a, b| {
        b.2.partial_cmp(&a.2)
            .unwrap_or(Ordering::Equal)
            .then_with(|| a.0.cmp(b.0))
    });
    outside.truncate(3);
    if outside.is_empty() {
        return;
    }
    push_fmt(
        out,
        format_args!(
            "\nActive Churn Outside Shape Hotspots (top {}):\n",
            outside.len()
        ),
    );
    for (idx, (path, entry, mass)) in outside.iter().enumerate() {
        push_fmt(
            out,
            format_args!(
                "  {}. {} — [churn: {}/30d] (active_mass={:.3}, 180d={})\n",
                idx + 1,
                path,
                entry.commits_30d,
                mass,
                entry.commits_180d,
            ),
        );
    }
}
