//! Layer A aggregation, evidence bounding (`4 KB` cap), and Two-Plane / `Wip`
//! finding partitioning (`[[HE1109]]` Part II §4 & Phase 4 Item 19).

use super::{
    ComparabilityTuple, DiagnosticShapeItem, DiagnosticShapeSummary, LedgerError, LedgerFinding,
    ObservationLedger, ScoreBreakdown, TierReceipt, EVIDENCE_MAX_BYTES, LEDGER_SCHEMA_VERSION,
};
use crate::catalog::{DetectorCatalog, DetectorPlane, DetectorSpec, EvidenceGrade, InvariantKind};
use crate::passes::t0::SuppressionSite;
use crate::wire::{
    chrono_like_now, dedup_findings_by_source_pos, FileSloc, Finding, FnShape, InvocationReport,
    SCHEMA_VERSION as WIRE_SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Fail-closed invocation schema check used by `aggregate_run` /
/// [`aggregate_invocations_dir`].
pub fn validate_invocation_schema(version: u32) -> Result<(), LedgerError> {
    if version != WIRE_SCHEMA_VERSION {
        return Err(LedgerError::UnsupportedSchemaVersion {
            context: "invocation_report".to_string(),
            got: version,
            want: WIRE_SCHEMA_VERSION,
        });
    }
    Ok(())
}

/// Enforce the deterministic `4 KB` (`4,096` serialized JSON bytes) per-finding
/// cap on `evidence` (`[[HE1109]]` Part II §5).
///
/// - `None` passes through as `None`.
/// - Any JSON value whose compact serialization is `<= EVIDENCE_MAX_BYTES`
///   passes through verbatim.
/// - Any larger JSON value is replaced with a deterministic truncation object:
///   `{ "truncated": true, "original_bytes": N, "preview": "..." }`
///   whose compact JSON serialization is guaranteed `<= EVIDENCE_MAX_BYTES`.
pub fn cap_finding_evidence(evidence: Option<Value>) -> Option<Value> {
    let val = evidence?;
    let serialized = match serde_json::to_string(&val) {
        Ok(s) => s,
        Err(_) => {
            return Some(json!({
                "truncated": true,
                "original_bytes": 0,
                "preview": "",
            }));
        }
    };
    if serialized.len() <= EVIDENCE_MAX_BYTES {
        return Some(val);
    }

    let original_bytes = serialized.len();
    // Collect valid UTF-8 byte boundary offsets up to EVIDENCE_MAX_BYTES so
    // binary search always slices on a char boundary and accounts for JSON
    // string-escaping expansion (e.g. `\"`, `\n`, `\u00xx`).
    let max_prefix_bytes = serialized.len().min(EVIDENCE_MAX_BYTES);
    let mut boundaries: Vec<usize> = serialized[..max_prefix_bytes]
        .char_indices()
        .map(|(idx, _)| idx)
        .collect();
    if serialized.is_char_boundary(max_prefix_bytes) {
        boundaries.push(max_prefix_bytes);
    }

    let build_envelope = |prefix_end: usize| {
        json!({
            "truncated": true,
            "original_bytes": original_bytes,
            "preview": &serialized[..prefix_end],
        })
    };

    let mut lo = 0usize;
    let mut hi = boundaries.len().saturating_sub(1);
    let mut best = 0usize;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let candidate = build_envelope(boundaries[mid]);
        let candidate_len = serde_json::to_string(&candidate)
            .map(|s| s.len())
            .unwrap_or(usize::MAX);
        if candidate_len <= EVIDENCE_MAX_BYTES {
            best = boundaries[mid];
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }

    Some(build_envelope(best))
}

/// Output of [`partition_findings`] / [`partition_findings_with_shapes`]:
/// strict separation between Invariant Plane findings, experimental `Wip`
/// output, and ungated `DiagnosticShapeSummary`.
#[derive(Debug, Clone, Default)]
pub struct PartitionedFindings {
    /// Advisory and GateEligible `Invariant` findings ONLY.
    pub findings: Vec<LedgerFinding>,
    /// Experimental `Wip` detector output ONLY (never in baselines or gates).
    pub experimental: Vec<LedgerFinding>,
    /// Ungated Diagnostic Shape hotspots, proxy notes, and function shapes.
    pub diagnostic_shape: DiagnosticShapeSummary,
    /// Count of findings discarded because their detector is `Retired`.
    pub dropped_retired: usize,
}

/// Partition raw findings using [`DetectorCatalog::global()`]:
///
/// - `Retired` detectors are dropped.
/// - `LifecycleStage::Wip` detectors route exclusively to `experimental`.
/// - `DetectorPlane::DiagnosticShape` lints (`file_loc_warn`, `fn_loc_warn`,
///   `deep_nesting`, `single_impl_trait`, `pass_through_function`,
///   `abstraction_without_generality`, style Clippy lints) are removed from
///   `findings` and recorded exclusively in `diagnostic_shape`.
/// - `Advisory` / `GateEligible` `Invariant` findings route to `findings` with
///   detector provenance, `4 KB`-capped evidence, and local `ScoreBreakdown`.
pub fn partition_findings(raw_findings: Vec<Finding>) -> PartitionedFindings {
    partition_findings_with_shapes(raw_findings, Vec::new())
}

/// Like [`partition_findings`], also attaching and deduplicating raw
/// [`FnShape`] records into `diagnostic_shape.fn_shapes`.
pub fn partition_findings_with_shapes(
    mut raw_findings: Vec<Finding>,
    mut fn_shapes: Vec<FnShape>,
) -> PartitionedFindings {
    dedup_findings_by_source_pos(&mut raw_findings);

    let catalog = DetectorCatalog::global();
    let mut out = PartitionedFindings::default();

    for mut finding in raw_findings {
        finding.path = crate::path_identity::normalize(&finding.path);

        if let Some(spec) = resolve_detector_spec(catalog, &finding.lint.0) {
            if spec.lifecycle.is_retired() {
                out.dropped_retired += 1;
                continue;
            }
            if spec.lifecycle.is_wip() {
                let breakdown = ScoreBreakdown::from_finding(&finding);
                let evidence = finding.evidence.clone();
                out.experimental.push(LedgerFinding::new(
                    finding,
                    spec.id,
                    spec.evidence_grade,
                    spec.rule_revision,
                    spec.plane,
                    evidence,
                    Some(breakdown),
                ));
                continue;
            }
            if spec.plane.is_diagnostic_shape() {
                record_diagnostic_shape(&mut out.diagnostic_shape, spec.id, &finding);
                continue;
            }
            let breakdown = ScoreBreakdown::from_finding(&finding);
            let evidence = finding.evidence.clone();
            out.findings.push(LedgerFinding::new(
                finding,
                spec.id,
                spec.evidence_grade,
                spec.rule_revision,
                spec.plane,
                evidence,
                Some(breakdown),
            ));
            continue;
        }

        // Legacy umbrella lint name for `single_impl_trait` / `pass_through_function`
        // must never leak into `ledger.findings`.
        if finding.lint.0 == "abstraction_without_generality"
            || finding.lint.0 == "hir::abstraction_without_generality"
        {
            record_diagnostic_shape(
                &mut out.diagnostic_shape,
                "hir::abstraction_without_generality",
                &finding,
            );
            continue;
        }

        // Uncataloged lints: additive `[clippy_ingest]` hazard lints carry
        // `ExternalIngested`; other custom lints default to `SyntacticApprox`
        // on `Invariant(Hazard)`.
        let (detector_id, evidence_grade) = if finding.lint.0.starts_with("clippy::") {
            (finding.lint.0.clone(), EvidenceGrade::ExternalIngested)
        } else {
            (finding.lint.0.clone(), EvidenceGrade::SyntacticApprox)
        };
        let breakdown = ScoreBreakdown::from_finding(&finding);
        let evidence = finding.evidence.clone();
        out.findings.push(LedgerFinding::new(
            finding,
            detector_id,
            evidence_grade,
            1,
            DetectorPlane::Invariant(InvariantKind::Hazard),
            evidence,
            Some(breakdown),
        ));
    }

    for shape in &mut fn_shapes {
        shape.path = crate::path_identity::normalize(&shape.path);
    }
    sort_and_dedup_fn_shapes(&mut fn_shapes);
    out.diagnostic_shape.fn_shapes = fn_shapes;

    sort_ledger_findings(&mut out.findings);
    sort_ledger_findings(&mut out.experimental);
    sort_diagnostic_shape(&mut out.diagnostic_shape);

    out
}

/// Resolve a raw finding's lint name or canonical ID against [`DetectorCatalog`].
pub(crate) fn resolve_detector_spec(
    catalog: &DetectorCatalog,
    lint_or_id: &str,
) -> Option<&'static DetectorSpec> {
    if let Some(spec) = catalog.get(lint_or_id) {
        return Some(spec);
    }
    if let Some(stripped) = lint_or_id
        .strip_prefix("heur::")
        .or_else(|| lint_or_id.strip_prefix("heuristic::"))
    {
        if let Some(spec) = catalog.get(stripped) {
            return Some(spec);
        }
    }
    None
}

fn record_diagnostic_shape_item(
    summary: &mut DiagnosticShapeSummary,
    mut item: DiagnosticShapeItem,
) {
    item.path = crate::path_identity::normalize(&item.path);
    match item.detector_id.as_str() {
        "t1::file_loc_warn" | "file_loc_warn" => {
            summary.file_loc_items.push(item);
        }
        "t1::fn_loc_warn" | "fn_loc_warn" => {
            summary.fn_loc_items.push(item);
        }
        "t1::deep_nesting" | "deep_nesting" => {
            summary.nesting_items.push(item);
        }
        _ => {
            let note = match item.owner.as_deref().filter(|o| !o.is_empty()) {
                Some(owner) => format!(
                    "{} @ {}:{} [{}]: {}",
                    item.lint, item.path, item.line, owner, item.message
                ),
                None => format!(
                    "{} @ {}:{}: {}",
                    item.lint, item.path, item.line, item.message
                ),
            };
            summary.proxy_shape_notes.push(note);
        }
    }
}

fn record_diagnostic_shape(
    summary: &mut DiagnosticShapeSummary,
    detector_id: &str,
    finding: &Finding,
) {
    record_diagnostic_shape_item(
        summary,
        DiagnosticShapeItem::from_finding(detector_id, finding),
    );
}

fn sort_ledger_findings(findings: &mut [LedgerFinding]) {
    findings.sort_by(|a, b| {
        a.finding
            .path
            .cmp(&b.finding.path)
            .then_with(|| a.finding.span.start.cmp(&b.finding.span.start))
            .then_with(|| a.finding.span.end.cmp(&b.finding.span.end))
            .then_with(|| a.finding.id.cmp(&b.finding.id))
            .then_with(|| a.detector_id.cmp(&b.detector_id))
    });
}

fn sort_shape_items(items: &mut [DiagnosticShapeItem]) {
    items.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.col.cmp(&b.col))
            .then_with(|| a.detector_id.cmp(&b.detector_id))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn sort_diagnostic_shape(summary: &mut DiagnosticShapeSummary) {
    sort_shape_items(&mut summary.file_loc_items);
    summary.file_loc_items.dedup();
    summary.file_loc_hotspots = summary.file_loc_items.len();

    sort_shape_items(&mut summary.fn_loc_items);
    summary.fn_loc_items.dedup();
    summary.fn_loc_hotspots = summary.fn_loc_items.len();

    sort_shape_items(&mut summary.nesting_items);
    summary.nesting_items.dedup();
    summary.nesting_hotspots = summary.nesting_items.len();

    summary.proxy_shape_notes.sort();
    summary.proxy_shape_notes.dedup();
}

fn sort_and_dedup_fn_shapes(fn_shapes: &mut Vec<FnShape>) {
    fn_shapes.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.col.cmp(&b.col))
            .then_with(|| a.crate_name.cmp(&b.crate_name))
            .then_with(|| a.fn_sloc.cmp(&b.fn_sloc))
            .then_with(|| a.nesting_depth.cmp(&b.nesting_depth))
            .then_with(|| a.statement_count.cmp(&b.statement_count))
            .then_with(|| a.explicit_return_count.cmp(&b.explicit_return_count))
            .then_with(|| a.assertion_sites.cmp(&b.assertion_sites))
            .then_with(|| a.cyclomatic.cmp(&b.cyclomatic))
            .then_with(|| a.question_mark_count.cmp(&b.question_mark_count))
            .then_with(|| a.unwrap_expect_count.cmp(&b.unwrap_expect_count))
            .then_with(|| a.param_count.cmp(&b.param_count))
            .then_with(|| a.generic_param_count.cmp(&b.generic_param_count))
            .then_with(|| a.lifetime_count.cmp(&b.lifetime_count))
            .then_with(|| a.where_predicate_count.cmp(&b.where_predicate_count))
            .then_with(|| a.trait_bound_total.cmp(&b.trait_bound_total))
    });
    fn_shapes.dedup_by(|a, b| {
        a.path == b.path
            && a.line == b.line
            && matches!((a.col, b.col), (Some(a_col), Some(b_col)) if a_col == b_col)
    });
}

/// Structured inputs for assembling a validated Layer A [`ObservationLedger`].
#[derive(Debug, Clone)]
pub struct LedgerBuildInput {
    pub run_id: String,
    pub generated_at: Option<String>,
    pub comparability: ComparabilityTuple,
    pub tier_receipts: Vec<TierReceipt>,
    pub raw_findings: Vec<Finding>,
    pub diagnostic_shape_items: Vec<DiagnosticShapeItem>,
    pub proxy_shape_notes: Vec<String>,
    pub fn_shapes: Vec<FnShape>,
    pub suppressions: Vec<SuppressionSite>,
    pub per_file_sloc: BTreeMap<String, FileSloc>,
    pub touched_files: Vec<String>,
    pub since_ref: Option<String>,
    pub metrics_snapshot: Value,
}

/// Assemble and validate an [`ObservationLedger`] (schema version `2`) from
/// raw findings, shapes, tier receipts, and provenance.
pub fn build_observation_ledger(input: LedgerBuildInput) -> Result<ObservationLedger, LedgerError> {
    input.comparability.validate()?;

    let mut partitioned = partition_findings_with_shapes(input.raw_findings, input.fn_shapes);
    for item in input.diagnostic_shape_items {
        record_diagnostic_shape_item(&mut partitioned.diagnostic_shape, item);
    }
    partitioned
        .diagnostic_shape
        .proxy_shape_notes
        .extend(input.proxy_shape_notes);
    sort_diagnostic_shape(&mut partitioned.diagnostic_shape);
    let mut per_file_sloc = BTreeMap::new();
    for (path, mut sloc) in input.per_file_sloc {
        let normalized = crate::path_identity::normalize(&path);
        sloc.path = normalized.clone();
        per_file_sloc
            .entry(normalized)
            .and_modify(|existing: &mut FileSloc| {
                if sloc.sloc > existing.sloc {
                    *existing = sloc.clone();
                }
            })
            .or_insert(sloc);
    }

    let mut touched_files: Vec<String> = input
        .touched_files
        .into_iter()
        .map(|p| crate::path_identity::normalize(&p))
        .collect();
    touched_files.sort();
    touched_files.dedup();

    let mut suppressions = input.suppressions;
    for site in &mut suppressions {
        site.path = crate::path_identity::normalize(&site.path);
    }
    suppressions.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.lint.cmp(&b.lint))
    });

    let ledger = ObservationLedger {
        schema_version: LEDGER_SCHEMA_VERSION,
        run_id: input.run_id,
        generated_at: input.generated_at.unwrap_or_else(chrono_like_now),
        comparability: input.comparability,
        tier_receipts: input.tier_receipts,
        findings: partitioned.findings,
        experimental: partitioned.experimental,
        suppressions,
        diagnostic_shape: partitioned.diagnostic_shape,
        per_file_sloc,
        touched_files,
        since_ref: input.since_ref,
        metrics_snapshot: input.metrics_snapshot,
    };
    ledger.validate()?;
    Ok(ledger)
}

/// Load and validate all `*.json` [`InvocationReport`] files under
/// `invocations_dir`, failing closed on any unreadable artifact or
/// unsupported `schema_version`.
pub fn aggregate_invocations_dir(
    invocations_dir: &Path,
) -> Result<Vec<InvocationReport>, LedgerError> {
    if !invocations_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(invocations_dir).map_err(|err| LedgerError::Io {
        path: invocations_dir.display().to_string(),
        message: err.to_string(),
    })? {
        entries.push(entry.map_err(|err| LedgerError::Io {
            path: invocations_dir.display().to_string(),
            message: err.to_string(),
        })?);
    }
    entries.sort_by_key(|entry| entry.path());

    let mut reports = Vec::new();
    for entry in entries {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let raw = fs::read_to_string(&path).map_err(|err| LedgerError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        let value: Value = serde_json::from_str(&raw).map_err(|err| LedgerError::InvalidJson {
            message: format!("{}: {err}", path.display()),
        })?;
        let version = value
            .get("schema_version")
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| LedgerError::InvalidJson {
                message: format!("{}: missing or invalid `schema_version`", path.display()),
            })?;
        validate_invocation_schema(version)?;
        let report: InvocationReport =
            serde_json::from_value(value).map_err(|err| LedgerError::InvalidJson {
                message: format!("{}: {err}", path.display()),
            })?;
        reports.push(report);
    }

    Ok(reports)
}
