//! Stateless SARIF 2.1.0 lens over Layer A [`ObservationLedger`]
//! (`[[HE1109]]` Phase 4 Item 20).
//!
//! Emits valid SARIF 2.1.0 strictly for Invariant findings in `ledger.findings`
//! (excluding `DiagnosticShape` and `Wip` / `ledger.experimental`), using
//! plain-English rule names and descriptions from [`DetectorCatalog`],
//! `partialFingerprints` carrying `finding.id`, and remediation hints when
//! present.

use super::{invariant_kind, plain_english_metric_label};
use crate::catalog::{DetectorCatalog, InvariantKind};
use crate::ledger::{LedgerFinding, MeasurementState, ObservationLedger};
use crate::wire::finding::Severity;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// SARIF 2.1.0 schema URI.
pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Render an [`ObservationLedger`] as pretty-printed SARIF 2.1.0 JSON.
///
/// Only gated/advisory Invariant findings (`Invariant(Hazard)` and
/// `Invariant(AntiGaming)`) enter `runs[0].rules` and `runs[0].results`.
pub fn render_sarif(ledger: &ObservationLedger) -> Result<String, serde_json::Error> {
    let invariant_findings: Vec<(&LedgerFinding, InvariantKind)> = ledger
        .findings
        .iter()
        .filter_map(|lf| invariant_kind(lf).map(|kind| (lf, kind)))
        .collect();

    let rules = build_rules(&invariant_findings);
    let results = build_results(&invariant_findings);
    let execution_successful = !ledger
        .tier_receipts
        .iter()
        .any(|r| matches!(r.state, MeasurementState::Failed { .. }));

    let sarif = json!({
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "heur",
                    "version": ledger.comparability.heur_version,
                    "semanticVersion": ledger.comparability.heur_version,
                    "informationUri": "https://github.com/flightspace-dev/heur",
                    "rules": rules,
                }
            },
            "invocations": [{
                "executionSuccessful": execution_successful,
                "toolExecutionNotifications": [],
            }],
            "results": results,
        }]
    });

    serde_json::to_string_pretty(&sarif)
}

fn canonical_rule_id(lf: &LedgerFinding) -> &str {
    let id = lf.detector_id.trim();
    if id.is_empty() {
        lf.finding.lint.0.as_str()
    } else {
        id
    }
}

fn build_rules(findings: &[(&LedgerFinding, InvariantKind)]) -> Vec<Value> {
    let catalog = DetectorCatalog::global();
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();

    for &(lf, kind) in findings {
        let rule_id = canonical_rule_id(lf);
        rules.entry(rule_id.to_owned()).or_insert_with(|| {
            let spec = catalog
                .get(rule_id)
                .or_else(|| catalog.get(&lf.finding.lint.0));
            let short_name = spec
                .map(|s| s.plain_english_name)
                .unwrap_or_else(|| plain_english_metric_label(rule_id));
            let full_desc = spec
                .map(|s| s.summary)
                .unwrap_or(lf.finding.message.as_str());
            let help_text = lf
                .finding
                .remediation
                .as_ref()
                .map(|r| r.suggestion.as_str())
                .unwrap_or(full_desc);

            json!({
                "id": rule_id,
                "name": short_name,
                "shortDescription": { "text": short_name },
                "fullDescription": { "text": full_desc },
                "help": { "text": help_text, "markdown": help_text },
                "defaultConfiguration": {
                    "level": sarif_level(lf.finding.severity),
                },
                "properties": {
                    "lint": lf.finding.lint.0,
                    "axis": lf.finding.axis.as_str(),
                    "plane": plane_str(kind),
                    "evidence_grade": lf.evidence_grade.as_str(),
                },
            })
        });
    }

    rules.into_values().collect()
}

fn build_results(findings: &[(&LedgerFinding, InvariantKind)]) -> Vec<Value> {
    findings
        .iter()
        .map(|&(lf, kind)| {
            let f = &lf.finding;
            let rule_id = canonical_rule_id(lf);
            let norm_path = crate::path_identity::normalize(&f.path);
            let start_line = f.line.max(1);
            let start_col = f.col.max(1);
            let end_line = f.span.end.0.max(start_line);
            let end_col = f.span.end.1.max(1);

            let mut props = Map::new();
            props.insert("finding_id".to_owned(), Value::String(f.id.clone()));
            props.insert("detector_id".to_owned(), Value::String(rule_id.to_owned()));
            props.insert("lint".to_owned(), Value::String(f.lint.0.clone()));
            props.insert("axis".to_owned(), Value::String(f.axis.as_str().to_owned()));
            props.insert(
                "plane".to_owned(),
                Value::String(plane_str(kind).to_owned()),
            );
            props.insert(
                "evidence_grade".to_owned(),
                Value::String(lf.evidence_grade.as_str().to_owned()),
            );
            if let Some(ref rem) = f.remediation {
                props.insert(
                    "remediation".to_owned(),
                    Value::String(rem.suggestion.clone()),
                );
            }

            json!({
                "ruleId": rule_id,
                "level": sarif_level(f.severity),
                "message": { "text": f.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": norm_path },
                        "region": {
                            "startLine": start_line,
                            "startColumn": start_col,
                            "endLine": end_line,
                            "endColumn": end_col,
                        }
                    }
                }],
                "partialFingerprints": {
                    "heurFindingId/v1": f.id,
                },
                "properties": Value::Object(props),
            })
        })
        .collect()
}

fn plane_str(kind: InvariantKind) -> &'static str {
    match kind {
        InvariantKind::Hazard => "invariant_hazard",
        InvariantKind::AntiGaming => "invariant_anti_gaming",
    }
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Deny => "error",
        Severity::Warn => "warning",
        Severity::Info => "note",
    }
}
