//! Risk-weighted, SLOC-aware metrics over an aggregated `RunReport`.
//!
//! One input (a flat finding list + a SLOC index) yields one output
//! (`Metrics`) covering:
//!
//! - weighted-risk total + per-axis + weighted-per-KSLOC,
//! - per-file / per-crate / per-batch rollups,
//! - hotspots (top-N by weighted risk, top-N by density),
//! - concentration (Gini + pareto-top-10),
//! - visibility rollup (public / pub(crate) / private / unknown),
//! - baseline-status rollup (placeholder until the baseline slice lands).
//!
//! The rule: every weighted number lives next to its raw count. Auditors
//! need both to judge risk.

pub mod anchors;
pub mod assurance;
pub mod churn;
pub mod concentration;
pub mod density;
pub mod rollup;
pub(crate) mod rust_lex;
pub mod semantic;
pub mod shape;
pub mod triage;
pub mod weights;

use crate::report::finding::{Axis, Finding, FindingScope};
use rollup::{
    rollup_by_axis, rollup_by_baseline, rollup_by_batch, rollup_by_crate, rollup_by_file,
    rollup_by_severity, rollup_by_target_kind, rollup_by_visibility, weighted_by_severity,
    weighted_total, AxisMetrics, BaselineMetrics, BatchMetrics, CrateMetrics, FileMetrics,
    TargetKindMetrics, VisibilityMetrics,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use rollup::SlocIndex;

/// Default count of hotspot entries surfaced in the pretty view and in
/// `Metrics.hotspots_*`. Callers that need fuller lists can pull from
/// `per_file` / `per_crate` directly.
pub const DEFAULT_HOTSPOT_LIMIT: usize = 10;

/// The full metrics envelope. Emitted as the `metrics` field of
/// `RunReport`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Metrics {
    /// Total lines of scanned source across the `SlocIndex`. Raw line
    /// count, not weighted — used as the denominator for density
    /// computations.
    pub sloc_scanned: u64,
    /// Convenience: `sloc_scanned / 1000.0`. Kept as a field so JSON
    /// consumers don't have to recompute it.
    pub ksloc_scanned: f64,

    /// Workspace-wide weighted risk total across all findings (production and test-scope).
    pub weighted_total: f64,
    /// Production-scoped weighted risk per thousand scanned lines
    /// (`prod_weighted_total / ksloc_scanned`, equal to `prod_weighted_per_ksloc`).
    /// 0 when SLOC is 0.
    pub weighted_per_ksloc: f64,

    /// Count of production-scope findings (`scope == FindingScope::Prod`).
    #[serde(default)]
    pub prod_findings_count: u32,
    /// Weighted risk total across production-scope findings only.
    #[serde(default)]
    pub prod_weighted_total: f64,
    /// Production-scope weighted risk per thousand scanned lines. 0 when SLOC is 0.
    #[serde(default)]
    pub prod_weighted_per_ksloc: f64,

    /// Weighted risk total across production-scope hazard findings
    /// (`axis != Axis::Complexity`, i.e. `Wcet | Safety | Correctness | Interface`).
    #[serde(default)]
    pub hazard_weighted_total: f64,
    /// Production-scope hazard weighted risk per thousand scanned lines. 0 when SLOC is 0.
    #[serde(default)]
    pub hazard_weighted_per_ksloc: f64,

    /// Weighted risk total across production-scope complexity findings
    /// (`axis == Axis::Complexity`).
    #[serde(default)]
    pub complexity_weighted_total: f64,
    /// Production-scope complexity weighted risk per thousand scanned lines. 0 when SLOC is 0.
    #[serde(default)]
    pub complexity_weighted_per_ksloc: f64,

    /// Raw counts alongside the weighted totals, per the audit rule that
    /// raw counts must survive next to weighted ones.
    pub raw_counts: RawCounts,

    /// Per-axis rollup, keyed by axis name (e.g. `"correctness"`).
    pub by_axis: BTreeMap<String, AxisMetrics>,

    /// Finding totals grouped by the logical Cargo target recorded by the
    /// collector. This remains separate from `per_file`: a source file may
    /// legitimately participate in more than one target invocation.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_target_kind: BTreeMap<String, TargetKindMetrics>,

    /// Per-file metrics, sorted by weighted risk descending.
    pub per_file: Vec<FileMetrics>,
    /// Per-crate metrics, sorted by weighted risk descending.
    pub per_crate: Vec<CrateMetrics>,
    /// Per-batch rollups, sorted by weighted risk descending.
    pub batches: Vec<BatchMetrics>,

    /// Top-N files by weighted risk. Mirrors `per_file[..N]` but split out
    /// so the pretty/JSON surface can point to it without re-slicing.
    pub hotspots_by_risk: Vec<FileMetrics>,
    /// Top-N files by weighted risk *per KSLOC*. Often surfaces small
    /// files with concentrated problems that the raw-risk hotspot view
    /// would miss.
    pub hotspots_by_density: Vec<FileMetrics>,

    /// Concentration metrics over the per-file weighted series.
    pub concentration: concentration::Concentration,

    /// Visibility rollup (public / pub(crate) / private / unknown).
    pub by_visibility: VisibilityMetrics,

    /// Baseline-status rollup. Every finding is `unbaselined` until the
    /// baseline slice lands; the field is here so schema consumers can
    /// start wiring it now.
    pub baseline: BaselineMetrics,

    /// Function-shape percentiles computed from `fn_shapes` across all
    /// invocations. Populated by the aggregator.
    #[serde(default)]
    pub shape: shape::ShapeMetrics,

    /// Self-declared and language-specific debt signals
    /// (`#[allow]` / `#[expect]` density, unsafe density). Populated by
    /// the aggregator from per-invocation density observations.
    #[serde(default, skip_serializing_if = "is_empty_density")]
    pub density: density::DensityMetrics,

    /// Structural hotspots ranked independently of lint findings. Empty unless `heur scan --with-churn`
    /// ran and the orchestrator was inside a git repo.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspots_by_churn: Vec<churn::ChurnHotspot>,

    /// F699 — non-fatal caveat surfaced when `--with-churn` ran but
    /// the resulting signal is degraded (shallow clone, empty
    /// index, git unavailable). `None` when churn data is healthy
    /// or `--with-churn` was not requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub churn_caveat: Option<churn::ChurnCaveat>,

    /// F691 v2 triage envelope — review-lane percentiles, leverage /
    /// review-risk scores, and rankings layered over the existing
    /// rollups. Additive; existing fields (`weighted_total`,
    /// `hotspots_by_*`, `shape`, `density`, etc.) keep their meanings
    /// unchanged. Skipped when empty so older consumers aren't forced
    /// to know about it.
    #[serde(default, skip_serializing_if = "triage::TriageMetrics::is_empty")]
    pub triage: triage::TriageMetrics,

    /// F694 v1 semantic advisory layer — duplication clusters,
    /// concept sprawl, boundary leakage. Strictly additive; only
    /// populated when `heur scan --semantic` is requested. Skipped
    /// from JSON when empty.
    #[serde(default, skip_serializing_if = "semantic::SemanticMetrics::is_empty")]
    pub semantic: semantic::SemanticMetrics,

    /// F699 Phase 1 — per-rule metadata catalog. Documents portability
    /// tier, risk category, default severity / confidence, and
    /// hard-corroborator status for every built-in lint. Skipped when
    /// empty so older deserialisers continue to work.
    #[serde(default, skip_serializing_if = "crate::catalog::RuleCatalog::is_empty")]
    pub rule_catalog: crate::catalog::RuleCatalog,

    /// NASA/JPL Power of 10 assurance metrics (execution boundedness,
    /// error escape, contract density). Skipped when empty.
    #[serde(default, skip_serializing_if = "assurance::AssuranceMetrics::is_empty")]
    pub assurance: assurance::AssuranceMetrics,
}

/// Raw counts that accompany the weighted numbers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawCounts {
    pub total_findings: u32,
    pub files_affected: u32,
    pub by_severity: BTreeMap<String, u32>,
    pub weighted_by_severity: BTreeMap<String, f64>,
}

impl Metrics {
    /// Build a `Metrics` from the aggregated finding list + SLOC index.
    ///
    /// `file_crate_map` is used to attribute findings to crates when a
    /// finding itself doesn't carry `crate_name` (belt-and-braces — the
    /// collector stamps crate_name at collection time, but invocations that
    /// flushed under earlier schema versions might lack it).
    pub fn from_findings(
        findings: &[Finding],
        sloc: &SlocIndex,
        file_crate_map: &BTreeMap<String, String>,
    ) -> Self {
        let sloc_scanned = sloc.total();
        let ksloc_scanned = sloc_scanned as f64 / 1000.0;
        let prod = summarize_prod_weights(findings, ksloc_scanned);
        let per_file = rollup_by_file(findings, sloc);
        let (hotspots_by_risk, hotspots_by_density) = compute_file_hotspots(&per_file);
        let file_weights: Vec<f64> = per_file
            .iter()
            .filter(|m| m.count > 0)
            .map(|m| m.weighted)
            .collect();
        let files_affected = findings
            .iter()
            .map(|f| crate::path_identity::normalize(&f.path))
            .collect::<std::collections::BTreeSet<_>>()
            .len() as u32;

        Metrics {
            sloc_scanned,
            ksloc_scanned,
            weighted_total: weighted_total(findings),
            weighted_per_ksloc: prod.weighted_per_ksloc,
            prod_findings_count: prod.count,
            prod_weighted_total: prod.weighted_total,
            prod_weighted_per_ksloc: prod.weighted_per_ksloc,
            hazard_weighted_total: prod.hazard_total,
            hazard_weighted_per_ksloc: prod.hazard_per_ksloc,
            complexity_weighted_total: prod.complexity_total,
            complexity_weighted_per_ksloc: prod.complexity_per_ksloc,
            raw_counts: RawCounts {
                total_findings: findings.len() as u32,
                files_affected,
                by_severity: rollup_by_severity(findings),
                weighted_by_severity: weighted_by_severity(findings),
            },
            by_axis: rollup_by_axis(findings, ksloc_scanned),
            by_target_kind: rollup_by_target_kind(findings),
            per_file,
            per_crate: rollup_by_crate(findings, sloc, file_crate_map),
            batches: rollup_by_batch(findings),
            hotspots_by_risk,
            hotspots_by_density,
            concentration: concentration::summarise(&file_weights),
            by_visibility: rollup_by_visibility(findings),
            baseline: rollup_by_baseline(findings),
            shape: shape::ShapeMetrics::default(),
            density: density::DensityMetrics::default(),
            hotspots_by_churn: Vec::new(),
            triage: triage::TriageMetrics::default(),
            semantic: semantic::SemanticMetrics::default(),
            rule_catalog: crate::catalog::DetectorCatalog::global().to_v1_rule_catalog(),
            assurance: assurance::AssuranceMetrics::default(),
            churn_caveat: None,
        }
    }

    /// Attach aggregated shape metrics. Called by the aggregator after it
    /// has collected `fn_shapes` across all invocations.
    pub fn with_shape(mut self, shape: shape::ShapeMetrics) -> Self {
        self.shape = shape;
        self
    }

    /// Attach aggregated density metrics. Called by the aggregator after
    /// it has collected density observations across all invocations.
    pub fn with_density(mut self, density: density::DensityMetrics) -> Self {
        self.density = density;
        self
    }

    /// Attach assurance metrics (execution boundedness, etc.).
    pub fn with_assurance(mut self, assurance: assurance::AssuranceMetrics) -> Self {
        self.assurance = assurance;
        self
    }

    /// Attach structural hotspots ranked by commit frequency, size and bug cache. Called by the orchestrator when
    /// `--with-churn` is set.
    pub fn with_churn(mut self, churn: Vec<churn::ChurnHotspot>) -> Self {
        self.hotspots_by_churn = churn;
        self
    }

    /// Attach the F691 v2 triage envelope. Pre-computed by the caller
    /// via `triage::compute_triage(report, peer_classifier)` so the
    /// metrics layer stays free of IO and `.heur/boundary.toml`
    /// parsing.
    pub fn with_triage(mut self, t: triage::TriageMetrics) -> Self {
        self.triage = t;
        self
    }
}

fn is_empty_density(d: &density::DensityMetrics) -> bool {
    d.per_crate.is_empty()
        && d.workspace.allow_count == 0
        && d.workspace.expect_count == 0
        && d.workspace.unsafe_block_count == 0
        && d.workspace.unsafe_fn_count == 0
        && d.workspace.unsafe_file_count == 0
}

struct ProdWeightSummary {
    count: u32,
    weighted_total: f64,
    weighted_per_ksloc: f64,
    hazard_total: f64,
    hazard_per_ksloc: f64,
    complexity_total: f64,
    complexity_per_ksloc: f64,
}

fn summarize_prod_weights(findings: &[Finding], ksloc_scanned: f64) -> ProdWeightSummary {
    let mut count = 0u32;
    let mut hazard_total = 0.0;
    let mut complexity_total = 0.0;
    for f in findings {
        if f.scope == FindingScope::Prod {
            count += 1;
            let w = weights::risk_weight(f);
            if f.axis == Axis::Complexity {
                complexity_total += w;
            } else {
                hazard_total += w;
            }
        }
    }
    let weighted_total = hazard_total + complexity_total;
    let (hazard_per_ksloc, complexity_per_ksloc, weighted_per_ksloc) = if ksloc_scanned > 0.0 {
        let hazard_per = hazard_total / ksloc_scanned;
        let complexity_per = complexity_total / ksloc_scanned;
        (hazard_per, complexity_per, hazard_per + complexity_per)
    } else {
        (0.0, 0.0, 0.0)
    };
    ProdWeightSummary {
        count,
        weighted_total,
        weighted_per_ksloc,
        hazard_total,
        hazard_per_ksloc,
        complexity_total,
        complexity_per_ksloc,
    }
}

fn compute_file_hotspots(per_file: &[FileMetrics]) -> (Vec<FileMetrics>, Vec<FileMetrics>) {
    let hotspots_by_risk: Vec<FileMetrics> = per_file
        .iter()
        .filter(|m| m.count > 0)
        .take(DEFAULT_HOTSPOT_LIMIT)
        .cloned()
        .collect();
    let mut by_density: Vec<FileMetrics> =
        per_file.iter().filter(|m| m.count > 0).cloned().collect();
    by_density.sort_by(|a, b| {
        b.weighted_per_ksloc
            .partial_cmp(&a.weighted_per_ksloc)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });
    let hotspots_by_density: Vec<FileMetrics> =
        by_density.into_iter().take(DEFAULT_HOTSPOT_LIMIT).collect();
    (hotspots_by_risk, hotspots_by_density)
}

/// Per-file SLOC record emitted by the metrics-collect late pass into each
/// invocation artifact. Aggregation folds these into a `SlocIndex`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSloc {
    pub path: String,
    pub sloc: u64,
    /// Crate name that produced this SLOC entry; lets the aggregator map
    /// files → crates without a second pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::finding::{
        Axis, BaselineStatus, BatchKey, Finding, LintName, LocalContext, Severity, SpanRange,
    };

    fn finding(id: &str, path: &str, sev: Severity, axis: Axis, batch: Option<&str>) -> Finding {
        Finding {
            scope: Default::default(),
            schema_version: crate::report::SCHEMA_VERSION,
            id: id.into(),
            reconciliation_keys: vec![],
            crate_name: Some("sample".into()),
            target_kind: None,
            lint: LintName::new("demo"),
            severity: sev,
            axis,
            path: path.into(),
            line: 1,
            col: 1,
            span: SpanRange {
                start: (1, 1),
                end: (1, 2),
            },
            snippet: None,
            message: "m".into(),
            enclosing_owner: None,
            local_context: LocalContext::default(),
            remediation: None,
            baseline_status: BaselineStatus::Unbaselined,
            first_seen: None,
            batch_key: batch.map(BatchKey::new),
            excess: None,
            confidence: Some(1.0),
            false_positive_shape: None,
            risk_category: None,
            evidence: None,
        }
    }

    #[test]
    fn empty_metrics_are_well_formed() {
        let m = Metrics::from_findings(&[], &SlocIndex::new(), &BTreeMap::new());
        assert_eq!(m.weighted_total, 0.0);
        assert_eq!(m.sloc_scanned, 0);
        assert_eq!(m.raw_counts.total_findings, 0);
    }

    #[test]
    fn metrics_density_uses_total_sloc() {
        let mut sloc = SlocIndex::new();
        sloc.insert("a.rs", 1_000);
        sloc.insert("b.rs", 1_000);
        let findings = vec![
            finding("a", "a.rs", Severity::Warn, Axis::Correctness, Some("x")),
            finding("b", "b.rs", Severity::Warn, Axis::Correctness, Some("x")),
        ];
        let m = Metrics::from_findings(&findings, &sloc, &BTreeMap::new());
        // 2 findings * (warn * correctness) = 2 * 12 = 24 weighted
        // ksloc = 2 → weighted_per_ksloc = 12
        assert!((m.weighted_per_ksloc - 12.0).abs() < 1e-9);
        assert_eq!(m.raw_counts.total_findings, 2);
    }

    #[test]
    fn hotspot_lists_respect_default_limit() {
        let mut sloc = SlocIndex::new();
        for i in 0..20 {
            sloc.insert(format!("f{i}.rs"), 100);
        }
        let findings: Vec<Finding> = (0..20)
            .map(|i| {
                finding(
                    &format!("id{i}"),
                    &format!("f{i}.rs"),
                    Severity::Warn,
                    Axis::Correctness,
                    None,
                )
            })
            .collect();
        let m = Metrics::from_findings(&findings, &sloc, &BTreeMap::new());
        assert_eq!(m.hotspots_by_risk.len(), DEFAULT_HOTSPOT_LIMIT);
        assert_eq!(m.hotspots_by_density.len(), DEFAULT_HOTSPOT_LIMIT);
    }

    #[test]
    fn hotspots_and_concentration_ignore_clean_sloc_population() {
        let mut sloc = SlocIndex::new();
        sloc.insert("dirty.rs", 100);
        for i in 0..40 {
            sloc.insert(format!("clean{i:02}.rs"), 100);
        }
        let findings = vec![finding(
            "dirty",
            "dirty.rs",
            Severity::Warn,
            Axis::Correctness,
            None,
        )];

        let m = Metrics::from_findings(&findings, &sloc, &BTreeMap::new());

        assert_eq!(m.per_file.len(), 41);
        assert_eq!(m.hotspots_by_risk.len(), 1);
        assert_eq!(m.hotspots_by_density.len(), 1);
        assert_eq!(m.hotspots_by_risk[0].path, "dirty.rs");
        assert_eq!(m.hotspots_by_density[0].path, "dirty.rs");
        assert_eq!(m.concentration.file_gini, 0.0);
        assert_eq!(m.concentration.top_10_share, 1.0);
        assert_eq!(m.concentration.finding_bearing_file_count, 1);
    }

    #[test]
    fn concentration_reflects_single_hot_file() {
        let mut sloc = SlocIndex::new();
        sloc.insert("hot.rs", 100);
        for i in 0..5 {
            sloc.insert(format!("cold{i}.rs"), 1000);
        }
        let mut findings = vec![];
        // 50 findings in hot.rs
        for i in 0..50 {
            findings.push(finding(
                &format!("h{i}"),
                "hot.rs",
                Severity::Warn,
                Axis::Correctness,
                None,
            ));
        }
        // 1 finding per cold file
        for i in 0..5 {
            findings.push(finding(
                &format!("c{i}"),
                &format!("cold{i}.rs"),
                Severity::Warn,
                Axis::Correctness,
                None,
            ));
        }
        let m = Metrics::from_findings(&findings, &sloc, &BTreeMap::new());
        assert!(m.concentration.file_gini > 0.5);
        assert!(m.concentration.top_10_share > 0.9);
    }

    #[test]
    fn prod_density_excludes_test_scope_findings_and_splits_hazard_vs_complexity() {
        let mut sloc = SlocIndex::new();
        sloc.insert("src/lib.rs", 2_000); // 2.0 KSLOC production

        let prod_hazard_correctness = finding(
            "p1",
            "src/lib.rs",
            Severity::Warn,
            Axis::Correctness,
            Some("b1"),
        ); // 3 * 4 * 1.0 = 12.0
        let prod_hazard_safety =
            finding("p2", "src/lib.rs", Severity::Warn, Axis::Safety, Some("b2")); // 3 * 5 * 1.0 = 15.0
        let prod_hazard_wcet = finding("p3", "src/lib.rs", Severity::Info, Axis::Wcet, Some("b3")); // 1 * 5 * 1.0 = 5.0
        let prod_hazard_interface = finding(
            "p4",
            "src/lib.rs",
            Severity::Warn,
            Axis::Interface,
            Some("b4"),
        ); // 3 * 3 * 1.0 = 9.0
        let prod_complexity = finding(
            "p5",
            "src/lib.rs",
            Severity::Warn,
            Axis::Complexity,
            Some("b5"),
        ); // 3 * 2 * 1.0 = 6.0

        // Test-scope file_loc_warn finding stays in `findings` and `weighted_total`,
        // but must not inflate `weighted_per_ksloc` or `prod_*` / `hazard_*` / `complexity_*`.
        let mut test_file_loc = finding(
            "t1",
            "tests/integration.rs",
            Severity::Warn,
            Axis::Complexity,
            Some("file-loc-split"),
        );
        test_file_loc.scope = FindingScope::Test;
        test_file_loc.lint = LintName::new("file_loc_warn");
        // confidence = Some(1.0) from helper → weight = 3 * 2 * 1.0 = 6.0

        let mut test_hazard = finding(
            "t2",
            "tests/integration.rs",
            Severity::Deny,
            Axis::Wcet,
            Some("panic-in-drop"),
        );
        test_hazard.scope = FindingScope::Test;
        // weight = 10 * 5 * 1.0 = 50.0

        let findings = vec![
            prod_hazard_correctness,
            prod_hazard_safety,
            prod_hazard_wcet,
            prod_hazard_interface,
            prod_complexity,
            test_file_loc,
            test_hazard,
        ];

        let m = Metrics::from_findings(&findings, &sloc, &BTreeMap::new());

        // All-finding totals remain reconciled with findings list.
        assert_eq!(m.raw_counts.total_findings, 7);
        assert!((m.weighted_total - 103.0).abs() < 1e-9);

        // Production-scoped totals exclude the two test-scope findings (56.0 weight).
        assert_eq!(m.prod_findings_count, 5);
        assert!((m.hazard_weighted_total - 41.0).abs() < 1e-9);
        assert!((m.complexity_weighted_total - 6.0).abs() < 1e-9);
        assert!((m.prod_weighted_total - 47.0).abs() < 1e-9);
        assert_eq!(
            m.hazard_weighted_total + m.complexity_weighted_total,
            m.prod_weighted_total
        );

        // Densities divide production weights by production KSLOC (2.0).
        assert!((m.hazard_weighted_per_ksloc - 20.5).abs() < 1e-9);
        assert!((m.complexity_weighted_per_ksloc - 3.0).abs() < 1e-9);
        assert!((m.prod_weighted_per_ksloc - 23.5).abs() < 1e-9);
        assert_eq!(m.weighted_per_ksloc, m.prod_weighted_per_ksloc);
        assert_eq!(
            m.hazard_weighted_per_ksloc + m.complexity_weighted_per_ksloc,
            m.prod_weighted_per_ksloc
        );
    }

    #[test]
    fn test_only_findings_have_zero_prod_density_and_preserve_weighted_total() {
        let mut sloc = SlocIndex::new();
        sloc.insert("src/lib.rs", 1_000);

        let mut test_file_loc = finding(
            "t1",
            "tests/big_test.rs",
            Severity::Warn,
            Axis::Complexity,
            Some("file-loc-split"),
        );
        test_file_loc.scope = FindingScope::Test;
        test_file_loc.lint = LintName::new("file_loc_warn");

        let m = Metrics::from_findings(&[test_file_loc], &sloc, &BTreeMap::new());

        assert_eq!(m.raw_counts.total_findings, 1);
        assert!((m.weighted_total - 6.0).abs() < 1e-9);
        assert_eq!(m.prod_findings_count, 0);
        assert_eq!(m.prod_weighted_total, 0.0);
        assert_eq!(m.prod_weighted_per_ksloc, 0.0);
        assert_eq!(m.weighted_per_ksloc, 0.0);
        assert_eq!(m.hazard_weighted_total, 0.0);
        assert_eq!(m.hazard_weighted_per_ksloc, 0.0);
        assert_eq!(m.complexity_weighted_total, 0.0);
        assert_eq!(m.complexity_weighted_per_ksloc, 0.0);
    }
}
