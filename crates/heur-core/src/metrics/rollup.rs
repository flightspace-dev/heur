//! Per-axis / per-file / per-crate / per-batch rollups.
//!
//! The rollup layer is pure — it takes a flat `&[Finding]` plus a
//! `SlocIndex` (per-file line counts collected at rustc time) and returns
//! typed aggregates. No I/O, no rustc types. This lets the aggregator feed
//! in findings already merged across invocations and lets tests exercise
//! the scoring without spinning up a compiler.

use super::weights::risk_weight;
use crate::report::finding::{Axis, BaselineStatus, EnclosingOwner, Finding, VisibilityKindOption};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Map of file path → SLOC count. Built during aggregation from each
/// invocation's `file_sloc` entries.
#[derive(Debug, Default, Clone)]
pub struct SlocIndex {
    entries: BTreeMap<String, u64>,
}

impl SlocIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: impl Into<String>, sloc: u64) {
        // Keep the larger count on collision — the invocation that saw
        // more of the file "wins". In practice invocations that compile
        // the same file record identical SLOC.
        let path = crate::path_identity::normalize(&path.into());
        let entry = self.entries.entry(path).or_insert(0);
        if sloc > *entry {
            *entry = sloc;
        }
    }

    pub fn get(&self, path: &str) -> Option<u64> {
        self.entries
            .get(&crate::path_identity::normalize(path))
            .copied()
    }

    pub fn total(&self) -> u64 {
        self.entries.values().sum()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &u64)> {
        self.entries.iter()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Per-axis totals. Raw `count` survives alongside `weighted` because
/// auditors need both — "how many things are wrong" vs "how much risk do
/// they represent".
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AxisMetrics {
    pub count: u32,
    pub weighted: f64,
    pub weighted_per_ksloc: f64,
}

/// Per-target finding totals. Unlike the path-based rollup, this preserves
/// the invocation dimension when one source file is compiled by several
/// Cargo targets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TargetKindMetrics {
    pub count: u32,
    pub weighted: f64,
}

/// Per-file rollup. Density is `weighted / (sloc / 1000)`, or 0 when
/// `sloc` is 0 (dedup collisions, empty files, SLOC index miss).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileMetrics {
    pub path: String,
    pub count: u32,
    pub weighted: f64,
    pub sloc: u64,
    pub weighted_per_ksloc: f64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_severity: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_axis: BTreeMap<String, u32>,
}

/// Per-crate rollup. `sloc` is the full scanned SLOC attributed to the
/// crate, including files with no findings, so `weighted_per_ksloc` is a
/// density against crate size. Crates with `crate_name == None` on every
/// finding collapse into a single synthetic `"<unattributed>"` bucket so
/// the finding totals still reconcile.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrateMetrics {
    pub crate_name: String,
    pub count: u32,
    pub weighted: f64,
    pub sloc: u64,
    pub weighted_per_ksloc: f64,
    pub files_affected: u32,
}

/// Batch rollup. The sample IDs are capped at a small number (v1: 5) so a
/// single mega-batch doesn't balloon the report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchMetrics {
    pub key: String,
    pub count: u32,
    pub weighted: f64,
    pub sample_finding_ids: Vec<String>,
}

/// Rollup by enclosing-owner visibility. Gives auditors the "public API
/// risk" number directly.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VisibilityMetrics {
    pub public: VisibilityBucket,
    pub pub_crate: VisibilityBucket,
    pub private: VisibilityBucket,
    pub unknown: VisibilityBucket,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VisibilityBucket {
    pub count: u32,
    pub weighted: f64,
    /// Correctness-axis subtotal (the most common "public API correctness"
    /// audit view).
    pub correctness_weighted: f64,
    /// Interface-axis subtotal.
    pub interface_weighted: f64,
}

/// Rollup by baseline status. Mostly useful once the baseline slice lands;
/// until then every finding is `Unbaselined` and that bucket carries the
/// full risk total.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BaselineMetrics {
    pub new: u32,
    pub existing: u32,
    pub expired: u32,
    pub unbaselined: u32,
}

/// Per-axis rollup, keyed by axis name for JSON-friendly access.
pub fn rollup_by_axis(findings: &[Finding], total_ksloc: f64) -> BTreeMap<String, AxisMetrics> {
    let mut out: BTreeMap<String, AxisMetrics> = BTreeMap::new();
    for f in findings {
        let bucket = out.entry(f.axis.as_str().to_string()).or_default();
        bucket.count += 1;
        bucket.weighted += risk_weight(f);
    }
    if total_ksloc > 0.0 {
        for bucket in out.values_mut() {
            bucket.weighted_per_ksloc = bucket.weighted / total_ksloc;
        }
    }
    out
}

/// Roll up findings by their invocation's logical Cargo target. Findings
/// from legacy artifacts remain visible under `<unattributed>` rather than
/// being manufactured into a measured target kind.
pub fn rollup_by_target_kind(findings: &[Finding]) -> BTreeMap<String, TargetKindMetrics> {
    let mut out: BTreeMap<String, TargetKindMetrics> = BTreeMap::new();
    for finding in findings {
        let kind = finding.target_kind.as_deref().unwrap_or("<unattributed>");
        let bucket = out.entry(kind.to_string()).or_default();
        bucket.count += 1;
        bucket.weighted += risk_weight(finding);
    }
    out
}

/// Per-file rollup, sorted by weighted risk descending.
pub fn rollup_by_file(findings: &[Finding], sloc: &SlocIndex) -> Vec<FileMetrics> {
    // Seed from the complete scanned-file population. A quiet file is still
    // part of percentile and ranking denominators; omitting it makes scores
    // incomparable between repositories with different clean-file shares.
    let mut by_path: BTreeMap<String, FileMetrics> = sloc
        .iter()
        .map(|(path, lines)| {
            (
                path.clone(),
                FileMetrics {
                    path: path.clone(),
                    sloc: *lines,
                    ..Default::default()
                },
            )
        })
        .collect();
    for f in findings {
        let path = crate::path_identity::normalize(&f.path);
        let bucket = by_path.entry(path.clone()).or_insert_with(|| FileMetrics {
            path,
            ..Default::default()
        });
        bucket.count += 1;
        bucket.weighted += risk_weight(f);
        *bucket
            .by_severity
            .entry(f.severity.as_str().to_string())
            .or_insert(0) += 1;
        *bucket
            .by_axis
            .entry(f.axis.as_str().to_string())
            .or_insert(0) += 1;
    }
    for (path, bucket) in by_path.iter_mut() {
        if let Some(s) = sloc.get(path) {
            bucket.sloc = s;
            if s > 0 {
                bucket.weighted_per_ksloc = bucket.weighted / (s as f64 / 1000.0);
            }
        }
    }
    let mut out: Vec<FileMetrics> = by_path.into_values().collect();
    out.sort_by(|a, b| {
        b.weighted
            .partial_cmp(&a.weighted)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });
    out
}

/// Per-crate rollup. SLOC per crate is summed across the complete
/// `file_crate_map`, including clean files. Finding paths missing from that
/// map use the finding's crate attribution as a fallback.
pub fn rollup_by_crate(
    findings: &[Finding],
    sloc: &SlocIndex,
    file_crate_map: &BTreeMap<String, String>,
) -> Vec<CrateMetrics> {
    let mut by_crate: BTreeMap<String, CrateMetrics> = BTreeMap::new();
    let mut files_seen_per_crate: BTreeMap<String, std::collections::BTreeSet<String>> =
        BTreeMap::new();
    let mut sloc_crate_by_file = file_crate_map.clone();

    for f in findings {
        let path = crate::path_identity::normalize(&f.path);
        let crate_name = f
            .crate_name
            .clone()
            .or_else(|| file_crate_map.get(&path).cloned())
            .unwrap_or_else(|| "<unattributed>".to_string());
        let bucket = by_crate
            .entry(crate_name.clone())
            .or_insert_with(|| CrateMetrics {
                crate_name: crate_name.clone(),
                ..Default::default()
            });
        bucket.count += 1;
        bucket.weighted += risk_weight(f);
        files_seen_per_crate
            .entry(crate_name.clone())
            .or_default()
            .insert(path.clone());
        sloc_crate_by_file.entry(path).or_insert(crate_name);
    }

    for (crate_name, bucket) in by_crate.iter_mut() {
        if let Some(files) = files_seen_per_crate.get(crate_name) {
            bucket.files_affected = files.len() as u32;
        }
        for (file, attributed_crate) in &sloc_crate_by_file {
            if attributed_crate == crate_name {
                bucket.sloc += sloc.get(file).unwrap_or(0);
            }
        }
        if bucket.sloc > 0 {
            bucket.weighted_per_ksloc = bucket.weighted / (bucket.sloc as f64 / 1000.0);
        }
    }

    let mut out: Vec<CrateMetrics> = by_crate.into_values().collect();
    out.sort_by(|a, b| {
        b.weighted
            .partial_cmp(&a.weighted)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.crate_name.cmp(&b.crate_name))
    });
    out
}

/// Per-batch rollup, sorted by weighted risk descending.
pub fn rollup_by_batch(findings: &[Finding]) -> Vec<BatchMetrics> {
    const MAX_SAMPLES: usize = 5;
    let mut by_batch: BTreeMap<String, BatchMetrics> = BTreeMap::new();
    for f in findings {
        let key = match f.batch_key.as_ref() {
            Some(k) => k.0.clone(),
            None => continue,
        };
        let bucket = by_batch.entry(key.clone()).or_insert_with(|| BatchMetrics {
            key,
            ..Default::default()
        });
        bucket.count += 1;
        bucket.weighted += risk_weight(f);
        if bucket.sample_finding_ids.len() < MAX_SAMPLES {
            bucket.sample_finding_ids.push(f.id.clone());
        }
    }
    let mut out: Vec<BatchMetrics> = by_batch.into_values().collect();
    out.sort_by(|a, b| {
        b.weighted
            .partial_cmp(&a.weighted)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.key.cmp(&b.key))
    });
    out
}

/// Public-API / pub(crate) / private rollup. Driven by the same visibility
/// resolver the weights module uses — `Fn`/`Method` owners count, other
/// owner kinds fall through to `LocalContext.visibility`, and missing data
/// lands in `unknown`.
pub fn rollup_by_visibility(findings: &[Finding]) -> VisibilityMetrics {
    let mut v = VisibilityMetrics::default();
    for f in findings {
        let vis = owner_or_ctx_visibility(f);
        let w = risk_weight(f);
        let bucket = match vis {
            VisibilityKindOption::Public => &mut v.public,
            VisibilityKindOption::PubCrate => &mut v.pub_crate,
            VisibilityKindOption::Private => &mut v.private,
            VisibilityKindOption::Unknown => &mut v.unknown,
        };
        bucket.count += 1;
        bucket.weighted += w;
        match f.axis {
            Axis::Correctness => bucket.correctness_weighted += w,
            Axis::Interface => bucket.interface_weighted += w,
            _ => {}
        }
    }
    v
}

fn owner_or_ctx_visibility(f: &Finding) -> VisibilityKindOption {
    match f.enclosing_owner.as_ref() {
        Some(EnclosingOwner::Fn { visibility, .. })
        | Some(EnclosingOwner::Method { visibility, .. }) => (*visibility).into(),
        _ => f.local_context.visibility,
    }
}

/// Baseline-status tallies. Counts are raw; weighting happens later when
/// the gate consumes these.
pub fn rollup_by_baseline(findings: &[Finding]) -> BaselineMetrics {
    let mut m = BaselineMetrics::default();
    for f in findings {
        match f.baseline_status {
            BaselineStatus::New => m.new += 1,
            BaselineStatus::Existing => m.existing += 1,
            BaselineStatus::Expired => m.expired += 1,
            BaselineStatus::Unbaselined => m.unbaselined += 1,
        }
    }
    m
}

/// Raw severity tally — kept separate from weighted totals so auditors
/// can see "how many warnings, how many denies" independently of the risk
/// score.
pub fn rollup_by_severity(findings: &[Finding]) -> BTreeMap<String, u32> {
    let mut out: BTreeMap<String, u32> = BTreeMap::new();
    for f in findings {
        *out.entry(f.severity.as_str().to_string()).or_insert(0) += 1;
    }
    out
}

/// Weighted severity tally. Same bucket as `rollup_by_severity` but
/// weighted; useful when the gate wants to compare "new warn weight" vs
/// "resolved warn weight".
pub fn weighted_by_severity(findings: &[Finding]) -> BTreeMap<String, f64> {
    let mut out: BTreeMap<String, f64> = BTreeMap::new();
    for f in findings {
        *out.entry(f.severity.as_str().to_string()).or_insert(0.0) += risk_weight(f);
    }
    out
}

/// Workspace-level weighted total.
pub fn weighted_total(findings: &[Finding]) -> f64 {
    findings.iter().map(risk_weight).sum()
}

/// Cheap axis-only sanity check: sum of `severity * axis` across findings,
/// ignoring context multipliers. Used by tests to assert that the context
/// multipliers never make the total smaller than the axis-only sum.
#[cfg(test)]
pub(crate) fn axis_only_total(findings: &[Finding]) -> f64 {
    use super::weights::{axis_weight, severity_weight};
    findings
        .iter()
        .map(|f| severity_weight(f.severity) * axis_weight(f.axis))
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::finding::{
        Axis, BaselineStatus, BatchKey, Finding, LintName, LocalContext, Severity, SpanRange,
    };

    fn f_with(
        id: &str,
        lint: &str,
        path: &str,
        sev: Severity,
        axis: Axis,
        batch: Option<&str>,
        crate_name: Option<&str>,
    ) -> Finding {
        Finding {
            scope: Default::default(),
            schema_version: crate::report::SCHEMA_VERSION,
            id: id.into(),
            reconciliation_keys: vec![],
            crate_name: crate_name.map(String::from),
            target_kind: None,
            lint: LintName::new(lint),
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
    fn per_file_rollup_sorts_by_weighted_risk_desc() {
        let findings = vec![
            f_with(
                "a",
                "l",
                "low.rs",
                Severity::Warn,
                Axis::Complexity,
                None,
                None,
            ),
            f_with("b", "l", "hi.rs", Severity::Deny, Axis::Wcet, None, None),
            f_with(
                "c",
                "l",
                "mid.rs",
                Severity::Warn,
                Axis::Correctness,
                None,
                None,
            ),
        ];
        let sloc = SlocIndex::new();
        let out = rollup_by_file(&findings, &sloc);
        assert_eq!(out[0].path, "hi.rs"); // 10*5 = 50
        assert_eq!(out[1].path, "mid.rs"); // 3*4 = 12
        assert_eq!(out[2].path, "low.rs"); // 3*2 = 6
    }

    #[test]
    fn target_kind_rollup_preserves_invocations_and_legacy_absence() {
        let mut lib_a = f_with(
            "lib-a",
            "l",
            "src/shared.rs",
            Severity::Warn,
            Axis::Complexity,
            None,
            None,
        );
        lib_a.target_kind = Some("lib".into());
        let mut lib_b = f_with(
            "lib-b",
            "l",
            "src/lib.rs",
            Severity::Warn,
            Axis::Complexity,
            None,
            None,
        );
        lib_b.target_kind = Some("lib".into());
        let mut test = f_with(
            "test-a",
            "l",
            "src/shared.rs",
            Severity::Deny,
            Axis::Wcet,
            None,
            None,
        );
        test.target_kind = Some("test".into());
        let legacy = f_with(
            "legacy",
            "l",
            "src/old.rs",
            Severity::Warn,
            Axis::Complexity,
            None,
            None,
        );

        let out = rollup_by_target_kind(&[lib_a, lib_b, test, legacy]);
        assert_eq!(
            (
                out["lib"].count,
                out["test"].count,
                out["<unattributed>"].count,
                out.values().map(|bucket| bucket.count).sum::<u32>(),
            ),
            (2, 1, 1, 4)
        );
    }

    #[test]
    fn per_file_density_uses_sloc_index() {
        let mut sloc = SlocIndex::new();
        sloc.insert("dense.rs", 100); // 100 SLOC = 0.1 KSLOC
        sloc.insert("sparse.rs", 10_000); // 10 KSLOC
        let findings = vec![
            f_with(
                "a",
                "l",
                "dense.rs",
                Severity::Warn,
                Axis::Complexity,
                None,
                None,
            ),
            f_with(
                "b",
                "l",
                "sparse.rs",
                Severity::Warn,
                Axis::Complexity,
                None,
                None,
            ),
        ];
        let out = rollup_by_file(&findings, &sloc);
        let dense = out.iter().find(|m| m.path == "dense.rs").unwrap();
        let sparse = out.iter().find(|m| m.path == "sparse.rs").unwrap();
        assert_eq!(dense.weighted_per_ksloc, 6.0 / 0.1); // 60 per KSLOC
        assert_eq!(sparse.weighted_per_ksloc, 6.0 / 10.0); // 0.6 per KSLOC
    }

    #[test]
    fn he1010_sloc_index_collapses_lexical_path_aliases() {
        let mut sloc = SlocIndex::new();
        sloc.insert("service-api/tests/../src/routes.rs", 100);
        sloc.insert("service-api/src/routes.rs", 100);
        assert_eq!(sloc.len(), 1, "alias must not add a second denominator");
        assert_eq!(sloc.total(), 100);
        assert_eq!(sloc.get("service-api/tests/../src/routes.rs"), Some(100));
        assert_eq!(sloc.get("service-api/src/routes.rs"), Some(100));
    }

    #[test]
    fn per_crate_rollup_groups_by_crate_name() {
        let findings = vec![
            f_with(
                "a",
                "l",
                "a.rs",
                Severity::Warn,
                Axis::Correctness,
                None,
                Some("alpha"),
            ),
            f_with(
                "b",
                "l",
                "b.rs",
                Severity::Warn,
                Axis::Correctness,
                None,
                Some("alpha"),
            ),
            f_with(
                "c",
                "l",
                "c.rs",
                Severity::Warn,
                Axis::Correctness,
                None,
                Some("beta"),
            ),
        ];
        let sloc = SlocIndex::new();
        let out = rollup_by_crate(&findings, &sloc, &BTreeMap::new());
        assert_eq!(out.len(), 2);
        let alpha = out.iter().find(|c| c.crate_name == "alpha").unwrap();
        assert_eq!(alpha.count, 2);
        assert_eq!(alpha.files_affected, 2);
    }

    #[test]
    fn per_crate_density_uses_clean_files_in_crate_sloc() {
        let findings = vec![f_with(
            "a",
            "l",
            "dirty.rs",
            Severity::Warn,
            Axis::Correctness,
            None,
            Some("alpha"),
        )];
        let mut sloc = SlocIndex::new();
        sloc.insert("dirty.rs", 100);
        sloc.insert("clean.rs", 900);
        let file_crate_map = BTreeMap::from([
            ("dirty.rs".to_string(), "alpha".to_string()),
            ("clean.rs".to_string(), "alpha".to_string()),
        ]);

        let out = rollup_by_crate(&findings, &sloc, &file_crate_map);
        let alpha = out.iter().find(|c| c.crate_name == "alpha").unwrap();

        assert_eq!(alpha.sloc, 1_000);
        assert_eq!(alpha.files_affected, 1);
        assert!((alpha.weighted_per_ksloc - 12.0).abs() < 1e-9);
    }

    #[test]
    fn batch_summary_sorts_by_weighted_risk() {
        let findings = vec![
            f_with(
                "a",
                "l",
                "a.rs",
                Severity::Warn,
                Axis::Correctness,
                Some("cheap"),
                None,
            ),
            f_with(
                "b",
                "l",
                "b.rs",
                Severity::Warn,
                Axis::Correctness,
                Some("cheap"),
                None,
            ),
            f_with(
                "c",
                "l",
                "c.rs",
                Severity::Deny,
                Axis::Wcet,
                Some("dear"),
                None,
            ),
        ];
        let out = rollup_by_batch(&findings);
        assert_eq!(out[0].key, "dear"); // 50 beats 24
        assert_eq!(out[0].sample_finding_ids, vec!["c".to_string()]);
    }

    #[test]
    fn axis_only_total_is_a_lower_bound() {
        use crate::report::finding::{EnclosingOwner, VisibilityKind};
        let mut f = f_with(
            "a",
            "l",
            "x.rs",
            Severity::Warn,
            Axis::Correctness,
            None,
            None,
        );
        // Bump the context so context_multiplier > 1.
        f.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "foo".into(),
            visibility: VisibilityKind::Public,
        });
        let findings = vec![f];
        assert!(weighted_total(&findings) >= axis_only_total(&findings));
    }
}
