//! Function-shape observational metrics.
//!
//! A late pass that records, per non-test function, the structural
//! numbers the existing HIR primitives already compute:
//!
//! - `fn_sloc` — cloc-style source-line count of the function body.
//! - `nesting_depth` — max control-flow nesting in the body.
//! - `statement_count` — `hir/control_flow::count_statements`.
//! - `explicit_return_count` — `hir/control_flow::count_explicit_returns`.
//! - `assertion_sites` — `hir/control_flow::count_assertion_sites`.
//! - `cyclomatic` — McCabe CC from `hir/control_flow::count_cyclomatic_complexity`.
//! - `question_mark_count` — `?` propagation sites (split off from the
//!   assertion-sites counter).
//! - `unwrap_expect_count` — `.unwrap()` / `.expect(...)` call sites.
//! - signature complexity (see `hir::ty::signature_complexity`):
//!   `param_count`, `generic_param_count`, `lifetime_count`,
//!   `where_predicate_count`, `trait_bound_total`.
//!
//! These never produce findings: they're reported in
//! `Metrics.shape.{workspace,per_crate}` as p50/p90/p95/max. Their purpose
//! is trend data, so an auditor can see "are functions getting longer"
//! independently of whether any lint fires.

use serde::{Deserialize, Serialize};

/// One observation per non-test fn, stored in the invocation buffer.
///
/// New fields added in F689 carry `#[serde(default)]` so older artifacts
/// continue to deserialize; zeros are a well-defined fallback for every
/// counter here. Percentile computation treats missing-as-zero identically
/// to observed-zero, which matches the invariant we want for mixed-vintage
/// run aggregations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FnShape {
    pub crate_name: String,
    pub path: String,
    pub line: u32,
    /// Zero-based source column where rustc reports the function/closure span.
    /// `None` means the observation came from a legacy artifact that predates
    /// this field; `Some(0)` is a real first-column source position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub col: Option<u32>,
    pub fn_sloc: u32,
    pub nesting_depth: u32,
    pub statement_count: u32,
    pub explicit_return_count: u32,
    pub assertion_sites: u32,
    #[serde(default)]
    pub cyclomatic: u32,
    #[serde(default)]
    pub question_mark_count: u32,
    #[serde(default)]
    pub unwrap_expect_count: u32,
    #[serde(default)]
    pub param_count: u32,
    #[serde(default)]
    pub generic_param_count: u32,
    #[serde(default)]
    pub lifetime_count: u32,
    #[serde(default)]
    pub where_predicate_count: u32,
    #[serde(default)]
    pub trait_bound_total: u32,
}

// ---------------------------------------------------------------------------
// Aggregation — percentiles + per-crate rollups
// ---------------------------------------------------------------------------

/// Percentile bundle for a single shape metric.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Percentiles {
    pub count: u32,
    pub p50: u32,
    pub p90: u32,
    pub p95: u32,
    pub max: u32,
}

impl Percentiles {
    fn from_samples(mut xs: Vec<u32>) -> Self {
        if xs.is_empty() {
            return Percentiles::default();
        }
        xs.sort_unstable();
        let n = xs.len();
        let pick = |frac: f64| -> u32 {
            let idx = (((n as f64) * frac).ceil() as usize).saturating_sub(1);
            xs[idx.min(n - 1)]
        };
        Percentiles {
            count: n as u32,
            p50: pick(0.50),
            p90: pick(0.90),
            p95: pick(0.95),
            max: xs[n - 1],
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShapeBucket {
    pub fn_sloc: Percentiles,
    pub nesting_depth: Percentiles,
    pub statement_count: Percentiles,
    pub explicit_return_count: Percentiles,
    pub assertion_sites: Percentiles,
    #[serde(default, skip_serializing_if = "is_empty")]
    pub cyclomatic: Percentiles,
    #[serde(default, skip_serializing_if = "is_empty")]
    pub question_mark_count: Percentiles,
    #[serde(default, skip_serializing_if = "is_empty")]
    pub unwrap_expect_count: Percentiles,
    /// F689 signature-complexity bundle — param / generic / lifetime /
    /// where-predicate / trait-bound percentiles.
    #[serde(default, skip_serializing_if = "SignatureBucket::is_empty")]
    pub signature: SignatureBucket,
}

/// Percentile bundle for the signature-complexity axis. Split from the body
/// shape metrics so the JSON schema keeps the two concerns visually
/// separable and so consumers can ignore the bucket entirely.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignatureBucket {
    pub param_count: Percentiles,
    pub generic_param_count: Percentiles,
    pub lifetime_count: Percentiles,
    pub where_predicate_count: Percentiles,
    pub trait_bound_total: Percentiles,
}

impl SignatureBucket {
    pub fn is_empty(&self) -> bool {
        is_empty(&self.param_count)
            && is_empty(&self.generic_param_count)
            && is_empty(&self.lifetime_count)
            && is_empty(&self.where_predicate_count)
            && is_empty(&self.trait_bound_total)
    }
}

fn is_empty(p: &Percentiles) -> bool {
    p.count == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShapeMetrics {
    pub workspace: ShapeBucket,
    pub per_crate: std::collections::BTreeMap<String, ShapeBucket>,
}

impl ShapeMetrics {
    pub fn from_observations(shapes: &[FnShape]) -> Self {
        let workspace = bucket_from(shapes.iter());
        let mut per_crate: std::collections::BTreeMap<String, Vec<&FnShape>> =
            std::collections::BTreeMap::new();
        for s in shapes {
            per_crate.entry(s.crate_name.clone()).or_default().push(s);
        }
        let per_crate = per_crate
            .into_iter()
            .map(|(k, v)| (k, bucket_from(v.into_iter())))
            .collect();
        ShapeMetrics {
            workspace,
            per_crate,
        }
    }
}

fn bucket_from<'a, I: Iterator<Item = &'a FnShape>>(iter: I) -> ShapeBucket {
    let shapes: Vec<&FnShape> = iter.collect();
    let pct = |f: fn(&FnShape) -> u32| -> Percentiles {
        Percentiles::from_samples(shapes.iter().map(|s| f(s)).collect())
    };
    ShapeBucket {
        fn_sloc: pct(|s| s.fn_sloc),
        nesting_depth: pct(|s| s.nesting_depth),
        statement_count: pct(|s| s.statement_count),
        explicit_return_count: pct(|s| s.explicit_return_count),
        assertion_sites: pct(|s| s.assertion_sites),
        cyclomatic: pct(|s| s.cyclomatic),
        question_mark_count: pct(|s| s.question_mark_count),
        unwrap_expect_count: pct(|s| s.unwrap_expect_count),
        signature: SignatureBucket {
            param_count: pct(|s| s.param_count),
            generic_param_count: pct(|s| s.generic_param_count),
            lifetime_count: pct(|s| s.lifetime_count),
            where_predicate_count: pct(|s| s.where_predicate_count),
            trait_bound_total: pct(|s| s.trait_bound_total),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(n: u32) -> FnShape {
        FnShape {
            crate_name: "c".into(),
            path: "x.rs".into(),
            line: 1,
            col: Some(0),
            fn_sloc: n,
            nesting_depth: n / 2,
            statement_count: n * 2,
            explicit_return_count: 0,
            assertion_sites: 0,
            cyclomatic: 1,
            question_mark_count: 0,
            unwrap_expect_count: 0,
            param_count: 0,
            generic_param_count: 0,
            lifetime_count: 0,
            where_predicate_count: 0,
            trait_bound_total: 0,
        }
    }

    #[test]
    fn percentiles_on_empty_return_zero() {
        let p = Percentiles::from_samples(vec![]);
        assert_eq!(p.count, 0);
        assert_eq!(p.max, 0);
    }

    #[test]
    fn percentiles_on_single_value() {
        let p = Percentiles::from_samples(vec![42]);
        assert_eq!(p.p50, 42);
        assert_eq!(p.p95, 42);
        assert_eq!(p.max, 42);
    }

    #[test]
    fn percentiles_shape() {
        let p = Percentiles::from_samples((1..=100).collect());
        assert_eq!(p.count, 100);
        assert_eq!(p.p50, 50);
        assert_eq!(p.p90, 90);
        assert_eq!(p.p95, 95);
        assert_eq!(p.max, 100);
    }

    #[test]
    fn cyclomatic_and_error_path_percentiles_populate_when_observed() {
        let mut a = sample(10);
        a.cyclomatic = 4;
        a.question_mark_count = 2;
        a.unwrap_expect_count = 1;
        let m = ShapeMetrics::from_observations(&[a]);
        assert_eq!(m.workspace.cyclomatic.max, 4);
        assert_eq!(m.workspace.cyclomatic.count, 1);
        assert_eq!(m.workspace.question_mark_count.max, 2);
        assert_eq!(m.workspace.unwrap_expect_count.max, 1);
    }

    #[test]
    fn zero_valued_signature_sample_keeps_bucket_present() {
        let m = ShapeMetrics::from_observations(&[sample(10)]);
        // Samples carry zeros for every signature metric — the bucket has
        // count=1 on each percentile but every numeric value is 0, so the
        // auxiliary "is_empty" check (used for serde skipping) should still
        // treat the bucket as populated-but-zero rather than absent.
        assert!(!m.workspace.signature.is_empty());
        assert_eq!(m.workspace.signature.param_count.max, 0);
    }

    #[test]
    fn signature_percentiles_track_samples() {
        let mut lo = sample(1);
        lo.param_count = 1;
        lo.generic_param_count = 0;
        lo.trait_bound_total = 0;
        let mut hi = sample(1);
        hi.param_count = 5;
        hi.generic_param_count = 3;
        hi.lifetime_count = 2;
        hi.where_predicate_count = 4;
        hi.trait_bound_total = 7;
        let m = ShapeMetrics::from_observations(&[lo, hi]);
        assert_eq!(m.workspace.signature.param_count.max, 5);
        assert_eq!(m.workspace.signature.generic_param_count.max, 3);
        assert_eq!(m.workspace.signature.trait_bound_total.max, 7);
        assert_eq!(m.workspace.signature.trait_bound_total.count, 2);
    }

    #[test]
    fn fn_shape_deserializes_without_new_fields() {
        // Simulates an invocation artifact written before F689 — every new
        // u32 field must default to zero rather than failing the load.
        let legacy = serde_json::json!({
            "crate_name": "c",
            "path": "a.rs",
            "line": 12,
            "fn_sloc": 40,
            "nesting_depth": 2,
            "statement_count": 30,
            "explicit_return_count": 1,
            "assertion_sites": 3,
        });
        let parsed: FnShape = serde_json::from_value(legacy).expect("legacy shape deserialises");
        assert_eq!(parsed.col, None);
        assert_eq!(parsed.cyclomatic, 0);
        assert_eq!(parsed.question_mark_count, 0);
        assert_eq!(parsed.param_count, 0);
        assert_eq!(parsed.trait_bound_total, 0);
    }

    #[test]
    fn observed_column_zero_round_trips_distinct_from_legacy_absence() {
        let shape = sample(1);
        let json = serde_json::to_value(&shape).expect("shape serialises");
        assert_eq!(json["col"], 0);
        let parsed: FnShape = serde_json::from_value(json).expect("shape deserialises");
        assert_eq!(parsed.col, Some(0));
    }

    #[test]
    fn shape_metrics_split_by_crate() {
        let mut a = sample(10);
        a.crate_name = "a".into();
        let mut b = sample(100);
        b.crate_name = "b".into();
        let m = ShapeMetrics::from_observations(&[a, b]);
        assert_eq!(m.workspace.fn_sloc.count, 2);
        assert_eq!(m.per_crate.get("a").unwrap().fn_sloc.max, 10);
        assert_eq!(m.per_crate.get("b").unwrap().fn_sloc.max, 100);
    }
}
