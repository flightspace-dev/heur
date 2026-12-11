//! Concentration metrics — how scattered or concentrated is the risk?
//!
//! Two complementary views:
//!
//! - **Gini coefficient** (0..1). 0 = perfectly even distribution of
//!   risk across files; 1 = all risk in a single file. Computed from the
//!   per-file weighted-risk series.
//! - **Top-10 share**. The fraction of total risk carried by the top ten
//!   files. Easier to explain to humans than a Gini coefficient alone.
//!
//! Both accept zero-risk input cleanly (return 0) so the rollup doesn't
//! need to branch on "no findings".

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Concentration {
    pub file_gini: f64,
    /// Fraction (0..=1) of total weighted risk concentrated in the top
    /// ten files. A value of 1.0 means every finding lives in at most
    /// ten files.
    pub top_10_share: f64,
    /// Number of finding-bearing files in the distribution. This makes a
    /// `top_10_share` of 1.0 distinguishable between a genuinely concentrated
    /// workspace and one with at most ten affected files.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub finding_bearing_file_count: u32,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// Compute the Gini coefficient of a non-negative-valued distribution.
///
/// Uses the standard sorted-values formulation so the result is stable
/// across input orderings:
///
/// ```text
/// G = [n / (n - 1)] * [(2 * Σ i * x_i) / (n * Σ x_i) - (n + 1) / n]
/// ```
///
/// where `x_i` is the i-th value (1-indexed) in the ascending-sorted
/// series. The `n / (n - 1)` normalisation makes the maximum 1 for every
/// population with at least two members, so scans with different numbers of
/// finding-bearing files remain comparable. Returns 0 when fewer than two
/// non-negative values are present or the total is 0.
pub fn gini(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted: Vec<f64> = values.iter().copied().filter(|v| *v >= 0.0).collect();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = sorted.len() as f64;
    if sorted.len() < 2 {
        return 0.0;
    }
    let sum: f64 = sorted.iter().sum();
    if sum == 0.0 {
        return 0.0;
    }
    let mut weighted_sum = 0.0;
    for (i, v) in sorted.iter().enumerate() {
        // 1-indexed per the formula.
        weighted_sum += (i as f64 + 1.0) * v;
    }
    let population_gini = (2.0 * weighted_sum) / (n * sum) - (n + 1.0) / n;
    (population_gini * n / (n - 1.0)).clamp(0.0, 1.0)
}

/// Fraction of total carried by the top-N values (descending).
pub fn top_share(values: &[f64], n: usize) -> f64 {
    let total: f64 = values.iter().sum();
    if total <= 0.0 {
        return 0.0;
    }
    let mut sorted: Vec<f64> = values.to_vec();
    sorted.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
    let top: f64 = sorted.iter().take(n).sum();
    top / total
}

/// Convenience: run both concentration metrics over the same series.
pub fn summarise(values: &[f64]) -> Concentration {
    Concentration {
        file_gini: gini(values),
        top_10_share: top_share(values, 10),
        finding_bearing_file_count: values.len() as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gini_of_empty_is_zero() {
        assert_eq!(gini(&[]), 0.0);
    }

    #[test]
    fn gini_of_uniform_is_zero() {
        assert!(gini(&[1.0, 1.0, 1.0, 1.0]).abs() < 1e-9);
    }

    #[test]
    fn all_in_one_bucket_is_comparable_across_population_sizes() {
        let four = gini(&[0.0, 0.0, 0.0, 10.0]);
        let mut twenty = vec![0.0; 20];
        twenty[19] = 10.0;
        let twenty = gini(&twenty);
        assert!((four - 1.0).abs() < 1e-9, "four-bucket Gini: {four}");
        assert!((twenty - 1.0).abs() < 1e-9, "twenty-bucket Gini: {twenty}");
    }

    #[test]
    fn top_share_is_one_when_fewer_than_n_values() {
        assert_eq!(top_share(&[1.0, 2.0, 3.0], 10), 1.0);
    }

    #[test]
    fn top_share_handles_zero_total() {
        assert_eq!(top_share(&[0.0, 0.0], 5), 0.0);
    }

    #[test]
    fn summarise_returns_both_metrics() {
        let s = summarise(&[10.0, 1.0, 1.0, 1.0, 1.0]);
        assert!(s.file_gini > 0.0);
        assert!(s.top_10_share > 0.0 && s.top_10_share <= 1.0);
        assert_eq!(s.finding_bearing_file_count, 5);
    }
}
