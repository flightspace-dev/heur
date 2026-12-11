//! Percentile-rank helper for lane scoring.
//!
//! Given a value series, return each value's percentile rank in
//! `[0.0, 100.0]`. Ties are resolved at the average rank — the standard
//! definition for descriptive statistics — so two files with the same
//! `boundary_friction` raw count don't get arbitrary tie-breakers
//! injected into the score.
//!
//! This is the only floating-point ranking surface the triage layer
//! uses; concentrating it here keeps the rest of the lane code free of
//! NaN-handling boilerplate.

/// Rank `values` and return their percentile positions in input order.
/// `NaN` inputs are treated as the smallest possible value and receive
/// percentile 0; in practice the lane code guards against NaN at
/// emission time, so this branch is defensive.
///
pub fn percentile_ranks(values: &[f64]) -> Vec<f64> {
    let n = values.len();
    if n == 0 {
        return Vec::new();
    }
    if n == 1 {
        return vec![100.0];
    }

    let mut indexed: Vec<(usize, f64)> = values
        .iter()
        .enumerate()
        .map(|(i, &v)| (i, if v.is_nan() { f64::NEG_INFINITY } else { v }))
        .collect();
    indexed.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));

    // Walk groups of equal values and assign each member the average
    // rank within the group. `rank` here is 1-indexed, matching the
    // textbook formula `pct = 100 * (rank - 1) / (n - 1)`.
    let mut ranks = vec![0.0_f64; n];
    let mut i = 0;
    while i < n {
        let mut j = i + 1;
        while j < n && approximately_equal(indexed[j].1, indexed[i].1) {
            j += 1;
        }
        let avg_rank = (i + j - 1) as f64 / 2.0 + 1.0; // 1-indexed midpoint
        for k in i..j {
            ranks[indexed[k].0] = avg_rank;
        }
        i = j;
    }

    let denom = (n - 1) as f64;
    ranks
        .into_iter()
        .map(|r| 100.0 * (r - 1.0) / denom)
        .collect()
}

// Lane values range from near-zero densities to risk/churn values in the
// thousands. A combined tolerance remains useful at zero while scaling with
// large values. 1e-12 is deliberately tight enough not to merge meaningful
// lane differences, but broad enough to absorb alternate floating-point
// evaluation paths.
fn approximately_equal(a: f64, b: f64) -> bool {
    if a == b {
        return true;
    }
    if !a.is_finite() || !b.is_finite() {
        return false;
    }
    const TOLERANCE: f64 = 1.0e-12;
    (a - b).abs() <= TOLERANCE * a.abs().max(b.abs()).max(1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_returns_empty() {
        assert!(percentile_ranks(&[]).is_empty());
    }

    #[test]
    fn single_value_is_at_100() {
        assert_eq!(percentile_ranks(&[42.0]), vec![100.0]);
    }

    #[test]
    fn distinct_values_span_zero_to_one_hundred() {
        let p = percentile_ranks(&[1.0, 2.0, 3.0, 4.0, 5.0]);
        assert!((p[0] - 0.0).abs() < 1e-9);
        assert!((p[1] - 25.0).abs() < 1e-9);
        assert!((p[2] - 50.0).abs() < 1e-9);
        assert!((p[3] - 75.0).abs() < 1e-9);
        assert!((p[4] - 100.0).abs() < 1e-9);
    }

    #[test]
    fn ties_resolve_at_average_rank() {
        // 1.0 has rank 1 → pct 0
        // 2.0 and 2.0 share ranks 2,3 → average 2.5 → pct = 100*(2.5-1)/3 = 50
        // 3.0 has rank 4 → pct 100
        let p = percentile_ranks(&[1.0, 2.0, 2.0, 3.0]);
        assert!((p[0] - 0.0).abs() < 1e-9);
        assert!((p[1] - 50.0).abs() < 1e-9);
        assert!((p[2] - 50.0).abs() < 1e-9);
        assert!((p[3] - 100.0).abs() < 1e-9);
    }

    #[test]
    fn near_equal_small_lane_values_tie() {
        let p = percentile_ranks(&[0.0, 5.0e-13, 1.0]);
        assert!((p[0] - 25.0).abs() < 1e-9);
        assert!((p[1] - 25.0).abs() < 1e-9);
    }

    #[test]
    fn near_equal_large_lane_values_tie_relative_to_scale() {
        let p = percentile_ranks(&[1_000.0, 1_000.0 + 5.0e-10, 2_000.0]);
        assert!((p[0] - 25.0).abs() < 1e-9);
        assert!((p[1] - 25.0).abs() < 1e-9);
    }

    #[test]
    fn order_is_preserved_in_output() {
        let p = percentile_ranks(&[5.0, 1.0, 3.0]);
        assert!(p[0] > p[2] && p[2] > p[1]);
    }

    #[test]
    fn nan_treated_as_smallest() {
        let p = percentile_ranks(&[f64::NAN, 1.0, 2.0]);
        assert!((p[0] - 0.0).abs() < 1e-9);
        assert!((p[1] - 50.0).abs() < 1e-9);
        assert!((p[2] - 100.0).abs() < 1e-9);
    }
}
