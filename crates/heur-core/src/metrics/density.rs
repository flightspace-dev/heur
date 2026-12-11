//! Self-declared and language-specific debt signals — late pass plus
//! crate-level rollup.
//!
//! Two axes, both observational (no findings):
//!
//! - **`#[allow]` / `#[expect]` density.** The clearest self-declared
//!   lint-suppression signal. Counted at attribute granularity so adding a
//!   second lint to an existing `#[allow(foo, bar)]` shows up as a delta.
//! - **Unsafe density.** `unsafe_block_count` and `unsafe_fn_count`
//!   tracked separately so growth in exposed API surface is
//!   distinguishable from growth in internal unsafe usage, plus a
//!   distinct-file count so "three crates took on unsafe this quarter"
//!   surfaces even when the per-crate block count is small.
//!
//! Intentional non-goal: we do NOT classify by lint name (`allow(dead_code)`
//! vs `allow(clippy::pedantic)`). That's a lint, not a metric.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// Wire types + rollup
// ---------------------------------------------------------------------------

/// One per-crate observation flushed per rustc invocation. The crate key
/// lets the aggregator sum across invocations without a second pass.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DensityObs {
    pub crate_name: String,
    #[serde(default)]
    pub allow_count: u32,
    #[serde(default)]
    pub expect_count: u32,
    #[serde(default)]
    pub unsafe_block_count: u32,
    #[serde(default)]
    pub unsafe_fn_count: u32,
    /// Distinct file paths that contained either an unsafe block or an
    /// unsafe fn. Carried as a list so the aggregator can union across
    /// invocations (same file may be compiled twice when cargo builds a
    /// crate for the host and the target).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsafe_files: Vec<String>,
}

/// Crate-level density bucket.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DensityBucket {
    pub allow_count: u32,
    pub expect_count: u32,
    pub unsafe_block_count: u32,
    pub unsafe_fn_count: u32,
    pub unsafe_file_count: u32,
}

impl DensityBucket {
    fn is_empty(&self) -> bool {
        self.allow_count == 0
            && self.expect_count == 0
            && self.unsafe_block_count == 0
            && self.unsafe_fn_count == 0
            && self.unsafe_file_count == 0
    }
}

/// Workspace + per-crate density rollups.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DensityMetrics {
    pub workspace: DensityBucket,
    pub per_crate: BTreeMap<String, DensityBucket>,
}

impl DensityMetrics {
    pub fn from_observations(obs: &[DensityObs]) -> Self {
        let mut per_crate: BTreeMap<String, (DensityBucket, BTreeSet<String>)> = BTreeMap::new();
        let mut workspace_files: BTreeSet<String> = BTreeSet::new();
        let mut workspace = DensityBucket::default();
        for o in obs {
            let entry = per_crate
                .entry(o.crate_name.clone())
                .or_insert_with(|| (DensityBucket::default(), BTreeSet::new()));
            entry.0.allow_count = entry.0.allow_count.saturating_add(o.allow_count);
            entry.0.expect_count = entry.0.expect_count.saturating_add(o.expect_count);
            entry.0.unsafe_block_count = entry
                .0
                .unsafe_block_count
                .saturating_add(o.unsafe_block_count);
            entry.0.unsafe_fn_count = entry.0.unsafe_fn_count.saturating_add(o.unsafe_fn_count);
            for f in &o.unsafe_files {
                let path = crate::path_identity::normalize(f);
                entry.1.insert(path.clone());
                workspace_files.insert(path);
            }
            workspace.allow_count = workspace.allow_count.saturating_add(o.allow_count);
            workspace.expect_count = workspace.expect_count.saturating_add(o.expect_count);
            workspace.unsafe_block_count = workspace
                .unsafe_block_count
                .saturating_add(o.unsafe_block_count);
            workspace.unsafe_fn_count = workspace.unsafe_fn_count.saturating_add(o.unsafe_fn_count);
        }
        workspace.unsafe_file_count = workspace_files.len() as u32;
        let per_crate = per_crate
            .into_iter()
            .map(|(k, (mut b, files))| {
                b.unsafe_file_count = files.len() as u32;
                (k, b)
            })
            .filter(|(_, b)| !b.is_empty())
            .collect();
        DensityMetrics {
            workspace,
            per_crate,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(crate_name: &str, allow: u32, block: u32, fns: u32, files: &[&str]) -> DensityObs {
        DensityObs {
            crate_name: crate_name.into(),
            allow_count: allow,
            expect_count: 0,
            unsafe_block_count: block,
            unsafe_fn_count: fns,
            unsafe_files: files.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn empty_input_produces_empty_metrics() {
        let m = DensityMetrics::from_observations(&[]);
        assert!(m.per_crate.is_empty());
        assert_eq!(m.workspace.allow_count, 0);
        assert_eq!(m.workspace.unsafe_file_count, 0);
    }

    #[test]
    fn density_obs_deserializes_without_unsafe_files_field() {
        // Older invocation artifacts may omit `unsafe_files` entirely.
        // Default must be an empty list, not a parse error.
        let legacy = serde_json::json!({
            "crate_name": "c",
            "allow_count": 2,
            "expect_count": 0,
            "unsafe_block_count": 0,
            "unsafe_fn_count": 0,
        });
        let parsed: DensityObs = serde_json::from_value(legacy).expect("legacy density parses");
        assert_eq!(parsed.allow_count, 2);
        assert!(parsed.unsafe_files.is_empty());
    }

    #[test]
    fn unsafe_file_identity_collapses_legacy_path_aliases() {
        let metrics = DensityMetrics::from_observations(&[obs(
            "c",
            0,
            2,
            0,
            &["src/generated/../lib.rs", "src/lib.rs"],
        )]);
        assert_eq!(metrics.workspace.unsafe_file_count, 1);
        assert_eq!(metrics.per_crate["c"].unsafe_file_count, 1);
    }

    #[test]
    fn per_crate_rollup_sums_counts_and_unions_files() {
        let obs = vec![
            obs("a", 3, 2, 0, &["a/x.rs", "a/y.rs"]),
            // Same crate shows up twice when cargo re-compiles (host vs target).
            obs("a", 1, 1, 0, &["a/y.rs"]),
            obs("b", 0, 0, 1, &["b/z.rs"]),
        ];
        let m = DensityMetrics::from_observations(&obs);
        let a = m.per_crate.get("a").unwrap();
        assert_eq!(a.allow_count, 4);
        assert_eq!(a.unsafe_block_count, 3);
        assert_eq!(a.unsafe_file_count, 2);
        assert_eq!(m.workspace.unsafe_file_count, 3);
        assert_eq!(m.workspace.allow_count, 4);
        assert_eq!(m.workspace.unsafe_fn_count, 1);
    }
}
