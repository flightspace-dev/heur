//! Instrumented integration test proving `[[HE1109]]` Item 13 + Phase 3
//! single-parse guarantee: across `T0`, `T1` diagnostic shape, `T1` telemetry,
//! all assurance AST families, triage (`comments`, `invariants`, `ceremony`),
//! and semantic advisory passes (including configured `[taxonomy]`) on a real
//! multi-file Cargo crate:
//! - `cache.stats().metadata_calls == 1`
//! - `cache.stats().file_reads == expected_rs_file_count`
//! - `cache.stats().syn_parse_calls == expected_rs_file_count`
//! - `source::global_syn_parse_count()` increases by EXACTLY `0` after cache load!

use heur_core::cfg::ProductionFilter;
use heur_core::config::DiagnosticShapeThresholds;
use heur_core::metrics::assurance::{AssuranceConfig, AssuranceMetrics};
use heur_core::metrics::semantic::taxonomy::{PathExpectation, TaxonomyConfig, TaxonomyRole};
use heur_core::metrics::semantic::{
    compute_semantic_with_cache, SemanticConfig, SemanticPassOptions,
};
use heur_core::metrics::triage::{
    collect_ceremony_for_cache_with_filter, collect_comments_for_cache_with_filter,
    collect_invariants_for_cache_with_filter, CeremonyCounter, CommentAnalyzer, InvariantCounter,
    TriageMetrics,
};
use heur_core::passes::{t0, t1_diagnostic_shape, t1_telemetry, T1Scope};
use heur_core::source::{global_syn_parse_count, WorkspaceSourceCache};

#[test]
fn multi_pass_workspace_analysis_invokes_metadata_once_and_parses_each_file_once() {
    let dir = tempfile::tempdir().expect("create tempdir");
    let root = dir.path();

    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    std::fs::write(
        root.join("Cargo.toml"),
        r#"[package]
name = "single_parse_probe"
version = "0.1.0"
edition = "2021"

[workspace]
"#,
    )
    .unwrap();

    std::fs::write(
        root.join("src/lib.rs"),
        r#"#![allow(dead_code)]

//! Writes must be atomic and idempotent; never violate the invariant.

pub mod engine;
pub mod worker;

#[allow(clippy::unwrap_used)]
pub fn entry_point(flag: bool) -> i32 {
    if flag {
        if flag {
            if flag {
                if flag {
                    if flag {
                        return engine::compute_values(4);
                    }
                }
            }
        }
    }
    worker::run_loop(3)
}

#[cfg(test)]
mod tests {
    #[allow(clippy::unwrap_used)]
    #[test]
    fn ignored_test_helper() {
        assert_eq!(super::entry_point(false), 3);
    }
}
"#,
    )
    .unwrap();

    std::fs::write(
        root.join("src/engine.rs"),
        r#"use std::sync::atomic::{AtomicUsize, Ordering};

/// Engine commit must stay atomic and never violate storage invariants.
pub static ENGINE_CALLS: AtomicUsize = AtomicUsize::new(0);

pub fn apply_changeset_entry(v: Result<i32, &'static str>) -> Result<i32, String> {
    v.map_err(|err| err.to_string())
}

pub fn compute_values(limit: usize) -> i32 {
    assert!(limit > 0);
    ENGINE_CALLS.fetch_add(1, Ordering::Relaxed);
    let _ = apply_changeset_entry(Ok(1));
    let mut items = Vec::new();
    for i in 0..limit {
        items.push(format!("item-{i}"));
    }
    let _ = unsafe { std::hint::black_box(items.len()) };
    items.len() as i32
}

#[cfg(test)]
mod tests {
    #[test]
    fn engine_test_only_chunk() {
        let _ = super::apply_changeset_entry(Ok(2));
    }
}
"#,
    )
    .unwrap();

    std::fs::write(
        root.join("src/worker.rs"),
        r#"/// Worker dispatch must stay idempotent across retries.
pub fn run_loop(mut n: i32) -> i32 {
    let mut acc = 0;
    while n > 0 {
        acc += 1;
        n -= 1;
    }
    acc
}

pub fn swallow_probe(v: Result<i32, ()>) -> i32 {
    v.ok();
    0
}

pub fn render_widget_panel(title: &str, button: &str) -> String {
    format!("{title}:{button}")
}
"#,
    )
    .unwrap();

    std::fs::write(
        root.join("tests/integration.rs"),
        r#"#[test]
fn integration_smoke() {
    assert_eq!(single_parse_probe::worker::run_loop(2), 2);
}
"#,
    )
    .unwrap();

    // 4 real `.rs` files: src/lib.rs, src/engine.rs, src/worker.rs, tests/integration.rs
    let expected_rs_file_count = 4usize;

    let before_load_global = global_syn_parse_count();
    let cache = WorkspaceSourceCache::load(root);
    let after_load_global = global_syn_parse_count();
    assert_eq!(
        after_load_global - before_load_global,
        expected_rs_file_count,
        "WorkspaceSourceCache::load must parse each .rs file exactly once via global counter"
    );
    assert!(cache.has_cargo_metadata(), "expected Cargo metadata load");
    assert_eq!(cache.files().len(), expected_rs_file_count);
    assert_eq!(cache.stats().metadata_calls, 1);
    assert_eq!(cache.stats().file_reads, expected_rs_file_count);
    assert_eq!(cache.stats().syn_parse_calls, expected_rs_file_count);

    // Record process-wide syn::parse_file baseline right AFTER cache load.
    let before = global_syn_parse_count();

    let filter = ProductionFilter::default();
    let scope = T1Scope::workspace_only();

    // 1. T0 canonical suppressions pass
    let suppressions = t0::extract_suppressions(&cache, &filter);
    assert!(
        suppressions
            .iter()
            .any(|s| s.lint == "clippy::unwrap_used" && s.is_hazard),
        "expected production hazard suppression, got: {suppressions:?}"
    );
    assert_eq!(
        suppressions
            .iter()
            .filter(|s| s.lint == "clippy::unwrap_used")
            .count(),
        1,
        "#[cfg(test)] suppression must be excluded"
    );

    // 2. T1 diagnostic shape pass (file_loc_warn, fn_loc_warn, deep_nesting)
    let thresholds = DiagnosticShapeThresholds {
        file_loc: 10,
        fn_loc: 5,
        nesting: 4,
    };
    let shape_items =
        t1_diagnostic_shape::collect_diagnostic_shape_items(&cache, &filter, &thresholds, &scope);
    assert!(
        shape_items.iter().any(|item| item.lint == "deep_nesting"),
        "expected deep_nesting item from T1 diagnostic shape"
    );
    assert!(
        shape_items.iter().any(|item| item.lint == "file_loc_warn"),
        "expected file_loc_warn item from T1 diagnostic shape"
    );

    // 3. T1 telemetry pass (SLOC, FnShape, DensityObs)
    let telemetry = t1_telemetry::collect_telemetry(&cache, &filter, &scope);
    assert!(telemetry.sloc_index.total() > 0);
    assert_eq!(
        telemetry.sloc_index.len(),
        3,
        "only 3 production files have SLOC"
    );
    assert!(!telemetry.fn_shapes.is_empty());
    assert_eq!(telemetry.densities.len(), 1);
    assert_eq!(telemetry.densities[0].unsafe_block_count, 1);
    assert_eq!(telemetry.densities[0].allow_count, 2);

    // 4. All Assurance AST families via cache
    let assurance_cfg = AssuranceConfig::default();
    let assurance = AssuranceMetrics::compute_for_cache_with_config_and_hir(
        &cache,
        None,
        &assurance_cfg,
        None,
        &[],
    );
    assert!(assurance.loop_boundedness.total_loops >= 2);
    assert!(
        assurance
            .allocation_intensity
            .as_ref()
            .unwrap()
            .total_allocs
            >= 2
    );
    assert!(
        assurance
            .contract_density
            .as_ref()
            .unwrap()
            .total_assertions
            >= 1
    );
    assert!(assurance.error_swallowing.as_ref().unwrap().swallowed_count >= 1);
    assert!(assurance.global_state.as_ref().unwrap().total_findings >= 1);

    // 5. Triage source-backed passes (comments, invariants, ceremony) via cache
    let prod_paths: Vec<String> = cache
        .files()
        .iter()
        .map(|f| f.relative_path.clone())
        .collect();
    let comment_analyzer = CommentAnalyzer::default();
    let comment_index =
        collect_comments_for_cache_with_filter(&cache, &prod_paths, &filter, &comment_analyzer);
    let lib_comments = comment_index
        .for_path("src/lib.rs", 100, "authority")
        .expect("expected comment metrics for src/lib.rs");
    assert!(lib_comments.grade.contract_term_hits >= 3);

    let inv_counter = InvariantCounter::from_toml(
        r#"
schema_version = 1

[[terms]]
pattern = "apply_changeset_entry"
weight = 1.5
"#,
    )
    .expect("valid invariants toml");
    let inv_index =
        collect_invariants_for_cache_with_filter(&cache, &prod_paths, &inv_counter, &filter);
    let engine_inv = inv_index
        .for_path("src/engine.rs")
        .expect("expected invariant entry for src/engine.rs");
    assert!(
        engine_inv.total > 0.0,
        "expected invariant hit in src/engine.rs (excluding #[cfg(test)])"
    );

    let ceremony_counter = CeremonyCounter::from_toml(
        r#"
schema_version = 1

[[ceremony_patterns]]
lane = "compression_opportunity"
family = "map_err"
patterns = [".map_err("]
"#,
    )
    .expect("valid ceremony toml");
    let ceremony_index =
        collect_ceremony_for_cache_with_filter(&cache, &prod_paths, &ceremony_counter, &filter);
    let engine_ceremony = ceremony_index
        .for_path("src/engine.rs")
        .expect("expected ceremony entry for src/engine.rs");
    assert!(
        engine_ceremony.compression_total >= 1.0,
        "expected .map_err( ceremony hit in src/engine.rs"
    );

    // 6. Full Semantic advisory pass via cache WITH a configured [taxonomy]
    let taxonomy = TaxonomyConfig {
        roles: vec![
            TaxonomyRole {
                name: "authority".into(),
                terms: ["changeset", "commit", "storage", "engine", "compute"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            },
            TaxonomyRole {
                name: "ui".into(),
                terms: ["widget", "panel", "button", "render", "title"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            },
        ],
        path_expectations: vec![
            PathExpectation::new("src/engine.rs", vec!["authority".into()]).unwrap(),
            PathExpectation::new("src/worker.rs", vec!["ui".into()]).unwrap(),
        ],
        ..TaxonomyConfig::default()
    };
    let semantic_cfg = SemanticConfig::empty().with_taxonomy(taxonomy);
    let semantic = compute_semantic_with_cache(
        &TriageMetrics::default(),
        &cache,
        None,
        &semantic_cfg,
        &SemanticPassOptions::default(),
    );
    assert_eq!(semantic.metrics.unit_counts.files, 3);
    assert!(semantic.metrics.unit_counts.functions >= 5);
    assert!(
        !semantic.metrics.taxonomy.is_empty(),
        "taxonomy must actually execute when configured"
    );
    assert_eq!(semantic.metrics.taxonomy.per_file.len(), 3);

    // Falsifiable process-wide invariant: ZERO extra syn::parse_file calls
    // anywhere in the entire process (including parse_source_snippet!) across
    // ALL six pass groups after WorkspaceSourceCache::load!
    assert_eq!(
        global_syn_parse_count(),
        before,
        "expected ZERO extra process-wide syn::parse_file calls after cache load"
    );

    // Per-cache stats invariant as well.
    let final_stats = cache.stats();
    assert_eq!(
        final_stats.metadata_calls, 1,
        "expected exactly 1 cargo metadata call across all passes"
    );
    assert_eq!(
        final_stats.file_reads, expected_rs_file_count,
        "expected exactly 1 file read per .rs file across all passes"
    );
    assert_eq!(
        final_stats.syn_parse_calls, expected_rs_file_count,
        "expected exactly 1 syn::parse_file per .rs file across all passes"
    );
}
