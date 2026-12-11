//! NASA/JPL Power of 10 assurance metrics envelope.
//!
//! Provides static AST assurance metrics for mission-critical software safety:
//! - Loop Boundedness & Runaway Iteration Risk (LBRIR) [P10 Rule 2]
//! - Error Swallowing & Silent Failure Escape Index (ESPEI) [P10 Rule 7]
//! - Invariant & Defensive Contract Density (IDCD) [P10 Rule 5]
//! - Allocation Intensity on Hot Paths (AIHER) [P10 Rule 3]
//! - Call Graph Recursion & Cycle Detection (CGRCR) [P10 Rule 1]
//! - Macro Opacity & Expansion Multiplier (MOEM) [P10 Rule 8]
//! - Guard Hazards & Lock Lifetimes, ingested from clippy [P10 Rule 6]
//! - Global Mutable State Footprint (GMSF) [P10 Rule 6]

pub mod allocation_intensity;
pub mod api_hygiene;
pub mod call_graph_recursion;
pub mod contract_density;
pub mod error_swallowing;
pub mod global_state;
pub mod guard_hazards;
pub mod loop_boundedness;
pub mod macro_opacity;
pub mod macro_resolution;
mod pat_idents;

/// Runtime assurance configuration derived from `.heur/policy.toml`
/// (`PolicyConfig::to_assurance_config()`) (`[[HE1109]]` Part II §3).
///
/// The 11 retired heuristic knobs are pinned to built-in defaults in `0.1.0`;
/// there is no `.heur/assurance.toml` loader.
#[derive(Debug, Clone, PartialEq)]
pub struct AssuranceConfig {
    pub assertion_macros: Vec<String>,
    pub typed_invariant_patterns: Vec<String>,
    pub zero_cost_clones: Vec<String>,
    pub ignored_wildcard_calls: Vec<String>,
    pub justification_comment_markers: Vec<String>,
    pub clippy_json: Option<String>,
    pub clippy_coverage: Option<crate::clippy::ClippyCoverage>,
    pub custom_lock_types: Vec<String>,
    pub custom_cell_types: Vec<String>,
    pub custom_atomic_types: Vec<String>,
    pub exiting_macros: Vec<String>,
    pub token_quoting_macros: Vec<String>,
    pub transparent_data_macros: Vec<String>,
    pub dev_only_features: Vec<String>,
}

pub fn default_token_quoting_macros() -> Vec<String> {
    [
        "stringify",
        "include_str",
        "include_bytes",
        "env",
        "option_env",
        "quote",
        "quote_spanned",
        "parse_quote",
        "parse_quote_spanned",
        "format_ident",
        "quote::quote",
        "quote::quote_spanned",
        "quote::format_ident",
        "syn::parse_quote",
        "syn::parse_quote_spanned",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

pub fn default_transparent_data_macros() -> Vec<String> {
    [
        "json",
        "serde_json::json",
        "toml",
        "toml::toml",
        "bson",
        "doc",
        "bson::bson",
        "bson::doc",
        "params",
        "named_params",
        "rusqlite::params",
        "rusqlite::named_params",
        "hashmap",
        "btreemap",
        "hashset",
        "btreeset",
        "maplit::hashmap",
        "maplit::btreemap",
        "maplit::hashset",
        "maplit::btreeset",
        "indexmap",
        "indexset",
        "indexmap::indexmap",
        "indexmap::indexset",
        "smallvec",
        "smallvec::smallvec",
        "tiny_vec",
        "array_vec",
        "tinyvec::tiny_vec",
        "tinyvec::array_vec",
        "bytes",
        "bytes::bytes",
        "indoc",
        "formatdoc",
        "indoc::indoc",
        "indoc::formatdoc",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect()
}

pub fn default_exiting_macros() -> Vec<String> {
    vec![
        "bail".to_string(),
        "ensure".to_string(),
        "try".to_string(),
        "anyhow::bail".to_string(),
        "anyhow::ensure".to_string(),
        "eyre::bail".to_string(),
        "eyre::ensure".to_string(),
    ]
}

impl Default for AssuranceConfig {
    fn default() -> Self {
        Self {
            assertion_macros: Vec::new(),
            typed_invariant_patterns: Vec::new(),
            zero_cost_clones: Vec::new(),
            ignored_wildcard_calls: Vec::new(),
            justification_comment_markers: Vec::new(),
            clippy_json: None,
            clippy_coverage: None,
            custom_lock_types: Vec::new(),
            custom_cell_types: Vec::new(),
            custom_atomic_types: Vec::new(),
            exiting_macros: default_exiting_macros(),
            token_quoting_macros: default_token_quoting_macros(),
            transparent_data_macros: default_transparent_data_macros(),
            dev_only_features: Vec::new(),
        }
    }
}

impl AssuranceConfig {
    /// Build a [`crate::cfg::ProductionFilter`] honoring `dev_only_features`.
    pub fn production_filter(&self) -> crate::cfg::ProductionFilter {
        crate::cfg::ProductionFilter::new(self.dev_only_features.iter().cloned())
    }
}

pub use global_state::{
    analyze_paths as analyze_global_state_for_paths,
    analyze_paths_with_config as analyze_global_state_for_paths_with_config,
    analyze_source as analyze_global_state_source,
    analyze_source_with_config as analyze_global_state_source_with_config, CrateStateMetrics,
    FanIn, GlobalStateFinding, GlobalStateKind, GlobalStateMetrics, GlobalStateScope,
    GlobalStateVisibility, UnresolvedReference,
};

pub use allocation_intensity::{
    analyze_paths as analyze_allocation_intensity_for_paths,
    analyze_paths_with_config as analyze_allocation_intensity_for_paths_with_config,
    analyze_source as analyze_allocation_intensity_source,
    analyze_source_with_config as analyze_allocation_intensity_source_with_config, AllocKind,
    AllocSiteFinding, AllocationIntensityMetrics, FileAllocMetrics, FnAllocMetrics,
};
pub use call_graph_recursion::{
    from_hir_graph as analyze_recursion_from_hir_graph, FileRecursionMetrics, FnRecursionMetrics,
    HirCallEdge, HirFnNode, MutualCycleFinding, RecursionKind, RecursionMetrics,
};
pub use contract_density::{
    analyze_paths as analyze_contract_density_for_paths,
    analyze_paths_with_config as analyze_contract_density_for_paths_with_config,
    analyze_source as analyze_contract_density_source,
    analyze_source_with_config as analyze_contract_density_source_with_config,
    compute_file_contract_density, compute_file_contract_density_with_config,
    ContractDensityMetrics, ContractSiteFinding, ContractSiteKind, FileContractMetrics,
    FnContractMetrics,
};
pub use error_swallowing::{
    analyze_paths as analyze_error_swallowing_for_paths,
    analyze_paths_with_config as analyze_error_swallowing_for_paths_with_config,
    analyze_source as analyze_error_swallowing_source,
    analyze_source_with_config as analyze_error_swallowing_source_with_config, ErrorHandlingKind,
    ErrorSiteFinding, ErrorSwallowingMetrics, FileErrorSwallowingMetrics, FnErrorMetrics,
    HirWildcardDiscard,
};
pub use guard_hazards::{
    analyze_paths_with_config as analyze_guard_hazards_for_paths_with_config,
    missing_guard_hazard_lints, parse_clippy_diagnostics, scan_suppressions_in_source,
    GuardHazardFinding, GuardHazardSeverity, GuardHazardSuppression, GuardHazardsMetrics,
    PerLintCounts, SuppressionScope, GUARD_HAZARD_LINTS, LINT_AWAIT_HOLDING_LOCK,
    LINT_AWAIT_HOLDING_REFCELL_REF, LINT_SIGNIFICANT_DROP_IN_SCRUTINEE,
    LINT_SIGNIFICANT_DROP_TIGHTENING,
};
pub use loop_boundedness::{
    analyze_paths as analyze_loop_boundedness_for_paths,
    analyze_paths_with_config as analyze_loop_boundedness_for_paths_with_config,
    analyze_source as analyze_loop_boundedness_source,
    analyze_source_with_config as analyze_loop_boundedness_source_with_config, FileLoopMetrics,
    LoopBoundednessMetrics, LoopClassification, LoopFinding, LoopKind,
};
pub use macro_opacity::{
    analyze_paths as analyze_macro_opacity_for_paths,
    analyze_paths_with_config as analyze_macro_opacity_for_paths_with_config,
    analyze_source as analyze_macro_opacity_source,
    analyze_source_with_config as analyze_macro_opacity_source_with_config, FileMacroMetrics,
    FnMacroMetrics, MacroCategory, MacroFinding, MacroOpacityMetrics,
};

use serde::{Deserialize, Serialize};
use std::path::Path;

/// The aggregate assurance metrics envelope attached to `Metrics`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AssuranceMetrics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_hygiene: Option<api_hygiene::ApiHygieneMetrics>,
    #[serde(default, skip_serializing_if = "LoopBoundednessMetrics::is_empty")]
    pub loop_boundedness: LoopBoundednessMetrics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_swallowing: Option<ErrorSwallowingMetrics>,
    /// Standalone `T2` compiler-proven `let _ = <Result>` wildcard discards
    /// emitted by `heur-hir` (`ErrorSwallowingTypeCollect`). Never blended into
    /// syntactic `error_swallowing` or approximated by AST guessing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_swallowing_wildcard_discards: Vec<HirWildcardDiscard>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_density: Option<ContractDensityMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocation_intensity: Option<AllocationIntensityMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recursion: Option<RecursionMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macro_opacity: Option<MacroOpacityMetrics>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_hazards: Option<GuardHazardsMetrics>,
    pub global_state: Option<GlobalStateMetrics>,
}

impl AssuranceMetrics {
    pub fn is_empty(&self) -> bool {
        self.api_hygiene.is_none()
            && self.loop_boundedness.is_empty()
            && self
                .error_swallowing
                .as_ref()
                .map_or(true, |e| e.is_empty())
            && self.error_swallowing_wildcard_discards.is_empty()
            && self
                .contract_density
                .as_ref()
                .map_or(true, |c| c.is_empty())
            && self
                .allocation_intensity
                .as_ref()
                .map_or(true, |a| a.is_empty())
            && self.recursion.as_ref().map_or(true, |r| r.is_empty())
            && self.macro_opacity.as_ref().map_or(true, |m| m.is_empty())
            && self.guard_hazards.is_none()
            && self.global_state.as_ref().map_or(true, |g| g.is_empty())
    }

    /// Compute assurance metrics for the provided set of scanned file paths using default configuration.
    pub fn compute_for_paths(paths: &[String], source_root: &Path) -> Self {
        let config = AssuranceConfig::default();
        Self::compute_for_paths_with_config(paths, source_root, &config)
    }

    /// Compute assurance metrics for the provided set of scanned file paths with explicit configuration.
    pub fn compute_for_paths_with_config(
        paths: &[String],
        source_root: &Path,
        config: &AssuranceConfig,
    ) -> Self {
        Self::compute_for_paths_with_config_and_hir(paths, source_root, config, None, &[])
    }

    /// Compute assurance metrics using explicit configuration plus optional
    /// HIR-resolved call-graph recursion and `typeck_results` wildcard-discard
    /// observations.
    pub fn compute_for_paths_with_config_and_hir(
        paths: &[String],
        source_root: &Path,
        config: &AssuranceConfig,
        hir_recursion: Option<RecursionMetrics>,
        hir_wildcard_discards: &[HirWildcardDiscard],
    ) -> Self {
        let api_hygiene = api_hygiene::analyze_paths_with_config(source_root, config);
        let loop_boundedness =
            loop_boundedness::analyze_paths_with_config(paths, source_root, config);
        let error_swallowing = Some(error_swallowing::analyze_paths_with_config(
            paths,
            source_root,
            config,
        ));
        let error_swallowing_wildcard_discards: Vec<HirWildcardDiscard> = hir_wildcard_discards
            .iter()
            .filter(|obs| obs.is_result)
            .cloned()
            .collect();
        let contract_density = Some(contract_density::analyze_paths_with_config(
            paths,
            source_root,
            config,
        ));
        let allocation_intensity = Some(allocation_intensity::analyze_paths_with_config(
            paths,
            source_root,
            config,
        ));
        let recursion = hir_recursion;
        let macro_opacity = Some(macro_opacity::analyze_paths_with_config(
            paths,
            source_root,
            config,
        ));
        let guard_hazards = guard_hazards::analyze_paths_with_config(paths, source_root, config);
        let guard_missing = guard_hazards
            .as_ref()
            .map(|m| m.missing_lints.as_slice())
            .unwrap_or(&[]);
        let api_missing = api_hygiene
            .as_ref()
            .map(|m| m.missing_lints.as_slice())
            .unwrap_or(&[]);
        if let Some(warning) = crate::clippy::warning(guard_missing, api_missing) {
            eprintln!("heur: warning: {warning}");
        }

        let global_state = Some(global_state::analyze_paths_with_config(
            paths,
            source_root,
            config,
        ));
        Self {
            api_hygiene,
            loop_boundedness,
            error_swallowing,
            error_swallowing_wildcard_discards,
            contract_density,
            allocation_intensity,
            recursion,
            macro_opacity,
            guard_hazards,
            global_state,
        }
    }

    /// Compute all assurance metrics directly from a [`crate::source::WorkspaceSourceCache`]
    /// with zero redundant disk reads or `syn::parse_file` calls.
    pub fn compute_for_cache_with_config_and_hir(
        cache: &crate::source::WorkspaceSourceCache,
        paths: Option<&[String]>,
        config: &AssuranceConfig,
        hir_recursion: Option<RecursionMetrics>,
        hir_wildcard_discards: &[HirWildcardDiscard],
    ) -> Self {
        let filter = config.production_filter();
        let test_context = crate::cfg::TestContextIndex::from_cache(cache, &filter);
        let api_hygiene = api_hygiene::analyze_cache_with_config(cache, config, &test_context);
        let loop_boundedness =
            loop_boundedness::analyze_cache_with_config(cache, paths, config, &test_context);
        let error_swallowing = Some(error_swallowing::analyze_cache_with_config(
            cache,
            paths,
            config,
            &test_context,
        ));
        let error_swallowing_wildcard_discards: Vec<HirWildcardDiscard> = hir_wildcard_discards
            .iter()
            .filter(|obs| obs.is_result)
            .cloned()
            .collect();
        let contract_density = Some(contract_density::analyze_cache_with_config(
            cache,
            paths,
            config,
            &test_context,
        ));
        let allocation_intensity = Some(allocation_intensity::analyze_cache_with_config(
            cache,
            paths,
            config,
            &test_context,
        ));
        let recursion = hir_recursion;
        let macro_opacity = Some(macro_opacity::analyze_cache_with_config(
            cache,
            paths,
            config,
            &test_context,
        ));
        let guard_hazards =
            guard_hazards::analyze_cache_with_config(cache, paths, config, &test_context);
        let guard_missing = guard_hazards
            .as_ref()
            .map(|m| m.missing_lints.as_slice())
            .unwrap_or(&[]);
        let api_missing = api_hygiene
            .as_ref()
            .map(|m| m.missing_lints.as_slice())
            .unwrap_or(&[]);
        if let Some(warning) = crate::clippy::warning(guard_missing, api_missing) {
            eprintln!("heur: warning: {warning}");
        }
        let global_state = Some(global_state::analyze_cache_with_config(
            cache,
            paths,
            config,
            &test_context,
        ));
        Self {
            api_hygiene,
            loop_boundedness,
            error_swallowing,
            error_swallowing_wildcard_discards,
            contract_density,
            allocation_intensity,
            recursion,
            macro_opacity,
            guard_hazards,
            global_state,
        }
    }
}

#[cfg(test)]
mod test_context_tests {
    use super::*;

    #[test]
    fn source_families_share_conservative_compound_cfg_semantics() {
        for (predicate, expected) in [("test", 0), ("all(test, unix)", 0), ("any(test, unix)", 1)] {
            let src = format!(
                "#[cfg({predicate})] mod arbitrary {{ fn helper() {{ println!(\"probe\"); }} }}"
            );
            assert_eq!(
                analyze_allocation_intensity_source("probe.rs", &src)
                    .unwrap()
                    .total_functions,
                expected,
                "allocation_intensity: {predicate}"
            );
            assert_eq!(
                analyze_contract_density_source("probe.rs", &src)
                    .unwrap()
                    .total_functions,
                expected,
                "contract_density: {predicate}"
            );
            assert_eq!(
                analyze_error_swallowing_source("probe.rs", &src)
                    .unwrap()
                    .total_functions,
                expected,
                "error_swallowing: {predicate}"
            );
            assert_eq!(
                analyze_macro_opacity_source("probe.rs", &src)
                    .unwrap()
                    .total_functions,
                expected,
                "macro_opacity: {predicate}"
            );
        }
    }

    #[test]
    fn clippy_families_exclude_declared_test_files_and_retain_production_controls() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("src/helper.rs"), "fn helper() {}\n").unwrap();
        let json = ["clippy::missing_safety_doc", "clippy::await_holding_lock"]
            .map(|lint| {
                serde_json::json!({
                "reason": "compiler-message",
                "message": {
                    "code": {"code": lint},
                    "spans": [{"file_name": "src/helper.rs", "line_start": 1, "is_primary": true}]
                }
            }).to_string()
            })
            .join("\n");
        std::fs::write(root.join("clippy.json"), json).unwrap();
        let config = AssuranceConfig {
            clippy_json: Some("clippy.json".into()),
            ..Default::default()
        };
        for (attribute, expected) in [
            ("#[cfg(test)]", 0),
            ("#[cfg(all(test, unix))]", 0),
            ("#[cfg(any(test, unix))]", 1),
            ("", 1),
        ] {
            std::fs::write(
                root.join("src/lib.rs"),
                format!("{attribute} mod helper;\n"),
            )
            .unwrap();
            // The parent is deliberately absent from the observed path set.
            let paths = vec!["src/helper.rs".into()];
            let api = api_hygiene::analyze_paths_with_config(root, &config).unwrap();
            let guard = guard_hazards::analyze_paths_with_config(&paths, root, &config).unwrap();
            assert_eq!(api.findings.len(), expected, "api_hygiene: {attribute}");
            assert_eq!(guard.findings.len(), expected, "guard_hazards: {attribute}");
        }
    }

    #[test]
    fn single_engine_split_keeps_t2_recursion_unavailable_and_separates_wildcard_discards() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "fn work() -> Result<(), ()> { Ok(()) }\nfn rec(n: u32) -> u32 { if n == 0 { 0 } else { rec(n - 1) } }\nfn caller() { let _ = work(); }\n",
        )
        .unwrap();
        let paths = vec!["src/lib.rs".to_string()];
        let config = AssuranceConfig::default();

        // Without T2 HIR data: recursion is unavailable (None), never AST-approximated,
        // and T1 error_swallowing does not syntactically guess on `let _ = work();`.
        let t1_only = AssuranceMetrics::compute_for_paths_with_config(&paths, root, &config);
        assert!(t1_only.recursion.is_none());
        assert!(t1_only.error_swallowing_wildcard_discards.is_empty());
        assert_eq!(
            t1_only.error_swallowing.as_ref().unwrap().swallowed_count,
            0
        );

        // With T2 HIR wildcard discards: only `is_result == true` entries surface on the
        // separate T2 field while T1 `error_swallowing` stays pure-syn.
        let discards = vec![
            HirWildcardDiscard {
                path: "src/lib.rs".into(),
                line: 3,
                col: 14,
                is_result: true,
            },
            HirWildcardDiscard {
                path: "src/lib.rs".into(),
                line: 4,
                col: 14,
                is_result: false,
            },
        ];
        let with_t2 = AssuranceMetrics::compute_for_paths_with_config_and_hir(
            &paths, root, &config, None, &discards,
        );
        assert!(with_t2.recursion.is_none());
        assert_eq!(with_t2.error_swallowing_wildcard_discards.len(), 1);
        assert_eq!(with_t2.error_swallowing_wildcard_discards[0].line, 3);
        assert_eq!(
            with_t2.error_swallowing.as_ref().unwrap().swallowed_count,
            0
        );
    }
}
