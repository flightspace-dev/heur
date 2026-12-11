//! HE1021 — Structural taxonomy and zones engine.
//!
//! Evaluates architectural boundaries using AST / syn-based symbol and import
//! graph tracking alongside the lexical matching engine. Tracks `use` statements
//! and qualified path calls while avoiding false positives from polysemous names
//! (e.g. `row`, `column`, `cursor`, `index`, `table` in variables, fields, or methods).

mod evaluate;
mod extract;
mod matching;

pub use evaluate::{
    evaluate_file, evaluate_file_with_tracked, evaluate_file_with_tracked_and_filter,
    evaluate_file_with_tracked_ast_and_filter, evaluate_structural_analysis,
    evaluate_structural_analysis_with_cache, evaluate_structural_analysis_with_filter,
    EvaluatedStructuralFile,
};
pub use extract::{
    extract_source_references, extract_source_references_with_filter, AstReferenceExtractor,
    SourceReference,
};
pub use matching::{matches_disallowed_import, matches_source_reference};

use crate::report::finding::FindingScope;
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Schema version for structural metrics.
pub const STRUCTURAL_SCHEMA_VERSION: u32 = 1;

/// A single structural boundary violation detected in source code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StructuralZoneViolation {
    #[serde(default)]
    pub scope: FindingScope,
    /// Relative path of the file containing the violation.
    pub path: String,
    /// 1-based source line number.
    pub line: usize,
    /// Target zone or rule family name (e.g. "storage", "protocol", "ui").
    pub zone: String,
    /// The rule or pattern name that was violated.
    pub rule: String,
    /// The disallowed import pattern that matched (e.g. "rusqlite::*").
    pub disallowed_import: String,
    /// The source-code reference that triggered the violation (e.g. "use rusqlite::Connection;").
    pub matched_reference: String,
    /// Whether this was an import or a fully qualified path expression.
    pub kind: StructuralViolationKind,
}

/// The kind of reference that caused a structural violation.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StructuralViolationKind {
    UseImport,
    QualifiedPath,
}

/// Structural taxonomy summary metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StructuralTaxonomyMetrics {
    #[serde(default)]
    pub schema_version: u32,
    pub total_violations: usize,
    pub files_with_violations: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<StructuralZoneViolation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_file: Vec<StructuralFileEntry>,
    /// Present when the engine ran, including scans with no files or violations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<StructuralCoverage>,
}

impl StructuralTaxonomyMetrics {
    pub fn is_empty(&self) -> bool {
        self.total_violations == 0
            && self.files_with_violations == 0
            && self.per_file.is_empty()
            && self.coverage.is_none()
    }
}

/// Origin of the effective rules, rather than merely whether a config file exists.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StructuralRuleSource {
    #[default]
    Config,
    Defaults,
}

/// Coverage of the same corpus and test scope used for structural violations.
/// Counts are over distinct, lexically normalized source paths. In the default
/// CLI scope these are production files; opting into tests expands both scopes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StructuralCoverage {
    pub rule_source: StructuralRuleSource,
    pub files_scanned: usize,
    /// Sorted files that matched none of the effective rules' `paths`.
    /// Exempt files still match a rule and therefore are not unpoliced.
    pub unpoliced: Vec<String>,
    /// One entry per effective rule, in configuration order (names may repeat).
    pub per_rule: Vec<StructuralRuleCoverage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StructuralRuleCoverage {
    pub rule: String,
    pub files_matched: usize,
    /// Matched files with at least one extracted reference matching a disallowed
    /// import via `matches_source_reference`, before path/import exemptions.
    /// Includes use imports and qualified paths, just like violation matching.
    pub files_with_disallowed_imports: usize,
}

/// Per-file structural observation entry.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct StructuralFileEntry {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_zones: Vec<String>,
    pub violation_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<StructuralZoneViolation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imported_crates: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub adapter_exempt: bool,
}

/// Configuration rule for structural zones.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuralZoneRule {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, alias = "disallowed_imports", alias = "forbidden_imports")]
    pub imports: Vec<String>,
    #[serde(
        default,
        alias = "disallowed_paths",
        alias = "forbidden_in",
        alias = "paths"
    )]
    pub paths: Vec<String>,
    #[serde(
        default,
        alias = "exempt_paths",
        alias = "adapter_globs",
        alias = "adapters"
    )]
    pub exempt_paths: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "except_imports",
        alias = "allowed_imports",
        alias = "exempt_imports",
        alias = "allow_imports"
    )]
    pub allowed_imports: Vec<String>,
}

/// Flexible deserialization for `[structural_zones]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum StructuralZonesConfigToml {
    List(Vec<StructuralZoneRule>),
    Map(BTreeMap<String, Vec<String>>),
}

/// Compiled structural configuration ready for fast evaluation.
#[derive(Debug, Clone, Default)]
pub struct StructuralConfig {
    pub rules: Vec<CompiledStructuralRule>,
    pub rule_source: StructuralRuleSource,
}

#[derive(Debug, Clone)]
pub struct CompiledStructuralRule {
    pub name: String,
    pub path_glob_set: GlobSet,
    pub raw_path_globs: Vec<String>,
    pub disallowed_imports: Vec<String>,
    pub allowed_imports: Vec<String>,
    pub exempt_path_glob_set: Option<GlobSet>,
    pub raw_exempt_paths: Vec<String>,
}

impl StructuralConfig {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn tracked_type_identifiers(&self) -> BTreeSet<String> {
        let mut idents = BTreeSet::new();
        for rule in &self.rules {
            for imp in &rule.disallowed_imports {
                let trimmed = imp.trim().trim_start_matches("::");
                if let Some(last) = trimmed.split("::").last() {
                    if !last.is_empty()
                        && last != "*"
                        && last.chars().next().is_some_and(|c| c.is_uppercase())
                    {
                        idents.insert(last.to_string());
                    }
                }
            }
        }
        idents
    }

    /// Build compiled config from optional TOML structural zones.
    pub fn from_toml(zones: Option<StructuralZonesConfigToml>) -> Result<Self, String> {
        let mut raw_rules = Vec::new();
        if let Some(cfg) = zones {
            match cfg {
                StructuralZonesConfigToml::List(list) => raw_rules.extend(list),
                StructuralZonesConfigToml::Map(map) => {
                    raw_rules.extend(map.into_iter().map(|(path_glob, imports)| {
                        StructuralZoneRule {
                            name: None,
                            imports,
                            paths: vec![path_glob],
                            exempt_paths: Vec::new(),
                            allowed_imports: Vec::new(),
                        }
                    }));
                }
            }
        }

        let mut compiled = Vec::new();
        for (idx, rule) in raw_rules.into_iter().enumerate() {
            if rule.imports.is_empty() || rule.paths.is_empty() {
                continue;
            }
            let name = rule
                .name
                .unwrap_or_else(|| format!("structural_zone_{}", idx + 1));
            let path_glob_set = build_structural_glob_set(&rule.paths, &name, "glob")?;
            let (exempt_path_glob_set, raw_exempt_paths) = if rule.exempt_paths.is_empty() {
                (None, Vec::new())
            } else {
                let ex_set = build_structural_glob_set(&rule.exempt_paths, &name, "exempt glob")?;
                (Some(ex_set), rule.exempt_paths)
            };
            compiled.push(CompiledStructuralRule {
                name,
                path_glob_set,
                raw_path_globs: rule.paths,
                disallowed_imports: rule.imports,
                allowed_imports: rule.allowed_imports,
                exempt_path_glob_set,
                raw_exempt_paths,
            });
        }

        Ok(Self {
            rules: compiled,
            rule_source: StructuralRuleSource::Config,
        })
    }

    /// Built-in automated structural fallback rules inferred from module hierarchies
    /// when no explicit structural zones are configured.
    pub fn automated_defaults() -> Self {
        let specs: [(&str, &[&str], &[&str]); 4] = [
            (
                "model_authority_isolation",
                &["**/model/**", "**/domain/**", "**/entities/**"],
                &[
                    "std::fs::*",
                    "rusqlite::*",
                    "sqlx::*",
                    "diesel::*",
                    "sea_orm::*",
                    "ratatui::*",
                    "crossterm::*",
                ],
            ),
            (
                "ui_presentation_isolation",
                &["**/tui/**", "**/ui/**", "**/presentation/**", "**/views/**"],
                &["rusqlite::*", "sqlx::*", "diesel::*", "sea_orm::*"],
            ),
            (
                "cli_isolation",
                &["**/src/cli/**", "**/cli/**"],
                &["rusqlite::*", "sqlx::*", "diesel::*", "sea_orm::*"],
            ),
            (
                "contracts_isolation",
                &["**/contracts/**", "**/schema/**"],
                &["rusqlite::*", "sqlx::*", "diesel::*", "ratatui::*"],
            ),
        ];
        let rules = specs
            .into_iter()
            .filter_map(|(name, globs, imports)| build_default_rule(name, globs, imports))
            .collect();
        Self {
            rules,
            rule_source: StructuralRuleSource::Defaults,
        }
    }
}

fn add_glob_with_variants(builder: &mut GlobSetBuilder, pat: &str) -> Result<(), String> {
    let glob = Glob::new(pat).map_err(|e| format!("invalid glob pattern {pat:?}: {e}"))?;
    builder.add(glob);
    if !pat.starts_with("**/") && !pat.starts_with('/') {
        if let Ok(g) = Glob::new(&format!("**/{pat}")) {
            builder.add(g);
        }
    } else if let Some(stripped) = pat.strip_prefix("**/") {
        if let Ok(g) = Glob::new(stripped) {
            builder.add(g);
        }
    }
    Ok(())
}

fn build_structural_glob_set(
    patterns: &[String],
    rule_name: &str,
    label: &str,
) -> Result<GlobSet, String> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        add_glob_with_variants(&mut builder, pat)
            .map_err(|e| e.replace("invalid glob", &format!("invalid {label}")))?;
    }
    builder
        .build()
        .map_err(|e| format!("failed to build {label}set for {rule_name}: {e}"))
}

fn build_default_rule(
    name: &str,
    globs: &[&str],
    imports: &[&str],
) -> Option<CompiledStructuralRule> {
    let mut builder = GlobSetBuilder::new();
    for &g in globs {
        add_glob_with_variants(&mut builder, g).ok()?;
    }
    let path_glob_set = builder.build().ok()?;
    Some(CompiledStructuralRule {
        name: name.to_string(),
        path_glob_set,
        raw_path_globs: globs.iter().map(|s| (*s).to_string()).collect(),
        disallowed_imports: imports.iter().map(|s| (*s).to_string()).collect(),
        allowed_imports: Vec::new(),
        exempt_path_glob_set: None,
        raw_exempt_paths: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coverage_config() -> super::super::boundary::SemanticConfig {
        super::super::boundary::SemanticConfig::from_test_toml(
            r#"schema_version = 1
[[structural_zones]]
name = "filesystem"
paths = ["src/model/**"]
imports = ["std::fs::*"]
allowed_imports = ["std::fs::read"]
exempt_paths = ["src/model/bridge.rs"]
[[structural_zones]]
name = "unused_network"
paths = ["src/model/**", "src/plain/**"]
imports = ["::std::net::*"]
"#,
        )
        .unwrap()
    }

    fn analyze_coverage(
        sources: &[(&str, &str)],
        config: &super::super::boundary::SemanticConfig,
        include_tests: bool,
    ) -> StructuralTaxonomyMetrics {
        let sources = sources
            .iter()
            .map(|(path, src)| (path.to_string(), src.to_string()))
            .collect::<Vec<_>>();
        evaluate_structural_analysis(
            &sources,
            config.structural(),
            config.taxonomy(),
            include_tests,
        )
    }

    #[test]
    fn coverage_counts_paths_and_import_surface_before_exemptions() {
        let metrics = analyze_coverage(
            &[
                ("src/z.rs", ""),
                ("src/model/bridge.rs", "use std::fs::File;"),
                ("src/model/allowed.rs", "use std::fs::read;"),
                (
                    "src/model/qualified.rs",
                    "fn f() { std::fs::metadata(\".\"); std::fs::read(\".\"); }",
                ),
                (
                    "src/plain/local.rs",
                    "mod std { pub mod net { pub struct Socket; } } use std::net::Socket;",
                ),
                ("src/a.rs", ""),
            ],
            &coverage_config(),
            false,
        );
        let coverage = metrics.coverage.unwrap();
        assert_eq!(coverage.rule_source, StructuralRuleSource::Config);
        assert_eq!(coverage.files_scanned, 6);
        assert_eq!(coverage.unpoliced, ["src/a.rs", "src/z.rs"]);
        assert_eq!(
            coverage.per_rule,
            [
                StructuralRuleCoverage {
                    rule: "filesystem".into(),
                    files_matched: 3,
                    files_with_disallowed_imports: 3,
                },
                StructuralRuleCoverage {
                    rule: "unused_network".into(),
                    files_matched: 4,
                    files_with_disallowed_imports: 0,
                },
            ]
        );
        assert_eq!(metrics.total_violations, 1);
        assert_eq!(metrics.violations[0].path, "src/model/qualified.rs");
    }

    #[test]
    fn coverage_and_violations_share_normalized_path_matching() {
        let src = "use std::fs::File;";
        let metrics = analyze_coverage(
            &[
                (r"workspace\src\model\unused\..\file.rs", src),
                ("workspace/src/./model/file.rs", src),
                (r"src\model\nested\..\bridge.rs", src),
                (r"src\other\..\unpoliced.rs", ""),
                ("src/./unpoliced.rs", ""),
            ],
            &coverage_config(),
            false,
        );
        let coverage = metrics.coverage.unwrap();
        assert_eq!(coverage.files_scanned, 3);
        assert_eq!(coverage.unpoliced, ["src/unpoliced.rs"]);
        assert_eq!(coverage.per_rule[0].files_matched, 2);
        assert_eq!(coverage.per_rule[0].files_with_disallowed_imports, 2);
        assert_eq!(metrics.violations.len(), 2);
        assert!(metrics
            .violations
            .iter()
            .all(|v| v.path == "workspace/src/model/file.rs"));
    }

    #[test]
    fn coverage_follows_test_file_and_reference_scope() {
        let sources = [
            (
                "src/lib.rs",
                "#[cfg(test)] #[path = \"model/support.rs\"] mod support;",
            ),
            ("src/model/support.rs", "use std::fs::File;"),
            (
                "src/model/mixed.rs",
                "#[cfg(test)] mod tests { use std::fs::File; }",
            ),
        ];
        let config = coverage_config();
        let production = analyze_coverage(&sources, &config, false).coverage.unwrap();
        assert_eq!(production.files_scanned, 2);
        assert_eq!(production.unpoliced, ["src/lib.rs"]);
        assert_eq!(production.per_rule[0].files_matched, 1);
        assert_eq!(production.per_rule[0].files_with_disallowed_imports, 0);
        let with_tests = analyze_coverage(&sources, &config, true).coverage.unwrap();
        assert_eq!(with_tests.files_scanned, 3);
        assert_eq!(with_tests.per_rule[0].files_matched, 2);
        assert_eq!(with_tests.per_rule[0].files_with_disallowed_imports, 2);
    }

    #[test]
    fn coverage_reports_effective_defaults_even_with_a_config_file() {
        for toml in [
            "schema_version = 1",
            "schema_version = 1\nstructural_zones = []",
        ] {
            let config = super::super::boundary::SemanticConfig::from_test_toml(toml).unwrap();
            let coverage = analyze_coverage(
                &[
                    ("src/model/file.rs", "use std::fs::File;"),
                    ("src/lib.rs", ""),
                ],
                &config,
                false,
            )
            .coverage
            .unwrap();
            assert_eq!(coverage.rule_source, StructuralRuleSource::Defaults);
            assert_eq!(coverage.files_scanned, 2);
            assert_eq!(coverage.unpoliced, ["src/lib.rs"]);
            assert_eq!(coverage.per_rule.len(), 4);
            assert_eq!(coverage.per_rule[0].files_matched, 1);
            assert_eq!(coverage.per_rule[0].files_with_disallowed_imports, 1);
            assert_eq!(coverage.per_rule[1].files_matched, 0);
        }
    }

    #[test]
    fn coverage_is_present_for_empty_scans_and_absent_for_legacy_metrics() {
        let metrics = analyze_coverage(&[], &coverage_config(), false);
        assert!(!metrics.is_empty());
        let json = serde_json::to_value(&metrics).unwrap();
        assert_eq!(json["coverage"]["files_scanned"], 0);
        assert_eq!(json["coverage"]["unpoliced"], serde_json::json!([]));
        assert_eq!(json["coverage"]["per_rule"][0]["files_matched"], 0);
        assert_eq!(
            json["coverage"]["per_rule"][0]["files_with_disallowed_imports"],
            0
        );
        assert_eq!(
            serde_json::from_value::<StructuralTaxonomyMetrics>(json).unwrap(),
            metrics
        );
        let legacy: StructuralTaxonomyMetrics = serde_json::from_str(
            r#"{"schema_version":1,"total_violations":0,"files_with_violations":0}"#,
        )
        .unwrap();
        assert!(legacy.coverage.is_none());
        assert!(legacy.is_empty());
        assert!(serde_json::to_value(legacy)
            .unwrap()
            .get("coverage")
            .is_none());
    }

    #[test]
    fn test_context_filters_items_and_statements_with_exact_reference_locations() {
        let src = r#"
#[cfg(all(unix, test))] #[test]
fn gated() { use std::os::unix::net::UnixListener; }
#[cfg(any(test, unix))]
fn production() { use std::os::unix::net::UnixListener; }
fn mixed() {
    #[cfg(all(unix, test))] if true { use std::os::unix::net::UnixListener; }
    use std::os::unix::net::UnixListener;
}
"#;
        let tracked = BTreeSet::new();
        let (prod, _) = extract_source_references(src, false, &tracked);
        assert_eq!(prod.iter().map(|r| r.line).collect::<Vec<_>>(), [5, 8]);
        assert!(prod.iter().all(|r| r.scope == FindingScope::Prod));
        let (all, _) = extract_source_references(src, true, &tracked);
        assert_eq!(
            all.iter().map(|r| (r.line, r.scope)).collect::<Vec<_>>(),
            [
                (3, FindingScope::Test),
                (5, FindingScope::Prod),
                (7, FindingScope::Test),
                (8, FindingScope::Prod),
            ]
        );
    }

    #[test]
    fn import_pattern_matching_rules() {
        assert!(matches_disallowed_import(
            "rusqlite::Connection",
            "rusqlite::*"
        ));
        assert!(matches_disallowed_import("rusqlite", "rusqlite::*"));
        assert!(matches_disallowed_import("rusqlite::params", "rusqlite::*"));
        assert!(matches_disallowed_import(
            "app_core::store::db::Database",
            "app_core::store::*"
        ));
        assert!(!matches_disallowed_import(
            "app_core::model::User",
            "app_core::store::*"
        ));
        assert!(!matches_disallowed_import("std::sync::Arc", "rusqlite::*"));
    }

    #[test]
    fn polysemous_names_do_not_trigger_violations() {
        let code = r#"
        pub struct StorageTable {
            pub row: usize,
            pub column: usize,
            pub cursor: u64,
            pub index: u32,
            pub table: String,
        }

        impl StorageTable {
            pub fn row(&self) -> usize {
                let cursor = self.cursor;
                let index = cursor as usize;
                let row = self.row + index;
                row
            }
        }
        "#;
        let tracked = BTreeSet::new();
        let (refs, _) = extract_source_references(code, false, &tracked);
        // None of the local names should be matched as disallowed imports
        for r in &refs {
            assert!(!matches_disallowed_import(&r.path, "rusqlite::*"));
            assert!(!matches_disallowed_import(&r.path, "app_core::store::*"));
        }
    }

    #[test]
    fn syn_ast_tracks_use_tree_and_qualified_paths() {
        let code = r#"
        use rusqlite::{params, Connection};
        use app_core::store::db::Database;

        pub fn query_stuff() {
            let _ = rusqlite::params![1, 2, 3];
            let conn = rusqlite::Connection::open_in_memory();
        }
        "#;
        let tracked = BTreeSet::new();
        let (refs, crates) = extract_source_references(code, false, &tracked);
        assert!(crates.contains("rusqlite"));
        assert!(crates.contains("app_core"));

        let paths: Vec<&str> = refs.iter().map(|r| r.path.as_str()).collect();
        assert!(paths.contains(&"rusqlite::params"));
        assert!(paths.contains(&"rusqlite::Connection"));
        assert!(paths.contains(&"app_core::store::db::Database"));
    }

    #[test]
    fn cfg_test_modules_excluded_when_requested() {
        let code = r#"
        pub fn prod_func() {}

        #[cfg(test)]
        mod tests {
            use rusqlite::Connection;
            #[test]
            fn test_db() {
                let _ = rusqlite::params![];
            }
        }
        "#;
        let tracked = BTreeSet::new();
        let (refs_no_tests, _) = extract_source_references(code, false, &tracked);
        assert!(!refs_no_tests.iter().any(|r| r.path.starts_with("rusqlite")));

        let (refs_with_tests, _) = extract_source_references(code, true, &tracked);
        assert!(refs_with_tests
            .iter()
            .any(|r| r.path.starts_with("rusqlite")));
    }

    #[test]
    fn structural_analysis_flags_real_import_and_ignores_polysemous_fields() {
        let sources = vec![
            (
                "src/model/user.rs".to_string(),
                "use rusqlite::Connection; pub struct User;".to_string(),
            ),
            (
                "src/model/order.rs".to_string(),
                "pub struct Order { pub row: usize, pub table: String }".to_string(),
            ),
        ];

        let mut structural_cfg = StructuralConfig::default();
        let mut builder = GlobSetBuilder::new();
        builder.add(Glob::new("src/model/**").unwrap());
        structural_cfg.rules.push(CompiledStructuralRule {
            name: "model_isolation".to_string(),
            path_glob_set: builder.build().unwrap(),
            raw_path_globs: vec!["src/model/**".to_string()],
            disallowed_imports: vec!["rusqlite::*".to_string()],
            allowed_imports: Vec::new(),
            exempt_path_glob_set: None,
            raw_exempt_paths: Vec::new(),
        });

        let taxonomy_cfg = super::super::taxonomy::TaxonomyConfig::default();
        let metrics = evaluate_structural_analysis(&sources, &structural_cfg, &taxonomy_cfg, false);

        assert_eq!(metrics.total_violations, 1);
        assert_eq!(metrics.violations[0].path, "src/model/user.rs");
        assert_eq!(metrics.violations[0].disallowed_import, "rusqlite::*");
        let order_entry = metrics
            .per_file
            .iter()
            .find(|f| f.path == "src/model/order.rs")
            .unwrap();
        assert_eq!(order_entry.violation_count, 0);
    }

    #[test]
    fn delimiter_normalization_and_reexported_pattern_matching() {
        // Normalizing leading qualifiers against *::store::*
        assert!(matches_disallowed_import("crate::store::*", "*::store::*"));
        assert!(matches_disallowed_import(
            "app_core::store::*",
            "*::store::*"
        ));
        assert!(matches_disallowed_import("store::*", "*::store::*"));
        assert!(matches_disallowed_import("store", "*::store::*"));
        assert!(matches_disallowed_import(
            "store::db::Database",
            "*::store::*"
        ));
        assert!(matches_disallowed_import("crate::store::db", "*::store::*"));
        assert!(matches_disallowed_import(
            "app_core::store::db",
            "*::store::*"
        ));
        assert!(matches_disallowed_import(
            "store::CustomStore",
            "*::store::*"
        ));

        // Negative cases for *::store::*
        assert!(!matches_disallowed_import(
            "app_core::model::User",
            "*::store::*"
        ));
        assert!(!matches_disallowed_import("restore::db", "*::store::*"));
        assert!(!matches_disallowed_import(
            "my_crate::restore::db",
            "*::store::*"
        ));

        // Re-exported type matching for *::CustomStore
        assert!(matches_disallowed_import("CustomStore", "*::CustomStore"));
        assert!(matches_disallowed_import(
            "crate::store::CustomStore",
            "*::CustomStore"
        ));
        assert!(matches_disallowed_import(
            "app_core::CustomStore",
            "*::CustomStore"
        ));
        assert!(matches_disallowed_import(
            "CustomStore::open",
            "*::CustomStore"
        ));
        assert!(matches_disallowed_import(
            "CustomStore::open_memory",
            "*::CustomStore"
        ));
        assert!(!matches_disallowed_import("OtherStore", "*::CustomStore"));

        // Re-exported type matching for *::Store
        assert!(matches_disallowed_import("Store", "*::Store"));
        assert!(matches_disallowed_import("crate::store::Store", "*::Store"));
        assert!(matches_disallowed_import(
            "app_core::store::Store",
            "*::Store"
        ));
        assert!(matches_disallowed_import("Store::get", "*::Store"));
        assert!(!matches_disallowed_import("CustomStore", "*::Store"));

        // Nested module patterns like *::store::sqlite::*
        assert!(matches_disallowed_import(
            "store::sqlite::Database",
            "*::store::sqlite::*"
        ));
        assert!(matches_disallowed_import(
            "crate::store::sqlite::*",
            "*::store::sqlite::*"
        ));
        assert!(matches_disallowed_import(
            "app_core::store::sqlite::Connection",
            "*::store::sqlite::*"
        ));
        assert!(!matches_disallowed_import(
            "app_core::store::db::Database",
            "*::store::sqlite::*"
        ));

        // std::fs::* pattern
        assert!(matches_disallowed_import("std::fs::File", "std::fs::*"));
        assert!(matches_disallowed_import(
            "std::fs::read_to_string",
            "std::fs::*"
        ));
        assert!(matches_disallowed_import("std::fs", "std::fs::*"));
        assert!(!matches_disallowed_import("std::io::Error", "std::fs::*"));
    }

    #[test]
    fn automated_defaults_rules_configuration() {
        let defaults = StructuralConfig::automated_defaults();
        assert_eq!(defaults.rules.len(), 4);

        let model_rule = defaults
            .rules
            .iter()
            .find(|r| r.name == "model_authority_isolation")
            .unwrap();
        assert!(model_rule.path_glob_set.is_match("src/model/user.rs"));
        assert!(model_rule.path_glob_set.is_match("crates/domain/task.rs"));
        assert!(model_rule.path_glob_set.is_match("entities/order.rs"));
        assert!(model_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "std::fs::*"));
        assert!(model_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "rusqlite::*"));
        assert!(model_rule.disallowed_imports.iter().any(|s| s == "sqlx::*"));
        assert!(model_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "diesel::*"));
        assert!(model_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "sea_orm::*"));
        assert!(model_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "ratatui::*"));
        assert!(model_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "crossterm::*"));

        let ui_rule = defaults
            .rules
            .iter()
            .find(|r| r.name == "ui_presentation_isolation")
            .unwrap();
        assert!(ui_rule.path_glob_set.is_match("src/tui/render.rs"));
        assert!(ui_rule.path_glob_set.is_match("crates/ui/view.rs"));
        assert!(ui_rule.path_glob_set.is_match("presentation/screen.rs"));
        assert!(ui_rule.path_glob_set.is_match("views/page.rs"));
        assert!(ui_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "rusqlite::*"));
        assert!(ui_rule.disallowed_imports.iter().any(|s| s == "sqlx::*"));
        assert!(ui_rule.disallowed_imports.iter().any(|s| s == "diesel::*"));
        assert!(ui_rule.disallowed_imports.iter().any(|s| s == "sea_orm::*"));
        assert!(ui_rule.exempt_path_glob_set.is_none());

        let cli_rule = defaults
            .rules
            .iter()
            .find(|r| r.name == "cli_isolation")
            .unwrap();
        assert!(cli_rule.path_glob_set.is_match("src/cli/main.rs"));
        assert!(cli_rule.path_glob_set.is_match("crates/cli/src/init.rs"));
        assert!(cli_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "rusqlite::*"));
        assert!(cli_rule.disallowed_imports.iter().any(|s| s == "sqlx::*"));
        assert!(cli_rule.disallowed_imports.iter().any(|s| s == "diesel::*"));
        assert!(cli_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "sea_orm::*"));

        let contracts_rule = defaults
            .rules
            .iter()
            .find(|r| r.name == "contracts_isolation")
            .unwrap();
        assert!(contracts_rule
            .path_glob_set
            .is_match("contracts/src/schema.rs"));
        assert!(contracts_rule
            .path_glob_set
            .is_match("crates/schema/user.rs"));
        assert!(contracts_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "rusqlite::*"));
        assert!(contracts_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "sqlx::*"));
        assert!(contracts_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "diesel::*"));
        assert!(contracts_rule
            .disallowed_imports
            .iter()
            .any(|s| s == "ratatui::*"));

        // Automated defaults contain only generic wildcard rules without uppercase type names
        let tracked = defaults.tracked_type_identifiers();
        assert!(tracked.is_empty());
    }

    #[test]
    fn ast_extracts_trait_impl_and_reexported_types() {
        let code = r#"
        #[derive(Serialize, Deserialize)]
        pub struct AppState {
            pub store: Arc<CustomStore>,
        }

        impl TargetStore for AppState {
            fn get(&self) {}
        }

        pub fn run_task(store: &dyn TargetStore) {
            let _ = CustomStore::open_memory();
        }
        "#;

        let toml_rules = vec![StructuralZoneRule {
            name: Some("ui_presentation_isolation".to_string()),
            paths: vec!["src/presentation/**".to_string()],
            imports: vec!["*::CustomStore".to_string(), "*::TargetStore".to_string()],
            exempt_paths: Vec::new(),
            allowed_imports: Vec::new(),
        }];
        let config =
            StructuralConfig::from_toml(Some(StructuralZonesConfigToml::List(toml_rules))).unwrap();

        let tracked = config.tracked_type_identifiers();
        assert!(tracked.contains("CustomStore"));
        assert!(tracked.contains("TargetStore"));

        let (refs, _crates) = extract_source_references(code, false, &tracked);
        let paths: Vec<&str> = refs.iter().map(|r| r.path.as_str()).collect();

        // Attribute #[derive(Serialize, Deserialize)] must NOT be extracted (differential scoping)
        assert!(!paths.contains(&"Serialize"));
        assert!(!paths.contains(&"Deserialize"));

        // Trait path in `impl TargetStore for AppState` must be extracted
        assert!(paths.contains(&"TargetStore"));

        // Dynamic type `CustomStore` in struct field `Arc<CustomStore>`
        assert!(paths.contains(&"CustomStore"));

        // Trait bound `dyn TargetStore` in parameter
        assert!(paths.contains(&"TargetStore"));

        // Associated function call `CustomStore::open_memory`
        assert!(paths.contains(&"CustomStore::open_memory"));

        // Verify violation detection against the rule
        let evaluated = evaluate_file("src/presentation/view.rs", code, &config, false);
        assert!(!evaluated.violations.is_empty());
        assert!(evaluated
            .violations
            .iter()
            .any(|v| v.disallowed_import == "*::TargetStore"));
        assert!(evaluated
            .violations
            .iter()
            .any(|v| v.disallowed_import == "*::CustomStore"));
        assert!(evaluated.references.iter().any(|r| r.path == "TargetStore"));
        assert!(evaluated.references.iter().any(|r| r.path == "CustomStore"));
        assert!(evaluated
            .references
            .iter()
            .any(|r| r.path == "CustomStore::open_memory"));
    }

    #[test]
    fn exempt_paths_prevents_violations_on_bridge_files() {
        let sources = vec![
            (
                "src/presentation/bridge.rs".to_string(),
                "use rusqlite::Connection;\npub struct Bridge {\n    pub conn: Connection,\n}\n"
                    .to_string(),
            ),
            (
                "src/presentation/view.rs".to_string(),
                "use rusqlite::Connection;\npub struct View;\n".to_string(),
            ),
        ];

        let mut structural_cfg = StructuralConfig::default();
        let mut builder = GlobSetBuilder::new();
        builder.add(Glob::new("src/presentation/**").unwrap());
        let mut ex_builder = GlobSetBuilder::new();
        ex_builder.add(Glob::new("src/presentation/bridge.rs").unwrap());
        structural_cfg.rules.push(CompiledStructuralRule {
            name: "ui_presentation_isolation".to_string(),
            path_glob_set: builder.build().unwrap(),
            raw_path_globs: vec!["src/presentation/**".to_string()],
            disallowed_imports: vec!["rusqlite::*".to_string()],
            allowed_imports: Vec::new(),
            exempt_path_glob_set: Some(ex_builder.build().unwrap()),
            raw_exempt_paths: vec!["src/presentation/bridge.rs".to_string()],
        });

        let taxonomy_cfg = super::super::taxonomy::TaxonomyConfig::default();
        let metrics = evaluate_structural_analysis(&sources, &structural_cfg, &taxonomy_cfg, false);

        // bridge.rs matches ui_presentation_isolation path glob but is in exempt_paths!
        let bridge_entry = metrics
            .per_file
            .iter()
            .find(|f| f.path == "src/presentation/bridge.rs")
            .unwrap();
        assert_eq!(bridge_entry.violation_count, 0);
        assert!(bridge_entry.adapter_exempt);

        // view.rs matches ui_presentation_isolation path glob and is NOT exempt -> flagged violation
        let view_entry = metrics
            .per_file
            .iter()
            .find(|f| f.path == "src/presentation/view.rs")
            .unwrap();
        assert_eq!(view_entry.violation_count, 1);
        assert!(!view_entry.adapter_exempt);
    }

    #[test]
    fn contracts_and_mirror_isolation_detect_violations() {
        let sources = vec![
            (
                "app-contracts/src/schema.rs".to_string(),
                "use proto_crate::Server;\nuse ratatui::widgets::Paragraph;\npub struct Schema;\n"
                    .to_string(),
            ),
            (
                "app-mirror/src/snapshot.rs".to_string(),
                "use rusqlite::Connection;\npub struct Snapshot;\n".to_string(),
            ),
        ];

        let toml_rules = vec![
            StructuralZoneRule {
                name: Some("contracts_isolation".to_string()),
                paths: vec!["app-contracts/**".to_string()],
                imports: vec!["proto_crate::*".to_string(), "ratatui::*".to_string()],
                exempt_paths: Vec::new(),
                allowed_imports: Vec::new(),
            },
            StructuralZoneRule {
                name: Some("mirror_isolation".to_string()),
                paths: vec!["app-mirror/**".to_string()],
                imports: vec!["rusqlite::*".to_string()],
                exempt_paths: Vec::new(),
                allowed_imports: Vec::new(),
            },
        ];
        let structural_cfg =
            StructuralConfig::from_toml(Some(StructuralZonesConfigToml::List(toml_rules))).unwrap();
        let taxonomy_cfg = super::super::taxonomy::TaxonomyConfig::default();

        let metrics = evaluate_structural_analysis(&sources, &structural_cfg, &taxonomy_cfg, false);

        let contracts_entry = metrics
            .per_file
            .iter()
            .find(|f| f.path == "app-contracts/src/schema.rs")
            .unwrap();
        assert_eq!(contracts_entry.violation_count, 2);
        assert!(contracts_entry
            .violations
            .iter()
            .any(|v| v.disallowed_import == "proto_crate::*"));
        assert!(contracts_entry
            .violations
            .iter()
            .any(|v| v.disallowed_import == "ratatui::*"));

        let mirror_entry = metrics
            .per_file
            .iter()
            .find(|f| f.path == "app-mirror/src/snapshot.rs")
            .unwrap();
        assert_eq!(mirror_entry.violation_count, 1);
        assert_eq!(mirror_entry.violations[0].disallowed_import, "rusqlite::*");
    }

    #[test]
    fn protocol_server_isolation_detects_item_store_types() {
        let sources = vec![(
            "app-proto/src/server.rs".to_string(),
            "pub fn handle(store: &dyn StoreTrait) {\n    let _ = StoreImpl::open_memory();\n}\n"
                .to_string(),
        )];

        let toml_rules = vec![StructuralZoneRule {
            name: Some("protocol_server_isolation".to_string()),
            paths: vec!["app-proto/**".to_string()],
            imports: vec!["*::StoreTrait".to_string(), "*::StoreImpl".to_string()],
            exempt_paths: Vec::new(),
            allowed_imports: Vec::new(),
        }];
        let structural_cfg =
            StructuralConfig::from_toml(Some(StructuralZonesConfigToml::List(toml_rules))).unwrap();
        let taxonomy_cfg = super::super::taxonomy::TaxonomyConfig::default();

        let metrics = evaluate_structural_analysis(&sources, &structural_cfg, &taxonomy_cfg, false);

        let proto_entry = metrics
            .per_file
            .iter()
            .find(|f| f.path == "app-proto/src/server.rs")
            .unwrap();
        assert_eq!(proto_entry.violation_count, 2);
        assert!(proto_entry
            .violations
            .iter()
            .any(|v| v.disallowed_import == "*::StoreTrait"));
        assert!(proto_entry
            .violations
            .iter()
            .any(|v| v.disallowed_import == "*::StoreImpl"));
    }

    #[test]
    fn toml_deserialization_with_exempt_paths() {
        let toml_str = r#"
        [[rules]]
        name = "custom_isolation"
        paths = ["src/custom/**"]
        disallowed_imports = ["rusqlite::*"]
        exempt_paths = ["src/custom/bridge.rs"]
        "#;

        #[derive(Deserialize)]
        struct Root {
            rules: Vec<StructuralZoneRule>,
        }

        let root: Root = toml::from_str(toml_str).unwrap();
        assert_eq!(root.rules.len(), 1);
        assert_eq!(root.rules[0].exempt_paths, vec!["src/custom/bridge.rs"]);

        let compiled =
            StructuralConfig::from_toml(Some(StructuralZonesConfigToml::List(root.rules))).unwrap();
        assert_eq!(compiled.rules.len(), 1);
        assert!(compiled.rules[0]
            .exempt_path_glob_set
            .as_ref()
            .unwrap()
            .is_match("src/custom/bridge.rs"));
        assert!(!compiled.rules[0]
            .exempt_path_glob_set
            .as_ref()
            .unwrap()
            .is_match("src/custom/other.rs"));
    }

    #[test]
    fn test_allowed_imports_carve_out() {
        let toml_str = r#"
        [[rules]]
        name = "api_boundary"
        paths = ["src/**"]
        disallowed_imports = ["my_lib::*"]
        allowed_imports = ["my_lib::api::*"]
        "#;

        #[derive(Deserialize)]
        struct Root {
            rules: Vec<StructuralZoneRule>,
        }

        let root: Root = toml::from_str(toml_str).unwrap();
        assert_eq!(root.rules.len(), 1);
        assert_eq!(root.rules[0].allowed_imports, vec!["my_lib::api::*"]);

        let config =
            StructuralConfig::from_toml(Some(StructuralZonesConfigToml::List(root.rules))).unwrap();

        let src = r#"
        use my_lib::api::Client;
        use my_lib::internal::Secret;

        pub fn run() {
            let _ = Client::new();
        }
        "#;

        let evaluated = evaluate_file("src/service.rs", src, &config, false);
        assert_eq!(
            evaluated.violations.len(),
            1,
            "Only internal should be flagged, api::* is carved out"
        );
        assert_eq!(evaluated.violations[0].disallowed_import, "my_lib::*");
        assert!(evaluated.violations[0].matched_reference.contains("Secret"));
    }

    #[test]
    fn test_except_imports_toml_alias_deserialization() {
        let toml_str = r#"
        [[rules]]
        name = "store_isolation"
        paths = ["src/domain/**"]
        disallowed_imports = ["*::store::*"]
        except_imports = ["*::store::readonly::*"]
        "#;

        #[derive(Deserialize)]
        struct Root {
            rules: Vec<StructuralZoneRule>,
        }

        let root: Root = toml::from_str(toml_str).unwrap();
        assert_eq!(root.rules.len(), 1);
        assert_eq!(root.rules[0].allowed_imports, vec!["*::store::readonly::*"]);
    }

    #[test]
    fn test_root_path_anchoring_import_matching() {
        // Root-anchored patterns (starting with ::)
        assert!(matches_disallowed_import("::hal::Device", "::hal::*"));
        assert!(matches_disallowed_import("hal::Device", "::hal::*"));
        assert!(!matches_disallowed_import("crate::hal::Device", "::hal::*"));
        assert!(!matches_disallowed_import("super::hal::Device", "::hal::*"));
        assert!(!matches_disallowed_import("self::hal::Device", "::hal::*"));

        // Unanchored patterns match both root and local/relative references
        assert!(matches_disallowed_import("hal::Device", "hal::*"));
        assert!(matches_disallowed_import("crate::hal::Device", "hal::*"));
        assert!(matches_disallowed_import("super::hal::Device", "hal::*"));
        assert!(matches_disallowed_import("self::hal::Device", "hal::*"));
    }

    #[test]
    fn test_local_module_symbol_scoping() {
        let toml_rules = vec![StructuralZoneRule {
            name: Some("external_hal_isolation".to_string()),
            paths: vec!["src/**".to_string()],
            imports: vec!["::hal::*".to_string()],
            exempt_paths: Vec::new(),
            allowed_imports: Vec::new(),
        }];
        let root_config =
            StructuralConfig::from_toml(Some(StructuralZonesConfigToml::List(toml_rules))).unwrap();

        // 1. File with local `mod hal;` and `use hal::Device;`
        let src_local = r#"
        mod hal;

        use hal::Device;

        pub fn check(d: Device) {}
        "#;

        let eval_local = evaluate_file("src/main.rs", src_local, &root_config, false);
        assert_eq!(
            eval_local.violations.len(),
            0,
            "Local module `hal` must not violate root-anchored rule `::hal::*`"
        );
        assert!(
            !eval_local.imported_crates.contains("hal"),
            "Local module `hal` must not be classified as an external imported crate"
        );

        // 2. Unanchored rule `hal::*` DOES match local module
        let unanchored_rules = vec![StructuralZoneRule {
            name: Some("all_hal_isolation".to_string()),
            paths: vec!["src/**".to_string()],
            imports: vec!["hal::*".to_string()],
            exempt_paths: Vec::new(),
            allowed_imports: Vec::new(),
        }];
        let unanchored_config =
            StructuralConfig::from_toml(Some(StructuralZonesConfigToml::List(unanchored_rules)))
                .unwrap();
        let eval_unanchored = evaluate_file("src/main.rs", src_local, &unanchored_config, false);
        assert_eq!(
            eval_unanchored.violations.len(),
            1,
            "Unanchored `hal::*` rule matches local module references"
        );

        // 3. File WITHOUT `mod hal;` importing `use hal::Device;` (external crate)
        let src_external = r#"
        use hal::Device;

        pub fn check(d: Device) {}
        "#;

        let eval_external = evaluate_file("src/other.rs", src_external, &root_config, false);
        assert_eq!(
            eval_external.violations.len(),
            1,
            "External crate import `use hal::Device;` MUST violate root-anchored rule `::hal::*`"
        );
        assert!(eval_external.imported_crates.contains("hal"));

        // 4. File with `mod hal;` but explicitly importing root `use ::hal::Device;`
        let src_explicit_root = r#"
        mod hal;

        use ::hal::Device;

        pub fn check(d: Device) {}
        "#;

        let eval_explicit_root =
            evaluate_file("src/explicit.rs", src_explicit_root, &root_config, false);
        assert_eq!(
            eval_explicit_root.violations.len(),
            1,
            "Explicit root import `use ::hal::Device;` MUST violate root-anchored rule `::hal::*` even when `mod hal;` exists"
        );
    }

    /// Regression test (`[[HE1097]]`): overlapping per-reference `structural_zones` hits on the
    /// same `file:line` (whether from multiple matching disallowed patterns, multiple overlapping
    /// rules, or multiple AST path references on one line) must deduplicate to a single canonical
    /// violation preserving the most specific rule and import pattern. Fails if per-line dedup is
    /// reverted to `(line, disallowed_import)` without specificity ranking.
    #[test]
    fn overlapping_structural_references_on_same_line_deduplicate_to_most_specific() {
        let rules = vec![
            StructuralZoneRule {
                name: Some("broad_zone".to_string()),
                paths: vec!["src/**".to_string()],
                imports: vec!["*::store::*".to_string(), "rusqlite::*".to_string()],
                exempt_paths: Vec::new(),
                allowed_imports: Vec::new(),
            },
            StructuralZoneRule {
                name: Some("model_zone".to_string()),
                paths: vec!["src/model/**".to_string()],
                imports: vec![
                    "*::store::*".to_string(),
                    "*::store::sqlite::*".to_string(),
                    "rusqlite::*".to_string(),
                    "rusqlite::Connection".to_string(),
                ],
                exempt_paths: Vec::new(),
                allowed_imports: Vec::new(),
            },
        ];
        let config =
            StructuralConfig::from_toml(Some(StructuralZonesConfigToml::List(rules))).unwrap();

        let src = "\
use crate::store::sqlite::Connection;
pub fn open_db() {
    let _conn: rusqlite::Connection = rusqlite::Connection::open_in_memory().unwrap();
}
";
        let evaluated = evaluate_file("src/model/entity.rs", src, &config, false);
        assert_eq!(
            evaluated.violations.len(),
            2,
            "expected exactly one canonical violation per offending line, got: {:?}",
            evaluated.violations
        );

        let line1 = evaluated
            .violations
            .iter()
            .find(|v| v.line == 1)
            .expect("violation on line 1");
        assert_eq!(line1.rule, "model_zone");
        assert_eq!(line1.disallowed_import, "*::store::sqlite::*");

        let line3 = evaluated
            .violations
            .iter()
            .find(|v| v.line == 3)
            .expect("violation on line 3");
        assert_eq!(line3.rule, "model_zone");
        assert_eq!(line3.disallowed_import, "rusqlite::Connection");
    }

    #[test]
    fn distinct_forbidden_imports_on_same_line_both_report_while_overlapping_rules_dedup() {
        let rules = vec![
            StructuralZoneRule {
                name: Some("broad_zone".to_string()),
                paths: vec!["src/**".to_string()],
                imports: vec!["rusqlite::*".to_string(), "reqwest::*".to_string()],
                exempt_paths: Vec::new(),
                allowed_imports: Vec::new(),
            },
            StructuralZoneRule {
                name: Some("model_zone".to_string()),
                paths: vec!["src/model/**".to_string()],
                imports: vec![
                    "rusqlite::*".to_string(),
                    "rusqlite::Connection".to_string(),
                    "reqwest::*".to_string(),
                ],
                exempt_paths: Vec::new(),
                allowed_imports: Vec::new(),
            },
        ];
        let config =
            StructuralConfig::from_toml(Some(StructuralZonesConfigToml::List(rules))).unwrap();

        let src = "use rusqlite::Connection; use reqwest::Client;\n";
        let evaluated = evaluate_file("src/model/entity.rs", src, &config, false);
        assert_eq!(
            evaluated.violations.len(),
            2,
            "two distinct forbidden imports on one line must both report, got: {:?}",
            evaluated.violations
        );
        let rusqlite_v = evaluated
            .violations
            .iter()
            .find(|v| v.matched_reference.contains("rusqlite"))
            .expect("expected rusqlite violation");
        assert_eq!(rusqlite_v.rule, "model_zone");
        assert_eq!(rusqlite_v.disallowed_import, "rusqlite::Connection");

        let reqwest_v = evaluated
            .violations
            .iter()
            .find(|v| v.matched_reference.contains("reqwest"))
            .expect("expected reqwest violation");
        assert_eq!(reqwest_v.rule, "model_zone");
        assert_eq!(reqwest_v.disallowed_import, "reqwest::*");
    }
}
