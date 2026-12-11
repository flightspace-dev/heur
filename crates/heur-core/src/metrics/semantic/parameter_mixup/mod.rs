//! Adjacent same-primitive parameters whose names share a stem.
mod rules;

use rules::{
    is_discriminator_and_identifier_pair, is_generic_noun_only, is_schema_field_and_value_pair,
    primitive_type, stems,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use syn::visit::Visit;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParameterMixup {
    pub path: String,
    pub line: usize,
    pub function: String,
    pub first: String,
    pub second: String,
    pub primitive_type: String,
    pub shared_stems: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ParameterMixupConfig {
    #[serde(default = "default_min_stem_length")]
    pub min_stem_length: usize,
    #[serde(default)]
    pub excluded_stems: BTreeSet<String>,
    #[serde(default = "default_generic_nouns")]
    pub generic_nouns: BTreeSet<String>,
    #[serde(default = "default_discriminator_suffixes")]
    pub discriminator_suffixes: BTreeSet<String>,
    #[serde(
        default = "default_identity_suffixes",
        alias = "identifier_suffixes",
        alias = "identity_or_value_suffixes"
    )]
    pub identity_suffixes: BTreeSet<String>,
    #[serde(default = "default_meta_suffixes")]
    pub meta_suffixes: BTreeSet<String>,
    #[serde(
        default = "default_role_pairs",
        alias = "complementary_pairs",
        deserialize_with = "deserialize_role_pairs"
    )]
    pub role_pairs: BTreeSet<(String, String)>,
}

fn default_min_stem_length() -> usize {
    2
}

fn default_generic_nouns() -> BTreeSet<String> {
    [
        "id", "ids", "idx", "index", "key", "hash", "count", "len", "size", "num", "val", "value",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_discriminator_suffixes() -> BTreeSet<String> {
    ["type", "kind", "mode", "category", "format", "tag"]
        .into_iter()
        .map(String::from)
        .collect()
}

fn default_identity_suffixes() -> BTreeSet<String> {
    ["id", "uid", "key", "name", "ident", "value"]
        .into_iter()
        .map(String::from)
        .collect()
}

fn default_meta_suffixes() -> BTreeSet<String> {
    ["field", "col", "column", "attr", "prop", "param", "key"]
        .into_iter()
        .map(String::from)
        .collect()
}

fn default_role_pairs() -> BTreeSet<(String, String)> {
    const PAIRS: &[(&str, &str)] = &[
        // Directional
        ("from", "to"),
        ("src", "dst"),
        ("old", "new"),
        ("lhs", "rhs"),
        // Sequence / hierarchy
        ("start", "end"),
        ("begin", "end"),
        ("first", "last"),
        ("head", "tail"),
        // Spatial / structural
        ("left", "right"),
        ("top", "bottom"),
        ("row", "col"),
        ("row", "column"),
        ("x", "y"),
        // Range / bounds
        ("min", "max"),
        ("lo", "hi"),
        ("low", "high"),
        ("lower", "upper"),
        // Temporal / dataflow
        ("prev", "next"),
        ("before", "after"),
        ("in", "out"),
        ("input", "output"),
        // Relational
        ("parent", "child"),
        ("key", "value"),
    ];
    let mut set = BTreeSet::new();
    for &(a, b) in PAIRS {
        set.insert((a.to_string(), b.to_string()));
        set.insert((b.to_string(), a.to_string()));
    }
    set
}

fn deserialize_role_pairs<'de, D>(deserializer: D) -> Result<BTreeSet<(String, String)>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Entry {
        Pair(String, String),
        Slash(String),
    }

    let entries = Vec::<Entry>::deserialize(deserializer)?;
    let mut set = BTreeSet::new();
    for entry in entries {
        match entry {
            Entry::Pair(a, b) => {
                let a = a.to_ascii_lowercase();
                let b = b.to_ascii_lowercase();
                set.insert((a.clone(), b.clone()));
                set.insert((b, a));
            }
            Entry::Slash(s) => {
                if let Some((a, b)) = s.split_once('/') {
                    let a = a.trim().to_ascii_lowercase();
                    let b = b.trim().to_ascii_lowercase();
                    set.insert((a.clone(), b.clone()));
                    set.insert((b, a));
                }
            }
        }
    }
    Ok(set)
}

impl Default for ParameterMixupConfig {
    fn default() -> Self {
        Self {
            min_stem_length: default_min_stem_length(),
            excluded_stems: BTreeSet::new(),
            generic_nouns: default_generic_nouns(),
            discriminator_suffixes: default_discriminator_suffixes(),
            identity_suffixes: default_identity_suffixes(),
            meta_suffixes: default_meta_suffixes(),
            role_pairs: default_role_pairs(),
        }
    }
}

impl ParameterMixupConfig {
    pub fn scan(&self, path: &str, source: &str) -> Vec<ParameterMixup> {
        scan_source_with_options(path, source, self, false)
    }

    pub fn scan_with_options(
        &self,
        path: &str,
        source: &str,
        include_tests: bool,
    ) -> Vec<ParameterMixup> {
        scan_source_with_options(path, source, self, include_tests)
    }

    pub fn scan_with_filter(
        &self,
        path: &str,
        source: &str,
        include_tests: bool,
        filter: &crate::cfg::ProductionFilter,
    ) -> Vec<ParameterMixup> {
        scan_source_with_filter(path, source, self, include_tests, filter)
    }

    pub fn is_role_pair(&self, a: &str, b: &str) -> bool {
        let a = a.to_ascii_lowercase();
        let b = b.to_ascii_lowercase();
        self.role_pairs.contains(&(a.clone(), b.clone())) || self.role_pairs.contains(&(b, a))
    }
}

pub fn scan_source(path: &str, source: &str, config: &ParameterMixupConfig) -> Vec<ParameterMixup> {
    scan_source_with_options(path, source, config, false)
}

pub fn scan_source_with_options(
    path: &str,
    source: &str,
    config: &ParameterMixupConfig,
    include_tests: bool,
) -> Vec<ParameterMixup> {
    scan_source_with_filter(
        path,
        source,
        config,
        include_tests,
        &crate::cfg::ProductionFilter::default(),
    )
}

pub fn scan_source_with_filter(
    path: &str,
    source: &str,
    config: &ParameterMixupConfig,
    include_tests: bool,
    filter: &crate::cfg::ProductionFilter,
) -> Vec<ParameterMixup> {
    let Ok(file) = crate::source::parse_source_snippet(source) else {
        return Vec::new();
    };
    scan_ast_with_filter(path, &file, config, include_tests, filter)
}

/// Scan an already-parsed [`syn::File`] AST without re-parsing.
pub fn scan_ast_with_filter(
    path: &str,
    file: &syn::File,
    config: &ParameterMixupConfig,
    include_tests: bool,
    filter: &crate::cfg::ProductionFilter,
) -> Vec<ParameterMixup> {
    let mut visitor = Scanner {
        path,
        config,
        findings: Vec::new(),
        include_tests,
        filter,
    };
    visitor.visit_file(file);
    visitor.findings
}

struct Scanner<'a> {
    path: &'a str,
    config: &'a ParameterMixupConfig,
    findings: Vec<ParameterMixup>,
    include_tests: bool,
    filter: &'a crate::cfg::ProductionFilter,
}

impl Scanner<'_> {
    fn check(&mut self, name: &str, sig: &syn::Signature, attrs: &[syn::Attribute]) {
        if sig.abi.is_some() || (!self.include_tests && self.filter.is_dev_only_attrs(attrs)) {
            return;
        }
        let args: Vec<_> = sig
            .inputs
            .iter()
            .map(|arg| match arg {
                syn::FnArg::Typed(pat) => {
                    let syn::Pat::Ident(ident) = pat.pat.as_ref() else {
                        return None;
                    };
                    primitive_type(&pat.ty)
                        .map(|ty| (ident.ident.to_string(), ty, ident.ident.span().start().line))
                }
                syn::FnArg::Receiver(_) => None,
            })
            .collect();
        for pair in args.windows(2) {
            let (Some((first, first_ty, _)), Some((second, second_ty, line))) =
                (&pair[0], &pair[1])
            else {
                continue;
            };
            if first_ty != second_ty {
                continue;
            }
            let a = stems(first, self.config);
            let b = stems(second, self.config);
            let shared_stems: Vec<_> = a.intersection(&b).cloned().collect();
            if shared_stems.is_empty() {
                continue;
            }
            if is_generic_noun_only(&shared_stems, self.config, first, second) {
                continue;
            }
            if is_discriminator_and_identifier_pair(first, second, self.config) {
                continue;
            }
            if is_schema_field_and_value_pair(first, second, self.config) {
                continue;
            }
            self.findings.push(ParameterMixup {
                path: self.path.into(),
                line: *line,
                function: name.into(),
                first: first.clone(),
                second: second.clone(),
                primitive_type: first_ty.clone(),
                shared_stems,
            });
        }
    }
}

impl<'ast> Visit<'ast> for Scanner<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&file.attrs) {
            return;
        }
        syn::visit::visit_file(self, file);
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        syn::visit::visit_item_mod(self, item);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        self.check(&item.sig.ident.to_string(), &item.sig, &item.attrs);
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        // Trait implementations have externally constrained signatures. Skipping all
        // trait impls also covers imported traits whose defining crate is unknown here.
        if item.trait_.is_some()
            || (!self.include_tests && self.filter.is_dev_only_attrs(&item.attrs))
        {
            return;
        }
        syn::visit::visit_item_impl(self, item);
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        syn::visit::visit_item_trait(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        self.check(&item.sig.ident.to_string(), &item.sig, &item.attrs);
        syn::visit::visit_impl_item_fn(self, item);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        self.check(&item.sig.ident.to_string(), &item.sig, &item.attrs);
        syn::visit::visit_trait_item_fn(self, item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../../../../../../fixtures/parameter_mixup/src/lib.rs");

    #[test]
    fn fixture_detects_only_shared_stems() {
        let actual: Vec<_> = scan_source("fixture.rs", FIXTURE, &ParameterMixupConfig::default())
            .into_iter()
            .filter(|f| matches!(f.function.as_str(), "transfer" | "assign"))
            .map(|f| (f.function, f.first, f.second, f.shared_stems))
            .collect();
        assert_eq!(
            actual,
            vec![(
                "transfer".into(),
                "from_account".into(),
                "to_account".into(),
                vec!["account".into()]
            ),]
        );
    }

    #[test]
    fn config_controls_stem_length() {
        let src = r#"
            fn connect_ab(source_ab: u64, target_ab: u64) {}
            fn transfer(from_account: u64, to_account: u64) {}
        "#;
        let len_2: ParameterMixupConfig = toml::from_str("min_stem_length = 2").unwrap();
        let len_3: ParameterMixupConfig = toml::from_str("min_stem_length = 3").unwrap();
        let len_8: ParameterMixupConfig = toml::from_str("min_stem_length = 8").unwrap();

        let found_2: Vec<_> = scan_source("test.rs", src, &len_2)
            .into_iter()
            .map(|f| f.function)
            .collect();
        assert_eq!(found_2, vec!["connect_ab", "transfer"]);

        let found_3: Vec<_> = scan_source("test.rs", src, &len_3)
            .into_iter()
            .map(|f| f.function)
            .collect();
        assert_eq!(found_3, vec!["transfer"]);

        let found_8: Vec<_> = scan_source("test.rs", src, &len_8)
            .into_iter()
            .map(|f| f.function)
            .collect();
        assert!(found_8.is_empty());

        assert_eq!(
            scan_source("fixture.rs", FIXTURE, &len_3)
                .into_iter()
                .filter(|f| matches!(f.function.as_str(), "transfer" | "assign"))
                .count(),
            1
        );
    }

    #[test]
    fn config_excludes_stems() {
        let config: ParameterMixupConfig = toml::from_str("excluded_stems = ['account']").unwrap();
        assert_eq!(
            scan_source("fixture.rs", FIXTURE, &config)
                .into_iter()
                .filter(|f| matches!(f.function.as_str(), "transfer" | "trait_default"))
                .count(),
            1
        );
    }

    #[test]
    fn generic_suffix_as_only_shared_stem_is_silent_unless_directional() {
        let src = r#"
            // Silent: generic nouns as the only shared stem
            fn silent_conversation(conversation_id: u64, event_id: u64) {}
            fn silent_user_order(user_id: u64, order_id: u64) {}
            fn silent_keys(first_key: u64, second_key: u64) {}
            fn silent_counts(item_count: usize, total_count: usize) {}

            // Control: differ only by directional affix -> must fire
            fn control_from_to_id(from_id: u64, to_id: u64) {}
            fn control_old_new_key(old_key: u64, new_key: u64) {}

            // Control: shared stem has non-generic noun -> must fire
            fn control_shared_item(first_item_id: u64, second_item_id: u64) {}
        "#;
        let findings = scan_source("test.rs", src, &ParameterMixupConfig::default());
        let functions: Vec<_> = findings.iter().map(|f| f.function.as_str()).collect();

        assert!(
            !functions.contains(&"silent_conversation"),
            "conversation_id/event_id must be silent"
        );
        assert!(
            !functions.contains(&"silent_user_order"),
            "user_id/order_id must be silent"
        );
        assert!(
            !functions.contains(&"silent_keys"),
            "first_key/second_key must be silent"
        );
        assert!(
            !functions.contains(&"silent_counts"),
            "item_count/total_count must be silent"
        );

        assert!(
            functions.contains(&"control_from_to_id"),
            "from_id/to_id must fire"
        );
        assert!(
            functions.contains(&"control_old_new_key"),
            "old_key/new_key must fire"
        );
        assert!(
            functions.contains(&"control_shared_item"),
            "first_item_id/second_item_id must fire"
        );
    }

    #[test]
    fn discriminator_plus_identifier_pair_is_silent() {
        let src = r#"
            // Silent: discriminator plus identifier/value suffix
            fn silent_context(context_type: &str, context_id: &str) {}
            fn silent_context_reversed(context_id: &str, context_type: &str) {}
            fn silent_subject(subject_kind: u64, subject_id: u64) {}
            fn silent_event_mode(event_mode: u32, event_key: u32) {}
            fn silent_item_category(item_category: String, item_name: String) {}

            // Control: both are discriminator or directional -> must fire
            fn control_directional_context_type(from_context_type: &str, to_context_type: &str) {}
            fn control_shared_discriminator(first_context_type: &str, second_context_type: &str) {}
        "#;
        let findings = scan_source("test.rs", src, &ParameterMixupConfig::default());
        let functions: Vec<_> = findings.iter().map(|f| f.function.as_str()).collect();

        assert!(
            !functions.contains(&"silent_context"),
            "context_type/context_id must be silent"
        );
        assert!(
            !functions.contains(&"silent_context_reversed"),
            "context_id/context_type must be silent"
        );
        assert!(
            !functions.contains(&"silent_subject"),
            "subject_kind/subject_id must be silent"
        );
        assert!(
            !functions.contains(&"silent_event_mode"),
            "event_mode/event_key must be silent"
        );
        assert!(
            !functions.contains(&"silent_item_category"),
            "item_category/item_name must be silent"
        );

        assert!(
            functions.contains(&"control_directional_context_type"),
            "from_context_type/to_context_type must fire"
        );
        assert!(
            functions.contains(&"control_shared_discriminator"),
            "first_context_type/second_context_type must fire"
        );
    }

    #[test]
    fn schema_field_plus_value_is_silent() {
        let src = r#"
            // Silent: schema field plus value
            fn silent_id(id_field: &str, id: &str) {}
            fn silent_id_reversed(id: &str, id_field: &str) {}
            fn silent_status(status_col: &str, status: &str) {}
            fn silent_name_column(name_column: &str, name: &str) {}
            fn silent_user_attr(user_attr: &str, user: &str) {}
            fn silent_item_prop(item_prop: &str, item: &str) {}

            // Control: both schema fields or directional -> must fire
            fn control_directional_status_col(from_status_col: &str, to_status_col: &str) {}
            fn control_both_id_fields(first_id_field: &str, second_id_field: &str) {}
        "#;
        let findings = scan_source("test.rs", src, &ParameterMixupConfig::default());
        let functions: Vec<_> = findings.iter().map(|f| f.function.as_str()).collect();

        assert!(
            !functions.contains(&"silent_id"),
            "id_field/id must be silent"
        );
        assert!(
            !functions.contains(&"silent_id_reversed"),
            "id/id_field must be silent"
        );
        assert!(
            !functions.contains(&"silent_status"),
            "status_col/status must be silent"
        );
        assert!(
            !functions.contains(&"silent_name_column"),
            "name_column/name must be silent"
        );
        assert!(
            !functions.contains(&"silent_user_attr"),
            "user_attr/user must be silent"
        );
        assert!(
            !functions.contains(&"silent_item_prop"),
            "item_prop/item must be silent"
        );

        assert!(
            functions.contains(&"control_directional_status_col"),
            "from_status_col/to_status_col must fire"
        );
        assert!(
            functions.contains(&"control_both_id_fields"),
            "first_id_field/second_id_field must fire"
        );
    }

    #[test]
    fn complementary_role_pairs_fire_on_generic_nouns() {
        let src = r#"
            // Positive controls that must FIRE despite sharing only generic nouns:
            fn control_start_end(start_index: usize, end_index: usize) {}
            fn control_left_right(left_key: u64, right_key: u64) {}
            fn control_row_col(row_idx: usize, col_idx: usize) {}
            fn control_col_row(col_idx: usize, row_idx: usize) {}
            fn control_min_max(min_len: usize, max_len: usize) {}

            // Must remain silent:
            fn silent_conversation(conversation_id: u64, event_id: u64) {}
            fn silent_user_order(user_id: u64, order_id: u64) {}
        "#;
        let findings = scan_source("test.rs", src, &ParameterMixupConfig::default());
        let functions: Vec<_> = findings.iter().map(|f| f.function.as_str()).collect();

        assert!(
            functions.contains(&"control_start_end"),
            "start_index/end_index must fire"
        );
        assert!(
            functions.contains(&"control_left_right"),
            "left_key/right_key must fire"
        );
        assert!(
            functions.contains(&"control_row_col"),
            "row_idx/col_idx must fire"
        );
        assert!(
            functions.contains(&"control_col_row"),
            "col_idx/row_idx must fire"
        );
        assert!(
            functions.contains(&"control_min_max"),
            "min_len/max_len must fire"
        );

        assert!(
            !functions.contains(&"silent_conversation"),
            "conversation_id/event_id must be silent"
        );
        assert!(
            !functions.contains(&"silent_user_order"),
            "user_id/order_id must be silent"
        );
    }

    #[test]
    fn config_allows_custom_exclusion_sets() {
        let config: ParameterMixupConfig = toml::from_str(
            r#"
            generic_nouns = ["custom_id"]
            role_pairs = [["custom_a", "custom_b"], "custom_c/custom_d"]
        "#,
        )
        .unwrap();
        assert!(config.generic_nouns.contains("custom_id"));
        assert_eq!(config.generic_nouns.len(), 1);
        assert!(config.discriminator_suffixes.contains("type"));
        assert!(config.identity_suffixes.contains("id"));
        assert!(config.meta_suffixes.contains("field"));
        assert!(config.is_role_pair("custom_a", "custom_b"));
        assert!(config.is_role_pair("custom_b", "custom_a"));
        assert!(config.is_role_pair("custom_c", "custom_d"));
        assert!(config.is_role_pair("custom_d", "custom_c"));
    }

    #[test]
    fn local_trait_signatures_are_scanned_once() {
        let actual: Vec<_> = scan_source("fixture.rs", FIXTURE, &ParameterMixupConfig::default())
            .into_iter()
            .filter(|f| matches!(f.function.as_str(), "trait_transfer" | "trait_default"))
            .map(|f| f.function)
            .collect();
        assert_eq!(actual, ["trait_transfer", "trait_default"]);
    }

    #[test]
    fn qualified_std_and_core_primitives_are_scanned() {
        let actual: Vec<_> = scan_source("fixture.rs", FIXTURE, &ParameterMixupConfig::default())
            .into_iter()
            .filter(|f| f.function.starts_with("qualified_"))
            .map(|f| (f.function, f.primitive_type))
            .collect();
        assert_eq!(
            actual,
            [
                ("qualified_string".into(), "String".into()),
                ("qualified_core".into(), "u64".into()),
                ("qualified_absolute".into(), "usize".into()),
                ("qualified_str".into(), "&str".into()),
            ]
        );
    }

    #[test]
    fn test_attributes_and_cfg_test_modules_are_exempt() {
        let actual: Vec<_> = scan_source("fixture.rs", FIXTURE, &ParameterMixupConfig::default())
            .into_iter()
            .filter(|f| {
                matches!(
                    f.function.as_str(),
                    "async_test" | "parameterized_test" | "case_test" | "cfg_test_module"
                )
            })
            .map(|f| f.function)
            .collect();
        assert_eq!(actual, Vec::<String>::new());
    }

    #[test]
    fn cfg_test_impl_block_is_exempt() {
        let src = r#"
            struct Service;
            #[cfg(test)]
            impl Service {
                fn helper(&self, from_account: u64, to_account: u64) {}
            }
        "#;
        let findings = scan_source("test.rs", src, &ParameterMixupConfig::default());
        assert!(findings.is_empty());
    }

    #[test]
    fn include_tests_retains_cfg_test_mixup() {
        let src = r#"
            #[cfg(test)]
            mod tests {
                fn test_transfer(from_account: u64, to_account: u64) {}
            }
        "#;
        let cfg = ParameterMixupConfig::default();
        let without_tests = scan_source_with_options("test.rs", src, &cfg, false);
        assert!(without_tests.is_empty());

        let with_tests = scan_source_with_options("test.rs", src, &cfg, true);
        assert_eq!(with_tests.len(), 1);
        assert_eq!(with_tests[0].function, "test_transfer");
        assert_eq!(with_tests[0].first, "from_account");
        assert_eq!(with_tests[0].second, "to_account");
    }

    #[test]
    fn cfg_all_requires_test_but_cfg_any_remains_production() {
        let src = r#"
            #[cfg(all(unix, test))]
            fn unix_test_helper(from_account: u64, to_account: u64) {}

            #[cfg(any(test, feature = "test-utils"))]
            fn any_test_helper(from_account: u64, to_account: u64) {}

            #[cfg(all(unix, feature = "foo"))]
            fn prod_all_helper(from_account: u64, to_account: u64) {}

            #[cfg(any(unix, feature = "foo"))]
            fn prod_any_helper(from_account: u64, to_account: u64) {}
        "#;
        let cfg = ParameterMixupConfig::default();
        let without_tests: Vec<_> = scan_source_with_options("test.rs", src, &cfg, false)
            .into_iter()
            .map(|f| f.function)
            .collect();
        assert_eq!(
            without_tests,
            vec!["any_test_helper", "prod_all_helper", "prod_any_helper"]
        );

        let with_tests: Vec<_> = scan_source_with_options("test.rs", src, &cfg, true)
            .into_iter()
            .map(|f| f.function)
            .collect();
        assert_eq!(
            with_tests,
            vec![
                "unix_test_helper",
                "any_test_helper",
                "prod_all_helper",
                "prod_any_helper"
            ]
        );
    }

    #[test]
    fn quickcheck_attributes_are_detected_as_test_attributes() {
        let src = r#"
            #[quickcheck]
            fn prop_transfer(from_account: u64, to_account: u64) -> bool {
                from_account == to_account
            }

            #[quickcheck_macros::quickcheck]
            fn prop_qualified_transfer(from_account: u64, to_account: u64) -> bool {
                from_account == to_account
            }

            fn prod_transfer(from_account: u64, to_account: u64) {}
        "#;
        let cfg = ParameterMixupConfig::default();
        let without_tests: Vec<_> = scan_source_with_options("test.rs", src, &cfg, false)
            .into_iter()
            .map(|f| f.function)
            .collect();
        assert_eq!(without_tests, vec!["prod_transfer"]);

        let with_tests: Vec<_> = scan_source_with_options("test.rs", src, &cfg, true)
            .into_iter()
            .map(|f| f.function)
            .collect();
        assert_eq!(
            with_tests,
            vec!["prop_transfer", "prop_qualified_transfer", "prod_transfer"]
        );
    }
}

#[cfg(test)]
mod integration_tests {
    use super::*;

    #[test]
    fn standalone_cfg_test_function_is_exempt() {
        let findings = scan_source(
            "fixture.rs",
            include_str!("../../../../../../fixtures/parameter_mixup/src/lib.rs"),
            &ParameterMixupConfig::default(),
        );
        assert!(!findings
            .iter()
            .any(|f| f.function == "standalone_test_helper"));
    }
}
