//! Configured advisory for state names carried by open-ended strings.
use globset::{Glob, GlobSet, GlobSetBuilder};
use proc_macro2::Span;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use syn::visit::Visit;

#[derive(Debug, Default, Deserialize)]
pub struct StringlyTypedToml {
    #[serde(default)]
    pub state_terms: Vec<String>,
    #[serde(default)]
    pub exempt_paths: Vec<String>,
    #[serde(default)]
    pub exempt_derives: Vec<String>,
}

#[derive(Debug)]
pub struct StringlyTypedConfig {
    terms: BTreeSet<String>,
    paths: GlobSet,
    derives: BTreeSet<String>,
}

impl Default for StringlyTypedConfig {
    fn default() -> Self {
        Self::from_toml(StringlyTypedToml::default()).expect("empty glob set")
    }
}

impl StringlyTypedConfig {
    pub fn from_toml(raw: StringlyTypedToml) -> Result<Self, String> {
        let mut builder = GlobSetBuilder::new();
        for path in raw.exempt_paths {
            builder.add(
                Glob::new(&path)
                    .map_err(|e| format!("invalid stringly_typed exempt path {path}: {e}"))?,
            );
        }
        Ok(Self {
            terms: raw
                .state_terms
                .into_iter()
                .flat_map(|term| super::tokenize::identifier_tokens(&term))
                .collect(),
            paths: builder.build().map_err(|e| e.to_string())?,
            derives: raw.exempt_derives.into_iter().collect(),
        })
    }

    pub fn scan(&self, path: &str, source: &str) -> Vec<StringlyTypedEntry> {
        self.scan_with_options(path, source, false)
    }

    pub fn scan_with_options(
        &self,
        path: &str,
        source: &str,
        include_tests: bool,
    ) -> Vec<StringlyTypedEntry> {
        self.scan_with_filter(
            path,
            source,
            include_tests,
            &crate::cfg::ProductionFilter::default(),
        )
    }

    pub fn scan_with_filter(
        &self,
        path: &str,
        source: &str,
        include_tests: bool,
        filter: &crate::cfg::ProductionFilter,
    ) -> Vec<StringlyTypedEntry> {
        if self.terms.is_empty() || self.paths.is_match(path) {
            return Vec::new();
        }
        let Ok(file) = crate::source::parse_source_snippet(source) else {
            return Vec::new();
        };
        self.scan_ast_with_filter(path, &file, include_tests, filter)
    }

    /// Scan an already-parsed [`syn::File`] AST without re-parsing.
    pub fn scan_ast_with_filter(
        &self,
        path: &str,
        file: &syn::File,
        include_tests: bool,
        filter: &crate::cfg::ProductionFilter,
    ) -> Vec<StringlyTypedEntry> {
        if self.terms.is_empty() || self.paths.is_match(path) {
            return Vec::new();
        }
        let mut visitor = Scanner {
            config: self,
            path,
            include_tests,
            filter,
            entries: Vec::new(),
        };
        visitor.visit_file(file);
        visitor.entries
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StringlyTypedEntry {
    pub path: String,
    pub line: usize,
    pub name: String,
    pub kind: String,
    pub severity: String,
}

struct Scanner<'a> {
    config: &'a StringlyTypedConfig,
    path: &'a str,
    include_tests: bool,
    filter: &'a crate::cfg::ProductionFilter,
    entries: Vec<StringlyTypedEntry>,
}

impl Scanner<'_> {
    fn exempt_derive(&self, attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|attr| {
            if !attr.path().is_ident("derive") {
                return false;
            }
            let mut matched = false;
            // discarded-error-ok: non-list or malformed #[derive(...)] syntax simply yields no match
            let _ = attr.parse_nested_meta(|meta| {
                if let Some(last) = meta.path.segments.last() {
                    let last_name = last.ident.to_string();
                    let full = meta
                        .path
                        .segments
                        .iter()
                        .map(|part| part.ident.to_string())
                        .collect::<Vec<_>>()
                        .join("::");
                    matched |= self.config.derives.iter().any(|configured| {
                        configured == &full
                            || configured.rsplit("::").next() == Some(last_name.as_str())
                    });
                }
                Ok(())
            });
            matched
        })
    }

    fn record_named_fields(&mut self, fields: &syn::Fields) {
        if let syn::Fields::Named(fields) = fields {
            for field in &fields.named {
                if !self.include_tests && self.filter.is_dev_only_attrs(&field.attrs) {
                    continue;
                }
                if let Some(name) = &field.ident {
                    self.record(name, &field.ty, "field");
                }
            }
        }
    }

    fn record(&mut self, name: &syn::Ident, ty: &syn::Type, kind: &str) {
        if !is_string_type(ty)
            || !super::tokenize::identifier_tokens(&name.to_string())
                .iter()
                .any(|t| self.config.terms.contains(t))
        {
            return;
        }
        self.entries.push(StringlyTypedEntry {
            path: self.path.to_owned(),
            line: line(name.span()),
            name: name.to_string(),
            kind: kind.to_owned(),
            severity: "advisory".to_owned(),
        });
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
        syn::visit::visit_item_fn(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        syn::visit::visit_item_impl(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        syn::visit::visit_impl_item_fn(self, item);
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        syn::visit::visit_item_trait(self, item);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        syn::visit::visit_trait_item_fn(self, item);
    }

    fn visit_foreign_item_fn(&mut self, item: &'ast syn::ForeignItemFn) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        syn::visit::visit_foreign_item_fn(self, item);
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        if !self.exempt_derive(&item.attrs) {
            self.record_named_fields(&item.fields);
        }
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if !self.include_tests && self.filter.is_dev_only_attrs(&item.attrs) {
            return;
        }
        if !self.exempt_derive(&item.attrs) {
            for variant in &item.variants {
                if !self.include_tests && self.filter.is_dev_only_attrs(&variant.attrs) {
                    continue;
                }
                self.record_named_fields(&variant.fields);
            }
        }
    }

    fn visit_signature(&mut self, sig: &'ast syn::Signature) {
        for input in &sig.inputs {
            if let syn::FnArg::Typed(arg) = input {
                if let syn::Pat::Ident(pat) = arg.pat.as_ref() {
                    self.record(&pat.ident, &arg.ty, "parameter");
                }
            }
        }
    }
}

fn line(span: Span) -> usize {
    span.start().line
}

fn is_string_type(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Reference(r) => {
            matches!(r.elem.as_ref(), syn::Type::Path(p) if is_str_path(&p.path))
        }
        syn::Type::Path(p) => {
            let Some(segment) = p.path.segments.last() else {
                return false;
            };
            if segment.ident == "String" {
                return matches!(segment.arguments, syn::PathArguments::None);
            }
            if segment.ident != "Cow" {
                return false;
            }
            matches!(&segment.arguments, syn::PathArguments::AngleBracketed(args)
                if args.args.iter().any(|arg| matches!(arg, syn::GenericArgument::Type(syn::Type::Path(inner)) if is_str_path(&inner.path))))
        }
        _ => false,
    }
}

fn is_str_path(path: &syn::Path) -> bool {
    if path.is_ident("str") {
        return true;
    }
    let mut parts = path.segments.iter().map(|part| part.ident.to_string());
    matches!(parts.next().as_deref(), Some("std" | "core"))
        && parts.next().as_deref() == Some("primitive")
        && parts.next().as_deref() == Some("str")
        && parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_names_and_string_forms() {
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["status".into(), "state".into()],
            ..Default::default()
        })
        .unwrap();
        let src = "use std::borrow::Cow; enum Phase { Ready } struct Job { workflow_status: String, workflow_state: Phase, unrelated: String } fn run(job_state: &str, processStatus: Cow<'_, str>, other: String) {}";
        let found = config.scan("src/lib.rs", src);
        assert_eq!(
            found.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["workflow_status", "job_state", "processStatus"]
        );
        assert!(found.iter().all(|e| e.severity == "advisory"));
    }

    #[test]
    fn dto_exemptions_and_empty_default() {
        let src = "#[derive(Deserialize)] struct Request { state: String } struct Domain { state: String }";
        assert!(StringlyTypedConfig::default()
            .scan("src/model.rs", src)
            .is_empty());
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["state".into()],
            exempt_paths: vec!["src/dto/**".into()],
            exempt_derives: vec!["Deserialize".into()],
        })
        .unwrap();
        assert!(config.scan("src/dto/request.rs", src).is_empty());
        let found = config.scan("src/model.rs", src);
        assert_eq!(
            found.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["state"]
        );
    }

    #[test]
    fn enum_named_variant_fields_and_exemptions() {
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["status".into()],
            exempt_paths: vec!["src/dto/**".into()],
            exempt_derives: vec!["Deserialize".into()],
        })
        .unwrap();
        let src = "enum Cmd { UpdateStatus { status: String, other: String }, Typed { status: Phase }, Tuple(String) } #[derive(Deserialize)] enum Wire { Update { status: String } }";
        let found = config.scan("src/domain.rs", src);
        assert_eq!(
            found.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["status"]
        );
        assert_eq!(found[0].kind, "field");
        assert!(config.scan("src/dto/request.rs", src).is_empty());
    }

    #[test]
    fn qualified_primitive_str_in_references_and_cow() {
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["state".into()],
            ..Default::default()
        })
        .unwrap();
        let src = "fn f(a_state: &std::primitive::str, b_state: &core::primitive::str, c_state: std::borrow::Cow<'_, std::primitive::str>, d_state: std::borrow::Cow<'_, core::primitive::str>, e_state: &other::str) {}";
        let found = config.scan("src/lib.rs", src);
        assert_eq!(
            found.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            vec!["a_state", "b_state", "c_state", "d_state"]
        );
    }

    #[test]
    fn derive_exemption_matches_short_and_qualified_config_and_source() {
        for configured in ["Deserialize", "serde::Deserialize"] {
            let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
                state_terms: vec!["state".into()],
                exempt_derives: vec![configured.into()],
                ..Default::default()
            })
            .unwrap();
            for source_derive in ["Deserialize", "serde::Deserialize"] {
                let src = format!("#[derive({source_derive})] struct Request {{ state: String }}");
                assert!(
                    config.scan("src/request.rs", &src).is_empty(),
                    "config {configured}, source {source_derive}"
                );
            }
        }
    }

    #[test]
    fn cfg_test_module_is_skipped() {
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["status".into()],
            ..Default::default()
        })
        .unwrap();
        // Mirrors a helper function inside #[cfg(test)] mod tests accepting a `status: &str` parameter.
        let src = r#"
            pub fn set_status(prod_status: &str) {}
            #[cfg(test)]
            mod tests {
                use super::*;
                fn item(id: i32, test_item_status: &str) {}
                struct TestRecord {
                    test_record_status: String,
                }
            }
        "#;
        let found = config.scan("src/board/health.rs", src);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "prod_status");
        assert_eq!(found[0].line, 2);
        assert_eq!(found[0].kind, "parameter");
    }

    #[test]
    fn cfg_test_items_are_skipped() {
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["status".into(), "state".into()],
            ..Default::default()
        })
        .unwrap();
        let src = r#"
            #[cfg(test)]
            fn test_helper(test_fn_status: &str) {}

            #[cfg(test)]
            struct TestConfig {
                test_struct_status: String,
            }

            #[cfg(test)]
            enum TestPhase {
                Active { test_variant_state: String },
            }

            struct Production;

            #[cfg(test)]
            impl Production {
                fn helper(&self, test_impl_status: &str) {}
            }

            impl Production {
                #[cfg(test)]
                fn method_test(&self, test_method_status: &str) {}

                fn method_prod(&self, prod_method_status: &str) {}
            }
        "#;
        let found = config.scan("src/lib.rs", src);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "prod_method_status");
        assert_eq!(found[0].line, 26);
    }

    #[test]
    fn test_attribute_functions_are_skipped() {
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["status".into()],
            ..Default::default()
        })
        .unwrap();
        let src = r#"
            #[test]
            fn test_sync(test_sync_status: &str) {}

            #[tokio::test]
            async fn test_async(test_async_status: &str) {}

            #[tokio::test(flavor = "multi_thread")]
            async fn test_flavor(test_flavor_status: &str) {}

            #[rstest]
            fn test_rstest(test_rstest_status: &str) {}

            #[test_case("foo")]
            fn test_case_fn(test_case_status: &str) {}

            fn production_fn(prod_fn_status: &str) {}
        "#;
        let found = config.scan("src/lib.rs", src);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "prod_fn_status");
        assert_eq!(found[0].line, 17);
    }

    #[test]
    fn include_tests_switch_retains_test_code() {
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["status".into()],
            ..Default::default()
        })
        .unwrap();
        let src = r#"
            pub fn set_status(prod_status: &str) {}
            #[cfg(test)]
            mod tests {
                fn item(id: i32, test_mod_status: &str) {}
            }
            #[test]
            fn test_fn(test_fn_status: &str) {}
        "#;
        // Default scan (include_tests = false) skips tests
        let default_scan = config.scan("src/lib.rs", src);
        assert_eq!(default_scan.len(), 1);
        assert_eq!(default_scan[0].name, "prod_status");
        assert_eq!(default_scan[0].line, 2);

        // scan_with_options with include_tests = true includes tests
        let with_tests = config.scan_with_options("src/lib.rs", src, true);
        assert_eq!(with_tests.len(), 3);
        assert_eq!(
            with_tests
                .iter()
                .map(|e| (e.name.as_str(), e.line))
                .collect::<Vec<_>>(),
            vec![
                ("prod_status", 2),
                ("test_mod_status", 5),
                ("test_fn_status", 8)
            ]
        );
    }

    #[test]
    fn cfg_not_test_is_retained() {
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["status".into()],
            ..Default::default()
        })
        .unwrap();
        let src = r#"
            #[cfg(not(test))]
            fn prod_only(prod_only_status: &str) {}
        "#;
        let found = config.scan("src/lib.rs", src);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "prod_only_status");
        assert_eq!(found[0].line, 3);
    }

    #[test]
    fn cfg_test_trait_is_skipped() {
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["status".into()],
            ..Default::default()
        })
        .unwrap();
        let src = r#"
            #[cfg(test)]
            trait TestWorkflow {
                fn check(&self, trait_decl_status: &str);
                fn default_impl(&self, trait_default_status: String) {}
            }
        "#;
        assert!(config.scan("src/lib.rs", src).is_empty());
        assert_eq!(
            config
                .scan_with_options("src/lib.rs", src, true)
                .into_iter()
                .map(|e| e.name)
                .collect::<Vec<_>>(),
            vec!["trait_decl_status", "trait_default_status"]
        );
    }

    #[test]
    fn cfg_test_trait_item_fn_is_skipped() {
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["status".into()],
            ..Default::default()
        })
        .unwrap();
        let src = r#"
            trait Workflow {
                #[cfg(test)]
                fn test_decl(&self, test_decl_status: &str);

                #[cfg(test)]
                fn test_default(&self, test_default_status: String) {}

                fn prod_decl(&self, prod_decl_status: &str);
            }
        "#;
        let without_tests: Vec<_> = config
            .scan("src/lib.rs", src)
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(without_tests, vec!["prod_decl_status"]);

        let with_tests: Vec<_> = config
            .scan_with_options("src/lib.rs", src, true)
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(
            with_tests,
            vec![
                "test_decl_status",
                "test_default_status",
                "prod_decl_status"
            ]
        );
    }

    #[test]
    fn cfg_test_foreign_item_fn_is_skipped() {
        let config = StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["status".into()],
            ..Default::default()
        })
        .unwrap();
        let src = r#"
            extern "C" {
                #[cfg(test)]
                fn ffi_test_hook(ffi_test_status: &str);

                fn ffi_prod_hook(ffi_prod_status: &str);
            }
        "#;
        let without_tests: Vec<_> = config
            .scan("src/lib.rs", src)
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(without_tests, vec!["ffi_prod_status"]);

        let with_tests: Vec<_> = config
            .scan_with_options("src/lib.rs", src, true)
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(with_tests, vec!["ffi_test_status", "ffi_prod_status"]);
    }
}
