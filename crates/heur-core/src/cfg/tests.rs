use super::eval::{eval_meta, MaskScope, ProdEval};
use super::*;
use syn::parse::Parser;

#[test]
fn conservative_cfg_predicate_reduction_handles_asymmetric_forms() {
    assert!(predicate_requires_test("test", PredicateForm::Word, false));
    assert!(predicate_requires_test("all", PredicateForm::List, true));
    assert!(!predicate_requires_test("any", PredicateForm::List, true));
    assert!(!predicate_requires_test("not", PredicateForm::List, true));
    assert!(!predicate_requires_test(
        "feature",
        PredicateForm::NameValue,
        true
    ));
}

#[test]
fn production_filter_evaluates_boolean_cfg_predicates_soundly() {
    let filter = ProductionFilter::new(["dev-foo", "plane-write-guard"]);
    for (expr, expected) in [
        ("test", true),
        ("not(test)", false),
        ("not(not(test))", false),
        ("all(unix, test)", true),
        ("all(not(test), unix)", false),
        ("any(test, unix)", false),
        (r#"feature = "dev-foo""#, true),
        (r#"feature = "prod-bar""#, false),
        (r#"all(unix, feature = "dev-foo")"#, true),
        (r#"any(test, feature = "dev-foo")"#, true),
        (r#"any(test, feature = "prod-bar")"#, false),
        (
            r#"any(feature = "dev-foo", feature = "plane-write-guard")"#,
            true,
        ),
        (r#"not(feature = "dev-foo")"#, false),
        (r#"all(not(test), feature = "dev-foo")"#, true),
        (r#"all(not(test), not(feature = "dev-foo"))"#, false),
        ("all()", false),
    ] {
        let meta: syn::Meta = syn::parse_str(expr).unwrap();
        let actual = eval_meta(
            filter.dev_only_features(),
            &meta,
            MaskScope::TestAndDevFeatures,
        ) == ProdEval::AlwaysFalse;
        assert_eq!(actual, expected, "{expr}");
    }
}

#[test]
fn production_path_filters_cargo_non_production_target_dirs() {
    let filter = ProductionFilter::default();
    for non_prod in [
        "tests/integration.rs",
        "tests/common/mod.rs",
        "tests/src/main.rs",
        "crates/core/tests/api.rs",
        "benches/perf.rs",
        "crates/core/benches/perf.rs",
        "examples/demo.rs",
        "crates/core/examples/sub/demo.rs",
        r"crates\core\tests\win.rs",
        "./tests/rel.rs",
    ] {
        assert!(
            !filter.is_production_path(non_prod),
            "expected non-production: {non_prod}"
        );
    }
    for prod in [
        "src/lib.rs",
        "src/main.rs",
        "src/tests/mod.rs",
        "crates/core/src/tests/mod.rs",
        "crates/core/src/examples/helper.rs",
        "src/bin/tool.rs",
        "test.rs",
        "lib.rs",
    ] {
        assert!(
            filter.is_production_path(prod),
            "expected production: {prod}"
        );
    }
}

#[test]
fn production_path_handles_host_ancestor_test_dirs_and_cargo_roots() {
    let filter = ProductionFilter::default();

    assert!(!filter.is_production_path("tests/foo.rs"));
    assert!(!filter.is_production_path("crates/a/tests/foo.rs"));
    assert!(!filter.is_production_path("tests/fixtures/pkg/src/lib.rs"));
    assert!(filter.is_production_path("src/tests/mod.rs"));

    assert!(filter.is_production_path("/tmp/tests/repo/src/lib.rs"));
    assert!(filter.is_production_path("/tmp/tests/repo/src/tests/helper.rs"));
    assert!(!filter.is_production_path("/tmp/tests/repo/tests/it.rs"));
    assert!(filter.is_production_path("/tmp/benches/repo/src/lib.rs"));
    assert!(filter.is_production_path("/tmp/examples/repo/src/lib.rs"));

    let synthetic_root = Path::new("/tmp/tests/repo");
    assert!(filter.is_production_path_in_root(synthetic_root, "/tmp/tests/repo/src/lib.rs"));
    assert!(
        filter.is_production_path_in_root(synthetic_root, "/tmp/tests/repo/src/tests/helper.rs")
    );
    assert!(filter.is_production_path_in_root(synthetic_root, "/tmp/tests/repo/build.rs"));
    assert!(!filter.is_production_path_in_root(synthetic_root, "/tmp/tests/repo/tests/it.rs"));
    assert!(filter.is_production_path_in_root(synthetic_root, "src/lib.rs"));
    assert!(!filter.is_production_path_in_root(synthetic_root, "tests/it.rs"));
    assert!(!filter
        .is_production_path_in_root(Path::new("/repo"), "/repo/tests/fixtures/pkg/src/lib.rs"));

    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("tests/repo");
    std::fs::create_dir_all(repo.join("src/tests")).unwrap();
    std::fs::create_dir_all(repo.join("tests/fixtures/pkg/src")).unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"repo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("tests/fixtures/pkg/Cargo.toml"),
        "[package]\nname = \"pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    let lib_rs = repo.join("src/lib.rs");
    let helper_rs = repo.join("src/tests/helper.rs");
    let build_rs = repo.join("build.rs");
    let it_rs = repo.join("tests/it.rs");
    let fixture_lib_rs = repo.join("tests/fixtures/pkg/src/lib.rs");
    for file in [&lib_rs, &helper_rs, &build_rs, &it_rs, &fixture_lib_rs] {
        std::fs::write(file, "pub fn ok() {}\n").unwrap();
    }

    assert!(filter.is_production_path(&lib_rs.to_string_lossy()));
    assert!(filter.is_production_path(&helper_rs.to_string_lossy()));
    assert!(filter.is_production_path(&build_rs.to_string_lossy()));
    assert!(!filter.is_production_path(&it_rs.to_string_lossy()));
    assert!(!filter.is_production_path(&fixture_lib_rs.to_string_lossy()));

    assert!(filter.is_production_path_in_root(&repo, &lib_rs));
    assert!(filter.is_production_path_in_root(&repo, &helper_rs));
    assert!(filter.is_production_path_in_root(&repo, &build_rs));
    assert!(!filter.is_production_path_in_root(&repo, &it_rs));
    assert!(!filter.is_production_path_in_root(&repo, &fixture_lib_rs));
}

#[test]
fn target_kind_filtering_excludes_test_bench_example() {
    assert!(!ProductionFilter::is_production_target_kind("test"));
    assert!(!ProductionFilter::is_production_target_kind("bench"));
    assert!(!ProductionFilter::is_production_target_kind("example"));
    assert!(ProductionFilter::is_production_target_kind("lib"));
    assert!(ProductionFilter::is_production_target_kind("bin"));
    assert!(ProductionFilter::is_production_target_kind("proc-macro"));
}

#[test]
fn strip_masked_bytes_preserves_newlines_and_computes_production_sloc() {
    let src = "\
pub fn prod_one() {
    let x = 1;
}

#[cfg(not(test))]
pub fn prod_two() {
    let y = 2;
}

/// Doc comment on test-only helper (must be stripped too)
#[cfg(test)]
mod tests {
    #[test]
    fn unit_test() {
        let z = 3;
    }
}

#[cfg(feature = \"dev-foo\")]
pub fn dev_only_helper() {
    let d = 4;
}
";
    let filter = ProductionFilter::new(["dev-foo"]);
    let stripped = filter.strip_masked_bytes(src);
    assert_eq!(stripped.lines().count(), src.lines().count());
    assert!(stripped.contains("prod_one"));
    assert!(stripped.contains("prod_two"));
    assert!(!stripped.contains("unit_test"));
    assert!(!stripped.contains("dev_only_helper"));
    assert!(!stripped.contains("Doc comment on test-only helper"));
    assert_eq!(filter.production_sloc(src), 7);
}

#[test]
fn source_mask_distinguishes_line_and_subline_locations() {
    let src = "\
fn prod() {
    #[cfg(test)] unsafe { a(); } unsafe { b(); }
    #[cfg(test)]
    unsafe { c(); }
    #[cfg(feature = \"dev-foo\")]
    unsafe { d(); } // trailing comment
    #[cfg(not(test))]
    unsafe { e(); }
}
";
    let filter = ProductionFilter::new(["dev-foo"]);
    let mask = filter.mask_source(src);
    assert!(!mask.is_line_masked(1));
    assert!(!mask.is_line_masked(2));
    let col_a = src.lines().nth(1).unwrap().find("unsafe { a()").unwrap() + 1;
    let col_b = src.lines().nth(1).unwrap().find("unsafe { b()").unwrap() + 1;
    assert!(mask.is_location_masked_in_source(src, 2, col_a));
    assert!(!mask.is_location_masked_in_source(src, 2, col_b));
    assert!(mask.is_line_masked(3));
    assert!(mask.is_line_masked(4));
    assert!(mask.is_line_masked(5));
    assert!(mask.is_line_masked(6));
    assert!(!mask.is_line_masked(7));
    assert!(!mask.is_line_masked(8));
}

#[test]
fn cfg_expressions_require_test_conservatively() {
    let filter = ProductionFilter::default();
    for (expression, expected) in [
        ("test", true),
        ("all(test, unix)", true),
        ("any(test, unix)", false),
        ("not(test)", false),
        ("all(unix, any(test, windows))", false),
        (r#"all(unix, all(feature = "extra", test))"#, true),
        ("any(all(test, unix), windows)", false),
        ("all()", false),
    ] {
        let meta: syn::Meta = syn::parse_str(expression).unwrap();
        assert_eq!(
            eval_meta(
                filter.dev_only_features(),
                &meta,
                MaskScope::TestAndDevFeatures
            ) == ProdEval::AlwaysFalse,
            expected,
            "{expression}"
        );
    }
    let attrs = syn::Attribute::parse_outer
        .parse_str("#[cfg_attr(test, cfg(test))]")
        .unwrap();
    assert!(!attribute_requires_test(&attrs[0]));
}

#[test]
fn ranges_cover_each_supported_ancestor_without_hiding_production_neighbors() {
    let src = r#"
fn production() {
    #[cfg(test)] if true { statement(); } production_neighbor();
    #[cfg(all(test, unix))] let local = local_initializer();
    let closure = #[cfg(test)] || closure_body();
    match 0 { #[cfg(test)] 0 => arm_body(), _ => production_arm() }
    #[cfg_attr(test, allow(unused))] cfg_attr_is_production();
    #[cfg(any(test, unix))] production_any();
}
#[cfg(all(test, unix))] fn gated_item() { item_body(); }
struct Production { #[cfg(test)] field: (), production_field: () }
"#;
    let ranges = test_context_ranges(src).unwrap();
    for needle in [
        "statement()",
        "local_initializer()",
        "closure_body()",
        "arm_body()",
        "item_body()",
        "field: ()",
    ] {
        let start = src.find(needle).unwrap();
        assert!(
            ranges
                .iter()
                .any(|&(s, e)| start >= s && start + needle.len() <= e),
            "{needle}"
        );
    }
    for needle in [
        "production_neighbor()",
        "production_arm()",
        "cfg_attr_is_production()",
        "production_any()",
        "production_field",
    ] {
        let start = src.find(needle).unwrap();
        assert!(
            !ranges.iter().any(|&(s, e)| start >= s && start < e),
            "{needle}"
        );
    }
}

#[test]
fn declarations_propagate_without_names_and_keep_shared_production_files() {
    let sources = [
        (
            "src/lib.rs",
            r#"
            #[cfg(all(test, unix))] mod probe;
            #[cfg(test)] #[path = "alias/../helpers_parity.rs"] mod parity;
            #[cfg(any(test, unix))] mod conditional;
            #[cfg(test)] #[path = "shared.rs"] mod test_use;
            #[path = "shared.rs"] mod production_use;
            #[cfg(test)] mod inline { mod child; }
            #[cfg(feature = "dev-foo")] mod dev_mod;
        "#,
        ),
        ("src/probe.rs", "mod deep;"),
        ("src/probe/deep/mod.rs", "mod deeper;"),
        ("src/probe/deep/deeper.rs", "fn helper() {}"),
        ("src/helpers_parity.rs", "mod custom_child;"),
        ("src/custom_child.rs", "fn helper() {}"),
        ("src/inline/child.rs", "fn helper() {}"),
        ("src/conditional.rs", "fn helper() {}"),
        ("src/shared.rs", "mod child;"),
        ("src/child.rs", "fn helper() {}"),
        ("src/dev_mod.rs", "fn dev_helper() {}"),
    ];
    let filter = ProductionFilter::new(["dev-foo"]);
    let index = TestContextIndex::from_sources_with_filter(sources, &filter);
    for path in [
        "src/probe.rs",
        "src/probe/deep/mod.rs",
        "src/probe/deep/deeper.rs",
        "src/helpers_parity.rs",
        "src/custom_child.rs",
        "src/inline/child.rs",
        "src/dev_mod.rs",
    ] {
        assert!(index.is_test(path), "{path}");
    }
    for path in [
        "src/lib.rs",
        "src/conditional.rs",
        "src/shared.rs",
        "src/child.rs",
    ] {
        assert!(!index.is_test(path), "{path}");
    }
}

#[test]
fn partial_path_sets_read_parent_declarations_and_normalize_aliases() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    std::fs::create_dir_all(root.join("src/sub")).unwrap();
    std::fs::write(root.join("src/lib.rs"), "mod parent;").unwrap();
    std::fs::write(
        root.join("src/parent.rs"),
        r#"#[cfg(test)] #[path = "sub/../helper.rs"] mod probe;"#,
    )
    .unwrap();
    std::fs::write(root.join("src/helper.rs"), "mod nested;").unwrap();
    std::fs::write(root.join("src/nested.rs"), "fn helper() {}").unwrap();
    let paths = vec!["src/sub/../nested.rs".into(), "src/helper.rs".into()];
    let index = TestContextIndex::for_paths(&paths, root);
    assert!(index.is_test("src/nested.rs"));
    assert!(index.is_test("src/sub/../nested.rs"));
    assert!(index.is_test("src/helper.rs"));
    let compiler_index = TestContextIndex::from_root(&root.join("src/lib.rs"));
    assert!(compiler_index.is_test(&root.join("src/nested.rs").to_string_lossy()));
}
