use super::*;

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[test]
fn module_candidate_paths() {
    let mut ext = Externs::new();
    ext.insert("my_pkg".to_string(), 7);
    let c =
        |p: &[&str], lc: bool, m: &[&str]| module_candidates(&s(p), lc, &s(m), 1, Some(9), &ext);
    assert_eq!(c(&["crate"], false, &["a", "b"]), vec![(1, s(&[]))]);
    assert_eq!(
        c(&["super", "super"], false, &["a", "b"]),
        vec![(1, s(&[]))]
    );
    assert_eq!(c(&["super"], false, &["a", "b"]), vec![(1, s(&["a"]))]);
    assert_eq!(c(&["super"], false, &[]), vec![]);
    assert_eq!(
        c(&["$crate", "util"], false, &["a"]),
        vec![(9, s(&["util"]))]
    );
    assert_eq!(c(&["std"], false, &[]), vec![(1, s(&["std"]))]);
    assert_eq!(
        c(&["my_pkg"], false, &[]),
        vec![(1, s(&["my_pkg"])), (7, s(&[]))]
    );
    assert_eq!(c(&["my_pkg"], true, &[]), vec![(7, s(&[]))]);
    assert_eq!(c(&["crate"], true, &[]), vec![]);
}

#[test]
fn cargo_crate_root_shapes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("pkg")).unwrap();
    std::fs::write(dir.path().join("pkg/Cargo.toml"), "[package]\n").unwrap();
    let root = |p: &str| is_cargo_crate_root(&normalize(Path::new(p)), dir.path());
    for p in [
        "pkg/src/lib.rs",
        "pkg/src/main.rs",
        "pkg/src/bin/tool.rs",
        "pkg/src/bin/tool/main.rs",
        "pkg/examples/demo.rs",
        "pkg/examples/demo/main.rs",
        "pkg/tests/it.rs",
        "pkg/tests/it/main.rs",
        "pkg/benches/b.rs",
    ] {
        assert!(root(p), "{p} is a crate root");
    }
    for p in [
        "pkg/src/util.rs",
        "pkg/src/bin/tool/util.rs",
        "pkg/tests/common/mod.rs",
    ] {
        assert!(!root(p), "{p} is not a crate root");
    }
    assert!(!root("other/src/lib.rs"), "no Cargo.toml, no Cargo context");
}

#[test]
fn lib_crate_name_normalises_dashes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("a")).unwrap();
    std::fs::write(
        dir.path().join("a/Cargo.toml"),
        "[package]\nname = \"my-pkg\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.path().join("b")).unwrap();
    std::fs::write(
        dir.path().join("b/Cargo.toml"),
        "[package]\nname = \"b-pkg\"\n[lib]\nname = \"b_lib\"\n",
    )
    .unwrap();
    assert_eq!(
        lib_crate_name(dir.path(), &s(&["a"])).as_deref(),
        Some("my_pkg")
    );
    assert_eq!(
        lib_crate_name(dir.path(), &s(&["b"])).as_deref(),
        Some("b_lib")
    );
}

#[test]
fn lib_crate_name_warns_on_malformed_manifest() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("bad")).unwrap();
    let manifest_path = dir.path().join("bad/Cargo.toml");
    std::fs::write(&manifest_path, "[package\nname = \"unclosed\"\n").unwrap();

    let err = parse_manifest_table(&manifest_path).expect_err("malformed TOML must fail");
    assert!(
        err.starts_with("heur: failed to parse manifest "),
        "unexpected diagnostic: {err}"
    );
    assert!(
        err.contains(&manifest_path.display().to_string()),
        "diagnostic should name manifest path: {err}"
    );
    assert_eq!(lib_crate_name(dir.path(), &s(&["bad"])), None);
}

#[test]
fn normalize_folds_parent_dirs() {
    assert_eq!(normalize(Path::new("./src/a/../b.rs")), s(&["src", "b.rs"]));
    assert_eq!(normalize(Path::new("../x.rs")), s(&["..", "x.rs"]));
}
