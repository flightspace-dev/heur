use super::{
    MeasurementState, SkipReason, SourceCacheOptions, SourcePathRole, WorkspaceSourceCache,
    MAX_SOURCE_FILE_BYTES,
};
use crate::cfg::ProductionFilter;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn write_bytes(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
}

fn create_minimal_cargo_crate(dir: &Path, name: &str) {
    write_file(
        &dir.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n"
        ),
    );
}

#[test]
fn single_metadata_and_single_parse_across_repeated_multi_pass_reads() {
    let tmp = TempDir::new().unwrap();
    create_minimal_cargo_crate(tmp.path(), "sample-crate");
    write_file(
        &tmp.path().join("src/lib.rs"),
        "pub mod alpha;\npub mod beta;\npub fn root() -> usize { 1 }\n",
    );
    write_file(
        &tmp.path().join("src/alpha.rs"),
        "pub fn a() -> usize { 2 }\n",
    );
    write_file(
        &tmp.path().join("src/beta.rs"),
        "pub fn b() -> usize { 3 }\n",
    );
    write_file(
        &tmp.path().join("src/main.rs"),
        "fn main() { let _ = sample_crate::root(); }\n",
    );
    write_file(
        &tmp.path().join("tests/it.rs"),
        "#[test]\nfn works() { assert_eq!(sample_crate::root(), 1); }\n",
    );

    let cache = WorkspaceSourceCache::load(tmp.path());
    assert!(cache.has_cargo_metadata());
    assert!(!cache.is_degraded());
    assert_eq!(cache.measurement_state(), MeasurementState::Measured);
    assert_eq!(cache.files().len(), 5);
    assert_eq!(cache.files_measured(), 5);
    assert_eq!(cache.files_total(), 5);

    let initial_stats = cache.stats();
    assert_eq!(initial_stats.metadata_calls, 1);
    assert_eq!(initial_stats.file_reads, 5);
    assert_eq!(initial_stats.syn_parse_calls, 5);

    // Simulate 5 independent passes reading parsed ASTs and source text for every file.
    for _pass in 0..5 {
        for cached in cache.files() {
            let ast1 = cache.parsed(&cached.relative_path).unwrap();
            let ast2 = cached.parsed().unwrap();
            assert!(Arc::ptr_eq(&ast1, &ast2));

            let src1 = cache.source(&cached.relative_path).unwrap();
            let src2 = cached.source();
            assert!(Arc::ptr_eq(&src1, &src2));
        }
        let _reachable = cache.reachable_target_files();
        let _prod_reachable = cache.reachable_production_target_files();
    }

    let final_stats = cache.stats();
    assert_eq!(final_stats.metadata_calls, 1);
    assert_eq!(final_stats.file_reads, 5);
    assert_eq!(final_stats.syn_parse_calls, 5);

    assert!(cache
        .workspace_crates()
        .contains(&"sample_crate".to_string()));
    assert!(cache
        .cargo_target_roots()
        .iter()
        .any(|t| t.relative_src_path == "src/lib.rs" && t.is_library()));
    assert!(cache
        .cargo_target_roots()
        .iter()
        .any(|t| t.relative_src_path == "src/main.rs" && t.is_production()));
    assert!(cache
        .cargo_target_roots()
        .iter()
        .any(|t| t.relative_src_path == "tests/it.rs" && !t.is_production()));

    assert_eq!(
        cache.get("src/lib.rs").unwrap().path_role,
        SourcePathRole::Production
    );
    assert_eq!(
        cache.get("tests/it.rs").unwrap().path_role,
        SourcePathRole::Test
    );
    assert!(!cache.get("tests/it.rs").unwrap().is_production_path);
    assert!(cache.get("src/lib.rs").unwrap().is_production_path);
    assert!(cache
        .get("src/lib.rs")
        .unwrap()
        .is_production_for(&ProductionFilter::default()));
    assert!(!cache
        .get("tests/it.rs")
        .unwrap()
        .is_production_for(&ProductionFilter::default()));

    // SLOC index matches per-file SLOC sums.
    let sum_sloc: u64 = cache.files().iter().map(|f| f.sloc as u64).sum();
    assert_eq!(cache.sloc_index().total(), sum_sloc);
    assert_eq!(cache.sloc_index().get("src/alpha.rs"), Some(1));
}

#[test]
fn skips_oversized_generated_parse_error_and_invalid_utf8_as_degraded() {
    let tmp = TempDir::new().unwrap();
    create_minimal_cargo_crate(tmp.path(), "degraded-demo");

    // 1. Valid file
    write_file(
        &tmp.path().join("src/lib.rs"),
        "pub fn ok() -> u32 { 42 }\n",
    );

    // 2. Oversized file (> 2 MiB): must be skipped BEFORE reading or parsing.
    let mut oversized = String::from("pub fn huge() {}\n// ");
    oversized.push_str(&"x".repeat(MAX_SOURCE_FILE_BYTES + 16));
    assert!(oversized.len() > MAX_SOURCE_FILE_BYTES);
    write_file(&tmp.path().join("src/huge.rs"), &oversized);

    // 3. @generated file: read to inspect header, then skipped before parsing.
    write_file(
        &tmp.path().join("src/gen.rs"),
        "// @generated by protobuf\npub fn generated() {}\n",
    );

    // 4. Parse error file: read and syn::parse_file attempted, then skipped cleanly.
    write_file(&tmp.path().join("src/broken.rs"), "pub fn broken( { ???\n");

    // 5. Invalid UTF-8 file: read fails cleanly as ReadError.
    write_bytes(
        &tmp.path().join("src/non_utf8.rs"),
        &[0xff, 0xfe, 0x00, 0x80],
    );

    let cache = WorkspaceSourceCache::load(tmp.path());
    assert!(cache.is_degraded());
    assert!(cache.measurement_state().is_degraded());
    assert_eq!(cache.files_measured(), 1);
    assert_eq!(cache.skipped_files().len(), 4);
    assert_eq!(cache.files_total(), 5);
    assert!(cache.get("src/lib.rs").is_some());
    assert!(cache.get("src/huge.rs").is_none());
    assert!(cache.get("src/gen.rs").is_none());
    assert!(cache.get("src/broken.rs").is_none());
    assert!(cache.get("src/non_utf8.rs").is_none());

    // Oversized file was NOT read; generated & invalid UTF-8 were NOT parsed.
    let stats = cache.stats();
    assert_eq!(stats.metadata_calls, 1);
    assert_eq!(stats.file_reads, 4); // lib.rs, gen.rs, broken.rs, non_utf8.rs (NOT huge.rs)
    assert_eq!(stats.syn_parse_calls, 2); // lib.rs + broken.rs only

    let skip_reason = |rel: &str| {
        cache
            .skipped_files()
            .iter()
            .find(|s| s.relative_path == rel)
            .map(|s| &s.reason)
            .unwrap_or_else(|| panic!("expected {rel} in skipped_files"))
    };

    assert!(matches!(
        skip_reason("src/huge.rs"),
        SkipReason::TooLarge { bytes, limit }
            if *bytes > MAX_SOURCE_FILE_BYTES as u64 && *limit == MAX_SOURCE_FILE_BYTES as u64
    ));
    assert_eq!(skip_reason("src/gen.rs"), &SkipReason::Generated);
    assert!(matches!(
        skip_reason("src/broken.rs"),
        SkipReason::ParseError { .. }
    ));
    assert!(matches!(
        skip_reason("src/non_utf8.rs"),
        SkipReason::ReadError { .. }
    ));

    if let MeasurementState::Degraded { reason } = cache.measurement_state() {
        assert!(reason.contains("oversized"), "got: {reason}");
        assert!(reason.contains("generated"), "got: {reason}");
        assert!(reason.contains("unreadable"), "got: {reason}");
        assert!(reason.contains("parse-error"), "got: {reason}");
    } else {
        panic!("expected Degraded measurement state");
    }

    assert_eq!(
        cache.skipped_file_paths(),
        vec![
            "src/broken.rs".to_string(),
            "src/gen.rs".to_string(),
            "src/huge.rs".to_string(),
            "src/non_utf8.rs".to_string(),
        ]
    );
}

#[test]
fn size_limit_allows_exact_boundary_and_skips_one_byte_over() {
    let tmp = TempDir::new().unwrap();
    let exact = "fn a() {}\n".repeat(6); // 60 bytes
    let over = format!("{exact} "); // 61 bytes
    write_file(&tmp.path().join("src/exact.rs"), &exact);
    write_file(&tmp.path().join("src/over.rs"), &over);

    let cache = WorkspaceSourceCache::load_with_options(
        tmp.path(),
        SourceCacheOptions {
            max_file_bytes: exact.len(),
            use_cargo_metadata: false,
            cargo_command: None,
        },
    );

    assert!(cache.get("src/exact.rs").is_some());
    assert!(cache.get("src/over.rs").is_none());
    assert_eq!(cache.skipped_files().len(), 1);
    assert!(matches!(
        cache.skipped_files()[0].reason,
        SkipReason::TooLarge { bytes, limit } if bytes == 61 && limit == 60
    ));
}

#[test]
fn reachable_target_files_walks_mod_graph_and_excludes_include_str_only_files() {
    let tmp = TempDir::new().unwrap();
    create_minimal_cargo_crate(tmp.path(), "reachability-demo");

    write_file(
        &tmp.path().join("src/lib.rs"),
        r#"
mod alpha;
mod nested;
#[path = "custom/entry.rs"]
mod custom_mod;
#[cfg(windows)]
mod platform;

mod inline_container {
    mod child;
}

pub const INCLUDED_AS_TEXT: &str = include_str!("data_only.rs");
pub fn root() -> usize { INCLUDED_AS_TEXT.len() }
"#,
    );
    write_file(&tmp.path().join("src/alpha.rs"), "pub mod beta;\n");
    write_file(
        &tmp.path().join("src/alpha/beta.rs"),
        "pub fn beta() -> u32 { 1 }\n",
    );
    write_file(&tmp.path().join("src/nested/mod.rs"), "pub mod leaf;\n");
    write_file(
        &tmp.path().join("src/nested/leaf.rs"),
        "pub fn leaf() -> u32 { 2 }\n",
    );
    write_file(&tmp.path().join("src/custom/entry.rs"), "pub mod sub;\n");
    write_file(
        &tmp.path().join("src/custom/sub.rs"),
        "pub fn sub() -> u32 { 3 }\n",
    );
    write_file(
        &tmp.path().join("src/platform.rs"),
        "pub fn windows_only() {}\n",
    );
    write_file(
        &tmp.path().join("src/inline_container/child.rs"),
        "pub fn child() {}\n",
    );
    // Valid Rust files that are NOT declared via `mod` anywhere.
    write_file(
        &tmp.path().join("src/data_only.rs"),
        "pub fn template_text() {}\n",
    );
    write_file(
        &tmp.path().join("src/orphan.rs"),
        "pub fn unreferenced() {}\n",
    );
    // Integration test target root with its own helper and an include_str! reference.
    write_file(
        &tmp.path().join("tests/integration.rs"),
        "mod helper;\nconst RAW: &str = include_str!(\"../src/data_only.rs\");\n#[test]\nfn t() { let _ = (helper::v(), RAW.len()); }\n",
    );
    write_file(
        &tmp.path().join("tests/helper.rs"),
        "pub fn v() -> usize { 7 }\n",
    );

    let cache = WorkspaceSourceCache::load(tmp.path());
    let parses_before = cache.stats().syn_parse_calls;

    let reachable = cache.reachable_target_files();
    let prod_reachable = cache.reachable_production_target_files();

    // Walking the module graph must NOT re-parse any files.
    assert_eq!(cache.stats().syn_parse_calls, parses_before);

    let expected_all: BTreeSet<String> = [
        "src/lib.rs",
        "src/alpha.rs",
        "src/alpha/beta.rs",
        "src/nested/mod.rs",
        "src/nested/leaf.rs",
        "src/custom/entry.rs",
        "src/custom/sub.rs",
        "src/platform.rs",
        "src/inline_container/child.rs",
        "tests/integration.rs",
        "tests/helper.rs",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(reachable, expected_all);
    assert!(!reachable.contains("src/data_only.rs"));
    assert!(!reachable.contains("src/orphan.rs"));

    let expected_prod: BTreeSet<String> = [
        "src/lib.rs",
        "src/alpha.rs",
        "src/alpha/beta.rs",
        "src/nested/mod.rs",
        "src/nested/leaf.rs",
        "src/custom/entry.rs",
        "src/custom/sub.rs",
        "src/platform.rs",
        "src/inline_container/child.rs",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(prod_reachable, expected_prod);
}

#[test]
fn reachable_target_files_terminates_on_cyclic_path_attributes() {
    let tmp = TempDir::new().unwrap();
    write_file(
        &tmp.path().join("src/lib.rs"),
        "#[path = \"a.rs\"]\nmod a;\n",
    );
    write_file(
        &tmp.path().join("src/a.rs"),
        "#[path = \"lib.rs\"]\nmod back;\n",
    );

    let cache = WorkspaceSourceCache::load_directory(tmp.path());
    let reachable = cache.reachable_target_files();
    assert!(reachable.contains("src/lib.rs"));
    assert!(reachable.contains("src/a.rs"));
}

#[test]
fn standalone_directory_fallback_works_without_cargo_toml() {
    let tmp = TempDir::new().unwrap();
    write_file(
        &tmp.path().join("src/lib.rs"),
        "mod helper;\nconst RAW: &str = include_str!(\"template.rs\");\n",
    );
    write_file(&tmp.path().join("src/helper.rs"), "pub fn h() {}\n");
    write_file(&tmp.path().join("src/template.rs"), "pub fn t() {}\n");
    write_file(&tmp.path().join("target/debug/skip.rs"), "fn skip() {}\n");

    let cache = WorkspaceSourceCache::load(tmp.path());
    assert!(!cache.has_cargo_metadata());
    assert_eq!(cache.stats().metadata_calls, 0);
    assert_eq!(cache.stats().file_reads, 3);
    assert_eq!(cache.stats().syn_parse_calls, 3);
    assert!(cache.workspace_crates().is_empty());
    assert!(cache.cargo_target_roots().is_empty());
    assert!(!cache.is_degraded());
    assert!(cache.get("target/debug/skip.rs").is_none());

    let reachable = cache.reachable_target_files();
    assert!(reachable.contains("src/lib.rs"));
    assert!(reachable.contains("src/helper.rs"));
    assert!(!reachable.contains("src/template.rs"));
}

#[test]
fn extracts_out_of_workspace_path_dependency_roots() {
    let tmp = TempDir::new().unwrap();
    let dep_dir = tmp.path().join("ext-dep");
    let app_dir = tmp.path().join("app");

    create_minimal_cargo_crate(&dep_dir, "ext-dep");
    write_file(
        &dep_dir.join("src/lib.rs"),
        "pub fn dep_fn() -> u32 { 1 }\n",
    );

    write_file(
        &app_dir.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\next-dep = { path = \"../ext-dep\" }\n\n[workspace]\n",
    );
    write_file(
        &app_dir.join("src/lib.rs"),
        "pub fn use_dep() -> u32 { ext_dep::dep_fn() }\n",
    );

    let cache = WorkspaceSourceCache::load(&app_dir);
    assert!(cache.has_cargo_metadata());
    assert_eq!(cache.stats().metadata_calls, 1);

    let expected_dep = fs::canonicalize(&dep_dir).unwrap();
    let actual_deps: Vec<_> = cache
        .path_dependency_roots()
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    assert_eq!(actual_deps, vec![expected_dep]);
}

#[test]
fn path_normalization_and_drop_parsed_asts_preserve_source_and_sloc() {
    let tmp = TempDir::new().unwrap();
    write_file(
        &tmp.path().join("src/lib.rs"),
        "pub fn keep() -> usize {\n    123\n}\n",
    );

    let mut cache = WorkspaceSourceCache::load_directory(tmp.path());
    let abs = tmp.path().join("src/lib.rs");
    assert!(cache.get("src/lib.rs").is_some());
    assert!(cache.get("./src/lib.rs").is_some());
    assert!(cache.get(r"src\lib.rs").is_some());
    assert!(cache.get("src/nested/../lib.rs").is_some());
    assert!(cache.get(&abs.to_string_lossy()).is_some());
    assert!(cache.parsed("src/lib.rs").is_some());

    cache.drop_parsed_asts();
    assert!(cache.parsed("src/lib.rs").is_none());
    assert!(cache.source("src/lib.rs").is_some());
    assert_eq!(cache.sloc_index().get("src/lib.rs"), Some(3));
}

#[test]
fn loads_real_heur_workspace_with_single_metadata_and_single_parse_per_file() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let cache = WorkspaceSourceCache::load(repo_root);
    assert!(cache.has_cargo_metadata());
    assert!(
        cache
            .skipped_files()
            .iter()
            .all(|s| matches!(s.reason, SkipReason::Generated)),
        "unexpected non-generated skips: {:?}",
        cache.skipped_files()
    );
    assert_eq!(cache.stats().metadata_calls, 1);
    assert_eq!(cache.stats().syn_parse_calls, cache.files_measured());
    assert!(cache.workspace_crates().contains(&"heur_core".to_string()));
    assert!(cache.workspace_crates().contains(&"heur".to_string()));
    assert!(cache.workspace_crates().contains(&"heur_hir".to_string()));
    assert!(cache.get("crates/heur-core/src/lib.rs").is_some());
    assert!(cache.get("crates/heur-core/src/source/mod.rs").is_some());
    // Non-member fixture crates under `fixtures/` are not part of workspace_members.
    assert!(cache
        .files()
        .iter()
        .all(|f| !f.relative_path.starts_with("fixtures/")));

    let before = cache.stats().syn_parse_calls;
    for _ in 0..5 {
        assert!(cache.parsed("crates/heur-core/src/lib.rs").is_some());
        assert!(cache.parsed("crates/heur-core/src/source/mod.rs").is_some());
    }
    let reachable = cache.reachable_production_target_files();
    assert!(reachable.contains("crates/heur-core/src/lib.rs"));
    assert!(reachable.contains("crates/heur-core/src/source/mod.rs"));
    assert_eq!(cache.stats().syn_parse_calls, before);
}

#[test]
fn cargo_metadata_failure_on_manifest_directory_marks_cache_degraded() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp.path().join("Cargo.toml"), "[package\nnot valid toml");
    write_file(&tmp.path().join("src/lib.rs"), "pub fn ok() {}\n");

    let cache = WorkspaceSourceCache::load(tmp.path());
    assert!(!cache.has_cargo_metadata());
    assert_eq!(cache.stats().metadata_calls, 1);
    assert!(
        cache.metadata_error().is_some(),
        "expected metadata_error on broken Cargo.toml"
    );
    assert!(cache.is_degraded());
    assert!(cache.measurement_state().is_degraded());
    if let MeasurementState::Degraded { reason } = cache.measurement_state() {
        assert!(reason.contains("cargo metadata failed"), "got: {reason}");
    } else {
        panic!("expected Degraded measurement state");
    }
    // Source walk still recovers files cleanly without panicking.
    assert!(cache.get("src/lib.rs").is_some());
}

#[cfg(unix)]
#[test]
fn walk_refuses_symlinked_directory_escaping_workspace_root() {
    use std::os::unix::fs::symlink;

    let ws = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    write_file(&ws.path().join("src/lib.rs"), "pub fn inside() {}\n");
    write_file(&outside.path().join("secret.rs"), "pub fn escaped() {}\n");

    symlink(outside.path(), ws.path().join("src/escape_link")).unwrap();
    symlink(
        outside.path().join("secret.rs"),
        ws.path().join("src/escape_file.rs"),
    )
    .unwrap();

    let cache = WorkspaceSourceCache::load_directory(ws.path());
    assert!(cache.get("src/lib.rs").is_some());
    assert!(
        cache
            .files()
            .iter()
            .all(|f| !f.relative_path.contains("secret.rs")
                && !f.relative_path.contains("escape_link")
                && !f.relative_path.contains("escape_file.rs")),
        "symlinks escaping workspace_root must not be walked: {:?}",
        cache.files()
    );
}

#[cfg(unix)]
#[test]
fn walk_records_unreadable_directory_as_read_error() {
    use std::os::unix::fs::PermissionsExt;

    let ws = TempDir::new().unwrap();
    write_file(&ws.path().join("src/lib.rs"), "pub fn inside() {}\n");
    let locked_dir = ws.path().join("src/locked");
    write_file(&locked_dir.join("hidden.rs"), "pub fn hidden() {}\n");

    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let can_still_read = fs::read_dir(&locked_dir).is_ok();
    let cache = WorkspaceSourceCache::load_directory(ws.path());
    // Restore permissions immediately so tempdir cleanup succeeds.
    let _ = fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o755));

    if !can_still_read {
        assert!(cache.is_degraded());
        assert!(
            cache.skipped_files().iter().any(|s| {
                s.relative_path == "src/locked" && matches!(s.reason, SkipReason::ReadError { .. })
            }),
            "expected src/locked ReadError in skipped_files, got: {:?}",
            cache.skipped_files()
        );
    }
}
