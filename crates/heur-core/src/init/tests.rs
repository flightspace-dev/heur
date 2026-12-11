use super::*;
use crate::config::{
    validate_heur_dir_files, DomainConfig, PolicyConfig, PolicyDiff, WorkspaceConfigV2,
};
use crate::metrics::assurance::{api_hygiene, guard_hazards};
use std::path::Path;

fn create_sample_workspace(root: &Path) {
    std::fs::write(
        root.join("Cargo.toml"),
        r#"[workspace]
members = ["crates/*", "app-cli"]
exclude = ["crates/ignored-tool"]
resolver = "2"
"#,
    )
    .unwrap();

    // Pure library crate
    std::fs::create_dir_all(root.join("crates/core-domain/src")).unwrap();
    std::fs::write(
        root.join("crates/core-domain/Cargo.toml"),
        "[package]\nname = \"core-domain\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(root.join("crates/core-domain/src/lib.rs"), "").unwrap();

    // Application crate with both lib and bin
    std::fs::create_dir_all(root.join("app-cli/src")).unwrap();
    std::fs::write(
        root.join("app-cli/Cargo.toml"),
        "[package]\nname = \"app-cli\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(root.join("app-cli/src/lib.rs"), "").unwrap();
    std::fs::write(root.join("app-cli/src/main.rs"), "fn main() {}\n").unwrap();

    // Binary-only crate
    std::fs::create_dir_all(root.join("crates/daemon-bin/src")).unwrap();
    std::fs::write(
        root.join("crates/daemon-bin/Cargo.toml"),
        "[package]\nname = \"daemon-bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(root.join("crates/daemon-bin/src/main.rs"), "fn main() {}\n").unwrap();

    // Excluded crate
    std::fs::create_dir_all(root.join("crates/ignored-tool/src")).unwrap();
    std::fs::write(
        root.join("crates/ignored-tool/Cargo.toml"),
        "[package]\nname = \"ignored-tool\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(root.join("crates/ignored-tool/src/lib.rs"), "").unwrap();
}

#[test]
fn workspace_initialization_requires_recognized_v2_config_file() {
    assert_eq!(CORE_CONFIG_FILES, &["domain.toml", "policy.toml"]);
    assert_eq!(RECOGNIZED_CONFIG_FILES, &["domain.toml", "policy.toml"]);

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    assert!(!is_workspace_initialized(root));

    std::fs::create_dir_all(root.join(".heur/reports")).unwrap();
    std::fs::write(root.join(".heur/baseline.json"), "{}").unwrap();
    assert!(!is_workspace_initialized(root));

    // Retired legacy v1 files do not count as initialized under schema v2.
    std::fs::write(root.join(".heur/lints.toml"), "schema_version = 1\n").unwrap();
    assert!(!is_workspace_initialized(root));

    for name in RECOGNIZED_CONFIG_FILES {
        let sub = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(sub.path().join(".heur")).unwrap();
        std::fs::write(sub.path().join(".heur").join(name), "").unwrap();
        assert!(
            is_workspace_initialized(sub.path()),
            "{name} must count as initialized"
        );
    }
}

#[test]
fn workspace_root_resolution_handles_subcrates_standalone_and_target_boundary() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path();
    create_sample_workspace(ws);

    let sub_dir = ws.join("crates/core-domain/src");
    assert_eq!(resolve_workspace_root(None, &[], &sub_dir), ws);

    let cmd = vec![
        "cargo".to_string(),
        "check".to_string(),
        "--manifest-path".to_string(),
        ws.join("app-cli/Cargo.toml").display().to_string(),
    ];
    assert_eq!(resolve_workspace_root(None, &cmd, tmp.path()), ws);

    let target_scratch = ws.join("target/scratch-test");
    std::fs::create_dir_all(&target_scratch).unwrap();
    assert_eq!(
        resolve_workspace_root(None, &[], &target_scratch),
        target_scratch
    );

    let outer = tempfile::tempdir().unwrap();
    std::fs::write(
        outer.path().join("Cargo.toml"),
        "[package]\nname = \"outer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[workspace]\n",
    )
    .unwrap();
    let nested = outer.path().join("nested-pkg");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(
        nested.join("Cargo.toml"),
        "[package]\nname = \"nested\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    assert_eq!(resolve_workspace_root(None, &[], &nested), nested);
}

#[test]
fn default_baseline_and_report_dir_resolve_from_nested_workspace_subdirs() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path();
    create_sample_workspace(ws);

    // Nested member subdirectory resolves to workspace root's `.heur/`.
    let nested_src = ws.join("crates/core-domain/src");
    assert_eq!(
        resolve_default_baseline_path(None, &[], &nested_src),
        ws.join(".heur/baseline.json")
    );
    assert_eq!(
        resolve_default_report_dir(None, &[], &nested_src),
        ws.join(".heur/reports")
    );

    // `--manifest-path` pointing at a workspace member resolves to workspace root's `.heur/`.
    let other_cwd = tempfile::tempdir().unwrap();
    let cmd = vec![
        "cargo".to_string(),
        "check".to_string(),
        "--manifest-path".to_string(),
        ws.join("app-cli/Cargo.toml").display().to_string(),
    ];
    assert_eq!(
        resolve_default_baseline_path(None, &cmd, other_cwd.path()),
        ws.join(".heur/baseline.json")
    );
    assert_eq!(
        resolve_default_report_dir(None, &cmd, other_cwd.path()),
        ws.join(".heur/reports")
    );

    // Explicit root overrides workspace discovery.
    let explicit = other_cwd.path().join("custom-root");
    assert_eq!(
        resolve_default_baseline_path(Some(&explicit), &cmd, &nested_src),
        explicit.join(".heur/baseline.json")
    );
    assert_eq!(
        resolve_default_report_dir(Some(&explicit), &cmd, &nested_src),
        explicit.join(".heur/reports")
    );

    // Excluded crate is treated as a standalone root.
    let excluded_src = ws.join("crates/ignored-tool/src");
    assert_eq!(
        resolve_default_baseline_path(None, &[], &excluded_src),
        ws.join("crates/ignored-tool/.heur/baseline.json")
    );
    assert_eq!(
        resolve_default_report_dir(None, &[], &excluded_src),
        ws.join("crates/ignored-tool/.heur/reports")
    );
}

#[test]
fn workspace_introspection_discovers_members_and_respects_exclude() {
    let tmp = tempfile::tempdir().unwrap();
    create_sample_workspace(tmp.path());

    let info = introspect_workspace(tmp.path());
    assert!(info.has_cargo_toml);
    assert!(info.is_virtual_workspace);
    assert_eq!(info.members.len(), 3);

    assert_eq!(info.members[0].package_name, "app-cli");
    assert_eq!(info.members[0].lib_crate_name.as_deref(), Some("app_cli"));
    assert!(info.members[0].has_bin);

    assert_eq!(info.members[1].package_name, "core-domain");
    assert_eq!(
        info.members[1].lib_crate_name.as_deref(),
        Some("core_domain")
    );
    assert!(!info.members[1].has_bin);

    assert_eq!(info.members[2].package_name, "daemon-bin");
    assert_eq!(info.members[2].lib_crate_name, None);
    assert!(info.members[2].has_bin);

    assert_eq!(info.app_lib_candidates().len(), 1);
    assert_eq!(
        info.app_lib_candidates()[0].lib_crate_name.as_deref(),
        Some("app_cli")
    );
    assert_eq!(info.pure_lib_crates().len(), 1);
    assert_eq!(
        info.pure_lib_crates()[0].lib_crate_name.as_deref(),
        Some("core_domain")
    );
}

#[test]
fn round_trip_v2_generated_configs_through_production_loaders() {
    for with_workspace in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        if with_workspace {
            create_sample_workspace(tmp.path());
        }
        let summary = execute_init(
            &InitOptions {
                root: Some(tmp.path().to_path_buf()),
                force: false,
                print_workspace_lints: false,
            },
            tmp.path(),
        )
        .expect("init should succeed");

        assert_eq!(
            summary.created,
            vec![".heur/domain.toml", ".heur/policy.toml"]
        );
        assert!(summary.overwritten.is_empty());
        assert!(summary.skipped.is_empty());
        assert!(is_workspace_initialized(tmp.path()));

        let heur = tmp.path().join(".heur");
        validate_heur_dir_files(&heur).expect("generated .heur/ must pass allowlist");

        let mut toml_files: Vec<String> = std::fs::read_dir(&heur)
            .unwrap()
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().to_string_lossy().into_owned();
                name.ends_with(".toml").then_some(name)
            })
            .collect();
        toml_files.sort();
        assert_eq!(toml_files, vec!["domain.toml", "policy.toml"]);

        // Validate domain.toml round-trip against DomainConfig::default_v2().
        let domain_text = std::fs::read_to_string(heur.join("domain.toml")).unwrap();
        let domain_cfg = DomainConfig::from_toml(&domain_text)
            .expect("generated domain.toml must parse and validate cleanly");
        assert_eq!(domain_cfg, DomainConfig::default_v2());
        assert!(domain_text.contains("PolicyRelaxed"), "{domain_text}");
        assert!(domain_text.contains("[diagnostic_shape]"), "{domain_text}");

        // Validate policy.toml round-trip against PolicyConfig::default_v2() and PolicySnapshot.
        let policy_text = std::fs::read_to_string(heur.join("policy.toml")).unwrap();
        let policy_cfg = PolicyConfig::from_toml(&policy_text)
            .expect("generated policy.toml must parse and validate cleanly");
        assert_eq!(policy_cfg, PolicyConfig::default_v2());
        assert_eq!(
            policy_cfg.to_snapshot(),
            PolicyConfig::default_v2().to_snapshot()
        );
        assert_eq!(
            PolicyDiff::compare(
                &PolicyConfig::default_v2().to_snapshot(),
                &policy_cfg.to_snapshot()
            ),
            PolicyDiff::Unchanged
        );
        assert!(policy_text.contains("CODEOWNERS"), "{policy_text}");
        assert!(policy_text.contains("PolicyRelaxed"), "{policy_text}");

        // Validate unified WorkspaceConfigV2::load.
        let ws_cfg = WorkspaceConfigV2::load(tmp.path())
            .expect("WorkspaceConfigV2::load must succeed on init output");
        assert!(ws_cfg.domain_present);
        assert!(ws_cfg.policy_present);
        assert_eq!(ws_cfg.domain, DomainConfig::default_v2());
        assert_eq!(ws_cfg.policy, PolicyConfig::default_v2());

        // Workspace-specific hints appear ONLY as comments when Cargo.toml exists.
        if with_workspace {
            assert!(policy_text.contains("\"app_cli\""), "{policy_text}");
            assert!(policy_text.contains("core_domain"), "{policy_text}");
            assert!(
                domain_text.contains("crates/core-domain/src/**"),
                "{domain_text}"
            );
        } else {
            assert!(policy_text.contains("\"my_app_crate\""), "{policy_text}");
            assert!(domain_text.contains("src/domain/**"), "{domain_text}");
        }
    }
}

#[test]
fn commented_examples_in_domain_toml_are_valid_schema_v2() {
    let example_prefixes = [
        "cross_boundary_peer_classes =",
        "ceremony_markers =",
        "[[peer_classes]]",
        "class =",
        "globs =",
        "[[advisory_structural_zones]]",
        "name =",
        "paths =",
        "disallowed_imports =",
        "allowed_imports =",
        "exempt_paths =",
        "[[duplication_filters]]",
        "glob =",
        "terms =",
        "[[invariant_terms]]",
        "term =",
        "weight =",
        "match_mode =",
        "[comment_rules]",
        "context_peer_classes =",
    ];

    for with_workspace in [true, false] {
        let info = if with_workspace {
            let tmp = tempfile::tempdir().unwrap();
            create_sample_workspace(tmp.path());
            introspect_workspace(tmp.path())
        } else {
            WorkspaceInfo::default()
        };
        let rendered = render_domain_toml(&info);
        let uncommented: String = rendered
            .lines()
            .map(|line| {
                if let Some(rest) = line.strip_prefix("# ") {
                    if example_prefixes.iter().any(|p| rest.starts_with(p)) {
                        return rest;
                    }
                }
                line
            })
            .collect::<Vec<_>>()
            .join("\n");

        let cfg = DomainConfig::from_toml(&uncommented).unwrap_or_else(|err| {
            panic!("uncommented domain.toml (with_workspace={with_workspace}) failed: {err}\n{uncommented}")
        });
        assert!(!cfg.peer_classes.is_empty());
        assert!(!cfg.advisory_structural_zones.is_empty());
        assert!(!cfg.duplication_filters.is_empty());
        assert_eq!(cfg.invariant_terms.len(), 2);
        assert!(!cfg.ceremony_markers.is_empty());
    }
}

#[test]
fn non_destructive_rerun_preserves_existing_and_force_overwrites() {
    let tmp = tempfile::tempdir().unwrap();
    let first = execute_init(
        &InitOptions {
            root: Some(tmp.path().to_path_buf()),
            force: false,
            print_workspace_lints: false,
        },
        tmp.path(),
    )
    .unwrap();
    assert_eq!(first.created.len(), 2);
    assert!(first.skipped.is_empty());

    let custom = "schema_version = 2\n[diagnostic_shape]\nfn_loc = 123\n";
    std::fs::write(tmp.path().join(".heur/domain.toml"), custom).unwrap();

    let second = execute_init(
        &InitOptions {
            root: Some(tmp.path().to_path_buf()),
            force: false,
            print_workspace_lints: false,
        },
        tmp.path(),
    )
    .unwrap();
    assert!(second.created.is_empty());
    assert_eq!(second.skipped.len(), 2);
    assert_eq!(
        std::fs::read_to_string(tmp.path().join(".heur/domain.toml")).unwrap(),
        custom
    );

    let forced = execute_init(
        &InitOptions {
            root: Some(tmp.path().to_path_buf()),
            force: true,
            print_workspace_lints: false,
        },
        tmp.path(),
    )
    .unwrap();
    assert!(forced.created.is_empty());
    assert_eq!(forced.overwritten.len(), 2);
    let restored = std::fs::read_to_string(tmp.path().join(".heur/domain.toml")).unwrap();
    assert!(restored.contains("fn_loc = 80"), "{restored}");
    assert_eq!(
        DomainConfig::from_toml(&restored).unwrap(),
        DomainConfig::default_v2()
    );
}

#[test]
fn plan_init_previews_changes_without_mutating_filesystem() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join(".gitignore"), "/target\n").unwrap();

    let opts = InitOptions {
        root: Some(tmp.path().to_path_buf()),
        force: false,
        print_workspace_lints: false,
    };
    let preview = plan_init(&opts, tmp.path());
    assert_eq!(
        preview.created,
        vec![".heur/domain.toml", ".heur/policy.toml"]
    );
    assert!(preview.overwritten.is_empty());
    assert!(preview.skipped.is_empty());
    assert_eq!(
        preview.gitignore,
        GitignoreOutcome::Updated(vec![".heur/out/".into(), ".heur/reports/".into()])
    );
    assert!(!tmp.path().join(".heur").exists());
    assert_eq!(
        std::fs::read_to_string(tmp.path().join(".gitignore")).unwrap(),
        "/target\n"
    );
}

#[test]
fn init_summary_explains_v2_split_and_suggests_baseline_capture() {
    let tmp = tempfile::tempdir().unwrap();
    create_sample_workspace(tmp.path());
    let opts = InitOptions {
        root: Some(tmp.path().to_path_buf()),
        force: false,
        print_workspace_lints: false,
    };
    let summary = execute_init(&opts, tmp.path()).unwrap();
    let rendered = render_init_summary(&summary, &opts);
    assert!(rendered.contains(".heur/domain.toml"), "{rendered}");
    assert!(rendered.contains(".heur/policy.toml"), "{rendered}");
    assert!(rendered.contains("CODEOWNERS"), "{rendered}");
    assert!(rendered.contains("PolicyRelaxed"), "{rendered}");
    assert!(rendered.contains("heur baseline capture"), "{rendered}");
}

#[test]
fn gitignore_hygiene_is_idempotent_and_never_creates_missing_gitignore() {
    let tmp_no = tempfile::tempdir().unwrap();
    assert_eq!(
        ensure_gitignore_hygiene(tmp_no.path()),
        GitignoreOutcome::NoGitignore
    );
    assert!(!tmp_no.path().join(".gitignore").exists());

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join(".gitignore"), "/target\n").unwrap();
    assert_eq!(
        ensure_gitignore_hygiene(tmp.path()),
        GitignoreOutcome::Updated(vec![".heur/out/".into(), ".heur/reports/".into()])
    );
    let after_first = std::fs::read_to_string(tmp.path().join(".gitignore")).unwrap();
    assert!(after_first.contains(".heur/out/\n"));
    assert!(after_first.contains(".heur/reports/\n"));
    assert_eq!(
        ensure_gitignore_hygiene(tmp.path()),
        GitignoreOutcome::AlreadyCovered
    );
    assert_eq!(
        std::fs::read_to_string(tmp.path().join(".gitignore")).unwrap(),
        after_first
    );

    let tmp_umbrella = tempfile::tempdir().unwrap();
    std::fs::write(tmp_umbrella.path().join(".gitignore"), ".heur/\n").unwrap();
    assert_eq!(
        ensure_gitignore_hygiene(tmp_umbrella.path()),
        GitignoreOutcome::AlreadyCovered
    );
}

#[test]
fn workspace_lints_snippet_is_valid_toml_and_covers_all_37_ingested_lints() {
    let snippet = render_workspace_lints_snippet();
    let parsed: toml::Value =
        toml::from_str(&snippet).expect("workspace lints snippet must be valid TOML");
    let table = parsed["workspace"]["lints"]["clippy"]
        .as_table()
        .expect("[workspace.lints.clippy] table");
    assert_eq!(table.len(), 37);
    for lint in guard_hazards::GUARD_HAZARD_LINTS
        .iter()
        .chain(api_hygiene::LINTS.iter())
        .chain(api_hygiene::DEFAULT_STYLE_LINTS.iter())
    {
        let key = lint.strip_prefix("clippy::").unwrap();
        assert_eq!(
            table.get(key).and_then(toml::Value::as_str),
            Some("warn"),
            "missing or wrong level for {key}"
        );
    }
}
