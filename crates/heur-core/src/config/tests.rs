use super::*;
use crate::catalog::{ClippyIngestLintError, DetectorCatalog, Tier};

#[test]
fn domain_minimal_v2_matches_default() {
    let parsed = DomainConfig::from_toml("schema_version = 2\n").expect("minimal domain.toml");
    assert_eq!(parsed, DomainConfig::default_v2());
    assert_eq!(parsed.diagnostic_shape.file_loc, 500);
    assert_eq!(parsed.diagnostic_shape.fn_loc, 80);
    assert_eq!(parsed.diagnostic_shape.nesting, 4);
}

#[test]
fn domain_full_round_trip_and_bridges() {
    let toml = r#"
schema_version = 2
cross_boundary_peer_classes = ["authority", "storage"]
ceremony_markers = [".as_object()", "std::env::var("]

[[peer_classes]]
class = "authority"
globs = ["crates/core/src/**"]

[[peer_classes]]
class = "boundary"
globs = ["crates/cli/src/**"]

[[advisory_structural_zones]]
name = "core_isolation"
paths = ["crates/core/src/**"]
disallowed_imports = ["rusqlite::*"]
allowed_imports = ["rusqlite::Error"]
exempt_paths = ["crates/core/src/adapter/**"]

[[duplication_filters]]
glob = "crates/cli/src/**"
terms = ["clap", "subcommand"]

[[invariant_terms]]
term = "GateVerdict"
weight = 1.5
match_mode = "identifier"

[[invariant_terms]]
term = "apply_changeset"
weight = 1.2
match_mode = "token"

[[invariant_terms]]
term = "raw-substr"
match_mode = "substring"

[comment_rules]
terms = ["must", "fail-closed", "invariant"]
context_peer_classes = ["authority", "storage"]

[diagnostic_shape]
file_loc = 600
fn_loc = 100
nesting = 5
"#;

    let cfg = DomainConfig::from_toml(toml).expect("valid full domain.toml");
    assert_eq!(cfg.peer_classes.len(), 2);
    assert_eq!(cfg.advisory_structural_zones.len(), 1);
    assert_eq!(cfg.duplication_filters.len(), 1);
    assert_eq!(cfg.invariant_terms.len(), 3);
    assert_eq!(cfg.invariant_terms[2].weight, 1.0);
    assert_eq!(cfg.ceremony_markers.len(), 2);
    assert_eq!(cfg.diagnostic_shape.file_loc, 600);
    assert_eq!(cfg.diagnostic_shape.fn_loc, 100);
    assert_eq!(cfg.diagnostic_shape.nesting, 5);

    // JSON round-trip
    let json = serde_json::to_string(&cfg).expect("serialize DomainConfig");
    let back: DomainConfig = serde_json::from_str(&json).expect("deserialize DomainConfig");
    assert_eq!(back, cfg);

    // Bridge helpers execute cleanly and preserve semantics.
    let classifier = cfg.to_peer_classifier().expect("peer classifier");
    assert_eq!(classifier.classify("crates/core/src/lib.rs"), "authority");
    assert_eq!(classifier.classify("crates/cli/src/main.rs"), "boundary");
    assert_eq!(classifier.classify("crates/other/src/lib.rs"), "core");

    let invariants = cfg.to_invariant_counter().expect("invariant counter");
    assert!(!invariants.is_empty());
    let (hits, weighted) = invariants.count("fn check(v: GateVerdict) { apply_changeset(); }");
    assert_eq!(hits.get("GateVerdict"), Some(&1));
    assert_eq!(hits.get("apply_changeset"), Some(&1));
    assert!((weighted - 2.7).abs() < 1e-9);

    let ceremony = cfg.to_ceremony_counter().expect("ceremony counter");
    assert!(!ceremony.is_empty());

    let _comments = cfg.to_comment_analyzer().expect("comment analyzer");

    let structural = cfg.to_structural_config().expect("structural config");
    assert_eq!(structural.rules.len(), 1);
    assert_eq!(structural.rules[0].name, "core_isolation");

    let semantic = cfg.to_semantic_config().expect("semantic config");
    assert!(semantic.is_cross_boundary_peer_class("storage"));
    assert!(!semantic.is_cross_boundary_peer_class("boundary"));

    assert_eq!(cfg.diagnostic_shape.file_loc, 600);
    assert_eq!(cfg.diagnostic_shape.fn_loc, 100);
    assert_eq!(cfg.diagnostic_shape.nesting, 5);
}

#[test]
fn domain_rejects_schema_skew_unknown_fields_and_invalid_values() {
    // Missing schema_version
    assert!(matches!(
        DomainConfig::from_toml("[diagnostic_shape]\nfile_loc = 500\n"),
        Err(ConfigError::Parse { .. })
    ));

    // Schema skew (1 and 3)
    assert!(matches!(
        DomainConfig::from_toml("schema_version = 1\n"),
        Err(ConfigError::SchemaVersion {
            got: 1,
            want: 2,
            ..
        })
    ));
    assert!(matches!(
        DomainConfig::from_toml("schema_version = 3\n"),
        Err(ConfigError::SchemaVersion {
            got: 3,
            want: 2,
            ..
        })
    ));

    // Malformed TOML
    assert!(matches!(
        DomainConfig::from_toml("schema_version = [unclosed"),
        Err(ConfigError::Parse { .. })
    ));

    // Unknown top-level fields (including retired v1 detector-math tables)
    for bad_toml in [
        "schema_version = 2\nunknown_field = 1\n",
        "schema_version = 2\n[weights]\nfn_loc_warn = 0.5\n",
        "schema_version = 2\n[embeddings]\nenabled = true\n",
        "schema_version = 2\n[comment_rules]\ndoc_weight = 1.5\n",
        "schema_version = 2\n[diagnostic_shape]\nactionable_weight_floor = 20\n",
        "schema_version = 2\n[[peer_classes]]\nclass = \"a\"\nglobs = [\"**\"]\nallowance = 3.0\n",
        "schema_version = 2\n[[advisory_structural_zones]]\nname = \"z\"\npaths = [\"**\"]\ndisallowed_imports = [\"a::*\"]\nextra = true\n",
        "schema_version = 2\n[[duplication_filters]]\nglob = \"**\"\nterms = [\"a\"]\nextra = true\n",
        "schema_version = 2\n[[invariant_terms]]\nterm = \"Foo\"\nextra = true\n",
    ] {
        assert!(
            matches!(DomainConfig::from_toml(bad_toml), Err(ConfigError::Parse { .. })),
            "expected unknown-field rejection for:\n{bad_toml}"
        );
    }

    // Invalid globs
    for bad_glob_toml in [
        "schema_version = 2\n[[peer_classes]]\nclass = \"a\"\nglobs = [\"[unclosed\"]\n",
        "schema_version = 2\n[[advisory_structural_zones]]\nname = \"z\"\npaths = [\"[bad\"]\ndisallowed_imports = [\"sqlx::*\"]\n",
        "schema_version = 2\n[[advisory_structural_zones]]\nname = \"z\"\npaths = [\"src/**\"]\ndisallowed_imports = [\"sqlx::*\"]\nexempt_paths = [\"[bad\"]\n",
        "schema_version = 2\n[[duplication_filters]]\nglob = \"[bad\"\nterms = [\"foo\"]\n",
    ] {
        assert!(
            matches!(
                DomainConfig::from_toml(bad_glob_toml),
                Err(ConfigError::InvalidGlob { .. })
            ),
            "expected InvalidGlob for:\n{bad_glob_toml}"
        );
    }

    // Diagnostic shape thresholds must be >= 1
    for field in ["file_loc", "fn_loc", "nesting"] {
        let toml = format!("schema_version = 2\n[diagnostic_shape]\n{field} = 0\n");
        assert!(
            matches!(
                DomainConfig::from_toml(&toml),
                Err(ConfigError::InvalidValue { .. })
            ),
            "expected zero threshold rejection for {field}"
        );
    }

    // Identifier mode requires valid Rust identifier
    let bad_ident = r#"
schema_version = 2
[[invariant_terms]]
term = "not::an::ident"
match_mode = "identifier"
"#;
    assert!(matches!(
        DomainConfig::from_toml(bad_ident),
        Err(ConfigError::InvalidValue { .. })
    ));

    // Non-positive weight in invariant_terms
    let bad_weight = r#"
schema_version = 2
[[invariant_terms]]
term = "Foo"
weight = 0.0
"#;
    assert!(matches!(
        DomainConfig::from_toml(bad_weight),
        Err(ConfigError::InvalidValue { .. })
    ));
}

const MINIMAL_REQUIRED_POLICY_TOML: &str = r#"
schema_version = 2

[tiers]
fast = ["T0", "T1"]
full = ["T0", "T1", "T2"]

[gate]
fail_on_new_denies = true
fail_on_new_hazards = true
fail_on_new_anti_gaming = true
fail_on_expired_exemptions = true
suppression_gate = "hazard_only"
coverage_floor = 80.0
"#;

#[test]
fn policy_minimal_v2_matches_default_and_ordering() {
    let parsed = PolicyConfig::from_toml(MINIMAL_REQUIRED_POLICY_TOML)
        .expect("minimal required policy.toml");
    assert_eq!(parsed, PolicyConfig::default_v2());
    assert_eq!(parsed.tiers.fast, vec![Tier::T0, Tier::T1]);
    assert_eq!(parsed.tiers.full, vec![Tier::T0, Tier::T1, Tier::T2]);
    assert!(parsed.gate.fail_on_new_denies);
    assert!(parsed.gate.fail_on_new_hazards);
    assert!(parsed.gate.fail_on_new_anti_gaming);
    assert!(parsed.gate.fail_on_expired_exemptions);
    assert_eq!(
        parsed.gate.suppression_gate,
        SuppressionGateMode::HazardOnly
    );
    assert_eq!(parsed.gate.coverage_floor, DEFAULT_COVERAGE_FLOOR);
    assert!(parsed.clippy_ingest.use_defaults);
    assert!(parsed.clippy_ingest.lints.is_empty());

    // Omitting required `[tiers]` or `[gate]` tables or fields fails closed.
    assert!(matches!(
        PolicyConfig::from_toml("schema_version = 2\n"),
        Err(ConfigError::Parse { .. })
    ));
    assert!(matches!(
        PolicyConfig::from_toml(
            "schema_version = 2\n[tiers]\nfast = [\"T0\", \"T1\"]\nfull = [\"T0\", \"T1\", \"T2\"]\n"
        ),
        Err(ConfigError::Parse { .. })
    ));

    // Strict ordering: Off < HazardOnly < All
    assert!(SuppressionGateMode::Off < SuppressionGateMode::HazardOnly);
    assert!(SuppressionGateMode::HazardOnly < SuppressionGateMode::All);
    assert!(SuppressionGateMode::Off < SuppressionGateMode::All);
}

#[test]
fn policy_full_parse_normalization_and_bridges() {
    let toml = r#"
schema_version = 2

[tiers]
fast = ["T0", "T1"]
full = ["t0", "t1", "t2"]

[gate]
fail_on_new_denies = true
fail_on_new_hazards = true
fail_on_new_anti_gaming = true
fail_on_expired_exemptions = true
suppression_gate = "all"
coverage_floor = 90.0

[clippy_ingest]
use_defaults = true
lints = ["unwrap_used", "clippy::indexing_slicing"]

[exclusions]
dev_only_features = ["test-utils"]
justification_comment_markers = ["// discarded-error-ok:"]

[trigger_lists]
durability_hints = ["sync_all", "fsync"]
blocking_callees = ["std::thread::sleep"]
unbounded_channel_paths = ["crates/server/src"]
application_libraries = ["my-app-lib"]
"#;

    let cfg = PolicyConfig::from_toml(toml).expect("valid full policy.toml");
    assert_eq!(cfg.gate.suppression_gate, SuppressionGateMode::All);
    assert_eq!(
        cfg.clippy_ingest.lints,
        vec![
            "clippy::unwrap_used".to_owned(),
            "clippy::indexing_slicing".to_owned()
        ]
    );
    assert_eq!(
        cfg.tiers_for_stage(PolicyStage::Fast),
        &[Tier::T0, Tier::T1]
    );
    assert_eq!(
        cfg.tiers_for_stage(PolicyStage::Full),
        &[Tier::T0, Tier::T1, Tier::T2]
    );

    let effective_lints = cfg.clippy_ingest.effective_hazard_lints();
    assert!(effective_lints.contains("clippy::await_holding_lock"));
    assert!(effective_lints.contains("clippy::unwrap_used"));
    assert!(effective_lints.contains("clippy::indexing_slicing"));

    let filter = cfg.to_production_filter();
    assert!(filter.dev_only_features().contains("test-utils"));

    let assurance = cfg.to_assurance_config();
    assert_eq!(assurance.dev_only_features, vec!["test-utils"]);
    assert_eq!(
        assurance.justification_comment_markers,
        vec!["// discarded-error-ok:"]
    );
    // Dropped v1 heuristic knobs remain at built-in defaults.
    assert!(assurance.assertion_macros.is_empty());
    assert!(assurance.ignored_wildcard_calls.is_empty());
}

#[test]
fn policy_rejects_schema_skew_unknown_fields_coverage_and_diagnostic_shape_clippy() {
    // Missing schema_version and schema skew
    assert!(matches!(
        PolicyConfig::from_toml("[gate]\ncoverage_floor = 80.0\n"),
        Err(ConfigError::Parse { .. })
    ));
    assert!(matches!(
        PolicyConfig::from_toml("schema_version = 1\n"),
        Err(ConfigError::SchemaVersion {
            got: 1,
            want: 2,
            ..
        })
    ));
    assert!(matches!(
        PolicyConfig::from_toml("schema_version = 3\n"),
        Err(ConfigError::SchemaVersion {
            got: 3,
            want: 2,
            ..
        })
    ));

    // Unknown fields at top level and every nested section
    for bad_toml in [
        "schema_version = 2\nlabel = \"v1\"\n",
        "schema_version = 2\n[tiers]\nfast = [\"t0\"]\nfull = [\"t0\"]\nextra = [\"t1\"]\n",
        "schema_version = 2\n[gate]\nfail_on_net_weighted_delta = true\n",
        "schema_version = 2\n[clippy_ingest]\nstrict = true\n",
        "schema_version = 2\n[exclusions]\npoison_bypass_weight = 3.0\n",
        "schema_version = 2\n[exclusions]\nassertion_macros = [\"my_assert\"]\n",
        "schema_version = 2\n[trigger_lists]\nunknown_list = [\"x\"]\n",
    ] {
        assert!(
            matches!(
                PolicyConfig::from_toml(bad_toml),
                Err(ConfigError::Parse { .. })
            ),
            "expected unknown-field failure for:\n{bad_toml}"
        );
    }

    // Empty tier stages fail closed
    assert!(matches!(
        PolicyConfig::from_toml(
            "schema_version = 2\n[tiers]\nfast = []\nfull = [\"t0\"]\n[gate]\nfail_on_new_denies = true\nfail_on_new_hazards = true\nfail_on_new_anti_gaming = true\nfail_on_expired_exemptions = true\nsuppression_gate = \"hazard_only\"\ncoverage_floor = 80.0\n"
        ),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        PolicyConfig::from_toml(
            "schema_version = 2\n[tiers]\nfast = [\"t0\"]\nfull = []\n[gate]\nfail_on_new_denies = true\nfail_on_new_hazards = true\nfail_on_new_anti_gaming = true\nfail_on_expired_exemptions = true\nsuppression_gate = \"hazard_only\"\ncoverage_floor = 80.0\n"
        ),
        Err(ConfigError::InvalidValue { .. })
    ));

    // Coverage floor validation: negative, > 100, NaN, inf, fraction-shaped
    for bad_floor in ["-1.0", "100.1", "nan", "inf", "-inf", "0.85"] {
        let toml = format!(
            "schema_version = 2\n[tiers]\nfast = [\"t0\", \"t1\"]\nfull = [\"t0\", \"t1\", \"t2\"]\n[gate]\nfail_on_new_denies = true\nfail_on_new_hazards = true\nfail_on_new_anti_gaming = true\nfail_on_expired_exemptions = true\nsuppression_gate = \"hazard_only\"\ncoverage_floor = {bad_floor}\n"
        );
        assert!(
            matches!(
                PolicyConfig::from_toml(&toml),
                Err(ConfigError::InvalidValue { .. })
            ),
            "expected coverage_floor failure for {bad_floor}"
        );
    }
    for ok_floor in ["0.0", "1.0", "65.0", "80.0", "100.0"] {
        let toml = format!(
            "schema_version = 2\n[tiers]\nfast = [\"t0\", \"t1\"]\nfull = [\"t0\", \"t1\", \"t2\"]\n[gate]\nfail_on_new_denies = true\nfail_on_new_hazards = true\nfail_on_new_anti_gaming = true\nfail_on_expired_exemptions = true\nsuppression_gate = \"hazard_only\"\ncoverage_floor = {ok_floor}\n"
        );
        PolicyConfig::from_toml(&toml).unwrap_or_else(|e| panic!("floor {ok_floor} failed: {e}"));
    }

    // Every cataloged DiagnosticShape Clippy lint is rejected fail-closed.
    let diag_lints = DetectorCatalog::global().clippy_diagnostic_shape_lints();
    assert!(!diag_lints.is_empty());
    for lint in diag_lints {
        let toml =
            format!("{MINIMAL_REQUIRED_POLICY_TOML}\n[clippy_ingest]\nlints = [\"{lint}\"]\n");
        let err = PolicyConfig::from_toml(&toml)
            .expect_err(&format!("DiagnosticShape lint {lint} must fail closed"));
        assert!(
            matches!(
                err,
                ConfigError::InvalidClippyIngestLint {
                    error: ClippyIngestLintError::DiagnosticShapeForbidden { .. },
                    ..
                }
            ),
            "unexpected error for {lint}: {err:?}"
        );
    }

    // Complexity/shape lints, Clippy lint groups, and unknown lints fail closed.
    for shape_lint in ["clippy::too_many_lines", "clippy::cognitive_complexity"] {
        let toml = format!(
            "{MINIMAL_REQUIRED_POLICY_TOML}\n[clippy_ingest]\nlints = [\"{shape_lint}\"]\n"
        );
        assert!(
            matches!(
                PolicyConfig::from_toml(&toml),
                Err(ConfigError::InvalidClippyIngestLint {
                    error: ClippyIngestLintError::DiagnosticShapeForbidden { .. },
                    ..
                })
            ),
            "expected DiagnosticShapeForbidden for {shape_lint}"
        );
    }
    for group in [
        "clippy::all",
        "clippy::pedantic",
        "clippy::restriction",
        "warnings",
    ] {
        let toml =
            format!("{MINIMAL_REQUIRED_POLICY_TOML}\n[clippy_ingest]\nlints = [\"{group}\"]\n");
        assert!(
            matches!(
                PolicyConfig::from_toml(&toml),
                Err(ConfigError::InvalidClippyIngestLint {
                    error: ClippyIngestLintError::LintGroupForbidden { .. },
                    ..
                })
            ),
            "expected LintGroupForbidden for {group}"
        );
    }
    let unknown_toml = format!(
        "{MINIMAL_REQUIRED_POLICY_TOML}\n[clippy_ingest]\nlints = [\"clippy::does_not_exist\"]\n"
    );
    assert!(matches!(
        PolicyConfig::from_toml(&unknown_toml),
        Err(ConfigError::InvalidClippyIngestLint {
            error: ClippyIngestLintError::UnknownLint { .. },
            ..
        })
    ));

    // Non-clippy namespace and empty lint fail closed.
    let err_ns = PolicyConfig::from_toml(&format!(
        "{MINIMAL_REQUIRED_POLICY_TOML}\n[clippy_ingest]\nlints = [\"hir::panic_in_drop\"]\n"
    ))
    .expect_err("non-clippy namespace must fail");
    assert!(matches!(
        err_ns,
        ConfigError::InvalidClippyIngestLint {
            error: ClippyIngestLintError::NonClippyNamespace { .. },
            ..
        }
    ));

    // Invalid channel paths (absolute and parent-dir traversal)
    for bad_path in ["/abs/path", "../escape", ""] {
        let toml = format!(
            "{MINIMAL_REQUIRED_POLICY_TOML}\n[trigger_lists]\nunbounded_channel_paths = [{:?}]\n",
            bad_path
        );
        assert!(
            matches!(
                PolicyConfig::from_toml(&toml),
                Err(ConfigError::InvalidValue { .. })
            ),
            "expected invalid channel path failure for {bad_path:?}"
        );
    }
}

#[test]
fn directory_allowlist_and_legacy_dir_enforcement() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // Zero-config workspace (no .heur dir) loads defaults cleanly.
    let loaded = WorkspaceConfigV2::load(tmp.path()).expect("zero-config workspace");
    assert!(!loaded.domain_present);
    assert!(!loaded.policy_present);
    assert_eq!(loaded.domain, DomainConfig::default_v2());
    assert_eq!(loaded.policy, PolicyConfig::default_v2());

    // Valid v2 files + non-TOML artifacts in .heur/ succeed.
    let heur_dir = tmp.path().join(".heur");
    std::fs::create_dir_all(heur_dir.join("reports")).unwrap();
    std::fs::create_dir_all(heur_dir.join("out")).unwrap();
    std::fs::write(heur_dir.join("domain.toml"), "schema_version = 2\n").unwrap();
    std::fs::write(heur_dir.join("policy.toml"), MINIMAL_REQUIRED_POLICY_TOML).unwrap();
    std::fs::write(heur_dir.join("baseline.json"), "{}\n").unwrap();
    std::fs::write(heur_dir.join(".gitignore"), "out/\n").unwrap();

    let loaded = WorkspaceConfigV2::load(tmp.path()).expect("valid v2 .heur dir");
    assert!(loaded.domain_present);
    assert!(loaded.policy_present);

    // Every retired v1 TOML file and any rogue .toml file fails closed.
    let retired_and_rogue = [
        "gate.toml",
        "lints.toml",
        "weights.toml",
        "thresholds.toml",
        "assurance.toml",
        "semantic.toml",
        "boundary.toml",
        "invariants.toml",
        "ceremony.toml",
        "comments.toml",
        "rogue.toml",
        "ROGUE.TOML",
    ];
    for extra in retired_and_rogue {
        let extra_path = heur_dir.join(extra);
        std::fs::write(&extra_path, "schema_version = 1\n").unwrap();
        let err = WorkspaceConfigV2::load(tmp.path())
            .expect_err(&format!("extra .heur/{extra} must fail closed"));
        assert!(
            matches!(err, ConfigError::UnexpectedTomlFiles { ref files, .. } if files.contains(&extra.to_owned())),
            "unexpected error for {extra}: {err:?}"
        );
        std::fs::remove_file(&extra_path).unwrap();
    }

    // Legacy .heuristic/comments.toml fails closed.
    let legacy_dir = tmp.path().join(".heuristic");
    std::fs::create_dir_all(&legacy_dir).unwrap();
    std::fs::write(legacy_dir.join("comments.toml"), "schema_version = 1\n").unwrap();
    let err = WorkspaceConfigV2::load(tmp.path())
        .expect_err("legacy .heuristic/comments.toml must fail closed");
    assert!(matches!(err, ConfigError::LegacyConfigDir { .. }));
}

#[test]
fn env_var_ban_flags_all_user_vars_and_allows_only_internal_ipc() {
    let allowed = [
        "PATH",
        "HOME",
        "RUSTFLAGS",
        "HEURISTIC_RUN_DIR",
        "HEUR_HIR_BIN",
    ];
    assert!(check_forbidden_env_vars(allowed).is_empty());
    assert!(validate_env_vars(allowed).is_ok());

    let mixed = [
        "PATH",
        "HEURISTIC_RUN_DIR",
        "HEUR_HIR_BIN",
        "HEURISTIC_STRICT",
        "HEURISTIC_RUN_ID",
        "HEUR_FN_LOC_THRESHOLD",
        "HEUR_NESTING_THRESHOLD",
        "HEUR_FILE_LOC_THRESHOLD",
        "HEUR_ALLOW_UNINITIALIZED",
        "HEUR_BLOCKING_CALLEES",
        "HEUR_CHECK_WIP_TTL",
        "HEURISTIC_STRICT", // duplicate should deduplicate
    ];
    let flagged = check_forbidden_env_vars(mixed);
    assert_eq!(
        flagged,
        vec![
            "HEURISTIC_RUN_ID",
            "HEURISTIC_STRICT",
            "HEUR_ALLOW_UNINITIALIZED",
            "HEUR_BLOCKING_CALLEES",
            "HEUR_CHECK_WIP_TTL",
            "HEUR_FILE_LOC_THRESHOLD",
            "HEUR_FN_LOC_THRESHOLD",
            "HEUR_NESTING_THRESHOLD",
        ]
    );
    assert!(matches!(
        validate_env_vars(mixed),
        Err(ConfigError::ForbiddenEnvVars { vars }) if vars == flagged
    ));
}

fn populated_policy() -> PolicyConfig {
    PolicyConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        tiers: TierStagesConfig {
            fast: vec![Tier::T0, Tier::T1],
            full: vec![Tier::T0, Tier::T1, Tier::T2],
        },
        gate: GatePolicyConfig {
            fail_on_new_denies: true,
            fail_on_new_hazards: true,
            fail_on_new_anti_gaming: true,
            fail_on_expired_exemptions: true,
            suppression_gate: SuppressionGateMode::HazardOnly,
            coverage_floor: 80.0,
        },
        clippy_ingest: ClippyIngestPolicy {
            use_defaults: true,
            lints: vec!["clippy::indexing_slicing".to_owned()],
        },
        exclusions: ExclusionPolicyConfig {
            dev_only_features: vec!["dev-only".to_owned()],
            justification_comment_markers: vec!["// discarded-error-ok:".to_owned()],
        },
        trigger_lists: TriggerListConfig {
            durability_hints: crate::lint_contracts::DEFAULT_DURABILITY_HINTS
                .iter()
                .map(|s| (*s).to_owned())
                .chain(std::iter::once("ledger".to_owned()))
                .collect(),
            blocking_callees: vec!["std::thread::sleep".to_owned()],
            unbounded_channel_paths: vec!["crates/server/src".to_owned()],
            application_libraries: vec!["my-app".to_owned()],
        },
    }
}

#[test]
fn policy_diff_canonical_equivalence_is_unchanged() {
    let mut a = populated_policy();
    a.tiers.fast = vec![Tier::T0, Tier::T1];
    a.clippy_ingest.lints = vec![
        "unwrap_used".to_owned(),
        "clippy::indexing_slicing".to_owned(),
    ];
    a.trigger_lists.blocking_callees = vec!["a::b".to_owned(), "c::d".to_owned()];
    a.gate.coverage_floor = 0.0;

    let mut b = populated_policy();
    b.tiers.fast = vec![Tier::T1, Tier::T0, Tier::T0];
    b.clippy_ingest.lints = vec![
        "clippy::indexing_slicing".to_owned(),
        "clippy::unwrap_used".to_owned(),
    ];
    b.trigger_lists.blocking_callees =
        vec!["c::d".to_owned(), "a::b".to_owned(), "a::b".to_owned()];
    b.gate.coverage_floor = -0.0;

    let snap_a = a.to_snapshot();
    let snap_b = b.to_snapshot();
    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.diff(&snap_b), PolicyDiff::Unchanged);
    assert!(snap_a.diff(&snap_b).is_unchanged());

    // Snapshot JSON round-trip and deny_unknown_fields.
    let json = serde_json::to_string(&snap_a).expect("serialize PolicySnapshot");
    let parsed: PolicySnapshot = serde_json::from_str(&json).expect("deserialize PolicySnapshot");
    assert_eq!(parsed, snap_a);
    let rogue_json = json.replace(
        "\"schema_version\":2",
        "\"schema_version\":2,\"rogue\":true",
    );
    assert!(serde_json::from_str::<PolicySnapshot>(&rogue_json).is_err());
}

#[test]
fn policy_diff_covers_every_single_field_relax_and_tighten() {
    let base = populated_policy();
    let base_snap = base.to_snapshot();

    // Helper asserting (base -> relaxed) is Relaxed and (relaxed -> base) is Tightened.
    let assert_pair = |label: &str, mut_fn: fn(&mut PolicyConfig)| {
        let mut modified = populated_policy();
        mut_fn(&mut modified);
        let mod_snap = modified.to_snapshot();

        let relax_diff = base_snap.diff(&mod_snap);
        assert!(
            relax_diff.is_relaxed(),
            "{label}: expected Relaxed, got {relax_diff:?}"
        );
        assert!(
            !relax_diff.relaxations().is_empty(),
            "{label}: empty relaxations"
        );

        let tighten_diff = mod_snap.diff(&base_snap);
        assert!(
            tighten_diff.is_tightened(),
            "{label} (reverse): expected Tightened, got {tighten_diff:?}"
        );
        assert!(
            !tighten_diff.tightenings().is_empty(),
            "{label}: empty tightenings"
        );
    };

    // 1. tiers.fast
    assert_pair("tiers.fast remove T1", |p| p.tiers.fast = vec![Tier::T0]);
    // 2. tiers.full
    assert_pair("tiers.full remove T2", |p| {
        p.tiers.full = vec![Tier::T0, Tier::T1]
    });
    // 3. gate.fail_on_new_denies
    assert_pair("gate.fail_on_new_denies", |p| {
        p.gate.fail_on_new_denies = false
    });
    // 4. gate.fail_on_new_hazards
    assert_pair("gate.fail_on_new_hazards", |p| {
        p.gate.fail_on_new_hazards = false
    });
    // 5. gate.fail_on_new_anti_gaming
    assert_pair("gate.fail_on_new_anti_gaming", |p| {
        p.gate.fail_on_new_anti_gaming = false
    });
    // 6. gate.fail_on_expired_exemptions
    assert_pair("gate.fail_on_expired_exemptions", |p| {
        p.gate.fail_on_expired_exemptions = false
    });
    // 7. gate.suppression_gate (HazardOnly -> Off and All -> HazardOnly)
    assert_pair("gate.suppression_gate HazardOnly->Off", |p| {
        p.gate.suppression_gate = SuppressionGateMode::Off
    });
    {
        let mut all = populated_policy();
        all.gate.suppression_gate = SuppressionGateMode::All;
        let all_snap = all.to_snapshot();
        assert!(base_snap.diff(&all_snap).is_tightened());
        assert!(all_snap.diff(&base_snap).is_relaxed());

        let mut off = populated_policy();
        off.gate.suppression_gate = SuppressionGateMode::Off;
        let off_snap = off.to_snapshot();
        assert!(all_snap.diff(&off_snap).is_relaxed());
        assert!(off_snap.diff(&all_snap).is_tightened());
    }
    // 8. gate.coverage_floor
    assert_pair("gate.coverage_floor lowered", |p| {
        p.gate.coverage_floor = 79.5
    });
    // 9. clippy_ingest.use_defaults
    assert_pair("clippy_ingest.use_defaults", |p| {
        p.clippy_ingest.use_defaults = false
    });
    // 10. clippy_ingest.lints
    assert_pair("clippy_ingest.lints removed", |p| {
        p.clippy_ingest.lints.clear()
    });
    // 11. exclusions.dev_only_features
    assert_pair("exclusions.dev_only_features added", |p| {
        p.exclusions.dev_only_features.push("extra-dev".to_owned())
    });
    // 12. exclusions.justification_comment_markers
    assert_pair("exclusions.justification_comment_markers added", |p| {
        p.exclusions
            .justification_comment_markers
            .push("// extra-ok:".to_owned())
    });
    // 13. trigger_lists.durability_hints (clearing back to built-in defaults removes `"ledger"`)
    assert_pair("trigger_lists.durability_hints removed", |p| {
        p.trigger_lists.durability_hints.clear()
    });
    // Replacing built-in defaults (`[]`) with a narrow list (`["zzz"]`) drops all 11 defaults -> Relaxed!
    {
        let empty_default = PolicyConfig::default_v2().to_snapshot();
        let mut narrow = PolicyConfig::default_v2();
        narrow.trigger_lists.durability_hints = vec!["zzz".to_owned()];
        let narrow_snap = narrow.to_snapshot();
        let diff = empty_default.diff(&narrow_snap);
        assert!(
            diff.is_relaxed(),
            "replacing built-in durability_hints defaults with [\"zzz\"] must be Relaxed, got {diff:?}"
        );
        assert_eq!(
            diff.relaxations().len(),
            crate::lint_contracts::DEFAULT_DURABILITY_HINTS.len()
        );

        let mut extended = PolicyConfig::default_v2();
        extended.trigger_lists.durability_hints = crate::lint_contracts::DEFAULT_DURABILITY_HINTS
            .iter()
            .map(|s| (*s).to_owned())
            .chain(std::iter::once("custom_journal".to_owned()))
            .collect();
        let extended_snap = extended.to_snapshot();
        let tighten = empty_default.diff(&extended_snap);
        assert!(
            tighten.is_tightened(),
            "extending all 11 defaults with a custom hint must be Tightened, got {tighten:?}"
        );
    }
    // 14. trigger_lists.blocking_callees
    assert_pair("trigger_lists.blocking_callees removed", |p| {
        p.trigger_lists.blocking_callees.clear()
    });
    // 15. trigger_lists.unbounded_channel_paths
    assert_pair("trigger_lists.unbounded_channel_paths removed", |p| {
        p.trigger_lists.unbounded_channel_paths.clear()
    });
    // 16. trigger_lists.application_libraries
    assert_pair("trigger_lists.application_libraries added", |p| {
        p.trigger_lists
            .application_libraries
            .push("another-app".to_owned())
    });
}

#[test]
fn policy_diff_mixed_edits_and_replacements_always_evaluate_as_relaxed() {
    let base = populated_policy();
    let base_snap = base.to_snapshot();

    // Tightening coverage_floor (+15%) + adding clippy lint, while disabling fail_on_new_hazards
    let mut mixed1 = populated_policy();
    mixed1.gate.coverage_floor = 95.0;
    mixed1
        .clippy_ingest
        .lints
        .push("clippy::unwrap_used".to_owned());
    mixed1.gate.fail_on_new_hazards = false;
    let diff1 = base_snap.diff(&mixed1.to_snapshot());
    assert!(
        diff1.is_relaxed(),
        "mixed tighten+relax must be Relaxed: {diff1:?}"
    );
    assert_eq!(
        diff1.relaxations(),
        &[PolicyRelaxation::GateSwitchDisabled {
            field: "fail_on_new_hazards".to_owned()
        }]
    );

    // Strengthening suppression_gate (HazardOnly -> All) while adding a dev_only_features exclusion
    let mut mixed2 = populated_policy();
    mixed2.gate.suppression_gate = SuppressionGateMode::All;
    mixed2
        .exclusions
        .dev_only_features
        .push("hidden-feature".to_owned());
    let diff2 = PolicyDiff::compare(&base_snap, &mixed2.to_snapshot());
    assert!(diff2.is_relaxed());
    assert_eq!(
        diff2.relaxations(),
        &[PolicyRelaxation::ExclusionAdded {
            field: "exclusions.dev_only_features".to_owned(),
            entry: "hidden-feature".to_owned(),
        }]
    );

    // Replacing a blocking_callees entry (remove old + add new) -> Relaxed!
    let mut mixed3 = populated_policy();
    mixed3.trigger_lists.blocking_callees = vec!["std::fs::read".to_owned()];
    let diff3 = base_snap.diff(&mixed3.to_snapshot());
    assert!(diff3.is_relaxed());
    assert_eq!(
        diff3.relaxations(),
        &[PolicyRelaxation::TriggerEntryRemoved {
            field: "trigger_lists.blocking_callees".to_owned(),
            entry: "std::thread::sleep".to_owned(),
        }]
    );

    // Non-finite coverage_floor in a hand-crafted snapshot fails closed as Relaxed.
    let mut nan_snap = base_snap.clone();
    nan_snap.gate.coverage_floor = f64::NAN;
    assert!(base_snap.diff(&nan_snap).is_relaxed());

    // Schema version drift in a hand-crafted snapshot fails closed as Relaxed.
    let mut ver_snap = base_snap.clone();
    ver_snap.schema_version = 3;
    assert!(base_snap.diff(&ver_snap).is_relaxed());

    // Pre-fix / hand-edited baseline snapshot with `durability_hints: []` MUST still
    // expand to DEFAULT_DURABILITY_HINTS defense-in-depth inside `diff`, so `[] -> ["zzz"]`
    // is detected as Relaxed (never Tightened).
    let mut legacy_empty_snap = PolicyConfig::default_v2().to_snapshot();
    legacy_empty_snap.trigger_lists.durability_hints.clear();
    let mut narrowed = PolicyConfig::default_v2();
    narrowed.trigger_lists.durability_hints = vec!["zzz".to_owned()];
    let diff = legacy_empty_snap.diff(&narrowed.to_snapshot());
    assert!(
        diff.is_relaxed(),
        "empty stored durability_hints -> [\"zzz\"] must be Relaxed, got: {diff:?}"
    );
    assert_eq!(
        diff.relaxations().len(),
        crate::lint_contracts::DEFAULT_DURABILITY_HINTS.len()
    );
}
