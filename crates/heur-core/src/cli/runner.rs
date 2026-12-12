//! Unified v2 tiered execution engine (`T0`, `T1`, `T2`, Two-Plane Clippy)
//! shared across `scan`, `gate`, `fix-plan`, and `baseline capture`.
//!
//! Enforces:
//! - Single `WorkspaceSourceCache` load per run (`1× cargo metadata`, `1× parse`)
//! - Explicit `drop(source_cache)` before returning `ObservationLedger` to Layer B
//! - Fail-closed `WorkspaceConfigV2` loading and forbidden env-var stripping
//! - Complete `ComparabilityTuple` & `Vec<TierReceipt>` stamping

use super::args::{ClippyOptions, SemanticOptions};
use super::fingerprint::invalidate_workspace_cargo_fingerprints;
use super::hir_driver::{
    resolve_and_probe, HirDriverLookup, HEUR_HIR_BIN_ENV, REBUILD_HIR_COMMAND,
};
use super::triage::{build_metrics_snapshot, resolve_cli_path, ClippySnapshotContext};
use super::RUN_DIR_ENV;
use crate::catalog::Tier;
use crate::clippy::{
    ingest_clippy_json_two_plane, sidecar_path, ClippyCoverage, ClippyTwoPlaneOptions, Provenance,
};
use crate::config::{
    check_process_env_vars, is_forbidden_env_var, PolicyConfig, PolicyStage, WorkspaceConfigV2,
};
use crate::gate::{GateRefusal, NonAttrSuppressionSite};
use crate::ledger::{
    aggregate_invocations_dir, build_observation_ledger, ApprovedSuppressionKind,
    ComparabilityTuple, ExternalArtifactProvenance, LedgerBuildInput, MeasurementState,
    ObservationLedger, TierReceipt, DEFAULT_RUN_DIR_ROOT,
};
use crate::metrics::assurance::call_graph_recursion::from_hir_graph;
use crate::metrics::assurance::HirWildcardDiscard;
use crate::passes::t0::{
    collect_touched_files_since_in, extract_dev_only_feature_sites,
    extract_suppressions_with_test_context, SuppressionSite,
};
use crate::passes::t1_diagnostic_shape::collect_diagnostic_shape_items_with_test_context;
use crate::passes::t1_telemetry::{collect_telemetry_with_test_context, T1Telemetry};
use crate::passes::T1Scope;
use crate::source::WorkspaceSourceCache;
use crate::wire::{
    DiagnosticShapeItem, FileSloc, Finding, HirConfigSnapshot, InvocationReport,
    HIR_CONFIG_FILENAME, SCHEMA_VERSION,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

/// Prepared per-run artifact directory.
#[derive(Debug, Clone)]
pub(super) struct PreparedRun {
    pub(super) run_id: String,
    pub(super) run_dir: PathBuf,
    pub(super) invocations_dir: PathBuf,
}

#[derive(Debug)]
pub(super) enum RunError {
    Refused(GateRefusal),
    Internal(String),
    Io(String),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "REFUSED: {r}"),
            Self::Internal(msg) => f.write_str(msg),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl From<String> for RunError {
    fn from(msg: String) -> Self {
        Self::Internal(msg)
    }
}

impl RunError {
    pub(super) fn exit_code(&self) -> ExitCode {
        match self {
            Self::Refused(_) => ExitCode::from(2),
            Self::Internal(_) | Self::Io(_) => ExitCode::from(3),
        }
    }
}

/// Request bundle for [`execute_v2_run`].
pub(super) struct RunRequest<'a> {
    pub(super) caller: &'a str,
    pub(super) config_root: &'a Path,
    pub(super) invocation_cwd: Option<&'a Path>,
    pub(super) config: &'a WorkspaceConfigV2,
    pub(super) active_tiers: BTreeSet<Tier>,
    pub(super) since: Option<&'a str>,
    pub(super) strict: bool,
    pub(super) with_churn: bool,
    pub(super) semantic: &'a SemanticOptions,
    pub(super) clippy: &'a ClippyOptions,
    pub(super) command: &'a [String],
    pub(super) keep_artifacts: bool,
    /// When `true` (e.g. `heur gate`), always create `run_dir` and persist
    /// `ledger.json` inside it so `retained_run_dir` / `full_ledger_path` are
    /// always available on failure or refusal.
    pub(super) always_prepare_run_dir: bool,
    /// When `true` (`scan`, `fix-plan`, `baseline capture`), return
    /// `Err(RunError::Refused(..))` immediately when `heur-hir` is missing or
    /// ABI-drifted. When `false` (`gate`), record the `T2` failure receipt and
    /// attach `t2_refusal` so `gate` renders a structured refusal with
    /// `retained_run_dir`.
    pub(super) fail_fast_on_t2_refusal: bool,
}

/// Completed v2 run output returned AFTER `WorkspaceSourceCache` has been dropped.
pub(super) struct RunOutput {
    pub(super) ledger: ObservationLedger,
    pub(super) run_dir: Option<PathBuf>,
    pub(super) invocations_dir: Option<PathBuf>,
    pub(super) ledger_json_path: Option<PathBuf>,
    pub(super) wrapped_ok: bool,
    pub(super) t2_refusal: Option<GateRefusal>,
    pub(super) extra_suppressions: Vec<NonAttrSuppressionSite>,
    pub(super) created_managed_clippy: bool,
}

/// Resolve the active tier set from `--tier`, `--stage`, `-- <cmd>`, and policy.
///
/// Rules (`[[HE1109]]` Part II §1 & Item 20):
/// 1. Explicit `--tier` overrides `--stage` and controls whether `T2` runs even
///    when `-- <cmd>` is supplied.
/// 2. Otherwise, `--stage` selects `policy.tiers_for_stage(stage)` (or default
///    `[T0, T1]` when omitted), and supplying `-- <cmd>` implies `T2`.
pub(super) fn resolve_active_tiers(
    stage: Option<PolicyStage>,
    explicit_tiers: Option<&[Tier]>,
    command: &[String],
    policy: &PolicyConfig,
) -> BTreeSet<Tier> {
    if let Some(tiers) = explicit_tiers {
        if !tiers.is_empty() {
            return tiers.iter().copied().collect();
        }
    }
    let mut set: BTreeSet<Tier> = match stage {
        Some(s) => policy.tiers_for_stage(s).iter().copied().collect(),
        None => [Tier::T0, Tier::T1].into_iter().collect(),
    };
    if !command.is_empty() {
        set.insert(Tier::T2);
    }
    set
}

/// Warn and ignore any forbidden `HEUR_*` / `HEURISTIC_*` env vars on read-only
/// commands (`scan`, `fix-plan`).
pub(super) fn warn_and_ignore_forbidden_env_vars(caller: &str) {
    let forbidden = check_process_env_vars();
    if !forbidden.is_empty() {
        eprintln!(
            "heur {caller}: warning: ignoring forbidden HEUR_*/HEURISTIC_* environment variable(s): [{}]",
            forbidden.join(", ")
        );
    }
}

/// Check workspace initialization for fail-closed subcommands (`baseline capture`).
pub(super) fn check_fail_closed_init(
    subcommand: &str,
    config_root: &Path,
    cwd: &Path,
    allow_uninitialized: bool,
) -> Result<(), String> {
    if crate::init::is_workspace_initialized(config_root) || allow_uninitialized {
        return Ok(());
    }
    Err(crate::init::check_workspace_init(subcommand, config_root, cwd, false).unwrap_err())
}

/// Extract Cargo feature flags from a wrapped command for `ComparabilityTuple.feature_flags`.
pub(super) fn extract_feature_flags_from_command(command: &[String]) -> Vec<String> {
    let mut flags = BTreeSet::new();
    let mut iter = command.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if arg == "--all-features" {
            flags.insert("--all-features".to_string());
        } else if arg == "--no-default-features" {
            flags.insert("--no-default-features".to_string());
        } else if arg == "--features" || arg == "-F" {
            if let Some(val) = iter.next() {
                insert_feature_list(&mut flags, val);
            }
        } else if let Some(val) = arg
            .strip_prefix("--features=")
            .or_else(|| arg.strip_prefix("-F="))
        {
            insert_feature_list(&mut flags, val);
        } else if let Some(val) = arg.strip_prefix("-F") {
            if !val.is_empty() {
                insert_feature_list(&mut flags, val);
            }
        }
    }
    flags.into_iter().collect()
}

fn insert_feature_list(out: &mut BTreeSet<String>, raw: &str) {
    for token in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            out.insert(trimmed.to_string());
        }
    }
}

/// Forward cargo's scope, feature, target and offline options for managed `cargo clippy`.
pub(super) fn clippy_cargo_args(command: &[String]) -> Vec<String> {
    let mut args = Vec::new();
    let mut iter = command.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        let key = arg.split('=').next().unwrap_or(arg);
        if matches!(
            key,
            "--manifest-path"
                | "--features"
                | "-F"
                | "--package"
                | "-p"
                | "--exclude"
                | "--target"
                | "--bin"
                | "--example"
                | "--test"
                | "--bench"
                | "--profile"
                | "--jobs"
                | "-j"
                | "--config"
        ) {
            args.push(arg.clone());
            if !arg.contains('=') {
                if let Some(value) = iter.next() {
                    args.push(value.clone());
                }
            }
        } else if matches!(
            arg.as_str(),
            "--workspace"
                | "--all"
                | "--all-targets"
                | "--lib"
                | "--bins"
                | "--examples"
                | "--tests"
                | "--benches"
                | "--all-features"
                | "--no-default-features"
                | "--release"
                | "--offline"
                | "--locked"
                | "--frozen"
        ) {
            args.push(arg.clone());
        }
    }
    args
}

pub(super) fn prepare_run_dir(config_root: &Path) -> Result<PreparedRun, RunError> {
    let run_id = mint_run_id();
    let run_dir_rel = config_root.join(DEFAULT_RUN_DIR_ROOT).join(&run_id);
    let invocations_dir = run_dir_rel.join("invocations");
    std::fs::create_dir_all(&invocations_dir).map_err(|e| {
        RunError::Io(format!(
            "could not create {}: {e}",
            invocations_dir.display()
        ))
    })?;
    let run_dir = std::fs::canonicalize(&run_dir_rel).map_err(|e| {
        RunError::Io(format!(
            "could not canonicalize {}: {e}",
            run_dir_rel.display()
        ))
    })?;
    let invocations_dir = run_dir.join("invocations");
    Ok(PreparedRun {
        run_id,
        run_dir,
        invocations_dir,
    })
}

pub(super) fn cleanup_run_dir(run_dir: &Path, invocations_dir: &Path, remove_managed_clippy: bool) {
    if remove_managed_clippy {
        let json = run_dir.join("clippy.json");
        // discarded-error-ok: best-effort temporary clippy sidecar cleanup
        let _ = std::fs::remove_file(sidecar_path(&json));
        // discarded-error-ok: best-effort temporary clippy JSON cleanup
        let _ = std::fs::remove_file(json);
    }
    // discarded-error-ok: best-effort temporary artifact cleanup
    let _ = std::fs::remove_dir_all(invocations_dir);
    // discarded-error-ok: best-effort hir_config.json cleanup
    let _ = std::fs::remove_file(run_dir.join(HIR_CONFIG_FILENAME));
    // discarded-error-ok: best-effort ledger.json cleanup
    let _ = std::fs::remove_file(run_dir.join("ledger.json"));
    // discarded-error-ok: best-effort gate.json cleanup
    let _ = std::fs::remove_file(run_dir.join("gate.json"));
    // discarded-error-ok: best-effort temporary run directory cleanup
    let _ = std::fs::remove_dir(run_dir);
}

/// Execute the unified v2 analysis pipeline (`T0`, `T1`, `T2`, Clippy Two-Plane),
/// drop [`WorkspaceSourceCache`] before returning, and persist `ledger.json`
/// whenever a `run_dir` was prepared.
pub(super) fn execute_v2_run(req: &RunRequest<'_>) -> Result<RunOutput, RunError> {
    let run_t0 = req.active_tiers.contains(&Tier::T0);
    let run_t1 = req.active_tiers.contains(&Tier::T1);
    let run_t2 = req.active_tiers.contains(&Tier::T2);

    // Reject or warn when Clippy options are passed while T1 is excluded.
    let has_clippy_request = req.clippy.run || !req.clippy.json_paths.is_empty();
    if has_clippy_request && !run_t1 {
        if req.caller == "gate" {
            return Err(RunError::Refused(GateRefusal::InvalidConfig {
                detail: "--clippy-json requires tier T1 to be active".to_owned(),
            }));
        }
        eprintln!(
            "heur {}: warning: --clippy/--clippy-json ignored because tier T1 is not active",
            req.caller
        );
    }

    if req.with_churn && !run_t1 {
        eprintln!(
            "heur {}: warning: --with-churn ignored because tier T1 is not active",
            req.caller
        );
    }

    let needs_run_dir =
        run_t2 || (run_t1 && req.clippy.run) || req.keep_artifacts || req.always_prepare_run_dir;
    let prepared = if needs_run_dir {
        Some(prepare_run_dir(req.config_root)?)
    } else {
        None
    };

    let result = execute_v2_run_inner(req, run_t0, run_t1, run_t2, prepared.as_ref());
    if result.is_err() && !req.keep_artifacts {
        if let Some(ref p) = prepared {
            cleanup_run_dir(&p.run_dir, &p.invocations_dir, req.clippy.run);
        }
    }
    result
}

fn execute_v2_run_inner(
    req: &RunRequest<'_>,
    run_t0: bool,
    run_t1: bool,
    run_t2: bool,
    prepared: Option<&PreparedRun>,
) -> Result<RunOutput, RunError> {
    let run_id = prepared
        .map(|p| p.run_id.clone())
        .unwrap_or_else(mint_run_id);

    // 1. Load WorkspaceSourceCache ONCE (1× cargo metadata, 1× read + syn::parse_file).
    let cache_root = req.invocation_cwd.unwrap_or(req.config_root);
    let source_cache = WorkspaceSourceCache::load_with_command(cache_root, req.command);
    let prod_filter = req.config.policy.to_production_filter();
    let test_context = crate::cfg::TestContextIndex::from_cache(&source_cache, &prod_filter);
    let workspace_head_sha = crate::git::head_sha(source_cache.workspace_root());

    let workspace_measured_count = source_cache.files().len();
    let workspace_skipped: Vec<String> = source_cache
        .skipped_files()
        .iter()
        .map(|s| s.relative_path.clone())
        .collect();
    let workspace_total_count = workspace_measured_count + workspace_skipped.len();

    let mut workspace_production_files: BTreeSet<String> = BTreeSet::new();
    for cached in source_cache.files() {
        if cached.is_production_for(&prod_filter) && !test_context.is_test(&cached.relative_path) {
            workspace_production_files
                .insert(crate::path_identity::normalize(&cached.relative_path));
        }
    }
    for skipped in source_cache.skipped_files() {
        if prod_filter
            .is_production_path_in_root(source_cache.workspace_root(), &skipped.relative_path)
            && !test_context.is_test(&skipped.relative_path)
        {
            workspace_production_files
                .insert(crate::path_identity::normalize(&skipped.relative_path));
        }
    }

    let mut tier_receipts: Vec<TierReceipt> = Vec::with_capacity(3);
    let mut raw_findings: Vec<Finding> = Vec::new();
    let mut diagnostic_shape_items: Vec<DiagnosticShapeItem> = Vec::new();
    let mut proxy_shape_notes: Vec<String> = Vec::new();
    let mut fn_shapes = Vec::new();
    let mut per_file_sloc: BTreeMap<String, FileSloc> = BTreeMap::new();
    let mut suppressions: Vec<SuppressionSite> = Vec::new();
    let mut extra_suppressions: Vec<NonAttrSuppressionSite> = Vec::new();
    let mut touched_files: Vec<String> = Vec::new();
    let mut since_ref: Option<String> = None;
    let mut external_artifacts: Vec<ExternalArtifactProvenance> = Vec::new();

    // 2. Tier T0: diff scoping + canonical suppressions + config validation.
    if run_t0 {
        let t0_start = Instant::now();
        if let Some(git_ref) = req.since {
            let scope = collect_touched_files_since_in(git_ref, source_cache.workspace_root())
                .map_err(|e| {
                    RunError::Refused(GateRefusal::InvalidConfig {
                        detail: format!("--since failed: {e}"),
                    })
                })?;
            since_ref = Some(scope.since_ref);
            touched_files = scope.touched_files.into_iter().collect();
        }
        suppressions =
            extract_suppressions_with_test_context(&source_cache, &prod_filter, &test_context);
        extra_suppressions = extract_non_attr_suppressions(
            &source_cache,
            &prod_filter,
            &test_context,
            &req.config.policy,
        );
        let t0_measured = if since_ref.is_some() {
            touched_files.len()
        } else {
            workspace_measured_count
        };
        tier_receipts.push(TierReceipt {
            tier: Tier::T0,
            state: MeasurementState::Measured,
            files_measured: t0_measured,
            files_total: workspace_total_count,
            skipped_files: Vec::new(),
            duration_ms: t0_start.elapsed().as_millis() as u64,
            invocation_count: 0,
        });
    } else {
        if req.since.is_some() {
            eprintln!(
                "heur {}: warning: --since ignored because tier T0 is not active",
                req.caller
            );
        }
        tier_receipts.push(TierReceipt {
            tier: Tier::T0,
            state: MeasurementState::Skipped {
                reason: "tier_not_requested".to_string(),
            },
            files_measured: 0,
            files_total: 0,
            skipped_files: Vec::new(),
            duration_ms: 0,
            invocation_count: 0,
        });
    }

    // 3. Tier T2 (when requested): run `heur-hir` wrapper and aggregate invocations.
    let mut t2_invocations: Vec<InvocationReport> = Vec::new();
    let mut t2_rustc_version: Option<String> = None;
    let mut t2_wrapped_command: Option<Vec<String>> = None;
    let mut t2_wrapped_ok = true;
    let mut t2_refusal: Option<GateRefusal> = None;
    let mut t2_hir_recursion = None;
    let mut t2_hir_wildcard_discards: Vec<HirWildcardDiscard> = Vec::new();
    let mut t2_hir_boolean_traps: Vec<crate::metrics::semantic::boolean_trap::BooleanTrap> =
        Vec::new();

    if run_t2 {
        let prepared_ref = prepared
            .ok_or_else(|| RunError::Io("prepared run_dir must exist when T2 runs".to_string()))?;
        let t2_start = Instant::now();
        let effective_cmd: Vec<String> = if req.command.is_empty() {
            vec!["cargo".to_string(), "check".to_string()]
        } else {
            req.command.to_vec()
        };
        t2_wrapped_command = Some(effective_cmd.clone());

        match execute_t2_driver(
            &effective_cmd,
            prepared_ref,
            &source_cache,
            &req.config.policy,
            req.invocation_cwd,
            req.strict,
        ) {
            Ok(t2_res) => {
                t2_rustc_version = t2_res.rustc_version_verbose;
                t2_wrapped_ok = t2_res.wrapped_ok;
                t2_invocations = t2_res.invocations;

                let mut analyzed_set: BTreeSet<String> = BTreeSet::new();
                let mut call_nodes = Vec::new();
                let mut call_edges = Vec::new();
                for inv in &t2_invocations {
                    raw_findings.extend(inv.findings.iter().cloned());
                    diagnostic_shape_items.extend(inv.diagnostic_shapes.iter().cloned());
                    for path in &inv.analyzed_files {
                        analyzed_set
                            .insert(normalize_against_root(path, source_cache.workspace_root()));
                    }
                    for sloc in &inv.file_sloc {
                        let norm =
                            normalize_against_root(&sloc.path, source_cache.workspace_root());
                        analyzed_set.insert(norm.clone());
                        per_file_sloc
                            .entry(norm.clone())
                            .or_insert_with(|| FileSloc {
                                path: norm,
                                sloc: sloc.sloc,
                                crate_name: sloc.crate_name.clone(),
                            });
                    }
                    call_nodes.extend(inv.hir_call_graph_nodes.iter().cloned().map(|mut node| {
                        node.path =
                            normalize_against_root(&node.path, source_cache.workspace_root());
                        node
                    }));
                    call_edges.extend(inv.hir_call_graph_edges.iter().cloned());
                    t2_hir_wildcard_discards.extend(inv.hir_wildcard_discards.iter().cloned().map(
                        |mut obs| {
                            obs.path =
                                normalize_against_root(&obs.path, source_cache.workspace_root());
                            obs
                        },
                    ));
                    t2_hir_boolean_traps.extend(inv.boolean_traps.iter().cloned().map(
                        |mut obs| {
                            obs.path =
                                normalize_against_root(&obs.path, source_cache.workspace_root());
                            obs
                        },
                    ));
                }
                t2_hir_wildcard_discards.sort();
                t2_hir_wildcard_discards.dedup();
                t2_hir_boolean_traps.sort();
                t2_hir_boolean_traps.dedup();
                if !call_nodes.is_empty() {
                    t2_hir_recursion = Some(from_hir_graph(&call_nodes, &call_edges));
                }

                let t2_skipped_files: Vec<String> = workspace_production_files
                    .iter()
                    .filter(|path| !analyzed_set.contains(*path))
                    .cloned()
                    .collect();

                let t2_files_measured = analyzed_set.len();
                let t2_files_total = workspace_total_count.max(t2_files_measured);
                let inv_count = t2_invocations.len();
                let (t2_state, skipped_files) = if !t2_wrapped_ok {
                    (
                        MeasurementState::Failed {
                            reason: format!(
                                "wrapped command exited with status {}",
                                t2_res
                                    .exit_code
                                    .map(|c| c.to_string())
                                    .unwrap_or_else(|| "signal".to_string())
                            ),
                        },
                        t2_skipped_files,
                    )
                } else if inv_count == 0 {
                    (
                        MeasurementState::Failed {
                            reason: "T2 measured zero rustc invocations".to_string(),
                        },
                        t2_skipped_files,
                    )
                } else if !t2_skipped_files.is_empty() {
                    (
                        MeasurementState::Degraded {
                            reason: format!(
                                "{} workspace production file(s) not compiled by T2 command",
                                t2_skipped_files.len()
                            ),
                        },
                        t2_skipped_files,
                    )
                } else {
                    (MeasurementState::Measured, Vec::new())
                };
                tier_receipts.push(TierReceipt {
                    tier: Tier::T2,
                    state: t2_state,
                    files_measured: t2_files_measured,
                    files_total: t2_files_total,
                    skipped_files,
                    duration_ms: t2_start.elapsed().as_millis() as u64,
                    invocation_count: inv_count,
                });
            }
            Err(RunError::Refused(refusal)) => {
                if req.fail_fast_on_t2_refusal {
                    return Err(RunError::Refused(refusal));
                }
                t2_wrapped_ok = false;
                let reason = refusal.to_string();
                t2_refusal = Some(refusal);
                tier_receipts.push(TierReceipt {
                    tier: Tier::T2,
                    state: MeasurementState::Failed { reason },
                    files_measured: 0,
                    files_total: workspace_total_count,
                    skipped_files: Vec::new(),
                    duration_ms: t2_start.elapsed().as_millis() as u64,
                    invocation_count: 0,
                });
            }
            Err(other) => {
                return Err(other);
            }
        }
    } else {
        tier_receipts.push(TierReceipt {
            tier: Tier::T2,
            state: MeasurementState::Skipped {
                reason: "tier_not_requested".to_string(),
            },
            files_measured: 0,
            files_total: 0,
            skipped_files: Vec::new(),
            duration_ms: 0,
            invocation_count: 0,
        });
    }

    // 4. Tier T1: Diagnostic Shape + Telemetry + Two-Plane Clippy + Assurance + Optional Semantic.
    let mut created_managed_clippy = false;
    let mut metrics_snapshot = serde_json::Value::Null;

    if run_t1 {
        let t1_start = Instant::now();
        let t1_scope = if !t2_invocations.is_empty() {
            T1Scope::from_invocations(&t2_invocations, source_cache.workspace_root())
        } else {
            T1Scope::workspace_only()
        };

        let t1_shapes = collect_diagnostic_shape_items_with_test_context(
            &source_cache,
            &prod_filter,
            &test_context,
            &req.config.domain.diagnostic_shape,
            &t1_scope,
        );
        diagnostic_shape_items.extend(t1_shapes);

        let telemetry: T1Telemetry = collect_telemetry_with_test_context(
            &source_cache,
            &prod_filter,
            &test_context,
            &t1_scope,
        );
        for (path, sloc) in telemetry.sloc_index.iter() {
            let norm = crate::path_identity::normalize(path);
            let crate_name = telemetry.file_crate_map.get(path).cloned();
            per_file_sloc.insert(
                norm.clone(),
                FileSloc {
                    path: norm,
                    sloc: *sloc,
                    crate_name,
                },
            );
        }
        fn_shapes = telemetry.fn_shapes.clone();

        // Clippy ingestion (managed `--clippy` or external `--clippy-json <path>`).
        let mut clippy_paths: Vec<(PathBuf, bool)> = req
            .clippy
            .json_paths
            .iter()
            .map(|p| (resolve_cli_path(p, req.invocation_cwd), false))
            .collect();
        let mut clippy_snapshot_ctx = ClippySnapshotContext::default();

        if req.clippy.run {
            let prepared_ref = prepared.ok_or_else(|| {
                RunError::Io("prepared run_dir must exist when --clippy runs".to_string())
            })?;
            let root = req.invocation_cwd.unwrap_or(req.config_root);
            let json_path = prepared_ref.run_dir.join("clippy.json");
            let mut lints: Vec<String> = req.config.policy.clippy_ingest.lints.clone();
            if req.config.policy.clippy_ingest.use_defaults {
                lints.extend(
                    crate::metrics::assurance::api_hygiene::DEFAULT_STYLE_LINTS
                        .iter()
                        .map(|s| (*s).to_string()),
                );
            }
            let coverage =
                crate::clippy::run(root, &json_path, &clippy_cargo_args(req.command), &lints)
                    .map_err(RunError::Internal)?;
            created_managed_clippy = true;
            clippy_snapshot_ctx.coverage = Some(coverage);
            clippy_snapshot_ctx.json_path = Some(json_path.clone());
            clippy_paths.push((json_path, true));
        }

        let prod_files_vec: Vec<String> = workspace_production_files.iter().cloned().collect();
        let newest_prod_mtime = crate::clippy::newest_workspace_source_mtime_secs(
            source_cache.workspace_root(),
            &prod_files_vec,
        );
        let head_commit_secs =
            crate::clippy::git_head_commit_unix_secs(source_cache.workspace_root());

        let two_plane_opts = ClippyTwoPlaneOptions::new(
            req.config.policy.clippy_ingest.use_defaults,
            &req.config.policy.clippy_ingest.lints,
            &prod_filter,
        )
        .with_cache(&source_cache)
        .with_test_context(&test_context);

        let workspace_member_roots: BTreeSet<String> = source_cache
            .workspace_packages()
            .iter()
            .map(|pkg| {
                let norm = crate::path_identity::normalize(&pkg.relative_dir);
                let trimmed = norm.trim_end_matches('/');
                if trimmed == "." {
                    String::new()
                } else {
                    trimmed.to_string()
                }
            })
            .collect();
        let workspace_roots_vec: Vec<String> = workspace_member_roots.iter().cloned().collect();
        let metadata_ok = source_cache.metadata_error().is_none();

        for (cp_path, is_managed) in &clippy_paths {
            // Validate external `<clippy.json>.lints` sidecar fail-closed
            // (missing sidecar fails closed unless `--allow-unverified-clippy` on `scan`;
            // malformed sidecar always fails closed).
            let verified_lints_opt: Option<Vec<String>> = if *is_managed {
                clippy_snapshot_ctx
                    .coverage
                    .as_ref()
                    .and_then(|c| c.lints_enabled.clone())
            } else {
                crate::clippy::resolve_sidecar(cp_path, req.clippy.allow_unverified)
                    .map_err(|err| RunError::Refused(GateRefusal::InvalidConfig { detail: err }))?
            };

            let ingested = ingest_clippy_json_two_plane(
                cp_path,
                source_cache.workspace_root(),
                &two_plane_opts,
            )
            .map_err(|err| {
                RunError::Refused(GateRefusal::InvalidConfig {
                    detail: err.to_string(),
                })
            })?;

            if !*is_managed {
                if clippy_snapshot_ctx.coverage.is_none() {
                    clippy_snapshot_ctx.coverage = Some(ClippyCoverage {
                        provenance: Provenance::External,
                        lints_enabled: verified_lints_opt.clone(),
                        toolchain: None,
                        head: ingested
                            .provenance
                            .as_ref()
                            .and_then(|p| p.repo_head_sha.clone()),
                    });
                }
                if clippy_snapshot_ctx.json_path.is_none() {
                    clippy_snapshot_ctx.json_path = Some(cp_path.clone());
                }
            }

            raw_findings.extend(ingested.wire_findings());
            for note in &ingested.shape_notes {
                proxy_shape_notes.push(format!(
                    "{} @ {}:{}: {}",
                    note.lint, note.path, note.line, note.message
                ));
            }
            if let Some(prov) = ingested.provenance {
                // When Cargo workspace member roots are known, keep only roots that
                // belong to actual workspace members (excluding non-member path deps
                // nested inside the repository directory).
                let compiled_roots: Vec<String> = if workspace_member_roots.is_empty() {
                    ingested.compiled_roots.into_iter().collect()
                } else {
                    ingested
                        .compiled_roots
                        .into_iter()
                        .filter(|root| workspace_member_roots.contains(root))
                        .collect()
                };
                let content_ok =
                    metadata_ok && ingested.build_finished_success && !compiled_roots.is_empty();
                let (repo_head_sha, freshness_ok) = if *is_managed {
                    (workspace_head_sha.clone(), true)
                } else {
                    let mtime_fresh_vs_sources = newest_prod_mtime
                        .is_some_and(|src_mtime| prov.mtime_unix_secs >= src_mtime);
                    let fresh = match workspace_head_sha.as_deref() {
                        Some(cur_head) => {
                            let head_matches = prov.repo_head_sha.as_deref() == Some(cur_head);
                            let mtime_vs_commit = head_commit_secs
                                .is_none_or(|commit_secs| prov.mtime_unix_secs >= commit_secs);
                            head_matches && mtime_fresh_vs_sources && mtime_vs_commit
                        }
                        None => prov.repo_head_sha.is_none() && mtime_fresh_vs_sources,
                    };
                    (prov.repo_head_sha, fresh)
                };
                let (verified, lints_enabled) = match verified_lints_opt {
                    Some(lints) if freshness_ok && content_ok => (true, lints),
                    _ => (false, Vec::new()),
                };
                external_artifacts.push(ExternalArtifactProvenance {
                    tool: prov.tool,
                    source_path: prov.source_path,
                    mtime_unix_secs: prov.mtime_unix_secs,
                    repo_head_sha,
                    verified,
                    lints_enabled,
                    compiled_roots,
                    workspace_roots: workspace_roots_vec.clone(),
                });
            }
        }

        metrics_snapshot = build_metrics_snapshot(
            &source_cache,
            req.config,
            &telemetry,
            t2_hir_recursion,
            &t2_hir_wildcard_discards,
            &t2_hir_boolean_traps,
            &clippy_snapshot_ctx,
            req.semantic,
            req.with_churn,
            req.invocation_cwd,
            req.config_root,
            req.caller,
        )
        .map_err(RunError::Internal)?;

        let t1_state = if let Some(err) = source_cache.metadata_error() {
            MeasurementState::Degraded {
                reason: format!("cargo metadata failed: {err}"),
            }
        } else if !workspace_skipped.is_empty() {
            MeasurementState::Degraded {
                reason: format!(
                    "{} workspace file(s) skipped (> 2 MiB, @generated, or parse/read error)",
                    workspace_skipped.len()
                ),
            }
        } else {
            MeasurementState::Measured
        };

        tier_receipts.push(TierReceipt {
            tier: Tier::T1,
            state: t1_state,
            files_measured: workspace_measured_count,
            files_total: workspace_total_count,
            skipped_files: workspace_skipped,
            duration_ms: t1_start.elapsed().as_millis() as u64,
            invocation_count: 0,
        });
    } else {
        tier_receipts.push(TierReceipt {
            tier: Tier::T1,
            state: MeasurementState::Skipped {
                reason: "tier_not_requested".to_string(),
            },
            files_measured: 0,
            files_total: 0,
            skipped_files: Vec::new(),
            duration_ms: 0,
            invocation_count: 0,
        });
    }

    tier_receipts.sort_by_key(|r| r.tier);

    // 5. Apply strict/default severity normalization on findings.
    if req.strict {
        crate::lint_contracts::apply_strict_promotion_to_findings(&mut raw_findings);
    } else {
        crate::lint_contracts::apply_default_demotion_to_findings(&mut raw_findings);
    }

    // 6. Stamp complete ComparabilityTuple.
    let policy_snapshot_val = serde_json::to_value(req.config.policy.to_snapshot())
        .map_err(|e| RunError::Internal(format!("failed to serialize policy snapshot: {e}")))?;
    let mut comparability = ComparabilityTuple::current(policy_snapshot_val);
    comparability.rustc_version_verbose = t2_rustc_version;
    comparability.wrapped_command = t2_wrapped_command;
    comparability.feature_flags = extract_feature_flags_from_command(req.command);
    comparability.rustflags = resolve_effective_rustflags(req.command);
    comparability.repo_head_sha = workspace_head_sha;
    comparability.external_artifacts = external_artifacts;

    // 7. Explicit memory release: drop parsed syn::File ASTs BEFORE building/rendering Layer B (`[[HE1109]]` Risk 1).
    drop(test_context);
    drop(source_cache);

    // 8. Build Layer A ObservationLedger.
    let ledger = build_observation_ledger(LedgerBuildInput {
        run_id: run_id.clone(),
        generated_at: None,
        comparability,
        tier_receipts,
        raw_findings,
        diagnostic_shape_items,
        proxy_shape_notes,
        fn_shapes,
        suppressions,
        per_file_sloc,
        touched_files,
        since_ref,
        metrics_snapshot,
    })
    .map_err(|e| RunError::Internal(format!("failed to build observation ledger: {e}")))?;

    // 9. Persist `ledger.json` into `run_dir` whenever `run_dir` was prepared.
    let mut ledger_json_path = None;
    if let Some(p) = prepared {
        let lp = p.run_dir.join("ledger.json");
        let pretty = ledger
            .to_json_pretty()
            .map_err(|e| RunError::Internal(format!("failed to serialize ledger.json: {e}")))?;
        std::fs::write(&lp, pretty)
            .map_err(|e| RunError::Io(format!("could not write {}: {e}", lp.display())))?;
        ledger_json_path = Some(lp);
    }

    Ok(RunOutput {
        ledger,
        run_dir: prepared.map(|p| p.run_dir.clone()),
        invocations_dir: prepared.map(|p| p.invocations_dir.clone()),
        ledger_json_path,
        wrapped_ok: t2_wrapped_ok,
        t2_refusal,
        extra_suppressions,
        created_managed_clippy,
    })
}

struct T2DriverResult {
    invocations: Vec<InvocationReport>,
    rustc_version_verbose: Option<String>,
    wrapped_ok: bool,
    exit_code: Option<i32>,
}

fn execute_t2_driver(
    command: &[String],
    prepared: &PreparedRun,
    source_cache: &WorkspaceSourceCache,
    policy: &PolicyConfig,
    invocation_cwd: Option<&Path>,
    strict: bool,
) -> Result<T2DriverResult, RunError> {
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]).env(RUN_DIR_ENV, &prepared.run_dir);

    // Strip every forbidden `HEUR_*` / `HEURISTIC_*` env var from the child so
    // resolved settings travel exclusively through `$HEURISTIC_RUN_DIR/hir_config.json`.
    for (key, _) in std::env::vars_os() {
        let key_str = key.to_string_lossy();
        if is_forbidden_env_var(&key_str) {
            cmd.env_remove(&key);
        }
    }

    let (driver_absent, rustc_version_verbose) = match resolve_and_probe() {
        HirDriverLookup::Available(driver) => {
            cmd.env("RUSTC_WORKSPACE_WRAPPER", &driver.bin_path);
            if let Some(rustc_path) = &driver.rustc_path {
                cmd.env("RUSTC", rustc_path);
            }
            (false, Some(driver.version.rustc_version_verbose))
        }
        HirDriverLookup::Absent => {
            if command_invokes_cargo(command) {
                return Err(missing_hir_refusal());
            }
            // Non-Cargo synthetic commands (e.g. `sh -c` fixture tests) leave
            // RUSTC / RUSTC_WORKSPACE_WRAPPER unset so `heur-core` tests run
            // nightly-free; empty invocations still refuse fail-closed below.
            cmd.env_remove("RUSTC_WORKSPACE_WRAPPER");
            (true, None)
        }
        HirDriverLookup::Refused(refusal) => {
            return Err(RunError::Refused(refusal));
        }
    };

    if std::env::var_os("CARGO_TARGET_DIR").is_none() {
        cmd.env("CARGO_TARGET_DIR", "target/heur");
    }

    let hir_config = HirConfigSnapshot {
        wire_schema_version: SCHEMA_VERSION,
        run_id: prepared.run_id.clone(),
        strict_mode: strict,
        workspace_crates: source_cache.workspace_crates().to_vec(),
        dev_only_features: policy.exclusions.dev_only_features.clone(),
        blocking_callees: policy.trigger_lists.blocking_callees.clone(),
        unbounded_channel_paths: policy.trigger_lists.unbounded_channel_paths.clone(),
        application_libraries: policy.trigger_lists.application_libraries.clone(),
        durability_hints: (!policy.trigger_lists.durability_hints.is_empty())
            .then(|| policy.trigger_lists.durability_hints.clone()),
    };
    let hir_config_path = prepared.run_dir.join(HIR_CONFIG_FILENAME);
    let hir_config_json = serde_json::to_vec_pretty(&hir_config).map_err(|e| {
        RunError::Internal(format!("failed to serialize {HIR_CONFIG_FILENAME}: {e}"))
    })?;
    std::fs::write(&hir_config_path, hir_config_json).map_err(|e| {
        RunError::Io(format!(
            "could not write {}: {e}",
            hir_config_path.display()
        ))
    })?;

    if let Some(cwd) = invocation_cwd {
        let known_ws = source_cache
            .has_cargo_metadata()
            .then(|| source_cache.workspace_root());
        invalidate_workspace_cargo_fingerprints(command, &cmd, cwd, known_ws);
    }

    let status = cmd
        .status()
        .map_err(|e| RunError::Internal(format!("failed to launch {command:?}: {e}")))?;
    crate::frontend::warn_if_overridden(&prepared.run_dir);

    if driver_absent && invocations_dir_is_empty(&prepared.invocations_dir) {
        return Err(missing_hir_refusal());
    }

    let invocations = aggregate_invocations_dir(&prepared.invocations_dir).map_err(|err| {
        RunError::Refused(GateRefusal::MissingRequiredTier {
            tier: Tier::T2,
            reason: format!("failed to aggregate T2 invocation artifacts: {err}"),
        })
    })?;

    Ok(T2DriverResult {
        invocations,
        rustc_version_verbose,
        wrapped_ok: status.success(),
        exit_code: status.code(),
    })
}

fn resolve_effective_rustflags(command: &[String]) -> Option<String> {
    for arg in command {
        if let Some(val) = arg.strip_prefix("RUSTFLAGS=") {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
        if let Some(val) = arg.strip_prefix("CARGO_ENCODED_RUSTFLAGS=") {
            if !val.is_empty() {
                return Some(val.replace('\x1f', " "));
            }
        }
    }
    if let Ok(val) = std::env::var("RUSTFLAGS") {
        if !val.is_empty() {
            return Some(val);
        }
    }
    if let Ok(val) = std::env::var("CARGO_ENCODED_RUSTFLAGS") {
        if !val.is_empty() {
            return Some(val.replace('\x1f', " "));
        }
    }
    None
}

fn extract_non_attr_suppressions(
    cache: &WorkspaceSourceCache,
    filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
    policy: &PolicyConfig,
) -> Vec<NonAttrSuppressionSite> {
    let mut sites = extract_dev_only_feature_sites(cache, filter);
    let markers = &policy.exclusions.justification_comment_markers;
    if markers.is_empty() {
        return sites;
    }
    for cached in cache.files() {
        if !cached.is_production_for(filter) || test_context.is_test(&cached.relative_path) {
            continue;
        }
        let Some(ast) = cached.parsed() else {
            continue;
        };
        let masked = filter.masked_ranges_for_file(&ast);
        let line_starts = crate::cfg::compute_line_starts(cached.source_str());
        for (idx, line_text) in cached.source_str().lines().enumerate() {
            let line_no = idx + 1;
            let byte_start = line_starts.get(idx).copied().unwrap_or(0);
            let byte_end = byte_start + line_text.len();
            if crate::cfg::range_is_masked(&masked, byte_start, byte_end) {
                continue;
            }
            if !line_text.contains("//") {
                continue;
            }
            for marker in markers {
                if !marker.is_empty() && line_text.contains(marker.as_str()) {
                    sites.push(NonAttrSuppressionSite {
                        path: cached.relative_path.clone(),
                        line: line_no,
                        kind: ApprovedSuppressionKind::JustificationComment,
                        lint_or_feature: marker.clone(),
                    });
                }
            }
        }
    }
    sites
}

pub(super) fn invocations_dir_is_empty(invocations_dir: &Path) -> bool {
    match std::fs::read_dir(invocations_dir) {
        Ok(mut entries) => entries.next().is_none(),
        Err(_) => true,
    }
}

pub(super) fn missing_hir_refusal() -> RunError {
    let disabled_by_env = std::env::var_os(HEUR_HIR_BIN_ENV)
        .is_some_and(|v| v.to_string_lossy().eq_ignore_ascii_case("none"));
    let reason = if disabled_by_env {
        format!(
            "heur-hir companion disabled via {HEUR_HIR_BIN_ENV}=none; T2 HIR analysis cannot run"
        )
    } else {
        format!(
            "heur-hir companion binary not found (searched ${HEUR_HIR_BIN_ENV}, sibling of heur, and $PATH); install via `{REBUILD_HIR_COMMAND}`"
        )
    };
    RunError::Refused(GateRefusal::MissingRequiredTier {
        tier: Tier::T2,
        reason,
    })
}

pub(super) fn command_invokes_cargo(command: &[String]) -> bool {
    command.iter().any(|arg| {
        Path::new(arg)
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|stem| stem == "cargo")
    })
}

fn normalize_against_root(raw: &str, workspace_root: &Path) -> String {
    let p = Path::new(raw);
    if p.is_absolute() {
        if let Ok(rel) = p.strip_prefix(workspace_root) {
            return crate::path_identity::normalize(&rel.to_string_lossy());
        }
        if let (Ok(cp), Ok(cr)) = (
            std::fs::canonicalize(p),
            std::fs::canonicalize(workspace_root),
        ) {
            if let Ok(rel) = cp.strip_prefix(&cr) {
                return crate::path_identity::normalize(&rel.to_string_lossy());
            }
        }
    }
    crate::path_identity::normalize(raw)
}

fn mint_run_id() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{pid}-{ns:09x}", pid = std::process::id())
}
