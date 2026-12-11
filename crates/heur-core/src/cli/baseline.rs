//! `heur baseline capture|merge|show` and `heur fix-plan` (`[[HE1109]]` Items 19–20).

use super::args::{BaselineAction, ClippyOptions, SemanticOptions, SubCmd};
use super::runner::{
    check_fail_closed_init, cleanup_run_dir, execute_v2_run, resolve_active_tiers,
    warn_and_ignore_forbidden_env_vars, RunRequest,
};
use crate::catalog::Tier;
use crate::config::{validate_process_env_vars, PolicyStage, WorkspaceConfigV2};
use crate::ledger::{BaselineV2, MeasurementState, ObservationLedger};
use crate::lenses::{render_fix_plan, LensFormat};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub(super) fn execute_baseline_action(action: BaselineAction) -> ExitCode {
    match action {
        BaselineAction::Capture {
            baseline,
            stage,
            tiers,
            clippy_json,
            replace_tiers,
            strict,
            keep_artifacts,
            allow_uninitialized,
            command,
        } => baseline_capture(
            baseline,
            stage,
            tiers,
            clippy_json,
            replace_tiers,
            strict,
            keep_artifacts,
            allow_uninitialized,
            command,
        ),
        BaselineAction::Merge {
            report,
            baseline,
            keep_resolved,
        } => baseline_merge(report, baseline, keep_resolved),
        BaselineAction::Show { baseline, format } => baseline_show(baseline, &format),
    }
}

#[allow(clippy::too_many_arguments)]
fn baseline_capture(
    baseline_path_opt: Option<PathBuf>,
    stage: Option<PolicyStage>,
    tiers: Option<Vec<Tier>>,
    clippy_json: Vec<PathBuf>,
    replace_tiers: bool,
    strict: bool,
    keep_artifacts: bool,
    allow_uninitialized: bool,
    command: Vec<String>,
) -> ExitCode {
    if let Err(err) = validate_process_env_vars() {
        eprintln!("heur baseline capture: REFUSED: {err}");
        return ExitCode::from(2);
    }

    let invocation_cwd = std::env::current_dir().ok();
    let cwd_ref = invocation_cwd.as_deref().unwrap_or_else(|| Path::new("."));
    let config_root = crate::init::resolve_workspace_root(None, &command, cwd_ref);

    let config = match WorkspaceConfigV2::load(&config_root) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("heur baseline capture: REFUSED: {err}");
            return ExitCode::from(2);
        }
    };

    if let Err(signpost) = check_fail_closed_init(
        "baseline capture",
        &config_root,
        cwd_ref,
        allow_uninitialized,
    ) {
        eprintln!("{signpost}");
        return ExitCode::from(2);
    }

    let path = baseline_path_opt
        .map(|p| if p.is_absolute() { p } else { cwd_ref.join(p) })
        .unwrap_or_else(|| crate::init::resolve_default_baseline_path(None, &command, cwd_ref));

    let existing = if path.exists() {
        match BaselineV2::load(&path) {
            Ok(b) => Some(b),
            Err(crate::ledger::BaselineError::UnsupportedVersion { .. }) => {
                // Capturing a fresh v2 baseline is the documented upgrade path from v1.
                None
            }
            Err(err) => {
                eprintln!(
                    "heur baseline capture: could not read existing baseline {}: {err}",
                    path.display()
                );
                return ExitCode::from(err.exit_code() as u8);
            }
        }
    } else {
        None
    };

    let active_tiers = resolve_active_tiers(stage, tiers.as_deref(), &command, &config.policy);
    let clippy_opts = ClippyOptions {
        run: false,
        json_paths: clippy_json,
        allow_unverified: false,
    };

    let run = match execute_v2_run(&RunRequest {
        caller: "baseline capture",
        config_root: &config_root,
        invocation_cwd: invocation_cwd.as_deref(),
        config: &config,
        active_tiers: active_tiers.clone(),
        since: None,
        strict,
        with_churn: false,
        semantic: &SemanticOptions::default(),
        clippy: &clippy_opts,
        command: &command,
        keep_artifacts,
        always_prepare_run_dir: false,
        fail_fast_on_t2_refusal: true,
    }) {
        Ok(output) => output,
        Err(err) => {
            eprintln!("heur baseline capture: {err}");
            return err.exit_code();
        }
    };

    // Fail closed if any requested tier failed or produced zero coverage on T1/T2.
    for tier in &active_tiers {
        if let Some(receipt) = run.ledger.tier_receipt(*tier) {
            if let MeasurementState::Failed { ref reason } = receipt.state {
                eprintln!("heur baseline capture: REFUSED: tier `{tier}` failed: {reason}");
                cleanup_if_needed(&run, keep_artifacts);
                return ExitCode::from(2);
            }
            if matches!(tier, Tier::T1 | Tier::T2) && receipt.files_total == 0 {
                eprintln!(
                    "heur baseline capture: REFUSED: tier `{tier}` reported files_total == 0"
                );
                cleanup_if_needed(&run, keep_artifacts);
                return ExitCode::from(2);
            }
        }
    }
    if !run.wrapped_ok {
        eprintln!("heur baseline capture: REFUSED: wrapped command exited non-zero");
        cleanup_if_needed(&run, keep_artifacts);
        return ExitCode::from(2);
    }

    let extra_suppressions: Vec<_> = run
        .extra_suppressions
        .iter()
        .map(|s| (s.path.clone(), s.kind, s.lint_or_feature.clone()))
        .collect();
    let baseline = match BaselineV2::capture_with_extra_suppressions(
        &run.ledger,
        existing.as_ref(),
        replace_tiers,
        &extra_suppressions,
    ) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("heur baseline capture: REFUSED: {err}");
            cleanup_if_needed(&run, keep_artifacts);
            return ExitCode::from(err.exit_code() as u8);
        }
    };

    if let Err(err) = baseline.save(&path) {
        eprintln!(
            "heur baseline capture: could not write {}: {err}",
            path.display()
        );
        cleanup_if_needed(&run, keep_artifacts);
        return ExitCode::from(err.exit_code() as u8);
    }

    cleanup_if_needed(&run, keep_artifacts);
    println!(
        "Captured {} finding(s) and {} approved suppression(s) into {} (schema v2).",
        baseline.entries.len(),
        baseline.approved_suppressions.len(),
        path.display()
    );
    ExitCode::SUCCESS
}

fn baseline_merge(
    report_path: PathBuf,
    baseline_path_opt: Option<PathBuf>,
    keep_resolved: bool,
) -> ExitCode {
    if let Err(err) = validate_process_env_vars() {
        eprintln!("heur baseline merge: REFUSED: {err}");
        return ExitCode::from(2);
    }

    let invocation_cwd = std::env::current_dir().ok();
    let cwd_ref = invocation_cwd.as_deref().unwrap_or_else(|| Path::new("."));
    let path = baseline_path_opt
        .map(|p| if p.is_absolute() { p } else { cwd_ref.join(p) })
        .unwrap_or_else(|| crate::init::resolve_default_baseline_path(None, &[], cwd_ref));

    let ledger = match ObservationLedger::load(&report_path) {
        Ok(l) => l,
        Err(err) => {
            eprintln!(
                "heur baseline merge: could not read ObservationLedger {}: {err}",
                report_path.display()
            );
            return ExitCode::from(2);
        }
    };

    // Fail closed if any active workspace tier in the source ledger failed.
    for receipt in &ledger.tier_receipts {
        if let MeasurementState::Failed { ref reason } = receipt.state {
            eprintln!(
                "heur baseline merge: REFUSED: source ledger tier `{}` failed: {reason}",
                receipt.tier
            );
            return ExitCode::from(2);
        }
    }

    let (baseline, stats) = if path.exists() {
        let mut existing = match BaselineV2::load(&path) {
            Ok(b) => b,
            Err(err) => {
                eprintln!(
                    "heur baseline merge: REFUSED: could not read {}: {err}",
                    path.display()
                );
                return ExitCode::from(err.exit_code() as u8);
            }
        };
        let stats = match existing.merge_ledger(&ledger, keep_resolved) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("heur baseline merge: REFUSED: {err}");
                return ExitCode::from(err.exit_code() as u8);
            }
        };
        (existing, stats)
    } else {
        let captured = match BaselineV2::capture(&ledger, None, false) {
            Ok(b) => b,
            Err(err) => {
                eprintln!("heur baseline merge: REFUSED: {err}");
                return ExitCode::from(err.exit_code() as u8);
            }
        };
        let added = captured.entries.len();
        let stats = crate::ledger::MergeStatsV2 {
            added,
            ..Default::default()
        };
        (captured, stats)
    };

    if let Err(err) = baseline.save(&path) {
        eprintln!(
            "heur baseline merge: could not write {}: {err}",
            path.display()
        );
        return ExitCode::from(err.exit_code() as u8);
    }

    // Ensure `baseline` is used cleanly even without mutation warnings.
    let total_entries = baseline.entries.len();
    println!(
        "Merged into {} ({total_entries} total): {} matched (id), {} matched (rkey), {} added, {} resolved, {} unverified disappearances retained.",
        path.display(),
        stats.matched_by_id,
        stats.matched_by_rkey,
        stats.added,
        stats.resolved,
        stats.unverified_disappearances
    );
    ExitCode::SUCCESS
}

fn baseline_show(baseline_path_opt: Option<PathBuf>, format: &str) -> ExitCode {
    let invocation_cwd = std::env::current_dir().ok();
    let cwd_ref = invocation_cwd.as_deref().unwrap_or_else(|| Path::new("."));
    let path = baseline_path_opt
        .map(|p| if p.is_absolute() { p } else { cwd_ref.join(p) })
        .unwrap_or_else(|| crate::init::resolve_default_baseline_path(None, &[], cwd_ref));

    let baseline = match BaselineV2::load(&path) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("heur baseline show: {err}");
            return ExitCode::from(err.exit_code() as u8);
        }
    };

    match format.trim().to_ascii_lowercase().as_str() {
        "json" => match serde_json::to_string_pretty(&baseline) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("heur baseline show: serialization failed: {err}");
                ExitCode::from(3)
            }
        },
        "pretty" => {
            println!(
                "Baseline v{} ({}) — {} finding(s), {} approved suppression(s)",
                baseline.schema_version,
                path.display(),
                baseline.entries.len(),
                baseline.approved_suppressions.len(),
            );
            println!(
                "  heur {} | lint_set {}",
                baseline.comparability.heur_version, baseline.comparability.lint_set_version
            );
            for receipt in &baseline.tier_receipts {
                println!(
                    "  tier {}: {:?} ({}/{})",
                    receipt.tier, receipt.state, receipt.files_measured, receipt.files_total
                );
            }
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("heur baseline show: unknown format `{other}` (valid: pretty, json)");
            ExitCode::from(2)
        }
    }
}

pub(super) fn execute_fix_plan_command(cmd: SubCmd) -> ExitCode {
    let SubCmd::FixPlan {
        stage,
        tiers,
        since,
        clippy_json,
        strict,
        keep_artifacts,
        report_file,
        with_churn,
        allow_uninitialized,
        command,
    } = cmd
    else {
        unreachable!("execute_fix_plan_command called with non-FixPlan subcommand");
    };

    warn_and_ignore_forbidden_env_vars("fix-plan");
    if allow_uninitialized {
        eprintln!(
            "heur fix-plan: note: `--allow-uninitialized` is deprecated and has no effect; `heur fix-plan` is zero-config read-only by default"
        );
    }

    let invocation_cwd = std::env::current_dir().ok();
    let cwd_ref = invocation_cwd.as_deref().unwrap_or_else(|| Path::new("."));
    let config_root = crate::init::resolve_workspace_root(None, &command, cwd_ref);

    let config = match WorkspaceConfigV2::load(&config_root) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("heur fix-plan: REFUSED: {err}");
            return ExitCode::from(2);
        }
    };

    let active_tiers = resolve_active_tiers(stage, tiers.as_deref(), &command, &config.policy);
    let clippy_opts = ClippyOptions {
        run: false,
        json_paths: clippy_json,
        allow_unverified: false,
    };

    let run = match execute_v2_run(&RunRequest {
        caller: "fix-plan",
        config_root: &config_root,
        invocation_cwd: invocation_cwd.as_deref(),
        config: &config,
        active_tiers,
        since: since.as_deref(),
        strict,
        with_churn,
        semantic: &SemanticOptions::default(),
        clippy: &clippy_opts,
        command: &command,
        keep_artifacts,
        always_prepare_run_dir: false,
        fail_fast_on_t2_refusal: true,
    }) {
        Ok(output) => output,
        Err(err) => {
            eprintln!("heur fix-plan: {err}");
            return err.exit_code();
        }
    };

    let rendered = render_fix_plan(&run.ledger, None);
    let default_report_dir = crate::init::resolve_default_report_dir(None, &command, cwd_ref);
    report_file.print(
        rendered,
        &run.ledger.run_id,
        "fix-plan",
        LensFormat::FixPlan,
        &default_report_dir,
    );

    cleanup_if_needed(&run, keep_artifacts);

    if run.wrapped_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cleanup_if_needed(run: &super::runner::RunOutput, keep_artifacts: bool) {
    if !keep_artifacts {
        if let (Some(rd), Some(id)) = (&run.run_dir, &run.invocations_dir) {
            cleanup_run_dir(rd, id, run.created_managed_clippy);
        }
    }
}
