//! `heur gate` — tiered fail-closed quality gate (`[[HE1109]]` Part I §6,
//! Part II §§3–5, Phase 4 Item 20).
//!
//! Exit codes:
//! - `0`: `GateOutcome::Pass` (cleans up temporary `run_dir` unless `--keep-artifacts`)
//! - `1`: `GateOutcome::Fail` (retains `run_dir`, prints path in explanation)
//! - `2`: `GateOutcome::Refused` (retains `run_dir`, prints path in explanation)
//! - `3`: internal tool or I/O crash

use super::args::{ClippyOptions, SemanticOptions, SubCmd};
use super::runner::{cleanup_run_dir, execute_v2_run, resolve_active_tiers, RunError, RunRequest};
use crate::catalog::Tier;
use crate::config::{validate_process_env_vars, ConfigError, PolicyStage, WorkspaceConfigV2};
use crate::gate::{evaluate_v2, GateEvalInput, GateExplain, GateOutcome, GateRefusal};
use crate::ledger::{
    BaselineError, BaselineV2, ComparabilityTuple, ObservationLedger, LEDGER_SCHEMA_VERSION,
};
use crate::lenses::{
    build_agent_json_envelope, render_agent_json, render_fix_plan, render_human,
    render_ledger_json, render_sarif, HumanLensOptions, LensFormat,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub(super) fn execute_gate_command(cmd: SubCmd) -> ExitCode {
    let SubCmd::Gate {
        stage,
        tiers,
        since,
        baseline: baseline_path_opt,
        require_improvement,
        clippy_json,
        strict,
        verbose,
        keep_artifacts,
        report_file,
        format,
        with_churn,
        command,
    } = cmd
    else {
        unreachable!("execute_gate_command called with non-Gate subcommand");
    };

    let default_stage = stage.unwrap_or_else(|| {
        if !command.is_empty() && tiers.as_deref().map_or(true, |ts| ts.contains(&Tier::T2)) {
            PolicyStage::Full
        } else {
            PolicyStage::Fast
        }
    });

    // 1. Fail-closed `HEUR_*` / `HEURISTIC_*` environment variable ban FIRST.
    if let Err(ConfigError::ForbiddenEnvVars { vars }) = validate_process_env_vars() {
        let refusal = GateRefusal::EnvOverrideForbidden { vars };
        return emit_pre_run_refusal(refusal, default_stage, require_improvement, format);
    }

    let invocation_cwd = std::env::current_dir().ok();
    let cwd_ref = invocation_cwd.as_deref().unwrap_or_else(|| Path::new("."));
    let config_root = crate::init::resolve_workspace_root(None, &command, cwd_ref);

    // 2. Fail-closed `.heur/{domain,policy}.toml` load & directory allowlist.
    let config = match WorkspaceConfigV2::load(&config_root) {
        Ok(cfg) => cfg,
        Err(err) => {
            let refusal = GateRefusal::InvalidConfig {
                detail: err.to_string(),
            };
            return emit_pre_run_refusal(refusal, default_stage, require_improvement, format);
        }
    };

    // 3. Fail-closed policy file guard: `heur gate` explicitly requires `.heur/policy.toml`
    //    (never falls back to implicit defaults even if `.heur/domain.toml` exists).
    if !crate::init::has_policy_toml(&config_root) {
        let signpost = if crate::init::is_workspace_initialized(&config_root) {
            crate::init::format_missing_policy_signpost("gate", &config_root, cwd_ref)
        } else {
            crate::init::check_workspace_init("gate", &config_root, cwd_ref, false).unwrap_err()
        };
        let refusal = GateRefusal::InvalidConfig { detail: signpost };
        return emit_pre_run_refusal(refusal, default_stage, require_improvement, format);
    }

    // 4. Fail-closed BaselineV2 load (refuses v1 baselines with exit 2 + capture instructions).
    let baseline_path = baseline_path_opt
        .map(|p| if p.is_absolute() { p } else { cwd_ref.join(p) })
        .unwrap_or_else(|| crate::init::resolve_default_baseline_path(None, &command, cwd_ref));
    let baseline = match load_gate_baseline(&baseline_path) {
        Ok(opt) => opt,
        Err(err) => {
            let code = err.exit_code();
            if code == 3 {
                eprintln!("heur gate: {err}");
                return ExitCode::from(3);
            }
            let refusal = GateRefusal::BaselineIncompatible {
                detail: err.to_string(),
            };
            return emit_pre_run_refusal(refusal, default_stage, require_improvement, format);
        }
    };

    // 5. Execute active tiers, build ObservationLedger, and drop WorkspaceSourceCache.
    let active_tiers = resolve_active_tiers(
        Some(default_stage),
        tiers.as_deref(),
        &command,
        &config.policy,
    );
    let clippy_opts = ClippyOptions {
        run: false,
        json_paths: clippy_json,
        allow_unverified: false,
    };

    let run = match execute_v2_run(&RunRequest {
        caller: "gate",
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
        always_prepare_run_dir: true,
        fail_fast_on_t2_refusal: false,
    }) {
        Ok(output) => output,
        Err(RunError::Refused(refusal)) => {
            return emit_pre_run_refusal(refusal, default_stage, require_improvement, format);
        }
        Err(err) => {
            eprintln!("heur gate: {err}");
            return err.exit_code();
        }
    };

    let run_dir_str = run.run_dir.as_ref().map(|p| p.display().to_string());

    // 6. Evaluate v2 gate contract.
    let mut eval_input =
        GateEvalInput::new(&run.ledger, &config.policy, default_stage).with_process_env();
    eval_input.baseline = baseline.as_ref();
    eval_input.require_improvement = require_improvement;
    eval_input.run_dir = run_dir_str.clone();
    eval_input.extra_suppressions = run.extra_suppressions;

    let mut explain = evaluate_v2(&eval_input);

    // Preserve rich `NightlyAbiDrift` metadata (`expected_rustc`, `rebuild_command`)
    // when `hir_driver` detected dynamic-loader ABI drift.
    if let Some(t2_refusal) = run.t2_refusal {
        if matches!(t2_refusal, GateRefusal::NightlyAbiDrift { .. })
            && matches!(
                explain.outcome,
                GateOutcome::Refused(
                    GateRefusal::NightlyAbiDrift { .. } | GateRefusal::MissingRequiredTier { .. }
                )
            )
        {
            explain.outcome = GateOutcome::Refused(t2_refusal);
        }
    }

    // Persist `gate.json` alongside `ledger.json` whenever the run directory will be retained.
    if let Some(ref rd) = run.run_dir {
        if !explain.outcome.is_pass() || keep_artifacts {
            if let Ok(gate_json) = serde_json::to_string_pretty(&explain) {
                // discarded-error-ok: best-effort post-mortem GateExplain dump
                let _ = std::fs::write(rd.join("gate.json"), gate_json);
            }
        }
    }

    // 7. Render Layer B lens output.
    let rendered = match render_gate_output(
        &run.ledger,
        &explain,
        format,
        verbose,
        run.ledger_json_path.as_ref(),
    ) {
        Ok(text) => text,
        Err(err) => {
            if explain.outcome.is_pass() && !keep_artifacts {
                if let (Some(rd), Some(id)) = (&run.run_dir, &run.invocations_dir) {
                    cleanup_run_dir(rd, id, run.created_managed_clippy);
                }
            }
            eprintln!("heur gate: {err}");
            return ExitCode::from(3);
        }
    };

    if let GateOutcome::Refused(ref refusal) = explain.outcome {
        eprintln!("heur gate: REFUSED: {refusal}");
    }

    let default_report_dir = crate::init::resolve_default_report_dir(None, &command, cwd_ref);
    report_file.print(
        rendered,
        &run.ledger.run_id,
        "gate",
        format,
        &default_report_dir,
    );

    // 8. Retain `run_dir` on `outcome != Pass`; clean up ONLY on `Pass` unless `--keep-artifacts`.
    if explain.outcome.is_pass() && !keep_artifacts {
        if let (Some(rd), Some(id)) = (&run.run_dir, &run.invocations_dir) {
            cleanup_run_dir(rd, id, run.created_managed_clippy);
        }
    }

    ExitCode::from(explain.exit_code())
}

fn load_gate_baseline(path: &Path) -> Result<Option<BaselineV2>, BaselineError> {
    if !path.exists() {
        eprintln!(
            "heur gate: no baseline at {} — treating every finding as new. Run `heur baseline capture` first.",
            path.display()
        );
        return Ok(None);
    }
    BaselineV2::load(path).map(Some)
}

fn render_gate_output(
    ledger: &ObservationLedger,
    explain: &GateExplain,
    format: LensFormat,
    verbose: bool,
    ledger_json_path: Option<&PathBuf>,
) -> Result<String, String> {
    match format {
        LensFormat::Pretty => Ok(render_human(
            ledger,
            Some(explain),
            &HumanLensOptions {
                verbose,
                ..HumanLensOptions::default()
            },
        )),
        LensFormat::Json => render_ledger_json(ledger)
            .map_err(|e| format!("failed to serialize ObservationLedger: {e}")),
        LensFormat::AgentJson => {
            let touched: Option<BTreeSet<String>> = ledger
                .since_ref
                .as_ref()
                .map(|_| ledger.touched_files.iter().cloned().collect());
            let full_path = if !explain.outcome.is_pass() {
                ledger_json_path.map(|p| p.display().to_string())
            } else {
                None
            };
            let envelope = build_agent_json_envelope(ledger, explain, touched.as_ref(), full_path);
            render_agent_json(&envelope)
                .map_err(|e| format!("failed to serialize AgentJsonEnvelope: {e}"))
        }
        LensFormat::Sarif => {
            render_sarif(ledger).map_err(|e| format!("failed to serialize SARIF: {e}"))
        }
        LensFormat::FixPlan => Ok(render_fix_plan(ledger, Some(explain))),
    }
}

fn emit_pre_run_refusal(
    refusal: GateRefusal,
    stage: PolicyStage,
    require_improvement: bool,
    format: LensFormat,
) -> ExitCode {
    eprintln!("heur gate: REFUSED: {refusal}");
    if format == LensFormat::AgentJson {
        let explain = GateExplain::refused(
            refusal,
            stage,
            Vec::new(),
            Vec::new(),
            require_improvement,
            None,
        );
        let empty_ledger = ObservationLedger {
            schema_version: LEDGER_SCHEMA_VERSION,
            run_id: format!("refused-{}", std::process::id()),
            generated_at: crate::wire::chrono_like_now(),
            comparability: ComparabilityTuple::current(serde_json::json!({})),
            tier_receipts: Vec::new(),
            findings: Vec::new(),
            experimental: Vec::new(),
            suppressions: Vec::new(),
            diagnostic_shape: Default::default(),
            per_file_sloc: Default::default(),
            touched_files: Vec::new(),
            since_ref: None,
            metrics_snapshot: serde_json::Value::Null,
        };
        let envelope = build_agent_json_envelope(&empty_ledger, &explain, None, None);
        if let Ok(json) = render_agent_json(&envelope) {
            println!("{json}");
        }
    }
    ExitCode::from(2)
}
