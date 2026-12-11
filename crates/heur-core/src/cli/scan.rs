//! `heur scan` — zero-config read-only default (`T0,T1`), optional `--stage`,
//! `--tier`, `--clippy-json`, `--clippy`, `--since`, `--strict`, and Layer B
//! lens output (`--format pretty|json|agent-json|sarif|fix-plan`).

use super::args::{ClippyOptions, SemanticMode, SemanticOptions, SubCmd};
use super::runner::{
    cleanup_run_dir, execute_v2_run, resolve_active_tiers, warn_and_ignore_forbidden_env_vars,
    RunRequest,
};
use crate::config::{PolicyStage, WorkspaceConfigV2};
use crate::gate::{compute_audit_v2, GateExplain, GateOutcome};
use crate::lenses::{
    build_agent_json_envelope, render_agent_json, render_fix_plan, render_human,
    render_ledger_json, render_sarif, HumanLensOptions, LensFormat,
};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;

pub(super) fn execute_scan_command(cmd: SubCmd) -> ExitCode {
    let SubCmd::Scan {
        format,
        verbose,
        stage,
        tiers,
        since,
        with_churn,
        semantic,
        semantic_source_root,
        semantic_include_tests,
        semantic_scope,
        strict,
        keep_artifacts,
        report_file,
        clippy,
        clippy_json,
        allow_unverified_clippy,
        allow_uninitialized,
        command,
    } = cmd
    else {
        unreachable!("execute_scan_command called with non-Scan subcommand");
    };

    // Warn and ignore forbidden `HEUR_*` / `HEURISTIC_*` env vars (never apply as overrides).
    warn_and_ignore_forbidden_env_vars("scan");

    if allow_uninitialized {
        eprintln!(
            "heur scan: note: `--allow-uninitialized` is deprecated and has no effect; `heur scan` is zero-config read-only by default"
        );
    }

    let (sem_enabled, sem_mode) = match semantic.as_deref() {
        None => (false, SemanticMode::Dual),
        Some(s) => match s.parse::<SemanticMode>() {
            Ok(m) => (true, m),
            Err(e) => {
                eprintln!("heur scan: {e}, using dual mode");
                (true, SemanticMode::Dual)
            }
        },
    };
    let semantic_opts = SemanticOptions {
        enabled: sem_enabled,
        mode: sem_mode,
        source_root: semantic_source_root,
        include_tests: semantic_include_tests,
        scope: semantic_scope,
    };

    let invocation_cwd = std::env::current_dir().ok();
    let cwd_ref = invocation_cwd.as_deref().unwrap_or_else(|| Path::new("."));
    let config_root = crate::init::resolve_workspace_root(
        semantic_opts.source_root.as_deref(),
        &command,
        cwd_ref,
    );

    // Zero-config when `.heur/` & `.heuristic/` are absent; fail closed (exit 2)
    // when `.heur/` contains syntax errors, unknown fields, extra `.toml` files,
    // or schema skew.
    let config = match WorkspaceConfigV2::load(&config_root) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("heur scan: REFUSED: {err}");
            return ExitCode::from(2);
        }
    };

    let active_tiers = resolve_active_tiers(stage, tiers.as_deref(), &command, &config.policy);
    let clippy_opts = ClippyOptions {
        run: clippy,
        json_paths: clippy_json,
        allow_unverified: allow_unverified_clippy,
    };

    let run = match execute_v2_run(&RunRequest {
        caller: "scan",
        config_root: &config_root,
        invocation_cwd: invocation_cwd.as_deref(),
        config: &config,
        active_tiers,
        since: since.as_deref(),
        strict,
        with_churn,
        semantic: &semantic_opts,
        clippy: &clippy_opts,
        command: &command,
        keep_artifacts,
        always_prepare_run_dir: false,
        fail_fast_on_t2_refusal: true,
    }) {
        Ok(output) => output,
        Err(err) => {
            eprintln!("heur scan: {err}");
            return err.exit_code();
        }
    };

    let render_ctx = ScanRenderContext {
        ledger: &run.ledger,
        config: &config,
        stage,
        format,
        verbose,
        keep_artifacts,
        ledger_json_path: &run.ledger_json_path,
        extra_suppressions: &run.extra_suppressions,
    };
    let rendered = match render_scan_output(&render_ctx) {
        Ok(text) => text,
        Err(err) => {
            if !keep_artifacts {
                if let (Some(rd), Some(id)) = (&run.run_dir, &run.invocations_dir) {
                    cleanup_run_dir(rd, id, run.created_managed_clippy);
                }
            }
            eprintln!("heur scan: {err}");
            return ExitCode::from(3);
        }
    };

    let default_report_dir = crate::init::resolve_default_report_dir(
        semantic_opts.source_root.as_deref(),
        &command,
        cwd_ref,
    );
    report_file.print(
        rendered,
        &run.ledger.run_id,
        "scan",
        format,
        &default_report_dir,
    );

    if !keep_artifacts {
        if let (Some(rd), Some(id)) = (&run.run_dir, &run.invocations_dir) {
            cleanup_run_dir(rd, id, run.created_managed_clippy);
        }
    }

    if run.wrapped_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

struct ScanRenderContext<'a> {
    ledger: &'a crate::ledger::ObservationLedger,
    config: &'a WorkspaceConfigV2,
    stage: Option<PolicyStage>,
    format: LensFormat,
    verbose: bool,
    keep_artifacts: bool,
    ledger_json_path: &'a Option<std::path::PathBuf>,
    extra_suppressions: &'a [crate::gate::NonAttrSuppressionSite],
}

fn render_scan_output(ctx: &ScanRenderContext<'_>) -> Result<String, String> {
    let ledger = ctx.ledger;
    match ctx.format {
        LensFormat::Pretty => Ok(render_human(
            ledger,
            None,
            &HumanLensOptions {
                verbose: ctx.verbose,
                ..HumanLensOptions::default()
            },
        )),
        LensFormat::Json => render_ledger_json(ledger)
            .map_err(|e| format!("failed to serialize ObservationLedger: {e}")),
        LensFormat::AgentJson => {
            let effective_stage = ctx.stage.unwrap_or(PolicyStage::Fast);
            let today = crate::catalog::today_utc_ymd();
            let audit = compute_audit_v2(
                ledger,
                None,
                &ctx.config.policy,
                &today,
                ctx.extra_suppressions,
            );
            let explain = GateExplain {
                outcome: GateOutcome::Pass,
                stage: effective_stage,
                required_tiers: ctx.config.policy.tiers_for_stage(effective_stage).to_vec(),
                tier_receipts: ledger.tier_receipts.clone(),
                policy_diff: None,
                audit,
                failures: Vec::new(),
                require_improvement: false,
                retained_run_dir: if ctx.keep_artifacts {
                    ctx.ledger_json_path
                        .as_ref()
                        .and_then(|p| p.parent())
                        .map(|p| p.display().to_string())
                } else {
                    None
                },
                culprit_finding_ids: Vec::new(),
            };
            let touched: Option<BTreeSet<String>> = ledger
                .since_ref
                .as_ref()
                .map(|_| ledger.touched_files.iter().cloned().collect());
            let full_path = if ctx.keep_artifacts {
                ctx.ledger_json_path
                    .as_ref()
                    .map(|p| p.display().to_string())
            } else {
                None
            };
            let envelope = build_agent_json_envelope(ledger, &explain, touched.as_ref(), full_path);
            render_agent_json(&envelope)
                .map_err(|e| format!("failed to serialize AgentJsonEnvelope: {e}"))
        }
        LensFormat::Sarif => {
            render_sarif(ledger).map_err(|e| format!("failed to serialize SARIF: {e}"))
        }
        LensFormat::FixPlan => Ok(render_fix_plan(ledger, None)),
    }
}
