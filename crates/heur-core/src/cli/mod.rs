//! CLI orchestration for stable `heur` (`scan`, `gate`, `fix-plan`, `baseline`, `init`).

mod args;
mod baseline;
mod fingerprint;
mod gate;
pub mod hir_driver;
mod runner;
mod scan;
#[cfg(test)]
mod tests;
mod triage;

pub use args::{BaselineAction, Cli, ReportFileOptions, SemanticMode, SemanticOptions, SubCmd};

use clap::Parser;
use std::process::ExitCode;

/// Internal IPC environment variable pointing `heur-hir` to the active run directory.
pub const RUN_DIR_ENV: &str = "HEURISTIC_RUN_DIR";

/// Known subcommand names.
pub const SUBCOMMANDS: &[&str] = &["scan", "gate", "fix-plan", "baseline", "init"];

/// Entry point called from `bin/heur.rs`.
pub fn run_orchestration(argv: Vec<String>) -> ExitCode {
    let cli = match Cli::try_parse_from(argv) {
        Ok(c) => c,
        Err(e) => {
            // discarded-error-ok: best-effort clap error output before returning exit code
            let _ = e.print();
            return if e.exit_code() == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            };
        }
    };
    match cli.command {
        cmd @ SubCmd::Scan { .. } => scan::execute_scan_command(cmd),
        cmd @ SubCmd::Gate { .. } => gate::execute_gate_command(cmd),
        cmd @ SubCmd::FixPlan { .. } => baseline::execute_fix_plan_command(cmd),
        SubCmd::Baseline { action } => baseline::execute_baseline_action(action),
        SubCmd::Init {
            root,
            force,
            print_workspace_lints,
        } => crate::init::run_init(crate::init::InitOptions {
            root,
            force,
            print_workspace_lints,
        }),
    }
}
