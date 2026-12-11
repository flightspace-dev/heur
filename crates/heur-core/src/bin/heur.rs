//! `heur` — stable Rust CLI entry point (scan, gate, fix-plan, baseline, init).

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    heur_core::cli::run_orchestration(args)
}
