//! `heur-hir` — pure rustc driver / `RUSTC_WORKSPACE_WRAPPER` binary.
//!
//! Modes:
//! 1. `--version --json` — prints compile-time `rustc -vV`, `HEUR_HIR_SYSROOT`,
//!    and `wire_schema_version` as JSON and exits 0.
//! 2. `RUSTC_WORKSPACE_WRAPPER` — cargo invokes `heur-hir <rustc> <args>`;
//!    argv[1] is stripped and the remainder runs through `rustc_driver`.
//! 3. Direct rustc driver — `heur-hir --edition=2021 file.rs`.
//!
//! Zero clap CLI orchestration: all orchestration lives in stable `heur`.

#![feature(rustc_private)]

extern crate rustc_driver;
extern crate rustc_interface;
extern crate rustc_middle;
extern crate rustc_session;

use rustc_driver::Callbacks;
use rustc_interface::interface;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct HeuristicCallbacks {
    rustc_args: Vec<String>,
    flush_failed: Arc<AtomicBool>,
}

impl Callbacks for HeuristicCallbacks {
    fn config(&mut self, config: &mut interface::Config) {
        // HE1089: parallel late-lint queries can deadlock on rustc 1.102,
        // and our collector requires deterministic single-threaded execution.
        let requested = config.opts.jobs.frontend.limit().get();
        config.opts.jobs.frontend = rustc_session::config::JobsMode::Sequential;
        if requested > 1 {
            heur_core::frontend::record_override();
        }

        let previous = config.register_lints.take();
        config.register_lints = Some(Box::new(move |sess, store| {
            if let Some(prev) = &previous {
                (prev)(sess, store);
            }
            heur_hir::register_lints(store);
        }));
    }

    fn after_analysis<'tcx>(
        &mut self,
        compiler: &interface::Compiler,
        _tcx: rustc_middle::ty::TyCtxt<'tcx>,
    ) -> rustc_driver::Compilation {
        if let Err(err) = heur_hir::collector::flush_invocation(
            &self.rustc_args,
            compiler.sess.opts.jobs.frontend.limit().get(),
        ) {
            eprintln!("heur-hir: failed to flush invocation artifact: {err}");
            self.flush_failed.store(true, Ordering::SeqCst);
            return rustc_driver::Compilation::Stop;
        }
        rustc_driver::Compilation::Continue
    }
}

fn is_version_json_query(args: &[String]) -> bool {
    args.len() == 3
        && ((args[1] == "--version" && args[2] == "--json")
            || (args[1] == "--json" && args[2] == "--version"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();

    if is_version_json_query(&args) {
        let info = heur_hir::driver_version();
        match serde_json::to_string(&info) {
            Ok(json) => {
                println!("{json}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("heur-hir: failed to serialize version info: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if let Err(err) = heur_hir::hir_config::load_and_validate() {
        eprintln!("heur-hir: invalid hir_config.json: {err}");
        return ExitCode::FAILURE;
    }

    // Strip the RUSTC_WORKSPACE_WRAPPER-supplied rustc path if present so
    // `compiler_entrypoint` sees a clean argv.
    let mut rustc_args = args;
    if rustc_args.len() >= 2 {
        let looks_like_rustc = std::path::Path::new(&rustc_args[1])
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s == "rustc" || s.ends_with("-rustc"));
        if looks_like_rustc {
            rustc_args.remove(1);
        }
    }

    // Non-strict mode: demote historically-Deny lints to warnings so wrapped
    // `cargo check` completes while still collecting every finding.
    if !heur_hir::hir_config::is_strict_mode_enabled() {
        for name in heur_core::lint_contracts::STRICT_LINT_NAMES {
            rustc_args.push(format!("--warn={name}"));
        }
    }

    heur_hir::collector::initialize_target_kind(&rustc_args);

    let flush_failed = Arc::new(AtomicBool::new(false));
    let mut callbacks = HeuristicCallbacks {
        rustc_args: rustc_args.clone(),
        flush_failed: Arc::clone(&flush_failed),
    };
    let exit_code = rustc_driver::catch_with_exit_code(|| {
        rustc_driver::compiler_entrypoint(&rustc_args, &mut callbacks);
    });
    if flush_failed.load(Ordering::SeqCst) {
        return ExitCode::FAILURE;
    }
    exit_code
}
