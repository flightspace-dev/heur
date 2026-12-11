//! Build script for the floating-nightly `heur-hir` rustc_private companion:
//! 1. Injects the nightly sysroot's `lib` directory as an `-rpath` linker flag
//!    so `heur-hir` can locate `librustc_driver-*.dylib` / `.so` at runtime
//!    without callers setting `DYLD_FALLBACK_LIBRARY_PATH` / `LD_LIBRARY_PATH`.
//! 2. Bakes compile-time `HEUR_HIR_SYSROOT` (`rustc --print sysroot`) and
//!    `HEUR_HIR_RUSTC_VERSION_VERBOSE` (`rustc -vV`, newline-escaped) so
//!    `heur-hir --version --json` can report its exact compiler ABI to `heur`.

use std::process::Command;

fn main() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());

    if let Some(sysroot) = run_rustc(&rustc, &["--print", "sysroot"]) {
        let lib_dir = format!("{sysroot}/lib");
        println!("cargo:rustc-link-arg=-Wl,-rpath,{lib_dir}");
        println!("cargo:rustc-env=HIR_BUILD_SYSROOT={sysroot}");
    }

    if let Some(verbose) = run_rustc(&rustc, &["-vV"]) {
        // Cargo parses `cargo:rustc-env=K=V` line-by-line, so escape newlines
        // losslessly; `heur_hir::rustc_version_verbose()` restores them.
        let encoded = verbose.replace('\r', "").replace('\n', "\\n");
        println!("cargo:rustc-env=HIR_BUILD_RUSTC_VERSION_VERBOSE={encoded}");
    }

    println!("cargo:rerun-if-env-changed=RUSTC");
    println!("cargo:rerun-if-env-changed=RUSTUP_TOOLCHAIN");
}

fn run_rustc(rustc: &str, args: &[&str]) -> Option<String> {
    let output = match Command::new(rustc).args(args).output() {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            eprintln!(
                "cargo:warning=heur-hir build.rs: `{rustc} {}` exited with {}",
                args.join(" "),
                o.status
            );
            return None;
        }
        Err(e) => {
            eprintln!("cargo:warning=heur-hir build.rs: could not invoke {rustc}: {e}");
            return None;
        }
    };

    match std::str::from_utf8(&output.stdout) {
        Ok(s) => Some(s.trim().to_string()),
        Err(_) => {
            eprintln!(
                "cargo:warning=heur-hir build.rs: `{rustc} {}` output was not UTF-8",
                args.join(" ")
            );
            None
        }
    }
}
