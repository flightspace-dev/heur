//! Observational compiler source-map coverage pass (`AnalyzedFilesCollect`).
//!
//! Records every local workspace `.rs` file loaded into rustc's source map
//! during a `T2` compilation unit so `heur` can intersect `T1` syntactic passes
//! with the exact files compiled by the wrapped Cargo command and report
//! on-disk vs compiled coverage.
//!
//! Pure-syntactic SLOC, function shape, and unsafe/allow/expect density
//! telemetry now live in `heur-core::passes::t1_telemetry`.

use crate::collector;
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_span::FileName;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

declare_lint! {
    /// Dummy lint used only to register the analyzed-files coverage pass with
    /// rustc's `LintStore`. Never fires. Declared `Warn` so rustc executes
    /// `check_crate_post`.
    pub ANALYZED_FILES_COLLECT,
    Warn,
    "internal marker for heuristic-rs analyzed-files coverage collection (not a diagnostic)"
}

#[derive(Default)]
pub struct AnalyzedFilesCollect;
impl_lint_pass!(AnalyzedFilesCollect => [ANALYZED_FILES_COLLECT]);

impl<'tcx> LateLintPass<'tcx> for AnalyzedFilesCollect {
    fn check_crate_post(&mut self, cx: &LateContext<'tcx>) {
        let source_map = cx.tcx.sess.source_map();
        let mut seen_paths = BTreeSet::new();
        for file in source_map.files().iter() {
            let FileName::Real(real) = &file.name else {
                continue;
            };
            let Some(path) = real.local_path() else {
                continue;
            };
            if is_filtered_source_path(path) {
                continue;
            }
            let path_str = path.to_string_lossy();
            let normalized = heur_core::path_identity::normalize(&path_str);
            if !seen_paths.insert(normalized) {
                continue;
            }
            collector::record_analyzed_file(path_str.into_owned());
        }
    }
}

/// True for anything outside the Rust-source denominator: non-`.rs` files,
/// a known registry/compiler sysroot, or the configured Cargo build directory.
pub(crate) fn is_filtered_source_path(path: &Path) -> bool {
    static SYSROOT: OnceLock<Option<PathBuf>> = OnceLock::new();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("target"));
    let sysroot = SYSROOT
        .get_or_init(|| {
            std::process::Command::new("rustc")
                .args(["--print", "sysroot"])
                .output()
                .ok()
                .filter(|output| output.status.success())
                .and_then(|output| String::from_utf8(output.stdout).ok())
                .map(|s| PathBuf::from(s.trim()))
        })
        .as_deref();
    is_filtered_source_path_with(path, &cwd, &target, sysroot)
}

fn is_filtered_source_path_with(
    path: &Path,
    cwd: &Path,
    target_dir: &Path,
    sysroot: Option<&Path>,
) -> bool {
    if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
        return true;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let target = if target_dir.is_absolute() {
        target_dir.to_path_buf()
    } else {
        cwd.join(target_dir)
    };
    if absolute.starts_with(&target) || sysroot.is_some_and(|root| absolute.starts_with(root)) {
        return true;
    }
    let components: Vec<_> = absolute
        .components()
        .filter_map(|component| component.as_os_str().to_str())
        .collect();
    components
        .windows(2)
        .any(|pair| pair == [".cargo", "registry"])
        || components.iter().any(|component| *component == ".rustup")
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[ANALYZED_FILES_COLLECT]);
    store.register_late_lint_pass(Box::new(|_| Box::new(AnalyzedFilesCollect)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_filter_keeps_workspace_directory_named_target() {
        let cwd = Path::new("/work/project");
        let target_dir = Path::new("target/heur");
        assert!(!is_filtered_source_path_with(
            Path::new("/work/project/crates/target/src/lib.rs"),
            cwd,
            target_dir,
            Some(Path::new("/opt/nightly")),
        ));
        assert!(is_filtered_source_path_with(
            Path::new("/work/project/target/heur/debug/build/generated.rs"),
            cwd,
            target_dir,
            Some(Path::new("/opt/nightly")),
        ));
    }

    #[test]
    fn path_filter_recognises_non_rustup_sysroot() {
        assert!(is_filtered_source_path_with(
            Path::new("/opt/custom-nightly/lib/rustlib/src/rust/library/core/src/lib.rs"),
            Path::new("/work/project"),
            Path::new("target/heur"),
            Some(Path::new("/opt/custom-nightly")),
        ));
    }
}
