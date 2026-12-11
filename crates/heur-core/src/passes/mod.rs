//! Stable `T0` and `T1` analysis passes operating on [`WorkspaceSourceCache`].
//!
//! - [`t0`] — touched-file `--since` diff scoping, config/policy validation, and
//!   canonical `SuppressionSite` extraction.
//! - [`t1_diagnostic_shape`] — pure-syntactic `file_loc_warn`, `fn_loc_warn`,
//!   and `deep_nesting` passes relocated out of nightly `heur-hir`.
//! - [`t1_telemetry`] — pure-syntactic `SlocIndex`, `FnShape`, and `unsafe` /
//!   `allow` / `expect` density telemetry relocated out of nightly `heur-hir`.

mod syn_control_flow;
pub mod t0;
pub mod t1_diagnostic_shape;
pub mod t1_telemetry;

use crate::path_identity;
use crate::source::{FileTargetOwnership, SourcePathRole, WorkspaceSourceCache};
use crate::wire::{InvocationMeta, InvocationReport, RunReport};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Execution scope constraining `T1` passes when paired with a `T2` `heur-hir`
/// run, or leaving all reachable workspace files in scope for standalone `T1`.
#[derive(Debug, Clone, Default)]
pub struct T1Scope {
    /// Normalized workspace-relative paths compiled by `T2` (`heur-hir`), when
    /// available. `None` means standalone `T1` (all reachable target files).
    pub analyzed_files: Option<BTreeSet<String>>,
    /// Fallback `(crate_name, target_kind)` per normalized workspace-relative
    /// file derived from `T2` invocations (used for standalone `rustc` runs
    /// without `Cargo.toml`, e.g. `production_filter_e2e`).
    pub invocation_fallbacks: BTreeMap<String, FileTargetOwnership>,
    /// Default crate name / target kind from the first production invocation
    /// when Cargo metadata is unavailable.
    pub default_invocation_ownership: Option<FileTargetOwnership>,
}

impl T1Scope {
    /// Standalone `T1`-only scope covering all reachable workspace files.
    pub fn workspace_only() -> Self {
        Self::default()
    }

    /// Build a `T1` scope anchored to the files actually compiled in a `T2`
    /// set of [`InvocationReport`]s.
    pub fn from_invocations(invocations: &[InvocationReport], workspace_root: &Path) -> Self {
        let canonical_ws = std::fs::canonicalize(workspace_root).ok();
        let mut analyzed_files = BTreeSet::new();
        let mut invocation_fallbacks = BTreeMap::new();
        let mut default_prod: Option<FileTargetOwnership> = None;
        let mut default_any: Option<FileTargetOwnership> = None;

        for inv in invocations {
            for raw in &inv.analyzed_files {
                analyzed_files.insert(normalize_to_workspace(
                    raw,
                    workspace_root,
                    canonical_ws.as_deref(),
                ));
            }
            for sloc in &inv.file_sloc {
                analyzed_files.insert(normalize_to_workspace(
                    &sloc.path,
                    workspace_root,
                    canonical_ws.as_deref(),
                ));
            }
            let ownership = ownership_from_invocation(&inv.invocation);
            if default_any.is_none() {
                default_any = Some(ownership.clone());
            }
            if ownership.is_production_target && default_prod.is_none() {
                default_prod = Some(ownership.clone());
            }
            if let Some(src_root) = &inv.invocation.source_root {
                let rel = normalize_to_workspace(src_root, workspace_root, canonical_ws.as_deref());
                let mut root_own = ownership;
                root_own.is_crate_root = true;
                invocation_fallbacks.entry(rel).or_insert(root_own);
            }
        }

        Self {
            analyzed_files: (!analyzed_files.is_empty()).then_some(analyzed_files),
            invocation_fallbacks,
            default_invocation_ownership: default_prod.or(default_any),
        }
    }

    /// Build a `T1` scope anchored to the files actually compiled in a `T2`
    /// [`RunReport`] (so `cargo check` vs `cargo test` vs `--all-targets`
    /// scopes match the wrapped command's target selection).
    pub fn from_run_report(report: &RunReport, workspace_root: &Path) -> Self {
        let canonical_ws = std::fs::canonicalize(workspace_root).ok();
        let analyzed_files: BTreeSet<String> = report
            .coverage
            .files_analyzed
            .iter()
            .map(|raw| normalize_to_workspace(raw, workspace_root, canonical_ws.as_deref()))
            .collect();

        let mut invocation_fallbacks = BTreeMap::new();
        let mut default_prod: Option<FileTargetOwnership> = None;
        let mut default_any: Option<FileTargetOwnership> = None;

        for inv in &report.invocations {
            let ownership = ownership_from_invocation(inv);
            if default_any.is_none() {
                default_any = Some(ownership.clone());
            }
            if ownership.is_production_target && default_prod.is_none() {
                default_prod = Some(ownership.clone());
            }
            if let Some(src_root) = &inv.source_root {
                let rel = normalize_to_workspace(src_root, workspace_root, canonical_ws.as_deref());
                let mut root_own = ownership;
                root_own.is_crate_root = true;
                invocation_fallbacks.entry(rel).or_insert(root_own);
            }
        }

        Self {
            analyzed_files: (!analyzed_files.is_empty()).then_some(analyzed_files),
            invocation_fallbacks,
            default_invocation_ownership: default_prod.or(default_any),
        }
    }

    /// Returns `true` when `rel_path` is within this pass scope.
    pub(crate) fn includes(&self, rel_path: &str) -> bool {
        match &self.analyzed_files {
            Some(set) => set.contains(rel_path),
            None => true,
        }
    }

    /// Resolve owning `(crate_name, target_kind, is_production_target, is_crate_root)`
    /// for `rel_path`, combining Cargo target ownership with `T2` invocation
    /// fallbacks (for macro-declared modules and non-Cargo runs).
    pub(crate) fn resolve_ownership(
        &self,
        rel_path: &str,
        cache: &WorkspaceSourceCache,
        cargo_ownership: &BTreeMap<String, FileTargetOwnership>,
    ) -> Option<FileTargetOwnership> {
        if let Some(own) = cargo_ownership.get(rel_path) {
            return Some(own.clone());
        }
        if let Some(own) = self.invocation_fallbacks.get(rel_path) {
            return Some(own.clone());
        }
        // For non-Cargo standalone runs (without Cargo metadata), preserve
        // invocation-derived crate/target ownership before T2 Cargo-package fallback.
        if !cache.has_cargo_metadata() && self.includes(rel_path) {
            if let Some(default_own) = &self.default_invocation_ownership {
                return Some(default_own.clone());
            }
            if let Some(cached) = cache.get(rel_path) {
                return Some(FileTargetOwnership {
                    crate_name: cached
                        .crate_name
                        .clone()
                        .unwrap_or_else(|| "crate".to_string()),
                    target_kind: target_kind_for_cached(cached),
                    is_production_target: cached.is_production_path,
                    is_crate_root: rel_path == "src/lib.rs"
                        || rel_path == "src/main.rs"
                        || rel_path == "lib.rs"
                        || rel_path == "main.rs",
                });
            }
        }
        // When T2 compiled a Cargo-workspace file that was not statically reachable
        // via literal `mod foo;` declarations (e.g., macro-declared modules such as
        // `cfg_rt! { mod runtime; }` or `cfg_if! { mod unix; }`), fall back to
        // the owning Cargo package metadata on `CachedFile` instead of dropping
        // the file from T1 findings/telemetry.
        let compiled_by_t2 = self
            .analyzed_files
            .as_ref()
            .is_some_and(|set| set.contains(rel_path));
        if compiled_by_t2 {
            if let Some(cached) = cache.get(rel_path) {
                let target_kind = target_kind_for_cached(cached);
                let crate_name = cached
                    .crate_name
                    .clone()
                    .or_else(|| {
                        self.default_invocation_ownership
                            .as_ref()
                            .map(|o| o.crate_name.clone())
                    })
                    .unwrap_or_else(|| "crate".to_string());
                return Some(FileTargetOwnership {
                    crate_name,
                    target_kind,
                    is_production_target: cached.is_production_path,
                    is_crate_root: false,
                });
            }
            if let Some(default_own) = &self.default_invocation_ownership {
                return Some(default_own.clone());
            }
        }
        None
    }
}

fn target_kind_for_cached(cached: &crate::source::CachedFile) -> String {
    if !cached.target_kinds.is_empty() {
        let mut kinds: Vec<&str> = cached
            .target_kinds
            .iter()
            .map(|k| match k.as_str() {
                "rlib" => "lib",
                other => other,
            })
            .collect();
        kinds.sort_unstable();
        kinds.dedup();
        return kinds.join("+");
    }
    match cached.path_role {
        SourcePathRole::Test => "test",
        SourcePathRole::Example => "example",
        SourcePathRole::Bench => "bench",
        SourcePathRole::BuildScript => "custom-build",
        SourcePathRole::Production => "lib",
    }
    .to_string()
}

fn ownership_from_invocation(inv: &InvocationMeta) -> FileTargetOwnership {
    let crate_name = inv
        .crate_name
        .clone()
        .unwrap_or_else(|| "crate".to_string());
    let mut kinds: Vec<&str> = inv
        .crate_types
        .iter()
        .map(|k| match k.as_str() {
            "rlib" => "lib",
            other => other,
        })
        .collect();
    kinds.sort_unstable();
    kinds.dedup();
    let target_kind = if kinds.is_empty() {
        "lib".to_string()
    } else {
        kinds.join("+")
    };
    let is_production_target = kinds.is_empty()
        || kinds
            .iter()
            .any(|k| crate::cfg::ProductionFilter::is_production_target_kind(k));
    FileTargetOwnership {
        crate_name,
        target_kind,
        is_production_target,
        is_crate_root: false,
    }
}

fn normalize_to_workspace(raw: &str, workspace_root: &Path, canonical_ws: Option<&Path>) -> String {
    let path = Path::new(raw);
    if path.is_absolute() {
        if let Ok(rel) = path.strip_prefix(workspace_root) {
            return path_identity::normalize(&rel.to_string_lossy());
        }
        if let Some(canon_ws) = canonical_ws {
            if let Ok(rel) = path.strip_prefix(canon_ws) {
                return path_identity::normalize(&rel.to_string_lossy());
            }
            if let Ok(canon_path) = std::fs::canonicalize(path) {
                if let Ok(rel) = canon_path.strip_prefix(canon_ws) {
                    return path_identity::normalize(&rel.to_string_lossy());
                }
            }
        }
    }
    path_identity::normalize(raw)
}

/// Extract source slice covering `span` using precomputed `line_starts`.
pub(crate) fn slice_span<'a>(
    source: &'a str,
    line_starts: &[usize],
    span: proc_macro2::Span,
) -> Option<&'a str> {
    let start = crate::cfg::line_column_to_byte(source, line_starts, span.start());
    let end = crate::cfg::line_column_to_byte(source, line_starts, span.end());
    (start <= end && end <= source.len()).then(|| &source[start..end])
}
