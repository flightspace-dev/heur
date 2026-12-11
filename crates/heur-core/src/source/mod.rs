//! Single-parse workspace source cache (`[[HE1109]]` Item 13).
//!
//! Runs `cargo metadata --format-version 1` at most once per workspace load
//! and caches each workspace `.rs` file's immutable UTF-8 source text
//! (`Arc<str>`), parsed `syn::File` AST (`Arc<syn::File>`), and SLOC count
//! (`SlocIndex`).
//!
//! Files larger than [`MAX_SOURCE_FILE_BYTES`] (2 MiB), marked generated
//! (matching [`crate::sloc::is_generated`]), unreadable / non-UTF-8, or
//! failing `syn::parse_file` are skipped cleanly without panicking, recorded in
//! [`WorkspaceSourceCache::skipped_files`], and surface
//! [`MeasurementState::Degraded`].

pub mod metadata;
mod module_graph;

#[cfg(test)]
mod tests;

pub use metadata::{CargoPackageInfo, CargoTargetRoot, CargoWorkspaceMetadata};

use crate::cfg::{is_production_source_path_in_root, ProductionFilter};
use crate::metrics::SlocIndex;
use crate::path_identity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Maximum source file size (2 MiB) loaded into [`WorkspaceSourceCache`].
/// Files strictly larger than this limit are skipped with
/// [`SkipReason::TooLarge`] before reading into memory.
pub const MAX_SOURCE_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum directory recursion depth during source discovery.
const MAX_WALK_DEPTH: u32 = 32;

/// Fixed directory names never traversed during `.rs` source discovery.
const SKIP_DIR_NAMES: &[&str] = &[
    "target",
    ".git",
    "node_modules",
    ".heur",
    ".idea",
    ".vscode",
    ".cargo",
    ".rustup",
];

/// Measurement coverage state for a tier or source cache load
/// (`[[HE1109]]` Part II §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MeasurementState {
    Measured,
    Unverified { reason: String },
    Skipped { reason: String },
    Degraded { reason: String },
    Failed { reason: String },
}

impl MeasurementState {
    pub fn is_measured(&self) -> bool {
        matches!(self, Self::Measured)
    }

    pub fn is_degraded(&self) -> bool {
        matches!(self, Self::Degraded { .. })
    }
}

/// Typed reason a discovered `.rs` file was skipped during cache load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SkipReason {
    TooLarge { bytes: u64, limit: u64 },
    Generated,
    ReadError { message: String },
    ParseError { message: String },
}

/// Record of a discovered `.rs` file that was skipped without panicking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedFile {
    pub relative_path: String,
    pub absolute_path: PathBuf,
    pub reason: SkipReason,
}

/// Instrumented I/O and parse call counts for a [`WorkspaceSourceCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheCallStats {
    pub metadata_calls: usize,
    pub file_reads: usize,
    pub syn_parse_calls: usize,
}

/// Coarse source path role matching Cargo target layout conventions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourcePathRole {
    Production,
    Test,
    Example,
    Bench,
    BuildScript,
}

/// Options controlling [`WorkspaceSourceCache::load_with_options`].
#[derive(Debug, Clone)]
pub struct SourceCacheOptions {
    /// Maximum allowed file size in bytes before recording
    /// [`SkipReason::TooLarge`]. Defaults to [`MAX_SOURCE_FILE_BYTES`].
    pub max_file_bytes: usize,
    /// Optional wrapped Cargo command whose flags (`+toolchain`,
    /// `--manifest-path`, `--features`, `--all-features`,
    /// `--no-default-features`, `--filter-platform`, `--locked`, `--offline`,
    /// `--frozen`) are forwarded to `cargo metadata --format-version 1`.
    pub cargo_command: Option<Vec<String>>,
    /// When `false`, skips `cargo metadata` and walks the target directory
    /// directly. Defaults to `true`.
    pub use_cargo_metadata: bool,
}

impl Default for SourceCacheOptions {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_SOURCE_FILE_BYTES,
            cargo_command: None,
            use_cargo_metadata: true,
        }
    }
}

/// One cached, parsed Rust source file stored in [`WorkspaceSourceCache`].
#[derive(Clone)]
pub struct CachedFile {
    /// Normalized workspace-relative path (forward slashes, `.` / `..` collapsed).
    pub relative_path: String,
    /// Absolute path on disk.
    pub absolute_path: PathBuf,
    /// Shared immutable UTF-8 source text.
    pub source: Arc<str>,
    /// Shared parsed `syn::File` AST (populated once during load; may be
    /// released via [`WorkspaceSourceCache::drop_parsed_asts`]).
    parsed: Option<Arc<syn::File>>,
    /// Source lines of code counted once via [`crate::sloc::count_sloc`].
    pub sloc: usize,
    /// File length in bytes.
    pub byte_len: usize,
    /// Owning Cargo package name when Cargo metadata is available.
    pub package_name: Option<String>,
    /// Associated Rust crate identifier (`-` normalized to `_`).
    pub crate_name: Option<String>,
    /// Cargo target kind(s) when this file is a known target root.
    pub target_kinds: Vec<String>,
    /// Whether this file is a production source path under [`ProductionFilter`].
    pub is_production_path: bool,
    /// Coarse target-layout role (`production`, `test`, `example`, `bench`, `build_script`).
    pub path_role: SourcePathRole,
}

impl CachedFile {
    /// Return a cloned handle to the cached UTF-8 source text.
    pub fn source(&self) -> Arc<str> {
        Arc::clone(&self.source)
    }

    /// Borrow the cached UTF-8 source text as `&str`.
    pub fn source_str(&self) -> &str {
        &self.source
    }

    /// Return a cloned handle to the cached `syn::File` AST without re-parsing.
    pub fn parsed(&self) -> Option<Arc<syn::File>> {
        self.parsed.as_ref().map(Arc::clone)
    }

    /// Returns `true` when this file qualifies as a production source file
    /// under `filter` (target kind + root-relative path check).
    pub fn is_production_for(&self, filter: &ProductionFilter) -> bool {
        if !self.target_kinds.is_empty()
            && !self
                .target_kinds
                .iter()
                .any(|kind| ProductionFilter::is_production_target_kind(kind))
        {
            return false;
        }
        self.is_production_path && filter.is_production_path(&self.relative_path)
    }
}

impl fmt::Debug for CachedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedFile")
            .field("relative_path", &self.relative_path)
            .field("absolute_path", &self.absolute_path)
            .field("sloc", &self.sloc)
            .field("byte_len", &self.byte_len)
            .field("has_parsed", &self.parsed.is_some())
            .field("package_name", &self.package_name)
            .field("crate_name", &self.crate_name)
            .field("target_kinds", &self.target_kinds)
            .field("is_production_path", &self.is_production_path)
            .field("path_role", &self.path_role)
            .finish()
    }
}

/// Owning Cargo target metadata for a reachable source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTargetOwnership {
    pub crate_name: String,
    pub target_kind: String,
    pub is_production_target: bool,
    pub is_crate_root: bool,
}

/// Process-wide counter of every `syn::parse_file` call made through
/// `crate::source` (both primary [`WorkspaceSourceCache`] loading and
/// [`parse_source_snippet`]).
static GLOBAL_SYN_PARSE_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Return the cumulative number of `syn::parse_file` calls executed in this
/// process through `crate::source`.
pub fn global_syn_parse_count() -> usize {
    GLOBAL_SYN_PARSE_COUNT.load(Ordering::Relaxed)
}

/// Parse a standalone Rust source snippet through the canonical source parser.
///
/// Production workspace scans must read cached ASTs via [`WorkspaceSourceCache`];
/// this helper exists solely for standalone snippet APIs and unit tests so
/// `syn::parse_file` stays centralized in `crate::source`.
pub fn parse_source_snippet(source: &str) -> Result<syn::File, syn::Error> {
    GLOBAL_SYN_PARSE_COUNT.fetch_add(1, Ordering::Relaxed);
    syn::parse_file(source)
}

/// Shared single-parse cache of a Rust workspace's `.rs` source files, Cargo
/// metadata, and SLOC index.
pub struct WorkspaceSourceCache {
    workspace_root: PathBuf,
    canonical_workspace_root: Option<PathBuf>,
    cargo_metadata: Option<CargoWorkspaceMetadata>,
    metadata_error: Option<String>,
    files: Vec<CachedFile>,
    index_by_rel: BTreeMap<String, usize>,
    sloc_index: SlocIndex,
    skipped_files: Vec<SkippedFile>,
    metadata_calls: AtomicUsize,
    file_reads: AtomicUsize,
    syn_parse_calls: AtomicUsize,
}

impl fmt::Debug for WorkspaceSourceCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceSourceCache")
            .field("workspace_root", &self.workspace_root)
            .field("has_cargo_metadata", &self.cargo_metadata.is_some())
            .field("metadata_error", &self.metadata_error)
            .field("files", &self.files.len())
            .field("skipped_files", &self.skipped_files.len())
            .field("stats", &self.stats())
            .finish()
    }
}

impl WorkspaceSourceCache {
    /// Load a workspace (or standalone directory if no `Cargo.toml` exists)
    /// using default [`SourceCacheOptions`].
    pub fn load(root: impl AsRef<Path>) -> Self {
        Self::load_with_options(root, SourceCacheOptions::default())
    }

    /// Load a workspace forwarding Cargo flags from `command` (such as
    /// `+toolchain`, `--manifest-path`, `--features`, `--locked`, `--offline`).
    pub fn load_with_command(root: impl AsRef<Path>, command: &[String]) -> Self {
        Self::load_with_options(
            root,
            SourceCacheOptions {
                cargo_command: Some(command.to_vec()),
                ..SourceCacheOptions::default()
            },
        )
    }

    /// Load a standalone directory without invoking `cargo metadata`.
    pub fn load_directory(root: impl AsRef<Path>) -> Self {
        Self::load_with_options(
            root,
            SourceCacheOptions {
                use_cargo_metadata: false,
                ..SourceCacheOptions::default()
            },
        )
    }

    /// Load a workspace or directory with explicit [`SourceCacheOptions`].
    pub fn load_with_options(root: impl AsRef<Path>, options: SourceCacheOptions) -> Self {
        let requested_root = resolve_input_root(root.as_ref());
        let metadata_calls = AtomicUsize::new(0);
        let file_reads = AtomicUsize::new(0);
        let syn_parse_calls = AtomicUsize::new(0);

        let (cargo_metadata, metadata_error) = if options.use_cargo_metadata
            && metadata::has_cargo_manifest_for_root(
                &requested_root,
                options.cargo_command.as_deref(),
            ) {
            match metadata::load_cargo_metadata_once(
                &requested_root,
                options.cargo_command.as_deref(),
                &metadata_calls,
            ) {
                Ok(meta) => (Some(meta), None),
                Err(err) => (None, Some(err)),
            }
        } else {
            (None, None)
        };

        let workspace_root = cargo_metadata
            .as_ref()
            .map(|meta| meta.workspace_root.clone())
            .unwrap_or(requested_root);
        let canonical_workspace_root = std::fs::canonicalize(&workspace_root).ok();

        let (discovered, mut skipped_files) = discover_rust_files(
            &workspace_root,
            canonical_workspace_root.as_deref(),
            cargo_metadata.as_ref(),
        );

        let mut files = Vec::with_capacity(discovered.len());
        let mut sloc_index = SlocIndex::new();
        let mut seen_rel: BTreeSet<String> = BTreeSet::new();

        for abs_path in discovered {
            let relative_path = metadata::normalize_relative_path(
                &abs_path,
                &workspace_root,
                canonical_workspace_root.as_deref(),
            );
            if !seen_rel.insert(relative_path.clone()) {
                continue;
            }

            match load_single_file(
                &abs_path,
                &relative_path,
                &workspace_root,
                cargo_metadata.as_ref(),
                options.max_file_bytes,
                &file_reads,
                &syn_parse_calls,
            ) {
                Ok(cached) => {
                    sloc_index.insert(cached.relative_path.clone(), cached.sloc as u64);
                    files.push(cached);
                }
                Err(reason) => {
                    skipped_files.push(SkippedFile {
                        relative_path,
                        absolute_path: abs_path,
                        reason,
                    });
                }
            }
        }

        files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        skipped_files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

        let index_by_rel = files
            .iter()
            .enumerate()
            .map(|(idx, f)| (f.relative_path.clone(), idx))
            .collect();

        Self {
            workspace_root,
            canonical_workspace_root,
            cargo_metadata,
            metadata_error,
            files,
            index_by_rel,
            sloc_index,
            skipped_files,
            metadata_calls,
            file_reads,
            syn_parse_calls,
        }
    }

    /// All successfully loaded and parsed workspace `.rs` files in deterministic
    /// normalized-path order.
    pub fn files(&self) -> &[CachedFile] {
        &self.files
    }

    /// Number of measured (non-skipped) `.rs` files in the cache.
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Returns `true` when zero measured files are cached.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Iterate over cached files classified as production paths.
    pub fn production_files(&self) -> impl Iterator<Item = &CachedFile> {
        self.files.iter().filter(|f| f.is_production_path)
    }

    /// Look up a cached file by workspace-relative (or absolute) path.
    pub fn get(&self, path: &str) -> Option<&CachedFile> {
        let key = self.lookup_key(path);
        let &idx = self.index_by_rel.get(&key)?;
        self.files.get(idx)
    }

    /// Return a cloned `Arc<syn::File>` for `path` without re-parsing.
    pub fn parsed(&self, path: &str) -> Option<Arc<syn::File>> {
        self.get(path)?.parsed()
    }

    /// Return a cloned `Arc<str>` source text for `path` without re-reading.
    pub fn source(&self, path: &str) -> Option<Arc<str>> {
        Some(self.get(path)?.source())
    }

    /// Single precomputed [`SlocIndex`] covering every measured file.
    pub fn sloc_index(&self) -> &SlocIndex {
        &self.sloc_index
    }

    /// Resolved workspace (or standalone directory) root.
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Returns `true` when Cargo metadata was successfully loaded.
    pub fn has_cargo_metadata(&self) -> bool {
        self.cargo_metadata.is_some()
    }

    /// Error captured when a `Cargo.toml` was present but `cargo metadata`
    /// failed to execute or returned invalid output.
    pub fn metadata_error(&self) -> Option<&str> {
        self.metadata_error.as_deref()
    }

    /// Full parsed Cargo workspace metadata, if available.
    pub fn cargo_metadata(&self) -> Option<&CargoWorkspaceMetadata> {
        self.cargo_metadata.as_ref()
    }

    /// Normalized crate names (`-` -> `_`) across all workspace member targets.
    pub fn workspace_crates(&self) -> &[String] {
        self.cargo_metadata
            .as_ref()
            .map_or(&[], |meta| meta.workspace_crates.as_slice())
    }

    /// Workspace member packages from Cargo metadata (empty in standalone mode).
    pub fn workspace_packages(&self) -> &[CargoPackageInfo] {
        self.cargo_metadata
            .as_ref()
            .map_or(&[], |meta| meta.packages.as_slice())
    }

    /// Cargo target roots (`lib`, `bin`, `example`, `test`, `bench`,
    /// `custom-build`, `proc-macro`, etc.) across all workspace members.
    pub fn cargo_target_roots(&self) -> &[CargoTargetRoot] {
        self.cargo_metadata
            .as_ref()
            .map_or(&[], |meta| meta.target_roots.as_slice())
    }

    /// Active out-of-workspace local path dependency roots.
    pub fn path_dependency_roots(&self) -> &[PathBuf] {
        self.cargo_metadata
            .as_ref()
            .map_or(&[], |meta| meta.path_dependency_roots.as_slice())
    }

    /// Active Cargo features resolved for `package_name`, if Cargo metadata
    /// was loaded and contained a resolve node for that package.
    pub fn active_features_for_package(&self, package_name: &str) -> Option<&BTreeSet<String>> {
        self.cargo_metadata
            .as_ref()
            .and_then(|meta| meta.active_features.get(package_name))
    }

    /// Map every reachable workspace `.rs` file to its owning Cargo target
    /// (`crate_name`, `target_kind`, `is_production_target`, `is_crate_root`),
    /// prioritizing production targets (library, proc-macro, bin, custom-build)
    /// over non-production targets (`test`, `bench`, `example`).
    ///
    /// Files referenced solely by `include_str!`/`include_bytes!` are excluded.
    pub fn target_ownership_map(&self) -> BTreeMap<String, FileTargetOwnership> {
        let mut map = BTreeMap::new();
        if let Some(meta) = &self.cargo_metadata {
            // Walk production targets first (libraries before bins before build scripts),
            // then non-production targets (test/bench/example), so shared modules
            // included from a production crate keep production ownership.
            let mut ordered: Vec<&CargoTargetRoot> = meta.target_roots.iter().collect();
            ordered.sort_by_key(|t| {
                let rank = if t.is_library() {
                    0u8
                } else if t.is_production() && !t.is_build_script() {
                    1u8
                } else if t.is_production() {
                    2u8
                } else {
                    3u8
                };
                (rank, t.relative_src_path.clone(), t.crate_name.clone())
            });
            for target in ordered {
                let target_kind = normalize_target_kind(&target.kinds);
                let is_prod = target.is_production();
                let root_rel = path_identity::normalize(&target.relative_src_path);
                let reachable =
                    module_graph::collect_reachable_files(self, std::slice::from_ref(&root_rel));
                for rel in reachable {
                    map.entry(rel.clone())
                        .or_insert_with(|| FileTargetOwnership {
                            crate_name: target.crate_name.clone(),
                            target_kind: target_kind.clone(),
                            is_production_target: is_prod,
                            is_crate_root: rel == root_rel,
                        });
                }
            }
        } else {
            let roots = module_graph::conventional_seed_roots(self);
            let mut ordered: Vec<(u8, String)> = roots
                .into_iter()
                .map(|rel| {
                    let is_prod = self
                        .get(&rel)
                        .is_some_and(|cached| cached.is_production_path);
                    (if is_prod { 0 } else { 1 }, rel)
                })
                .collect();
            ordered.sort();
            for (_, root_rel) in ordered {
                let (crate_name, target_kind, is_prod) = self
                    .get(&root_rel)
                    .map(|cached| {
                        let kind = match cached.path_role {
                            SourcePathRole::Test => "test",
                            SourcePathRole::Example => "example",
                            SourcePathRole::Bench => "bench",
                            SourcePathRole::BuildScript => "custom-build",
                            SourcePathRole::Production => {
                                if root_rel.ends_with("main.rs") || root_rel.contains("/bin/") {
                                    "bin"
                                } else {
                                    "lib"
                                }
                            }
                        };
                        let name = cached.crate_name.clone().unwrap_or_else(|| {
                            Path::new(&root_rel)
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .unwrap_or("crate")
                                .replace('-', "_")
                        });
                        (name, kind.to_string(), cached.is_production_path)
                    })
                    .unwrap_or_else(|| ("crate".to_string(), "lib".to_string(), true));
                let reachable =
                    module_graph::collect_reachable_files(self, std::slice::from_ref(&root_rel));
                for rel in reachable {
                    map.entry(rel.clone())
                        .or_insert_with(|| FileTargetOwnership {
                            crate_name: crate_name.clone(),
                            target_kind: target_kind.clone(),
                            is_production_target: is_prod,
                            is_crate_root: rel == root_rel,
                        });
                }
            }
        }
        map
    }

    /// Files skipped because they exceeded [`MAX_SOURCE_FILE_BYTES`], carried
    /// `@generated`, could not be read as UTF-8, or failed `syn::parse_file`.
    pub fn skipped_files(&self) -> &[SkippedFile] {
        &self.skipped_files
    }

    /// Normalized relative paths of all skipped files (ready for
    /// `TierReceipt.skipped_files`).
    pub fn skipped_file_paths(&self) -> Vec<String> {
        self.skipped_files
            .iter()
            .map(|entry| entry.relative_path.clone())
            .collect()
    }

    /// Number of measured (successfully read and parsed) files.
    pub fn files_measured(&self) -> usize {
        self.files.len()
    }

    /// Total discovered workspace `.rs` files (`files_measured + skipped`).
    pub fn files_total(&self) -> usize {
        self.files.len() + self.skipped_files.len()
    }

    /// Returns `true` when one or more discovered files were skipped or Cargo
    /// metadata failed on a manifest directory, degrading coverage.
    pub fn is_degraded(&self) -> bool {
        self.metadata_error.is_some() || !self.skipped_files.is_empty()
    }

    /// Summary [`MeasurementState`] derived from skip-guard and metadata coverage.
    pub fn measurement_state(&self) -> MeasurementState {
        if !self.is_degraded() {
            MeasurementState::Measured
        } else {
            let mut parts = Vec::new();
            if let Some(err) = &self.metadata_error {
                parts.push(format!("cargo metadata failed: {err}"));
            }
            if !self.skipped_files.is_empty() {
                parts.push(format_degraded_reason(&self.skipped_files));
            }
            MeasurementState::Degraded {
                reason: parts.join("; "),
            }
        }
    }

    /// Instrumented counts of `cargo metadata` invocations, file reads, and
    /// `syn::parse_file` calls made by this cache.
    pub fn stats(&self) -> CacheCallStats {
        CacheCallStats {
            metadata_calls: self.metadata_calls.load(Ordering::Relaxed),
            file_reads: self.file_reads.load(Ordering::Relaxed),
            syn_parse_calls: self.syn_parse_calls.load(Ordering::Relaxed),
        }
    }

    /// Release all cached `Arc<syn::File>` ASTs to free memory after `T1`
    /// passes complete, while keeping source text, SLOC index, and metadata.
    pub fn drop_parsed_asts(&mut self) {
        for file in &mut self.files {
            file.parsed = None;
        }
    }

    /// Return the set of normalized relative `.rs` paths reachable from Cargo
    /// target roots (or conventional crate roots in standalone mode) via `mod`
    /// declarations using the already-cached `Arc<syn::File>` ASTs.
    ///
    /// Files referenced only by `include_str!`/`include_bytes!` are excluded.
    pub fn reachable_target_files(&self) -> BTreeSet<String> {
        let seeds: Vec<String> = if let Some(meta) = &self.cargo_metadata {
            meta.target_roots
                .iter()
                .map(|root| root.relative_src_path.clone())
                .collect()
        } else {
            module_graph::conventional_seed_roots(self)
        };
        module_graph::collect_reachable_files(self, &seeds)
    }

    /// Like [`Self::reachable_target_files`], restricted to production Cargo
    /// target roots (excluding `test`, `bench`, and `example` target roots).
    pub fn reachable_production_target_files(&self) -> BTreeSet<String> {
        let seeds: Vec<String> = if let Some(meta) = &self.cargo_metadata {
            meta.target_roots
                .iter()
                .filter(|root| root.is_production())
                .map(|root| root.relative_src_path.clone())
                .collect()
        } else {
            module_graph::conventional_seed_roots(self)
                .into_iter()
                .filter(|rel| {
                    self.get(rel)
                        .is_some_and(|cached| cached.is_production_path)
                })
                .collect()
        };
        module_graph::collect_reachable_files(self, &seeds)
    }

    fn lookup_key(&self, raw: &str) -> String {
        let normalized = path_identity::normalize(raw);
        let path = Path::new(&normalized);
        if path.is_absolute() {
            metadata::normalize_relative_path(
                path,
                &self.workspace_root,
                self.canonical_workspace_root.as_deref(),
            )
        } else {
            normalized
        }
    }
}

fn resolve_input_root(root: &Path) -> PathBuf {
    if root.is_absolute() {
        path_identity::lexical_normalize(root)
    } else if let Ok(cwd) = std::env::current_dir() {
        path_identity::lexical_normalize(&cwd.join(root))
    } else {
        path_identity::lexical_normalize(root)
    }
}

fn discover_rust_files(
    workspace_root: &Path,
    canonical_ws_root: Option<&Path>,
    cargo_metadata: Option<&CargoWorkspaceMetadata>,
) -> (Vec<PathBuf>, Vec<SkippedFile>) {
    let mut out = Vec::new();
    let mut walk_errors = Vec::new();

    if let Some(meta) = cargo_metadata {
        let mut visited_dirs = HashSet::new();
        for pkg in &meta.packages {
            walk_recursive(
                &pkg.manifest_dir,
                workspace_root,
                canonical_ws_root,
                0,
                true,
                &mut out,
                &mut walk_errors,
                &mut visited_dirs,
            );
        }

        // Also include explicit target roots (e.g. a target whose `path`
        // points outside the package manifest directory).
        let mut seen: BTreeSet<String> = out
            .iter()
            .map(|p| metadata::normalize_relative_path(p, workspace_root, canonical_ws_root))
            .collect();
        for target in &meta.target_roots {
            if target.src_path.is_file() && has_rust_extension(&target.src_path) {
                let rel = metadata::normalize_relative_path(
                    &target.src_path,
                    workspace_root,
                    canonical_ws_root,
                );
                if seen.insert(rel) {
                    out.push(target.src_path.clone());
                }
            }
        }
    } else {
        let mut visited_dirs = HashSet::new();
        walk_recursive(
            workspace_root,
            workspace_root,
            canonical_ws_root,
            0,
            false,
            &mut out,
            &mut walk_errors,
            &mut visited_dirs,
        );
    }

    out.sort();
    (out, walk_errors)
}

#[allow(clippy::too_many_arguments)]
fn walk_recursive(
    dir: &Path,
    workspace_root: &Path,
    canonical_ws_root: Option<&Path>,
    depth: u32,
    stop_at_nested_manifest: bool,
    acc: &mut Vec<PathBuf>,
    walk_errors: &mut Vec<SkippedFile>,
    visited_dirs: &mut HashSet<PathBuf>,
) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    if let Ok(identity) = std::fs::canonicalize(dir) {
        if !visited_dirs.insert(identity) {
            return;
        }
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            let relative_path =
                metadata::normalize_relative_path(dir, workspace_root, canonical_ws_root);
            walk_errors.push(SkippedFile {
                relative_path,
                absolute_path: dir.to_path_buf(),
                reason: SkipReason::ReadError {
                    message: err.to_string(),
                },
            });
            return;
        }
    };
    for entry_res in entries {
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(err) => {
                let relative_path =
                    metadata::normalize_relative_path(dir, workspace_root, canonical_ws_root);
                walk_errors.push(SkippedFile {
                    relative_path,
                    absolute_path: dir.to_path_buf(),
                    reason: SkipReason::ReadError {
                        message: err.to_string(),
                    },
                });
                continue;
            }
        };
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let is_symlink = std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(_) => {
                // Keep broken symlinks / unreadable `.rs` entries visible so
                // `load_single_file` records a typed `SkipReason::ReadError`.
                if has_rust_extension(&path) {
                    acc.push(path);
                }
                continue;
            }
        };
        if meta.is_dir() {
            if SKIP_DIR_NAMES.contains(&file_name) || file_name.starts_with('.') {
                continue;
            }
            if is_symlink {
                if let Some(canon_ws) = canonical_ws_root {
                    match std::fs::canonicalize(&path) {
                        Ok(canon_target) if !canon_target.starts_with(canon_ws) => {
                            // Refuse symlinked directories escaping the canonical
                            // workspace root.
                            continue;
                        }
                        Err(_) => continue,
                        Ok(_) => {}
                    }
                }
            }
            if stop_at_nested_manifest && path.join("Cargo.toml").is_file() {
                // Nested Cargo crate: either another member (walked in its own
                // top-level pass) or an unrelated fixture/sub-workspace
                // outside `workspace_members`. Either way, stop here.
                continue;
            }
            walk_recursive(
                &path,
                workspace_root,
                canonical_ws_root,
                depth + 1,
                stop_at_nested_manifest,
                acc,
                walk_errors,
                visited_dirs,
            );
        } else if meta.is_file() && has_rust_extension(&path) {
            if is_symlink {
                if let Some(canon_ws) = canonical_ws_root {
                    match std::fs::canonicalize(&path) {
                        Ok(canon_target) if !canon_target.starts_with(canon_ws) => {
                            // Refuse symlinked `.rs` files escaping the canonical
                            // workspace root.
                            continue;
                        }
                        Err(_) => continue,
                        Ok(_) => {}
                    }
                }
            }
            acc.push(path);
        }
    }
}

fn has_rust_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext == "rs")
}

fn load_single_file(
    abs_path: &Path,
    relative_path: &str,
    workspace_root: &Path,
    cargo_metadata: Option<&CargoWorkspaceMetadata>,
    max_file_bytes: usize,
    file_reads: &AtomicUsize,
    syn_parse_calls: &AtomicUsize,
) -> Result<CachedFile, SkipReason> {
    let fs_meta = std::fs::metadata(abs_path).map_err(|err| SkipReason::ReadError {
        message: err.to_string(),
    })?;
    let file_bytes = fs_meta.len();
    if file_bytes > max_file_bytes as u64 {
        return Err(SkipReason::TooLarge {
            bytes: file_bytes,
            limit: max_file_bytes as u64,
        });
    }

    file_reads.fetch_add(1, Ordering::Relaxed);
    let raw_source = std::fs::read_to_string(abs_path).map_err(|err| SkipReason::ReadError {
        message: err.to_string(),
    })?;

    if crate::sloc::is_generated(&raw_source) {
        return Err(SkipReason::Generated);
    }

    syn_parse_calls.fetch_add(1, Ordering::Relaxed);
    GLOBAL_SYN_PARSE_COUNT.fetch_add(1, Ordering::Relaxed);
    let ast = syn::parse_file(&raw_source).map_err(|err| SkipReason::ParseError {
        message: err.to_string(),
    })?;

    let sloc = crate::sloc::count_sloc(&raw_source);
    let byte_len = raw_source.len();
    let source: Arc<str> = Arc::from(raw_source);
    let parsed = Some(Arc::new(ast));

    let (package_name, crate_name, target_kinds, is_production_path, path_role) =
        classify_file_metadata(abs_path, relative_path, workspace_root, cargo_metadata);

    Ok(CachedFile {
        relative_path: relative_path.to_string(),
        absolute_path: abs_path.to_path_buf(),
        source,
        parsed,
        sloc,
        byte_len,
        package_name,
        crate_name,
        target_kinds,
        is_production_path,
        path_role,
    })
}

fn classify_file_metadata(
    abs_path: &Path,
    relative_path: &str,
    workspace_root: &Path,
    cargo_metadata: Option<&CargoWorkspaceMetadata>,
) -> (
    Option<String>,
    Option<String>,
    Vec<String>,
    bool,
    SourcePathRole,
) {
    let path_is_prod = is_production_source_path_in_root(workspace_root, abs_path);

    if let Some(meta) = cargo_metadata {
        let matching_targets: Vec<&CargoTargetRoot> = meta
            .target_roots
            .iter()
            .filter(|t| t.relative_src_path == relative_path)
            .collect();

        if !matching_targets.is_empty() {
            let first = matching_targets[0];
            let mut kinds: Vec<String> = matching_targets
                .iter()
                .flat_map(|t| t.kinds.iter().cloned())
                .collect();
            kinds.sort();
            kinds.dedup();

            let is_prod = kinds
                .iter()
                .any(|k| ProductionFilter::is_production_target_kind(k));
            let role = role_from_target_kinds(&kinds, relative_path);
            return (
                Some(first.package_name.clone()),
                Some(first.crate_name.clone()),
                kinds,
                is_prod,
                role,
            );
        }

        if let Some(pkg) = owning_package(abs_path, &meta.packages) {
            let pkg_rel = abs_path
                .strip_prefix(&pkg.manifest_dir)
                .map(|p| path_identity::normalize(&p.to_string_lossy()))
                .unwrap_or_else(|_| relative_path.to_string());
            let role = role_from_relative_path(&pkg_rel);
            return (
                Some(pkg.name.clone()),
                Some(pkg.default_crate_name()),
                Vec::new(),
                path_is_prod,
                role,
            );
        }
    }

    let role = role_from_relative_path(relative_path);
    (None, None, Vec::new(), path_is_prod, role)
}

fn owning_package<'a>(
    abs_path: &Path,
    packages: &'a [CargoPackageInfo],
) -> Option<&'a CargoPackageInfo> {
    packages
        .iter()
        .filter(|pkg| abs_path.starts_with(&pkg.manifest_dir))
        .max_by_key(|pkg| pkg.manifest_dir.as_os_str().len())
}

fn normalize_target_kind(kinds: &[String]) -> String {
    let mut normalized: Vec<&str> = kinds
        .iter()
        .map(|k| match k.as_str() {
            "rlib" => "lib",
            other => other,
        })
        .collect();
    normalized.sort_unstable();
    normalized.dedup();
    if normalized.is_empty() {
        "lib".to_string()
    } else {
        normalized.join("+")
    }
}

fn role_from_target_kinds(kinds: &[String], relative_path: &str) -> SourcePathRole {
    if kinds.iter().any(|k| {
        matches!(
            k.as_str(),
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro" | "bin"
        )
    }) {
        SourcePathRole::Production
    } else if kinds.iter().any(|k| k == "custom-build") {
        SourcePathRole::BuildScript
    } else if kinds.iter().any(|k| k == "test") {
        SourcePathRole::Test
    } else if kinds.iter().any(|k| k == "example") {
        SourcePathRole::Example
    } else if kinds.iter().any(|k| k == "bench") {
        SourcePathRole::Bench
    } else {
        role_from_relative_path(relative_path)
    }
}

fn role_from_relative_path(rel_path: &str) -> SourcePathRole {
    let normalized = path_identity::normalize(rel_path);
    if normalized == "build.rs" || normalized.ends_with("/build.rs") {
        return SourcePathRole::BuildScript;
    }
    let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() >= 2 {
        let dirs = &segments[..segments.len() - 1];
        for (idx, dir) in dirs.iter().enumerate() {
            let under_src = dirs[..idx].contains(&"src");
            if under_src {
                continue;
            }
            match *dir {
                "tests" => return SourcePathRole::Test,
                "examples" => return SourcePathRole::Example,
                "benches" => return SourcePathRole::Bench,
                _ => {}
            }
        }
    }
    SourcePathRole::Production
}

fn format_degraded_reason(skipped: &[SkippedFile]) -> String {
    let mut too_large = 0usize;
    let mut generated = 0usize;
    let mut read_error = 0usize;
    let mut parse_error = 0usize;
    for entry in skipped {
        match entry.reason {
            SkipReason::TooLarge { .. } => too_large += 1,
            SkipReason::Generated => generated += 1,
            SkipReason::ReadError { .. } => read_error += 1,
            SkipReason::ParseError { .. } => parse_error += 1,
        }
    }
    let mut parts = Vec::new();
    if too_large > 0 {
        parts.push(format!("{too_large} oversized"));
    }
    if generated > 0 {
        parts.push(format!("{generated} generated"));
    }
    if read_error > 0 {
        parts.push(format!("{read_error} unreadable"));
    }
    if parse_error > 0 {
        parts.push(format!("{parse_error} parse-error"));
    }
    format!(
        "skipped {} source file(s) ({})",
        skipped.len(),
        parts.join(", ")
    )
}
