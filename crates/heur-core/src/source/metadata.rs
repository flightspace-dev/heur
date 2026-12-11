//! Single-shot `cargo metadata --format-version 1` loader for
//! [`super::WorkspaceSourceCache`].
//!
//! Replaces the three redundant `cargo metadata` invocations previously in
//! `cli/runner.rs` (`cargo_workspace_root`, `cargo_path_dependency_roots`, and
//! `collect_workspace_crates`) with one structured parse per workspace load.

use crate::cfg::ProductionFilter;
use crate::path_identity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

/// One Cargo compilation target root (`lib`, `bin`, `example`, `test`,
/// `bench`, `custom-build`, `proc-macro`, etc.) belonging to a workspace
/// member package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoTargetRoot {
    /// Raw Cargo target name as declared in `Cargo.toml`.
    pub name: String,
    /// Normalized Rust crate identifier (`name.replace('-', "_")`).
    pub crate_name: String,
    /// Owning Cargo package name.
    pub package_name: String,
    /// Cargo target kind(s), e.g. `["lib"]`, `["bin"]`, `["test"]`.
    pub kinds: Vec<String>,
    /// Absolute source root path reported by `cargo metadata`.
    pub src_path: PathBuf,
    /// Normalized path relative to the workspace root (or normalized absolute
    /// path if the target root lies outside the workspace root).
    pub relative_src_path: String,
}

impl CargoTargetRoot {
    /// Returns `true` when at least one kind on this target is a production
    /// target kind per [`ProductionFilter::is_production_target_kind`].
    pub fn is_production(&self) -> bool {
        self.kinds
            .iter()
            .any(|kind| ProductionFilter::is_production_target_kind(kind))
    }

    /// Returns `true` when this target defines a library or proc-macro crate.
    pub fn is_library(&self) -> bool {
        self.kinds.iter().any(|kind| {
            matches!(
                kind.as_str(),
                "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
            )
        })
    }

    /// Returns `true` when this target is a `custom-build` (`build.rs`) script.
    pub fn is_build_script(&self) -> bool {
        self.kinds.iter().any(|kind| kind == "custom-build")
    }

    /// First declared target kind, if any.
    pub fn primary_kind(&self) -> Option<&str> {
        self.kinds.first().map(String::as_str)
    }
}

/// Workspace member package metadata extracted from `cargo metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoPackageInfo {
    /// Opaque Cargo package id (`package["id"]`).
    pub id: String,
    /// Cargo package name (`[package].name`).
    pub name: String,
    /// Absolute path to this package's `Cargo.toml`.
    pub manifest_path: PathBuf,
    /// Directory containing this package's `Cargo.toml`.
    pub manifest_dir: PathBuf,
    /// Normalized directory path relative to the workspace root (`"."` for the
    /// root package).
    pub relative_dir: String,
    /// Targets declared by this package.
    pub targets: Vec<CargoTargetRoot>,
}

impl CargoPackageInfo {
    /// Preferred crate name for source files inside this package when a file
    /// is not itself a distinct target root (prefers library/proc-macro target,
    /// then binary target, then underscored package name).
    pub fn default_crate_name(&self) -> String {
        if let Some(lib) = self.targets.iter().find(|t| t.is_library()) {
            return lib.crate_name.clone();
        }
        if let Some(bin) = self
            .targets
            .iter()
            .find(|t| t.kinds.iter().any(|k| k == "bin"))
        {
            return bin.crate_name.clone();
        }
        self.name.replace('-', "_")
    }
}

/// Extracted Cargo workspace metadata from a single
/// `cargo metadata --format-version 1` execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoWorkspaceMetadata {
    /// Canonical workspace root reported by Cargo.
    pub workspace_root: PathBuf,
    /// Workspace member packages, sorted deterministically by `manifest_dir`.
    pub packages: Vec<CargoPackageInfo>,
    /// All target roots across workspace members, sorted deterministically.
    pub target_roots: Vec<CargoTargetRoot>,
    /// Sorted, deduplicated normalized crate names (`-` -> `_`) across all
    /// workspace member targets.
    pub workspace_crates: Vec<String>,
    /// Active out-of-workspace local path dependency roots (matching
    /// `cli/runner.rs`'s `cargo_path_dependency_roots`).
    pub path_dependency_roots: Vec<PathBuf>,
    /// Active Cargo features per workspace member package name, resolved by
    /// `cargo metadata` (including default features and forwarded `--features`
    /// / `--all-features` / `--no-default-features`).
    pub active_features: BTreeMap<String, BTreeSet<String>>,
}

/// Check whether `root` (or an explicit `--manifest-path` in `command`) lies
/// inside a Cargo manifest tree before invoking `cargo metadata`.
///
/// Standalone non-Cargo directories (such as unit-test tempdirs without any
/// `Cargo.toml`) return `false` so the cache falls back immediately with
/// `metadata_calls == 0`.
pub(crate) fn has_cargo_manifest_for_root(root: &Path, command: Option<&[String]>) -> bool {
    if let Some(cmd) = command {
        if let Some(manifest) = explicit_manifest_path(cmd, root) {
            return manifest.is_file();
        }
    }

    let mut cur = root.to_path_buf();
    loop {
        if cur.join("Cargo.toml").is_file() {
            return true;
        }
        if cur
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|name| name == "target")
        {
            return false;
        }
        if !cur.pop() {
            return false;
        }
    }
}

/// Run `cargo metadata --format-version 1` once, incrementing `metadata_calls`
/// on invocation, and parse workspace layout, member targets, crate names, and
/// out-of-workspace path dependency roots.
pub(crate) fn load_cargo_metadata_once(
    cwd: &Path,
    command: Option<&[String]>,
    metadata_calls: &AtomicUsize,
) -> Result<CargoWorkspaceMetadata, String> {
    let mut cmd = build_cargo_metadata_command(cwd, command);
    metadata_calls.fetch_add(1, Ordering::Relaxed);
    let output = cmd
        .output()
        .map_err(|err| format!("failed to execute cargo metadata: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let first_line = stderr
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or_default();
        return if first_line.is_empty() {
            Err(format!("cargo metadata exited with {}", output.status))
        } else {
            Err(format!(
                "cargo metadata exited with {}: {first_line}",
                output.status
            ))
        };
    }
    parse_cargo_metadata_json(&output.stdout)
        .ok_or_else(|| "cargo metadata produced malformed JSON".to_string())
}

/// Build the `cargo metadata --format-version 1` command, forwarding relevant
/// toolchain and feature/manifest flags from `wrapped_command` if present.
fn build_cargo_metadata_command(cwd: &Path, wrapped_command: Option<&[String]>) -> Command {
    if let Some(command) = wrapped_command {
        if let Some(cargo_pos) = command
            .iter()
            .position(|arg| Path::new(arg).file_name().and_then(|s| s.to_str()) == Some("cargo"))
        {
            let mut metadata = Command::new(&command[cargo_pos]);
            for arg in command
                .iter()
                .skip(cargo_pos + 1)
                .take_while(|arg| arg.starts_with('+'))
            {
                metadata.arg(arg);
            }
            metadata.args(["metadata", "--format-version", "1"]);
            forward_cargo_metadata_flags(&mut metadata, &command[cargo_pos + 1..]);
            metadata.current_dir(cwd);
            return metadata;
        }
    }

    let mut metadata = Command::new("cargo");
    metadata.args(["metadata", "--format-version", "1"]);
    metadata.current_dir(cwd);
    metadata
}

fn forward_cargo_metadata_flags(metadata: &mut Command, cargo_args: &[String]) {
    let mut index = 0;
    while index < cargo_args.len() {
        let arg = &cargo_args[index];
        let takes_value = matches!(
            arg.as_str(),
            "--features" | "-F" | "--manifest-path" | "--filter-platform"
        );
        if takes_value {
            if let Some(value) = cargo_args.get(index + 1) {
                let forwarded = if arg == "-F" {
                    "--features"
                } else {
                    arg.as_str()
                };
                metadata.arg(forwarded).arg(value);
                index += 2;
                continue;
            }
        } else if arg.starts_with("--features=")
            || arg.starts_with("--manifest-path=")
            || arg.starts_with("--filter-platform=")
            || matches!(
                arg.as_str(),
                "--all-features" | "--no-default-features" | "--locked" | "--offline" | "--frozen"
            )
        {
            metadata.arg(arg);
        }
        index += 1;
    }
}

fn explicit_manifest_path(command: &[String], cwd: &Path) -> Option<PathBuf> {
    let mut index = 0;
    while index < command.len() {
        let arg = &command[index];
        if arg == "--manifest-path" {
            if let Some(val) = command.get(index + 1) {
                return Some(resolve_relative_to(Path::new(val), cwd));
            }
        } else if let Some(val) = arg.strip_prefix("--manifest-path=") {
            return Some(resolve_relative_to(Path::new(val), cwd));
        }
        index += 1;
    }
    None
}

fn resolve_relative_to(path: &Path, base: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// Parse the raw JSON bytes emitted by `cargo metadata --format-version 1`.
pub(crate) fn parse_cargo_metadata_json(raw: &[u8]) -> Option<CargoWorkspaceMetadata> {
    let value = serde_json::from_slice::<serde_json::Value>(raw).ok()?;
    let workspace_root = PathBuf::from(value["workspace_root"].as_str()?);
    let canonical_ws_root = std::fs::canonicalize(&workspace_root).ok();

    let workspace_members: BTreeSet<&str> = value["workspace_members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|id| id.as_str())
        .collect();

    let mut active_nodes: BTreeSet<&str> = BTreeSet::new();
    let mut node_features: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for node in value["resolve"]["nodes"].as_array().into_iter().flatten() {
        let Some(id) = node["id"].as_str() else {
            continue;
        };
        active_nodes.insert(id);
        let feats: BTreeSet<String> = node["features"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| f.as_str().map(str::to_string))
            .collect();
        node_features.insert(id, feats);
    }

    let mut packages = Vec::new();
    let mut target_roots = Vec::new();
    let mut crate_names: BTreeSet<String> = BTreeSet::new();
    let mut path_dependency_roots = Vec::new();
    let mut active_features: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for pkg in value["packages"].as_array().into_iter().flatten() {
        let Some(id) = pkg["id"].as_str() else {
            continue;
        };
        let Some(manifest_str) = pkg["manifest_path"].as_str() else {
            continue;
        };
        let manifest_path = PathBuf::from(manifest_str);
        let Some(manifest_dir) = manifest_path.parent().map(Path::to_path_buf) else {
            continue;
        };

        if workspace_members.contains(id) {
            let pkg_name = pkg["name"].as_str().unwrap_or_default().to_string();
            if let Some(feats) = node_features.get(id) {
                active_features.insert(pkg_name.clone(), feats.clone());
            }
            let relative_dir =
                relative_dir_for(&manifest_dir, &workspace_root, canonical_ws_root.as_deref());
            let mut pkg_targets = Vec::new();

            for target in pkg["targets"].as_array().into_iter().flatten() {
                let Some(t_name) = target["name"].as_str() else {
                    continue;
                };
                let Some(src_str) = target["src_path"].as_str() else {
                    continue;
                };
                let kinds: Vec<String> = target["kind"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|k| k.as_str().map(str::to_string))
                    .collect();
                let crate_name = t_name.replace('-', "_");
                crate_names.insert(crate_name.clone());

                let src_path = PathBuf::from(src_str);
                let relative_src_path = normalize_relative_path(
                    &src_path,
                    &workspace_root,
                    canonical_ws_root.as_deref(),
                );
                let root = CargoTargetRoot {
                    name: t_name.to_string(),
                    crate_name,
                    package_name: pkg_name.clone(),
                    kinds,
                    src_path,
                    relative_src_path,
                };
                target_roots.push(root.clone());
                pkg_targets.push(root);
            }

            pkg_targets.sort_by(|a, b| {
                a.relative_src_path
                    .cmp(&b.relative_src_path)
                    .then_with(|| a.crate_name.cmp(&b.crate_name))
            });

            packages.push(CargoPackageInfo {
                id: id.to_string(),
                name: pkg_name,
                manifest_path,
                manifest_dir,
                relative_dir,
                targets: pkg_targets,
            });
        } else if pkg["source"].is_null()
            && active_nodes.contains(id)
            && !manifest_dir.starts_with(&workspace_root)
        {
            path_dependency_roots.push(manifest_dir);
        }
    }

    packages.sort_by(|a, b| {
        a.relative_dir
            .cmp(&b.relative_dir)
            .then_with(|| a.name.cmp(&b.name))
    });
    target_roots.sort_by(|a, b| {
        a.relative_src_path
            .cmp(&b.relative_src_path)
            .then_with(|| a.crate_name.cmp(&b.crate_name))
            .then_with(|| a.kinds.cmp(&b.kinds))
    });
    path_dependency_roots.sort();
    path_dependency_roots.dedup();

    Some(CargoWorkspaceMetadata {
        workspace_root,
        packages,
        target_roots,
        workspace_crates: crate_names.into_iter().collect(),
        path_dependency_roots,
        active_features,
    })
}

fn relative_dir_for(dir: &Path, workspace_root: &Path, canonical_ws_root: Option<&Path>) -> String {
    let rel = normalize_relative_path(dir, workspace_root, canonical_ws_root);
    if rel.is_empty() {
        ".".to_string()
    } else {
        rel
    }
}

/// Convert `path` into a workspace-root-relative normalized path string when
/// possible, falling back to a normalized absolute path otherwise.
pub(crate) fn normalize_relative_path(
    path: &Path,
    workspace_root: &Path,
    canonical_ws_root: Option<&Path>,
) -> String {
    if let Ok(rel) = path.strip_prefix(workspace_root) {
        return path_identity::normalize(&rel.to_string_lossy());
    }
    if let Some(canon_ws) = canonical_ws_root {
        if let Ok(rel) = path.strip_prefix(canon_ws) {
            return path_identity::normalize(&rel.to_string_lossy());
        }
        if let Ok(canon_path) = std::fs::canonicalize(path) {
            if let Ok(rel) = canon_path.strip_prefix(canon_ws) {
                return path_identity::normalize(&rel.to_string_lossy());
            }
        }
    }
    let norm_path_str = path_identity::normalize(&path.to_string_lossy());
    let norm_ws_str = path_identity::normalize(&workspace_root.to_string_lossy());
    if let Ok(rel) = Path::new(&norm_path_str).strip_prefix(Path::new(&norm_ws_str)) {
        return path_identity::normalize(&rel.to_string_lossy());
    }
    norm_path_str
}
