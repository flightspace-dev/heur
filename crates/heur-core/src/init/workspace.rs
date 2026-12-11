use globset::{Glob, GlobSet, GlobSetBuilder};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Extract `--manifest-path` directory from a wrapped cargo command, falling back to `cwd`.
pub fn manifest_dir_from_command(command: &[String], cwd: &Path) -> PathBuf {
    let mut index = 0;
    while index < command.len() {
        let arg = &command[index];
        if arg == "--manifest-path" {
            if let Some(parent) = command
                .get(index + 1)
                .and_then(|val| manifest_parent_dir(val, cwd))
            {
                return parent;
            }
            index += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--manifest-path=") {
            if let Some(parent) = manifest_parent_dir(val, cwd) {
                return parent;
            }
        }
        index += 1;
    }
    cwd.to_path_buf()
}

fn manifest_parent_dir(val: &str, cwd: &Path) -> Option<PathBuf> {
    let path = Path::new(val);
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    resolved.parent().map(Path::to_path_buf)
}

/// Resolve the target workspace/config root consistently for both the
/// initialization guard and `.heur/*.toml` config loaders.
pub fn resolve_workspace_root(
    explicit_root: Option<&Path>,
    command: &[String],
    cwd: &Path,
) -> PathBuf {
    if let Some(explicit) = explicit_root {
        return if explicit.is_absolute() {
            explicit.to_path_buf()
        } else {
            cwd.join(explicit)
        };
    }

    let discovery_dir = manifest_dir_from_command(command, cwd);
    let mut cur = discovery_dir.clone();
    let mut nearest_manifest_dir: Option<PathBuf> = None;
    let mut nearest_lock_dir: Option<PathBuf> = None;

    loop {
        let candidate = cur.join("Cargo.toml");
        let has_manifest = candidate.is_file();
        if has_manifest {
            if nearest_manifest_dir.is_none() {
                nearest_manifest_dir = Some(cur.clone());
            }
            if manifest_claims_workspace(&candidate, &cur, nearest_manifest_dir.as_deref()) {
                return cur;
            }
        }
        if nearest_lock_dir.is_none() && cur.join("Cargo.lock").is_file() {
            nearest_lock_dir = Some(cur.clone());
        }
        if !has_manifest
            && cur
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|name| name == "target")
        {
            break;
        }
        if !cur.pop() {
            break;
        }
    }

    nearest_manifest_dir
        .or(nearest_lock_dir)
        .unwrap_or(discovery_dir)
}

/// Default relative path to the workspace baseline file under the resolved workspace root.
pub const DEFAULT_BASELINE_REL_PATH: &str = ".heur/baseline.json";

/// Default relative directory for saved report files under the resolved workspace root.
pub const DEFAULT_REPORT_DIR_REL_PATH: &str = ".heur/reports";

/// Resolve the default `.heur/baseline.json` path anchored to the resolved workspace root
/// (`[[HE1109]]` Part II §5, Phase 4 Item 18).
pub fn resolve_default_baseline_path(
    explicit_root: Option<&Path>,
    command: &[String],
    cwd: &Path,
) -> PathBuf {
    resolve_workspace_root(explicit_root, command, cwd)
        .join(crate::config::HEUR_DIR_NAME)
        .join("baseline.json")
}

/// Resolve the default `.heur/reports` directory anchored to the resolved workspace root
/// (`[[HE1109]]` Part II §5, Phase 4 Item 18).
pub fn resolve_default_report_dir(
    explicit_root: Option<&Path>,
    command: &[String],
    cwd: &Path,
) -> PathBuf {
    resolve_workspace_root(explicit_root, command, cwd)
        .join(crate::config::HEUR_DIR_NAME)
        .join("reports")
}

fn manifest_claims_workspace(
    candidate: &Path,
    cur: &Path,
    nearest_manifest_dir: Option<&Path>,
) -> bool {
    let Some(manifest) = read_toml_manifest(candidate) else {
        return false;
    };
    let Some(ws_table) = manifest.get("workspace").and_then(toml::Value::as_table) else {
        return false;
    };
    match nearest_manifest_dir {
        Some(pkg_dir) if pkg_dir == cur => true,
        Some(pkg_dir) => workspace_claims_member(cur, ws_table, pkg_dir),
        None => true,
    }
}

fn workspace_claims_member(
    ws_root: &Path,
    ws_table: &toml::map::Map<String, toml::Value>,
    pkg_dir: &Path,
) -> bool {
    let Ok(rel) = pkg_dir.strip_prefix(ws_root) else {
        return false;
    };
    let rel_norm = normalize_rel_path(rel);
    if rel_norm.is_empty() || rel_norm == "." {
        return true;
    }

    if let Some(excludes) = ws_table.get("exclude").and_then(toml::Value::as_array) {
        if compile_member_globset(excludes).is_some_and(|set| set.is_match(&rel_norm)) {
            return false;
        }
    }

    match ws_table.get("members").and_then(toml::Value::as_array) {
        Some(members) if !members.is_empty() => compile_member_globset(members)
            .map(|set| set.is_match(&rel_norm))
            .unwrap_or(false),
        _ => false,
    }
}

fn compile_member_globset(patterns: &[toml::Value]) -> Option<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    let mut added = false;
    for pat in patterns.iter().filter_map(toml::Value::as_str) {
        let trimmed = pat.trim().trim_start_matches("./").trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(glob) = Glob::new(trimmed) {
            builder.add(glob);
            added = true;
        }
    }
    if !added {
        return None;
    }
    builder.build().ok()
}

fn normalize_rel_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let trimmed = raw.trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() {
        ".".to_string()
    } else {
        trimmed.to_string()
    }
}

fn read_toml_manifest(path: &Path) -> Option<toml::Value> {
    let content = std::fs::read_to_string(path).ok()?;
    toml::from_str(&content).ok()
}

// ---------------------------------------------------------------------------
// Project-agnostic Cargo workspace introspection ([[HE1024]])
// ---------------------------------------------------------------------------

/// One discovered Cargo workspace member (or standalone root package).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceMember {
    /// Cargo package name as declared in `[package].name`.
    pub package_name: String,
    /// Relative path from workspace root (`"."` for the root package, or e.g. `"crates/foo"`).
    pub rel_path: String,
    /// Rust library crate name (underscored) when this package defines a library target.
    pub lib_crate_name: Option<String>,
    /// Whether this package has at least one binary target (`[[bin]]`, `src/main.rs`, or `src/bin/`).
    pub has_bin: bool,
    /// Discovered binary target names (sorted, deduplicated).
    pub bin_names: Vec<String>,
}

impl WorkspaceMember {
    pub fn has_lib(&self) -> bool {
        self.lib_crate_name.is_some()
    }

    /// Relative `src` prefix suitable for `[unbounded_channel].paths` (e.g. `"crates/foo/src"` or `"src"`).
    pub fn src_prefix(&self) -> String {
        if self.rel_path == "." {
            "src".to_string()
        } else {
            format!("{}/src", self.rel_path)
        }
    }

    /// Relative `src/**` glob suitable for `[[structural_zones]]` / `[[peer_classes]]`.
    pub fn src_glob(&self) -> String {
        if self.rel_path == "." {
            "src/**".to_string()
        } else {
            format!("{}/src/**", self.rel_path)
        }
    }

    /// Concise display label like `my_crate (lib + bin)`.
    pub fn summary_label(&self) -> String {
        let display_name = self.lib_crate_name.as_deref().unwrap_or(&self.package_name);
        let kind = match (self.has_lib(), self.has_bin) {
            (true, true) => "lib + bin",
            (true, false) => "lib",
            (false, true) => "bin",
            (false, false) => "pkg",
        };
        format!("{display_name} ({kind})")
    }
}

/// Summary of discovered crates in the target workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceInfo {
    pub has_cargo_toml: bool,
    pub is_virtual_workspace: bool,
    pub members: Vec<WorkspaceMember>,
}

impl WorkspaceInfo {
    /// Library crates that ALSO ship a binary target (prime candidates for
    /// `[public_error_api].application_libraries`).
    pub fn app_lib_candidates(&self) -> Vec<&WorkspaceMember> {
        self.members
            .iter()
            .filter(|m| m.has_lib() && m.has_bin)
            .collect()
    }

    /// Pure library crates (no binary targets — typically kept IN scope for `public_error_api`).
    pub fn pure_lib_crates(&self) -> Vec<&WorkspaceMember> {
        self.members
            .iter()
            .filter(|m| m.has_lib() && !m.has_bin)
            .collect()
    }

    /// All crates with a library target.
    pub fn all_lib_crates(&self) -> Vec<&WorkspaceMember> {
        self.members.iter().filter(|m| m.has_lib()).collect()
    }
}

/// Introspect `<root>/Cargo.toml` and any workspace members to gather real crate
/// names and paths for commented starter hints. Never fails on missing or
/// unparseable manifests.
pub fn introspect_workspace(root: &Path) -> WorkspaceInfo {
    let root_manifest_path = root.join("Cargo.toml");
    let Some(root_manifest) = read_toml_manifest(&root_manifest_path) else {
        return WorkspaceInfo::default();
    };

    let has_root_package = root_manifest.get("package").is_some();
    let ws_table = root_manifest
        .get("workspace")
        .and_then(toml::Value::as_table);
    let is_virtual_workspace = ws_table.is_some() && !has_root_package;

    let mut member_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    if has_root_package {
        member_dirs.insert(root.to_path_buf());
    }

    if let Some(ws) = ws_table {
        collect_workspace_member_dirs(root, ws, has_root_package, &mut member_dirs);
    }

    let mut members: Vec<WorkspaceMember> = member_dirs
        .into_iter()
        .filter_map(|dir| introspect_member(root, &dir))
        .collect();
    members.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.package_name.cmp(&b.package_name))
    });

    WorkspaceInfo {
        has_cargo_toml: true,
        is_virtual_workspace,
        members,
    }
}

fn collect_workspace_member_dirs(
    root: &Path,
    ws: &toml::map::Map<String, toml::Value>,
    has_root_package: bool,
    member_dirs: &mut BTreeSet<PathBuf>,
) {
    let exclude_set = ws
        .get("exclude")
        .and_then(toml::Value::as_array)
        .and_then(|arr| compile_member_globset(arr));
    let Some(members) = ws.get("members").and_then(toml::Value::as_array) else {
        return;
    };

    let mut glob_patterns = Vec::new();
    for pat in members.iter().filter_map(toml::Value::as_str) {
        let trimmed = pat.trim().trim_start_matches("./").trim_end_matches('/');
        if trimmed.is_empty() || trimmed == "." {
            if has_root_package && root.join("Cargo.toml").is_file() {
                member_dirs.insert(root.to_path_buf());
            }
        } else if trimmed.contains(['*', '?', '[', '{']) {
            glob_patterns.push(trimmed.to_string());
        } else {
            add_explicit_member_dir(root, trimmed, exclude_set.as_ref(), member_dirs);
        }
    }

    if let Some(member_set) = build_glob_set(&glob_patterns) {
        collect_matching_member_dirs(
            root,
            root,
            0,
            &member_set,
            exclude_set.as_ref(),
            member_dirs,
        );
    }
}

fn add_explicit_member_dir(
    root: &Path,
    trimmed: &str,
    exclude_set: Option<&GlobSet>,
    member_dirs: &mut BTreeSet<PathBuf>,
) {
    let candidate = root.join(trimmed);
    if !candidate.join("Cargo.toml").is_file() {
        return;
    }
    let rel = normalize_rel_path(candidate.strip_prefix(root).unwrap_or(Path::new(trimmed)));
    if !exclude_set.is_some_and(|s| s.is_match(&rel)) {
        member_dirs.insert(candidate);
    }
}

fn build_glob_set(patterns: &[String]) -> Option<GlobSet> {
    if patterns.is_empty() {
        return None;
    }
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        if let Ok(g) = Glob::new(pat) {
            builder.add(g);
        }
    }
    builder.build().ok()
}

fn collect_matching_member_dirs(
    root: &Path,
    dir: &Path,
    depth: usize,
    member_set: &GlobSet,
    exclude_set: Option<&GlobSet>,
    out: &mut BTreeSet<PathBuf>,
) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') || matches!(name_str, "target" | "node_modules" | "vendor") {
            continue;
        }
        let path = entry.path();
        let rel = normalize_rel_path(path.strip_prefix(root).unwrap_or(&path));
        if exclude_set.is_some_and(|s| s.is_match(&rel)) {
            continue;
        }
        if member_set.is_match(&rel) && path.join("Cargo.toml").is_file() {
            out.insert(path.clone());
        }
        collect_matching_member_dirs(root, &path, depth + 1, member_set, exclude_set, out);
    }
}

fn introspect_member(root: &Path, member_dir: &Path) -> Option<WorkspaceMember> {
    let manifest = read_toml_manifest(&member_dir.join("Cargo.toml"))?;
    let package_name = manifest
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str)?
        .trim()
        .to_string();
    if package_name.is_empty() {
        return None;
    }

    let rel_path = member_dir
        .strip_prefix(root)
        .map(normalize_rel_path)
        .unwrap_or_else(|_| ".".to_string());

    let lib_table = manifest.get("lib").and_then(toml::Value::as_table);
    let lib_path_exists = lib_table
        .and_then(|t| t.get("path"))
        .and_then(toml::Value::as_str)
        .map(|p| member_dir.join(p).is_file())
        .unwrap_or_else(|| member_dir.join("src/lib.rs").is_file());
    let has_lib = lib_table.is_some() || lib_path_exists;
    let lib_crate_name = if has_lib {
        let raw = lib_table
            .and_then(|t| t.get("name"))
            .and_then(toml::Value::as_str)
            .unwrap_or(&package_name);
        Some(raw.replace('-', "_"))
    } else {
        None
    };

    let bin_names = collect_member_bin_names(member_dir, &manifest, &package_name);
    let has_bin = !bin_names.is_empty();
    Some(WorkspaceMember {
        package_name,
        rel_path,
        lib_crate_name,
        has_bin,
        bin_names,
    })
}

fn collect_member_bin_names(
    member_dir: &Path,
    manifest: &toml::Value,
    package_name: &str,
) -> Vec<String> {
    let mut bin_names: BTreeSet<String> = BTreeSet::new();
    if let Some(bins) = manifest.get("bin").and_then(toml::Value::as_array) {
        for bin in bins {
            let name = bin
                .get("name")
                .and_then(toml::Value::as_str)
                .unwrap_or(package_name);
            bin_names.insert(name.to_string());
        }
    }
    if member_dir.join("src/main.rs").is_file() {
        bin_names.insert(package_name.to_string());
    }
    if let Ok(entries) = std::fs::read_dir(member_dir.join("src/bin")) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    bin_names.insert(stem.to_string());
                }
            } else if p.is_dir() && p.join("main.rs").is_file() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    bin_names.insert(name.to_string());
                }
            }
        }
    }
    bin_names.into_iter().collect()
}
