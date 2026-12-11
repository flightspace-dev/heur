//! Workspace Cargo fingerprint invalidation (warm re-scan & partial freshness).
//!
//! When Cargo determines a workspace crate is already fresh in `CARGO_TARGET_DIR`,
//! it skips invoking `RUSTC_WORKSPACE_WRAPPER`, which causes `heur` to receive
//! zero or partial invocation artifacts. Clearing only workspace member
//! fingerprints (preserving external dependency caches) forces Cargo to re-run
//! the wrapper on every workspace crate without paying a cold dep rebuild.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_cargo_workspace_root(start: &Path) -> Option<PathBuf> {
    let mut cur = start.to_path_buf();
    loop {
        if cur.join("Cargo.lock").is_file() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn is_cargo_invocation(command: &[String]) -> bool {
    command
        .iter()
        .any(|arg| Path::new(arg).file_name().and_then(|s| s.to_str()) == Some("cargo"))
}

fn read_manifest_for_fingerprints(cargo_toml: &Path) -> Option<toml::Value> {
    if !cargo_toml.is_file() {
        return None;
    }
    let content = match std::fs::read_to_string(cargo_toml) {
        Ok(content) => content,
        Err(err) => {
            eprintln!(
                "heur: failed to parse manifest {}: {err}",
                cargo_toml.display()
            );
            return None;
        }
    };
    match toml::from_str(&content) {
        Ok(manifest) => Some(manifest),
        Err(err) => {
            eprintln!(
                "heur: failed to parse manifest {}: {err}",
                cargo_toml.display()
            );
            None
        }
    }
}

fn discover_workspace_root(discovery_dir: &Path, known_workspace_root: Option<&Path>) -> PathBuf {
    if let Some(ws) = known_workspace_root {
        return ws.to_path_buf();
    }
    let mut cur = discovery_dir.to_path_buf();
    let mut nearest_manifest_dir = None;
    loop {
        let candidate = cur.join("Cargo.toml");
        if candidate.is_file() {
            if nearest_manifest_dir.is_none() {
                nearest_manifest_dir = Some(cur.clone());
            }
            if read_manifest_for_fingerprints(&candidate)
                .is_some_and(|manifest| manifest.get("workspace").is_some())
            {
                return cur;
            }
        }
        if !cur.pop() {
            break;
        }
    }
    find_cargo_workspace_root(discovery_dir)
        .or(nearest_manifest_dir)
        .unwrap_or_else(|| discovery_dir.to_path_buf())
}

fn insert_member_name_variants(prefixes: &mut BTreeSet<String>, name: &str) {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return;
    }
    prefixes.insert(trimmed.to_string());
    prefixes.insert(trimmed.replace('_', "-"));
    prefixes.insert(trimmed.replace('-', "_"));
}

fn collect_manifest_member_names(
    manifest_dir: &Path,
    manifest: &toml::Value,
    prefixes: &mut BTreeSet<String>,
) {
    if let Some(name) = manifest
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
    {
        insert_member_name_variants(prefixes, name);
    }
    if let Some(name) = manifest
        .get("lib")
        .and_then(|l| l.get("name"))
        .and_then(|n| n.as_str())
    {
        insert_member_name_variants(prefixes, name);
    }
    for section in ["bin", "test", "example", "bench"] {
        if let Some(targets) = manifest.get(section).and_then(|v| v.as_array()) {
            for target in targets {
                if let Some(name) = target.get("name").and_then(|n| n.as_str()) {
                    insert_member_name_variants(prefixes, name);
                }
            }
        }
    }
    for subdir in ["src/bin", "tests"] {
        collect_subdir_target_names(&manifest_dir.join(subdir), prefixes);
    }
}

fn collect_subdir_target_names(dir: &Path, prefixes: &mut BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                insert_member_name_variants(prefixes, stem);
            }
        } else if path.is_dir() && path.join("main.rs").is_file() {
            if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                insert_member_name_variants(prefixes, name);
            }
        }
    }
}

fn collect_explicit_workspace_members(
    workspace_root: &Path,
    manifest: &toml::Value,
    prefixes: &mut BTreeSet<String>,
) {
    let Some(members) = manifest
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(|m| m.as_array())
    else {
        return;
    };
    for member in members.iter().filter_map(|v| v.as_str()) {
        if member.contains(['*', '?', '[']) {
            continue;
        }
        let member_dir = workspace_root.join(member);
        if let Some(member_manifest) =
            read_manifest_for_fingerprints(&member_dir.join("Cargo.toml"))
        {
            collect_manifest_member_names(&member_dir, &member_manifest, prefixes);
        }
    }
}

fn walk_workspace_members(
    dir: &Path,
    workspace_root: &Path,
    depth: usize,
    prefixes: &mut BTreeSet<String>,
) {
    if depth > 6 {
        return;
    }
    if let Some(manifest) = read_manifest_for_fingerprints(&dir.join("Cargo.toml")) {
        if dir != workspace_root && manifest.get("workspace").is_some() {
            // Separate nested workspace (e.g. a standalone fixture workspace).
            return;
        }
        collect_manifest_member_names(dir, &manifest, prefixes);
        if dir == workspace_root {
            collect_explicit_workspace_members(workspace_root, &manifest, prefixes);
        }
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
        walk_workspace_members(&entry.path(), workspace_root, depth + 1, prefixes);
    }
}

fn discover_workspace_member_prefixes(workspace_root: &Path) -> BTreeSet<String> {
    let mut prefixes = BTreeSet::new();
    walk_workspace_members(workspace_root, workspace_root, 0, &mut prefixes);
    prefixes
}

fn target_dir_from_args(command: &[String]) -> Option<PathBuf> {
    let mut index = 0;
    let mut found = None;
    while index < command.len() {
        let arg = &command[index];
        if arg == "--target-dir" {
            if let Some(val) = command.get(index + 1) {
                found = Some(PathBuf::from(val));
            }
            index += 2;
            continue;
        } else if let Some(val) = arg.strip_prefix("--target-dir=") {
            found = Some(PathBuf::from(val));
        }
        index += 1;
    }
    found
}

pub(super) fn resolve_effective_cargo_target_dir(
    command: &[String],
    configured_cmd: &Command,
    env_target_dir: Option<&std::ffi::OsStr>,
) -> PathBuf {
    if let Some(from_arg) = target_dir_from_args(command) {
        return from_arg;
    }
    if let Some(val) = env_target_dir {
        if !val.is_empty() {
            return PathBuf::from(val);
        }
    }
    for (key, val) in configured_cmd.get_envs() {
        if key == "CARGO_TARGET_DIR" {
            if let Some(val) = val.filter(|v| !v.is_empty()) {
                return PathBuf::from(val);
            }
        }
    }
    PathBuf::from("target/heur")
}

fn resolve_cargo_target_dirs(
    command: &[String],
    configured_cmd: &Command,
    cwd: &Path,
    workspace_root: &Path,
) -> Vec<PathBuf> {
    let env_val = std::env::var_os("CARGO_TARGET_DIR");
    let raw = resolve_effective_cargo_target_dir(command, configured_cmd, env_val.as_deref());
    if raw.is_absolute() {
        return vec![raw];
    }
    let mut dirs = vec![cwd.join(&raw)];
    let ws_joined = workspace_root.join(&raw);
    if ws_joined != dirs[0] {
        dirs.push(ws_joined);
    }
    dirs
}

fn is_hex_fingerprint_hash(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn matches_member_fingerprint_entry(entry_name: &str, member_prefixes: &BTreeSet<String>) -> bool {
    let Some((prefix, hash)) = entry_name.rsplit_once('-') else {
        return false;
    };
    is_hex_fingerprint_hash(hash) && member_prefixes.contains(prefix)
}

fn invalidate_classic_fingerprint_dir(fingerprint_dir: &Path, member_prefixes: &BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(fingerprint_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if !matches_member_fingerprint_entry(name_str, member_prefixes) {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            // discarded-error-ok: best-effort Cargo fingerprint cache invalidation
            let _ = std::fs::remove_dir_all(&path);
        } else {
            // discarded-error-ok: best-effort Cargo fingerprint cache invalidation
            let _ = std::fs::remove_file(&path);
        }
    }
}

fn invalidate_pkg_hash_fingerprints(pkg_dir: &Path) {
    let Ok(hash_entries) = std::fs::read_dir(pkg_dir) else {
        return;
    };
    for hash_entry in hash_entries.flatten() {
        let hash_name = hash_entry.file_name();
        let Some(hash_str) = hash_name.to_str() else {
            continue;
        };
        if !is_hex_fingerprint_hash(hash_str) {
            continue;
        }
        let fp_dir = hash_entry.path().join("fingerprint");
        if fp_dir.is_dir() {
            // discarded-error-ok: best-effort Cargo build-dir fingerprint invalidation
            let _ = std::fs::remove_dir_all(&fp_dir);
        }
    }
}

fn invalidate_build_dir_fingerprints(build_dir: &Path, member_prefixes: &BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(build_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let entry_path = entry.path();
        if !entry_path.is_dir() {
            continue;
        }
        // Cargo 2026 `build-dir` layout: `<profile>/build/<pkg>/<hash>/fingerprint`.
        if member_prefixes.contains(name_str) {
            invalidate_pkg_hash_fingerprints(&entry_path);
        } else if matches_member_fingerprint_entry(name_str, member_prefixes) {
            let fp_dir = entry_path.join("fingerprint");
            if fp_dir.is_dir() {
                // discarded-error-ok: best-effort Cargo build-dir fingerprint invalidation
                let _ = std::fs::remove_dir_all(&fp_dir);
            }
        }
    }
}

fn invalidate_fingerprints_in_target_dir(target_dir: &Path, member_prefixes: &BTreeSet<String>) {
    fn walk(dir: &Path, depth: usize, member_prefixes: &BTreeSet<String>) {
        if depth > 4 || !dir.is_dir() {
            return;
        }
        if let Some(dir_name) = dir.file_name().and_then(|s| s.to_str()) {
            if dir_name == ".fingerprint" {
                invalidate_classic_fingerprint_dir(dir, member_prefixes);
                return;
            }
            if dir_name == "build" && depth > 0 {
                invalidate_build_dir_fingerprints(dir, member_prefixes);
                return;
            }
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
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if name_str == ".fingerprint" {
                invalidate_classic_fingerprint_dir(&entry.path(), member_prefixes);
                continue;
            }
            if name_str == "build" {
                invalidate_build_dir_fingerprints(&entry.path(), member_prefixes);
                continue;
            }
            if matches!(
                name_str,
                "deps" | "incremental" | "examples" | "doc" | "tmp"
            ) || name_str.starts_with('.')
            {
                continue;
            }
            walk(&entry.path(), depth + 1, member_prefixes);
        }
    }

    walk(target_dir, 0, member_prefixes);
}

pub(super) fn invalidate_workspace_cargo_fingerprints(
    command: &[String],
    configured_cmd: &Command,
    cwd: &Path,
    known_workspace_root: Option<&Path>,
) {
    if !is_cargo_invocation(command) {
        return;
    }
    let discovery_dir = crate::init::manifest_dir_from_command(command, cwd);
    let workspace_root = discover_workspace_root(&discovery_dir, known_workspace_root);
    let member_prefixes = discover_workspace_member_prefixes(&workspace_root);
    if member_prefixes.is_empty() {
        return;
    }
    for target_dir in resolve_cargo_target_dirs(command, configured_cmd, cwd, &workspace_root) {
        invalidate_fingerprints_in_target_dir(&target_dir, &member_prefixes);
    }
}
