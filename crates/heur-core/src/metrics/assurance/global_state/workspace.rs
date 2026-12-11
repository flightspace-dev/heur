//! Cargo workspace, package, and target discovery for GMSF.

use super::CrateKey;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(super) struct TargetDef {
    pub(super) crate_key: CrateKey,
    pub(super) root_file: PathBuf,
}

#[derive(Debug, Clone)]
pub(super) struct PackageDef {
    pub(super) dir_rel: String,
    pub(super) dir_abs: PathBuf,
    pub(super) name: String,
}

/// Result of Cargo package discovery under a source root.
#[derive(Debug, Default)]
pub(super) struct PackageDiscovery {
    pub(super) packages: Vec<PackageDef>,
    pub(super) excluded_dirs: Vec<String>,
    pub(super) package_dirs: Vec<(String, bool)>,
}

impl PackageDiscovery {
    pub(super) fn is_excluded(&self, rel_path: &str) -> bool {
        let rel = rel_path.replace('\\', "/");
        let rel = rel.strip_prefix("./").unwrap_or(&rel);
        self.excluded_dirs
            .iter()
            .any(|d| Path::new(rel).starts_with(Path::new(d)))
    }

    pub(super) fn is_nonmember(&self, rel_path: &str) -> bool {
        let rel = rel_path.replace('\\', "/");
        let rel = rel.strip_prefix("./").unwrap_or(&rel);
        self.package_dirs
            .iter()
            .filter(|(d, _)| d == "." || Path::new(rel).starts_with(Path::new(d)))
            .max_by_key(|(d, _)| {
                if d == "." {
                    0
                } else {
                    Path::new(d).components().count()
                }
            })
            .is_some_and(|(_, member)| !*member)
    }
}

/// A `[workspace]` table being honoured while walking its directory tree.
struct WorkspaceCtx {
    root: PathBuf,
    root_manifest: toml::Value,
    members: globset::GlobSet,
    excludes: Vec<PathBuf>,
    candidates: Vec<(PathBuf, toml::Value, bool)>,
}

impl WorkspaceCtx {
    fn new(root: &Path, manifest: &toml::Value) -> Self {
        let ws = manifest.get("workspace");
        let patterns = |key: &str| -> Vec<String> {
            ws.and_then(|w| w.get(key))
                .and_then(|m| m.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str())
                        .map(|s| {
                            let s = s.replace('\\', "/");
                            let s = s.strip_prefix("./").unwrap_or(&s);
                            s.trim_end_matches('/').to_string()
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut builder = globset::GlobSetBuilder::new();
        for pat in patterns("members") {
            if let Ok(g) = globset::GlobBuilder::new(&pat)
                .literal_separator(true)
                .build()
            {
                builder.add(g);
            }
        }
        let members = builder
            .build()
            .unwrap_or_else(|_| globset::GlobSet::empty());
        let excludes = patterns("exclude")
            .into_iter()
            .filter(|e| !e.is_empty() && e != ".")
            .map(PathBuf::from)
            .collect();
        Self {
            root: root.to_path_buf(),
            root_manifest: manifest.clone(),
            members,
            excludes,
            candidates: Vec::new(),
        }
    }

    fn rel(&self, dir: &Path) -> Option<PathBuf> {
        dir.strip_prefix(&self.root).ok().map(Path::to_path_buf)
    }

    fn is_excluded(&self, dir: &Path) -> bool {
        self.rel(dir)
            .is_some_and(|r| self.excludes.iter().any(|e| r.starts_with(e)))
    }

    fn is_listed_member(&self, dir: &Path) -> bool {
        self.rel(dir).is_some_and(|r| {
            let r = r.to_string_lossy().replace('\\', "/");
            r.is_empty() || self.members.is_match(&r)
        })
    }

    fn path_dependencies(&self, pkg_dir: &Path, manifest: &toml::Value) -> Vec<PathBuf> {
        let mut tables: Vec<&toml::Value> = Vec::new();
        let dep_keys = ["dependencies", "dev-dependencies", "build-dependencies"];
        for k in dep_keys {
            if let Some(t) = manifest.get(k) {
                tables.push(t);
            }
        }
        if let Some(targets) = manifest.get("target").and_then(|t| t.as_table()) {
            for cfg in targets.values() {
                for k in dep_keys {
                    if let Some(t) = cfg.get(k) {
                        tables.push(t);
                    }
                }
            }
        }
        let ws_deps = self
            .root_manifest
            .get("workspace")
            .and_then(|w| w.get("dependencies"));
        let mut out = Vec::new();
        for table in tables {
            let Some(table) = table.as_table() else {
                continue;
            };
            for (name, spec) in table {
                if let Some(p) = spec.get("path").and_then(|p| p.as_str()) {
                    out.push(pkg_dir.join(p));
                } else if spec.get("workspace").and_then(|w| w.as_bool()) == Some(true) {
                    let dep_name = spec.get("package").and_then(|p| p.as_str()).unwrap_or(name);
                    if let Some(p) = ws_deps
                        .and_then(|d| d.get(dep_name).or_else(|| d.get(name.as_str())))
                        .and_then(|d| d.get("path"))
                        .and_then(|p| p.as_str())
                    {
                        out.push(self.root.join(p));
                    }
                }
            }
        }
        out
    }

    fn members(self) -> (Vec<(PathBuf, toml::Value)>, Vec<PathBuf>) {
        let norm = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        let mut is_member: Vec<bool> = self
            .candidates
            .iter()
            .map(|(d, _, listed)| *listed || *d == self.root)
            .collect();
        let index: HashMap<PathBuf, usize> = self
            .candidates
            .iter()
            .enumerate()
            .map(|(i, (d, _, _))| (norm(d), i))
            .collect();
        let mut queue: Vec<usize> = (0..is_member.len()).filter(|&i| is_member[i]).collect();
        while let Some(i) = queue.pop() {
            let (dir, manifest, _) = &self.candidates[i];
            for dep in self.path_dependencies(dir, manifest) {
                if let Some(&j) = index.get(&norm(&dep)) {
                    if !is_member[j] {
                        is_member[j] = true;
                        queue.push(j);
                    }
                }
            }
        }
        let mut members = Vec::new();
        let mut nonmembers = Vec::new();
        for ((d, v, _), m) in self.candidates.into_iter().zip(is_member) {
            if m {
                members.push((d, v));
            } else {
                nonmembers.push(d);
            }
        }
        (members, nonmembers)
    }
}

fn package_def(source_root: &Path, dir: &Path, manifest: &toml::Value) -> Option<PackageDef> {
    let pkg = manifest.get("package")?;
    let rel = rel_dir(source_root, dir);
    let name = pkg
        .get("name")
        .and_then(|n| n.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if rel == "." {
                "crate".to_string()
            } else {
                rel.clone()
            }
        });
    Some(PackageDef {
        dir_rel: rel,
        dir_abs: dir.to_path_buf(),
        name,
    })
}

fn read_cargo_manifest(cargo_toml: &Path) -> Option<toml::Value> {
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

fn walk_packages(
    dir: &Path,
    source_root: &Path,
    mut ws: Option<&mut WorkspaceCtx>,
    out: &mut PackageDiscovery,
) {
    let manifest: Option<toml::Value> = read_cargo_manifest(&dir.join("Cargo.toml"));
    let mut own_ws = manifest
        .as_ref()
        .filter(|m| m.get("workspace").is_some())
        .map(|m| WorkspaceCtx::new(dir, m));

    if let Some(m) = manifest.as_ref().filter(|m| m.get("package").is_some()) {
        match (own_ws.as_mut(), ws.as_deref_mut()) {
            (Some(own), _) => own.candidates.push((dir.to_path_buf(), m.clone(), true)),
            (None, Some(outer)) => {
                let listed = outer.is_listed_member(dir);
                outer
                    .candidates
                    .push((dir.to_path_buf(), m.clone(), listed));
            }
            (None, None) => out.packages.extend(package_def(source_root, dir, m)),
        }
    }

    let mut children: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default();
    children.sort();
    for child in children {
        let name = child
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if name == "target" || name.starts_with('.') {
            continue;
        }
        let active: Option<&mut WorkspaceCtx> = match own_ws.as_mut() {
            Some(own) => Some(own),
            None => ws.as_deref_mut(),
        };
        if let Some(ctx) = active {
            if ctx.is_excluded(&child) {
                let rel = child
                    .strip_prefix(source_root)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| child.to_string_lossy().replace('\\', "/"));
                out.excluded_dirs.push(rel);
                continue;
            }
            walk_packages(&child, source_root, Some(ctx), out);
        } else {
            walk_packages(&child, source_root, None, out);
        }
    }

    if let Some(own) = own_ws {
        let (members, nonmembers) = own.members();
        for (d, m) in members {
            out.packages.extend(package_def(source_root, &d, &m));
        }
        for d in nonmembers {
            out.package_dirs.push((rel_dir(source_root, &d), false));
        }
    }
}

pub(super) fn find_packages(source_root: &Path) -> PackageDiscovery {
    let mut out = PackageDiscovery::default();
    walk_packages(source_root, source_root, None, &mut out);
    out.packages.sort_by(|a, b| a.dir_rel.cmp(&b.dir_rel));
    let member_dirs: Vec<(String, bool)> = out
        .packages
        .iter()
        .map(|p| (p.dir_rel.clone(), true))
        .collect();
    out.package_dirs.extend(member_dirs);
    out.package_dirs.sort();
    out.excluded_dirs.sort();
    out
}

fn rel_dir(source_root: &Path, dir: &Path) -> String {
    if dir == source_root {
        ".".to_string()
    } else {
        dir.strip_prefix(source_root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| dir.to_string_lossy().replace('\\', "/"))
    }
}

fn push_target(
    targets: &mut Vec<TargetDef>,
    pkg: &PackageDef,
    kind: &str,
    name: String,
    root: PathBuf,
) {
    targets.push(TargetDef {
        crate_key: CrateKey {
            package_dir: pkg.dir_rel.clone(),
            target_kind: kind.to_string(),
            target_name: name,
        },
        root_file: root,
    });
}

fn discover_lib_target(
    pkg: &PackageDef,
    manifest: Option<&toml::Value>,
    targets: &mut Vec<TargetDef>,
) {
    let lib_path = manifest
        .and_then(|m| m.get("lib"))
        .and_then(|l| l.get("path"))
        .and_then(|p| p.as_str());
    let lib_name = manifest
        .and_then(|m| m.get("lib"))
        .and_then(|l| l.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or(&pkg.name)
        .replace('-', "_");
    let candidate = lib_path
        .map(|lp| pkg.dir_abs.join(lp))
        .unwrap_or_else(|| pkg.dir_abs.join("src/lib.rs"));
    if candidate.is_file() {
        push_target(targets, pkg, "lib", lib_name, candidate);
    }
}

fn scan_target_dir(
    pkg: &PackageDef,
    dir: &Path,
    kind: &str,
    seen_paths: &HashSet<PathBuf>,
    targets: &mut Vec<TargetDef>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.is_file() && p.extension().is_some_and(|ext| ext == "rs") && !seen_paths.contains(&p) {
            if let Some(stem) = p.file_stem() {
                push_target(targets, pkg, kind, stem.to_string_lossy().to_string(), p);
            }
        } else if p.is_dir() {
            let main_in_dir = p.join("main.rs");
            if main_in_dir.is_file() && !seen_paths.contains(&main_in_dir) {
                if let Some(dirname) = p.file_name() {
                    push_target(
                        targets,
                        pkg,
                        kind,
                        dirname.to_string_lossy().to_string(),
                        main_in_dir,
                    );
                }
            }
        }
    }
}

fn discover_bin_targets(
    pkg: &PackageDef,
    manifest: Option<&toml::Value>,
    targets: &mut Vec<TargetDef>,
) {
    let mut seen_bin_paths = HashSet::new();
    if let Some(bins) = manifest
        .and_then(|m| m.get("bin"))
        .and_then(|b| b.as_array())
    {
        for b in bins {
            let name = b.get("name").and_then(|n| n.as_str()).unwrap_or(&pkg.name);
            let Some(bp) = b.get("path").and_then(|p| p.as_str()) else {
                continue;
            };
            let full = pkg.dir_abs.join(bp);
            if full.is_file() {
                seen_bin_paths.insert(full.clone());
                push_target(targets, pkg, "bin", name.to_string(), full);
            }
        }
    }
    let default_main = pkg.dir_abs.join("src/main.rs");
    if default_main.is_file() && !seen_bin_paths.contains(&default_main) {
        push_target(targets, pkg, "bin", pkg.name.clone(), default_main);
    }
    let src_bin_dir = pkg.dir_abs.join("src/bin");
    if src_bin_dir.is_dir() {
        scan_target_dir(pkg, &src_bin_dir, "bin", &seen_bin_paths, targets);
    }
}

fn discover_named_group(
    pkg: &PackageDef,
    manifest: Option<&toml::Value>,
    kind: &str,
    dir_name: &str,
    array_key: &str,
    targets: &mut Vec<TargetDef>,
) {
    let mut seen_paths = HashSet::new();
    if let Some(items) = manifest
        .and_then(|m| m.get(array_key))
        .and_then(|i| i.as_array())
    {
        for it in items {
            let (Some(n), Some(p_str)) = (
                it.get("name").and_then(|n| n.as_str()),
                it.get("path").and_then(|p| p.as_str()),
            ) else {
                continue;
            };
            let full = pkg.dir_abs.join(p_str);
            if full.is_file() {
                seen_paths.insert(full.clone());
                push_target(targets, pkg, kind, n.to_string(), full);
            }
        }
    }
    let sub_dir = pkg.dir_abs.join(dir_name);
    if sub_dir.is_dir() {
        scan_target_dir(pkg, &sub_dir, kind, &seen_paths, targets);
    }
}

pub(super) fn discover_targets(packages: &[PackageDef]) -> Vec<TargetDef> {
    let mut targets = Vec::new();
    for pkg in packages {
        let manifest = read_cargo_manifest(&pkg.dir_abs.join("Cargo.toml"));
        discover_lib_target(pkg, manifest.as_ref(), &mut targets);
        discover_bin_targets(pkg, manifest.as_ref(), &mut targets);
        for (kind, dir_name, array_key) in [
            ("example", "examples", "example"),
            ("test", "tests", "test"),
            ("bench", "benches", "bench"),
        ] {
            discover_named_group(
                pkg,
                manifest.as_ref(),
                kind,
                dir_name,
                array_key,
                &mut targets,
            );
        }
    }
    targets
}
