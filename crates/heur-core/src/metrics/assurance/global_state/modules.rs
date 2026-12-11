//! Module-tree traversal, crate/module path normalization, and `use`-tree extraction for GMSF.

use super::ImportEntry;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub(super) struct ModuleAssignment {
    pub(super) file_path: PathBuf,
    pub(super) rel_path: String,
    pub(super) mod_path: String,
}

/// Use the same lexical identity for discovered modules and scan inputs.
pub(super) fn relative_source_path(file: &Path, source_root: &Path) -> String {
    let file = crate::path_identity::lexical_normalize(file);
    let root = crate::path_identity::lexical_normalize(source_root);
    crate::path_identity::normalize(&file.strip_prefix(&root).unwrap_or(&file).to_string_lossy())
}

fn resolve_mod_file(
    item_mod: &syn::ItemMod,
    parent_dir: &Path,
    stem: &str,
    mod_name: &str,
) -> Option<PathBuf> {
    if let Some(cp) = extract_path_attr(&item_mod.attrs) {
        let cand = parent_dir.join(cp);
        return cand.is_file().then_some(cand);
    }
    let mut candidates = Vec::new();
    if stem == "mod" || stem == "lib" || stem == "main" {
        candidates.push(parent_dir.join(format!("{mod_name}.rs")));
        candidates.push(parent_dir.join(mod_name).join("mod.rs"));
    } else {
        candidates.push(parent_dir.join(stem).join(format!("{mod_name}.rs")));
        candidates.push(parent_dir.join(stem).join(mod_name).join("mod.rs"));
        candidates.push(parent_dir.join(format!("{mod_name}.rs")));
        candidates.push(parent_dir.join(mod_name).join("mod.rs"));
    }
    candidates.into_iter().find(|c| c.is_file())
}

fn walk_module_file(
    current_file: &Path,
    current_mod: &str,
    source_root: &Path,
    visited: &mut HashSet<PathBuf>,
    assignments: &mut Vec<ModuleAssignment>,
) {
    let canon = current_file
        .canonicalize()
        .unwrap_or_else(|_| current_file.to_path_buf());
    if !visited.insert(canon) {
        return;
    }

    let rel = relative_source_path(current_file, source_root);
    assignments.push(ModuleAssignment {
        file_path: current_file.to_path_buf(),
        rel_path: rel,
        mod_path: current_mod.to_string(),
    });

    let Ok(content) = std::fs::read_to_string(current_file) else {
        return;
    };
    let Ok(syn_file) = crate::source::parse_source_snippet(&content) else {
        return;
    };

    let parent_dir = current_file.parent().unwrap_or(source_root);
    let stem = current_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    for item in &syn_file.items {
        let syn::Item::Mod(item_mod) = item else {
            continue;
        };
        if item_mod.content.is_some() {
            continue;
        }
        let mod_name = item_mod.ident.to_string();
        let sub_mod = format!("{current_mod}::{mod_name}");
        if let Some(target_file) = resolve_mod_file(item_mod, parent_dir, stem, &mod_name) {
            walk_module_file(&target_file, &sub_mod, source_root, visited, assignments);
        }
    }
}

pub(super) fn follow_modules_from_root(
    root_file: &Path,
    source_root: &Path,
) -> Vec<ModuleAssignment> {
    let mut assignments = Vec::new();
    let mut visited = HashSet::new();
    walk_module_file(
        root_file,
        "crate",
        source_root,
        &mut visited,
        &mut assignments,
    );
    assignments
}

fn walk_module_file_cached(
    current_file: &Path,
    current_mod: &str,
    source_root: &Path,
    cache: &crate::source::WorkspaceSourceCache,
    visited: &mut HashSet<String>,
    assignments: &mut Vec<ModuleAssignment>,
) {
    let rel = relative_source_path(current_file, source_root);
    if !visited.insert(rel.clone()) {
        return;
    }

    assignments.push(ModuleAssignment {
        file_path: current_file.to_path_buf(),
        rel_path: rel.clone(),
        mod_path: current_mod.to_string(),
    });

    let Some(syn_file) = cache.parsed(&rel) else {
        return;
    };

    let parent_dir = current_file.parent().unwrap_or(source_root);
    let stem = current_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    for item in &syn_file.items {
        let syn::Item::Mod(item_mod) = item else {
            continue;
        };
        if item_mod.content.is_some() {
            continue;
        }
        let mod_name = item_mod.ident.to_string();
        let sub_mod = format!("{current_mod}::{mod_name}");
        if let Some(target_file) = resolve_mod_file(item_mod, parent_dir, stem, &mod_name) {
            walk_module_file_cached(
                &target_file,
                &sub_mod,
                source_root,
                cache,
                visited,
                assignments,
            );
        }
    }
}

pub(super) fn follow_modules_from_root_cached(
    root_file: &Path,
    source_root: &Path,
    cache: &crate::source::WorkspaceSourceCache,
) -> Vec<ModuleAssignment> {
    let mut assignments = Vec::new();
    let mut visited = HashSet::new();
    walk_module_file_cached(
        root_file,
        "crate",
        source_root,
        cache,
        &mut visited,
        &mut assignments,
    );
    assignments
}

fn extract_path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    for attr in attrs {
        if !attr.path().is_ident("path") {
            continue;
        }
        if let syn::Meta::NameValue(nv) = &attr.meta {
            if let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
            {
                return Some(s.value());
            }
        }
    }
    None
}

pub fn resolve_crate_and_module(rel_path: &str) -> (String, String) {
    let p = crate::path_identity::normalize(rel_path);
    let p = p.strip_prefix("./").unwrap_or(&p);

    if let Some((crate_dir, after_src)) = p.split_once("/src/") {
        let pkg_dir = crate_dir
            .strip_prefix("crates/")
            .unwrap_or(crate_dir)
            .to_string();
        let (target_kind, target_name, mod_path) =
            parse_target_and_mod_after_src(after_src, &pkg_dir);
        (
            format!("({pkg_dir}, {target_kind}, {target_name})"),
            mod_path,
        )
    } else if let Some(after_src) = p.strip_prefix("src/") {
        let (target_kind, target_name, mod_path) =
            parse_target_and_mod_after_src(after_src, "crate");
        (format!("(., {target_kind}, {target_name})"), mod_path)
    } else if let Some(after_examples) = p.strip_prefix("examples/") {
        let (name, mod_path) = parse_target_and_mod_outside_src(after_examples);
        (format!("(., example, {name})"), mod_path)
    } else if let Some(after_tests) = p.strip_prefix("tests/") {
        let (name, mod_path) = parse_target_and_mod_outside_src(after_tests);
        (format!("(., test, {name})"), mod_path)
    } else if let Some(after_benches) = p.strip_prefix("benches/") {
        let (name, mod_path) = parse_target_and_mod_outside_src(after_benches);
        (format!("(., bench, {name})"), mod_path)
    } else {
        let name = p.trim_end_matches(".rs").replace('/', "::");
        ("(., lib, crate)".to_string(), format!("crate::{name}"))
    }
}

fn parse_target_and_mod_after_src(after_src: &str, default_name: &str) -> (String, String, String) {
    let p = after_src.replace('\\', "/");
    if p == "lib.rs" || p == "lib" {
        (
            "lib".to_string(),
            default_name.to_string(),
            "crate".to_string(),
        )
    } else if p == "main.rs" || p == "main" {
        (
            "bin".to_string(),
            default_name.to_string(),
            "crate".to_string(),
        )
    } else if let Some(bin_rest) = p.strip_prefix("bin/") {
        let trimmed = bin_rest.strip_suffix(".rs").unwrap_or(bin_rest);
        if let Some((bin_name, rest)) = trimmed.split_once('/') {
            if rest == "main" {
                ("bin".to_string(), bin_name.to_string(), "crate".to_string())
            } else {
                (
                    "bin".to_string(),
                    bin_name.to_string(),
                    format!("crate::{}", rest.replace('/', "::")),
                )
            }
        } else {
            ("bin".to_string(), trimmed.to_string(), "crate".to_string())
        }
    } else {
        let mod_path = module_from_after_src(&p);
        ("lib".to_string(), default_name.to_string(), mod_path)
    }
}

fn parse_target_and_mod_outside_src(after: &str) -> (String, String) {
    let p = after.replace('\\', "/");
    let trimmed = p.strip_suffix(".rs").unwrap_or(&p);
    if let Some((target_name, rest)) = trimmed.split_once('/') {
        if rest == "main" {
            (target_name.to_string(), "crate".to_string())
        } else {
            (
                target_name.to_string(),
                format!("crate::{}", rest.replace('/', "::")),
            )
        }
    } else {
        (trimmed.to_string(), "crate".to_string())
    }
}

fn module_from_after_src(after_src: &str) -> String {
    let mut p = after_src.to_string();
    if p.ends_with(".rs") {
        p.truncate(p.len() - 3);
    }
    if p.ends_with("/mod") {
        p.truncate(p.len() - 4);
    }
    if p == "lib" || p == "main" || p.starts_with("bin/") || p.is_empty() {
        "crate".to_string()
    } else {
        format!("crate::{}", p.replace('/', "::"))
    }
}

pub(super) fn normalize_use_target(
    current_mod: &str,
    target: &str,
    known_modules: &HashSet<String>,
) -> String {
    if target == "self" {
        return current_mod.to_string();
    }
    if let Some(rest) = target.strip_prefix("self::") {
        return format!("{current_mod}::{rest}");
    }
    if target.starts_with("super") {
        let mut parts: Vec<&str> = current_mod.split("::").collect();
        let mut rest = target;
        while let Some(r) = rest.strip_prefix("super::") {
            if parts.len() > 1 {
                parts.pop();
            }
            rest = r;
        }
        if rest == "super" {
            if parts.len() > 1 {
                parts.pop();
            }
            return parts.join("::");
        }
        return format!("{}::{rest}", parts.join("::"));
    }
    if let Some(rest) = target.strip_prefix("crate::") {
        return format!("crate::{rest}");
    }
    if target == "crate" {
        return "crate".to_string();
    }

    let first = target.split("::").next().unwrap_or(target);
    let in_cur = format!("{current_mod}::{first}");
    if known_modules.contains(&in_cur) {
        format!("{current_mod}::{target}")
    } else {
        format!("crate::{target}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UseVisibility {
    Public,
    Private,
}

impl UseVisibility {
    pub(super) fn from_syn(vis: &syn::Visibility) -> Self {
        if matches!(vis, syn::Visibility::Public(_)) {
            Self::Public
        } else {
            Self::Private
        }
    }

    fn is_pub(self) -> bool {
        matches!(self, Self::Public)
    }
}

pub(super) fn collect_use_tree(
    tree: &syn::UseTree,
    prefix: &mut Vec<String>,
    vis: UseVisibility,
    aliases: &mut HashMap<String, ImportEntry>,
    globs: &mut Vec<String>,
) {
    let is_pub = vis.is_pub();
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_use_tree(&p.tree, prefix, vis, aliases, globs);
            prefix.pop();
        }
        syn::UseTree::Name(n) if n.ident == "self" && !prefix.is_empty() => {
            let ident = prefix.last().cloned().unwrap_or_default();
            aliases.insert(
                ident,
                ImportEntry {
                    target_path: prefix.join("::"),
                    is_alias: false,
                    is_pub,
                },
            );
        }
        syn::UseTree::Name(n) => {
            let ident = n.ident.to_string();
            prefix.push(ident.clone());
            let full = prefix.join("::");
            aliases.insert(
                ident,
                ImportEntry {
                    target_path: full,
                    is_alias: false,
                    is_pub,
                },
            );
            prefix.pop();
        }
        syn::UseTree::Rename(r) => {
            let original = r.ident.to_string();
            let rename = r.rename.to_string();
            let is_self = original == "self" && !prefix.is_empty();
            if !is_self {
                prefix.push(original);
            }
            let full = prefix.join("::");
            aliases.insert(
                rename,
                ImportEntry {
                    target_path: full,
                    is_alias: true,
                    is_pub,
                },
            );
            if !is_self {
                prefix.pop();
            }
        }
        syn::UseTree::Glob(_) => {
            globs.push(prefix.join("::"));
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree(item, prefix, vis, aliases, globs);
            }
        }
    }
}
