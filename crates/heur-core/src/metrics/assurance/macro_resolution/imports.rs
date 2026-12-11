//! `use`-tree extraction and module-path candidate resolution for `macro_rules!`.

use super::Externs;
use std::collections::HashMap;
use syn::ext::IdentExt;

/// One name a `use` item brings in: `use a::b::name as alias;`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseLeaf {
    pub prefix: Vec<String>,
    pub name: String,
    pub alias: String,
    pub leading_colon: bool,
}

/// A `use a::b::*;` glob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseGlob {
    pub prefix: Vec<String>,
    pub leading_colon: bool,
}

/// The leaves and globs of one `use` item.
pub fn use_tree_parts(u: &syn::ItemUse) -> (Vec<UseLeaf>, Vec<UseGlob>) {
    let mut leaves = Vec::new();
    let mut globs = Vec::new();
    let mut prefix = Vec::new();
    walk_use_tree(
        &u.tree,
        &mut prefix,
        u.leading_colon.is_some(),
        &mut leaves,
        &mut globs,
    );
    (leaves, globs)
}

fn walk_use_tree(
    tree: &syn::UseTree,
    prefix: &mut Vec<String>,
    leading_colon: bool,
    leaves: &mut Vec<UseLeaf>,
    globs: &mut Vec<UseGlob>,
) {
    let leaf = |prefix: &[String], name: String, alias: String| UseLeaf {
        prefix: prefix.to_vec(),
        name,
        alias,
        leading_colon,
    };
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.unraw().to_string());
            walk_use_tree(&p.tree, prefix, leading_colon, leaves, globs);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let name = n.ident.unraw().to_string();
            if name != "self" {
                leaves.push(leaf(prefix, name.clone(), name));
            }
        }
        syn::UseTree::Rename(r) => {
            let name = r.ident.unraw().to_string();
            if name != "self" {
                leaves.push(leaf(prefix, name, r.rename.unraw().to_string()));
            }
        }
        syn::UseTree::Glob(_) => globs.push(UseGlob {
            prefix: prefix.clone(),
            leading_colon,
        }),
        syn::UseTree::Group(g) => {
            for t in &g.items {
                walk_use_tree(t, prefix, leading_colon, leaves, globs);
            }
        }
    }
}

/// The names a module or block imports by `use`, for resolving bare invocations.
#[derive(Debug, Default, Clone)]
pub struct Imports {
    pub(super) named: HashMap<String, UseLeaf>,
    pub(super) globs: Vec<UseGlob>,
}

pub fn collect_imports<'a>(uses: impl IntoIterator<Item = &'a syn::ItemUse>) -> Imports {
    let mut imports = Imports::default();
    for u in uses {
        let (leaves, globs) = use_tree_parts(u);
        for l in leaves {
            imports.named.insert(l.alias.clone(), l);
        }
        imports.globs.extend(globs);
    }
    imports
}

pub fn module_uses(items: &[syn::Item]) -> impl Iterator<Item = &syn::ItemUse> {
    items.iter().filter_map(|i| match i {
        syn::Item::Use(u) => Some(u),
        _ => None,
    })
}

pub fn block_uses(stmts: &[syn::Stmt]) -> impl Iterator<Item = &syn::ItemUse> {
    stmts.iter().filter_map(|s| match s {
        syn::Stmt::Item(syn::Item::Use(u)) => Some(u),
        _ => None,
    })
}

/// Applies `segs` (`self`, `super`, module names) to the module path `base`.
fn walk_modules(mut base: Vec<String>, segs: &[String]) -> Option<Vec<String>> {
    for s in segs {
        match s.as_str() {
            "self" => {}
            "super" => {
                base.pop()?;
            }
            "crate" | "$crate" => return None,
            other => base.push(other.to_string()),
        }
    }
    Some(base)
}

/// The `(crate, module path)` pairs a module path `prefix`, written in module `module_path`
/// of crate `krate`, can name, in priority order. `dollar_crate` is what `$crate` means.
pub fn module_candidates(
    prefix: &[String],
    leading_colon: bool,
    module_path: &[String],
    krate: usize,
    dollar_crate: Option<usize>,
    externs: &Externs,
) -> Vec<(usize, Vec<String>)> {
    let extern_lib = |first: &str| externs.get(first).copied().filter(|&lib| lib != krate);
    let mut out = Vec::new();
    let mut push = |c: usize, m: Option<Vec<String>>| {
        if let Some(m) = m {
            out.push((c, m));
        }
    };
    let Some(first) = prefix.first().map(String::as_str) else {
        if !leading_colon {
            push(krate, Some(module_path.to_vec()));
        }
        return out;
    };
    if leading_colon {
        if let Some(lib) = extern_lib(first) {
            push(lib, walk_modules(Vec::new(), &prefix[1..]));
        }
        return out;
    }
    match first {
        "$crate" => push(
            dollar_crate.unwrap_or(krate),
            walk_modules(Vec::new(), &prefix[1..]),
        ),
        "crate" => push(krate, walk_modules(Vec::new(), &prefix[1..])),
        "self" | "super" => push(krate, walk_modules(module_path.to_vec(), prefix)),
        _ => {
            push(krate, walk_modules(module_path.to_vec(), prefix));
            if let Some(lib) = extern_lib(first) {
                push(lib, walk_modules(Vec::new(), &prefix[1..]));
            }
        }
    }
    out
}
