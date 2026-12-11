//! Module-graph reachability walk over already-cached `Arc<syn::File>` ASTs.
//!
//! Walks out-of-line `mod foo;` and `#[path = "..."] mod foo;` declarations
//! starting from Cargo target roots (or conventional crate root paths when
//! Cargo metadata is unavailable) without invoking `rustc` or re-parsing any
//! source file.
//!
//! Files referenced solely by `include_str!`/`include_bytes!` (not declared via
//! `mod`) are excluded from the returned reachable set, enabling `T1`
//! `file_loc_warn` to match compiler-owned source boundaries cleanly.

use super::WorkspaceSourceCache;
use crate::path_identity;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use syn::ext::IdentExt;
use syn::visit::Visit;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ModuleNode {
    relative_path: String,
    owns_directory: bool,
}

impl ModuleNode {
    fn directory(&self) -> PathBuf {
        Path::new(&self.relative_path)
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .to_path_buf()
    }

    fn module_directory(&self) -> PathBuf {
        let dir = self.directory();
        if self.owns_directory {
            dir
        } else {
            dir.join(
                Path::new(&self.relative_path)
                    .file_stem()
                    .unwrap_or_default(),
            )
        }
    }
}

/// Walk `mod` declarations from the given seed target-root paths using the
/// cache's already-parsed `Arc<syn::File>` trees.
pub(crate) fn collect_reachable_files(
    cache: &WorkspaceSourceCache,
    seed_roots: &[String],
) -> BTreeSet<String> {
    let mut reachable = BTreeSet::new();
    let mut visited: BTreeSet<ModuleNode> = BTreeSet::new();
    let mut pending: Vec<ModuleNode> = seed_roots
        .iter()
        .map(|path| ModuleNode {
            relative_path: path_identity::normalize(path),
            owns_directory: true,
        })
        .collect();

    while let Some(node) = pending.pop() {
        let Some(cached) = cache.get(&node.relative_path) else {
            continue;
        };
        if !visited.insert(node.clone()) {
            continue;
        }
        reachable.insert(cached.relative_path.clone());

        let Some(ast) = cached.parsed() else {
            continue;
        };
        for child in collect_child_modules(&node, &ast) {
            if cache.get(&child.relative_path).is_some() && !visited.contains(&child) {
                pending.push(child);
            }
        }
    }

    reachable
}

/// Fallback seed roots when a directory was loaded without Cargo metadata.
pub(crate) fn conventional_seed_roots(cache: &WorkspaceSourceCache) -> Vec<String> {
    cache
        .files()
        .iter()
        .filter(|file| is_conventional_crate_root(&file.relative_path))
        .map(|file| file.relative_path.clone())
        .collect()
}

fn is_conventional_crate_root(rel_path: &str) -> bool {
    let normalized = path_identity::normalize(rel_path);
    let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    match segments.as_slice() {
        ["lib.rs" | "main.rs" | "build.rs"] => true,
        [.., "src", "lib.rs" | "main.rs"] => true,
        [.., "src", "bin", file] if file.ends_with(".rs") => true,
        [.., "src", "bin", _, "main.rs"] => true,
        [.., "tests" | "examples" | "benches", file] if file.ends_with(".rs") => true,
        [.., "tests" | "examples" | "benches", _, "main.rs"] => true,
        _ => false,
    }
}

fn module_path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| {
        if !attr.path().is_ident("path") {
            return None;
        }
        if let syn::Meta::NameValue(nv) = &attr.meta {
            if let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(lit),
                ..
            }) = &nv.value
            {
                return Some(lit.value());
            }
        }
        None
    })
}

fn collect_child_modules(node: &ModuleNode, ast: &syn::File) -> Vec<ModuleNode> {
    struct ModDeclVisitor<'a> {
        node: &'a ModuleNode,
        inline_stack: Vec<String>,
        children: Vec<ModuleNode>,
    }

    impl<'ast> Visit<'ast> for ModDeclVisitor<'_> {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            let name = item.ident.unraw().to_string();
            let custom = module_path_attr(&item.attrs);

            if item.content.is_some() {
                self.inline_stack.push(custom.unwrap_or(name));
                syn::visit::visit_item_mod(self, item);
                self.inline_stack.pop();
                return;
            }

            let mut base = self.node.module_directory();
            for part in &self.inline_stack {
                base.push(part);
            }

            if let Some(custom) = custom {
                if self.inline_stack.is_empty() {
                    base = self.node.directory();
                }
                self.children.push(ModuleNode {
                    relative_path: path_identity::normalize(&base.join(custom).to_string_lossy()),
                    owns_directory: true,
                });
            } else {
                self.children.push(ModuleNode {
                    relative_path: path_identity::normalize(
                        &base.join(format!("{name}.rs")).to_string_lossy(),
                    ),
                    owns_directory: false,
                });
                self.children.push(ModuleNode {
                    relative_path: path_identity::normalize(
                        &base.join(&name).join("mod.rs").to_string_lossy(),
                    ),
                    owns_directory: true,
                });
            }
        }
    }

    let mut visitor = ModDeclVisitor {
        node,
        inline_stack: Vec::new(),
        children: Vec::new(),
    };
    visitor.visit_file(ast);
    visitor.children
}
