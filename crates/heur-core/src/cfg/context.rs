use super::mask::range_is_masked;
use super::ProductionFilter;
use crate::source::WorkspaceSourceCache;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

/// Preserve the historical unannotated test-module fallback. Such modules can
/// contain ordinary helpers with no cfg/test attribute at all.
pub fn is_test_module_name(name: &str) -> bool {
    name == "test" || name == "tests" || name.ends_with("_tests")
}

/// Files reached exclusively through test-only or dev-only-feature module
/// declarations. A file shared with a production declaration remains
/// production-capable. Identity is lexical, just like compiler/report paths;
/// no canonicalization is used.
#[derive(Default)]
pub struct TestContextIndex {
    contexts: BTreeMap<String, u8>,
}

fn source_path(path: &Path) -> String {
    crate::path_identity::normalize(&path.to_string_lossy())
}

#[derive(Clone)]
struct ModuleFile {
    path: String,
    owns_directory: bool,
}

impl ModuleFile {
    fn directory(&self) -> std::path::PathBuf {
        Path::new(&self.path)
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .to_path_buf()
    }

    fn module_directory(&self) -> std::path::PathBuf {
        let dir = self.directory();
        if self.owns_directory {
            dir
        } else {
            dir.join(Path::new(&self.path).file_stem().unwrap_or_default())
        }
    }
}

fn module_path(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|a| {
        if !a.path().is_ident("path") {
            return None;
        }
        if let syn::Meta::NameValue(nv) = &a.meta {
            if let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
            {
                return Some(s.value());
            }
        }
        None
    })
}

/// Collect declarations even inside attributed inline modules, blocks, and
/// functions. Exact ancestor ranges reuse the shared [`ProductionFilter`].
fn module_children(
    file: &ModuleFile,
    ast: &syn::File,
    filter: &ProductionFilter,
) -> Vec<(ModuleFile, bool)> {
    use syn::visit::Visit;
    struct Declarations<'a> {
        file: &'a ModuleFile,
        inline: Vec<String>,
        ranges: Vec<(usize, usize)>,
        children: Vec<(ModuleFile, bool)>,
    }
    impl<'ast> Visit<'ast> for Declarations<'_> {
        fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
            use syn::{ext::IdentExt, spanned::Spanned};
            let name = item.ident.unraw().to_string();
            let custom = module_path(&item.attrs);
            if item.content.is_some() {
                self.inline.push(custom.unwrap_or(name));
                syn::visit::visit_item_mod(self, item);
                self.inline.pop();
                return;
            }
            let mut base = self.file.module_directory();
            for part in &self.inline {
                base.push(part);
            }
            let range = item.span().byte_range();
            let gated = range_is_masked(&self.ranges, range.start, range.end);
            if let Some(custom) = custom {
                if self.inline.is_empty() {
                    base = self.file.directory();
                }
                self.children.push((
                    ModuleFile {
                        path: source_path(&base.join(custom)),
                        owns_directory: true,
                    },
                    gated,
                ));
            } else {
                self.children.push((
                    ModuleFile {
                        path: source_path(&base.join(format!("{name}.rs"))),
                        owns_directory: false,
                    },
                    gated,
                ));
                self.children.push((
                    ModuleFile {
                        path: source_path(&base.join(name).join("mod.rs")),
                        owns_directory: true,
                    },
                    gated,
                ));
            }
        }
    }
    let mut visitor = Declarations {
        file,
        inline: Vec::new(),
        ranges: filter.masked_ranges_for_file(ast),
        children: Vec::new(),
    };
    visitor.visit_file(ast);
    visitor.children
}

fn collect_dir_rs_seeds(dir: &Path, seeds: &mut BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().is_some_and(|e| e == "rs") {
            seeds.insert(source_path(&p));
        }
    }
}

impl TestContextIndex {
    pub fn is_test(&self, path: &str) -> bool {
        self.contexts.get(&crate::path_identity::normalize(path)) == Some(&2)
    }

    /// Pure source-set variant using default filter (no dev-only features).
    pub fn from_sources<'a>(sources: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        Self::from_sources_with_filter(sources, &ProductionFilter::default())
    }

    /// Build a [`TestContextIndex`] directly from an already-parsed
    /// [`WorkspaceSourceCache`] with zero extra disk reads or `syn::parse_file` calls.
    pub fn from_cache(cache: &WorkspaceSourceCache, filter: &ProductionFilter) -> Self {
        let parsed: BTreeMap<String, Arc<syn::File>> = cache
            .files()
            .iter()
            .filter_map(|f| Some((f.relative_path.clone(), f.parsed()?)))
            .collect();
        Self::from_parsed_arc(&parsed, None, filter)
    }

    /// Pure source-set variant honoring `filter` (`dev_only_features`).
    pub fn from_sources_with_filter<'a>(
        sources: impl IntoIterator<Item = (&'a str, &'a str)>,
        filter: &ProductionFilter,
    ) -> Self {
        let parsed: BTreeMap<String, Arc<syn::File>> = sources
            .into_iter()
            .filter_map(|(p, s)| {
                crate::source::parse_source_snippet(s)
                    .ok()
                    .map(|ast| (crate::path_identity::normalize(p), Arc::new(ast)))
            })
            .collect();
        Self::from_parsed_arc(&parsed, None, filter)
    }

    fn from_parsed_arc(
        parsed: &BTreeMap<String, Arc<syn::File>>,
        root: Option<&str>,
        filter: &ProductionFilter,
    ) -> Self {
        let mut incoming = BTreeSet::new();
        for (path, ast) in parsed {
            for owns_directory in [false, true] {
                for (child, _) in module_children(
                    &ModuleFile {
                        path: path.clone(),
                        owns_directory,
                    },
                    ast,
                    filter,
                ) {
                    if parsed.contains_key(&child.path) {
                        incoming.insert(child.path);
                    }
                }
            }
        }
        let mut index = Self::default();
        let mut visited = BTreeSet::new();
        let roots: Vec<_> = match root {
            Some(path) => vec![path.to_string()],
            None => parsed
                .keys()
                .filter(|p| !incoming.contains(*p))
                .cloned()
                .collect(),
        };
        let mut pending: Vec<_> = roots
            .into_iter()
            .map(|path| {
                (
                    ModuleFile {
                        path,
                        owns_directory: true,
                    },
                    false,
                )
            })
            .collect();
        while let Some((file, inherited_test)) = pending.pop() {
            let Some(ast) = parsed.get(&file.path) else {
                continue;
            };
            let test = inherited_test || filter.is_dev_only_attrs(&ast.attrs);
            if !visited.insert((file.path.clone(), file.owns_directory, test)) {
                continue;
            }
            *index.contexts.entry(file.path.clone()).or_default() |= if test { 2 } else { 1 };
            for (child, gated) in module_children(&file, ast, filter) {
                pending.push((child, test || gated));
            }
        }
        index
    }

    /// Load a compiler crate root and its declarations using default filter.
    #[cfg(test)]
    pub fn from_root(root: &Path) -> Self {
        Self::from_root_with_filter(root, &ProductionFilter::default())
    }

    /// Load a compiler crate root and its declarations honoring `filter`.
    pub fn from_root_with_filter(root: &Path, filter: &ProductionFilter) -> Self {
        let absolute = if root.is_absolute() {
            root.to_path_buf()
        } else {
            std::env::current_dir().unwrap_or_default().join(root)
        };
        let root = source_path(&absolute);
        let parsed = Self::load_files(
            vec![ModuleFile {
                path: root.clone(),
                owns_directory: true,
            }],
            filter,
        );
        Self::from_parsed_arc(&parsed, Some(&root), filter)
    }

    fn load_files(
        mut pending: Vec<ModuleFile>,
        filter: &ProductionFilter,
    ) -> BTreeMap<String, Arc<syn::File>> {
        let mut parsed = BTreeMap::new();
        let mut visited = BTreeSet::new();
        while let Some(file) = pending.pop() {
            if !visited.insert((file.path.clone(), file.owns_directory)) {
                continue;
            }
            let ast = match std::fs::read_to_string(&file.path)
                .ok()
                .and_then(|s| crate::source::parse_source_snippet(&s).ok())
            {
                Some(ast) => Arc::new(ast),
                None => continue,
            };
            pending.extend(
                module_children(&file, &ast, filter)
                    .into_iter()
                    .map(|(child, _)| child),
            );
            parsed.insert(file.path, ast);
        }
        parsed
    }

    /// Source families may receive only observed/finding files. Read potential
    /// declaring files in ancestor directories too, then follow declarations.
    #[cfg(test)]
    pub fn for_paths(paths: &[String], source_root: &Path) -> Self {
        Self::for_paths_with_filter(paths, source_root, &ProductionFilter::default())
    }

    /// Like [`Self::for_paths`], propagating both test gates and configured
    /// `dev_only_features` from `filter`.
    pub fn for_paths_with_filter(
        paths: &[String],
        source_root: &Path,
        filter: &ProductionFilter,
    ) -> Self {
        let mut seeds = BTreeSet::new();
        let mut directories = BTreeSet::new();
        let absolute = if source_root.is_absolute() {
            source_root.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_default()
                .join(source_root)
        };
        let root = crate::path_identity::lexical_normalize(&absolute);
        for path in paths {
            let path = crate::path_identity::lexical_normalize(
                &root.join(crate::path_identity::normalize(path)),
            );
            seeds.insert(source_path(&path));
            let mut ancestor = path.parent();
            while let Some(dir) = ancestor {
                if !dir.starts_with(&root) || !directories.insert(dir.to_path_buf()) {
                    break;
                }
                collect_dir_rs_seeds(dir, &mut seeds);
                ancestor = dir.parent();
            }
        }
        let parsed = Self::load_files(
            seeds
                .into_iter()
                .flat_map(|path| {
                    [false, true].map(|owns_directory| ModuleFile {
                        path: path.clone(),
                        owns_directory,
                    })
                })
                .collect(),
            filter,
        );
        let mut index = Self::from_parsed_arc(&parsed, None, filter);
        for path in paths {
            if index.is_test(&source_path(
                &root.join(crate::path_identity::normalize(path)),
            )) {
                index
                    .contexts
                    .insert(crate::path_identity::normalize(path), 2);
            }
        }
        index
    }
}
