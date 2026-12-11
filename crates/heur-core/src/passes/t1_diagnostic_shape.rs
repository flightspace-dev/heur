//! `T1` pure-syntactic Diagnostic Shape lints (`file_loc_warn`, `fn_loc_warn`,
//! `deep_nesting`) operating on [`WorkspaceSourceCache`].
//!
//! Relocated out of nightly `heur-hir` (`lints/{file_loc_warn,fn_loc_warn,deep_nesting}.rs`)
//! (`[[HE1109]]` Item 15):
//! - Zero `rustc_private` dependency; runs on stable Rust over cached
//!   `Arc<str>` and `Arc<syn::File>` entries with zero extra disk reads/parses.
//! - `file_loc_warn` excludes `include_str!`-only files via Cargo target roots
//!   + `mod` reachability (`WorkspaceSourceCache::target_ownership_map`) and
//!   honors `T1Scope` (`analyzed_files` when `T2` ran) and [`ProductionFilter`].
//! - `fn_loc_warn` honors [`ProductionFilter`] and deduplicates `async fn` /
//!   inner closures / `async { ... }` blocks; `#[allow(fn_loc_warn)]` does NOT
//!   silently erase findings (matching base HIR `collector/mod.rs` buffering).
//! - `deep_nesting` preserves `[[HE1043]]`/`[[HE1044]]` source-nesting rules
//!   (excluding `.await`/`for`/`while` desugaring) without unrecorded
//!   `#[allow(deep_nesting)]` suppression bypasses.

use super::syn_control_flow::{analyze_block, analyze_expr};
use super::{slice_span, T1Scope};
use crate::cfg::{
    compute_line_starts, is_cfg_active_for_features, range_is_masked, ProductionFilter,
    TestContextIndex,
};
use crate::config::DiagnosticShapeThresholds;
use crate::lint_contracts::{deep_nesting, file_loc_warn, fn_loc_warn};
use crate::source::WorkspaceSourceCache;
use crate::wire::finding::{EnclosingOwner, Excess, ImplKind, VisibilityKind};
use crate::wire::DiagnosticShapeItem;
use std::collections::BTreeSet;
use syn::ext::IdentExt;
use syn::spanned::Spanned;
use syn::visit::Visit;

/// Run `file_loc_warn`, `fn_loc_warn`, and `deep_nesting` across `cache`,
/// returning ungated [`DiagnosticShapeItem`] records routed strictly to
/// `ObservationLedger.diagnostic_shape` (`[[HE1109]]` Items 15 & 19).
pub fn collect_diagnostic_shape_items(
    cache: &WorkspaceSourceCache,
    filter: &ProductionFilter,
    thresholds: &DiagnosticShapeThresholds,
    scope: &T1Scope,
) -> Vec<DiagnosticShapeItem> {
    let test_context = TestContextIndex::from_cache(cache, filter);
    collect_diagnostic_shape_items_with_test_context(
        cache,
        filter,
        &test_context,
        thresholds,
        scope,
    )
}

/// Like [`collect_diagnostic_shape_items`], reusing a precomputed
/// [`TestContextIndex`].
pub fn collect_diagnostic_shape_items_with_test_context(
    cache: &WorkspaceSourceCache,
    filter: &ProductionFilter,
    test_context: &TestContextIndex,
    thresholds: &DiagnosticShapeThresholds,
    scope: &T1Scope,
) -> Vec<DiagnosticShapeItem> {
    let cargo_ownership = cache.target_ownership_map();
    let file_loc_threshold = thresholds.file_loc;
    let fn_loc_threshold = thresholds.fn_loc;
    let nesting_threshold = thresholds.nesting;

    let mut items = Vec::new();

    for cached in cache.files() {
        let rel_path = &cached.relative_path;
        if !scope.includes(rel_path) {
            continue;
        }
        let Some(ownership) = scope.resolve_ownership(rel_path, cache, &cargo_ownership) else {
            continue;
        };
        let Some(ast) = cached.parsed() else {
            continue;
        };

        let source = cached.source_str();
        let is_test_scoped_file = !ownership.is_production_target || test_context.is_test(rel_path);

        // 1. file_loc_warn (emitted regardless of `#![allow(file_loc_warn)]`,
        // routed exclusively to ungated DiagnosticShapeSummary).
        let sloc = if is_test_scoped_file {
            cached.sloc
        } else {
            filter.production_sloc_with_ast(source, &ast)
        };
        if sloc > file_loc_threshold {
            let item_scope = if is_test_scoped_file {
                crate::wire::FindingScope::Test
            } else {
                crate::wire::FindingScope::Prod
            };
            items.push(DiagnosticShapeItem {
                detector_id: "t1::file_loc_warn".to_string(),
                lint: file_loc_warn::LINT_NAME.to_string(),
                path: rel_path.clone(),
                line: 1,
                col: 0,
                message: format!("source file has {sloc} SLOC (threshold {file_loc_threshold})"),
                excess: Some(Excess::FileSloc {
                    actual: sloc as u32,
                    threshold: file_loc_threshold as u32,
                }),
                crate_name: Some(ownership.crate_name.clone()),
                owner: Some(rel_path.clone()),
                scope: Some(item_scope),
                target_kind: Some(ownership.target_kind.clone()),
            });
        }

        // 2. fn_loc_warn & deep_nesting run strictly on production-scoped files.
        if is_test_scoped_file {
            continue;
        }

        let active_features = cached
            .package_name
            .as_deref()
            .and_then(|pkg| cache.active_features_for_package(pkg));
        let line_starts = compute_line_starts(source);
        let masked = filter.masked_ranges_for_file(&ast);

        let file_mod_prefix = if ownership.is_crate_root {
            Vec::new()
        } else {
            derive_file_module_prefix(rel_path)
        };

        let mut visitor = ShapeLintVisitor {
            rel_path,
            crate_name: &ownership.crate_name,
            is_crate_root: ownership.is_crate_root,
            source,
            line_starts: &line_starts,
            filter,
            active_features,
            masked: &masked,
            fn_loc_threshold,
            nesting_threshold,
            mod_stack: file_mod_prefix,
            impl_stack: Vec::new(),
            current_owner: None,
            items: &mut items,
        };
        visitor.visit_file(&ast);
    }

    items
}

fn derive_file_module_prefix(rel_path: &str) -> Vec<String> {
    let normalized = crate::path_identity::normalize(rel_path);
    let after_src = normalized
        .rsplit_once("/src/")
        .map(|(_, rest)| rest)
        .or_else(|| normalized.strip_prefix("src/"))
        .unwrap_or(&normalized);
    let trimmed = after_src
        .strip_suffix("/mod.rs")
        .or_else(|| after_src.strip_suffix(".rs"))
        .unwrap_or(after_src);
    if trimmed.is_empty() || trimmed == "lib" || trimmed == "main" {
        return Vec::new();
    }
    trimmed
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[derive(Clone)]
struct ImplContext {
    type_name: String,
    trait_name: Option<String>,
}

struct ShapeLintVisitor<'a> {
    rel_path: &'a str,
    crate_name: &'a str,
    is_crate_root: bool,
    source: &'a str,
    line_starts: &'a [usize],
    filter: &'a ProductionFilter,
    active_features: Option<&'a BTreeSet<String>>,
    masked: &'a [(usize, usize)],
    fn_loc_threshold: usize,
    nesting_threshold: usize,
    mod_stack: Vec<String>,
    impl_stack: Vec<ImplContext>,
    current_owner: Option<EnclosingOwner>,
    items: &'a mut Vec<DiagnosticShapeItem>,
}

impl<'a> ShapeLintVisitor<'a> {
    fn is_span_masked(&self, span: proc_macro2::Span) -> bool {
        let r = span.byte_range();
        range_is_masked(self.masked, r.start, r.end)
    }

    fn is_excluded_attrs(&self, attrs: &[syn::Attribute]) -> bool {
        self.filter.is_dev_only_attrs(attrs)
            || !is_cfg_active_for_features(attrs, self.active_features)
    }

    fn item_visibility(&self, vis: &syn::Visibility) -> VisibilityKind {
        match vis {
            syn::Visibility::Public(_) => VisibilityKind::Public,
            syn::Visibility::Restricted(res) => {
                if res.path.is_ident("crate") {
                    VisibilityKind::PubCrate
                } else {
                    VisibilityKind::Private
                }
            }
            syn::Visibility::Inherited => {
                // Mirror rustc `tcx.visibility(def_id)`: an unannotated item at
                // the crate root is restricted to the crate root (`PubCrate`),
                // whereas one inside a submodule is `Private`.
                if self.is_crate_root && self.mod_stack.is_empty() {
                    VisibilityKind::PubCrate
                } else {
                    VisibilityKind::Private
                }
            }
        }
    }

    fn qualify_name(&self, name: &str) -> String {
        if self.mod_stack.is_empty() {
            name.to_string()
        } else {
            format!("{}::{name}", self.mod_stack.join("::"))
        }
    }

    fn check_named_fn(&mut self, sig: &syn::Signature, block: &syn::Block, owner: EnclosingOwner) {
        let fn_span = sig.span();
        let line = fn_span.start().line as u32;
        let col = fn_span.start().column as u32;
        let owner_path = owner.path_str().to_string();

        // 1. fn_loc_warn
        if let Some(body_src) = slice_span(self.source, self.line_starts, block.span()) {
            let sloc = crate::sloc::count_sloc(body_src);
            if sloc > self.fn_loc_threshold {
                self.items.push(DiagnosticShapeItem {
                    detector_id: "t1::fn_loc_warn".to_string(),
                    lint: fn_loc_warn::LINT_NAME.to_string(),
                    path: self.rel_path.to_string(),
                    line,
                    col,
                    message: format!(
                        "function body has {sloc} SLOC (threshold {})",
                        self.fn_loc_threshold
                    ),
                    excess: Some(Excess::FnSloc {
                        actual: sloc as u32,
                        threshold: self.fn_loc_threshold as u32,
                    }),
                    crate_name: Some(self.crate_name.to_string()),
                    owner: Some(owner_path.clone()),
                    scope: Some(crate::wire::FindingScope::Prod),
                    target_kind: None,
                });
            }
        }

        // 2. deep_nesting
        let depth = analyze_block(block).nesting_depth;
        if depth > self.nesting_threshold {
            self.items.push(DiagnosticShapeItem {
                detector_id: "t1::deep_nesting".to_string(),
                lint: deep_nesting::LINT_NAME.to_string(),
                path: self.rel_path.to_string(),
                line,
                col,
                message: format!(
                    "function body nests {depth} levels deep (threshold {})",
                    self.nesting_threshold
                ),
                excess: Some(Excess::NestingDepth {
                    depth: depth as u32,
                    threshold: self.nesting_threshold as u32,
                }),
                crate_name: Some(self.crate_name.to_string()),
                owner: Some(owner_path),
                scope: Some(crate::wire::FindingScope::Prod),
                target_kind: None,
            });
        }

        let prev_owner = self.current_owner.replace(owner);
        self.visit_block(block);
        self.current_owner = prev_owner;
    }
}

impl<'ast> Visit<'ast> for ShapeLintVisitor<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        if self.is_excluded_attrs(&file.attrs) {
            return;
        }
        for item in &file.items {
            self.visit_item(item);
        }
    }

    fn visit_item(&mut self, item: &'ast syn::Item) {
        if self.is_span_masked(item.span()) {
            return;
        }
        match item {
            syn::Item::Mod(m) => {
                if self.filter.is_dev_only_mod(m)
                    || !is_cfg_active_for_features(&m.attrs, self.active_features)
                {
                    return;
                }
                if let Some((_, items)) = &m.content {
                    self.mod_stack.push(m.ident.unraw().to_string());
                    for sub in items {
                        self.visit_item(sub);
                    }
                    self.mod_stack.pop();
                }
            }
            syn::Item::Fn(f) => {
                if self.is_excluded_attrs(&f.attrs) {
                    return;
                }
                let path = self.qualify_name(&f.sig.ident.unraw().to_string());
                let visibility = self.item_visibility(&f.vis);
                let owner = EnclosingOwner::Fn { path, visibility };
                self.check_named_fn(&f.sig, &f.block, owner);
            }
            syn::Item::Impl(imp) => {
                if self.is_excluded_attrs(&imp.attrs) {
                    return;
                }
                let type_name = short_type_name(&imp.self_ty);
                let trait_name = imp.trait_.as_ref().map(|(_, path, _)| path_to_string(path));
                self.impl_stack.push(ImplContext {
                    type_name,
                    trait_name,
                });
                for sub in &imp.items {
                    self.visit_impl_item(sub);
                }
                self.impl_stack.pop();
            }
            syn::Item::Trait(tr) => {
                if self.is_excluded_attrs(&tr.attrs) {
                    return;
                }
                let trait_name = tr.ident.unraw().to_string();
                self.impl_stack.push(ImplContext {
                    type_name: trait_name.clone(),
                    trait_name: Some(trait_name),
                });
                for sub in &tr.items {
                    self.visit_trait_item(sub);
                }
                self.impl_stack.pop();
            }
            other => syn::visit::visit_item(self, other),
        }
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        if self.is_span_masked(item.span()) {
            return;
        }
        if let syn::ImplItem::Fn(f) = item {
            if self.is_excluded_attrs(&f.attrs) {
                return;
            }
            let method_name = f.sig.ident.unraw().to_string();
            let (path, impl_kind, visibility) = match self.impl_stack.last() {
                Some(ImplContext {
                    type_name,
                    trait_name: Some(tr),
                }) => (
                    format!(
                        "<{} as {}>::{method_name}",
                        self.qualify_name(type_name),
                        tr
                    ),
                    ImplKind::Trait(tr.clone()),
                    VisibilityKind::Public,
                ),
                Some(ImplContext {
                    type_name,
                    trait_name: None,
                }) => (
                    format!("{}::{method_name}", self.qualify_name(type_name)),
                    ImplKind::Inherent,
                    self.item_visibility(&f.vis),
                ),
                None => (
                    self.qualify_name(&method_name),
                    ImplKind::Inherent,
                    self.item_visibility(&f.vis),
                ),
            };
            let owner = EnclosingOwner::Method {
                path,
                visibility,
                impl_kind,
            };
            self.check_named_fn(&f.sig, &f.block, owner);
        }
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        if self.is_span_masked(item.span()) {
            return;
        }
        if let syn::TraitItem::Fn(f) = item {
            if self.is_excluded_attrs(&f.attrs) {
                return;
            }
            if let Some(block) = &f.default {
                let method_name = f.sig.ident.unraw().to_string();
                let trait_name = self
                    .impl_stack
                    .last()
                    .and_then(|c| c.trait_name.clone())
                    .unwrap_or_default();
                let path = if trait_name.is_empty() {
                    self.qualify_name(&method_name)
                } else {
                    format!("{}::{method_name}", self.qualify_name(&trait_name))
                };
                let owner = EnclosingOwner::Method {
                    path,
                    visibility: VisibilityKind::Public,
                    impl_kind: ImplKind::Trait(trait_name),
                };
                self.check_named_fn(&f.sig, block, owner);
            }
        }
    }

    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        match stmt {
            syn::Stmt::Local(l) => {
                if self.is_excluded_attrs(&l.attrs) {
                    return;
                }
                syn::visit::visit_local(self, l);
            }
            syn::Stmt::Item(item) => self.visit_item(item),
            syn::Stmt::Expr(expr, _) => {
                if self.is_span_masked(expr.span()) {
                    return;
                }
                self.visit_expr(expr);
            }
            syn::Stmt::Macro(_) => {}
        }
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        if self.is_span_masked(expr.span()) {
            return;
        }
        match expr {
            syn::Expr::Closure(cl) => {
                if self.is_excluded_attrs(&cl.attrs) {
                    return;
                }
                let depth = analyze_expr(&cl.body).nesting_depth;
                if depth > self.nesting_threshold {
                    let span = cl.span();
                    let owner = self
                        .current_owner
                        .as_ref()
                        .map(|o| format!("{}::{{closure}}", o.path_str()));
                    self.items.push(DiagnosticShapeItem {
                        detector_id: "t1::deep_nesting".to_string(),
                        lint: deep_nesting::LINT_NAME.to_string(),
                        path: self.rel_path.to_string(),
                        line: span.start().line as u32,
                        col: span.start().column as u32,
                        message: format!(
                            "function body nests {depth} levels deep (threshold {})",
                            self.nesting_threshold
                        ),
                        excess: Some(Excess::NestingDepth {
                            depth: depth as u32,
                            threshold: self.nesting_threshold as u32,
                        }),
                        crate_name: Some(self.crate_name.to_string()),
                        owner,
                        scope: Some(crate::wire::FindingScope::Prod),
                        target_kind: None,
                    });
                }
                self.visit_expr(&cl.body);
            }
            syn::Expr::Macro(_) => {}
            other => syn::visit::visit_expr(self, other),
        }
    }
}

fn short_type_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(tp) => tp
            .path
            .segments
            .iter()
            .map(|seg| seg.ident.unraw().to_string())
            .collect::<Vec<_>>()
            .join("::"),
        syn::Type::Reference(tr) => short_type_name(&tr.elem),
        other => quote::ToTokens::to_token_stream(other).to_string(),
    }
}

fn path_to_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|seg| seg.ident.unraw().to_string())
        .collect::<Vec<_>>()
        .join("::")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_shape_emits_deep_nesting_fn_loc_and_file_loc_without_reparsing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"pub fn deep(flag: bool) -> i32 {
    if flag {
        if flag {
            if flag {
                if flag {
                    if flag {
                        return 1;
                    }
                }
            }
        }
    }
    0
}

#[allow(deep_nesting)]
pub fn allowed_deep(flag: bool) -> i32 {
    if flag {
        if flag {
            if flag {
                if flag {
                    if flag {
                        return 1;
                    }
                }
            }
        }
    }
    0
}

pub fn else_if_flat(x: u32) -> u32 {
    if x == 0 { 0 } else if x == 1 { 1 } else if x == 2 { 2 } else if x == 3 { 3 } else if x == 4 { 4 } else { 5 }
}
"#,
        )
        .unwrap();

        let cache = WorkspaceSourceCache::load_directory(dir.path());
        let before = cache.stats();
        let thresholds = DiagnosticShapeThresholds {
            file_loc: 10,
            fn_loc: 5,
            nesting: 4,
        };

        let items = collect_diagnostic_shape_items(
            &cache,
            &ProductionFilter::default(),
            &thresholds,
            &T1Scope::workspace_only(),
        );
        assert_eq!(
            cache.stats(),
            before,
            "T1 diagnostic shape must not re-parse"
        );

        let deep: Vec<_> = items.iter().filter(|f| f.lint == "deep_nesting").collect();
        assert_eq!(
            deep.len(),
            2,
            "both `deep` and `#[allow(deep_nesting)] allowed_deep` must emit items, got: {deep:?}"
        );
        let owners: Vec<_> = deep.iter().filter_map(|f| f.owner.as_deref()).collect();
        assert_eq!(owners, vec!["deep", "allowed_deep"]);
        assert!(matches!(
            deep[0].excess,
            Some(Excess::NestingDepth {
                depth: 5,
                threshold: 4
            })
        ));

        let file_loc: Vec<_> = items.iter().filter(|f| f.lint == "file_loc_warn").collect();
        assert_eq!(file_loc.len(), 1);
    }

    #[test]
    fn allow_attributes_do_not_suppress_t1_diagnostic_shape_findings() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"#![allow(file_loc_warn)]

#[allow(deep_nesting, fn_loc_warn)]
pub fn suppressed_attempt(flag: bool) -> i32 {
    if flag {
        if flag {
            if flag {
                if flag {
                    if flag {
                        return 1;
                    }
                }
            }
        }
    }
    0
}
"#,
        )
        .unwrap();

        let cache = WorkspaceSourceCache::load_directory(dir.path());
        let thresholds = DiagnosticShapeThresholds {
            file_loc: 5,
            fn_loc: 5,
            nesting: 4,
        };

        let items = collect_diagnostic_shape_items(
            &cache,
            &ProductionFilter::default(),
            &thresholds,
            &T1Scope::workspace_only(),
        );
        assert!(
            items.iter().any(|f| f.lint == "file_loc_warn"),
            "#![allow(file_loc_warn)] must not suppress file_loc_warn: {items:?}"
        );
        assert!(
            items.iter().any(|f| f.lint == "fn_loc_warn"),
            "#[allow(fn_loc_warn)] must not suppress fn_loc_warn: {items:?}"
        );
        assert!(
            items.iter().any(|f| f.lint == "deep_nesting"),
            "#[allow(deep_nesting)] must not suppress deep_nesting: {items:?}"
        );
    }

    #[test]
    fn items_are_tagged_per_crate_for_same_owner_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("crate_a/src")).unwrap();
        std::fs::create_dir_all(root.join("crate_b/src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crate_a\", \"crate_b\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        for name in ["crate_a", "crate_b"] {
            std::fs::write(
                root.join(name).join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
            )
            .unwrap();
            std::fs::write(
                root.join(name).join("src/main.rs"),
                r#"fn main() {
    let flag = true;
    if flag {
        if flag {
            if flag {
                if flag {
                    if flag {
                        let _ = 1;
                    }
                }
            }
        }
    }
}
"#,
            )
            .unwrap();
        }

        let cache = WorkspaceSourceCache::load(root);
        let thresholds = DiagnosticShapeThresholds {
            nesting: 4,
            ..DiagnosticShapeThresholds::default()
        };
        let items = collect_diagnostic_shape_items(
            &cache,
            &ProductionFilter::default(),
            &thresholds,
            &T1Scope::workspace_only(),
        );
        let deep: Vec<_> = items.iter().filter(|f| f.lint == "deep_nesting").collect();
        assert_eq!(deep.len(), 2, "got: {deep:?}");
        assert_ne!(deep[0].crate_name, deep[1].crate_name);
        assert_ne!(deep[0].path, deep[1].path);
    }

    #[test]
    fn macro_declared_module_in_analyzed_files_emits_t1_findings_and_telemetry() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"macro_mod_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"macro_rules! cfg_rt {
    ($($item:item)*) => { $($item)* };
}

cfg_rt! {
    pub mod runtime;
}
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/runtime.rs"),
            r#"#[allow(dead_code)]
pub fn deep_runtime(flag: bool) -> i32 {
    if flag {
        if flag {
            if flag {
                if flag {
                    if flag {
                        return unsafe { std::hint::black_box(1) };
                    }
                }
            }
        }
    }
    0
}
"#,
        )
        .unwrap();

        let cache = WorkspaceSourceCache::load(root);
        // Confirm static `mod` traversal cannot see the macro-declared module.
        let ownership_map = cache.target_ownership_map();
        assert!(
            !ownership_map.contains_key("src/runtime.rs"),
            "macro-declared module should be absent from static ownership map"
        );

        // Simulate T2 having compiled both `src/lib.rs` and `src/runtime.rs`.
        let scope = T1Scope {
            analyzed_files: Some(
                ["src/lib.rs".to_string(), "src/runtime.rs".to_string()]
                    .into_iter()
                    .collect(),
            ),
            ..Default::default()
        };

        let thresholds = DiagnosticShapeThresholds {
            nesting: 4,
            ..DiagnosticShapeThresholds::default()
        };
        let items = collect_diagnostic_shape_items(
            &cache,
            &ProductionFilter::default(),
            &thresholds,
            &scope,
        );
        let runtime_deep: Vec<_> = items
            .iter()
            .filter(|f| f.path == "src/runtime.rs" && f.lint == "deep_nesting")
            .collect();
        assert_eq!(
            runtime_deep.len(),
            1,
            "macro-declared module in analyzed_files must emit deep_nesting: {items:?}"
        );
        assert_eq!(
            runtime_deep[0].crate_name.as_deref(),
            Some("macro_mod_demo")
        );

        let telemetry = crate::passes::t1_telemetry::collect_telemetry(
            &cache,
            &ProductionFilter::default(),
            &scope,
        );
        assert!(
            telemetry.sloc_index.get("src/runtime.rs").unwrap_or(0) > 0,
            "macro-declared module must contribute SLOC"
        );
        assert!(
            telemetry
                .fn_shapes
                .iter()
                .any(|s| s.path == "src/runtime.rs"),
            "macro-declared module must contribute FnShape"
        );
        let density = telemetry
            .densities
            .iter()
            .find(|d| d.crate_name == "macro_mod_demo")
            .expect("expected density observation for macro_mod_demo");
        assert!(density.unsafe_block_count >= 1);
        assert!(density.allow_count >= 1);
    }
}
