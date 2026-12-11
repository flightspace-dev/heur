//! `T1` pure-syntactic workspace telemetry (`SlocIndex`, `FnShape`, `DensityObs`).
//!
//! Relocated out of nightly `heur-hir` (`hir_passes/{collect,shape,density}.rs`)
//! onto [`WorkspaceSourceCache`] (`[[HE1109]]` Item 15) so `T0`/`T1` runs
//! produce full workspace SLOC, function shape, and `unsafe`/`allow`/`expect`
//! density telemetry on stable Rust with zero extra file reads or parses.

use super::syn_control_flow::{analyze_block, analyze_expr, analyze_signature};
use super::{slice_span, T1Scope};
use crate::cfg::{
    compute_line_starts, is_cfg_active_for_features, range_is_masked, ProductionFilter,
    TestContextIndex,
};
use crate::metrics::density::DensityObs;
use crate::metrics::shape::FnShape;
use crate::metrics::SlocIndex;
use crate::source::WorkspaceSourceCache;
use std::collections::{BTreeMap, BTreeSet};
use syn::spanned::Spanned;
use syn::visit::Visit;

/// Pure-syntactic `T1` telemetry bundle computed over a [`WorkspaceSourceCache`].
#[derive(Debug, Clone, Default)]
pub struct T1Telemetry {
    pub sloc_index: SlocIndex,
    pub file_crate_map: BTreeMap<String, String>,
    pub fn_shapes: Vec<FnShape>,
    pub densities: Vec<DensityObs>,
}

/// Compute `SlocIndex`, `FnShape`, and `DensityObs` over `cache` using already
/// cached `Arc<str>` and `Arc<syn::File>` entries (zero extra reads/parses).
pub fn collect_telemetry(
    cache: &WorkspaceSourceCache,
    filter: &ProductionFilter,
    scope: &T1Scope,
) -> T1Telemetry {
    let test_context = TestContextIndex::from_cache(cache, filter);
    collect_telemetry_with_test_context(cache, filter, &test_context, scope)
}

/// Like [`collect_telemetry`], reusing a precomputed [`TestContextIndex`].
pub fn collect_telemetry_with_test_context(
    cache: &WorkspaceSourceCache,
    filter: &ProductionFilter,
    test_context: &TestContextIndex,
    scope: &T1Scope,
) -> T1Telemetry {
    let cargo_ownership = cache.target_ownership_map();
    let mut sloc_index = SlocIndex::new();
    let mut file_crate_map = BTreeMap::new();
    let mut fn_shapes = Vec::new();
    let mut density_by_crate: BTreeMap<String, DensityAcc> = BTreeMap::new();

    for cached in cache.files() {
        let rel_path = &cached.relative_path;
        if !scope.includes(rel_path) {
            continue;
        }
        let Some(ownership) = scope.resolve_ownership(rel_path, cache, &cargo_ownership) else {
            continue;
        };
        if !ownership.is_production_target || test_context.is_test(rel_path) {
            continue;
        }
        let Some(ast) = cached.parsed() else {
            continue;
        };

        let source = cached.source_str();
        let prod_sloc = filter.production_sloc_with_ast(source, &ast) as u64;
        sloc_index.insert(rel_path.clone(), prod_sloc);
        file_crate_map
            .entry(rel_path.clone())
            .or_insert_with(|| ownership.crate_name.clone());

        let active_features = cached
            .package_name
            .as_deref()
            .and_then(|pkg| cache.active_features_for_package(pkg));
        let line_starts = compute_line_starts(source);
        let masked = filter.masked_ranges_for_file(&ast);

        let mut visitor = TelemetryFileVisitor {
            rel_path,
            crate_name: &ownership.crate_name,
            source,
            line_starts: &line_starts,
            filter,
            active_features,
            masked: &masked,
            fn_shapes: &mut fn_shapes,
            density: density_by_crate
                .entry(ownership.crate_name.clone())
                .or_default(),
        };
        visitor.visit_file(&ast);
    }

    let densities: Vec<DensityObs> = density_by_crate
        .into_iter()
        .filter(|(_, acc)| !acc.is_empty())
        .map(|(crate_name, acc)| DensityObs {
            crate_name,
            allow_count: acc.allow_count,
            expect_count: acc.expect_count,
            unsafe_block_count: acc.unsafe_block_count,
            unsafe_fn_count: acc.unsafe_fn_count,
            unsafe_files: acc.unsafe_files.into_iter().collect(),
        })
        .collect();

    T1Telemetry {
        sloc_index,
        file_crate_map,
        fn_shapes,
        densities,
    }
}

#[derive(Default)]
struct DensityAcc {
    allow_count: u32,
    expect_count: u32,
    unsafe_block_count: u32,
    unsafe_fn_count: u32,
    unsafe_files: BTreeSet<String>,
}

impl DensityAcc {
    fn is_empty(&self) -> bool {
        self.allow_count == 0
            && self.expect_count == 0
            && self.unsafe_block_count == 0
            && self.unsafe_fn_count == 0
            && self.unsafe_files.is_empty()
    }
}

struct TelemetryFileVisitor<'a> {
    rel_path: &'a str,
    crate_name: &'a str,
    source: &'a str,
    line_starts: &'a [usize],
    filter: &'a ProductionFilter,
    active_features: Option<&'a BTreeSet<String>>,
    masked: &'a [(usize, usize)],
    fn_shapes: &'a mut Vec<FnShape>,
    density: &'a mut DensityAcc,
}

impl<'a> TelemetryFileVisitor<'a> {
    fn is_span_masked(&self, span: proc_macro2::Span) -> bool {
        let r = span.byte_range();
        range_is_masked(self.masked, r.start, r.end)
    }

    fn is_excluded_attrs(&self, attrs: &[syn::Attribute]) -> bool {
        self.filter.is_dev_only_attrs(attrs)
            || !is_cfg_active_for_features(attrs, self.active_features)
    }

    fn count_attrs(&mut self, attrs: &[syn::Attribute]) {
        for attr in attrs {
            if self.is_span_masked(attr.span()) {
                continue;
            }
            if attr.path().is_ident("allow") {
                self.density.allow_count = self.density.allow_count.saturating_add(1);
            } else if attr.path().is_ident("expect") {
                self.density.expect_count = self.density.expect_count.saturating_add(1);
            }
        }
    }

    fn record_fn_body(&mut self, sig: &syn::Signature, block: &syn::Block) {
        if sig.unsafety.is_some() {
            self.density.unsafe_fn_count = self.density.unsafe_fn_count.saturating_add(1);
            self.density.unsafe_files.insert(self.rel_path.to_string());
        }
        let flow = analyze_block(block);
        let sig_cx = analyze_signature(sig);
        let fn_sloc = slice_span(self.source, self.line_starts, block.span())
            .map(crate::sloc::count_sloc)
            .unwrap_or(0) as u32;
        let start = sig.span().start();
        self.fn_shapes.push(FnShape {
            crate_name: self.crate_name.to_string(),
            path: self.rel_path.to_string(),
            line: start.line as u32,
            col: Some(start.column as u32),
            fn_sloc,
            nesting_depth: flow.nesting_depth as u32,
            statement_count: flow.statement_count as u32,
            explicit_return_count: flow.explicit_return_count as u32,
            assertion_sites: flow.assertion_sites as u32,
            cyclomatic: flow.cyclomatic as u32,
            question_mark_count: flow.question_mark_count as u32,
            unwrap_expect_count: flow.unwrap_expect_count as u32,
            param_count: sig_cx.param_count,
            generic_param_count: sig_cx.generic_param_count,
            lifetime_count: sig_cx.lifetime_count,
            where_predicate_count: sig_cx.where_predicate_count,
            trait_bound_total: sig_cx.trait_bound_total,
        });
    }
}

impl<'ast> Visit<'ast> for TelemetryFileVisitor<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        if self.is_excluded_attrs(&file.attrs) {
            return;
        }
        self.count_attrs(&file.attrs);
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
                self.count_attrs(&m.attrs);
                if let Some((_, items)) = &m.content {
                    for sub in items {
                        self.visit_item(sub);
                    }
                }
            }
            syn::Item::Fn(f) => {
                if self.is_excluded_attrs(&f.attrs) {
                    return;
                }
                self.count_attrs(&f.attrs);
                self.record_fn_body(&f.sig, &f.block);
                self.visit_block(&f.block);
            }
            syn::Item::Impl(imp) => {
                if self.is_excluded_attrs(&imp.attrs) {
                    return;
                }
                self.count_attrs(&imp.attrs);
                for sub in &imp.items {
                    self.visit_impl_item(sub);
                }
            }
            syn::Item::Trait(tr) => {
                if self.is_excluded_attrs(&tr.attrs) {
                    return;
                }
                self.count_attrs(&tr.attrs);
                for sub in &tr.items {
                    self.visit_trait_item(sub);
                }
            }
            syn::Item::Struct(s) => {
                if self.is_excluded_attrs(&s.attrs) {
                    return;
                }
                self.count_attrs(&s.attrs);
                syn::visit::visit_item_struct(self, s);
            }
            syn::Item::Enum(e) => {
                if self.is_excluded_attrs(&e.attrs) {
                    return;
                }
                self.count_attrs(&e.attrs);
                syn::visit::visit_item_enum(self, e);
            }
            syn::Item::Union(u) => {
                if self.is_excluded_attrs(&u.attrs) {
                    return;
                }
                self.count_attrs(&u.attrs);
                syn::visit::visit_item_union(self, u);
            }
            syn::Item::Const(c) => {
                if self.is_excluded_attrs(&c.attrs) {
                    return;
                }
                self.count_attrs(&c.attrs);
                syn::visit::visit_item_const(self, c);
            }
            syn::Item::Static(s) => {
                if self.is_excluded_attrs(&s.attrs) {
                    return;
                }
                self.count_attrs(&s.attrs);
                syn::visit::visit_item_static(self, s);
            }
            syn::Item::Type(t) => {
                if self.is_excluded_attrs(&t.attrs) {
                    return;
                }
                self.count_attrs(&t.attrs);
            }
            syn::Item::Use(u) => {
                if self.is_excluded_attrs(&u.attrs) {
                    return;
                }
                self.count_attrs(&u.attrs);
            }
            syn::Item::ExternCrate(ec) => {
                if self.is_excluded_attrs(&ec.attrs) {
                    return;
                }
                self.count_attrs(&ec.attrs);
            }
            syn::Item::ForeignMod(fm) => {
                if self.is_excluded_attrs(&fm.attrs) {
                    return;
                }
                self.count_attrs(&fm.attrs);
                for fi in &fm.items {
                    match fi {
                        syn::ForeignItem::Fn(ff) if !self.is_excluded_attrs(&ff.attrs) => {
                            self.count_attrs(&ff.attrs);
                        }
                        syn::ForeignItem::Static(fs) if !self.is_excluded_attrs(&fs.attrs) => {
                            self.count_attrs(&fs.attrs);
                        }
                        syn::ForeignItem::Type(ft) if !self.is_excluded_attrs(&ft.attrs) => {
                            self.count_attrs(&ft.attrs);
                        }
                        syn::ForeignItem::Macro(fm_item)
                            if !self.is_excluded_attrs(&fm_item.attrs) =>
                        {
                            self.count_attrs(&fm_item.attrs);
                        }
                        _ => {}
                    }
                }
            }
            syn::Item::Macro(im) => {
                if self.is_excluded_attrs(&im.attrs) {
                    return;
                }
                self.count_attrs(&im.attrs);
            }
            other => syn::visit::visit_item(self, other),
        }
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        if self.is_span_masked(item.span()) {
            return;
        }
        match item {
            syn::ImplItem::Fn(f) => {
                if self.is_excluded_attrs(&f.attrs) {
                    return;
                }
                self.count_attrs(&f.attrs);
                self.record_fn_body(&f.sig, &f.block);
                self.visit_block(&f.block);
            }
            syn::ImplItem::Const(c) => {
                if self.is_excluded_attrs(&c.attrs) {
                    return;
                }
                self.count_attrs(&c.attrs);
                syn::visit::visit_impl_item_const(self, c);
            }
            syn::ImplItem::Type(t) => {
                if self.is_excluded_attrs(&t.attrs) {
                    return;
                }
                self.count_attrs(&t.attrs);
            }
            syn::ImplItem::Macro(m) => {
                if self.is_excluded_attrs(&m.attrs) {
                    return;
                }
                self.count_attrs(&m.attrs);
            }
            other => syn::visit::visit_impl_item(self, other),
        }
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        if self.is_span_masked(item.span()) {
            return;
        }
        match item {
            syn::TraitItem::Fn(f) => {
                if self.is_excluded_attrs(&f.attrs) {
                    return;
                }
                self.count_attrs(&f.attrs);
                if let Some(block) = &f.default {
                    self.record_fn_body(&f.sig, block);
                    self.visit_block(block);
                }
            }
            syn::TraitItem::Const(c) => {
                if self.is_excluded_attrs(&c.attrs) {
                    return;
                }
                self.count_attrs(&c.attrs);
                syn::visit::visit_trait_item_const(self, c);
            }
            syn::TraitItem::Type(t) => {
                if self.is_excluded_attrs(&t.attrs) {
                    return;
                }
                self.count_attrs(&t.attrs);
            }
            syn::TraitItem::Macro(m) => {
                if self.is_excluded_attrs(&m.attrs) {
                    return;
                }
                self.count_attrs(&m.attrs);
            }
            other => syn::visit::visit_trait_item(self, other),
        }
    }

    fn visit_field(&mut self, f: &'ast syn::Field) {
        if self.is_excluded_attrs(&f.attrs) {
            return;
        }
        self.count_attrs(&f.attrs);
    }

    fn visit_variant(&mut self, v: &'ast syn::Variant) {
        if self.is_excluded_attrs(&v.attrs) {
            return;
        }
        self.count_attrs(&v.attrs);
        syn::visit::visit_variant(self, v);
    }

    fn visit_stmt(&mut self, s: &'ast syn::Stmt) {
        match s {
            syn::Stmt::Local(l) => {
                if self.is_excluded_attrs(&l.attrs) {
                    return;
                }
                self.count_attrs(&l.attrs);
                syn::visit::visit_local(self, l);
            }
            syn::Stmt::Item(item) => {
                self.visit_item(item);
            }
            syn::Stmt::Expr(expr, _) => {
                if self.is_span_masked(expr.span()) {
                    return;
                }
                self.visit_expr(expr);
            }
            syn::Stmt::Macro(m) => {
                if self.is_excluded_attrs(&m.attrs) {
                    return;
                }
                self.count_attrs(&m.attrs);
            }
        }
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        if self.is_excluded_attrs(&arm.attrs) {
            return;
        }
        self.count_attrs(&arm.attrs);
        syn::visit::visit_arm(self, arm);
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        if self.is_span_masked(expr.span()) {
            return;
        }
        match expr {
            syn::Expr::Unsafe(eu) => {
                if self.is_excluded_attrs(&eu.attrs) {
                    return;
                }
                self.count_attrs(&eu.attrs);
                self.density.unsafe_block_count = self.density.unsafe_block_count.saturating_add(1);
                self.density.unsafe_files.insert(self.rel_path.to_string());
                self.visit_block(&eu.block);
            }
            syn::Expr::Closure(cl) => {
                if self.is_excluded_attrs(&cl.attrs) {
                    return;
                }
                self.count_attrs(&cl.attrs);
                let flow = analyze_expr(&cl.body);
                let fn_sloc = slice_span(self.source, self.line_starts, cl.body.span())
                    .map(crate::sloc::count_sloc)
                    .unwrap_or(0) as u32;
                let start = cl.span().start();
                self.fn_shapes.push(FnShape {
                    crate_name: self.crate_name.to_string(),
                    path: self.rel_path.to_string(),
                    line: start.line as u32,
                    col: Some(start.column as u32),
                    fn_sloc,
                    nesting_depth: flow.nesting_depth as u32,
                    statement_count: flow.statement_count as u32,
                    explicit_return_count: flow.explicit_return_count as u32,
                    assertion_sites: flow.assertion_sites as u32,
                    cyclomatic: flow.cyclomatic as u32,
                    question_mark_count: flow.question_mark_count as u32,
                    unwrap_expect_count: flow.unwrap_expect_count as u32,
                    param_count: 0,
                    generic_param_count: 0,
                    lifetime_count: 0,
                    where_predicate_count: 0,
                    trait_bound_total: 0,
                });
                self.visit_expr(&cl.body);
            }
            syn::Expr::Macro(em) => {
                if self.is_excluded_attrs(&em.attrs) {
                    return;
                }
                self.count_attrs(&em.attrs);
            }
            other => syn::visit::visit_expr(self, other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn he1010_markdown_glob_block_comment_trap_never_enters_rust_corpus() {
        let markdown = include_str!("../../../../fixtures/he1010/datastream-setup.md");
        assert!(markdown.contains("sources/*.toml"));
        let physical_nonblank = markdown
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count();
        let mislexed_as_rust = crate::sloc::count_sloc(markdown);
        assert!(
            mislexed_as_rust < physical_nonblank,
            "fixture must exercise the /* Markdown glob lexer trap"
        );

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("datastream-setup.md"), markdown).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();

        let cache = WorkspaceSourceCache::load_directory(dir.path());
        assert_eq!(cache.files().len(), 1);
        assert_eq!(cache.files()[0].relative_path, "src/lib.rs");
        assert!(cache.get("datastream-setup.md").is_none());
        assert!(Path::new(&cache.files()[0].relative_path).extension() == Some("rs".as_ref()));
    }

    #[test]
    fn telemetry_counts_allow_expect_unsafe_and_excludes_cfg_test() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"#![allow(unused_imports)]

#[allow(dead_code, unused_variables)]
pub unsafe fn multi(unused: bool) {
    let _ = unsafe { std::hint::black_box(unused) };
}

#[expect(dead_code, unused_variables)]
pub fn expected(unused: bool) -> u32 {
    if unused { 1 } else { 2 }
}

#[cfg(test)]
mod tests {
    #[allow(dead_code)]
    unsafe fn ignored_in_tests() {
        let _ = unsafe { 1 };
    }
}
"#,
        )
        .unwrap();

        let cache = WorkspaceSourceCache::load_directory(dir.path());
        let before = cache.stats();
        let telemetry = collect_telemetry(
            &cache,
            &ProductionFilter::default(),
            &T1Scope::workspace_only(),
        );
        assert_eq!(cache.stats(), before, "T1 telemetry must not re-parse");

        assert_eq!(telemetry.densities.len(), 1);
        let d = &telemetry.densities[0];
        assert_eq!(d.allow_count, 2);
        assert_eq!(d.expect_count, 1);
        assert_eq!(d.unsafe_block_count, 1);
        assert_eq!(d.unsafe_fn_count, 1);
        assert_eq!(d.unsafe_files, vec!["src/lib.rs"]);
        assert_eq!(telemetry.fn_shapes.len(), 2);
    }
}
