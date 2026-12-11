//! `T0` fast pre-flight passes operating on [`WorkspaceSourceCache`].
//!
//! Covers `[[HE1109]]` Item 15:
//! - Touched-file git `--since` scoping (`t0::diff_scoping`).
//! - Fail-closed workspace configuration validation (`t0::policy_validation`).
//! - Canonical `SuppressionSite` extraction (`t0::suppression_site`),
//!   generalized from `guard_hazards/suppressions.rs`, reading cached
//!   `Arc<syn::File>` ASTs from [`WorkspaceSourceCache`] with zero extra reads
//!   or parses and excluding `#[cfg(test)]` / `dev_only_features` via
//!   [`ProductionFilter`] + [`TestContextIndex`].

use crate::catalog::DetectorCatalog;
use crate::cfg::{range_is_masked, ProductionFilter, TestContextIndex};
use crate::metrics::assurance::guard_hazards::SuppressionScope;
use crate::source::{SkipReason, WorkspaceSourceCache};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;
use syn::spanned::Spanned;
use syn::visit::Visit;

/// Result of `t0::diff_scoping`: normalized workspace-relative paths modified
/// since a git ref.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TouchedFilesScope {
    pub since_ref: String,
    pub touched_files: BTreeSet<String>,
}

/// Resolve the set of touched files since `git_ref` via `git diff` in `cwd`.
pub fn collect_touched_files_since_in(
    git_ref: &str,
    cwd: &Path,
) -> Result<TouchedFilesScope, String> {
    let touched = crate::git::touched_files_since_in(git_ref, cwd)?;
    let canon_cwd = std::fs::canonicalize(cwd).ok();
    let touched_files: BTreeSet<String> = touched
        .into_iter()
        .map(|abs| normalize_touched_path(&abs, cwd, canon_cwd.as_deref()))
        .collect();
    Ok(TouchedFilesScope {
        since_ref: git_ref.to_string(),
        touched_files,
    })
}

fn normalize_touched_path(raw: &str, root: &Path, canon_root: Option<&Path>) -> String {
    let p = Path::new(raw);
    if p.is_absolute() {
        if let Ok(rel) = p.strip_prefix(root) {
            return crate::path_identity::normalize(&rel.to_string_lossy());
        }
        if let Some(cr) = canon_root {
            if let Ok(rel) = p.strip_prefix(cr) {
                return crate::path_identity::normalize(&rel.to_string_lossy());
            }
            if let Ok(cp) = std::fs::canonicalize(p) {
                if let Ok(rel) = cp.strip_prefix(cr) {
                    return crate::path_identity::normalize(&rel.to_string_lossy());
                }
            }
        }
    }
    crate::path_identity::normalize(raw)
}

/// Resolve the set of touched files since `git_ref` via `git diff`.
pub fn collect_touched_files_since(git_ref: &str) -> Result<TouchedFilesScope, String> {
    let cwd = std::env::current_dir().map_err(|e| format!("read current directory: {e}"))?;
    collect_touched_files_since_in(git_ref, &cwd)
}

/// Structured result of `t0::policy_validation`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigValidationReport {
    pub errors: Vec<String>,
}

impl ConfigValidationReport {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Validate workspace `.heur/{domain,policy}.toml` schema v2 configuration
/// files under `config_root` fail-closed (`[[HE1109]]` Part II §3).
pub fn validate_workspace_config(config_root: &Path) -> ConfigValidationReport {
    match crate::config::WorkspaceConfigV2::load(config_root) {
        Ok(_) => ConfigValidationReport { errors: Vec::new() },
        Err(err) => ConfigValidationReport {
            errors: vec![err.to_string()],
        },
    }
}

/// Attribute form of a canonical lint suppression site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuppressionKind {
    Allow,
    Expect,
}

/// Canonical lint suppression attribute site (`t0::suppression_site`).
///
/// One record per lint entry inside a production `#[allow(...)]`,
/// `#![allow(...)]`, `#[expect(...)]`, or `#![expect(...)]` attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionSite {
    pub path: String,
    pub line: usize,
    pub kind: SuppressionKind,
    pub lint: String,
    pub scope: SuppressionScope,
    /// `true` when `lint` maps to an `Invariant(Hazard)` detector in
    /// [`DetectorCatalog`] (or a known safety/hazard Clippy/heur lint).
    pub is_hazard: bool,
}

/// Extract all production [`SuppressionSite`]s across a [`WorkspaceSourceCache`]
/// using its already-parsed `Arc<syn::File>` ASTs (zero extra disk reads or
/// `syn::parse_file` calls).
pub fn extract_suppressions(
    cache: &WorkspaceSourceCache,
    filter: &ProductionFilter,
) -> Vec<SuppressionSite> {
    let test_context = TestContextIndex::from_cache(cache, filter);
    extract_suppressions_with_test_context(cache, filter, &test_context)
}

/// Extract production [`SuppressionSite`]s using a precomputed
/// [`TestContextIndex`].
pub fn extract_suppressions_with_test_context(
    cache: &WorkspaceSourceCache,
    filter: &ProductionFilter,
    test_context: &TestContextIndex,
) -> Vec<SuppressionSite> {
    let mut sites = Vec::new();
    for cached in cache.files() {
        if !cached.is_production_for(filter) || test_context.is_test(&cached.relative_path) {
            continue;
        }
        let Some(ast) = cached.parsed() else {
            continue;
        };
        sites.extend(extract_suppressions_from_ast(
            &cached.relative_path,
            &ast,
            filter,
        ));
    }
    // Never let a `// @generated` comment hide `#[allow(...)]` / `#[expect(...)]`
    // suppressions in a production workspace file.
    for skipped in cache.skipped_files() {
        if !matches!(skipped.reason, SkipReason::Generated) {
            continue;
        }
        if !filter.is_production_path_in_root(cache.workspace_root(), &skipped.relative_path)
            || test_context.is_test(&skipped.relative_path)
        {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&skipped.absolute_path) else {
            continue;
        };
        let Ok(ast) = crate::source::parse_source_snippet(&content) else {
            continue;
        };
        sites.extend(extract_suppressions_from_ast(
            &skipped.relative_path,
            &ast,
            filter,
        ));
    }
    sort_sites(&mut sites);
    sites
}

/// Extract production [`SuppressionSite`]s from a single already-parsed
/// [`syn::File`] AST without re-parsing.
pub fn extract_suppressions_from_ast(
    path: &str,
    ast: &syn::File,
    filter: &ProductionFilter,
) -> Vec<SuppressionSite> {
    let masked = filter.masked_ranges_for_file(ast);
    let mut visitor = CanonicalSuppressionVisitor {
        path,
        scope_stack: vec![SuppressionScope::File],
        sites: Vec::new(),
        filter,
        masked,
    };
    visitor.visit_file(ast);
    sort_sites(&mut visitor.sites);
    visitor.sites
}

fn sort_sites(sites: &mut [SuppressionSite]) {
    sites.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.lint.cmp(&b.lint))
    });
}

fn is_hazard_lint(lint_path: &str) -> bool {
    if crate::catalog::is_hazard_covering_suppression_group(lint_path) {
        return true;
    }
    let catalog = DetectorCatalog::global();
    let normalized = lint_path
        .strip_prefix("heur::")
        .or_else(|| lint_path.strip_prefix("heuristic::"))
        .unwrap_or(lint_path);
    if let Some(spec) = catalog.get(normalized) {
        return spec.plane.is_hazard();
    }
    if let Some(spec) = catalog.get(&format!("clippy::{normalized}")) {
        return spec.plane.is_hazard();
    }
    false
}

struct CanonicalSuppressionVisitor<'a> {
    path: &'a str,
    scope_stack: Vec<SuppressionScope>,
    sites: Vec<SuppressionSite>,
    filter: &'a ProductionFilter,
    masked: Vec<(usize, usize)>,
}

impl<'a> CanonicalSuppressionVisitor<'a> {
    fn current_scope(&self) -> SuppressionScope {
        self.scope_stack
            .last()
            .copied()
            .unwrap_or(SuppressionScope::File)
    }

    fn is_span_masked(&self, span: proc_macro2::Span) -> bool {
        let range = span.byte_range();
        range_is_masked(&self.masked, range.start, range.end)
    }

    fn check_attr(&mut self, attr: &syn::Attribute, explicit_scope: Option<SuppressionScope>) {
        if self.is_span_masked(attr.span()) {
            return;
        }
        let scope = explicit_scope.unwrap_or_else(|| self.current_scope());
        let line = attr.span().start().line;
        self.check_meta(&attr.meta, scope, line);
    }

    fn check_meta(&mut self, meta: &syn::Meta, scope: SuppressionScope, line: usize) {
        let syn::Meta::List(list) = meta else {
            return;
        };
        if list.path.is_ident("allow") {
            self.extract_lints_from_list(list, SuppressionKind::Allow, scope, line);
        } else if list.path.is_ident("expect") {
            self.extract_lints_from_list(list, SuppressionKind::Expect, scope, line);
        } else if list.path.is_ident("cfg_attr") {
            let Ok(nested) = list.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            ) else {
                return;
            };
            let mut iter = nested.iter();
            let Some(condition) = iter.next() else {
                return;
            };
            // `#[cfg_attr(test, allow(...))]` or dev-only feature cfg_attr applies only
            // outside production builds.
            if self.filter.is_dev_only_meta(condition) {
                return;
            }
            for nested_attr in iter {
                self.check_meta(nested_attr, scope, line);
            }
        }
    }

    fn extract_lints_from_list(
        &mut self,
        list: &syn::MetaList,
        kind: SuppressionKind,
        scope: SuppressionScope,
        line: usize,
    ) {
        // discarded-error-ok: malformed allow/expect meta produces no site
        let _ = list.parse_nested_meta(|meta| {
            let path_str = meta
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            if !path_str.is_empty() && path_str != "reason" {
                let is_hazard = is_hazard_lint(&path_str);
                self.sites.push(SuppressionSite {
                    path: self.path.to_string(),
                    line,
                    kind,
                    lint: path_str,
                    scope,
                    is_hazard,
                });
            }
            // Skip optional `reason = "..."` value token in `#[expect(..., reason = "...")]`
            if meta.input.peek(syn::Token![=]) {
                let _ = meta.value().and_then(|v| v.parse::<syn::Expr>());
            }
            Ok(())
        });
    }

    fn check_attrs(&mut self, attrs: &[syn::Attribute], explicit_scope: Option<SuppressionScope>) {
        for attr in attrs {
            self.check_attr(attr, explicit_scope);
        }
    }

    fn with_item_scope(
        &mut self,
        attrs: &[syn::Attribute],
        scope: SuppressionScope,
        walk: impl FnOnce(&mut Self),
    ) {
        if self.filter.is_dev_only_attrs(attrs) {
            return;
        }
        self.check_attrs(attrs, Some(scope));
        self.scope_stack.push(scope);
        walk(self);
        self.scope_stack.pop();
    }

    fn with_current_scope(&mut self, attrs: &[syn::Attribute], walk: impl FnOnce(&mut Self)) {
        if self.filter.is_dev_only_attrs(attrs) {
            return;
        }
        self.check_attrs(attrs, None);
        walk(self);
    }
}

impl<'ast> Visit<'ast> for CanonicalSuppressionVisitor<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        if self.filter.is_dev_only_attrs(&file.attrs) {
            return;
        }
        self.check_attrs(&file.attrs, Some(SuppressionScope::File));
        syn::visit::visit_file(self, file);
    }

    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        if self.filter.is_dev_only_mod(i) {
            return;
        }
        self.check_attrs(&i.attrs, Some(SuppressionScope::Mod));
        self.scope_stack.push(SuppressionScope::Mod);
        if let Some((_, ref items)) = i.content {
            for item in items {
                self.visit_item(item);
            }
        }
        self.scope_stack.pop();
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        self.with_item_scope(&i.attrs, SuppressionScope::Impl, |v| {
            syn::visit::visit_item_impl(v, i)
        });
    }

    fn visit_item_trait(&mut self, i: &'ast syn::ItemTrait) {
        self.with_item_scope(&i.attrs, SuppressionScope::Impl, |v| {
            syn::visit::visit_item_trait(v, i)
        });
    }

    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        self.with_item_scope(&i.attrs, SuppressionScope::Fn, |v| {
            syn::visit::visit_item_fn(v, i)
        });
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        self.with_item_scope(&i.attrs, SuppressionScope::Fn, |v| {
            syn::visit::visit_impl_item_fn(v, i)
        });
    }

    fn visit_trait_item_fn(&mut self, i: &'ast syn::TraitItemFn) {
        self.with_item_scope(&i.attrs, SuppressionScope::Fn, |v| {
            syn::visit::visit_trait_item_fn(v, i)
        });
    }

    fn visit_item_const(&mut self, i: &'ast syn::ItemConst) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_item_const(v, i));
    }

    fn visit_item_static(&mut self, i: &'ast syn::ItemStatic) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_item_static(v, i));
    }

    fn visit_item_struct(&mut self, i: &'ast syn::ItemStruct) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_item_struct(v, i));
    }

    fn visit_item_enum(&mut self, i: &'ast syn::ItemEnum) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_item_enum(v, i));
    }

    fn visit_item_union(&mut self, i: &'ast syn::ItemUnion) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_item_union(v, i));
    }

    fn visit_item_type(&mut self, i: &'ast syn::ItemType) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_item_type(v, i));
    }

    fn visit_item_use(&mut self, i: &'ast syn::ItemUse) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_item_use(v, i));
    }

    fn visit_item_extern_crate(&mut self, i: &'ast syn::ItemExternCrate) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_item_extern_crate(v, i));
    }

    fn visit_item_foreign_mod(&mut self, i: &'ast syn::ItemForeignMod) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_item_foreign_mod(v, i));
    }

    fn visit_item_trait_alias(&mut self, i: &'ast syn::ItemTraitAlias) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_item_trait_alias(v, i));
    }

    fn visit_item_macro(&mut self, i: &'ast syn::ItemMacro) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_item_macro(v, i));
    }

    fn visit_foreign_item_fn(&mut self, i: &'ast syn::ForeignItemFn) {
        self.with_item_scope(&i.attrs, SuppressionScope::Fn, |v| {
            syn::visit::visit_foreign_item_fn(v, i)
        });
    }

    fn visit_foreign_item_static(&mut self, i: &'ast syn::ForeignItemStatic) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_foreign_item_static(v, i));
    }

    fn visit_foreign_item_type(&mut self, i: &'ast syn::ForeignItemType) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_foreign_item_type(v, i));
    }

    fn visit_foreign_item_macro(&mut self, i: &'ast syn::ForeignItemMacro) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_foreign_item_macro(v, i));
    }

    fn visit_field(&mut self, f: &'ast syn::Field) {
        self.with_current_scope(&f.attrs, |v| syn::visit::visit_field(v, f));
    }

    fn visit_field_value(&mut self, f: &'ast syn::FieldValue) {
        self.with_current_scope(&f.attrs, |v| syn::visit::visit_field_value(v, f));
    }

    fn visit_field_pat(&mut self, f: &'ast syn::FieldPat) {
        self.with_current_scope(&f.attrs, |v| syn::visit::visit_field_pat(v, f));
    }

    fn visit_pat_type(&mut self, p: &'ast syn::PatType) {
        self.with_current_scope(&p.attrs, |v| syn::visit::visit_pat_type(v, p));
    }

    fn visit_receiver(&mut self, r: &'ast syn::Receiver) {
        self.with_current_scope(&r.attrs, |v| syn::visit::visit_receiver(v, r));
    }

    fn visit_type_param(&mut self, p: &'ast syn::TypeParam) {
        self.with_current_scope(&p.attrs, |v| syn::visit::visit_type_param(v, p));
    }

    fn visit_const_param(&mut self, p: &'ast syn::ConstParam) {
        self.with_current_scope(&p.attrs, |v| syn::visit::visit_const_param(v, p));
    }

    fn visit_lifetime_param(&mut self, p: &'ast syn::LifetimeParam) {
        self.with_current_scope(&p.attrs, |v| syn::visit::visit_lifetime_param(v, p));
    }

    fn visit_variant(&mut self, var: &'ast syn::Variant) {
        self.with_current_scope(&var.attrs, |v| syn::visit::visit_variant(v, var));
    }

    fn visit_impl_item_const(&mut self, i: &'ast syn::ImplItemConst) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_impl_item_const(v, i));
    }

    fn visit_impl_item_type(&mut self, i: &'ast syn::ImplItemType) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_impl_item_type(v, i));
    }

    fn visit_impl_item_macro(&mut self, i: &'ast syn::ImplItemMacro) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_impl_item_macro(v, i));
    }

    fn visit_trait_item_const(&mut self, i: &'ast syn::TraitItemConst) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_trait_item_const(v, i));
    }

    fn visit_trait_item_type(&mut self, i: &'ast syn::TraitItemType) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_trait_item_type(v, i));
    }

    fn visit_trait_item_macro(&mut self, i: &'ast syn::TraitItemMacro) {
        self.with_current_scope(&i.attrs, |v| syn::visit::visit_trait_item_macro(v, i));
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        self.with_current_scope(&arm.attrs, |v| syn::visit::visit_arm(v, arm));
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        self.with_current_scope(&local.attrs, |v| syn::visit::visit_local(v, local));
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        if self.is_span_masked(expr.span()) {
            return;
        }
        let attrs = expr_attrs(expr);
        if self.filter.is_dev_only_attrs(attrs) {
            return;
        }
        self.check_attrs(attrs, None);
        syn::visit::visit_expr(self, expr);
    }

    fn visit_stmt(&mut self, s: &'ast syn::Stmt) {
        match s {
            syn::Stmt::Local(l) => {
                self.visit_local(l);
                return;
            }
            syn::Stmt::Item(item) => {
                self.visit_item(item);
                return;
            }
            syn::Stmt::Expr(e, _) => {
                self.visit_expr(e);
                return;
            }
            syn::Stmt::Macro(m) => {
                if self.filter.is_dev_only_attrs(&m.attrs) {
                    return;
                }
                self.check_attrs(&m.attrs, None);
            }
        }
        syn::visit::visit_stmt(self, s);
    }
}

fn expr_attrs(expr: &syn::Expr) -> &[syn::Attribute] {
    match expr {
        syn::Expr::Array(e) => &e.attrs,
        syn::Expr::Assign(e) => &e.attrs,
        syn::Expr::Async(e) => &e.attrs,
        syn::Expr::Await(e) => &e.attrs,
        syn::Expr::Binary(e) => &e.attrs,
        syn::Expr::Block(e) => &e.attrs,
        syn::Expr::Break(e) => &e.attrs,
        syn::Expr::Call(e) => &e.attrs,
        syn::Expr::Cast(e) => &e.attrs,
        syn::Expr::Closure(e) => &e.attrs,
        syn::Expr::Const(e) => &e.attrs,
        syn::Expr::Continue(e) => &e.attrs,
        syn::Expr::Field(e) => &e.attrs,
        syn::Expr::ForLoop(e) => &e.attrs,
        syn::Expr::Group(e) => &e.attrs,
        syn::Expr::If(e) => &e.attrs,
        syn::Expr::Index(e) => &e.attrs,
        syn::Expr::Infer(e) => &e.attrs,
        syn::Expr::Let(e) => &e.attrs,
        syn::Expr::Lit(e) => &e.attrs,
        syn::Expr::Loop(e) => &e.attrs,
        syn::Expr::Macro(e) => &e.attrs,
        syn::Expr::Match(e) => &e.attrs,
        syn::Expr::MethodCall(e) => &e.attrs,
        syn::Expr::Paren(e) => &e.attrs,
        syn::Expr::Path(e) => &e.attrs,
        syn::Expr::Range(e) => &e.attrs,
        syn::Expr::RawAddr(e) => &e.attrs,
        syn::Expr::Reference(e) => &e.attrs,
        syn::Expr::Repeat(e) => &e.attrs,
        syn::Expr::Return(e) => &e.attrs,
        syn::Expr::Struct(e) => &e.attrs,
        syn::Expr::Try(e) => &e.attrs,
        syn::Expr::TryBlock(e) => &e.attrs,
        syn::Expr::Tuple(e) => &e.attrs,
        syn::Expr::Unary(e) => &e.attrs,
        syn::Expr::Unsafe(e) => &e.attrs,
        syn::Expr::While(e) => &e.attrs,
        syn::Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}

/// Extract production `dev_only_features` exclusion sites (`#[cfg(feature = "...")]`,
/// `#![cfg(feature = "...")]`) across a [`WorkspaceSourceCache`] as
/// [`crate::gate::NonAttrSuppressionSite`] entries with
/// [`crate::ledger::ApprovedSuppressionKind::DevOnlyFeature`].
///
/// Excludes test targets, `#[cfg(test)]` / `#[test]` items, negated
/// `#[cfg(not(feature = "..."))]` production guards, and `#[cfg_attr(...)]`
/// (which attaches an attribute without hiding the annotated production item).
pub fn extract_dev_only_feature_sites(
    cache: &WorkspaceSourceCache,
    filter: &ProductionFilter,
) -> Vec<crate::gate::NonAttrSuppressionSite> {
    if filter.dev_only_features().is_empty() {
        return Vec::new();
    }
    let test_only_filter = ProductionFilter::default();
    let test_only_context = TestContextIndex::from_cache(cache, &test_only_filter);
    let mut sites = Vec::new();

    for cached in cache.files() {
        if !cached.is_production_for(&test_only_filter)
            || test_only_context.is_test(&cached.relative_path)
        {
            continue;
        }
        let Some(ast) = cached.parsed() else {
            continue;
        };
        sites.extend(extract_dev_only_feature_sites_from_ast(
            &cached.relative_path,
            &ast,
            filter.dev_only_features(),
        ));
    }

    for skipped in cache.skipped_files() {
        if !matches!(skipped.reason, SkipReason::Generated) {
            continue;
        }
        if !test_only_filter
            .is_production_path_in_root(cache.workspace_root(), &skipped.relative_path)
            || test_only_context.is_test(&skipped.relative_path)
        {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&skipped.absolute_path) else {
            continue;
        };
        let Ok(ast) = crate::source::parse_source_snippet(&content) else {
            continue;
        };
        sites.extend(extract_dev_only_feature_sites_from_ast(
            &skipped.relative_path,
            &ast,
            filter.dev_only_features(),
        ));
    }

    sites.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.lint_or_feature.cmp(&b.lint_or_feature))
    });
    sites
}

/// Extract `DevOnlyFeature` suppression sites from a single already-parsed
/// [`syn::File`] AST, skipping `#[cfg(test)]` / `#[test]` contexts.
pub fn extract_dev_only_feature_sites_from_ast(
    path: &str,
    ast: &syn::File,
    dev_only_features: &BTreeSet<String>,
) -> Vec<crate::gate::NonAttrSuppressionSite> {
    if dev_only_features.is_empty() {
        return Vec::new();
    }
    let test_only_filter = ProductionFilter::default();
    let masked = test_only_filter.masked_ranges_for_file(ast);
    let mut visitor = DevOnlyFeatureVisitor {
        path,
        dev_only_features,
        test_only_filter,
        masked,
        sites: Vec::new(),
    };
    visitor.visit_file(ast);
    visitor.sites
}

struct DevOnlyFeatureVisitor<'a> {
    path: &'a str,
    dev_only_features: &'a BTreeSet<String>,
    test_only_filter: ProductionFilter,
    masked: Vec<(usize, usize)>,
    sites: Vec<crate::gate::NonAttrSuppressionSite>,
}

impl DevOnlyFeatureVisitor<'_> {
    fn is_span_masked(&self, span: proc_macro2::Span) -> bool {
        let range = span.byte_range();
        range_is_masked(&self.masked, range.start, range.end)
    }

    fn record_attrs(&mut self, attrs: &[syn::Attribute]) {
        for attr in attrs {
            if self.is_span_masked(attr.span()) {
                continue;
            }
            if !attr.path().is_ident("cfg") {
                continue;
            }
            let line = attr.span().start().line;
            let mut found = BTreeSet::new();
            if let Ok(meta) = attr.parse_args::<syn::Meta>() {
                collect_dev_features_in_meta(&meta, self.dev_only_features, &mut found);
            }
            for feat in found {
                self.sites.push(crate::gate::NonAttrSuppressionSite {
                    path: self.path.to_string(),
                    line,
                    kind: crate::ledger::ApprovedSuppressionKind::DevOnlyFeature,
                    lint_or_feature: feat,
                });
            }
        }
    }

    fn visit_attrs_and_walk(&mut self, attrs: &[syn::Attribute], walk: impl FnOnce(&mut Self)) {
        if self.test_only_filter.is_dev_only_attrs(attrs) {
            return;
        }
        self.record_attrs(attrs);
        walk(self);
    }
}

fn collect_dev_features_in_meta(
    meta: &syn::Meta,
    dev_only_features: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    match meta {
        syn::Meta::NameValue(nv) if nv.path.is_ident("feature") => {
            if let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
            {
                let val = s.value();
                if dev_only_features.contains(&val) {
                    out.insert(val);
                }
            }
        }
        syn::Meta::List(list) => {
            if list.path.is_ident("not") {
                return;
            }
            if let Ok(nested) = list.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            ) {
                for item in &nested {
                    collect_dev_features_in_meta(item, dev_only_features, out);
                }
            }
        }
        _ => {}
    }
}

impl<'ast> Visit<'ast> for DevOnlyFeatureVisitor<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        if self.test_only_filter.is_dev_only_attrs(&file.attrs) {
            return;
        }
        self.record_attrs(&file.attrs);
        syn::visit::visit_file(self, file);
    }

    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        if self.test_only_filter.is_dev_only_mod(i) {
            return;
        }
        self.record_attrs(&i.attrs);
        if let Some((_, ref items)) = i.content {
            for item in items {
                self.visit_item(item);
            }
        }
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_impl(v, i));
    }

    fn visit_item_trait(&mut self, i: &'ast syn::ItemTrait) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_trait(v, i));
    }

    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_fn(v, i));
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_impl_item_fn(v, i));
    }

    fn visit_trait_item_fn(&mut self, i: &'ast syn::TraitItemFn) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_trait_item_fn(v, i));
    }

    fn visit_item_const(&mut self, i: &'ast syn::ItemConst) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_const(v, i));
    }

    fn visit_item_static(&mut self, i: &'ast syn::ItemStatic) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_static(v, i));
    }

    fn visit_item_struct(&mut self, i: &'ast syn::ItemStruct) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_struct(v, i));
    }

    fn visit_item_enum(&mut self, i: &'ast syn::ItemEnum) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_enum(v, i));
    }

    fn visit_item_union(&mut self, i: &'ast syn::ItemUnion) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_union(v, i));
    }

    fn visit_item_type(&mut self, i: &'ast syn::ItemType) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_type(v, i));
    }

    fn visit_item_use(&mut self, i: &'ast syn::ItemUse) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_use(v, i));
    }

    fn visit_item_extern_crate(&mut self, i: &'ast syn::ItemExternCrate) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_extern_crate(v, i));
    }

    fn visit_item_foreign_mod(&mut self, i: &'ast syn::ItemForeignMod) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_foreign_mod(v, i));
    }

    fn visit_item_trait_alias(&mut self, i: &'ast syn::ItemTraitAlias) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_trait_alias(v, i));
    }

    fn visit_item_macro(&mut self, i: &'ast syn::ItemMacro) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_item_macro(v, i));
    }

    fn visit_foreign_item_fn(&mut self, i: &'ast syn::ForeignItemFn) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_foreign_item_fn(v, i));
    }

    fn visit_foreign_item_static(&mut self, i: &'ast syn::ForeignItemStatic) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_foreign_item_static(v, i));
    }

    fn visit_foreign_item_type(&mut self, i: &'ast syn::ForeignItemType) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_foreign_item_type(v, i));
    }

    fn visit_foreign_item_macro(&mut self, i: &'ast syn::ForeignItemMacro) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_foreign_item_macro(v, i));
    }

    fn visit_field(&mut self, f: &'ast syn::Field) {
        self.visit_attrs_and_walk(&f.attrs, |v| syn::visit::visit_field(v, f));
    }

    fn visit_field_value(&mut self, f: &'ast syn::FieldValue) {
        self.visit_attrs_and_walk(&f.attrs, |v| syn::visit::visit_field_value(v, f));
    }

    fn visit_field_pat(&mut self, f: &'ast syn::FieldPat) {
        self.visit_attrs_and_walk(&f.attrs, |v| syn::visit::visit_field_pat(v, f));
    }

    fn visit_pat_type(&mut self, p: &'ast syn::PatType) {
        self.visit_attrs_and_walk(&p.attrs, |v| syn::visit::visit_pat_type(v, p));
    }

    fn visit_receiver(&mut self, r: &'ast syn::Receiver) {
        self.visit_attrs_and_walk(&r.attrs, |v| syn::visit::visit_receiver(v, r));
    }

    fn visit_type_param(&mut self, p: &'ast syn::TypeParam) {
        self.visit_attrs_and_walk(&p.attrs, |v| syn::visit::visit_type_param(v, p));
    }

    fn visit_const_param(&mut self, p: &'ast syn::ConstParam) {
        self.visit_attrs_and_walk(&p.attrs, |v| syn::visit::visit_const_param(v, p));
    }

    fn visit_lifetime_param(&mut self, p: &'ast syn::LifetimeParam) {
        self.visit_attrs_and_walk(&p.attrs, |v| syn::visit::visit_lifetime_param(v, p));
    }

    fn visit_variant(&mut self, var: &'ast syn::Variant) {
        self.visit_attrs_and_walk(&var.attrs, |v| syn::visit::visit_variant(v, var));
    }

    fn visit_impl_item_const(&mut self, i: &'ast syn::ImplItemConst) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_impl_item_const(v, i));
    }

    fn visit_impl_item_type(&mut self, i: &'ast syn::ImplItemType) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_impl_item_type(v, i));
    }

    fn visit_impl_item_macro(&mut self, i: &'ast syn::ImplItemMacro) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_impl_item_macro(v, i));
    }

    fn visit_trait_item_const(&mut self, i: &'ast syn::TraitItemConst) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_trait_item_const(v, i));
    }

    fn visit_trait_item_type(&mut self, i: &'ast syn::TraitItemType) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_trait_item_type(v, i));
    }

    fn visit_trait_item_macro(&mut self, i: &'ast syn::TraitItemMacro) {
        self.visit_attrs_and_walk(&i.attrs, |v| syn::visit::visit_trait_item_macro(v, i));
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        self.visit_attrs_and_walk(&arm.attrs, |v| syn::visit::visit_arm(v, arm));
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        self.visit_attrs_and_walk(&local.attrs, |v| syn::visit::visit_local(v, local));
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        if self.is_span_masked(expr.span()) {
            return;
        }
        let attrs = expr_attrs(expr);
        if self.test_only_filter.is_dev_only_attrs(attrs) {
            return;
        }
        self.record_attrs(attrs);
        syn::visit::visit_expr(self, expr);
    }

    fn visit_stmt(&mut self, s: &'ast syn::Stmt) {
        match s {
            syn::Stmt::Local(l) => {
                self.visit_local(l);
                return;
            }
            syn::Stmt::Item(item) => {
                self.visit_item(item);
                return;
            }
            syn::Stmt::Expr(e, _) => {
                self.visit_expr(e);
                return;
            }
            syn::Stmt::Macro(m) => {
                if self.test_only_filter.is_dev_only_attrs(&m.attrs) {
                    return;
                }
                self.record_attrs(&m.attrs);
            }
        }
        syn::visit::visit_stmt(self, s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_suppressions_extract_allow_and_expect_and_exclude_cfg_test() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"#![allow(dead_code)]

#[allow(clippy::unwrap_used)]
pub fn risky() {}

#[expect(clippy::await_holding_lock, reason = "intentional")]
pub fn guarded() {}

#[allow(clippy::significant_drop_tightening)]
pub trait GuardedTrait {
    fn lock_op(&self);
}

#[cfg(test)]
mod tests {
    #[allow(clippy::unwrap_used)]
    fn test_only() {}
}
"#,
        )
        .unwrap();

        let cache = WorkspaceSourceCache::load_directory(dir.path());
        let before = cache.stats();
        let sites = extract_suppressions(&cache, &ProductionFilter::default());
        assert_eq!(cache.stats(), before, "T0 must not re-read or re-parse");

        assert_eq!(sites.len(), 4, "got sites: {sites:?}");
        assert_eq!(sites[0].lint, "dead_code");
        assert_eq!(sites[0].kind, SuppressionKind::Allow);
        assert!(!sites[0].is_hazard);
        assert_eq!(sites[1].lint, "clippy::unwrap_used");
        assert_eq!(sites[1].kind, SuppressionKind::Allow);
        assert!(sites[1].is_hazard);
        assert_eq!(sites[2].lint, "clippy::await_holding_lock");
        assert_eq!(sites[2].kind, SuppressionKind::Expect);
        assert!(sites[2].is_hazard);
        assert_eq!(sites[3].lint, "clippy::significant_drop_tightening");
        assert_eq!(sites[3].kind, SuppressionKind::Allow);
        assert_eq!(sites[3].scope, SuppressionScope::Impl);
        assert!(sites[3].is_hazard);
    }

    #[test]
    fn generated_marker_cannot_hide_hazard_suppressions() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/sneaky.rs"),
            r#"// @generated — attempt to bypass suppression audit
#[allow(clippy::await_holding_lock)]
pub async fn sneaky_lock() {}
"#,
        )
        .unwrap();

        let cache = WorkspaceSourceCache::load_directory(dir.path());
        assert_eq!(cache.skipped_files().len(), 1);
        assert_eq!(cache.skipped_files()[0].reason, SkipReason::Generated);

        let sites = extract_suppressions(&cache, &ProductionFilter::default());
        assert_eq!(sites.len(), 1, "got sites: {sites:?}");
        assert_eq!(sites[0].path, "src/sneaky.rs");
        assert_eq!(sites[0].lint, "clippy::await_holding_lock");
        assert!(sites[0].is_hazard);
    }

    #[test]
    fn canonical_suppressions_cover_cfg_attr_and_all_ast_nodes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"#[cfg_attr(all(), allow(clippy::unwrap_used))]
pub fn via_cfg_attr() {}

#[cfg_attr(unix, cfg_attr(all(), expect(clippy::await_holding_lock, reason = "nested")))]
pub fn via_nested_cfg_attr() {}

// Test-only cfg_attr must NOT be counted as a production suppression!
#[cfg_attr(test, allow(clippy::unwrap_used))]
pub fn test_only_cfg_attr() {}

#[allow(clippy::unwrap_used)]
pub const BAD_CONST: u32 = 1;

#[allow(clippy::unwrap_used)]
pub static BAD_STATIC: u32 = 2;

#[allow(clippy::restriction)]
pub struct Holder {
    #[allow(clippy::unwrap_used)]
    pub field: u32,
}

#[allow(clippy::nursery)]
pub enum Choice {
    #[allow(clippy::unwrap_used)]
    Var,
}

#[allow(clippy::unwrap_used)]
macro_rules! sneaky_mac { () => {}; }

pub trait MyTrait {
    #[allow(clippy::unwrap_used)]
    const TC: u32;
    #[allow(clippy::unwrap_used)]
    type TType;
}

impl MyTrait for Holder {
    #[allow(clippy::unwrap_used)]
    const TC: u32 = 1;
    #[allow(clippy::unwrap_used)]
    type TType = ();
}

pub fn match_and_expr(x: u32) -> u32 {
    #[allow(clippy::unwrap_used)]
    let y = x;
    let h = Holder {
        #[allow(clippy::unwrap_used)]
        field: y,
    };
    let Holder {
        #[allow(clippy::perf)]
        field: z,
    } = h;
    match z {
        #[allow(clippy::unwrap_used)]
        0 => {
            #[allow(clippy::unwrap_used)]
            { 1 }
        }
        _ => 2,
    }
}

extern "C" {
    #[allow(clippy::complexity)]
    fn ffi_probe();
}

impl Holder {
    pub fn with_params(
        #[allow(clippy::unwrap_used)] &self,
        #[allow(clippy::unwrap_used)] _arg: u32,
    ) {}
}

#[allow(clippy::unwrap_used)]
pub trait MyAlias = MyTrait;
"#,
        )
        .unwrap();

        let cache = WorkspaceSourceCache::load_directory(dir.path());
        let sites = extract_suppressions(&cache, &ProductionFilter::default());
        // Total expected production sites:
        // 1. cfg_attr(all(), allow(clippy::unwrap_used))
        // 2. nested cfg_attr expect(clippy::await_holding_lock)
        // 3. const
        // 4. static
        // 5. struct (clippy::restriction)
        // 6. field
        // 7. enum (clippy::nursery)
        // 8. variant
        // 9. macro_rules!
        // 10. trait const
        // 11. trait type
        // 12. impl const
        // 13. impl type
        // 14. let local
        // 15. struct-literal FieldValue
        // 16. struct-pattern FieldPat (clippy::perf)
        // 17. match arm
        // 18. block expr
        // 19. ForeignItemFn (clippy::complexity)
        // 20. Receiver param
        // 21. PatType param
        // 22. ItemTraitAlias
        assert_eq!(sites.len(), 22, "got sites: {sites:#?}");
        assert!(
            sites.iter().all(|s| s.is_hazard),
            "all sites must be hazard: {sites:#?}"
        );
        assert_eq!(
            sites
                .iter()
                .filter(|s| s.kind == SuppressionKind::Expect)
                .count(),
            1
        );
    }

    #[test]
    fn extract_dev_only_feature_sites_records_production_exclusions_only() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            r#"pub struct Cfg { pub a: u32 }

#[cfg(feature = "dev-helpers")]
pub fn hidden_prod_fn() {}

pub fn build_cfg() -> Cfg {
    Cfg {
        #[cfg(feature = "dev-helpers")]
        a: 1,
    }
}

// Negated `not(feature = ...)` ships in production — MUST NOT be flagged as dev-only exclusion.
#[cfg(not(feature = "dev-helpers"))]
pub fn prod_only_fn() {}

// `cfg_attr` attaches an attribute without hiding the item — MUST NOT be flagged as dev-only exclusion.
#[cfg_attr(feature = "dev-helpers", derive(Debug))]
pub struct PartialGate;

#[cfg(test)]
mod tests {
    #[cfg(feature = "dev-helpers")]
    fn inside_cfg_test_not_counted() {}
}
"#,
        )
        .unwrap();

        let filter = ProductionFilter::new(["dev-helpers"]);
        let cache = WorkspaceSourceCache::load_directory(dir.path());
        let sites = extract_dev_only_feature_sites(&cache, &filter);
        assert_eq!(sites.len(), 2, "got dev-only sites: {sites:#?}");
        assert!(sites.iter().all(|s| {
            s.kind == crate::ledger::ApprovedSuppressionKind::DevOnlyFeature
                && s.lint_or_feature == "dev-helpers"
                && s.path == "src/lib.rs"
        }));
    }
}
