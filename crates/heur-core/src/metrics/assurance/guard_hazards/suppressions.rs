//! Suppressed-site AST extraction for Guard Hazards.

use super::{match_target_lint, GuardHazardFinding, GuardHazardSuppression, SuppressionScope};
use std::path::{Path, PathBuf};
use syn::spanned::Spanned;
use syn::visit::Visit;

struct SuppressionVisitor<'a> {
    path: &'a str,
    scope_stack: Vec<SuppressionScope>,
    suppressions: Vec<GuardHazardSuppression>,
    filter: &'a crate::cfg::ProductionFilter,
    masked: Vec<(usize, usize)>,
}

impl<'a> SuppressionVisitor<'a> {
    fn current_scope(&self) -> SuppressionScope {
        self.scope_stack
            .last()
            .copied()
            .unwrap_or(SuppressionScope::File)
    }

    fn is_span_masked(&self, span: proc_macro2::Span) -> bool {
        let range = span.byte_range();
        crate::cfg::range_is_masked(&self.masked, range.start, range.end)
    }

    fn check_attr(&mut self, attr: &syn::Attribute, explicit_scope: Option<SuppressionScope>) {
        if !attr.path().is_ident("allow") || self.is_span_masked(attr.span()) {
            return;
        }

        let scope = explicit_scope.unwrap_or_else(|| self.current_scope());
        let line = attr.span().start().line;

        // discarded-error-ok: non-list or malformed #[allow(...)] syntax simply yields no suppression
        let _ = attr.parse_nested_meta(|meta| {
            let path_str = meta
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            if let Some((canonical_lint, _)) = match_target_lint(&path_str) {
                self.suppressions.push(GuardHazardSuppression {
                    path: self.path.to_string(),
                    line,
                    lint: canonical_lint.to_string(),
                    scope,
                });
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
}

impl<'ast, 'a> Visit<'ast> for SuppressionVisitor<'a> {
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

    fn visit_stmt(&mut self, s: &'ast syn::Stmt) {
        match s {
            syn::Stmt::Local(l) => {
                if self.filter.is_dev_only_attrs(&l.attrs) {
                    return;
                }
                self.check_attrs(&l.attrs, None);
            }
            syn::Stmt::Item(item) => {
                self.visit_item(item);
                return;
            }
            syn::Stmt::Expr(e, _) => {
                if self.is_span_masked(e.span()) {
                    return;
                }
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

/// Scan Rust source content for suppression attributes on the target lints,
/// excluding test-only code under the default [`crate::cfg::ProductionFilter`].
pub fn scan_suppressions_in_source(
    path: &str,
    content: &str,
) -> Result<Vec<GuardHazardSuppression>, syn::Error> {
    scan_suppressions_in_source_with_filter(path, content, &crate::cfg::ProductionFilter::default())
}

/// Scan Rust source content for suppression attributes on the target lints,
/// excluding code masked by `filter`.
pub fn scan_suppressions_in_source_with_filter(
    path: &str,
    content: &str,
    filter: &crate::cfg::ProductionFilter,
) -> Result<Vec<GuardHazardSuppression>, syn::Error> {
    let file = crate::source::parse_source_snippet(content)?;
    Ok(scan_suppressions_in_ast(path, &file, filter))
}

/// Scan an already-parsed [`syn::File`] AST for guard-hazard suppressions
/// without re-parsing.
pub fn scan_suppressions_in_ast(
    path: &str,
    file: &syn::File,
    filter: &crate::cfg::ProductionFilter,
) -> Vec<GuardHazardSuppression> {
    let masked = filter.masked_ranges_for_file(file);
    let mut visitor = SuppressionVisitor {
        path,
        scope_stack: vec![SuppressionScope::File],
        suppressions: Vec::new(),
        filter,
        masked,
    };
    visitor.visit_file(file);

    visitor.suppressions.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.lint.cmp(&b.lint))
    });

    visitor.suppressions
}

fn scan_path_suppressions(
    rel_path: &str,
    source_root: &Path,
    filter: &crate::cfg::ProductionFilter,
) -> Vec<GuardHazardSuppression> {
    let full_path = if Path::new(rel_path).is_absolute() {
        PathBuf::from(rel_path)
    } else {
        source_root.join(rel_path)
    };
    let Ok(content) = std::fs::read_to_string(&full_path) else {
        return Vec::new();
    };
    scan_suppressions_in_source_with_filter(rel_path, &content, filter).unwrap_or_default()
}

pub(super) fn collect_suppressions(
    paths: &[String],
    findings: &[GuardHazardFinding],
    source_root: &Path,
    filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
) -> Vec<GuardHazardSuppression> {
    let mut suppressions = Vec::new();
    for rel_path in paths {
        if !filter.is_production_path_in_root(source_root, rel_path)
            || test_context.is_test(rel_path)
        {
            continue;
        }
        suppressions.extend(scan_path_suppressions(rel_path, source_root, filter));
    }

    for f in findings {
        if paths.iter().any(|p| p == &f.path) {
            continue;
        }
        for s in scan_path_suppressions(&f.path, source_root, filter) {
            if !suppressions.contains(&s) {
                suppressions.push(s);
            }
        }
    }

    suppressions.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.lint.cmp(&b.lint))
    });
    suppressions
}

pub(super) fn collect_suppressions_in_cache(
    cache: &crate::source::WorkspaceSourceCache,
    paths: Option<&[String]>,
    findings: &[GuardHazardFinding],
    filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
) -> Vec<GuardHazardSuppression> {
    let mut suppressions = Vec::new();
    let mut seen_paths = std::collections::BTreeSet::new();
    let selected: Vec<&crate::source::CachedFile> = match paths {
        Some(list) => list.iter().filter_map(|p| cache.get(p)).collect(),
        None => cache.files().iter().collect(),
    };
    for cached in selected {
        if !cached.is_production_for(filter) || test_context.is_test(&cached.relative_path) {
            continue;
        }
        if !seen_paths.insert(cached.relative_path.clone()) {
            continue;
        }
        if let Some(ast) = cached.parsed() {
            suppressions.extend(scan_suppressions_in_ast(
                &cached.relative_path,
                &ast,
                filter,
            ));
        }
    }
    // Never let a `// @generated` marker hide `#[allow(...)]` guard-hazard
    // suppressions in a production workspace file — even when the file has no
    // findings/SLOC entry in `per_file` (so `paths` omits it on the CLI path).
    for skipped in cache.skipped_files() {
        if !matches!(skipped.reason, crate::source::SkipReason::Generated) {
            continue;
        }
        if !filter.is_production_path_in_root(cache.workspace_root(), &skipped.relative_path)
            || test_context.is_test(&skipped.relative_path)
        {
            continue;
        }
        if !seen_paths.insert(skipped.relative_path.clone()) {
            continue;
        }
        suppressions.extend(scan_path_suppressions(
            &skipped.relative_path,
            cache.workspace_root(),
            filter,
        ));
    }
    for f in findings {
        if !seen_paths.insert(f.path.clone()) {
            continue;
        }
        if let Some(ast) = cache.parsed(&f.path) {
            for s in scan_suppressions_in_ast(&f.path, &ast, filter) {
                if !suppressions.contains(&s) {
                    suppressions.push(s);
                }
            }
        } else {
            for s in scan_path_suppressions(&f.path, cache.workspace_root(), filter) {
                if !suppressions.contains(&s) {
                    suppressions.push(s);
                }
            }
        }
    }
    suppressions.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.lint.cmp(&b.lint))
    });
    suppressions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_marker_does_not_hide_guard_hazard_suppressions_in_cache() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/generated_lock.rs"),
            r#"// @generated
#[allow(clippy::await_holding_lock)]
pub async fn locked() {}
"#,
        )
        .unwrap();

        let cache = crate::source::WorkspaceSourceCache::load_directory(dir.path());
        let filter = crate::cfg::ProductionFilter::default();
        let test_context = crate::cfg::TestContextIndex::from_cache(&cache, &filter);
        let suppressions = collect_suppressions_in_cache(
            &cache,
            Some(&["src/unrelated.rs".to_string()]),
            &[],
            &filter,
            &test_context,
        );
        assert_eq!(suppressions.len(), 1, "got: {suppressions:?}");
        assert_eq!(suppressions[0].path, "src/generated_lock.rs");
        assert_eq!(suppressions[0].lint, "clippy::await_holding_lock");
    }
}
