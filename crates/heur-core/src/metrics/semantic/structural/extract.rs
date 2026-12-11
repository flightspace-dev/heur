//! AST-based and fallback text-based extraction of imports and qualified path references.

use super::matching::matches_disallowed_import;
use super::StructuralViolationKind;
use crate::report::finding::FindingScope;
use std::collections::BTreeSet;
use syn::spanned::Spanned;
use syn::visit::Visit;

/// Extracted reference from source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReference {
    pub scope: FindingScope,
    pub path: String,
    pub line: usize,
    pub kind: StructuralViolationKind,
    pub statement: String,
    pub is_local_module: bool,
}

impl SourceReference {
    pub fn matches_pattern(&self, pattern: &str) -> bool {
        let pat_clean = pattern.trim();
        if pat_clean.starts_with("::") && self.is_local_module {
            return false;
        }
        matches_disallowed_import(&self.path, pattern)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SingleSegmentPolicy {
    CaptureIfTracked,
    RequireMultiSegment,
}

/// AST visitor to extract imports and qualified path calls.
pub struct AstReferenceExtractor<'a> {
    pub references: Vec<SourceReference>,
    pub imported_crates: BTreeSet<String>,
    pub local_modules: BTreeSet<String>,
    tracked_types: &'a BTreeSet<String>,
    test_chunks: crate::metrics::semantic::taxonomy::TestChunkMap,
    include_tests: bool,
}

impl<'a> AstReferenceExtractor<'a> {
    pub fn new(include_tests: bool, tracked_types: &'a BTreeSet<String>) -> Self {
        Self {
            references: Vec::new(),
            imported_crates: BTreeSet::new(),
            local_modules: BTreeSet::new(),
            tracked_types,
            test_chunks: Default::default(),
            include_tests,
        }
    }

    fn scope(&self, span: proc_macro2::Span) -> FindingScope {
        let range = span.byte_range();
        FindingScope::from_test_context(self.test_chunks.covers_bytes(range.start, range.end))
    }

    fn is_in_test(&self, span: proc_macro2::Span) -> bool {
        !self.include_tests && self.scope(span) == FindingScope::Test
    }

    pub fn collect_local_modules(&mut self, file: &syn::File) {
        self.collect_local_modules_with_filter(file, &crate::cfg::ProductionFilter::default());
    }

    pub fn collect_local_modules_with_filter(
        &mut self,
        file: &syn::File,
        filter: &crate::cfg::ProductionFilter,
    ) {
        self.test_chunks.byte_ranges = filter.masked_ranges_for_file(file);
        struct ModCollector<'m> {
            mods: &'m mut BTreeSet<String>,
        }
        impl<'m, 'ast> Visit<'ast> for ModCollector<'m> {
            fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
                self.mods.insert(i.ident.to_string());
                syn::visit::visit_item_mod(self, i);
            }
        }
        let mut collector = ModCollector {
            mods: &mut self.local_modules,
        };
        collector.visit_file(file);
    }

    fn is_local(&self, first_seg: &str, has_leading_colon: bool) -> bool {
        if has_leading_colon {
            false
        } else if matches!(first_seg, "crate" | "super" | "self") {
            true
        } else {
            self.local_modules.contains(first_seg)
        }
    }

    fn push_reference(
        &mut self,
        span: proc_macro2::Span,
        raw_path: String,
        first_seg: &str,
        has_leading_colon: bool,
        kind: StructuralViolationKind,
        statement: String,
    ) {
        let is_local = self.is_local(first_seg, has_leading_colon);
        if !is_local && !first_seg.is_empty() {
            self.imported_crates.insert(first_seg.to_string());
        }
        let path = if has_leading_colon {
            format!("::{raw_path}")
        } else {
            raw_path
        };
        self.references.push(SourceReference {
            scope: self.scope(span),
            path,
            line: span.start().line,
            kind,
            statement,
            is_local_module: is_local,
        });
    }

    fn record_syn_path(
        &mut self,
        path: &syn::Path,
        span: proc_macro2::Span,
        policy: SingleSegmentPolicy,
        format_stmt: fn(&str) -> String,
    ) {
        let p = path_to_string(path);
        let should_capture = path.segments.len() >= 2
            || (policy == SingleSegmentPolicy::CaptureIfTracked
                && path.segments.len() == 1
                && self.tracked_types.contains(&p));
        if !should_capture {
            return;
        }
        let first_seg = path
            .segments
            .first()
            .map(|s| s.ident.to_string())
            .unwrap_or_default();
        let stmt = format_stmt(&p);
        self.push_reference(
            span,
            p,
            &first_seg,
            path.leading_colon.is_some(),
            StructuralViolationKind::QualifiedPath,
            stmt,
        );
    }
}

fn stmt_identity(p: &str) -> String {
    p.to_string()
}

fn stmt_impl(p: &str) -> String {
    format!("impl {p}")
}

fn stmt_macro(p: &str) -> String {
    format!("{p}!")
}

impl<'a, 'ast> Visit<'ast> for AstReferenceExtractor<'a> {
    fn visit_attribute(&mut self, _i: &'ast syn::Attribute) {}

    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        self.local_modules.insert(i.ident.to_string());
        syn::visit::visit_item_mod(self, i);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        if self.is_in_test(item.span()) {
            return;
        }
        let mut paths = Vec::new();
        flatten_use_tree(&item.tree, &mut Vec::new(), &mut paths);
        let has_leading_colon = item.leading_colon.is_some();
        for p in paths {
            let first_seg = p.split("::").next().unwrap_or("").to_string();
            let stmt = if has_leading_colon {
                format!("use ::{p};")
            } else {
                format!("use {p};")
            };
            self.push_reference(
                item.span(),
                p,
                &first_seg,
                has_leading_colon,
                StructuralViolationKind::UseImport,
                stmt,
            );
        }
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        if self.is_in_test(i.span()) {
            return;
        }
        if let Some((_, ref trait_path, _)) = i.trait_ {
            self.record_syn_path(
                trait_path,
                i.span(),
                SingleSegmentPolicy::CaptureIfTracked,
                stmt_impl,
            );
        }
        syn::visit::visit_item_impl(self, i);
    }

    fn visit_trait_bound(&mut self, i: &'ast syn::TraitBound) {
        if self.is_in_test(i.span()) {
            return;
        }
        self.record_syn_path(
            &i.path,
            i.span(),
            SingleSegmentPolicy::CaptureIfTracked,
            stmt_identity,
        );
        syn::visit::visit_trait_bound(self, i);
    }

    fn visit_expr_path(&mut self, i: &'ast syn::ExprPath) {
        if self.is_in_test(i.span()) {
            return;
        }
        self.record_syn_path(
            &i.path,
            i.span(),
            SingleSegmentPolicy::CaptureIfTracked,
            stmt_identity,
        );
        syn::visit::visit_expr_path(self, i);
    }

    fn visit_type_path(&mut self, i: &'ast syn::TypePath) {
        if self.is_in_test(i.span()) {
            return;
        }
        self.record_syn_path(
            &i.path,
            i.span(),
            SingleSegmentPolicy::CaptureIfTracked,
            stmt_identity,
        );
        syn::visit::visit_type_path(self, i);
    }

    fn visit_macro(&mut self, i: &'ast syn::Macro) {
        if self.is_in_test(i.span()) {
            return;
        }
        self.record_syn_path(
            &i.path,
            i.span(),
            SingleSegmentPolicy::RequireMultiSegment,
            stmt_macro,
        );
        syn::visit::visit_macro(self, i);
    }
}

fn path_to_string(p: &syn::Path) -> String {
    p.segments
        .iter()
        .map(|seg| seg.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn flatten_use_tree(tree: &syn::UseTree, prefix: &mut Vec<String>, out: &mut Vec<String>) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            flatten_use_tree(&p.tree, prefix, out);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            prefix.push(n.ident.to_string());
            out.push(prefix.join("::"));
            prefix.pop();
        }
        syn::UseTree::Rename(r) => {
            prefix.push(r.ident.to_string());
            out.push(prefix.join("::"));
            prefix.pop();
        }
        syn::UseTree::Glob(_) => {
            prefix.push("*".to_string());
            out.push(prefix.join("::"));
            prefix.pop();
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                flatten_use_tree(item, prefix, out);
            }
        }
    }
}

/// Extract references from source code using syn AST, with fallback scanner.
pub fn extract_source_references(
    source: &str,
    include_tests: bool,
    tracked_types: &BTreeSet<String>,
) -> (Vec<SourceReference>, BTreeSet<String>) {
    extract_source_references_with_filter(
        source,
        include_tests,
        tracked_types,
        &crate::cfg::ProductionFilter::default(),
    )
}

/// Extract references from source code honoring `filter` (`dev_only_features`
/// and test predicates).
pub fn extract_source_references_with_filter(
    source: &str,
    include_tests: bool,
    tracked_types: &BTreeSet<String>,
    filter: &crate::cfg::ProductionFilter,
) -> (Vec<SourceReference>, BTreeSet<String>) {
    if let Ok(file) = crate::source::parse_source_snippet(source) {
        extract_ast_references_with_filter(&file, include_tests, tracked_types, filter)
    } else {
        extract_references_fallback(source, include_tests, tracked_types)
    }
}

/// Extract references directly from an already-parsed [`syn::File`] AST
/// without re-parsing.
pub fn extract_ast_references_with_filter(
    file: &syn::File,
    include_tests: bool,
    tracked_types: &BTreeSet<String>,
    filter: &crate::cfg::ProductionFilter,
) -> (Vec<SourceReference>, BTreeSet<String>) {
    let mut extractor = AstReferenceExtractor::new(include_tests, tracked_types);
    extractor.collect_local_modules_with_filter(file, filter);
    extractor.visit_file(file);
    (extractor.references, extractor.imported_crates)
}

fn collect_fallback_local_modules(source: &str) -> BTreeSet<String> {
    let mut local_modules = BTreeSet::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if !trimmed.starts_with("mod ") && !trimmed.starts_with("pub mod ") {
            continue;
        }
        let rest = trimmed
            .trim_start_matches("pub ")
            .trim_start_matches("mod ")
            .trim();
        if let Some(ident) = rest.split([';', '{', ' ']).next() {
            let clean = ident.trim();
            if !clean.is_empty() {
                local_modules.insert(clean.to_string());
            }
        }
    }
    local_modules
}

fn fallback_is_local(
    first_seg: &str,
    has_leading_colon: bool,
    local_modules: &BTreeSet<String>,
) -> bool {
    let is_local_prefix = matches!(first_seg, "crate" | "super" | "self");
    !has_leading_colon && (is_local_prefix || local_modules.contains(first_seg))
}

fn extract_fallback_use(
    trimmed: &str,
    line_num: usize,
    scope: FindingScope,
    local_modules: &BTreeSet<String>,
    refs: &mut Vec<SourceReference>,
    crates: &mut BTreeSet<String>,
) {
    let use_part = trimmed
        .trim_start_matches("pub ")
        .trim_start_matches("use ")
        .trim_end_matches(';')
        .trim();
    let has_leading_colon = use_part.starts_with("::");
    let norm_use = use_part.strip_prefix("::").unwrap_or(use_part);
    let first_seg = norm_use.split([':', '{']).next().unwrap_or("").trim();
    let is_local = fallback_is_local(first_seg, has_leading_colon, local_modules);
    if (!is_local || has_leading_colon) && !first_seg.is_empty() {
        crates.insert(first_seg.to_string());
    }
    refs.push(SourceReference {
        scope,
        path: use_part.to_string(),
        line: line_num,
        kind: StructuralViolationKind::UseImport,
        statement: trimmed.to_string(),
        is_local_module: is_local,
    });
}

fn extract_fallback_impl(
    trimmed: &str,
    line_num: usize,
    scope: FindingScope,
    local_modules: &BTreeSet<String>,
    tracked_types: &BTreeSet<String>,
    refs: &mut Vec<SourceReference>,
    crates: &mut BTreeSet<String>,
) {
    let after_impl = trimmed.trim_start_matches("impl ").trim();
    let Some(trait_part) = after_impl.split(" for ").next() else {
        return;
    };
    let trait_clean = trait_part.split('<').next().unwrap_or(trait_part).trim();
    if trait_clean.is_empty()
        || (!trait_clean.contains("::") && !tracked_types.contains(trait_clean))
    {
        return;
    }
    let has_leading_colon = trait_clean.starts_with("::");
    let norm_trait = trait_clean.strip_prefix("::").unwrap_or(trait_clean);
    let first_seg = norm_trait.split("::").next().unwrap_or("").trim();
    let is_local = fallback_is_local(first_seg, has_leading_colon, local_modules);
    if (!is_local || has_leading_colon) && !first_seg.is_empty() {
        crates.insert(first_seg.to_string());
    }
    refs.push(SourceReference {
        scope,
        path: trait_clean.to_string(),
        line: line_num,
        kind: StructuralViolationKind::QualifiedPath,
        statement: trimmed.to_string(),
        is_local_module: is_local,
    });
}

/// Fallback text-based reference extraction when `syn::parse_file` fails.
fn extract_references_fallback(
    source: &str,
    include_tests: bool,
    tracked_types: &BTreeSet<String>,
) -> (Vec<SourceReference>, BTreeSet<String>) {
    let mut refs = Vec::new();
    let mut crates = BTreeSet::new();
    let local_modules = collect_fallback_local_modules(source);
    let test_chunks = crate::metrics::semantic::taxonomy::extract_test_chunk_ranges(source);

    for (line_idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let line_num = line_idx + 1;
        let scope = FindingScope::from_test_context(
            test_chunks.covers_function(line_num as u32, line_num as u32),
        );
        if !include_tests && scope == FindingScope::Test {
            continue;
        }
        if trimmed.starts_with("use ") || trimmed.starts_with("pub use ") {
            extract_fallback_use(
                trimmed,
                line_num,
                scope,
                &local_modules,
                &mut refs,
                &mut crates,
            );
        } else if trimmed.starts_with("impl ") && trimmed.contains(" for ") {
            extract_fallback_impl(
                trimmed,
                line_num,
                scope,
                &local_modules,
                tracked_types,
                &mut refs,
                &mut crates,
            );
        } else {
            for target_type in tracked_types {
                if trimmed.contains(target_type) {
                    refs.push(SourceReference {
                        scope,
                        path: target_type.clone(),
                        line: line_num,
                        kind: StructuralViolationKind::QualifiedPath,
                        statement: trimmed.to_string(),
                        is_local_module: local_modules.contains(target_type),
                    });
                }
            }
        }
    }

    (refs, crates)
}
