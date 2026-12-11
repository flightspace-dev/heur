//! Entrypoints, lifecycle, and workspace aggregation for Error Swallowing (ESPEI).

use super::inference::LocalTypeInfo;
use super::patterns::{comment_has_reason, comment_matches_marker, line_comment};
use super::type_index::{extract_pat_ident, OkMethodIndex};
use super::{
    ErrorHandlingKind, ErrorSiteFinding, ErrorSwallowingMetrics, FileErrorSwallowingMetrics,
    FnErrorMetrics,
};
use crate::metrics::assurance::AssuranceConfig;

/// Built-in ESPEI numerator weight for unacknowledged poisoned-lock recovery.
const DEFAULT_POISON_BYPASS_WEIGHT: f64 = 3.0;
use proc_macro2::Span;
use std::collections::HashMap;
use std::path::Path;
use syn::spanned::Spanned;
use syn::visit::Visit;

/// Analyze Rust source code text and return file-level error swallowing metrics using default configuration.
pub fn analyze_source(path: &str, content: &str) -> Result<FileErrorSwallowingMetrics, syn::Error> {
    let default_config = AssuranceConfig::default();
    analyze_source_with_config(path, content, &default_config)
}

/// Analyze Rust source code text and return file-level error swallowing metrics using explicit configuration.
pub fn analyze_source_with_config(
    path: &str,
    content: &str,
    config: &AssuranceConfig,
) -> Result<FileErrorSwallowingMetrics, syn::Error> {
    let file = crate::source::parse_source_snippet(content)?;
    let local_index = OkMethodIndex::from_file(Path::new(path), &file);
    Ok(analyze_parsed_file_with_config(
        path,
        content,
        &file,
        config,
        &local_index,
        None,
    ))
}

pub(super) fn analyze_parsed_file_with_config(
    path: &str,
    content: &str,
    file: &syn::File,
    config: &AssuranceConfig,
    local_index: &OkMethodIndex,
    workspace_index: Option<&OkMethodIndex>,
) -> FileErrorSwallowingMetrics {
    let filter = config.production_filter();
    let masked = filter.masked_ranges_for_file(file);
    let mut visitor = ErrorSwallowingVisitor {
        path: path.to_string(),
        test_depth: 0,
        impl_self_stack: Vec::new(),
        fn_stack: Vec::new(),
        fn_metrics: Vec::new(),
        all_findings: Vec::new(),
        config,
        source_lines: content.lines().collect(),
        local_index,
        workspace_index,
        statement_reason: false,
        filter,
        masked,
    };
    visitor.visit_file(file);

    let total_functions = visitor.fn_metrics.len();
    let count_kind = |kind| {
        visitor
            .all_findings
            .iter()
            .filter(|f| f.kind == kind)
            .count()
    };
    let (mean_espei, max_espei) = if total_functions == 0 {
        (0.0, 0.0)
    } else {
        let sum: f64 = visitor.fn_metrics.iter().map(|f| f.espei).sum();
        let max: f64 = visitor
            .fn_metrics
            .iter()
            .map(|f| f.espei)
            .fold(0.0, f64::max);
        (sum / total_functions as f64, max)
    };

    FileErrorSwallowingMetrics {
        path: path.to_string(),
        total_functions,
        total_error_sites: visitor.all_findings.len(),
        swallowed_count: count_kind(ErrorHandlingKind::Swallowed),
        acknowledged_count: count_kind(ErrorHandlingKind::Acknowledged),
        panic_count: count_kind(ErrorHandlingKind::Panic),
        poison_bypass_count: count_kind(ErrorHandlingKind::PoisonBypass),
        blind_default_count: count_kind(ErrorHandlingKind::BlindDefault),
        handled_count: count_kind(ErrorHandlingKind::Handled),
        mean_espei,
        max_espei,
        functions: visitor.fn_metrics,
        findings: visitor.all_findings,
    }
}

/// Analyze a list of source files relative to `source_root` and aggregate results using default or workspace configuration.
pub fn analyze_paths(paths: &[String], source_root: &Path) -> ErrorSwallowingMetrics {
    let config = AssuranceConfig::default();
    analyze_paths_with_config(paths, source_root, &config)
}

/// Analyze a list of source files relative to `source_root` and aggregate results using explicit configuration.
pub fn analyze_paths_with_config(
    paths: &[String],
    source_root: &Path,
    config: &AssuranceConfig,
) -> ErrorSwallowingMetrics {
    let mut parsed_files: Vec<(&String, String, syn::File)> = Vec::new();

    let filter = config.production_filter();
    let test_context =
        crate::cfg::TestContextIndex::for_paths_with_filter(paths, source_root, &filter);
    for rel_path in paths {
        if !filter.is_production_path_in_root(source_root, rel_path)
            || test_context.is_test(rel_path)
        {
            continue;
        }
        let full_path = if Path::new(rel_path).is_absolute() {
            Path::new(rel_path).to_path_buf()
        } else {
            source_root.join(rel_path)
        };
        if let Ok(content) = std::fs::read_to_string(&full_path) {
            if let Ok(file) = crate::source::parse_source_snippet(&content) {
                parsed_files.push((rel_path, content, file));
            }
        }
    }

    let workspace_index = OkMethodIndex::from_files(
        parsed_files
            .iter()
            .map(|(rel_path, _, f)| (Path::new(rel_path.as_str()), f)),
    );

    let mut per_file = Vec::new();
    let mut all_functions = Vec::new();
    for (rel_path, content, file) in &parsed_files {
        let local_index = OkMethodIndex::from_file(Path::new(rel_path.as_str()), file);
        let file_metrics = analyze_parsed_file_with_config(
            rel_path,
            content,
            file,
            config,
            &local_index,
            Some(&workspace_index),
        );
        if file_metrics.total_functions > 0 {
            all_functions.extend(file_metrics.functions.clone());
            per_file.push(file_metrics);
        }
    }

    aggregate_workspace_metrics(per_file, all_functions, DEFAULT_POISON_BYPASS_WEIGHT)
}

/// Analyze cached workspace files without redundant disk reads or `syn::parse_file` calls.
pub fn analyze_cache_with_config(
    cache: &crate::source::WorkspaceSourceCache,
    paths: Option<&[String]>,
    config: &AssuranceConfig,
    test_context: &crate::cfg::TestContextIndex,
) -> ErrorSwallowingMetrics {
    let filter = config.production_filter();
    let selected: Vec<&crate::source::CachedFile> = match paths {
        Some(list) => list.iter().filter_map(|p| cache.get(p)).collect(),
        None => cache.files().iter().collect(),
    };
    let parsed_files: Vec<(&str, &str, std::sync::Arc<syn::File>)> = selected
        .into_iter()
        .filter(|c| c.is_production_for(&filter) && !test_context.is_test(&c.relative_path))
        .filter_map(|c| Some((c.relative_path.as_str(), c.source_str(), c.parsed()?)))
        .collect();

    let workspace_index = OkMethodIndex::from_files(
        parsed_files
            .iter()
            .map(|(rel_path, _, f)| (Path::new(*rel_path), f.as_ref())),
    );

    let mut per_file = Vec::new();
    let mut all_functions = Vec::new();
    for (rel_path, content, file) in &parsed_files {
        let local_index = OkMethodIndex::from_file(Path::new(*rel_path), file);
        let file_metrics = analyze_parsed_file_with_config(
            rel_path,
            content,
            file,
            config,
            &local_index,
            Some(&workspace_index),
        );
        if file_metrics.total_functions > 0 {
            all_functions.extend(file_metrics.functions.clone());
            per_file.push(file_metrics);
        }
    }

    aggregate_workspace_metrics(per_file, all_functions, DEFAULT_POISON_BYPASS_WEIGHT)
}

fn aggregate_workspace_metrics(
    mut per_file: Vec<FileErrorSwallowingMetrics>,
    all_functions: Vec<FnErrorMetrics>,
    poison_bypass_weight: f64,
) -> ErrorSwallowingMetrics {
    per_file.sort_by(|a, b| {
        b.max_espei
            .partial_cmp(&a.max_espei)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });

    let total_functions: usize = per_file.iter().map(|f| f.total_functions).sum();
    let poison_bypass_count = per_file.iter().map(|f| f.poison_bypass_count).sum();
    let (mean_espei, max_espei) = if total_functions == 0 {
        (0.0, 0.0)
    } else {
        let sum: f64 = all_functions.iter().map(|f| f.espei).sum();
        let max: f64 = all_functions.iter().map(|f| f.espei).fold(0.0, f64::max);
        (sum / total_functions as f64, max)
    };

    let mut hotspots: Vec<FnErrorMetrics> = all_functions
        .into_iter()
        .filter(|f| f.espei > 0.0 || f.total_sites > 0)
        .collect();
    hotspots.sort_by(|a, b| {
        b.espei
            .partial_cmp(&a.espei)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.swallowed.cmp(&a.swallowed))
            .then_with(|| b.panic.cmp(&a.panic))
            .then_with(|| b.total_sites.cmp(&a.total_sites))
            .then_with(|| a.name.cmp(&b.name))
    });
    hotspots.truncate(10);

    ErrorSwallowingMetrics {
        poison_bypass_weight: (poison_bypass_count > 0).then_some(poison_bypass_weight),
        total_functions,
        total_error_sites: per_file.iter().map(|f| f.total_error_sites).sum(),
        swallowed_count: per_file.iter().map(|f| f.swallowed_count).sum(),
        acknowledged_count: per_file.iter().map(|f| f.acknowledged_count).sum(),
        panic_count: per_file.iter().map(|f| f.panic_count).sum(),
        poison_bypass_count,
        blind_default_count: per_file.iter().map(|f| f.blind_default_count).sum(),
        handled_count: per_file.iter().map(|f| f.handled_count).sum(),
        mean_espei,
        max_espei,
        per_file,
        hotspots,
    }
}

pub(super) struct FnContext {
    pub(super) name: String,
    pub(super) line: usize,
    pub(super) sites: Vec<ErrorSiteFinding>,
    pub(super) local_types: HashMap<String, LocalTypeInfo>,
}

pub(super) struct ErrorSwallowingVisitor<'a> {
    pub(super) path: String,
    pub(super) test_depth: usize,
    pub(super) impl_self_stack: Vec<String>,
    pub(super) fn_stack: Vec<FnContext>,
    pub(super) fn_metrics: Vec<FnErrorMetrics>,
    pub(super) all_findings: Vec<ErrorSiteFinding>,
    pub(super) config: &'a AssuranceConfig,
    pub(super) source_lines: Vec<&'a str>,
    pub(super) local_index: &'a OkMethodIndex,
    pub(super) workspace_index: Option<&'a OkMethodIndex>,
    pub(super) statement_reason: bool,
    pub(super) filter: crate::cfg::ProductionFilter,
    pub(super) masked: Vec<(usize, usize)>,
}

impl<'a> ErrorSwallowingVisitor<'a> {
    pub(super) fn is_in_test(&self) -> bool {
        self.test_depth > 0
    }

    pub(super) fn is_span_masked(&self, span: Span) -> bool {
        let range = span.byte_range();
        crate::cfg::range_is_masked(&self.masked, range.start, range.end)
    }

    fn enter_fn(&mut self, name: String, line: usize, sig: &syn::Signature) {
        let mut local_types = HashMap::new();
        for arg in &sig.inputs {
            match arg {
                syn::FnArg::Receiver(_) => {
                    if let Some(self_ty) = self.current_self_type().map(str::to_string) {
                        let is_non_result = !self.is_result_type_name(&self_ty);
                        local_types.insert(
                            "self".to_string(),
                            LocalTypeInfo {
                                type_name: Some(self_ty),
                                is_non_result,
                            },
                        );
                    }
                }
                syn::FnArg::Typed(pat_type) => {
                    if let Some(ident) = extract_pat_ident(&pat_type.pat) {
                        let (is_non_result, type_name) = self.classify_syn_type(&pat_type.ty);
                        local_types.insert(
                            ident,
                            LocalTypeInfo {
                                type_name,
                                is_non_result,
                            },
                        );
                    }
                }
            }
        }
        self.fn_stack.push(FnContext {
            name,
            line,
            sites: Vec::new(),
            local_types,
        });
    }

    pub(super) fn set_local_type(&mut self, ident: String, info: Option<LocalTypeInfo>) {
        let Some(ctx) = self.fn_stack.last_mut() else {
            return;
        };
        match info {
            Some(v) => {
                ctx.local_types.insert(ident, v);
            }
            None => {
                ctx.local_types.remove(&ident);
            }
        }
    }

    fn exit_fn(&mut self) {
        let Some(ctx) = self.fn_stack.pop() else {
            return;
        };
        let mut swallowed = 0;
        let mut acknowledged = 0;
        let mut panic = 0;
        let mut poison_bypass = 0;
        let mut blind_default = 0;
        let mut handled = 0;

        for s in &ctx.sites {
            match s.kind {
                ErrorHandlingKind::Swallowed => swallowed += 1,
                ErrorHandlingKind::Acknowledged => acknowledged += 1,
                ErrorHandlingKind::PoisonBypass => poison_bypass += 1,
                ErrorHandlingKind::Panic => panic += 1,
                ErrorHandlingKind::BlindDefault => blind_default += 1,
                ErrorHandlingKind::Handled => handled += 1,
            }
        }

        let total_sites = ctx.sites.len();
        let numerator = 3.0 * (swallowed as f64)
            + 2.0 * (panic as f64)
            + DEFAULT_POISON_BYPASS_WEIGHT * poison_bypass as f64;
        let denominator = 1.0
            + (handled as f64)
            + (swallowed as f64)
            + (panic as f64)
            + (blind_default as f64)
            + (acknowledged as f64)
            + poison_bypass as f64;
        let espei = numerator / denominator;

        self.fn_metrics.push(FnErrorMetrics {
            path: self.path.clone(),
            name: ctx.name,
            line: ctx.line,
            swallowed,
            acknowledged,
            panic,
            poison_bypass,
            blind_default,
            handled,
            total_sites,
            espei,
        });
        self.all_findings.extend(ctx.sites);
    }

    pub(super) fn has_justification(&self, local: &syn::Local) -> bool {
        self.has_reason(
            local.let_token.span.start().line,
            local.semi_token.span.end(),
            &local.attrs,
        )
    }

    pub(super) fn has_reason(
        &self,
        line: usize,
        end: proc_macro2::LineColumn,
        attrs: &[syn::Attribute],
    ) -> bool {
        self.check_adjacent_comments(line, end, attrs, |comments| {
            comment_has_reason(comments)
                || comment_matches_marker(comments, &self.config.justification_comment_markers)
        })
    }

    pub(super) fn has_configured_marker_reason(
        &self,
        line: usize,
        end: proc_macro2::LineColumn,
        attrs: &[syn::Attribute],
    ) -> bool {
        if self.config.justification_comment_markers.is_empty() {
            return false;
        }
        self.check_adjacent_comments(line, end, attrs, |comments| {
            comment_matches_marker(comments, &self.config.justification_comment_markers)
        })
    }

    fn check_adjacent_comments(
        &self,
        line: usize,
        end: proc_macro2::LineColumn,
        attrs: &[syn::Attribute],
        predicate: impl Fn(&[&str]) -> bool,
    ) -> bool {
        if let Some(comment) = self
            .source_lines
            .get(end.line.saturating_sub(1))
            .and_then(|src| src.get(end.column..))
            .and_then(|tail| line_comment(tail.trim_start()))
        {
            if predicate(&[comment]) {
                return true;
            }
        }

        let attribute_lines: Vec<_> = attrs
            .iter()
            .filter_map(|attr| {
                let span = attr.span();
                self.source_lines
                    .get(span.start().line.saturating_sub(1))
                    .filter(|line| line.trim_start().starts_with("#["))
                    .map(|_| span.start().line..=span.end().line)
            })
            .collect();
        let mut comments = Vec::new();
        for (index, source_line) in self.source_lines
            [..line.saturating_sub(1).min(self.source_lines.len())]
            .iter()
            .enumerate()
            .rev()
        {
            if source_line.trim().is_empty() {
                break;
            }
            if attribute_lines
                .iter()
                .any(|range| range.contains(&(index + 1)))
            {
                continue;
            }
            let Some(comment) = line_comment(source_line.trim_start()) else {
                break;
            };
            comments.push(comment);
        }
        predicate(&comments)
    }

    pub(super) fn record_poison(&mut self, span: Span) {
        let kind = if self.statement_reason {
            ErrorHandlingKind::Acknowledged
        } else {
            ErrorHandlingKind::PoisonBypass
        };
        self.record_site(
            span,
            kind,
            "poisoned lock guard recovered via into_inner".into(),
        );
    }

    pub(super) fn record_site(&mut self, span: Span, kind: ErrorHandlingKind, detail: String) {
        if self.is_in_test() || self.is_span_masked(span) {
            return;
        }
        let line = span.start().line;
        let fn_name = self
            .fn_stack
            .last()
            .map(|c| c.name.clone())
            .unwrap_or_else(|| "<anonymous>".to_string());
        let finding = ErrorSiteFinding {
            path: self.path.clone(),
            line,
            fn_name,
            kind,
            detail,
        };
        if let Some(ctx) = self.fn_stack.last_mut() {
            ctx.sites.push(finding);
        } else {
            self.all_findings.push(finding);
        }
    }

    pub(super) fn with_fn_scope(
        &mut self,
        attrs: &[syn::Attribute],
        sig: Option<&syn::Signature>,
        walk: impl FnOnce(&mut Self),
    ) {
        let is_test = self.filter.is_dev_only_attrs(attrs);
        if is_test {
            self.test_depth += 1;
        }
        if !self.is_in_test() {
            if let Some(sig) = sig {
                let name = sig.ident.to_string();
                let line = sig.ident.span().start().line;
                self.enter_fn(name, line, sig);
                walk(self);
                self.exit_fn();
            } else {
                walk(self);
            }
        } else {
            walk(self);
        }
        if is_test {
            self.test_depth -= 1;
        }
    }
}
