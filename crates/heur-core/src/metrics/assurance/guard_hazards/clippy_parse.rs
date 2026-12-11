//! Clippy JSON parsing and enclosing-function attribution for Guard Hazards.

use super::{match_target_lint, GuardHazardFinding, GuardHazardSeverity, GUARD_HAZARD_LINTS};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use syn::spanned::Spanned;
use syn::visit::Visit;

#[derive(Deserialize)]
struct RawRecord {
    reason: Option<String>,
    message: Option<RawMessage>,
}

#[derive(Deserialize)]
struct RawMessage {
    code: Option<RawCode>,
    spans: Option<Vec<RawSpan>>,
}

#[derive(Deserialize)]
struct RawCode {
    code: Option<String>,
}

#[derive(Deserialize)]
struct RawSpan {
    file_name: Option<String>,
    line_start: Option<usize>,
    column_start: Option<usize>,
    byte_start: Option<usize>,
    is_primary: Option<bool>,
}

#[derive(Debug, Clone)]
struct FnSpan {
    name: String,
    start_line: usize,
    start_col: usize,
    end_line: usize,
    end_col: usize,
}

struct FnCollector {
    fns: Vec<FnSpan>,
}

impl FnCollector {
    fn push_span(&mut self, ident: &syn::Ident, span: proc_macro2::Span) {
        self.fns.push(FnSpan {
            name: ident.to_string(),
            start_line: span.start().line,
            start_col: span.start().column + 1,
            end_line: span.end().line,
            end_col: span.end().column + 1,
        });
    }
}

impl<'ast> Visit<'ast> for FnCollector {
    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        self.push_span(&i.sig.ident, i.span());
        syn::visit::visit_item_fn(self, i);
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        self.push_span(&i.sig.ident, i.span());
        syn::visit::visit_impl_item_fn(self, i);
    }

    fn visit_trait_item_fn(&mut self, i: &'ast syn::TraitItemFn) {
        self.push_span(&i.sig.ident, i.span());
        syn::visit::visit_trait_item_fn(self, i);
    }
}

/// Find the enclosing function name for a target line in an AST.
pub fn find_enclosing_fn(file: &syn::File, target_line: usize) -> String {
    find_enclosing_fn_at(file, target_line, None)
}

fn tightest_span_at_col(fns: &[FnSpan], target_line: usize, col: usize) -> Option<&FnSpan> {
    fns.iter()
        .filter(|span| {
            (span.start_line, span.start_col) <= (target_line, col)
                && (target_line, col) <= (span.end_line, span.end_col)
        })
        .min_by_key(|span| {
            (
                span.end_line.saturating_sub(span.start_line),
                span.end_col.saturating_sub(span.start_col),
            )
        })
}

fn tightest_span_at_line(fns: &[FnSpan], target_line: usize) -> Option<&FnSpan> {
    fns.iter()
        .filter(|span| span.start_line <= target_line && target_line <= span.end_line)
        .min_by_key(|span| span.end_line.saturating_sub(span.start_line))
}

fn find_enclosing_fn_at(file: &syn::File, target_line: usize, target_col: Option<usize>) -> String {
    let mut collector = FnCollector { fns: Vec::new() };
    collector.visit_file(file);

    // When a column is known, prefer the tightest function containing
    // `(target_line, target_col)` so multiple functions on one line resolve accurately.
    if let Some(col) = target_col {
        if let Some(found) = tightest_span_at_col(&collector.fns, target_line, col) {
            return found.name.clone();
        }
    }

    tightest_span_at_line(&collector.fns, target_line)
        .map(|f| f.name.clone())
        .unwrap_or_else(|| "<item>".to_string())
}

/// Return all guard-hazard lint names that did not appear in any `compiler-message`
/// record in the given Clippy JSON stream.
pub fn missing_guard_hazard_lints(json_content: &str) -> Vec<&'static str> {
    let mut seen: HashSet<&'static str> = HashSet::new();
    for line in json_content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(record) = serde_json::from_str::<RawRecord>(line) else {
            continue;
        };
        if record.reason.as_deref() != Some("compiler-message") {
            continue;
        }
        let Some(code_str) = record.message.and_then(|m| m.code).and_then(|c| c.code) else {
            continue;
        };
        if let Some((canonical_lint, _)) = match_target_lint(&code_str) {
            seen.insert(canonical_lint);
        }
    }
    GUARD_HAZARD_LINTS
        .iter()
        .copied()
        .filter(|lint| !seen.contains(lint))
        .collect()
}

pub(super) struct ParsedGuardHazard {
    pub(super) finding: GuardHazardFinding,
    pub(super) column: Option<usize>,
    pub(super) byte_start: Option<usize>,
}

struct ExtractedRecord {
    canonical_lint: &'static str,
    severity: GuardHazardSeverity,
    full_path: PathBuf,
    rel_path: String,
    line_num: usize,
    col_opt: Option<usize>,
    byte_start_opt: Option<usize>,
}

fn extract_record(line_idx: usize, line: &str, source_root: &Path) -> Option<ExtractedRecord> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let record = match serde_json::from_str::<RawRecord>(line) {
        Ok(r) => r,
        Err(err) => {
            eprintln!(
                "heur: assurance guard-hazards: malformed JSON line {}: {err}",
                line_idx + 1
            );
            return None;
        }
    };
    if record.reason.as_deref() != Some("compiler-message") {
        return None;
    }
    let msg = record.message?;
    let code_str = msg.code?.code?;
    let (canonical_lint, severity) = match_target_lint(&code_str)?;

    let spans = msg.spans.unwrap_or_default();
    let primary_span = spans
        .iter()
        .find(|s| s.is_primary == Some(true))
        .or_else(|| spans.first());

    let (file_name, line_num, col_opt, byte_start_opt) = match primary_span {
        Some(s) => (
            s.file_name.clone().unwrap_or_default(),
            s.line_start.unwrap_or(1),
            s.column_start,
            s.byte_start,
        ),
        None => ("<unknown>".to_string(), 1, None, None),
    };

    let full_path = if Path::new(&file_name).is_absolute() {
        PathBuf::from(&file_name)
    } else {
        source_root.join(&file_name)
    };
    let rel_path = full_path
        .strip_prefix(source_root)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or(file_name);

    Some(ExtractedRecord {
        canonical_lint,
        severity,
        full_path,
        rel_path,
        line_num,
        col_opt,
        byte_start_opt,
    })
}

fn resolve_enclosing_fn(
    full_path: &Path,
    line_num: usize,
    col_opt: Option<usize>,
    parsed_file_cache: &mut HashMap<PathBuf, Option<syn::File>>,
) -> String {
    if !full_path.is_file() {
        return "<item>".to_string();
    }
    let file_opt = parsed_file_cache
        .entry(full_path.to_path_buf())
        .or_insert_with(|| match std::fs::read_to_string(full_path) {
            Ok(src) => match crate::source::parse_source_snippet(&src) {
                Ok(file) => Some(file),
                Err(err) => {
                    eprintln!(
                        "heur: guard-hazards: failed to parse source {}: {err}",
                        full_path.display()
                    );
                    None
                }
            },
            Err(err) => {
                eprintln!(
                    "heur: guard-hazards: failed to parse source {}: {err}",
                    full_path.display()
                );
                None
            }
        });
    match file_opt {
        Some(file) => find_enclosing_fn_at(file, line_num, col_opt),
        None => "<item>".to_string(),
    }
}

/// Parse clippy JSON lines into active guard hazard findings.
pub fn parse_clippy_diagnostics(json_content: &str, source_root: &Path) -> Vec<GuardHazardFinding> {
    parse_clippy_diagnostics_detailed(json_content, source_root)
        .into_iter()
        .map(|entry| entry.finding)
        .collect()
}

pub(super) fn parse_clippy_diagnostics_detailed(
    json_content: &str,
    source_root: &Path,
) -> Vec<ParsedGuardHazard> {
    parse_clippy_diagnostics_detailed_inner(json_content, source_root, None)
}

pub(super) fn parse_clippy_diagnostics_detailed_in_cache(
    json_content: &str,
    cache: &crate::source::WorkspaceSourceCache,
) -> Vec<ParsedGuardHazard> {
    parse_clippy_diagnostics_detailed_inner(json_content, cache.workspace_root(), Some(cache))
}

fn parse_clippy_diagnostics_detailed_inner(
    json_content: &str,
    source_root: &Path,
    cache: Option<&crate::source::WorkspaceSourceCache>,
) -> Vec<ParsedGuardHazard> {
    let mut findings = Vec::new();
    let mut seen_sites: HashSet<(String, String, usize, usize)> = HashSet::new();
    let mut parsed_file_cache: HashMap<PathBuf, Option<syn::File>> = HashMap::new();

    for (line_idx, line) in json_content.lines().enumerate() {
        let Some(rec) = extract_record(line_idx, line, source_root) else {
            continue;
        };
        let col_num = rec.col_opt.unwrap_or(1);
        if !seen_sites.insert((
            rec.canonical_lint.to_string(),
            rec.rel_path.clone(),
            rec.line_num,
            col_num,
        )) {
            continue;
        }
        let fn_name = if let Some(ast) = cache.and_then(|c| c.parsed(&rec.rel_path)) {
            find_enclosing_fn_at(&ast, rec.line_num, rec.col_opt)
        } else {
            resolve_enclosing_fn(
                &rec.full_path,
                rec.line_num,
                rec.col_opt,
                &mut parsed_file_cache,
            )
        };
        findings.push(ParsedGuardHazard {
            finding: GuardHazardFinding {
                path: rec.rel_path,
                line: rec.line_num,
                fn_name,
                lint: rec.canonical_lint.to_string(),
                severity: rec.severity,
            },
            column: rec.col_opt,
            byte_start: rec.byte_start_opt,
        });
    }

    findings.sort_by(|a, b| {
        a.finding
            .path
            .cmp(&b.finding.path)
            .then_with(|| a.finding.line.cmp(&b.finding.line))
            .then_with(|| a.column.cmp(&b.column))
            .then_with(|| a.finding.lint.cmp(&b.finding.lint))
    });

    findings
}
