//! Per-file and workspace structural-zone evaluation.

use super::extract::{
    extract_ast_references_with_filter, extract_source_references_with_filter, SourceReference,
};
use super::matching::matches_source_reference;
use super::{
    CompiledStructuralRule, StructuralConfig, StructuralCoverage, StructuralFileEntry,
    StructuralRuleCoverage, StructuralTaxonomyMetrics, StructuralViolationKind,
    StructuralZoneViolation, STRUCTURAL_SCHEMA_VERSION,
};
use crate::metrics::semantic::taxonomy::TaxonomyConfig;
use crate::report::finding::FindingScope;
use globset::Glob;
use std::collections::BTreeSet;

/// Result of evaluating a single file under structural rules.
#[derive(Debug, Clone)]
pub struct EvaluatedStructuralFile {
    pub path: String,
    pub violations: Vec<StructuralZoneViolation>,
    pub references: Vec<SourceReference>,
    pub imported_crates: BTreeSet<String>,
    pub matched_rules_count: usize,
    pub is_adapter_exempt: bool,
    matched_rule_indices: Vec<usize>,
    import_surface_rule_indices: Vec<usize>,
}

type PathSpecificity = (
    usize,
    usize,
    std::cmp::Reverse<usize>,
    usize,
    std::cmp::Reverse<usize>,
);

/// Evaluate structural rules against a single file.
pub fn evaluate_file(
    path: &str,
    src: &str,
    structural_cfg: &StructuralConfig,
    include_tests: bool,
) -> EvaluatedStructuralFile {
    let tracked_types = structural_cfg.tracked_type_identifiers();
    evaluate_file_with_tracked(path, src, structural_cfg, &tracked_types, include_tests)
}

/// Evaluate structural rules against a single file with precomputed tracked type identifiers.
pub fn evaluate_file_with_tracked(
    path: &str,
    src: &str,
    structural_cfg: &StructuralConfig,
    tracked_types: &BTreeSet<String>,
    include_tests: bool,
) -> EvaluatedStructuralFile {
    evaluate_file_with_tracked_and_filter(
        path,
        src,
        structural_cfg,
        tracked_types,
        include_tests,
        &crate::cfg::ProductionFilter::default(),
    )
}

/// Evaluate structural rules against a single file with precomputed tracked type
/// identifiers and an explicit [`crate::cfg::ProductionFilter`].
pub fn evaluate_file_with_tracked_and_filter(
    path: &str,
    src: &str,
    structural_cfg: &StructuralConfig,
    tracked_types: &BTreeSet<String>,
    include_tests: bool,
    filter: &crate::cfg::ProductionFilter,
) -> EvaluatedStructuralFile {
    let (refs, imported_crates) =
        extract_source_references_with_filter(src, include_tests, tracked_types, filter);
    evaluate_file_from_refs(path, refs, imported_crates, structural_cfg)
}

/// Evaluate structural rules using an already-parsed [`syn::File`] AST
/// (zero re-parsing).
pub fn evaluate_file_with_tracked_ast_and_filter(
    path: &str,
    ast: &syn::File,
    structural_cfg: &StructuralConfig,
    tracked_types: &BTreeSet<String>,
    include_tests: bool,
    filter: &crate::cfg::ProductionFilter,
) -> EvaluatedStructuralFile {
    let (refs, imported_crates) =
        extract_ast_references_with_filter(ast, include_tests, tracked_types, filter);
    evaluate_file_from_refs(path, refs, imported_crates, structural_cfg)
}

fn evaluate_file_from_refs(
    path: &str,
    refs: Vec<SourceReference>,
    imported_crates: BTreeSet<String>,
    structural_cfg: &StructuralConfig,
) -> EvaluatedStructuralFile {
    let path = crate::path_identity::normalize(path);
    let mut matched_rules_count = 0;
    let mut is_adapter_exempt = false;
    let mut matched_rule_indices = Vec::new();
    let mut import_surface_rule_indices = Vec::new();
    let mut candidate_violations = Vec::new();

    for (index, rule) in structural_cfg.rules.iter().enumerate() {
        if !rule.path_glob_set.is_match(&path) {
            continue;
        }
        matched_rules_count += 1;
        matched_rule_indices.push(index);
        if refs.iter().any(|r| {
            rule.disallowed_imports
                .iter()
                .any(|disallowed| matches_source_reference(r, disallowed))
        }) {
            import_surface_rule_indices.push(index);
        }
        if rule
            .exempt_path_glob_set
            .as_ref()
            .is_some_and(|exempt_set| exempt_set.is_match(&path))
        {
            is_adapter_exempt = true;
            continue;
        }
        collect_rule_candidate_violations(&path, rule, &refs, &mut candidate_violations);
    }

    let violations = deduplicate_line_violations(candidate_violations);
    EvaluatedStructuralFile {
        path,
        violations,
        references: refs,
        imported_crates,
        matched_rules_count,
        is_adapter_exempt,
        matched_rule_indices,
        import_surface_rule_indices,
    }
}

fn collect_rule_candidate_violations(
    path: &str,
    rule: &CompiledStructuralRule,
    refs: &[SourceReference],
    out: &mut Vec<(PathSpecificity, Vec<String>, StructuralZoneViolation)>,
) {
    let rule_spec = best_matching_rule_specificity(rule, path);
    for r in refs {
        let ref_segs = canonical_reference_segments(&r.path);
        for disallowed in &rule.disallowed_imports {
            if !matches_source_reference(r, disallowed) {
                continue;
            }
            let is_allowed = rule
                .allowed_imports
                .iter()
                .any(|allowed| matches_source_reference(r, allowed));
            if is_allowed {
                continue;
            }
            out.push((
                rule_spec,
                ref_segs.clone(),
                StructuralZoneViolation {
                    scope: r.scope,
                    path: path.to_string(),
                    line: r.line,
                    zone: rule.name.clone(),
                    rule: rule.name.clone(),
                    disallowed_import: disallowed.clone(),
                    matched_reference: r.statement.clone(),
                    kind: r.kind,
                },
            ));
        }
    }
}

fn deduplicate_line_violations(
    mut candidate_violations: Vec<(PathSpecificity, Vec<String>, StructuralZoneViolation)>,
) -> Vec<StructuralZoneViolation> {
    candidate_violations.sort_by(|(spec_a, _, a), (spec_b, _, b)| {
        a.line
            .cmp(&b.line)
            .then_with(|| spec_b.cmp(spec_a))
            .then_with(|| {
                import_pattern_specificity(&b.disallowed_import)
                    .cmp(&import_pattern_specificity(&a.disallowed_import))
            })
            .then_with(|| violation_kind_rank(a.kind).cmp(&violation_kind_rank(b.kind)))
            .then_with(|| b.matched_reference.len().cmp(&a.matched_reference.len()))
            .then_with(|| a.zone.cmp(&b.zone))
            .then_with(|| a.rule.cmp(&b.rule))
            .then_with(|| a.disallowed_import.cmp(&b.disallowed_import))
            .then_with(|| a.matched_reference.cmp(&b.matched_reference))
    });
    let mut violations = Vec::new();
    let mut current_line: Option<usize> = None;
    let mut accepted_on_line: Vec<Vec<String>> = Vec::new();
    for (_, segs, violation) in candidate_violations {
        if current_line != Some(violation.line) {
            current_line = Some(violation.line);
            accepted_on_line.clear();
        }
        if accepted_on_line
            .iter()
            .any(|prev| references_overlap_on_line(prev, &segs))
        {
            continue;
        }
        accepted_on_line.push(segs);
        violations.push(violation);
    }
    violations
}

fn best_matching_rule_specificity(rule: &CompiledStructuralRule, path: &str) -> PathSpecificity {
    rule.raw_path_globs
        .iter()
        .filter(|pat| rule_raw_glob_matches(pat, path))
        .map(|pat| crate::metrics::semantic::taxonomy::path_specificity(pat))
        .max()
        .unwrap_or((
            0,
            0,
            std::cmp::Reverse(usize::MAX),
            0,
            std::cmp::Reverse(usize::MAX),
        ))
}

fn rule_raw_glob_matches(pat: &str, path: &str) -> bool {
    if let Ok(glob) = Glob::new(pat) {
        if glob.compile_matcher().is_match(path) {
            return true;
        }
    }
    if !pat.starts_with("**/") && !pat.starts_with('/') {
        if let Ok(glob) = Glob::new(&format!("**/{pat}")) {
            if glob.compile_matcher().is_match(path) {
                return true;
            }
        }
    } else if let Some(stripped) = pat.strip_prefix("**/") {
        if let Ok(glob) = Glob::new(stripped) {
            if glob.compile_matcher().is_match(path) {
                return true;
            }
        }
    }
    false
}

fn import_pattern_specificity(pattern: &str) -> (usize, std::cmp::Reverse<usize>, bool, usize) {
    let trimmed = pattern.trim();
    let is_root = trimmed.starts_with("::");
    let norm = trimmed.strip_prefix("::").unwrap_or(trimmed);
    let segs: Vec<&str> = norm
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let fixed_segments = segs.iter().filter(|s| !s.contains('*')).count();
    let wildcard_segments = segs.len().saturating_sub(fixed_segments);
    let literal_bytes = norm.bytes().filter(|&b| b != b'*').count();
    (
        fixed_segments,
        std::cmp::Reverse(wildcard_segments),
        is_root,
        literal_bytes,
    )
}

fn violation_kind_rank(kind: StructuralViolationKind) -> u8 {
    match kind {
        StructuralViolationKind::UseImport => 0,
        StructuralViolationKind::QualifiedPath => 1,
    }
}

fn canonical_reference_segments(path: &str) -> Vec<String> {
    let trimmed = path.trim().trim_start_matches("::");
    let mut segs: Vec<String> = trimmed
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if matches!(
        segs.first().map(String::as_str),
        Some("crate" | "super" | "self")
    ) {
        segs.remove(0);
    }
    segs
}

fn references_overlap_on_line(a: &[String], b: &[String]) -> bool {
    if a.is_empty() || b.is_empty() {
        return a == b;
    }
    a.starts_with(b)
        || b.starts_with(a)
        || (a.len() == 1 && b.iter().any(|s| s == &a[0]))
        || (b.len() == 1 && a.iter().any(|s| s == &b[0]))
}

/// Evaluate structural zones and boundary violations for a set of source files.
pub fn evaluate_structural_analysis(
    sources: &[(String, String)],
    structural_cfg: &StructuralConfig,
    taxonomy_cfg: &TaxonomyConfig,
    include_tests: bool,
) -> StructuralTaxonomyMetrics {
    evaluate_structural_analysis_with_filter(
        sources,
        structural_cfg,
        taxonomy_cfg,
        include_tests,
        &crate::cfg::ProductionFilter::default(),
    )
}

/// Evaluate structural zones and boundary violations honoring `filter`.
pub fn evaluate_structural_analysis_with_filter(
    sources: &[(String, String)],
    structural_cfg: &StructuralConfig,
    taxonomy_cfg: &TaxonomyConfig,
    include_tests: bool,
    filter: &crate::cfg::ProductionFilter,
) -> StructuralTaxonomyMetrics {
    let mut all_violations = Vec::new();
    let mut per_file = Vec::new();

    let tracked_types = structural_cfg.tracked_type_identifiers();
    let mut coverage = CoverageTracker::new(structural_cfg.rules.len());
    let test_context = crate::cfg::TestContextIndex::from_sources_with_filter(
        sources.iter().map(|(p, s)| (p.as_str(), s.as_str())),
        filter,
    );

    for (path, src) in sources {
        if !include_tests && test_context.is_test(path) {
            continue;
        }
        let mut evaluated = evaluate_file_with_tracked_and_filter(
            path,
            src,
            structural_cfg,
            &tracked_types,
            include_tests,
            filter,
        );
        coverage.record(&evaluated);
        if test_context.is_test(path) {
            for reference in &mut evaluated.references {
                reference.scope = FindingScope::Test;
            }
            for violation in &mut evaluated.violations {
                violation.scope = FindingScope::Test;
            }
        }
        let expected_zone = taxonomy_cfg
            .expected_for_with_glob(path)
            .0
            .into_iter()
            .next();
        let observed_zones = infer_observed_zones(&evaluated.references);
        all_violations.extend(evaluated.violations.iter().cloned());
        per_file.push(StructuralFileEntry {
            path: path.clone(),
            expected_zone,
            observed_zones,
            violation_count: evaluated.violations.len(),
            violations: evaluated.violations.clone(),
            imported_crates: evaluated.imported_crates.iter().cloned().collect(),
            adapter_exempt: evaluated.is_adapter_exempt,
        });
    }

    let files_with_violations = per_file.iter().filter(|f| f.violation_count > 0).count();
    StructuralTaxonomyMetrics {
        schema_version: STRUCTURAL_SCHEMA_VERSION,
        total_violations: all_violations.len(),
        files_with_violations,
        violations: all_violations,
        per_file,
        coverage: Some(coverage.finish(structural_cfg)),
    }
}

/// Evaluate structural zones using pre-parsed ASTs from [`WorkspaceSourceCache`]
/// (zero extra reads or parses).
pub fn evaluate_structural_analysis_with_cache(
    kept_files: &[&crate::source::CachedFile],
    structural_cfg: &StructuralConfig,
    taxonomy_cfg: &TaxonomyConfig,
    include_tests: bool,
    filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
) -> StructuralTaxonomyMetrics {
    let mut all_violations = Vec::new();
    let mut per_file = Vec::new();

    let tracked_types = structural_cfg.tracked_type_identifiers();
    let mut coverage = CoverageTracker::new(structural_cfg.rules.len());

    for cached in kept_files {
        let path = &cached.relative_path;
        if !include_tests && test_context.is_test(path) {
            continue;
        }
        let Some(ast) = cached.parsed() else {
            continue;
        };
        let mut evaluated = evaluate_file_with_tracked_ast_and_filter(
            path,
            &ast,
            structural_cfg,
            &tracked_types,
            include_tests,
            filter,
        );
        coverage.record(&evaluated);
        if test_context.is_test(path) {
            for reference in &mut evaluated.references {
                reference.scope = FindingScope::Test;
            }
            for violation in &mut evaluated.violations {
                violation.scope = FindingScope::Test;
            }
        }
        let expected_zone = taxonomy_cfg
            .expected_for_with_glob(path)
            .0
            .into_iter()
            .next();
        let observed_zones = infer_observed_zones(&evaluated.references);
        all_violations.extend(evaluated.violations.iter().cloned());
        per_file.push(StructuralFileEntry {
            path: path.clone(),
            expected_zone,
            observed_zones,
            violation_count: evaluated.violations.len(),
            violations: evaluated.violations.clone(),
            imported_crates: evaluated.imported_crates.iter().cloned().collect(),
            adapter_exempt: evaluated.is_adapter_exempt,
        });
    }

    let files_with_violations = per_file.iter().filter(|f| f.violation_count > 0).count();
    StructuralTaxonomyMetrics {
        schema_version: STRUCTURAL_SCHEMA_VERSION,
        total_violations: all_violations.len(),
        files_with_violations,
        violations: all_violations,
        per_file,
        coverage: Some(coverage.finish(structural_cfg)),
    }
}

struct CoverageTracker {
    scanned_paths: BTreeSet<String>,
    unpoliced: BTreeSet<String>,
    matched_paths: Vec<BTreeSet<String>>,
    import_surface_paths: Vec<BTreeSet<String>>,
}

impl CoverageTracker {
    fn new(rule_count: usize) -> Self {
        Self {
            scanned_paths: BTreeSet::new(),
            unpoliced: BTreeSet::new(),
            matched_paths: vec![BTreeSet::new(); rule_count],
            import_surface_paths: vec![BTreeSet::new(); rule_count],
        }
    }

    fn record(&mut self, evaluated: &EvaluatedStructuralFile) {
        self.scanned_paths.insert(evaluated.path.clone());
        if evaluated.matched_rule_indices.is_empty() {
            self.unpoliced.insert(evaluated.path.clone());
        }
        for &index in &evaluated.matched_rule_indices {
            self.matched_paths[index].insert(evaluated.path.clone());
        }
        for &index in &evaluated.import_surface_rule_indices {
            self.import_surface_paths[index].insert(evaluated.path.clone());
        }
    }

    fn finish(self, cfg: &StructuralConfig) -> StructuralCoverage {
        StructuralCoverage {
            rule_source: cfg.rule_source,
            files_scanned: self.scanned_paths.len(),
            unpoliced: self.unpoliced.into_iter().collect(),
            per_rule: cfg
                .rules
                .iter()
                .enumerate()
                .map(|(index, rule)| StructuralRuleCoverage {
                    rule: rule.name.clone(),
                    files_matched: self.matched_paths[index].len(),
                    files_with_disallowed_imports: self.import_surface_paths[index].len(),
                })
                .collect(),
        }
    }
}

fn infer_observed_zones(refs: &[SourceReference]) -> Vec<String> {
    let mut observed_zones = BTreeSet::new();
    for r in refs {
        if r.path.starts_with("rusqlite") || r.path.contains("::store") || r.path.contains("::db") {
            observed_zones.insert("storage".to_string());
        } else if r.path.starts_with("ratatui")
            || r.path.starts_with("crossterm")
            || r.path.contains("::tui")
        {
            observed_zones.insert("ui".to_string());
        } else if r.path.contains("::model") || r.path.contains("::domain") {
            observed_zones.insert("authority".to_string());
        } else if r.path.starts_with("serde")
            || r.path.contains("::mcp")
            || r.path.contains("::rpc")
        {
            observed_zones.insert("protocol".to_string());
        }
    }
    observed_zones.into_iter().collect()
}
