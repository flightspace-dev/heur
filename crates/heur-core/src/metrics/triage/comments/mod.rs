//! Comment-contract analysis for the advisory triage layer.
//!
//! This module deliberately does not emit findings. It extracts comments
//! from Rust source, scores normative contract vocabulary, and returns
//! evidence-bearing per-file measurements for the `comment_contract_risk`
//! review-risk lane. Missing source or configuration never blocks a scan.

mod config;
mod extract;

pub use config::ConfigError;
pub use extract::{extract_comments, extract_comments_with_ast, extract_comments_with_filter};

use extract::count_term;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const COMMENTS_TOML_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MIN_SLOC: u64 = 50;

const DEFAULT_TERMS: &[&str] = &["must", "idempotent", "atomic", "never", "invariant"];

/// Syntactic kind of an extracted Rust comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommentKind {
    Line,
    Block,
    Doc,
}

/// One source comment and its inclusive, one-based line span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommentSpan {
    pub kind: CommentKind,
    pub text: String,
    pub start_line: u32,
    pub end_line: u32,
}

/// Comment grades are independent from the P1-P5 semantic/review priorities.
/// `S` means suppressed: the source is tiny or the evidence is too weak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommentGradeLabel {
    A,
    B,
    C,
    D,
    S,
}

/// Inclusive line span for a matched contract term.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentLineSpan {
    pub start_line: u32,
    pub end_line: u32,
}

/// Compact evidence for one normative term.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentTermEvidence {
    pub term: String,
    pub count: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spans: Vec<CommentLineSpan>,
}

/// Per-file grade readout attached to `metrics.triage.per_file[]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommentGrade {
    pub grade: CommentGradeLabel,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpretation: Option<String>,
    #[serde(default)]
    pub suppressed: bool,
    #[serde(default)]
    pub contract_term_hits: u64,
    #[serde(default)]
    pub contract_density: f64,
    #[serde(default)]
    pub comment_count: u64,
    #[serde(default)]
    pub doc_comment_count: u64,
    #[serde(default)]
    pub inline_comment_count: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<CommentTermEvidence>,
}

/// Values consumed by the lane projection and JSON advisory fields.
#[derive(Debug, Clone)]
pub struct FileCommentMetrics {
    pub contract_risk: f64,
    pub drift_risk: f64,
    pub noise_watch: f64,
    pub grade: CommentGrade,
}

#[derive(Debug, Clone)]
struct TermRule {
    term: String,
    weight: f64,
}

/// Configurable scorer. Defaults are useful without a config file; a
/// consumer may override term weights, grading thresholds, and the peer
/// classes that receive authority-surface context weighting.
#[derive(Debug, Clone)]
pub struct CommentAnalyzer {
    terms: Vec<TermRule>,
    doc_weight: f64,
    inline_weight: f64,
    context_multiplier: f64,
    context_peer_classes: BTreeSet<String>,
    min_sloc: u64,
    min_evidence_hits: u64,
    grade_a_density: f64,
    grade_b_density: f64,
    grade_c_density: f64,
}

impl Default for CommentAnalyzer {
    fn default() -> Self {
        Self {
            terms: DEFAULT_TERMS
                .iter()
                .map(|term| TermRule {
                    term: (*term).to_string(),
                    weight: 1.0,
                })
                .collect(),
            doc_weight: 1.25,
            inline_weight: 1.0,
            context_multiplier: 1.5,
            context_peer_classes: ["authority", "store", "protocol"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            min_sloc: DEFAULT_MIN_SLOC,
            min_evidence_hits: 2,
            grade_a_density: 30.0,
            grade_b_density: 15.0,
            grade_c_density: 5.0,
        }
    }
}

impl CommentAnalyzer {
    #[cfg(test)]
    fn analyse(&self, source: &str) -> FileCommentAnalysis {
        self.analyse_with_filter(source, &crate::cfg::ProductionFilter::default())
    }

    fn analyse_with_filter(
        &self,
        source: &str,
        filter: &crate::cfg::ProductionFilter,
    ) -> FileCommentAnalysis {
        let comments = extract_comments_with_filter(source, filter);
        self.analyse_comments(&comments)
    }

    fn analyse_with_ast(
        &self,
        source: &str,
        ast: &syn::File,
        filter: &crate::cfg::ProductionFilter,
    ) -> FileCommentAnalysis {
        let comments = extract_comments_with_ast(source, ast, filter);
        self.analyse_comments(&comments)
    }

    fn analyse_comments(&self, comments: &[CommentSpan]) -> FileCommentAnalysis {
        let mut hits: BTreeMap<String, TermAccumulator> = BTreeMap::new();
        let mut weighted_hits = 0.0;
        let mut raw_hits = 0_u64;
        let mut doc_comment_count = 0_u64;
        let mut inline_comment_count = 0_u64;
        let mut comment_lines = 0_u64;
        let mut contract_comment_count = 0_u64;

        for comment in comments {
            let kind_weight = if comment.kind == CommentKind::Doc {
                doc_comment_count += 1;
                self.doc_weight
            } else {
                inline_comment_count += 1;
                self.inline_weight
            };
            comment_lines += u64::from(comment.end_line - comment.start_line + 1);
            let mut comment_has_term = false;
            for rule in &self.terms {
                let count = count_term(&comment.text, &rule.term) as u64;
                if count == 0 {
                    continue;
                }
                comment_has_term = true;
                raw_hits += count;
                weighted_hits += count as f64 * rule.weight * kind_weight;
                let entry = hits.entry(rule.term.clone()).or_default();
                entry.count += count;
                entry.spans.insert((comment.start_line, comment.end_line));
            }
            if comment_has_term {
                contract_comment_count += 1;
            }
        }

        FileCommentAnalysis {
            comment_count: comments.len() as u64,
            doc_comment_count,
            inline_comment_count,
            comment_lines,
            contract_comment_count,
            raw_hits,
            weighted_hits,
            hits,
        }
    }

    fn classify_grade(
        &self,
        sloc: u64,
        raw_hits: u64,
        contextual: bool,
        density: f64,
    ) -> (CommentGradeLabel, String, bool) {
        if sloc < self.min_sloc {
            return (
                CommentGradeLabel::S,
                format!("suppressed: {sloc} SLOC is below {}", self.min_sloc),
                true,
            );
        }
        if raw_hits < self.min_evidence_hits {
            return (
                CommentGradeLabel::S,
                format!("suppressed: {raw_hits} contract-term hit(s) is weak evidence"),
                true,
            );
        }
        if contextual && density >= self.grade_a_density {
            (
                CommentGradeLabel::A,
                "high contract density on an authority/store/protocol peer surface".into(),
                false,
            )
        } else if density >= self.grade_b_density {
            (
                CommentGradeLabel::B,
                "moderate contract-term density".into(),
                false,
            )
        } else if density >= self.grade_c_density {
            (
                CommentGradeLabel::C,
                "advisory contract commentary".into(),
                false,
            )
        } else {
            (
                CommentGradeLabel::D,
                "low-density comment noise watch".into(),
                false,
            )
        }
    }

    fn metrics(
        &self,
        analysis: &FileCommentAnalysis,
        sloc: u64,
        peer_class: &str,
    ) -> FileCommentMetrics {
        let contextual = self
            .context_peer_classes
            .contains(&peer_class.to_ascii_lowercase());
        let context_weight = if contextual {
            self.context_multiplier
        } else {
            1.0
        };
        let density = if sloc == 0 {
            0.0
        } else {
            analysis.weighted_hits * context_weight * 1000.0 / sloc as f64
        };
        let (grade, reason, suppressed) =
            self.classify_grade(sloc, analysis.raw_hits, contextual, density);

        let (drift_risk, noise_watch) = compute_drift_and_noise(analysis, sloc, density);
        let evidence = collect_term_evidence(&analysis.hits);

        FileCommentMetrics {
            contract_risk: if suppressed { 0.0 } else { density },
            drift_risk,
            noise_watch,
            grade: CommentGrade {
                grade,
                reason,
                basis: Some("normative_contract_term_density".into()),
                interpretation: Some("review_action_label_not_comment_quality".into()),
                suppressed,
                contract_term_hits: analysis.raw_hits,
                contract_density: density,
                comment_count: analysis.comment_count,
                doc_comment_count: analysis.doc_comment_count,
                inline_comment_count: analysis.inline_comment_count,
                evidence,
            },
        }
    }
}

fn compute_drift_and_noise(analysis: &FileCommentAnalysis, sloc: u64, density: f64) -> (f64, f64) {
    let inline_ratio = if analysis.comment_count == 0 {
        0.0
    } else {
        analysis.inline_comment_count as f64 / analysis.comment_count as f64
    };
    let drift_risk = (density * inline_ratio).clamp(0.0, 100.0);
    let non_contract_ratio = if analysis.comment_count == 0 {
        0.0
    } else {
        1.0 - analysis.contract_comment_count as f64 / analysis.comment_count as f64
    };
    let documented_lines = sloc.saturating_add(analysis.comment_lines);
    let comment_share = if documented_lines == 0 {
        0.0
    } else {
        analysis.comment_lines as f64 * 100.0 / documented_lines as f64
    };
    let noise_watch = (comment_share * non_contract_ratio).clamp(0.0, 100.0);
    (drift_risk, noise_watch)
}

fn collect_term_evidence(hits: &BTreeMap<String, TermAccumulator>) -> Vec<CommentTermEvidence> {
    let mut evidence: Vec<CommentTermEvidence> = hits
        .iter()
        .map(|(term, hit)| CommentTermEvidence {
            term: term.clone(),
            count: hit.count,
            spans: hit
                .spans
                .iter()
                .map(|(start_line, end_line)| CommentLineSpan {
                    start_line: *start_line,
                    end_line: *end_line,
                })
                .collect(),
        })
        .collect();
    evidence.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.term.cmp(&b.term)));
    evidence
}

#[derive(Debug, Clone, Default)]
struct TermAccumulator {
    count: u64,
    spans: BTreeSet<(u32, u32)>,
}

#[derive(Debug, Clone, Default)]
struct FileCommentAnalysis {
    comment_count: u64,
    doc_comment_count: u64,
    inline_comment_count: u64,
    comment_lines: u64,
    contract_comment_count: u64,
    raw_hits: u64,
    weighted_hits: f64,
    hits: BTreeMap<String, TermAccumulator>,
}

/// Source-backed index. A missing path means that source could not be read;
/// only that file's lane is unavailable.
#[derive(Debug, Clone)]
pub struct CommentIndex {
    analyzer: CommentAnalyzer,
    by_path: BTreeMap<String, FileCommentAnalysis>,
}

impl CommentIndex {
    pub fn for_path(&self, path: &str, sloc: u64, peer_class: &str) -> Option<FileCommentMetrics> {
        self.by_path
            .get(path)
            .map(|analysis| self.analyzer.metrics(analysis, sloc, peer_class))
    }
}

pub fn collect_for_paths<I, P>(paths: I, analyzer: &CommentAnalyzer) -> CommentIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    collect_for_paths_with_filter(paths, analyzer, &crate::cfg::ProductionFilter::default())
}

pub fn collect_for_paths_with_filter<I, P>(
    paths: I,
    analyzer: &CommentAnalyzer,
    filter: &crate::cfg::ProductionFilter,
) -> CommentIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    collect_for_paths_in_root_with_filter(paths, Path::new("."), analyzer, filter)
}

pub fn collect_for_paths_in_root_with_filter<I, P>(
    paths: I,
    source_root: &Path,
    analyzer: &CommentAnalyzer,
    filter: &crate::cfg::ProductionFilter,
) -> CommentIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    let collected: Vec<String> = paths.into_iter().map(|p| p.as_ref().to_string()).collect();
    let test_context =
        crate::cfg::TestContextIndex::for_paths_with_filter(&collected, source_root, filter);
    let mut by_path = BTreeMap::new();
    for path in collected {
        if !filter.is_production_path_in_root(source_root, &path) || test_context.is_test(&path) {
            continue;
        }
        let full_path = if Path::new(&path).is_absolute() {
            std::path::PathBuf::from(&path)
        } else {
            source_root.join(&path)
        };
        let Ok(source) = std::fs::read_to_string(&full_path) else {
            continue;
        };
        by_path.insert(path, analyzer.analyse_with_filter(&source, filter));
    }
    CommentIndex {
        analyzer: analyzer.clone(),
        by_path,
    }
}

/// Cache-backed comment extraction with zero disk reads and zero `syn::parse_file`
/// calls (reuses [`crate::source::WorkspaceSourceCache`] source text and ASTs).
pub fn collect_for_cache_with_filter<I, P>(
    cache: &crate::source::WorkspaceSourceCache,
    paths: I,
    filter: &crate::cfg::ProductionFilter,
    analyzer: &CommentAnalyzer,
) -> CommentIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    let test_context = crate::cfg::TestContextIndex::from_cache(cache, filter);
    collect_for_cache_with_test_context(cache, paths, filter, analyzer, &test_context)
}

/// Cache-backed comment extraction reusing a precomputed
/// [`crate::cfg::TestContextIndex`].
pub fn collect_for_cache_with_test_context<I, P>(
    cache: &crate::source::WorkspaceSourceCache,
    paths: I,
    filter: &crate::cfg::ProductionFilter,
    analyzer: &CommentAnalyzer,
    test_context: &crate::cfg::TestContextIndex,
) -> CommentIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    let mut by_path = BTreeMap::new();
    for raw_path in paths {
        let path = raw_path.as_ref().to_string();
        let Some(cached) = cache.get(&path) else {
            continue;
        };
        if !cached.is_production_for(filter) || test_context.is_test(&cached.relative_path) {
            continue;
        }
        let analysis = if let Some(ast) = cached.parsed() {
            analyzer.analyse_with_ast(cached.source_str(), &ast, filter)
        } else {
            analyzer.analyse_with_filter(cached.source_str(), filter)
        };
        by_path.insert(path, analysis);
    }
    CommentIndex {
        analyzer: analyzer.clone(),
        by_path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_line_block_and_doc_comments_with_spans() {
        let source = "fn x() {} // line\n/// doc contract\n/* block\n   nested /* inner */ end */\n//! crate doc\n";
        let comments = extract_comments(source);
        assert_eq!(comments.len(), 4);
        assert_eq!(comments[0].kind, CommentKind::Line);
        assert_eq!((comments[0].start_line, comments[0].end_line), (1, 1));
        assert_eq!(comments[1].kind, CommentKind::Doc);
        assert_eq!((comments[2].start_line, comments[2].end_line), (3, 4));
        assert!(comments[2].text.contains("inner"));
        assert_eq!(comments[3].kind, CommentKind::Doc);
    }

    #[test]
    fn ignores_comment_markers_inside_strings_and_chars() {
        let source = r##"
let url = "https://example.test/* nope */";
let raw = r#"// not a comment"#;
let slash = '/';
// actual comment
"##;
        let comments = extract_comments(source);
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].text.trim(), "actual comment");
        assert_eq!(comments[0].start_line, 5);
    }

    #[test]
    fn scores_contract_terms_and_authority_context() {
        let analyzer = CommentAnalyzer::default();
        let analysis = analyzer.analyse(
            "/// Writes must be atomic and idempotent.\n// Never violate the invariant.\nfn f() {}",
        );
        let core = analyzer.metrics(&analysis, 100, "core");
        let authority = analyzer.metrics(&analysis, 100, "authority");
        assert_eq!(core.grade.contract_term_hits, 5);
        assert!(authority.grade.contract_density > core.grade.contract_density);
        assert_eq!(authority.grade.grade, CommentGradeLabel::A);
        assert_eq!(
            authority.grade.basis.as_deref(),
            Some("normative_contract_term_density")
        );
        assert_eq!(
            authority.grade.interpretation.as_deref(),
            Some("review_action_label_not_comment_quality")
        );
        assert_eq!(authority.grade.evidence.len(), 5);
        assert!(authority.grade.evidence.iter().all(|e| !e.spans.is_empty()));
    }

    #[test]
    fn config_can_override_weights_and_context() {
        let analyzer = CommentAnalyzer::from_toml(
            r#"
schema_version = 1
[terms]
must = 2.0
[context]
peer_classes = ["protocol"]
multiplier = 2.0
[grades]
a_density = 10.0
b_density = 5.0
c_density = 1.0
min_evidence_hits = 1
"#,
        )
        .unwrap();
        let analysis = analyzer.analyse("// must remain stable");
        let core = analyzer.metrics(&analysis, 100, "core");
        let protocol = analyzer.metrics(&analysis, 100, "protocol");
        assert!((protocol.grade.contract_density - core.grade.contract_density * 2.0).abs() < 1e-9);
        assert_eq!(protocol.grade.grade, CommentGradeLabel::A);
    }

    #[test]
    fn tiny_file_is_suppressed_and_cannot_feed_lane() {
        let analyzer = CommentAnalyzer::default();
        let analysis = analyzer
            .analyse("/// This must be atomic, idempotent, and never violate an invariant.");
        let metrics = analyzer.metrics(&analysis, 49, "authority");
        assert_eq!(metrics.grade.grade, CommentGradeLabel::S);
        assert!(metrics.grade.suppressed);
        assert_eq!(metrics.contract_risk, 0.0);
        assert!(metrics.grade.contract_density > 0.0);
    }

    #[test]
    fn weak_evidence_is_suppressed_even_in_large_file() {
        let analyzer = CommentAnalyzer::default();
        let analysis = analyzer.analyse("// must stay stable");
        let metrics = analyzer.metrics(&analysis, 500, "authority");
        assert_eq!(metrics.grade.grade, CommentGradeLabel::S);
        assert_eq!(metrics.contract_risk, 0.0);
    }

    #[test]
    fn term_matching_uses_word_boundaries_and_is_case_insensitive() {
        assert_eq!(count_term("MUST must mustard", "must"), 2);
    }

    #[test]
    fn default_terms_exclude_domain_nouns_until_configured_in_toml() {
        let default_analyzer = CommentAnalyzer::default();
        let domain_source = "/// Archive tombstone and reconcile authoritative records.\nfn f() {}";
        let default_domain = default_analyzer.analyse(domain_source);
        assert_eq!(default_domain.raw_hits, 0);
        assert!(default_domain.hits.is_empty());

        let utf8_like_source = "/*!\n[article on regexps](https://web.archive.org/web/20160404141123/https://swtch.com/~rsc/regexp/regexp3.html)\n*/\n/// A candidate byte sequence must match each successive range.\nfn u() {}";
        let utf8_analysis = default_analyzer.analyse(utf8_like_source);
        let utf8_metrics = default_analyzer.metrics(&utf8_analysis, 352, "core");
        assert_eq!(utf8_metrics.grade.contract_term_hits, 1);
        assert_eq!(utf8_metrics.grade.grade, CommentGradeLabel::S);
        assert!(utf8_metrics.grade.suppressed);
        assert_eq!(utf8_metrics.contract_risk, 0.0);

        assert_eq!(
            DEFAULT_TERMS,
            &["must", "idempotent", "atomic", "never", "invariant"]
        );

        let configured = CommentAnalyzer::from_toml(
            r#"
schema_version = 1
[terms]
must = 1.0
idempotent = 1.0
atomic = 1.0
never = 1.0
invariant = 1.0
authoritative = 1.0
archive = 1.0
tombstone = 1.0
reconcile = 1.0
"#,
        )
        .unwrap();
        let configured_domain = configured.analyse(domain_source);
        assert_eq!(configured_domain.raw_hits, 4);
    }

    #[test]
    fn comment_lane_raises_review_risk_and_serializes_advisories() {
        use crate::metrics::triage::aggregate::build_triage;
        use crate::metrics::triage::lanes::{FileLaneRaw, PerFileLanes};

        let analyzer = CommentAnalyzer::default();
        let authority_analysis = analyzer
            .analyse("/// Writes must be atomic and idempotent.\n// Never violate the invariant.");
        let advisory_analysis = analyzer.analyse("// must never drift");
        let authority = analyzer.metrics(&authority_analysis, 100, "authority");
        let advisory = analyzer.metrics(&advisory_analysis, 500, "core");

        let mut raw = PerFileLanes::default();
        for (path, peer, metrics) in [
            ("src/store.rs", "authority", authority),
            ("src/helper.rs", "core", advisory),
        ] {
            let mut available_lanes = super::super::lanes::LaneAvailability::default();
            available_lanes.set(
                super::super::lanes::OptionalLane::Comment,
                !metrics.grade.suppressed,
            );
            raw.by_path.insert(
                path.into(),
                FileLaneRaw {
                    peer_class: peer.into(),
                    comment_contract_risk: metrics.contract_risk,
                    available_lanes,
                    comment_grade: Some(metrics.grade),
                    comment_drift_risk: Some(metrics.drift_risk),
                    comment_noise_watch: Some(metrics.noise_watch),
                    ..Default::default()
                },
            );
        }
        let sloc = BTreeMap::from([
            ("src/store.rs".to_string(), 100),
            ("src/helper.rs".to_string(), 500),
        ]);
        let triage = build_triage(&raw, &sloc, 10, None);
        let store = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/store.rs")
            .unwrap();
        let helper = triage
            .per_file
            .iter()
            .find(|f| f.path == "src/helper.rs")
            .unwrap();
        assert!(store.scores.review_risk > helper.scores.review_risk);
        assert!(
            store
                .metric_lanes
                .get("comment_contract_risk")
                .unwrap()
                .available
        );

        let json = serde_json::to_string(&triage).unwrap();
        assert!(json.contains("\"comment_grade\""));
        assert!(json.contains("\"basis\":\"normative_contract_term_density\""));
        assert!(json.contains("\"interpretation\":\"review_action_label_not_comment_quality\""));
        assert!(json.contains("\"comment_drift_risk\""));
        assert!(json.contains("\"comment_noise_watch\""));
        assert!(json.contains("\"comment_contract_risk\""));
    }
}
