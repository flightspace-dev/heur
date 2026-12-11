//! Two-Plane `--clippy-json` ingestion (`[[HE1109]]` Item 19).
//!
//! Strictly partitions Clippy `--message-format=json` NDJSON diagnostics using
//! [`DetectorCatalog::global`]:
//! - **`Invariant(Hazard)` plane -> [`ClippyIngestedFinding`] wrapping real [`Finding`]s**
//!   with [`EvidenceGrade::ExternalIngested`]:
//!   - Built-in 9 hazard Clippy lints (when `use_defaults == true`):
//!     - `guard_hazards` (4): `clippy::await_holding_lock`, `clippy::await_holding_refcell_ref`,
//!       `clippy::significant_drop_in_scrutinee`, `clippy::significant_drop_tightening`
//!     - safety/correctness `api_hygiene` (5): `clippy::fallible_impl_from`,
//!       `clippy::undocumented_unsafe_blocks`, `clippy::missing_safety_doc`,
//!       `clippy::panic_in_result_fn`, `clippy::unwrap_used`
//!   - Plus any validated non-`DiagnosticShape` lints in `extra_gated_lints`.
//! - **`DiagnosticShape` plane -> ungated [`ClippyShapeNote`]s** (NEVER emitted into `findings`):
//!   - All 28 `DiagnosticShape` Clippy entries in [`DetectorCatalog`], including
//!     `clippy::struct_excessive_bools`, `clippy::fn_params_excessive_bools`,
//!     `clippy::large_enum_variant`, and the rest of `DEFAULT_STYLE_LINTS`.
//!
//! Production boundary filtering (`ProductionFilter`, Cargo `target.kind`,
//! `TestContextIndex`, and AST `SourceMask`) ensures `#[cfg(test)]` and
//! non-production Cargo targets never inflate production findings or notes.

use super::evidence::{
    build_bounded_clippy_evidence, derive_file_module_prefix, find_enclosing_owner,
    load_file_context, EvidenceInput, FileAnalysisContext,
};
use super::provenance::{build_clippy_artifact_provenance, ClippyArtifactProvenance};
use crate::catalog::{ClippyIngestLintError, DetectorCatalog, DetectorSpec, EvidenceGrade};
use crate::cfg::{ProductionFilter, TestContextIndex};
use crate::source::WorkspaceSourceCache;
use crate::wire::{
    compute_finding_id, reconciliation_keys, Axis, EnclosingOwner, Finding, FindingDraft,
    FindingScope, LintName, LocalContext, Remediation, Severity, SpanRange, VisibilityKindOption,
    SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, Cursor};
use std::path::{Path, PathBuf};

/// A gated `Invariant(Hazard)` finding ingested from Clippy JSON alongside its
/// catalog identity and evidence-grade metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClippyIngestedFinding {
    pub finding: Finding,
    pub detector_id: String,
    pub evidence_grade: EvidenceGrade,
    pub rule_revision: u32,
}

/// An ungated `DiagnosticShape` observation parsed from Clippy JSON.
/// Never emitted into gated `findings` or `AxisLedger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClippyShapeNote {
    pub detector_id: String,
    pub lint: String,
    pub plain_english_name: String,
    pub path: String,
    pub line: u32,
    pub col: u32,
    pub span: SpanRange,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crate_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
}

/// Typed failure returned by Two-Plane Clippy JSON ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClippyIngestError {
    /// An additive lint in `extra_gated_lints` failed fail-closed catalog validation
    /// (for example, attempting to gate a `DiagnosticShape` lint).
    InvalidPolicyLint(ClippyIngestLintError),
    /// Failed to open or read the Clippy JSON artifact.
    Io { path: PathBuf, message: String },
    /// Failed to stamp external artifact provenance.
    Provenance { path: PathBuf, message: String },
    /// Encountered a malformed non-empty NDJSON line in the Clippy JSON stream.
    MalformedJson { line: usize, detail: String },
}

impl fmt::Display for ClippyIngestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicyLint(err) => write!(f, "{err}"),
            Self::Io { path, message } => {
                write!(
                    f,
                    "cannot read Clippy JSON artifact {}: {message}",
                    path.display()
                )
            }
            Self::Provenance { path, message } => {
                write!(
                    f,
                    "cannot record Clippy artifact provenance for {}: {message}",
                    path.display()
                )
            }
            Self::MalformedJson { line, detail } => {
                write!(f, "malformed Clippy NDJSON at line {line}: {detail}")
            }
        }
    }
}

impl std::error::Error for ClippyIngestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPolicyLint(err) => Some(err),
            Self::Io { .. } | Self::Provenance { .. } | Self::MalformedJson { .. } => None,
        }
    }
}

impl From<ClippyIngestLintError> for ClippyIngestError {
    fn from(err: ClippyIngestLintError) -> Self {
        Self::InvalidPolicyLint(err)
    }
}

/// Options governing Two-Plane `--clippy-json` ingestion.
#[derive(Clone)]
pub struct ClippyTwoPlaneOptions<'a> {
    /// When `true`, enables the 9 built-in `Invariant(Hazard)` Clippy lints.
    pub use_defaults: bool,
    /// Optional additive gated Clippy lints from `.heur/policy.toml` (`[clippy_ingest].lints`).
    /// Validated fail-closed against [`DetectorCatalog::global`].
    pub extra_gated_lints: &'a [String],
    /// Production boundary filter excluding test/bench/example targets and
    /// `#[cfg(test)]` / `dev_only_features` code.
    pub filter: &'a ProductionFilter,
    /// Optional single-parse [`WorkspaceSourceCache`] avoiding redundant disk reads & parsing.
    pub cache: Option<&'a WorkspaceSourceCache>,
    /// Optional precomputed [`TestContextIndex`] for out-of-line test module exclusion.
    pub test_context: Option<&'a TestContextIndex>,
}

impl fmt::Debug for ClippyTwoPlaneOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClippyTwoPlaneOptions")
            .field("use_defaults", &self.use_defaults)
            .field("extra_gated_lints", &self.extra_gated_lints)
            .field("filter", &self.filter)
            .field("has_cache", &self.cache.is_some())
            .field("has_test_context", &self.test_context.is_some())
            .finish()
    }
}

impl<'a> ClippyTwoPlaneOptions<'a> {
    pub fn new(
        use_defaults: bool,
        extra_gated_lints: &'a [String],
        filter: &'a ProductionFilter,
    ) -> Self {
        Self {
            use_defaults,
            extra_gated_lints,
            filter,
            cache: None,
            test_context: None,
        }
    }

    pub fn with_cache(mut self, cache: &'a WorkspaceSourceCache) -> Self {
        self.cache = Some(cache);
        self
    }

    pub fn with_test_context(mut self, test_context: &'a TestContextIndex) -> Self {
        self.test_context = Some(test_context);
        self
    }
}

/// Output of Two-Plane Clippy JSON ingestion.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClippyTwoPlaneResult {
    /// Gated `Invariant(Hazard)` findings (`EvidenceGrade::ExternalIngested`).
    pub findings: Vec<ClippyIngestedFinding>,
    /// Ungated `DiagnosticShape` observations (never placed in `findings`).
    pub shape_notes: Vec<ClippyShapeNote>,
    /// Sorted canonical set of gated hazard Clippy lints active for this run.
    pub active_hazard_lints: Vec<String>,
    /// Total valid NDJSON records parsed from the Clippy stream (`0` for an empty file).
    #[serde(default)]
    pub record_count: usize,
    /// `true` iff a `{"reason":"build-finished","success":true}` record was observed
    /// (and not superseded by a subsequent `build-finished` with `success: false`).
    #[serde(default)]
    pub build_finished_success: bool,
    /// Normalized workspace-relative directory prefixes of workspace crates observed
    /// in production `compiler-artifact` (or `compiler-message`) records
    /// (`""` = workspace root crate, `"crates/foo"` = member crate).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub compiled_roots: BTreeSet<String>,
    /// Count of malformed NDJSON lines (always `0` on `Ok`; malformed lines fail closed).
    pub malformed_lines: usize,
    /// Count of Clippy diagnostics filtered out as test/bench/example or `#[cfg(test)]`.
    pub filtered_test_diagnostics: usize,
    /// Provenance metadata when ingested from an on-disk Clippy JSON file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ClippyArtifactProvenance>,
}

impl ClippyTwoPlaneResult {
    /// Extract cloned `wire::Finding` values from the ingested hazard findings.
    pub fn wire_findings(&self) -> Vec<Finding> {
        self.findings
            .iter()
            .map(|item| item.finding.clone())
            .collect()
    }
}

/// Validate `extra_gated_lints` fail-closed against [`DetectorCatalog::global`]
/// and return the sorted, deduplicated set of active `Invariant(Hazard)` Clippy lints.
pub fn resolve_two_plane_hazard_lints(
    use_defaults: bool,
    extra_gated_lints: &[String],
) -> Result<BTreeSet<String>, ClippyIngestLintError> {
    let catalog = DetectorCatalog::global();
    let mut active = BTreeSet::new();
    if use_defaults {
        for lint in catalog.clippy_hazard_lints() {
            active.insert(lint.to_owned());
        }
    }
    for raw in extra_gated_lints {
        let canonical = catalog.validate_clippy_ingest_lint(raw)?;
        active.insert(canonical);
    }
    Ok(active)
}

/// Stream-parse a Clippy `--message-format=json` NDJSON file on disk into
/// Two-Plane results (`Invariant(Hazard)` findings vs ungated `DiagnosticShape` notes)
/// and stamp [`ClippyArtifactProvenance`].
pub fn ingest_clippy_json_two_plane(
    json_path: &Path,
    workspace_root: &Path,
    options: &ClippyTwoPlaneOptions<'_>,
) -> Result<ClippyTwoPlaneResult, ClippyIngestError> {
    let _ = resolve_two_plane_hazard_lints(options.use_defaults, options.extra_gated_lints)?;

    let resolved = if json_path.is_absolute() {
        json_path.to_path_buf()
    } else {
        workspace_root.join(json_path)
    };
    let file = File::open(&resolved).map_err(|e| ClippyIngestError::Io {
        path: resolved.clone(),
        message: e.to_string(),
    })?;
    let mut provenance =
        build_clippy_artifact_provenance(&resolved, workspace_root).map_err(|msg| {
            ClippyIngestError::Provenance {
                path: resolved.clone(),
                message: msg,
            }
        })?;

    let mut result = ingest_clippy_reader_two_plane(BufReader::new(file), workspace_root, options)?;
    provenance.compiled_roots = result.compiled_roots.iter().cloned().collect();
    result.provenance = Some(provenance);
    Ok(result)
}

/// Ingest Clippy `--message-format=json` NDJSON content from an in-memory string.
pub fn ingest_clippy_str_two_plane(
    content: &str,
    workspace_root: &Path,
    options: &ClippyTwoPlaneOptions<'_>,
) -> Result<ClippyTwoPlaneResult, ClippyIngestError> {
    ingest_clippy_reader_two_plane(Cursor::new(content.as_bytes()), workspace_root, options)
}

/// Streaming line-based Two-Plane ingestion from any [`BufRead`] source.
pub fn ingest_clippy_reader_two_plane<R: BufRead>(
    reader: R,
    workspace_root: &Path,
    options: &ClippyTwoPlaneOptions<'_>,
) -> Result<ClippyTwoPlaneResult, ClippyIngestError> {
    let active_hazards =
        resolve_two_plane_hazard_lints(options.use_defaults, options.extra_gated_lints)?;
    let ctx = IngestContext::new(workspace_root, options, &active_hazards);
    let parsed_stream = parse_stream_candidates(reader, &ctx)?;
    let candidates = parsed_stream.candidates;
    let record_count = parsed_stream.record_count;
    let build_finished_success = parsed_stream.build_finished_success;
    let compiled_roots = parsed_stream.compiled_roots;
    let mut filtered_test_diagnostics = parsed_stream.filtered_test_diagnostics;

    let owned_test_context = resolve_test_context(&candidates, workspace_root, options);
    let test_context = options.test_context.or(owned_test_context.as_ref());

    let mut file_ctx_cache: HashMap<String, Option<FileAnalysisContext>> = HashMap::new();
    let (mut hazard_candidates, mut shape_candidates) = partition_production_candidates(
        candidates,
        &ctx,
        test_context,
        &mut file_ctx_cache,
        &mut filtered_test_diagnostics,
    );

    sort_candidates(&mut hazard_candidates);
    sort_candidates(&mut shape_candidates);

    let mut ordinals: BTreeMap<(String, String, String, String), usize> = BTreeMap::new();
    let findings = hazard_candidates
        .into_iter()
        .map(|candidate| {
            materialize_hazard_finding(candidate, &ctx, &mut file_ctx_cache, &mut ordinals)
        })
        .collect();
    let shape_notes = shape_candidates
        .into_iter()
        .map(materialize_shape_note)
        .collect();

    Ok(ClippyTwoPlaneResult {
        findings,
        shape_notes,
        active_hazard_lints: active_hazards.into_iter().collect(),
        record_count,
        build_finished_success,
        compiled_roots,
        malformed_lines: 0,
        filtered_test_diagnostics,
        provenance: None,
    })
}

struct IngestContext<'a> {
    catalog: &'static DetectorCatalog,
    active_hazards: &'a BTreeSet<String>,
    workspace_root: &'a Path,
    canonical_root: Option<PathBuf>,
    filter: &'a ProductionFilter,
    cache: Option<&'a WorkspaceSourceCache>,
    default_crate_name: String,
}

impl<'a> IngestContext<'a> {
    fn new(
        workspace_root: &'a Path,
        options: &'a ClippyTwoPlaneOptions<'a>,
        active_hazards: &'a BTreeSet<String>,
    ) -> Self {
        let default_crate_name = workspace_root
            .file_name()
            .map(|n| n.to_string_lossy().replace('-', "_"))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "workspace".to_owned());
        Self {
            catalog: DetectorCatalog::global(),
            active_hazards,
            workspace_root,
            canonical_root: workspace_root.canonicalize().ok(),
            filter: options.filter,
            cache: options.cache,
            default_crate_name,
        }
    }
}

struct ParsedStream {
    candidates: Vec<ParsedCandidate>,
    record_count: usize,
    build_finished_success: bool,
    compiled_roots: BTreeSet<String>,
    filtered_test_diagnostics: usize,
}

fn parse_stream_candidates<R: BufRead>(
    reader: R,
    ctx: &IngestContext<'_>,
) -> Result<ParsedStream, ClippyIngestError> {
    let mut candidates = Vec::new();
    let mut record_count = 0usize;
    let mut build_finished_success = false;
    let mut compiled_roots = BTreeSet::new();
    let mut filtered_test_diagnostics = 0usize;

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res.map_err(|err| ClippyIngestError::MalformedJson {
            line: line_no,
            detail: format!("failed to read line: {err}"),
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let record = serde_json::from_str::<RawClippyRecord>(trimmed).map_err(|err| {
            ClippyIngestError::MalformedJson {
                line: line_no,
                detail: err.to_string(),
            }
        })?;
        record_count += 1;
        match record.reason.as_deref() {
            Some("build-finished") => {
                build_finished_success = record.success == Some(true);
            }
            Some("compiler-artifact") => {
                if target_is_production_or_unspecified(record.target.as_ref()) {
                    if let Some(root) = resolve_compiled_crate_root(
                        record.manifest_path.as_deref(),
                        record.target.as_ref().and_then(|t| t.src_path.as_deref()),
                        ctx,
                    ) {
                        compiled_roots.insert(root);
                    }
                }
            }
            Some("compiler-message") => {
                if target_is_production_or_unspecified(record.target.as_ref()) {
                    if let Some(root) = resolve_compiled_crate_root(
                        record.manifest_path.as_deref(),
                        record.target.as_ref().and_then(|t| t.src_path.as_deref()),
                        ctx,
                    ) {
                        compiled_roots.insert(root);
                    }
                }
                if let Some(parsed) = extract_candidate(record, ctx, &mut filtered_test_diagnostics)
                {
                    candidates.push(parsed);
                }
            }
            _ => {}
        }
    }
    Ok(ParsedStream {
        candidates,
        record_count,
        build_finished_success,
        compiled_roots,
        filtered_test_diagnostics,
    })
}

fn target_is_production_or_unspecified(target: Option<&RawTarget>) -> bool {
    let Some(target) = target else {
        return true;
    };
    if target.kind.is_empty() {
        return true;
    }
    target
        .kind
        .iter()
        .any(|k| ProductionFilter::is_production_target_kind(k))
}

fn resolve_compiled_crate_root(
    manifest_path: Option<&str>,
    target_src_path: Option<&str>,
    ctx: &IngestContext<'_>,
) -> Option<String> {
    if let Some(manifest) = manifest_path {
        let rel = resolve_workspace_relative_path(
            manifest,
            ctx.workspace_root,
            ctx.canonical_root.as_deref(),
        )?;
        let parent = Path::new(&rel).parent()?;
        let dir = crate::path_identity::normalize(&parent.to_string_lossy());
        return Some(if dir == "." { String::new() } else { dir });
    }

    let src = target_src_path?;
    let rel_src =
        resolve_workspace_relative_path(src, ctx.workspace_root, ctx.canonical_root.as_deref())?;
    // Walk up from `rel_src`'s parent to find the nearest `Cargo.toml` within `workspace_root`.
    let mut cur = Path::new(&rel_src).parent();
    while let Some(dir) = cur {
        if ctx.workspace_root.join(dir).join("Cargo.toml").is_file() {
            let norm = crate::path_identity::normalize(&dir.to_string_lossy());
            return Some(if norm == "." { String::new() } else { norm });
        }
        if dir.as_os_str().is_empty() {
            break;
        }
        cur = dir.parent();
    }
    // Fallback for in-memory tests without on-disk `Cargo.toml`: derive crate root
    // from the conventional `.../src/...` layout.
    if rel_src.starts_with("src/") {
        return Some(String::new());
    }
    if let Some((prefix, _)) = rel_src.split_once("/src/") {
        let norm = crate::path_identity::normalize(prefix);
        return Some(if norm == "." { String::new() } else { norm });
    }
    let parent = Path::new(&rel_src)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let norm = crate::path_identity::normalize(&parent.to_string_lossy());
    Some(if norm == "." { String::new() } else { norm })
}

fn resolve_test_context(
    candidates: &[ParsedCandidate],
    workspace_root: &Path,
    options: &ClippyTwoPlaneOptions<'_>,
) -> Option<TestContextIndex> {
    if options.test_context.is_some() {
        return None;
    }
    if let Some(cache) = options.cache {
        return Some(TestContextIndex::from_cache(cache, options.filter));
    }
    let observed_paths: Vec<String> = candidates
        .iter()
        .map(|c| c.rel_path.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Some(TestContextIndex::for_paths_with_filter(
        &observed_paths,
        workspace_root,
        options.filter,
    ))
}

fn partition_production_candidates(
    candidates: Vec<ParsedCandidate>,
    ctx: &IngestContext<'_>,
    test_context: Option<&TestContextIndex>,
    file_ctx_cache: &mut HashMap<String, Option<FileAnalysisContext>>,
    filtered_test_diagnostics: &mut usize,
) -> (Vec<ParsedCandidate>, Vec<ParsedCandidate>) {
    let mut hazards = Vec::new();
    let mut shapes = Vec::new();
    let mut seen_hazards: HashSet<SiteDedupKey> = HashSet::new();
    let mut seen_shapes: HashSet<SiteDedupKey> = HashSet::new();

    for candidate in candidates {
        if !passes_production_context(&candidate, ctx, test_context, file_ctx_cache) {
            *filtered_test_diagnostics += 1;
            continue;
        }
        let key = candidate.dedup_key();
        match candidate.plane {
            CandidatePlane::Hazard => {
                if seen_hazards.insert(key) {
                    hazards.push(candidate);
                }
            }
            CandidatePlane::DiagnosticShape => {
                if seen_shapes.insert(key) {
                    shapes.push(candidate);
                }
            }
        }
    }
    (hazards, shapes)
}

type SiteDedupKey = (String, String, String, String, (u32, u32), (u32, u32));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidatePlane {
    Hazard,
    DiagnosticShape,
}

struct ParsedCandidate {
    plane: CandidatePlane,
    detector_id: String,
    spec: Option<&'static DetectorSpec>,
    rel_path: String,
    crate_name: String,
    target_kind: String,
    level: Option<String>,
    line: u32,
    col: u32,
    byte_start: Option<usize>,
    span: SpanRange,
    snippet: Option<String>,
    message: String,
    help: Option<String>,
    suggested_replacement: Option<String>,
    rendered: Option<String>,
    span_label: Option<String>,
    span_text: Vec<String>,
    notes: Vec<String>,
}

impl ParsedCandidate {
    fn dedup_key(&self) -> SiteDedupKey {
        (
            self.crate_name.clone(),
            self.target_kind.clone(),
            self.detector_id.clone(),
            self.rel_path.clone(),
            self.span.start,
            self.span.end,
        )
    }
}

#[derive(Deserialize)]
struct RawClippyRecord {
    reason: Option<String>,
    success: Option<bool>,
    manifest_path: Option<String>,
    target: Option<RawTarget>,
    message: Option<RawMessage>,
}

#[derive(Deserialize)]
struct RawTarget {
    name: Option<String>,
    #[serde(default)]
    kind: Vec<String>,
    src_path: Option<String>,
}

#[derive(Deserialize)]
struct RawMessage {
    code: Option<RawCode>,
    level: Option<String>,
    message: Option<String>,
    rendered: Option<String>,
    #[serde(default)]
    spans: Vec<RawSpan>,
    #[serde(default)]
    children: Vec<RawChild>,
}

#[derive(Deserialize)]
struct RawCode {
    code: Option<String>,
}

#[derive(Deserialize)]
struct RawSpan {
    file_name: Option<String>,
    line_start: Option<usize>,
    line_end: Option<usize>,
    column_start: Option<usize>,
    column_end: Option<usize>,
    byte_start: Option<usize>,
    is_primary: Option<bool>,
    label: Option<String>,
    suggested_replacement: Option<String>,
    #[serde(default)]
    text: Vec<RawSpanText>,
}

#[derive(Deserialize)]
struct RawSpanText {
    text: Option<String>,
}

#[derive(Deserialize)]
struct RawChild {
    level: Option<String>,
    message: Option<String>,
    #[serde(default)]
    spans: Vec<RawSpan>,
}

fn extract_candidate(
    record: RawClippyRecord,
    ctx: &IngestContext<'_>,
    filtered_test_diagnostics: &mut usize,
) -> Option<ParsedCandidate> {
    let msg = record.message?;
    let detector_id = canonical_clippy_code(&msg.code.and_then(|c| c.code)?)?;
    let spec = ctx.catalog.get_exact(&detector_id);
    let plane = classify_plane(spec, &detector_id, ctx.active_hazards)?;

    let target_kind_opt =
        resolve_production_target_kind(record.target.as_ref(), filtered_test_diagnostics)?;

    let primary_span = msg
        .spans
        .iter()
        .find(|s| s.is_primary == Some(true))
        .or_else(|| msg.spans.first())?;
    let rel_path = resolve_workspace_relative_path(
        primary_span.file_name.as_deref()?,
        ctx.workspace_root,
        ctx.canonical_root.as_deref(),
    )?;

    if !is_production_workspace_file(&rel_path, ctx) {
        *filtered_test_diagnostics += 1;
        return None;
    }

    let (line, col, span) = extract_span_coords(primary_span);
    let span_text: Vec<String> = primary_span
        .text
        .iter()
        .filter_map(|t| t.text.clone())
        .collect();
    let snippet = span_text.first().cloned();
    let (help, suggested_replacement, notes) = extract_children_details(&msg.children);
    let message = msg
        .message
        .filter(|m| !m.trim().is_empty())
        .or_else(|| spec.map(|s| s.plain_english_name.to_owned()))
        .unwrap_or_else(|| detector_id.clone());

    let cached_file = ctx.cache.and_then(|c| c.get(&rel_path));
    let crate_name = record
        .target
        .as_ref()
        .and_then(|t| t.name.as_deref())
        .map(|n| n.replace('-', "_"))
        .filter(|n| !n.is_empty())
        .or_else(|| cached_file.and_then(|f| f.crate_name.clone()))
        .unwrap_or_else(|| ctx.default_crate_name.clone());
    let target_kind = target_kind_opt
        .or_else(|| cached_file.and_then(|f| f.target_kinds.first().cloned()))
        .unwrap_or_else(|| "lib".to_owned());

    Some(ParsedCandidate {
        plane,
        detector_id,
        spec,
        rel_path,
        crate_name,
        target_kind,
        level: msg.level,
        line,
        col,
        byte_start: primary_span.byte_start,
        span,
        snippet,
        message,
        help,
        suggested_replacement,
        rendered: msg.rendered,
        span_label: primary_span.label.clone(),
        span_text,
        notes,
    })
}

fn classify_plane(
    spec: Option<&'static DetectorSpec>,
    detector_id: &str,
    active_hazards: &BTreeSet<String>,
) -> Option<CandidatePlane> {
    if spec.is_some_and(|s| s.plane.is_diagnostic_shape()) {
        Some(CandidatePlane::DiagnosticShape)
    } else if active_hazards.contains(detector_id) {
        Some(CandidatePlane::Hazard)
    } else {
        None
    }
}

/// Returns `None` when the target is explicitly non-production (`test`/`bench`/`example`);
/// returns `Some(None)` when the JSON record omitted `target.kind`.
fn resolve_production_target_kind(
    target: Option<&RawTarget>,
    filtered_test_diagnostics: &mut usize,
) -> Option<Option<String>> {
    let Some(target) = target else {
        return Some(None);
    };
    if target.kind.is_empty() {
        return Some(None);
    }
    let prod_kind = target
        .kind
        .iter()
        .find(|k| ProductionFilter::is_production_target_kind(k))
        .cloned();
    if prod_kind.is_none() {
        *filtered_test_diagnostics += 1;
        return None;
    }
    Some(prod_kind)
}

fn is_production_workspace_file(rel_path: &str, ctx: &IngestContext<'_>) -> bool {
    if !ctx
        .filter
        .is_production_path_in_root(ctx.workspace_root, rel_path)
    {
        return false;
    }
    if let Some(cached) = ctx.cache.and_then(|c| c.get(rel_path)) {
        if !cached.is_production_for(ctx.filter) {
            return false;
        }
    }
    true
}

fn extract_span_coords(span: &RawSpan) -> (u32, u32, SpanRange) {
    let line = span.line_start.unwrap_or(1).max(1) as u32;
    let col = span.column_start.unwrap_or(1).max(1) as u32;
    let end_line = span.line_end.map(|l| l.max(1) as u32).unwrap_or(line);
    let end_col = span.column_end.map(|c| c.max(1) as u32).unwrap_or(col);
    (
        line,
        col,
        SpanRange {
            start: (line, col),
            end: (end_line, end_col),
        },
    )
}

fn canonical_clippy_code(raw_code: &str) -> Option<String> {
    let trimmed = raw_code.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ns, rest)) = trimmed.split_once("::") {
        if ns != "clippy" || rest.is_empty() {
            return None;
        }
        Some(format!("clippy::{}", rest.replace('-', "_")))
    } else {
        Some(format!("clippy::{}", trimmed.replace('-', "_")))
    }
}

fn resolve_workspace_relative_path(
    raw_file_name: &str,
    workspace_root: &Path,
    canonical_root: Option<&Path>,
) -> Option<String> {
    let trimmed = raw_file_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        if let (Ok(canon_file), Some(canon_root)) = (path.canonicalize(), canonical_root) {
            let rel = canon_file.strip_prefix(canon_root).ok()?;
            return Some(crate::path_identity::normalize(&rel.to_string_lossy()));
        }
        let lex_file = crate::path_identity::lexical_normalize(path);
        let lex_root = crate::path_identity::lexical_normalize(workspace_root);
        let rel = lex_file.strip_prefix(&lex_root).ok()?;
        return Some(crate::path_identity::normalize(&rel.to_string_lossy()));
    }

    let joined = workspace_root.join(path);
    if joined.exists() {
        if let (Ok(canon_file), Some(canon_root)) = (joined.canonicalize(), canonical_root) {
            let rel = canon_file.strip_prefix(canon_root).ok()?;
            return Some(crate::path_identity::normalize(&rel.to_string_lossy()));
        }
    }

    let normalized = crate::path_identity::normalize(trimmed);
    if normalized.is_empty() || normalized.starts_with("..") || normalized.starts_with('/') {
        return None;
    }
    Some(normalized)
}

fn extract_children_details(
    children: &[RawChild],
) -> (Option<String>, Option<String>, Vec<String>) {
    let mut actionable_helps = Vec::new();
    let mut fallback_helps = Vec::new();
    let mut replacement = None;
    let mut notes = Vec::new();

    for child in children {
        let level = child.level.as_deref().unwrap_or("");
        let msg = child.message.as_deref().map(str::trim).unwrap_or("");
        if level == "help" {
            if !msg.is_empty() {
                if msg.starts_with("for further information visit ") {
                    fallback_helps.push(msg.to_owned());
                } else {
                    actionable_helps.push(msg.to_owned());
                }
            }
            if replacement.is_none() {
                replacement = child.spans.iter().find_map(|s| {
                    s.suggested_replacement
                        .as_deref()
                        .filter(|r| !r.is_empty())
                        .map(str::to_owned)
                });
            }
        } else if level == "note"
            && !msg.is_empty()
            && !msg.starts_with("requested on the command line with ")
        {
            notes.push(msg.to_owned());
        }
    }

    let help = if !actionable_helps.is_empty() {
        Some(actionable_helps.join("; "))
    } else if !fallback_helps.is_empty() {
        Some(fallback_helps.join("; "))
    } else {
        None
    };
    (help, replacement, notes)
}

fn passes_production_context(
    candidate: &ParsedCandidate,
    ctx: &IngestContext<'_>,
    test_context: Option<&TestContextIndex>,
    file_ctx_cache: &mut HashMap<String, Option<FileAnalysisContext>>,
) -> bool {
    if test_context.is_some_and(|tc| tc.is_test(&candidate.rel_path)) {
        return false;
    }
    let Some(file_ctx) = load_file_context(
        &candidate.rel_path,
        ctx.workspace_root,
        ctx.filter,
        ctx.cache,
        file_ctx_cache,
    ) else {
        return true;
    };
    if file_ctx.mask.is_location_masked_in_source(
        &file_ctx.source,
        candidate.line as usize,
        candidate.col as usize,
    ) {
        return false;
    }
    !candidate
        .byte_start
        .is_some_and(|b| file_ctx.mask.is_byte_masked(b))
}

fn sort_candidates(candidates: &mut [ParsedCandidate]) {
    candidates.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.col.cmp(&b.col))
            .then_with(|| a.span.end.cmp(&b.span.end))
            .then_with(|| a.detector_id.cmp(&b.detector_id))
            .then_with(|| a.crate_name.cmp(&b.crate_name))
            .then_with(|| a.target_kind.cmp(&b.target_kind))
    });
}

fn build_hazard_draft(
    candidate: &ParsedCandidate,
    severity: Severity,
    axis: Axis,
    enclosing_owner: EnclosingOwner,
) -> FindingDraft {
    let mut draft = FindingDraft::new(
        candidate.detector_id.clone(),
        severity,
        axis,
        candidate.message.clone(),
    );
    draft.enclosing_owner = Some(enclosing_owner);
    if let Some(ref help) = candidate.help {
        draft.remediation = Some(Remediation {
            suggestion: help.clone(),
            replacement: candidate.suggested_replacement.clone(),
        });
    }
    draft.confidence = candidate
        .spec
        .and_then(|s| s.default_confidence)
        .or(Some(0.95));
    draft.risk_category = clippy_risk_category(&candidate.detector_id).map(str::to_owned);
    draft
}

fn materialize_hazard_finding(
    candidate: ParsedCandidate,
    ctx: &IngestContext<'_>,
    file_ctx_cache: &mut HashMap<String, Option<FileAnalysisContext>>,
    ordinals: &mut BTreeMap<(String, String, String, String), usize>,
) -> ClippyIngestedFinding {
    let severity = match candidate.level.as_deref() {
        Some("error") => Severity::Deny,
        _ => candidate
            .spec
            .and_then(|s| s.default_severity)
            .unwrap_or(Severity::Warn),
    };
    let axis = candidate
        .spec
        .and_then(|s| s.axis)
        .unwrap_or(Axis::Correctness);
    let evidence_grade = candidate
        .spec
        .map_or(EvidenceGrade::ExternalIngested, |s| s.evidence_grade);
    let rule_revision = candidate.spec.map_or(1, |s| s.rule_revision);

    let enclosing_owner = load_file_context(
        &candidate.rel_path,
        ctx.workspace_root,
        ctx.filter,
        ctx.cache,
        file_ctx_cache,
    )
    .and_then(|fc| {
        find_enclosing_owner(&fc.owners, candidate.line as usize, candidate.col as usize)
    })
    .unwrap_or_else(|| EnclosingOwner::Item {
        path: derive_file_module_prefix(&candidate.rel_path).join("::"),
        item_kind: "file".to_owned(),
    });
    let draft = build_hazard_draft(&candidate, severity, axis, enclosing_owner.clone());

    let ordinal_key = (
        candidate.crate_name.clone(),
        candidate.target_kind.clone(),
        candidate.detector_id.clone(),
        enclosing_owner.path_str().to_owned(),
    );
    let slot = ordinals.entry(ordinal_key).or_insert(0);
    let ordinal = *slot;
    *slot += 1;

    let id = compute_finding_id(
        &draft,
        &candidate.crate_name,
        &candidate.target_kind,
        ordinal,
    );
    let rkeys = reconciliation_keys(
        &draft,
        &candidate.crate_name,
        &candidate.target_kind,
        &candidate.rel_path,
        candidate.line,
    );
    let local_context = LocalContext {
        visibility: VisibilityKindOption::from(enclosing_owner.visibility()),
        ..LocalContext::default()
    };
    let evidence = build_bounded_clippy_evidence(&EvidenceInput {
        level: candidate.level.as_deref(),
        rendered: candidate.rendered.as_deref(),
        message: &candidate.message,
        span_label: candidate.span_label.as_deref(),
        span_text: &candidate.span_text,
        notes: &candidate.notes,
    });

    let finding = Finding {
        scope: FindingScope::Prod,
        schema_version: SCHEMA_VERSION,
        id,
        reconciliation_keys: rkeys,
        crate_name: Some(candidate.crate_name),
        target_kind: Some(candidate.target_kind),
        lint: LintName::new(candidate.detector_id.clone()),
        severity,
        axis,
        path: candidate.rel_path,
        line: candidate.line,
        col: candidate.col,
        span: candidate.span,
        snippet: candidate.snippet,
        message: draft.message,
        enclosing_owner: draft.enclosing_owner,
        local_context,
        remediation: draft.remediation,
        baseline_status: Default::default(),
        first_seen: None,
        batch_key: None,
        excess: None,
        confidence: draft.confidence,
        false_positive_shape: None,
        risk_category: draft.risk_category,
        evidence: Some(evidence),
    };

    ClippyIngestedFinding {
        finding,
        detector_id: candidate.detector_id,
        evidence_grade,
        rule_revision,
    }
}

fn materialize_shape_note(candidate: ParsedCandidate) -> ClippyShapeNote {
    let plain_english_name = candidate
        .spec
        .map(|s| s.plain_english_name.to_owned())
        .unwrap_or_else(|| candidate.detector_id.clone());
    ClippyShapeNote {
        detector_id: candidate.detector_id.clone(),
        lint: candidate.detector_id,
        plain_english_name,
        path: candidate.rel_path,
        line: candidate.line,
        col: candidate.col,
        span: candidate.span,
        message: candidate.message,
        help: candidate.help,
        crate_name: Some(candidate.crate_name),
        target_kind: Some(candidate.target_kind),
    }
}

fn clippy_risk_category(detector_id: &str) -> Option<&'static str> {
    match detector_id {
        "clippy::await_holding_lock"
        | "clippy::await_holding_refcell_ref"
        | "clippy::significant_drop_in_scrutinee"
        | "clippy::significant_drop_tightening" => Some("runtime_concurrency"),
        "clippy::undocumented_unsafe_blocks" | "clippy::missing_safety_doc" => Some("safety"),
        _ => None,
    }
}
