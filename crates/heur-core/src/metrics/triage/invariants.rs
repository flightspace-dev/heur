//! Invariant-density inputs: configurable term/pattern counters loaded
//! from `.heur/invariants.toml` in the consuming repo.
//!
//! `heuristic-rs` ships only the loader and the per-file count helper.
//! The term list is project-specific (authority-surface identifiers,
//! domain invariants) and lives in the consumer repo, never in this
//! crate's source. With no config file present, the lane reports
//! `available = false` rather than zero — the absence of evidence is
//! not evidence of absence.
//!
//! Default counting is Rust-aware token matching. Consumers can opt into
//! raw substring matching per term with `match = "substring"`.

use super::token_match::{self, MatchMode};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// Schema version of `.heur/invariants.toml`.
pub const INVARIANTS_TOML_SCHEMA_VERSION: u32 = 1;

/// In-memory counter. Compiled once per scan, reused across files.
#[derive(Debug, Clone, Default)]
pub struct InvariantCounter {
    terms: Vec<CompiledTerm>,
}

#[derive(Debug, Clone)]
struct CompiledTerm {
    pattern: String,
    weight: f64,
    mode: MatchMode,
}

impl InvariantCounter {
    /// No-op counter — every file produces a zero raw count and the
    /// triage lane is reported `available = false`. Returned by the
    /// CLI when the consumer hasn't provided an invariants config.
    pub fn empty() -> Self {
        Self::default()
    }

    /// `true` when no terms are configured. Drives the lane's
    /// `available` flag in the triage envelope.
    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// Parse a `.heur/invariants.toml` document.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let parsed: InvariantsToml =
            toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        if parsed.schema_version != INVARIANTS_TOML_SCHEMA_VERSION {
            return Err(ConfigError::SchemaVersion {
                got: parsed.schema_version,
                want: INVARIANTS_TOML_SCHEMA_VERSION,
            });
        }
        let mut terms = Vec::with_capacity(parsed.terms.len());
        for entry in parsed.terms {
            if entry.pattern.is_empty() {
                return Err(ConfigError::EmptyPattern);
            }
            let mode = entry.match_mode.unwrap_or_default();
            // Identifier mode requires a pattern that is itself a
            // valid Rust identifier; flag misconfiguration loudly so
            // the consumer doesn't silently get zero counts.
            if matches!(mode, MatchMode::Identifier) && !is_valid_rust_identifier(&entry.pattern) {
                return Err(ConfigError::IdentifierModeNeedsIdentifier(entry.pattern));
            }
            terms.push(CompiledTerm {
                pattern: entry.pattern,
                weight: entry.weight.unwrap_or(1.0),
                mode,
            });
        }
        Ok(Self { terms })
    }

    /// Load from a path. Missing file → `Ok(empty)` so the scan never
    /// fails when a consumer hasn't supplied an invariants config.
    pub fn load_or_empty(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_toml(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::empty()),
            Err(e) => Err(ConfigError::Io {
                path: path.display().to_string(),
                reason: e.to_string(),
            }),
        }
    }

    /// Count term occurrences in `body`, excluding inline test-only code under
    /// the default [`crate::cfg::ProductionFilter`].
    pub fn count(&self, body: &str) -> (BTreeMap<String, u64>, f64) {
        self.count_with_filter(body, &crate::cfg::ProductionFilter::default())
    }

    /// Count term occurrences in `body`, excluding code masked by `filter`
    /// (`#[cfg(test)]`, `#[test]`, and configured `dev_only_features`).
    ///
    /// Each term applies its configured [`MatchMode`] — F699 Phase 5.
    pub fn count_with_filter(
        &self,
        body: &str,
        filter: &crate::cfg::ProductionFilter,
    ) -> (BTreeMap<String, u64>, f64) {
        let filtered = filter.strip_masked_bytes(body);
        self.count_body(filtered.as_str())
    }

    /// Count term occurrences using an already-parsed [`syn::File`] AST
    /// (zero re-parsing).
    pub fn count_with_ast(
        &self,
        body: &str,
        ast: &syn::File,
        filter: &crate::cfg::ProductionFilter,
    ) -> (BTreeMap<String, u64>, f64) {
        let filtered = filter.strip_masked_bytes_with_ast(body, ast);
        self.count_body(filtered.as_str())
    }

    fn count_body(&self, body: &str) -> (BTreeMap<String, u64>, f64) {
        // Cache the noise-stripped body across token / identifier
        // mode terms so a 1000-line file isn't scanned 50 times by
        // 50 token-mode terms. `count_on_stripped` skips the redundant
        // second strip that the public `count` would otherwise do.
        let mut stripped: Option<String> = None;
        let mut hits: BTreeMap<String, u64> = BTreeMap::new();
        let mut total: f64 = 0.0;
        for t in &self.terms {
            let count = match t.mode {
                MatchMode::Substring => token_match::count(body, &t.pattern, MatchMode::Substring),
                MatchMode::Token | MatchMode::Identifier => {
                    let s = stripped.get_or_insert_with(|| token_match::strip_rust_noise(body));
                    token_match::count_on_stripped(s, &t.pattern, t.mode)
                }
            } as u64;
            if count > 0 {
                hits.insert(t.pattern.clone(), count);
                total += count as f64 * t.weight;
            }
        }
        (hits, total)
    }
}

fn is_valid_rust_identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first == b'_' || first.is_ascii_alphabetic()) {
        return false;
    }
    bytes.all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

#[derive(Debug, Deserialize)]
struct InvariantsToml {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    terms: Vec<InvariantTerm>,
}

fn default_schema_version() -> u32 {
    INVARIANTS_TOML_SCHEMA_VERSION
}

#[derive(Debug, Deserialize)]
struct InvariantTerm {
    pattern: String,
    #[serde(default)]
    weight: Option<f64>,
    /// F699 Phase 5 — optional per-term match mode. Default is
    /// [`MatchMode::Token`] unless explicitly configured otherwise.
    /// `match = "token"` strips Rust comments + string literals before
    /// counting; `match = "identifier"` additionally requires the
    /// pattern itself to be a valid Rust identifier and matches it
    /// only against complete identifier tokens.
    #[serde(default, rename = "match")]
    match_mode: Option<MatchMode>,
}

#[derive(Debug, Clone)]
pub enum ConfigError {
    Parse(String),
    SchemaVersion {
        got: u32,
        want: u32,
    },
    EmptyPattern,
    /// F699 Phase 5 — `match = "identifier"` was set but the pattern
    /// is not a valid Rust identifier. The counter would always
    /// return 0 for this term; better to fail loudly at config-load.
    IdentifierModeNeedsIdentifier(String),
    Io {
        path: String,
        reason: String,
    },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Parse(e) => write!(f, "invariants.toml parse: {e}"),
            ConfigError::SchemaVersion { got, want } => {
                write!(f, "invariants.toml schema_version {got}, expected {want}")
            }
            ConfigError::EmptyPattern => write!(f, "invariants.toml term has empty pattern"),
            ConfigError::IdentifierModeNeedsIdentifier(p) => write!(
                f,
                "invariants.toml: pattern {p:?} has match=\"identifier\" but is not a valid Rust identifier"
            ),
            ConfigError::Io { path, reason } => write!(f, "read {path}: {reason}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Walk the file paths in `metrics.per_file` and produce a per-path
/// raw count + per-term hit summary. Files that can't be read are
/// silently skipped; per the F691 rule "missing data does not fail the
/// scan", an unreadable file is treated as having no invariant
/// mentions.
///
/// The orchestrator calls this after invocation aggregation, when the
/// authoritative file paths are known. Reading the source files once
/// here is cheaper than threading an extra HIR pass through the
/// collector for what is structurally a presence check.
pub fn collect_for_paths<I, P>(paths: I, counter: &InvariantCounter) -> InvariantIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    collect_for_paths_with_filter(paths, counter, &crate::cfg::ProductionFilter::default())
}

pub fn collect_for_paths_with_filter<I, P>(
    paths: I,
    counter: &InvariantCounter,
    filter: &crate::cfg::ProductionFilter,
) -> InvariantIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    collect_for_paths_in_root_with_filter(paths, Path::new("."), counter, filter)
}

pub fn collect_for_paths_in_root_with_filter<I, P>(
    paths: I,
    source_root: &Path,
    counter: &InvariantCounter,
    filter: &crate::cfg::ProductionFilter,
) -> InvariantIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    let mut by_path: BTreeMap<String, FileInvariants> = BTreeMap::new();
    if counter.is_empty() {
        return InvariantIndex {
            by_path,
            counter_was_empty: true,
        };
    }
    let collected: Vec<String> = paths.into_iter().map(|p| p.as_ref().to_string()).collect();
    let test_context =
        crate::cfg::TestContextIndex::for_paths_with_filter(&collected, source_root, filter);
    for path in collected {
        if !filter.is_production_path_in_root(source_root, &path) || test_context.is_test(&path) {
            continue;
        }
        let full_path = if Path::new(&path).is_absolute() {
            std::path::PathBuf::from(&path)
        } else {
            source_root.join(&path)
        };
        let body = match std::fs::read_to_string(&full_path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let (hits, total) = counter.count_with_filter(&body, filter);
        if !hits.is_empty() || total > 0.0 {
            by_path.insert(path, FileInvariants { hits, total });
        } else {
            by_path.insert(
                path,
                FileInvariants {
                    hits: BTreeMap::new(),
                    total: 0.0,
                },
            );
        }
    }
    InvariantIndex {
        by_path,
        counter_was_empty: false,
    }
}

/// Cache-backed invariant counting with zero disk reads and zero `syn::parse_file`
/// calls (reuses [`crate::source::WorkspaceSourceCache`] source text and ASTs).
pub fn collect_for_cache_with_filter<I, P>(
    cache: &crate::source::WorkspaceSourceCache,
    paths: I,
    counter: &InvariantCounter,
    filter: &crate::cfg::ProductionFilter,
) -> InvariantIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    if counter.is_empty() {
        return InvariantIndex {
            by_path: BTreeMap::new(),
            counter_was_empty: true,
        };
    }
    let test_context = crate::cfg::TestContextIndex::from_cache(cache, filter);
    collect_for_cache_with_test_context(cache, paths, counter, filter, &test_context)
}

/// Cache-backed invariant counting reusing a precomputed
/// [`crate::cfg::TestContextIndex`].
pub fn collect_for_cache_with_test_context<I, P>(
    cache: &crate::source::WorkspaceSourceCache,
    paths: I,
    counter: &InvariantCounter,
    filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
) -> InvariantIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    let mut by_path: BTreeMap<String, FileInvariants> = BTreeMap::new();
    if counter.is_empty() {
        return InvariantIndex {
            by_path,
            counter_was_empty: true,
        };
    }
    for raw_path in paths {
        let path = raw_path.as_ref().to_string();
        let Some(cached) = cache.get(&path) else {
            continue;
        };
        if !cached.is_production_for(filter) || test_context.is_test(&cached.relative_path) {
            continue;
        }
        let (hits, total) = if let Some(ast) = cached.parsed() {
            counter.count_with_ast(cached.source_str(), &ast, filter)
        } else {
            counter.count_with_filter(cached.source_str(), filter)
        };
        if !hits.is_empty() || total > 0.0 {
            by_path.insert(path, FileInvariants { hits, total });
        } else {
            by_path.insert(
                path,
                FileInvariants {
                    hits: BTreeMap::new(),
                    total: 0.0,
                },
            );
        }
    }
    InvariantIndex {
        by_path,
        counter_was_empty: false,
    }
}

/// Per-file invariant evidence. Empty when the file produced no
/// matches but the counter was populated; the `counter_was_empty` flag
/// on the parent index distinguishes "no terms configured" from
/// "configured but no matches".
#[derive(Debug, Clone, Default)]
pub struct FileInvariants {
    pub hits: BTreeMap<String, u64>,
    pub total: f64,
}

/// The full per-scan invariant index, plus a flag indicating whether
/// the counter was empty (so the triage layer can emit
/// `available = false` rather than `available = true, raw = 0`).
#[derive(Debug, Clone, Default)]
pub struct InvariantIndex {
    pub by_path: BTreeMap<String, FileInvariants>,
    pub counter_was_empty: bool,
}

impl InvariantIndex {
    pub fn lane_available(&self) -> bool {
        !self.counter_was_empty
    }

    pub fn for_path(&self, path: &str) -> Option<&FileInvariants> {
        self.by_path.get(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_counter_returns_zero() {
        let c = InvariantCounter::empty();
        assert!(c.is_empty());
        let (hits, total) = c.count("apply_changeset apply_changeset");
        assert!(hits.is_empty());
        assert_eq!(total, 0.0);
    }

    #[test]
    fn loads_terms_and_counts_substring_occurrences() {
        let toml = r#"
schema_version = 1

[[terms]]
pattern = "apply_changeset"

[[terms]]
pattern = "ChangesetOp"
weight = 0.5
"#;
        let c = InvariantCounter::from_toml(toml).unwrap();
        let body = "fn apply_changeset() { ChangesetOp::Apply; ChangesetOp::Reject; }";
        let (hits, total) = c.count(body);
        assert_eq!(hits.get("apply_changeset"), Some(&1));
        assert_eq!(hits.get("ChangesetOp"), Some(&2));
        // 1 * 1.0 + 2 * 0.5 = 2.0
        assert!((total - 2.0).abs() < 1e-9);
    }

    #[test]
    fn missing_file_loads_as_empty() {
        let c = InvariantCounter::load_or_empty("/tmp/does/not/exist/invariants.toml").unwrap();
        assert!(c.is_empty());
    }

    #[test]
    fn schema_version_mismatch_is_an_error() {
        let toml = r#"
schema_version = 99
[[terms]]
pattern = "x"
"#;
        let err = InvariantCounter::from_toml(toml).unwrap_err();
        assert!(matches!(err, ConfigError::SchemaVersion { .. }));
    }

    #[test]
    fn empty_pattern_is_rejected() {
        let toml = r#"
schema_version = 1
[[terms]]
pattern = ""
"#;
        let err = InvariantCounter::from_toml(toml).unwrap_err();
        assert!(matches!(err, ConfigError::EmptyPattern));
    }

    #[test]
    fn substring_counter_handles_overlapping_inputs_non_overlapping() {
        // "aa" in "aaaa" yields 2 (non-overlapping), not 3.
        assert_eq!(token_match::count("aaaa", "aa", MatchMode::Substring), 2);
        assert_eq!(token_match::count("aaa", "aa", MatchMode::Substring), 1);
    }

    #[test]
    fn substring_counter_returns_zero_for_empty_pattern() {
        assert_eq!(token_match::count("anything", "", MatchMode::Substring), 0);
    }

    #[test]
    fn collect_for_paths_with_empty_counter_marks_unavailable() {
        let idx = collect_for_paths(["nonexistent.rs"], &InvariantCounter::empty());
        assert!(!idx.lane_available());
    }

    /// F699 Phase 5 — token mode strips Rust comments and string
    /// literals before counting, so a doc comment that names the
    /// invariant doesn't inflate the file's score.
    #[test]
    fn token_mode_excludes_comments_and_strings() {
        let toml = r#"
schema_version = 1

[[terms]]
pattern = "apply_changeset"
match = "token"
"#;
        let c = InvariantCounter::from_toml(toml).unwrap();
        let body = r#"
/// `apply_changeset` is the canonical authority entry.
fn caller() {
    let msg = "apply_changeset failed";
    apply_changeset();
}
// also: apply_changeset (in a comment)
"#;
        let (hits, total) = c.count(body);
        // Substring would have counted 4; token mode counts the lone
        // call site.
        assert_eq!(hits.get("apply_changeset"), Some(&1));
        assert!((total - 1.0).abs() < 1e-9);
    }

    /// F699 Phase 5 — identifier mode is strict token equality. A
    /// suffix-extended identifier like `apply_changeset_internal` is
    /// its own token and never equals `apply_changeset`.
    #[test]
    fn identifier_mode_excludes_extended_identifiers() {
        let toml = r#"
schema_version = 1

[[terms]]
pattern = "apply_changeset"
match = "identifier"
"#;
        let c = InvariantCounter::from_toml(toml).unwrap();
        let body = "apply_changeset apply_changeset_internal apply_changeset";
        let (hits, _) = c.count(body);
        assert_eq!(hits.get("apply_changeset"), Some(&2));
    }

    /// F699 Phase 5 — `match = "identifier"` with a non-identifier
    /// pattern fails at config load. Catching this at parse time
    /// prevents silent zero-count terms.
    #[test]
    fn identifier_mode_rejects_non_identifier_pattern() {
        let toml = r#"
schema_version = 1

[[terms]]
pattern = "serde_json::json!"
match = "identifier"
"#;
        let err = InvariantCounter::from_toml(toml).unwrap_err();
        assert!(matches!(err, ConfigError::IdentifierModeNeedsIdentifier(_)));
    }

    /// HE989 / R10 — default mode is token, stripping comments and strings.
    #[test]
    fn default_mode_is_token() {
        let toml = r#"
schema_version = 1

[[terms]]
pattern = "apply_changeset"
"#;
        let c = InvariantCounter::from_toml(toml).unwrap();
        let body = r#"
/// apply_changeset doc
fn x() { let s = "apply_changeset"; apply_changeset(); }
"#;
        let (hits, _) = c.count(body);
        assert_eq!(hits.get("apply_changeset"), Some(&1));
    }

    #[test]
    fn explicit_substring_mode_counts_all() {
        let toml = r#"
schema_version = 1

[[terms]]
pattern = "apply_changeset"
match = "substring"
"#;
        let c = InvariantCounter::from_toml(toml).unwrap();
        let body = r#"
/// apply_changeset doc
fn x() { let s = "apply_changeset"; apply_changeset(); }
"#;
        let (hits, _) = c.count(body);
        assert_eq!(hits.get("apply_changeset"), Some(&3));
    }

    /// F699 Phase 5 — mixed-mode terms in one config compose
    /// correctly. The strip pass runs once per file body.
    #[test]
    fn mixed_modes_compose_in_one_counter() {
        let toml = r#"
schema_version = 1

[[terms]]
pattern = "apply_changeset"
match = "identifier"

[[terms]]
pattern = "ChangesetOp"
match = "token"

[[terms]]
pattern = "TODO"
match = "substring"
"#;
        let c = InvariantCounter::from_toml(toml).unwrap();
        let body = r#"
// TODO: apply_changeset / ChangesetOp
fn x() {
    apply_changeset();
    ChangesetOp::Apply;
    let s = "ChangesetOp inside string";
}
"#;
        let (hits, _) = c.count(body);
        // identifier: only the function call.
        assert_eq!(hits.get("apply_changeset"), Some(&1));
        // token: the enum reference, NOT the comment or the string.
        assert_eq!(hits.get("ChangesetOp"), Some(&1));
        // substring: counted in the comment (1).
        assert_eq!(hits.get("TODO"), Some(&1));
    }
}
