//! Ceremony pattern counters: configurable substring families that
//! feed the `boundary_friction` and `compression_opportunity` lanes.
//!
//! Sister module to `invariants.rs`. The vocabulary is project-specific
//! (which boundary patterns count as "ceremony" depends on what the
//! consumer's adapter layer looks like) so `heuristic-rs` ships only
//! the loader + counter and reads the family list from
//! `.heur/ceremony.toml` in the consuming repo.
//!
//! Per F691 Slice 7, this powers two refinements on the existing
//! triage envelope:
//!
//! - `boundary_friction` graduates from "always unavailable" to
//!   `available = true` whenever the consumer ships a ceremony config.
//!   Raw value is the weighted sum of boundary-family hits per file.
//! - `compression_opportunity` gains a *supplementary* signal on top
//!   of its existing repeated-batch-key component — pattern families
//!   classified as compression candidates contribute additively.
//!
//! Default counting is Rust-aware token matching. Consumers can opt into
//! raw substring matching per family with `match = "substring"`.

use super::token_match::{self, MatchMode};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

use super::LaneEvidence;

/// Schema version of `.heur/ceremony.toml`.
pub const CEREMONY_TOML_SCHEMA_VERSION: u32 = 1;

/// Which triage lane a family contributes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyLane {
    BoundaryFriction,
    CompressionOpportunity,
}

impl CeremonyLane {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "boundary_friction" => Some(Self::BoundaryFriction),
            "compression_opportunity" => Some(Self::CompressionOpportunity),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledFamily {
    lane: CeremonyLane,
    family: String,
    patterns: Vec<String>,
    weight: f64,
    mode: MatchMode,
}

/// In-memory ceremony counter. Compiled once per scan, reused across
/// files via the `count` method.
#[derive(Debug, Clone, Default)]
pub struct CeremonyCounter {
    families: Vec<CompiledFamily>,
}

impl CeremonyCounter {
    /// Empty counter — both ceremony lanes remain in their pre-Slice-7
    /// state (boundary unavailable; compression backed only by the
    /// repeated-batch-key signal).
    pub fn empty() -> Self {
        Self::default()
    }

    /// `true` when no families are configured. Drives the
    /// `boundary_friction` lane's availability flag.
    pub fn is_empty(&self) -> bool {
        self.families.is_empty()
    }

    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let parsed: CeremonyToml =
            toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        if parsed.schema_version != CEREMONY_TOML_SCHEMA_VERSION {
            return Err(ConfigError::SchemaVersion {
                got: parsed.schema_version,
                want: CEREMONY_TOML_SCHEMA_VERSION,
            });
        }
        let mut families = Vec::with_capacity(parsed.ceremony_patterns.len());
        for entry in parsed.ceremony_patterns {
            let lane = CeremonyLane::parse(&entry.lane)
                .ok_or_else(|| ConfigError::UnknownLane(entry.lane.clone()))?;
            if entry.family.is_empty() {
                return Err(ConfigError::EmptyFamily);
            }
            if entry.patterns.is_empty() {
                return Err(ConfigError::EmptyPatternList(entry.family));
            }
            for pat in &entry.patterns {
                if pat.is_empty() {
                    return Err(ConfigError::EmptyPattern(entry.family.clone()));
                }
            }
            let mode = entry.match_mode.unwrap_or_default();
            families.push(CompiledFamily {
                lane,
                family: entry.family,
                patterns: entry.patterns,
                weight: entry.weight.unwrap_or(1.0),
                mode,
            });
        }
        Ok(Self { families })
    }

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

    /// Count ceremony pattern hits in `body`, excluding inline test-only code
    /// under the default [`crate::cfg::ProductionFilter`].
    pub fn count(&self, body: &str) -> CeremonyHits {
        self.count_with_filter(body, &crate::cfg::ProductionFilter::default())
    }

    /// Count ceremony pattern hits in `body`, excluding code masked by `filter`
    /// (`#[cfg(test)]`, `#[test]`, and configured `dev_only_features`).
    ///
    /// F699 Phase 5 — each family applies its configured
    /// [`MatchMode`] (default token). Token / identifier modes
    /// share one strip pass per file.
    pub fn count_with_filter(
        &self,
        body: &str,
        filter: &crate::cfg::ProductionFilter,
    ) -> CeremonyHits {
        let filtered = filter.strip_masked_bytes(body);
        self.count_body(filtered.as_str())
    }

    /// Count ceremony pattern hits using an already-parsed [`syn::File`] AST
    /// (zero re-parsing).
    pub fn count_with_ast(
        &self,
        body: &str,
        ast: &syn::File,
        filter: &crate::cfg::ProductionFilter,
    ) -> CeremonyHits {
        let filtered = filter.strip_masked_bytes_with_ast(body, ast);
        self.count_body(filtered.as_str())
    }

    fn count_body(&self, body: &str) -> CeremonyHits {
        let mut hits = CeremonyHits::default();
        let mut stripped: Option<String> = None;
        for fam in &self.families {
            let mut count = 0u64;
            for pat in &fam.patterns {
                count += match fam.mode {
                    MatchMode::Substring => token_match::count(body, pat, MatchMode::Substring),
                    MatchMode::Token | MatchMode::Identifier => {
                        let s = stripped.get_or_insert_with(|| token_match::strip_rust_noise(body));
                        token_match::count_on_stripped(s, pat, fam.mode)
                    }
                } as u64;
            }
            if count == 0 {
                continue;
            }
            let weighted = count as f64 * fam.weight;
            let evidence = LaneEvidence {
                kind: "ceremony_family".into(),
                term: None,
                name: Some(fam.family.clone()),
                count: Some(count),
                span_lines: None,
                branches: None,
            };
            match fam.lane {
                CeremonyLane::BoundaryFriction => {
                    hits.boundary_total += weighted;
                    hits.boundary_evidence.push(evidence);
                }
                CeremonyLane::CompressionOpportunity => {
                    hits.compression_total += weighted;
                    hits.compression_evidence.push(evidence);
                }
            }
        }
        // Stable evidence ordering: highest count first, family name
        // second. Keeps JSON output reproducible across scans.
        sort_evidence(&mut hits.boundary_evidence);
        sort_evidence(&mut hits.compression_evidence);
        hits
    }
}

fn sort_evidence(ev: &mut Vec<LaneEvidence>) {
    ev.sort_by(|a, b| {
        b.count
            .unwrap_or(0)
            .cmp(&a.count.unwrap_or(0))
            .then_with(|| a.name.cmp(&b.name))
    });
    // Cap at four families per lane so authority files with many
    // pattern matches don't bloat the JSON envelope.
    ev.truncate(4);
}

/// Per-file ceremony hits.
#[derive(Debug, Clone, Default)]
pub struct CeremonyHits {
    pub boundary_total: f64,
    pub boundary_evidence: Vec<LaneEvidence>,
    pub compression_total: f64,
    pub compression_evidence: Vec<LaneEvidence>,
}

/// Per-scan ceremony index, with a flag indicating whether the counter
/// was non-empty (so the triage layer can flip `boundary_friction` to
/// available when at least one family is configured, even on files
/// that scored zero).
#[derive(Debug, Clone, Default)]
pub struct CeremonyIndex {
    pub by_path: BTreeMap<String, CeremonyHits>,
    pub counter_was_empty: bool,
}

impl CeremonyIndex {
    pub fn lane_available(&self) -> bool {
        !self.counter_was_empty
    }

    pub fn for_path(&self, path: &str) -> Option<&CeremonyHits> {
        self.by_path.get(path)
    }
}

pub fn collect_for_paths<I, P>(paths: I, counter: &CeremonyCounter) -> CeremonyIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    collect_for_paths_with_filter(paths, counter, &crate::cfg::ProductionFilter::default())
}

pub fn collect_for_paths_with_filter<I, P>(
    paths: I,
    counter: &CeremonyCounter,
    filter: &crate::cfg::ProductionFilter,
) -> CeremonyIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    collect_for_paths_in_root_with_filter(paths, Path::new("."), counter, filter)
}

pub fn collect_for_paths_in_root_with_filter<I, P>(
    paths: I,
    source_root: &Path,
    counter: &CeremonyCounter,
    filter: &crate::cfg::ProductionFilter,
) -> CeremonyIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    if counter.is_empty() {
        return CeremonyIndex {
            by_path: BTreeMap::new(),
            counter_was_empty: true,
        };
    }
    let collected: Vec<String> = paths.into_iter().map(|p| p.as_ref().to_string()).collect();
    let test_context =
        crate::cfg::TestContextIndex::for_paths_with_filter(&collected, source_root, filter);
    let mut by_path: BTreeMap<String, CeremonyHits> = BTreeMap::new();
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
            Err(_) => {
                by_path.insert(path, CeremonyHits::default());
                continue;
            }
        };
        by_path.insert(path, counter.count_with_filter(&body, filter));
    }
    CeremonyIndex {
        by_path,
        counter_was_empty: false,
    }
}

/// Cache-backed ceremony pattern counting with zero disk reads and zero
/// `syn::parse_file` calls (reuses [`crate::source::WorkspaceSourceCache`]).
pub fn collect_for_cache_with_filter<I, P>(
    cache: &crate::source::WorkspaceSourceCache,
    paths: I,
    counter: &CeremonyCounter,
    filter: &crate::cfg::ProductionFilter,
) -> CeremonyIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    if counter.is_empty() {
        return CeremonyIndex {
            by_path: BTreeMap::new(),
            counter_was_empty: true,
        };
    }
    let test_context = crate::cfg::TestContextIndex::from_cache(cache, filter);
    collect_for_cache_with_test_context(cache, paths, counter, filter, &test_context)
}

/// Cache-backed ceremony pattern counting reusing a precomputed
/// [`crate::cfg::TestContextIndex`].
pub fn collect_for_cache_with_test_context<I, P>(
    cache: &crate::source::WorkspaceSourceCache,
    paths: I,
    counter: &CeremonyCounter,
    filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
) -> CeremonyIndex
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    if counter.is_empty() {
        return CeremonyIndex {
            by_path: BTreeMap::new(),
            counter_was_empty: true,
        };
    }
    let mut by_path: BTreeMap<String, CeremonyHits> = BTreeMap::new();
    for raw_path in paths {
        let path = raw_path.as_ref().to_string();
        if !filter.is_production_path_in_root(cache.workspace_root(), &path)
            || test_context.is_test(&path)
        {
            continue;
        }
        let Some(cached) = cache.get(&path) else {
            by_path.insert(path, CeremonyHits::default());
            continue;
        };
        if !cached.is_production_for(filter) || test_context.is_test(&cached.relative_path) {
            continue;
        }
        let hits = if let Some(ast) = cached.parsed() {
            counter.count_with_ast(cached.source_str(), &ast, filter)
        } else {
            counter.count_with_filter(cached.source_str(), filter)
        };
        by_path.insert(path, hits);
    }
    CeremonyIndex {
        by_path,
        counter_was_empty: false,
    }
}

#[derive(Debug, Deserialize)]
struct CeremonyToml {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    ceremony_patterns: Vec<CeremonyPatternEntry>,
}

fn default_schema_version() -> u32 {
    CEREMONY_TOML_SCHEMA_VERSION
}

#[derive(Debug, Deserialize)]
struct CeremonyPatternEntry {
    lane: String,
    family: String,
    #[serde(default)]
    patterns: Vec<String>,
    #[serde(default)]
    weight: Option<f64>,
    /// F699 Phase 5 — optional per-family match mode. Default
    /// [`MatchMode::Token`] is used when this field is absent.
    #[serde(default, rename = "match")]
    match_mode: Option<MatchMode>,
}

#[derive(Debug, Clone)]
pub enum ConfigError {
    Parse(String),
    SchemaVersion { got: u32, want: u32 },
    UnknownLane(String),
    EmptyFamily,
    EmptyPattern(String),
    EmptyPatternList(String),
    Io { path: String, reason: String },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Parse(e) => write!(f, "ceremony.toml parse: {e}"),
            ConfigError::SchemaVersion { got, want } => {
                write!(f, "ceremony.toml schema_version {got}, expected {want}")
            }
            ConfigError::UnknownLane(s) => {
                write!(f, "ceremony.toml: unknown lane {s:?} (use boundary_friction or compression_opportunity)")
            }
            ConfigError::EmptyFamily => write!(f, "ceremony.toml: family name is required"),
            ConfigError::EmptyPattern(fam) => {
                write!(f, "ceremony.toml: family {fam:?} contains an empty pattern")
            }
            ConfigError::EmptyPatternList(fam) => {
                write!(f, "ceremony.toml: family {fam:?} has no patterns")
            }
            ConfigError::Io { path, reason } => write!(f, "read {path}: {reason}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_counter_returns_zero() {
        let c = CeremonyCounter::empty();
        assert!(c.is_empty());
        let hits = c.count("serde_json::json!() .map_err()");
        assert_eq!(hits.boundary_total, 0.0);
        assert!(hits.boundary_evidence.is_empty());
    }

    #[test]
    fn counts_boundary_and_compression_families_separately() {
        let toml = r#"
schema_version = 1

[[ceremony_patterns]]
lane = "boundary_friction"
family = "json_macro"
patterns = ["json!(", "serde_json::json!"]

[[ceremony_patterns]]
lane = "boundary_friction"
family = "string_key_lookup"
patterns = [".as_object_mut("]
weight = 1.5

[[ceremony_patterns]]
lane = "compression_opportunity"
family = "map_err"
patterns = [".map_err("]
"#;
        let c = CeremonyCounter::from_toml(toml).unwrap();
        let body = "json!({}); serde_json::json!({}); v.as_object_mut().insert(); x.map_err(into_err); y.map_err(io)";
        let hits = c.count(body);
        // boundary: json_macro hits 3 ("json!(" matches twice — once
        // standalone, once inside "serde_json::json!(" — plus the
        // bare "serde_json::json!" pattern hits once on the same
        // location), weight 1.0 → 3.0. string_key_lookup hits 1
        // with weight 1.5 → 1.5. Total 4.5.
        assert!(
            (hits.boundary_total - 4.5).abs() < 1e-9,
            "got {}",
            hits.boundary_total
        );
        assert_eq!(hits.boundary_evidence.len(), 2);
        // compression: 2 map_err hits
        assert!((hits.compression_total - 2.0).abs() < 1e-9);
        assert_eq!(hits.compression_evidence.len(), 1);
    }

    #[test]
    fn evidence_caps_at_four_families_per_lane() {
        let mut toml = String::from("schema_version = 1\n");
        for i in 0..6 {
            let _ = std::fmt::Write::write_fmt(
                &mut toml,
                format_args!(
                    "\n[[ceremony_patterns]]\nlane = \"boundary_friction\"\nfamily = \"f{i}\"\npatterns = [\"P{i}\"]\n"
                ),
            );
        }
        let c = CeremonyCounter::from_toml(&toml).unwrap();
        let body = "P0 P1 P2 P3 P4 P5";
        let hits = c.count(body);
        assert_eq!(hits.boundary_evidence.len(), 4);
    }

    #[test]
    fn unknown_lane_is_a_config_error() {
        let toml = r#"
schema_version = 1
[[ceremony_patterns]]
lane = "made_up"
family = "x"
patterns = ["y"]
"#;
        let err = CeremonyCounter::from_toml(toml).unwrap_err();
        assert!(matches!(err, ConfigError::UnknownLane(_)));
    }

    #[test]
    fn empty_pattern_list_is_a_config_error() {
        let toml = r#"
schema_version = 1
[[ceremony_patterns]]
lane = "boundary_friction"
family = "x"
patterns = []
"#;
        let err = CeremonyCounter::from_toml(toml).unwrap_err();
        assert!(matches!(err, ConfigError::EmptyPatternList(_)));
    }

    #[test]
    fn schema_version_mismatch_is_an_error() {
        let toml = r#"
schema_version = 99
[[ceremony_patterns]]
lane = "boundary_friction"
family = "x"
patterns = ["y"]
"#;
        let err = CeremonyCounter::from_toml(toml).unwrap_err();
        assert!(matches!(err, ConfigError::SchemaVersion { .. }));
    }

    #[test]
    fn missing_file_loads_as_empty() {
        let c = CeremonyCounter::load_or_empty("/tmp/does/not/exist/ceremony.toml").unwrap();
        assert!(c.is_empty());
    }

    #[test]
    fn collect_for_paths_with_empty_counter_marks_unavailable() {
        let idx = collect_for_paths(["nonexistent.rs"], &CeremonyCounter::empty());
        assert!(!idx.lane_available());
    }

    /// F699 Phase 5 — `match = "token"` on a ceremony family strips
    /// Rust comments and string literals before counting.
    #[test]
    fn token_mode_excludes_comments_and_strings() {
        let toml = r#"
schema_version = 1

[[ceremony_patterns]]
lane = "compression_opportunity"
family = "map_err"
patterns = [".map_err("]
match = "token"
"#;
        let c = CeremonyCounter::from_toml(toml).unwrap();
        let body = r#"
// .map_err( in a doc comment
fn caller() {
    let s = ".map_err( inside a string";
    x.map_err(into_err);
    y.map_err(io);
}
"#;
        let hits = c.count(body);
        // Substring would have matched the comment + string + 2
        // calls = 4. Token mode strips noise; only 2 real calls.
        assert!((hits.compression_total - 2.0).abs() < 1e-9, "{hits:?}");
    }

    /// HE989 / R10 — default mode is token matching (ignoring comments/strings).
    #[test]
    fn default_mode_is_token() {
        let toml = r#"
schema_version = 1

[[ceremony_patterns]]
lane = "compression_opportunity"
family = "map_err"
patterns = [".map_err("]
"#;
        let c = CeremonyCounter::from_toml(toml).unwrap();
        let body = r#"
// .map_err( in comment
let s = ".map_err( in string";
x.map_err(io);
"#;
        let hits = c.count(body);
        // Token mode ignores the comment and string literal → 1.
        assert!((hits.compression_total - 1.0).abs() < 1e-9);
    }

    #[test]
    fn explicit_substring_mode_counts_comments_and_strings() {
        let toml = r#"
schema_version = 1

[[ceremony_patterns]]
lane = "compression_opportunity"
family = "map_err"
match = "substring"
patterns = [".map_err("]
"#;
        let c = CeremonyCounter::from_toml(toml).unwrap();
        let body = r#"
// .map_err( in comment
let s = ".map_err( in string";
x.map_err(io);
"#;
        let hits = c.count(body);
        // Substring counts every occurrence including comment and string → 3.
        assert!((hits.compression_total - 3.0).abs() < 1e-9);
    }
}
