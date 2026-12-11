//! Peer-class classification for files in the scanned workspace.
//!
//! Maps a path to a peer-class label supplied by `.heur/boundary.toml`.
//! The crate ships no built-in path defaults — see this crate's CLAUDE.md
//! note that hardcoded project prefixes belong in a downstream plugin
//! crate, not here. With no config file present every file falls into
//! `"core"`, which is correct because the percentile-based scoring still
//! produces a useful global ranking; only peer-percentile reporting
//! becomes uninformative.
//!
//! F699 Phase 3 — peer-class labels are now arbitrary strings rather
//! than a closed set of `{authority, boundary, tui, core}`. A consumer
//! shipping a parser-style codebase can declare `class = "parser"` and
//! the label survives end-to-end (lane raw values, percentile groups,
//! report output). Built-in leverage allowances still only apply to
//! the legacy four classes; consumers can override them by adding a
//! `[[peer_class_allowances]]` table in `boundary.toml`.

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// Schema version of `.heur/boundary.toml`.
pub const BOUNDARY_TOML_SCHEMA_VERSION: u32 = 1;

/// In-memory peer-class classifier. Compiled once per `heur scan` run
/// and reused across the per-file lane computation.
#[derive(Debug, Clone, Default)]
pub struct PeerClassifier {
    rules: Vec<CompiledRule>,
    /// Optional override allowance table from
    /// `[[peer_class_allowances]]`. When present, takes precedence
    /// over the built-in defaults in
    /// `aggregate::peer_class_leverage_allowance`.
    allowances: BTreeMap<String, f64>,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    class: String,
    set: GlobSet,
}

impl PeerClassifier {
    /// Empty classifier — every path maps to `"core"`. Returned by the
    /// CLI when no config file is present so the scan never fails on
    /// missing project metadata.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Parse a `.heur/boundary.toml` document.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let parsed: BoundaryToml =
            toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        if parsed.schema_version != BOUNDARY_TOML_SCHEMA_VERSION {
            return Err(ConfigError::SchemaVersion {
                got: parsed.schema_version,
                want: BOUNDARY_TOML_SCHEMA_VERSION,
            });
        }
        let mut rules = Vec::with_capacity(parsed.peer_classes.len());
        for entry in parsed.peer_classes {
            let mut builder = GlobSetBuilder::new();
            for pat in &entry.globs {
                let glob = Glob::new(pat).map_err(|e| ConfigError::Glob {
                    pat: pat.clone(),
                    reason: e.to_string(),
                })?;
                builder.add(glob);
            }
            let set = builder
                .build()
                .map_err(|e| ConfigError::GlobSet(e.to_string()))?;
            rules.push(CompiledRule {
                class: entry.class,
                set,
            });
        }
        let mut allowances = BTreeMap::new();
        for entry in parsed.peer_class_allowances {
            allowances.insert(entry.class, entry.allowance);
        }
        Ok(Self { rules, allowances })
    }

    /// Load from a path. Missing file → `Ok(empty)` so the scan never
    /// fails when a consumer hasn't supplied a boundary config.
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

    /// Classify a path. The first rule (in declaration order) whose
    /// globset matches wins. Falls back to `"core"`.
    ///
    /// F699 Phase 3 — the returned label is the user-supplied class
    /// string verbatim. Unknown labels are no longer collapsed to
    /// `"core"`; if you typed `"parser"` in your config, you get
    /// `"parser"` back. Consumers can rely on this for downstream
    /// reporting without re-mapping.
    pub fn classify(&self, path: &str) -> &str {
        for rule in &self.rules {
            if rule.set.is_match(path) {
                return rule.class.as_str();
            }
        }
        "core"
    }

    /// Optional override for the leverage allowance applied to this
    /// peer class. Returns `None` when the consumer has not supplied
    /// a `[[peer_class_allowances]]` row for `class` — the caller
    /// then falls back to the built-in default.
    pub fn allowance_override(&self, class: &str) -> Option<f64> {
        self.allowances.get(class).copied()
    }
}

#[derive(Debug, Deserialize)]
struct BoundaryToml {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    peer_classes: Vec<PeerClassEntry>,
    /// F699 Phase 3 — optional `[[peer_class_allowances]]` rows.
    /// Accepts arbitrary class labels (matching peer_classes above)
    /// so consumers can tune leverage allowances for their own
    /// peer-class taxonomies. Missing → fall through to built-in.
    #[serde(default)]
    peer_class_allowances: Vec<PeerClassAllowance>,
}

fn default_schema_version() -> u32 {
    BOUNDARY_TOML_SCHEMA_VERSION
}

#[derive(Debug, Deserialize)]
struct PeerClassEntry {
    class: String,
    #[serde(default)]
    globs: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PeerClassAllowance {
    class: String,
    /// Magnitude subtracted from `leverage` for files in this peer
    /// class. The asserted policy guidance is ≤ 6 points; the loader does
    /// not clamp — a misconfigured value is the consumer's choice. Corpus
    /// effects should be checked with `scripts/verify_corpus_expectations.py`.
    allowance: f64,
}

#[derive(Debug, Clone)]
pub enum ConfigError {
    Parse(String),
    SchemaVersion { got: u32, want: u32 },
    Glob { pat: String, reason: String },
    GlobSet(String),
    Io { path: String, reason: String },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Parse(e) => write!(f, "boundary.toml parse: {e}"),
            ConfigError::SchemaVersion { got, want } => {
                write!(f, "boundary.toml schema_version {got}, expected {want}")
            }
            ConfigError::Glob { pat, reason } => write!(f, "invalid glob {pat:?}: {reason}"),
            ConfigError::GlobSet(e) => write!(f, "globset build: {e}"),
            ConfigError::Io { path, reason } => write!(f, "read {path}: {reason}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_classifier_returns_core_for_everything() {
        let pc = PeerClassifier::empty();
        assert_eq!(pc.classify("acme-core/src/store/changeset.rs"), "core");
        assert_eq!(pc.classify("anything.rs"), "core");
    }

    #[test]
    fn glob_match_picks_first_class() {
        let toml = r#"
schema_version = 1
[[peer_classes]]
class = "authority"
globs = ["acme-core/src/store/**", "acme-core/src/model/**"]

[[peer_classes]]
class = "boundary"
globs = ["app-gateway/src/tools/**", "service-api/src/routes*"]

[[peer_classes]]
class = "tui"
globs = ["src/tui/**"]
"#;
        let pc = PeerClassifier::from_toml(toml).unwrap();
        assert_eq!(pc.classify("acme-core/src/store/changeset.rs"), "authority");
        assert_eq!(pc.classify("acme-core/src/model/task.rs"), "authority");
        assert_eq!(pc.classify("app-gateway/src/tools/read.rs"), "boundary");
        assert_eq!(pc.classify("service-api/src/routes.rs"), "boundary");
        assert_eq!(pc.classify("src/tui/render/detail.rs"), "tui");
        assert_eq!(pc.classify("src/cli/show.rs"), "core");
    }

    /// F699 Phase 3 — custom labels survive end-to-end. Pre-F699 the
    /// classifier collapsed unknown classes to `"core"`, which hid
    /// consumer intent on generic projects.
    #[test]
    fn custom_class_label_is_preserved() {
        let toml = r#"
schema_version = 1
[[peer_classes]]
class = "parser"
globs = ["src/parser/**"]

[[peer_classes]]
class = "embedded"
globs = ["src/embedded/**"]

[[peer_classes]]
class = "driver"
globs = ["src/drivers/**"]
"#;
        let pc = PeerClassifier::from_toml(toml).unwrap();
        assert_eq!(pc.classify("src/parser/grammar.rs"), "parser");
        assert_eq!(pc.classify("src/embedded/runtime.rs"), "embedded");
        assert_eq!(pc.classify("src/drivers/usb.rs"), "driver");
        assert_eq!(pc.classify("src/lib.rs"), "core");
    }

    #[test]
    fn schema_version_mismatch_is_an_error() {
        let toml = r#"
schema_version = 99
[[peer_classes]]
class = "authority"
globs = []
"#;
        let err = PeerClassifier::from_toml(toml).unwrap_err();
        assert!(matches!(err, ConfigError::SchemaVersion { .. }));
    }

    #[test]
    fn missing_file_loads_as_empty_not_error() {
        let pc = PeerClassifier::load_or_empty("/tmp/does/not/exist/boundary.toml").unwrap();
        assert_eq!(pc.classify("anything"), "core");
    }

    /// F699 Phase 3 — `[[peer_class_allowances]]` rows are exposed via
    /// `allowance_override`. The aggregate stage prefers this value
    /// over the built-in default.
    #[test]
    fn allowance_override_is_loaded() {
        let toml = r#"
schema_version = 1
[[peer_classes]]
class = "parser"
globs = ["src/parser/**"]

[[peer_class_allowances]]
class = "parser"
allowance = 4.5
"#;
        let pc = PeerClassifier::from_toml(toml).unwrap();
        assert_eq!(pc.allowance_override("parser"), Some(4.5));
        assert_eq!(pc.allowance_override("nope"), None);
    }

    #[test]
    fn allowance_override_default_is_empty() {
        let pc = PeerClassifier::empty();
        assert_eq!(pc.allowance_override("authority"), None);
    }
}
