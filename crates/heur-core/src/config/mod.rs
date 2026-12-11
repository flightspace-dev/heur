//! Fail-closed Workspace Configuration v2 (`.heur/domain.toml` + `.heur/policy.toml`),
//! directory allowlist, environment-variable ban, and 100% set-inclusion `PolicyDiff`
//! (`[[HE1109]]` Part I §4, Part II §3, Phase 4 Item 17).
//!
//! Strictly separates:
//! - [`.heur/domain.toml`](domain::DomainConfig) — ungated advisory vocabulary and
//!   Human Review Lens display thresholds (edits never alter gated findings and never
//!   trigger `PolicyRelaxed`).
//! - [`.heur/policy.toml`](policy::PolicyConfig) — lockable via `CODEOWNERS`; 100%
//!   canonicalized into [`PolicySnapshot`] with zero ungated carve-outs.

pub mod domain;
pub mod policy;
pub mod policy_diff;

#[cfg(test)]
mod tests;

pub use domain::{
    AdvisoryZoneRule, CommentConfig, DiagnosticShapeThresholds, DomainConfig,
    DuplicationFilterRule, InvariantTermRule, MatchMode, PeerClassRule,
};
pub use policy::{
    ClippyIngestPolicy, ExclusionPolicyConfig, GatePolicyConfig, PolicyConfig, PolicyStage,
    SuppressionGateMode, TierStagesConfig, TriggerListConfig, DEFAULT_COVERAGE_FLOOR,
};
pub use policy_diff::{
    CanonicalClippyIngest, CanonicalExclusions, CanonicalGatePolicy, CanonicalTierStages,
    CanonicalTriggerLists, PolicyDiff, PolicyRelaxation, PolicySnapshot, PolicyTightening,
};

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

/// Schema version required by both `.heur/domain.toml` and `.heur/policy.toml`.
pub const CONFIG_SCHEMA_VERSION: u32 = 2;

/// Primary workspace configuration directory name.
pub const HEUR_DIR_NAME: &str = ".heur";

/// Retired legacy configuration directory name (`.heuristic/comments.toml`).
pub const LEGACY_HEURISTIC_DIR_NAME: &str = ".heuristic";

/// Filename of the ungated advisory domain config inside `.heur/`.
pub const DOMAIN_TOML_NAME: &str = "domain.toml";

/// Filename of the gated policy config inside `.heur/`.
pub const POLICY_TOML_NAME: &str = "policy.toml";

/// Workspace-relative path to `.heur/domain.toml`.
pub const DOMAIN_TOML_PATH: &str = ".heur/domain.toml";

/// Workspace-relative path to `.heur/policy.toml`.
pub const POLICY_TOML_PATH: &str = ".heur/policy.toml";

/// Exact set of `.toml` filenames permitted directly inside `.heur/` under schema v2.
pub const ALLOWED_HEUR_TOML_FILES: &[&str] = &[DOMAIN_TOML_NAME, POLICY_TOML_NAME];

/// Exact allowlist of internal runner IPC environment variables exempt from the
/// `HEUR_*` / `HEURISTIC_*` ban (`[[HE1109]]` Part II §3).
///
/// All other `HEUR_*` and `HEURISTIC_*` variables — including retired
/// `HEURISTIC_STRICT`, `HEURISTIC_RUN_ID`, `HEUR_*_THRESHOLD`, and
/// `HEUR_ALLOW_UNINITIALIZED` — are forbidden.
pub const ALLOWED_INTERNAL_IPC_ENV_VARS: &[&str] = &["HEURISTIC_RUN_DIR", "HEUR_HIR_BIN"];

/// Fail-closed configuration error for schema v2 loading and validation.
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigError {
    Io {
        path: String,
        reason: String,
    },
    Parse {
        file: String,
        reason: String,
    },
    SchemaVersion {
        file: String,
        got: u32,
        want: u32,
    },
    InvalidGlob {
        file: String,
        field: String,
        pattern: String,
        reason: String,
    },
    InvalidValue {
        file: String,
        field: String,
        reason: String,
    },
    InvalidClippyIngestLint {
        lint: String,
        error: crate::catalog::ClippyIngestLintError,
    },
    UnexpectedTomlFiles {
        dir: String,
        files: Vec<String>,
    },
    LegacyConfigDir {
        path: String,
    },
    ForbiddenEnvVars {
        vars: Vec<String>,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, reason } => write!(f, "failed to read {path}: {reason}"),
            Self::Parse { file, reason } => write!(f, "{file}: TOML parse error: {reason}"),
            Self::SchemaVersion { file, got, want } => {
                write!(f, "{file}: unsupported schema_version {got} (expected {want})")
            }
            Self::InvalidGlob {
                file,
                field,
                pattern,
                reason,
            } => write!(
                f,
                "{file}: invalid glob in `{field}` ({pattern:?}): {reason}"
            ),
            Self::InvalidValue {
                file,
                field,
                reason,
            } => write!(f, "{file}: invalid value for `{field}`: {reason}"),
            Self::InvalidClippyIngestLint { lint, error } => {
                write!(f, "{POLICY_TOML_PATH}: [clippy_ingest].lints entry {lint:?}: {error}")
            }
            Self::UnexpectedTomlFiles { dir, files } => write!(
                f,
                "{dir}: unrecognized TOML configuration file(s) [{}]; schema v2 only permits {}",
                files.join(", "),
                ALLOWED_HEUR_TOML_FILES.join(", ")
            ),
            Self::LegacyConfigDir { path } => write!(
                f,
                "{path}: legacy `.heuristic/` configuration directory is retired in schema v2; migrate settings to `.heur/domain.toml` and remove `.heuristic/`"
            ),
            Self::ForbiddenEnvVars { vars } => write!(
                f,
                "forbidden HEUR_*/HEURISTIC_* environment variable(s) set: [{}] (only {} are permitted for internal IPC)",
                vars.join(", "),
                ALLOWED_INTERNAL_IPC_ENV_VARS.join(", ")
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Fully validated schema v2 workspace configuration loaded from `.heur/`.
#[derive(Debug, Clone, PartialEq)]
pub struct WorkspaceConfigV2 {
    pub domain: DomainConfig,
    pub policy: PolicyConfig,
    /// `true` when `.heur/domain.toml` existed on disk.
    pub domain_present: bool,
    /// `true` when `.heur/policy.toml` existed on disk.
    pub policy_present: bool,
}

impl WorkspaceConfigV2 {
    /// Built-in schema v2 defaults with neither file present on disk.
    pub fn default_v2() -> Self {
        Self {
            domain: DomainConfig::default_v2(),
            policy: PolicyConfig::default_v2(),
            domain_present: false,
            policy_present: false,
        }
    }

    /// Load and fail-closed validate `.heur/{domain,policy}.toml` under `workspace_root`.
    ///
    /// Enforces:
    /// 1. Legacy `.heuristic/` directory rejection (fails if `.heuristic/*.toml` exists).
    /// 2. `.heur/` TOML allowlist (fails on any `.heur/*.toml` other than `domain.toml`
    ///    and `policy.toml`, including retired v1 files such as `gate.toml`, `lints.toml`,
    ///    `weights.toml`, `thresholds.toml`, `assurance.toml`, `semantic.toml`,
    ///    `boundary.toml`, `invariants.toml`, `ceremony.toml`, and `comments.toml`).
    /// 3. Strict schema v2 parsing (`schema_version = 2`, `#[serde(deny_unknown_fields)]`)
    ///    and field validation for both `domain.toml` and `policy.toml`.
    ///
    /// Missing `domain.toml` or `policy.toml` resolves to `default_v2()` with the
    /// corresponding `*_present` flag set to `false`.
    pub fn load(workspace_root: &Path) -> Result<Self, ConfigError> {
        validate_no_legacy_heuristic_dir(workspace_root)?;
        let heur_dir = workspace_root.join(HEUR_DIR_NAME);
        validate_heur_dir_files(&heur_dir)?;

        let domain_path = heur_dir.join(DOMAIN_TOML_NAME);
        let domain_present = domain_path.exists();
        let domain = DomainConfig::load_from_dir(&heur_dir)?;

        let policy_path = heur_dir.join(POLICY_TOML_NAME);
        let policy_present = policy_path.exists();
        let policy = PolicyConfig::load_from_dir(&heur_dir)?;

        Ok(Self {
            domain,
            policy,
            domain_present,
            policy_present,
        })
    }

    /// Canonical 100% policy snapshot for baseline persistence and `PolicyDiff`.
    pub fn policy_snapshot(&self) -> PolicySnapshot {
        self.policy.to_snapshot()
    }
}

/// Fail-closed directory allowlist check for `.heur/` (`[[HE1109]]` Part I §4.1).
///
/// Rejects any `.toml` file (case-insensitive extension) directly inside `heur_dir`
/// other than `domain.toml` and `policy.toml`. Non-TOML files and subdirectories
/// (e.g. `baseline.json`, `reports/`, `out/`, `.gitignore`) are permitted.
///
/// A missing `heur_dir` succeeds (zero-config workspace).
pub fn validate_heur_dir_files(heur_dir: &Path) -> Result<(), ConfigError> {
    let entries = match std::fs::read_dir(heur_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(ConfigError::Io {
                path: heur_dir.display().to_string(),
                reason: err.to_string(),
            });
        }
    };

    let mut unexpected = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|err| ConfigError::Io {
            path: heur_dir.display().to_string(),
            reason: err.to_string(),
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_toml = Path::new(&name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));
        if is_toml && !ALLOWED_HEUR_TOML_FILES.contains(&name.as_str()) {
            unexpected.push(name);
        }
    }

    if !unexpected.is_empty() {
        unexpected.sort();
        return Err(ConfigError::UnexpectedTomlFiles {
            dir: heur_dir.display().to_string(),
            files: unexpected,
        });
    }
    Ok(())
}

/// Reject retired legacy `.heuristic/` configuration directory (`[[HE1109]]` Part II §3).
///
/// Fails closed if `workspace_root/.heuristic` contains any `.toml` configuration file
/// (such as the retired `.heuristic/comments.toml`).
pub fn validate_no_legacy_heuristic_dir(workspace_root: &Path) -> Result<(), ConfigError> {
    let legacy_dir = workspace_root.join(LEGACY_HEURISTIC_DIR_NAME);
    let entries = match std::fs::read_dir(&legacy_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {
            // A non-directory `.heuristic` file at workspace root is also rejected if present.
            if legacy_dir.exists() {
                return Err(ConfigError::LegacyConfigDir {
                    path: legacy_dir.display().to_string(),
                });
            }
            return Ok(());
        }
    };

    for entry_res in entries {
        let entry = entry_res.map_err(|err| ConfigError::Io {
            path: legacy_dir.display().to_string(),
            reason: err.to_string(),
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_toml = Path::new(&name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));
        if is_toml {
            return Err(ConfigError::LegacyConfigDir {
                path: entry.path().display().to_string(),
            });
        }
    }
    Ok(())
}

/// Returns `true` if `name` is a forbidden `HEUR_*` or `HEURISTIC_*` environment variable.
///
/// Only [`ALLOWED_INTERNAL_IPC_ENV_VARS`] (`HEURISTIC_RUN_DIR`, `HEUR_HIR_BIN`) are exempt.
pub fn is_forbidden_env_var(name: &str) -> bool {
    let is_heur_prefixed = name.starts_with("HEUR_") || name.starts_with("HEURISTIC_");
    is_heur_prefixed && !ALLOWED_INTERNAL_IPC_ENV_VARS.contains(&name)
}

/// Return all forbidden `HEUR_*` / `HEURISTIC_*` variable names from `vars`,
/// sorted and deduplicated.
pub fn check_forbidden_env_vars<I, K>(vars: I) -> Vec<String>
where
    I: IntoIterator<Item = K>,
    K: AsRef<str>,
{
    let mut forbidden = BTreeSet::new();
    for key in vars {
        let key_str = key.as_ref();
        if is_forbidden_env_var(key_str) {
            forbidden.insert(key_str.to_owned());
        }
    }
    forbidden.into_iter().collect()
}

/// Inspect the current process environment and return all forbidden `HEUR_*` /
/// `HEURISTIC_*` variable names (sorted and deduplicated).
pub fn check_process_env_vars() -> Vec<String> {
    check_forbidden_env_vars(std::env::vars_os().map(|(key, _)| key.to_string_lossy().into_owned()))
}

/// Fail-closed check over an iterator of environment variable names.
pub fn validate_env_vars<I, K>(vars: I) -> Result<(), ConfigError>
where
    I: IntoIterator<Item = K>,
    K: AsRef<str>,
{
    let forbidden = check_forbidden_env_vars(vars);
    if forbidden.is_empty() {
        Ok(())
    } else {
        Err(ConfigError::ForbiddenEnvVars { vars: forbidden })
    }
}

/// Fail-closed check over the current process environment.
pub fn validate_process_env_vars() -> Result<(), ConfigError> {
    let forbidden = check_process_env_vars();
    if forbidden.is_empty() {
        Ok(())
    } else {
        Err(ConfigError::ForbiddenEnvVars { vars: forbidden })
    }
}

/// Format a Rust string as a valid TOML basic string literal.
///
/// `serde_json::to_string` produces RFC 8259 JSON double-quoted strings, whose
/// escape grammar is a valid subset of TOML basic strings.
pub(crate) fn toml_quote(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| format!("{value:?}"))
}
