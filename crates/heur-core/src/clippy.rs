//! Clippy measurement provenance and Two-Plane `--clippy-json` ingestion.
//! Diagnostics alone never prove lint coverage.

mod evidence;
mod provenance;
mod two_plane;

pub use evidence::MAX_EVIDENCE_BYTES;
pub use provenance::{
    build_clippy_artifact_provenance, git_head_commit_unix_secs,
    newest_workspace_source_mtime_secs, read_sidecar_provenance, ClippyArtifactProvenance,
    SidecarProvenance,
};
pub use two_plane::{
    ingest_clippy_json_two_plane, ingest_clippy_reader_two_plane, ingest_clippy_str_two_plane,
    resolve_two_plane_hazard_lints, ClippyIngestError, ClippyIngestedFinding, ClippyShapeNote,
    ClippyTwoPlaneOptions, ClippyTwoPlaneResult,
};

use crate::metrics::assurance::{api_hygiene, guard_hazards};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Numeric measurements remain numbers; unknown coverage cannot be read as zero.
/// Only `measured()` values are eligible for numeric trends or deltas.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Count {
    Measured(usize),
    Status(Unverified),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Unverified {
    #[serde(rename = "unverified")]
    Unverified,
}

impl Default for Count {
    fn default() -> Self {
        Self::Measured(0)
    }
}

impl Count {
    pub const UNVERIFIED: Self = Self::Status(Unverified::Unverified);

    pub fn measured(self) -> Option<usize> {
        match self {
            Self::Measured(n) => Some(n),
            Self::Status(_) => None,
        }
    }

    pub fn increment(&mut self) {
        if let Self::Measured(n) = self {
            *n += 1;
        }
    }

    pub fn verify(&mut self, lint: &str, enabled: Option<&[String]>) {
        if !enabled.is_some_and(|lints| lints.iter().any(|s| s == lint)) {
            *self = Self::UNVERIFIED;
        }
    }
}

impl PartialEq<usize> for Count {
    fn eq(&self, other: &usize) -> bool {
        self.measured() == Some(*other)
    }
}

impl std::fmt::Display for Count {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.measured() {
            Some(n) => write!(f, "{n}"),
            None => f.write_str("unverified"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    Heur,
    External,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClippyCoverage {
    pub provenance: Provenance,
    /// Null means the producer's enabled lint set is unknown.
    pub lints_enabled: Option<Vec<String>>,
    /// Producer version; unknown for external JSON (never infer the local version).
    pub toolchain: Option<String>,
    /// Git `HEAD` SHA recorded for this Clippy input: for `Provenance::Managed`
    /// this is the scanned repository's `HEAD`; for `Provenance::External` this
    /// is the artifact's self-reported sidecar `repo_head_sha` (or `None` when
    /// absent).
    pub head: Option<String>,
}

/// One source of truth shared by command construction and the ingestion pools.
pub fn ingested_lints(additional: &[String]) -> Vec<String> {
    let mut lints: Vec<String> = guard_hazards::GUARD_HAZARD_LINTS
        .iter()
        .chain(api_hygiene::LINTS.iter())
        .map(|s| (*s).to_owned())
        .chain(additional.iter().cloned())
        .collect();
    lints.sort();
    lints.dedup();
    lints
}

pub fn sidecar_path(json: &Path) -> PathBuf {
    let mut path = json.as_os_str().to_os_string();
    path.push(".lints");
    path.into()
}

pub fn parse_sidecar(content: &str) -> Result<Vec<String>, String> {
    let mut lints = Vec::new();
    for line in content.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let name = line.strip_prefix("clippy::").unwrap_or("");
        if name.is_empty()
            || !name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        {
            return Err(format!("invalid lint in Clippy sidecar: {line:?}"));
        }
        lints.push(line.to_owned());
    }
    lints.sort();
    lints.dedup();
    Ok(lints)
}

pub fn read_sidecar(json: &Path) -> Result<Option<Vec<String>>, String> {
    let path = sidecar_path(json);
    match std::fs::read_to_string(&path) {
        Ok(content) => parse_sidecar(&content).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// Actionable diagnostic returned when `--clippy-json` is used without a
/// `<json>.lints` sidecar and unverified ingestion is not permitted.
pub fn missing_sidecar_error(json: &Path) -> String {
    let sidecar = sidecar_path(json);
    format!(
        "missing Clippy lint sidecar {} for {}; enabled lints cannot be verified without it. \
         Generate {} with one `clippy::<lint>` per line or use managed `heur scan --clippy` \
         (ad-hoc `heur scan` also accepts `--allow-unverified-clippy` for unverified counts; \
         `heur gate` requires a verified sidecar)",
        sidecar.display(),
        json.display(),
        sidecar.display(),
    )
}

/// Resolve `<json>.lints` with explicit fail-closed policy.
///
/// Missing sidecars fail closed unless `allow_unverified` is `true`. Present
/// but malformed or unreadable sidecars always fail closed.
pub fn resolve_sidecar(json: &Path, allow_unverified: bool) -> Result<Option<Vec<String>>, String> {
    match read_sidecar(json)? {
        Some(lints) => Ok(Some(lints)),
        None if allow_unverified => Ok(None),
        None => Err(missing_sidecar_error(json)),
    }
}

/// Load external Clippy coverage provenance. Fails closed if `<json>.lints`
/// is missing or malformed.
pub fn external_coverage(json: &Path, root: &Path) -> Result<ClippyCoverage, String> {
    external_coverage_with_policy(json, root, false)
}

/// Load external Clippy coverage provenance. When `allow_unverified` is
/// `true`, a missing `<json>.lints` sidecar degrades to `lints_enabled: None`;
/// a present but malformed or unreadable sidecar always fails closed.
pub fn external_coverage_with_policy(
    json: &Path,
    root: &Path,
    allow_unverified: bool,
) -> Result<ClippyCoverage, String> {
    Ok(ClippyCoverage {
        provenance: Provenance::External,
        lints_enabled: resolve_sidecar(json, allow_unverified)?,
        toolchain: None,
        head: head(root),
    })
}

pub fn head(root: &Path) -> Option<String> {
    command_text(
        Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root),
    )
}

fn command_text(command: &mut Command) -> Option<String> {
    let output = command.output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Return a single warning for the whole run, naming every unverified family.
pub fn warning(guard: &[String], api: &[String]) -> Option<String> {
    let mut families = Vec::new();
    if !guard.is_empty() {
        families.push(format!("guard-hazards [{}]", guard.join(", ")));
    }
    if !api.is_empty() {
        families.push(format!(
            "api-hygiene (including configured extensions) [{}]",
            api.join(", ")
        ));
    }
    (!families.is_empty()).then(|| format!(
        "Clippy counts unverified for {}; use --clippy or provide <file>.lints with the enabled lint names; unverified counts are excluded from trends and deltas",
        families.join("; ")
    ))
}

/// Default `CARGO_TARGET_DIR` used by managed Clippy runs when the caller
/// environment does not specify one.
pub const DEFAULT_CLIPPY_TARGET_DIR: &str = "target/heur-clippy";

/// Resolve `CARGO_TARGET_DIR` for managed Clippy runs: inherit the caller's
/// value when set and non-empty, otherwise fall back to `target/heur-clippy`.
pub fn resolve_target_dir(env_target_dir: Option<&std::ffi::OsStr>) -> std::ffi::OsString {
    match env_target_dir {
        Some(dir) if !dir.is_empty() => dir.to_os_string(),
        _ => std::ffi::OsString::from(DEFAULT_CLIPPY_TARGET_DIR),
    }
}

fn build_clippy_command(
    root: &Path,
    cargo_args: &[String],
    lints: &[String],
    env_target_dir: Option<&std::ffi::OsStr>,
) -> Command {
    let mut cmd = Command::new("cargo");
    cmd.args(["clippy", "--message-format=json"])
        .args(cargo_args)
        .args(["--", "--cap-lints", "warn"]);
    for lint in lints {
        cmd.args(["-W", lint]);
    }
    cmd.current_dir(root)
        .env_remove("RUSTC")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("HEURISTIC_RUN_DIR")
        .env_remove("HEURISTIC_RUN_ID")
        .env("CARGO_TARGET_DIR", resolve_target_dir(env_target_dir));
    cmd
}

/// Run Clippy independently of the HIR wrapper and retain the exact enabled set.
/// The caller supplies cargo scope/build options from the scanned command.
pub fn run(
    root: &Path,
    json: &Path,
    cargo_args: &[String],
    additional: &[String],
) -> Result<ClippyCoverage, String> {
    let lints = ingested_lints(additional);
    let output = std::fs::File::create(json).map_err(|e| e.to_string())?;
    let caller_target_dir = std::env::var_os("CARGO_TARGET_DIR");
    let mut cmd = build_clippy_command(root, cargo_args, &lints, caller_target_dir.as_deref());
    let status = cmd
        .stdout(output)
        .status()
        .map_err(|e| format!("cannot launch Clippy: {e}"))?;
    if !status.success() {
        return Err(format!(
            "Clippy failed ({status}); counts cannot be measured"
        ));
    }
    std::fs::write(sidecar_path(json), lints.join("\n")).map_err(|e| e.to_string())?;
    let mut coverage = external_coverage(json, root)?;
    coverage.provenance = Provenance::Heur;
    coverage.toolchain = command_text(
        Command::new("clippy-driver")
            .arg("--version")
            .current_dir(root),
    );
    if let Some(rustc) = command_text(Command::new("rustc").arg("--version").current_dir(root)) {
        coverage.toolchain = Some(format!(
            "{}; {rustc}",
            coverage.toolchain.unwrap_or_default()
        ));
    }
    Ok(coverage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provenance_and_unverified_wire_shape() {
        let coverage = ClippyCoverage {
            provenance: Provenance::External,
            lints_enabled: None,
            toolchain: None,
            head: None,
        };
        let value = serde_json::to_value(&coverage).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"provenance":"external", "lints_enabled":null, "toolchain":null, "head":null})
        );
        assert_eq!(
            serde_json::to_value(Count::UNVERIFIED).unwrap(),
            "unverified"
        );
        assert_eq!(serde_json::to_value(Count::Measured(0)).unwrap(), 0);
        assert_eq!(Count::UNVERIFIED.measured(), None);
        let coverage = ClippyCoverage {
            provenance: Provenance::Heur,
            lints_enabled: Some(ingested_lints(&[])),
            toolchain: Some("clippy version".into()),
            head: Some("abc".into()),
        };
        let report = crate::report::RunReport {
            coverage: crate::report::Coverage {
                clippy: Some(coverage.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let encoded = serde_json::to_value(report).unwrap();
        assert_eq!(encoded["coverage"]["clippy"]["provenance"], "heur");
        let decoded: crate::report::RunReport = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded.coverage.clippy, Some(coverage));
        assert!(serde_json::from_str::<crate::report::Coverage>(
            r#"{"invocation_count":0,"files_analyzed_count":0,"files_with_sloc_count":0}"#
        )
        .unwrap()
        .clippy
        .is_none());
    }

    #[test]
    fn sidecar_is_exact_deduplicated_and_partial() {
        assert_eq!(
            sidecar_path(Path::new("input.json")),
            Path::new("input.json.lints")
        );
        let enabled =
            parse_sidecar("\n clippy::await_holding_lock\r\nclippy::await_holding_lock\n").unwrap();
        assert_eq!(enabled, vec!["clippy::await_holding_lock"]);
        let mut zero = Count::Measured(0);
        zero.verify("clippy::await_holding_lock", Some(&enabled));
        assert_eq!(zero, 0);
        zero.verify("clippy::await_holding_refcell_ref", Some(&enabled));
        assert_eq!(zero, Count::UNVERIFIED);
        assert!(parse_sidecar("-W clippy::await_holding_lock").is_err());
        assert!(parse_sidecar("").unwrap().is_empty());
    }

    #[test]
    fn sidecar_io_and_external_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let json = tmp.path().join("clippy.json");
        std::fs::write(&json, "").unwrap();
        assert_eq!(read_sidecar(&json).unwrap(), None);
        std::fs::write(sidecar_path(&json), "clippy::await_holding_lock\n").unwrap();
        let coverage = external_coverage(&json, tmp.path()).unwrap();
        assert_eq!(coverage.provenance, Provenance::External);
        assert_eq!(
            coverage.lints_enabled,
            Some(vec!["clippy::await_holding_lock".into()])
        );
        assert_eq!(coverage.toolchain, None);
        // The temp directory may be inside this repository (TMPDIR); explicitly
        // stop git discovery at it to test the no-repository case separately.
        let head = command_text(
            Command::new("git")
                .args(["rev-parse", "HEAD"])
                .env("GIT_CEILING_DIRECTORIES", tmp.path().parent().unwrap())
                .current_dir(tmp.path()),
        );
        assert_eq!(head, None);
        std::fs::write(sidecar_path(&json), "not a lint").unwrap();
        assert!(read_sidecar(&json).is_err());
    }

    #[test]
    fn partial_coverage_verifies_only_listed_counts_and_never_family_total() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/api_hygiene")
            .canonicalize()
            .unwrap();
        let api = api_hygiene::parse_clippy_diagnostics_with_lints(
            "",
            &root,
            &["clippy::ptr_arg".into()],
        );
        assert_eq!(api.counts.missing_safety_doc, Count::UNVERIFIED);
        assert_eq!(api.additional_counts["clippy::ptr_arg"], Count::UNVERIFIED);
        // Construct raw diagnostic evidence as the file ingestion path does.
        let mut guard = guard_hazards::GuardHazardsMetrics::default();
        guard.verify(Some(&["clippy::await_holding_lock".into()]));
        assert_eq!(guard.active_counts.await_holding_lock, 0);
        assert_eq!(
            guard.active_counts.await_holding_refcell_ref,
            Count::UNVERIFIED
        );
        assert_eq!(guard.total_active.measured(), None);
        // Numeric readers cannot coerce the unverified wire value to zero.
        let encoded = serde_json::to_value(api.counts).unwrap();
        assert!(encoded["missing_safety_doc"].as_u64().is_none());
    }

    #[test]
    fn one_warning_names_all_unverified_families_and_lints() {
        let guard = vec!["clippy::await_holding_lock".into()];
        let api = vec!["clippy::ptr_arg".into()];
        let messages: Vec<_> = warning(&guard, &api).into_iter().collect();
        assert_eq!(messages.len(), 1);
        for name in ["guard-hazards", "api-hygiene", &guard[0], &api[0]] {
            assert!(messages[0].contains(name));
        }
        assert!(warning(&[], &[]).is_none());
    }

    #[test]
    fn enabled_set_uses_both_pools_and_consumer_extensions() {
        let lints = ingested_lints(&["clippy::ptr_arg".into(), api_hygiene::LINTS[0].into()]);
        assert_eq!(lints.len(), 10);
        assert!(lints.contains(&"clippy::ptr_arg".into()));
        for lint in guard_hazards::GUARD_HAZARD_LINTS
            .iter()
            .chain(api_hygiene::LINTS.iter())
        {
            assert!(lints.iter().any(|s| s == lint));
        }

        // Default ClippyIngestPolicy supplies the 9 built-in hazard lints;
        // combining with DEFAULT_STYLE_LINTS covers 9 + 28 = 37 total lints.
        let default_policy = crate::config::ClippyIngestPolicy::default();
        let mut combined: Vec<String> = default_policy
            .effective_hazard_lints()
            .into_iter()
            .collect();
        combined.extend(
            api_hygiene::DEFAULT_STYLE_LINTS
                .iter()
                .map(|s| (*s).to_string()),
        );
        let default_enabled = ingested_lints(&combined);
        assert_eq!(default_enabled.len(), 37);
        for lint in api_hygiene::DEFAULT_STYLE_LINTS {
            assert!(default_enabled.iter().any(|s| s == lint));
        }

        // Opting out of defaults leaves only explicit additive hazard lints.
        let opt_out = crate::config::ClippyIngestPolicy {
            use_defaults: false,
            lints: vec!["clippy::indexing_slicing".into()],
        };
        let opt_out_enabled: Vec<String> = opt_out.effective_hazard_lints().into_iter().collect();
        assert_eq!(
            opt_out_enabled,
            vec!["clippy::indexing_slicing".to_string()]
        );
    }

    #[test]
    fn build_clippy_command_caps_lints_at_warn_before_lint_flags() {
        let root = Path::new(".");
        let cargo_args = vec!["--offline".to_string()];
        let lints = vec![
            "clippy::await_holding_lock".to_string(),
            "clippy::ptr_arg".to_string(),
        ];
        let cmd = build_clippy_command(root, &cargo_args, &lints, None);
        let args: Vec<&str> = cmd.get_args().map(|a| a.to_str().unwrap()).collect();
        let sep = args.iter().position(|a| *a == "--").expect("missing `--`");
        assert_eq!(
            &args[sep..],
            &[
                "--",
                "--cap-lints",
                "warn",
                "-W",
                "clippy::await_holding_lock",
                "-W",
                "clippy::ptr_arg",
            ]
        );
    }

    #[test]
    fn target_dir_inherits_caller_env_and_falls_back_when_unset_or_empty() {
        use std::ffi::OsStr;

        assert_eq!(
            resolve_target_dir(None),
            OsStr::new(DEFAULT_CLIPPY_TARGET_DIR)
        );
        assert_eq!(
            resolve_target_dir(Some(OsStr::new(""))),
            OsStr::new(DEFAULT_CLIPPY_TARGET_DIR)
        );
        assert_eq!(
            resolve_target_dir(Some(OsStr::new("/tmp/custom-target"))),
            OsStr::new("/tmp/custom-target")
        );

        let root = Path::new(".");
        let lints = vec!["clippy::await_holding_lock".to_string()];

        let cmd_unset = build_clippy_command(root, &[], &lints, None);
        let envs_unset: std::collections::BTreeMap<_, _> = cmd_unset.get_envs().collect();
        assert_eq!(
            envs_unset.get(OsStr::new("CARGO_TARGET_DIR")),
            Some(&Some(OsStr::new("target/heur-clippy")))
        );
        assert_eq!(
            envs_unset.get(OsStr::new("RUSTC_WORKSPACE_WRAPPER")),
            Some(&None)
        );
        assert_eq!(envs_unset.get(OsStr::new("RUSTC_WRAPPER")), Some(&None));

        let cmd_empty = build_clippy_command(root, &[], &lints, Some(OsStr::new("")));
        let envs_empty: std::collections::BTreeMap<_, _> = cmd_empty.get_envs().collect();
        assert_eq!(
            envs_empty.get(OsStr::new("CARGO_TARGET_DIR")),
            Some(&Some(OsStr::new("target/heur-clippy")))
        );

        let cmd_set =
            build_clippy_command(root, &[], &lints, Some(OsStr::new("/tmp/caller-target")));
        let envs_set: std::collections::BTreeMap<_, _> = cmd_set.get_envs().collect();
        assert_eq!(
            envs_set.get(OsStr::new("CARGO_TARGET_DIR")),
            Some(&Some(OsStr::new("/tmp/caller-target")))
        );
    }

    #[test]
    fn external_coverage_fails_closed_on_missing_or_malformed_sidecar() {
        let tmp = tempfile::tempdir().unwrap();
        let json = tmp.path().join("clippy.json");
        std::fs::write(&json, "").unwrap();

        // Missing sidecar fails closed by default.
        let err = external_coverage(&json, tmp.path()).unwrap_err();
        let expected_sidecar = sidecar_path(&json).display().to_string();
        assert!(err.contains(&expected_sidecar), "{err}");
        assert!(err.contains("--allow-unverified-clippy"), "{err}");
        assert!(err.contains("heur scan --clippy"), "{err}");
        assert!(err.contains("clippy::<lint>"), "{err}");
        assert!(!err.contains("heur clippy"), "{err}");

        // Missing sidecar with explicit opt-in degrades to unverified.
        let unverified = external_coverage_with_policy(&json, tmp.path(), true).unwrap();
        assert_eq!(unverified.provenance, Provenance::External);
        assert_eq!(unverified.lints_enabled, None);
        assert_eq!(unverified.toolchain, None);

        // Present but malformed sidecar still fails closed even with opt-in.
        std::fs::write(sidecar_path(&json), "not a lint\n").unwrap();
        assert!(external_coverage(&json, tmp.path()).is_err());
        let malformed_err = external_coverage_with_policy(&json, tmp.path(), true).unwrap_err();
        assert!(
            malformed_err.contains("invalid lint in Clippy sidecar"),
            "{malformed_err}"
        );

        // Present valid sidecar succeeds with verified lint set.
        std::fs::write(sidecar_path(&json), "clippy::await_holding_lock\n").unwrap();
        let verified = external_coverage(&json, tmp.path()).unwrap();
        assert_eq!(
            verified.lints_enabled,
            Some(vec!["clippy::await_holding_lock".into()])
        );
    }

    fn clippy_diag_line(
        code: &str,
        file_name: &str,
        line: usize,
        col: usize,
        message: &str,
        help: Option<&str>,
        target_kind: &str,
        rendered: Option<&str>,
    ) -> String {
        let mut children = Vec::new();
        if let Some(h) = help {
            children.push(serde_json::json!({
                "children": [],
                "code": null,
                "level": "help",
                "message": h,
                "rendered": null,
                "spans": []
            }));
        }
        let rendered_str = rendered
            .map(str::to_owned)
            .unwrap_or_else(|| format!("warning: {message}\n --> {file_name}:{line}:{col}\n"));
        serde_json::json!({
            "reason": "compiler-message",
            "target": {
                "kind": [target_kind],
                "crate_types": [target_kind],
                "name": "demo_crate"
            },
            "message": {
                "rendered": rendered_str,
                "level": "warning",
                "message": message,
                "code": { "code": code, "explanation": null },
                "children": children,
                "spans": [{
                    "file_name": file_name,
                    "line_start": line,
                    "line_end": line,
                    "column_start": col,
                    "column_end": col + 8,
                    "is_primary": true,
                    "label": "primary span",
                    "text": [{ "text": "    let x = sample();", "highlight_start": col, "highlight_end": col + 8 }]
                }]
            }
        })
        .to_string()
    }

    fn write_sample_prod_lib(root: &Path) {
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"pub async fn f1() {
    let x = 1;
}
pub async fn f2() {
    let x = 2;
}
pub fn f3() {
    let x = 3;
}
pub fn f4() {
    let x = 4;
}
pub fn f5() {
    let x = 5;
}
pub fn f6() {
    let x = 6;
}
pub unsafe fn f7() {
    let x = 7;
}
pub fn f8() -> Result<(), ()> {
    Ok(())
}
pub fn f9() {
    let x = 9;
}
pub struct Flags {
    pub a: bool,
    pub b: bool,
    pub c: bool,
    pub d: bool,
}
pub fn many_bools(a: bool, b: bool, c: bool, d: bool) {}
pub enum BigEnum {
    Small(u8),
    Big([u8; 512]),
}
pub fn clone_fn(s: String) -> String {
    s.clone()
}
pub fn extra_index(v: &[u8]) -> u8 {
    v[0]
}
"#,
        )
        .unwrap();
    }

    #[test]
    fn two_plane_partitions_all_nine_hazards_from_diagnostic_shape() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_sample_prod_lib(root);

        let lines = vec![
            // All 9 built-in Invariant(Hazard) Clippy lints:
            clippy_diag_line(
                "clippy::await_holding_lock",
                "src/lib.rs",
                2,
                5,
                "MutexGuard held across await",
                Some("drop guard before await"),
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::await_holding_refcell_ref",
                "src/lib.rs",
                5,
                5,
                "RefCell borrow held across await",
                Some("drop borrow before await"),
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::significant_drop_in_scrutinee",
                "src/lib.rs",
                8,
                5,
                "temporary with significant Drop in match scrutinee",
                None,
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::significant_drop_tightening",
                "src/lib.rs",
                11,
                5,
                "temporary with significant Drop can be early dropped",
                None,
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::fallible_impl_from",
                "src/lib.rs",
                14,
                5,
                "consider implementing TryFrom instead",
                Some("use TryFrom for fallible conversions"),
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::undocumented_unsafe_blocks",
                "src/lib.rs",
                17,
                5,
                "unsafe block missing a safety comment",
                Some("add a SAFETY comment"),
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::missing_safety_doc",
                "src/lib.rs",
                20,
                1,
                "unsafe function docs missing # Safety section",
                None,
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::panic_in_result_fn",
                "src/lib.rs",
                23,
                5,
                "used panic! in a function that returns Result",
                None,
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::unwrap_used",
                "src/lib.rs",
                26,
                5,
                "used unwrap() on an Option value",
                Some("handle None explicitly"),
                "lib",
                None,
            ),
            // DiagnosticShape lints (MUST route strictly to shape_notes, NEVER findings):
            clippy_diag_line(
                "clippy::struct_excessive_bools",
                "src/lib.rs",
                28,
                1,
                "more than 3 bools in a struct",
                Some("use a state machine"),
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::fn_params_excessive_bools",
                "src/lib.rs",
                34,
                1,
                "more than 3 bools in function parameters",
                None,
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::large_enum_variant",
                "src/lib.rs",
                35,
                1,
                "large size difference between variants",
                None,
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::redundant_clone",
                "src/lib.rs",
                40,
                5,
                "redundant clone",
                None,
                "lib",
                None,
            ),
            // Non-cataloged style lint not in extra_gated_lints -> ignored on both planes:
            clippy_diag_line(
                "clippy::needless_return",
                "src/lib.rs",
                40,
                5,
                "unneeded return statement",
                None,
                "lib",
                None,
            ),
            // Non-compiler-message record is skipped cleanly while valid NDJSON succeeds:
            r#"{"reason":"build-finished","success":true}"#.to_owned(),
        ];

        let json_path = root.join("clippy.json");
        std::fs::write(&json_path, lines.join("\n")).unwrap();

        let filter = crate::cfg::ProductionFilter::default();
        let cache = crate::source::WorkspaceSourceCache::load_directory(root);
        let opts = ClippyTwoPlaneOptions::new(true, &[], &filter).with_cache(&cache);
        let res = ingest_clippy_json_two_plane(&json_path, root, &opts).unwrap();

        assert_eq!(res.malformed_lines, 0);
        assert!(res.record_count > 0);

        // Malformed NDJSON line MUST fail closed with ClippyIngestError::MalformedJson.
        let bad_json = root.join("bad_clippy.json");
        std::fs::write(
            &bad_json,
            format!("{}\n{{not valid json\n", lines.join("\n")),
        )
        .unwrap();
        let err = ingest_clippy_json_two_plane(&bad_json, root, &opts)
            .expect_err("malformed Clippy NDJSON must fail closed");
        assert!(
            matches!(err, ClippyIngestError::MalformedJson { .. }),
            "expected MalformedJson, got: {err:?}"
        );
        assert_eq!(res.active_hazard_lints.len(), 9);
        assert_eq!(res.findings.len(), 9);
        assert_eq!(res.shape_notes.len(), 4);

        let catalog = crate::catalog::DetectorCatalog::global();
        let finding_lints: std::collections::BTreeSet<&str> = res
            .findings
            .iter()
            .map(|f| f.detector_id.as_str())
            .collect();
        let expected_hazards: std::collections::BTreeSet<&str> =
            catalog.clippy_hazard_lints().into_iter().collect();
        assert_eq!(finding_lints, expected_hazards);

        for ingested in &res.findings {
            assert_eq!(
                ingested.evidence_grade,
                crate::catalog::EvidenceGrade::ExternalIngested
            );
            assert_eq!(ingested.rule_revision, 1);
            let f = &ingested.finding;
            assert_eq!(f.lint.0, ingested.detector_id);
            assert_eq!(f.scope, crate::wire::FindingScope::Prod);
            assert_eq!(f.path, "src/lib.rs");
            assert!(
                matches!(
                    f.axis,
                    crate::wire::Axis::Safety | crate::wire::Axis::Correctness
                ),
                "unexpected axis for {}: {:?}",
                f.lint.0,
                f.axis
            );
            assert!(f.id.starts_with("F-clippy::"), "id={}", f.id);
            assert!(!f.reconciliation_keys.is_empty());
            let evidence = f.evidence.as_ref().expect("clippy evidence present");
            let evidence_bytes = serde_json::to_vec(evidence).unwrap().len();
            assert!(
                evidence_bytes <= MAX_EVIDENCE_BYTES,
                "evidence exceeded 4 KB: {evidence_bytes}"
            );
            assert!(
                catalog.is_gate_eligible(&ingested.detector_id),
                "{} must be gate eligible in catalog",
                ingested.detector_id
            );
        }

        // Verify help propagated into remediation on findings with help children.
        let lock_finding = res
            .findings
            .iter()
            .find(|f| f.detector_id == "clippy::await_holding_lock")
            .unwrap();
        assert_eq!(
            lock_finding
                .finding
                .remediation
                .as_ref()
                .map(|r| r.suggestion.as_str()),
            Some("drop guard before await")
        );

        // Verify DiagnosticShape lints routed exclusively to shape_notes (ZERO in findings).
        let shape_lints: std::collections::BTreeSet<&str> = res
            .shape_notes
            .iter()
            .map(|n| n.detector_id.as_str())
            .collect();
        assert_eq!(
            shape_lints,
            std::collections::BTreeSet::from([
                "clippy::struct_excessive_bools",
                "clippy::fn_params_excessive_bools",
                "clippy::large_enum_variant",
                "clippy::redundant_clone",
            ])
        );
        for shape_lint in &shape_lints {
            assert!(
                !finding_lints.contains(shape_lint),
                "{shape_lint} leaked into gated findings"
            );
        }

        // Verify provenance stamped on file-based ingestion.
        let prov = res.provenance.as_ref().expect("provenance stamped");
        assert_eq!(prov.tool, "clippy");
        assert_eq!(prov.source_path, "clippy.json");
        assert!(prov.mtime_unix_secs > 0);
    }

    #[test]
    fn two_plane_use_defaults_false_emits_only_explicit_extra_gated_lints() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_sample_prod_lib(root);

        let ndjson = [
            clippy_diag_line(
                "clippy::await_holding_lock",
                "src/lib.rs",
                2,
                5,
                "lock across await",
                None,
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::unwrap_used",
                "src/lib.rs",
                26,
                5,
                "used unwrap",
                None,
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::indexing_slicing",
                "src/lib.rs",
                43,
                5,
                "indexing may panic",
                None,
                "lib",
                None,
            ),
            clippy_diag_line(
                "clippy::struct_excessive_bools",
                "src/lib.rs",
                28,
                1,
                "too many bools",
                None,
                "lib",
                None,
            ),
        ]
        .join("\n");

        let filter = crate::cfg::ProductionFilter::default();

        // use_defaults = false with empty extra_gated_lints -> 0 hazard findings.
        let opts_none = ClippyTwoPlaneOptions::new(false, &[], &filter);
        let res_none = ingest_clippy_str_two_plane(&ndjson, root, &opts_none).unwrap();
        assert!(res_none.findings.is_empty());
        assert!(res_none.active_hazard_lints.is_empty());
        assert_eq!(res_none.shape_notes.len(), 1);
        assert_eq!(
            res_none.shape_notes[0].detector_id,
            "clippy::struct_excessive_bools"
        );

        // use_defaults = false with explicit extra_gated_lints -> ONLY those emit findings.
        let extras = vec!["clippy::indexing_slicing".to_owned()];
        let opts_extra = ClippyTwoPlaneOptions::new(false, &extras, &filter);
        let res_extra = ingest_clippy_str_two_plane(&ndjson, root, &opts_extra).unwrap();
        assert_eq!(res_extra.findings.len(), 1);
        assert_eq!(
            res_extra.findings[0].detector_id,
            "clippy::indexing_slicing"
        );
        assert_eq!(
            res_extra.findings[0].evidence_grade,
            crate::catalog::EvidenceGrade::ExternalIngested
        );
        assert_eq!(res_extra.shape_notes.len(), 1);
    }

    #[test]
    fn two_plane_rejects_diagnostic_shape_lints_in_extra_gated_lints_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let filter = crate::cfg::ProductionFilter::default();
        let catalog = crate::catalog::DetectorCatalog::global();

        // Every DiagnosticShape Clippy lint must be rejected fail-closed.
        for shape_lint in catalog.clippy_diagnostic_shape_lints() {
            let extras = vec![shape_lint.to_owned()];
            let opts = ClippyTwoPlaneOptions::new(true, &extras, &filter);
            let err = ingest_clippy_str_two_plane("", root, &opts)
                .expect_err(&format!("expected fail-closed rejection for {shape_lint}"));
            assert!(
                matches!(
                    err,
                    ClippyIngestError::InvalidPolicyLint(
                        crate::catalog::ClippyIngestLintError::DiagnosticShapeForbidden { .. }
                    )
                ),
                "unexpected error variant for {shape_lint}: {err:?}"
            );
        }

        // Bare unprefixed DiagnosticShape names must also fail closed.
        for bare in [
            "struct_excessive_bools",
            "large_enum_variant",
            "fn_params_excessive_bools",
        ] {
            let extras = vec![bare.to_owned()];
            let opts = ClippyTwoPlaneOptions::new(true, &extras, &filter);
            let err = ingest_clippy_str_two_plane("", root, &opts).unwrap_err();
            assert!(matches!(
                err,
                ClippyIngestError::InvalidPolicyLint(
                    crate::catalog::ClippyIngestLintError::DiagnosticShapeForbidden { .. }
                )
            ));
        }
    }

    #[test]
    fn two_plane_excludes_cfg_test_and_test_targets_from_production_findings() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            r#"pub fn prod_fn() {
    let _ = Some(1).unwrap();
}

#[cfg(test)]
mod test_helper;

#[cfg(test)]
mod tests {
    #[test]
    fn inline_test_fn() {
        let _ = Some(2).unwrap();
    }
}
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/test_helper.rs"),
            "pub fn helper() {\n    let _ = Some(3).unwrap();\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("tests/integration.rs"),
            "#[test]\nfn it_works() {\n    let _ = Some(4).unwrap();\n}\n",
        )
        .unwrap();

        let ndjson = [
            // Production finding -> MUST be kept.
            clippy_diag_line(
                "clippy::unwrap_used",
                "src/lib.rs",
                2,
                13,
                "prod unwrap",
                None,
                "lib",
                None,
            ),
            // Inline #[cfg(test)] finding in src/lib.rs -> MUST be excluded.
            clippy_diag_line(
                "clippy::unwrap_used",
                "src/lib.rs",
                12,
                17,
                "inline test unwrap",
                None,
                "lib",
                None,
            ),
            // Out-of-line #[cfg(test)] mod test_helper -> MUST be excluded via TestContextIndex.
            clippy_diag_line(
                "clippy::unwrap_used",
                "src/test_helper.rs",
                2,
                13,
                "test helper unwrap",
                None,
                "lib",
                None,
            ),
            // Integration test target kind = ["test"] + tests/ path -> MUST be excluded.
            clippy_diag_line(
                "clippy::unwrap_used",
                "tests/integration.rs",
                3,
                13,
                "integration test unwrap",
                None,
                "test",
                None,
            ),
            // Test-target compilation of src/lib.rs (`target.kind = ["test"]`) -> MUST be excluded.
            clippy_diag_line(
                "clippy::panic_in_result_fn",
                "src/lib.rs",
                2,
                13,
                "test-target panic",
                None,
                "test",
                None,
            ),
            // External registry file outside workspace -> MUST be excluded.
            clippy_diag_line(
                "clippy::unwrap_used",
                "/nonexistent/cargo/registry/src/dep/src/lib.rs",
                10,
                5,
                "external dep unwrap",
                None,
                "lib",
                None,
            ),
        ]
        .join("\n");

        let filter = crate::cfg::ProductionFilter::default();

        // Check both with WorkspaceSourceCache and without cache.
        let cache = crate::source::WorkspaceSourceCache::load_directory(root);
        let opts_cached = ClippyTwoPlaneOptions::new(true, &[], &filter).with_cache(&cache);
        let res_cached = ingest_clippy_str_two_plane(&ndjson, root, &opts_cached).unwrap();
        assert_eq!(res_cached.findings.len(), 1);
        assert_eq!(res_cached.findings[0].finding.path, "src/lib.rs");
        assert_eq!(res_cached.findings[0].finding.line, 2);
        assert_eq!(res_cached.filtered_test_diagnostics, 4);

        let opts_uncached = ClippyTwoPlaneOptions::new(true, &[], &filter);
        let res_uncached = ingest_clippy_str_two_plane(&ndjson, root, &opts_uncached).unwrap();
        assert_eq!(res_uncached.findings.len(), 1);
        assert_eq!(
            res_uncached.findings[0].finding.id,
            res_cached.findings[0].finding.id
        );
        assert_eq!(res_uncached.filtered_test_diagnostics, 4);
    }

    #[test]
    fn two_plane_caps_evidence_at_4kb_including_multibyte_utf8() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub fn f() { Some(1).unwrap(); }\n",
        )
        .unwrap();

        let huge_rendered = "warning: ".to_owned() + &"\"🦀\\\n".repeat(4000);
        let ndjson = clippy_diag_line(
            "clippy::unwrap_used",
            "src/lib.rs",
            1,
            14,
            "unwrap used",
            Some("use ?"),
            "lib",
            Some(&huge_rendered),
        );

        let filter = crate::cfg::ProductionFilter::default();
        let opts = ClippyTwoPlaneOptions::new(true, &[], &filter);
        let res = ingest_clippy_str_two_plane(&ndjson, root, &opts).unwrap();
        assert_eq!(res.findings.len(), 1);
        let evidence = res.findings[0].finding.evidence.as_ref().unwrap();
        let encoded = serde_json::to_vec(evidence).unwrap();
        assert!(
            encoded.len() <= MAX_EVIDENCE_BYTES,
            "evidence byte len {} exceeded cap {}",
            encoded.len(),
            MAX_EVIDENCE_BYTES
        );
        assert_eq!(evidence["truncated"], serde_json::Value::Bool(true));
        assert_eq!(evidence["source"], "clippy");
    }

    #[test]
    fn build_clippy_artifact_provenance_stamps_tool_mtime_normalized_path_and_head() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("artifacts/sub")).unwrap();
        let artifact = root.join("artifacts/sub/../clippy.json");
        std::fs::write(&artifact, "{}\n").unwrap();

        // Missing file returns Err.
        assert!(build_clippy_artifact_provenance(&root.join("missing.json"), root).is_err());

        // Relative nested path normalizes cleanly with tool="clippy", mtime > 0,
        // and repo_head_sha == None when `.provenance.json` is absent (never fabricated from HEAD).
        let prov =
            build_clippy_artifact_provenance(Path::new("artifacts/sub/../clippy.json"), root)
                .unwrap();
        assert_eq!(prov.tool, "clippy");
        assert_eq!(prov.source_path, "artifacts/clippy.json");
        assert!(prov.mtime_unix_secs > 0);
        assert_eq!(prov.repo_head_sha, None);

        // Malformed `.provenance.json` fails closed with Err (never silently falls back).
        let sidecar = root.join("artifacts/clippy.json.provenance.json");
        std::fs::write(&sidecar, "{not valid json").unwrap();
        assert!(
            build_clippy_artifact_provenance(&root.join("artifacts/clippy.json"), root).is_err()
        );

        // Empty `repo_head_sha` in `.provenance.json` also fails closed.
        std::fs::write(&sidecar, r#"{"repo_head_sha": "   "}"#).unwrap();
        assert!(
            build_clippy_artifact_provenance(&root.join("artifacts/clippy.json"), root).is_err()
        );

        // Valid `.provenance.json` sidecar populates repo_head_sha cleanly.
        std::fs::write(&sidecar, r#"{"repo_head_sha":"deadbeef1234567890"}"#).unwrap();
        let prov_sidecar =
            build_clippy_artifact_provenance(&root.join("artifacts/clippy.json"), root).unwrap();
        assert_eq!(prov_sidecar.tool, "clippy");
        assert_eq!(prov_sidecar.source_path, "artifacts/clippy.json");
        assert_eq!(
            prov_sidecar.repo_head_sha.as_deref(),
            Some("deadbeef1234567890")
        );

        // Serde round-trip matches HE1109 ExternalArtifactProvenance wire shape.
        let encoded = serde_json::to_value(&prov_sidecar).unwrap();
        assert_eq!(encoded["tool"], "clippy");
        assert_eq!(encoded["source_path"], "artifacts/clippy.json");
        assert_eq!(encoded["repo_head_sha"], "deadbeef1234567890");
        let decoded: ClippyArtifactProvenance = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, prov_sidecar);
    }

    #[test]
    fn two_plane_ids_and_order_are_deterministic_and_deduplicated() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_sample_prod_lib(root);

        let a = clippy_diag_line(
            "clippy::unwrap_used",
            "src/lib.rs",
            26,
            5,
            "unwrap a",
            None,
            "lib",
            None,
        );
        let b = clippy_diag_line(
            "clippy::await_holding_lock",
            "src/lib.rs",
            2,
            5,
            "lock b",
            None,
            "lib",
            None,
        );
        let c = clippy_diag_line(
            "clippy::struct_excessive_bools",
            "src/lib.rs",
            28,
            1,
            "bools c",
            None,
            "lib",
            None,
        );

        let forward = [a.clone(), b.clone(), a.clone(), c.clone(), c.clone()].join("\n");
        let reversed = [c, b, a].join("\n");

        let filter = crate::cfg::ProductionFilter::default();
        let opts = ClippyTwoPlaneOptions::new(true, &[], &filter);

        let res_fwd = ingest_clippy_str_two_plane(&forward, root, &opts).unwrap();
        let res_rev = ingest_clippy_str_two_plane(&reversed, root, &opts).unwrap();

        assert_eq!(res_fwd.findings.len(), 2);
        assert_eq!(res_rev.findings.len(), 2);
        assert_eq!(
            res_fwd
                .findings
                .iter()
                .map(|f| (&f.finding.id, &f.finding.reconciliation_keys))
                .collect::<Vec<_>>(),
            res_rev
                .findings
                .iter()
                .map(|f| (&f.finding.id, &f.finding.reconciliation_keys))
                .collect::<Vec<_>>()
        );
        assert_eq!(res_fwd.shape_notes, res_rev.shape_notes);
    }

    #[test]
    fn two_plane_ingests_real_api_hygiene_and_guard_hazards_fixtures() {
        let filter = crate::cfg::ProductionFilter::default();
        let opts = ClippyTwoPlaneOptions::new(true, &[], &filter);

        // fixtures/api_hygiene/clippy_output.json has 3 hazard lints + 2 DiagnosticShape lints.
        let api_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/api_hygiene")
            .canonicalize()
            .unwrap();
        let api_res =
            ingest_clippy_json_two_plane(&api_root.join("clippy_output.json"), &api_root, &opts)
                .unwrap();
        let api_finding_lints: Vec<&str> = api_res
            .findings
            .iter()
            .map(|f| f.detector_id.as_str())
            .collect();
        assert_eq!(
            api_finding_lints,
            vec![
                "clippy::fallible_impl_from",
                "clippy::undocumented_unsafe_blocks",
                "clippy::missing_safety_doc",
            ]
        );
        let api_shape_lints: Vec<&str> = api_res
            .shape_notes
            .iter()
            .map(|n| n.detector_id.as_str())
            .collect();
        assert_eq!(
            api_shape_lints,
            vec![
                "clippy::struct_excessive_bools",
                "clippy::large_enum_variant",
            ]
        );
        assert_eq!(
            api_res.provenance.as_ref().map(|p| p.source_path.as_str()),
            Some("clippy_output.json")
        );

        // fixtures/guard_hazards/clippy_output.json has 2 guard hazards + 1 needless_return.
        let guard_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/guard_hazards")
            .canonicalize()
            .unwrap();
        let guard_res = ingest_clippy_json_two_plane(
            &guard_root.join("clippy_output.json"),
            &guard_root,
            &opts,
        )
        .unwrap();
        let guard_finding_lints: Vec<&str> = guard_res
            .findings
            .iter()
            .map(|f| f.detector_id.as_str())
            .collect();
        assert_eq!(
            guard_finding_lints,
            vec![
                "clippy::await_holding_lock",
                "clippy::await_holding_refcell_ref",
            ]
        );
        assert!(guard_res.shape_notes.is_empty());
    }

    #[test]
    fn two_plane_stream_metadata_tracks_build_finished_reset_and_filters_compiled_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write_sample_prod_lib(root);
        let outside = tempfile::tempdir().unwrap();

        let prod_artifact = serde_json::json!({
            "reason": "compiler-artifact",
            "manifest_path": root.join("Cargo.toml").display().to_string(),
            "target": {
                "kind": ["lib"],
                "src_path": root.join("src/lib.rs").display().to_string()
            }
        })
        .to_string();
        let test_artifact = serde_json::json!({
            "reason": "compiler-artifact",
            "manifest_path": root.join("crates/only_tests/Cargo.toml").display().to_string(),
            "target": {
                "kind": ["test"],
                "src_path": root.join("crates/only_tests/tests/it.rs").display().to_string()
            }
        })
        .to_string();
        let example_artifact = serde_json::json!({
            "reason": "compiler-artifact",
            "manifest_path": root.join("crates/only_examples/Cargo.toml").display().to_string(),
            "target": {
                "kind": ["example"],
                "src_path": root.join("crates/only_examples/examples/demo.rs").display().to_string()
            }
        })
        .to_string();
        let external_dep_artifact = serde_json::json!({
            "reason": "compiler-artifact",
            "manifest_path": outside.path().join("Cargo.toml").display().to_string(),
            "target": {
                "kind": ["lib"],
                "src_path": outside.path().join("src/lib.rs").display().to_string()
            }
        })
        .to_string();

        // A later `build-finished` with `success: false` resets `build_finished_success`.
        let stream_failed_after_ok = [
            prod_artifact.clone(),
            test_artifact.clone(),
            example_artifact.clone(),
            external_dep_artifact.clone(),
            r#"{"reason":"build-finished","success":true}"#.to_string(),
            r#"{"reason":"build-finished","success":false}"#.to_string(),
        ]
        .join("\n");

        let filter = crate::cfg::ProductionFilter::default();
        let opts = ClippyTwoPlaneOptions::new(true, &[], &filter);
        let res = ingest_clippy_str_two_plane(&stream_failed_after_ok, root, &opts).unwrap();
        assert!(
            !res.build_finished_success,
            "later build-finished success:false must reset build_finished_success"
        );
        assert_eq!(
            res.compiled_roots.into_iter().collect::<Vec<_>>(),
            vec![String::new()],
            "only in-workspace production compiler-artifact root must be recorded"
        );
    }
}
