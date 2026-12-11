//! External artifact provenance stamping for Clippy JSON ingestion
//! (`[[HE1109]]` Part II §5).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

/// Result of inspecting an optional `<clippy.json>.provenance.json` sidecar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarProvenance {
    /// Sidecar exists and carries a valid non-empty `repo_head_sha`.
    Present(String),
    /// Sidecar file does not exist on disk.
    Absent,
    /// Sidecar exists but could not be read, is invalid JSON, or lacks a
    /// non-empty `repo_head_sha` / `head` field.
    Malformed(String),
}

/// Provenance record for an ingested Clippy JSON artifact, matching
/// `ExternalArtifactProvenance` in `[[HE1109]]` Part II §5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClippyArtifactProvenance {
    pub tool: String,
    pub source_path: String,
    pub mtime_unix_secs: u64,
    #[serde(default)]
    pub repo_head_sha: Option<String>,
    #[serde(default)]
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lints_enabled: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compiled_roots: Vec<String>,
}

/// Build [`ClippyArtifactProvenance`] for a Clippy JSON file on disk.
///
/// Computes:
/// - `tool = "clippy"`
/// - `source_path`: normalized workspace-relative path when inside `workspace_root`,
///   otherwise normalized path
/// - `mtime_unix_secs`: file modification timestamp from `std::fs::metadata(path)?.modified()`
/// - `repo_head_sha`: read exclusively from `<path>.provenance.json` when present;
///   NEVER fabricated from the current workspace `git rev-parse HEAD`. If
///   `<path>.provenance.json` exists but is unreadable, malformed JSON, or lacks a
///   non-empty `repo_head_sha`, this function fails closed with `Err(...)`.
pub fn build_clippy_artifact_provenance(
    path: &Path,
    workspace_root: &Path,
) -> Result<ClippyArtifactProvenance, String> {
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        workspace_root.join(path)
    };
    let meta = std::fs::metadata(&resolved)
        .map_err(|e| format!("cannot stat Clippy artifact {}: {e}", resolved.display()))?;
    let modified = meta
        .modified()
        .map_err(|e| format!("cannot read mtime for {}: {e}", resolved.display()))?;
    let mtime_unix_secs = modified
        .duration_since(UNIX_EPOCH)
        .map_err(|e| {
            format!(
                "Clippy artifact {} has pre-epoch mtime: {e}",
                resolved.display()
            )
        })?
        .as_secs();

    let source_path = normalize_artifact_path(&resolved, workspace_root);
    let repo_head_sha = match read_sidecar_provenance(&resolved) {
        SidecarProvenance::Present(sha) => Some(sha),
        SidecarProvenance::Absent => None,
        SidecarProvenance::Malformed(err) => return Err(err),
    };

    Ok(ClippyArtifactProvenance {
        tool: "clippy".to_owned(),
        source_path,
        mtime_unix_secs,
        repo_head_sha,
        verified: false,
        lints_enabled: Vec::new(),
        compiled_roots: Vec::new(),
    })
}

/// Read `<json_path>.provenance.json` distinguishing `Present`, `Absent`, and
/// `Malformed` so callers fail closed on corrupt provenance sidecars.
pub fn read_sidecar_provenance(json_path: &Path) -> SidecarProvenance {
    let mut sidecar = json_path.as_os_str().to_os_string();
    sidecar.push(".provenance.json");
    let sidecar_path = PathBuf::from(sidecar);
    let raw = match std::fs::read_to_string(&sidecar_path) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return SidecarProvenance::Absent,
        Err(e) => {
            return SidecarProvenance::Malformed(format!(
                "cannot read Clippy provenance sidecar {}: {e}",
                sidecar_path.display()
            ));
        }
    };
    let parsed: SidecarProvenanceFile = match serde_json::from_str(&raw) {
        Ok(val) => val,
        Err(e) => {
            return SidecarProvenance::Malformed(format!(
                "malformed Clippy provenance sidecar {}: {e}",
                sidecar_path.display()
            ));
        }
    };
    match parsed
        .repo_head_sha
        .or(parsed.head)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    {
        Some(sha) => SidecarProvenance::Present(sha),
        None => SidecarProvenance::Malformed(format!(
            "Clippy provenance sidecar {} is missing a non-empty `repo_head_sha`",
            sidecar_path.display()
        )),
    }
}

/// Return the maximum modification timestamp (Unix epoch seconds) across all
/// workspace production source files and their `Cargo.toml` manifests.
///
/// Missing files are ignored gracefully; returns `None` if no files can be stat'd.
pub fn newest_workspace_source_mtime_secs(
    workspace_root: &Path,
    prod_files: &[String],
) -> Option<u64> {
    let mut max_secs: Option<u64> = None;
    let mut manifest_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    manifest_dirs.insert(workspace_root.to_path_buf());

    for rel in prod_files {
        let abs = workspace_root.join(rel);
        record_mtime(&abs, &mut max_secs);
        let mut dir = abs.parent();
        while let Some(d) = dir {
            if !d.starts_with(workspace_root) {
                break;
            }
            if !manifest_dirs.insert(d.to_path_buf()) {
                break;
            }
            if d == workspace_root {
                break;
            }
            dir = d.parent();
        }
    }

    for dir in manifest_dirs {
        record_mtime(&dir.join("Cargo.toml"), &mut max_secs);
    }

    max_secs
}

/// Return the committer Unix timestamp (`%ct`) of git `HEAD` in `workspace_root`,
/// or `None` when not inside a git repository or `HEAD` is unborn.
pub fn git_head_commit_unix_secs(workspace_root: &Path) -> Option<u64> {
    let output = Command::new("git")
        .args(["show", "-s", "--format=%ct", "HEAD"])
        .current_dir(workspace_root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout).trim().parse().ok()
}

fn record_mtime(path: &Path, max_secs: &mut Option<u64>) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    let Ok(modified) = meta.modified() else {
        return;
    };
    let Ok(dur) = modified.duration_since(UNIX_EPOCH) else {
        return;
    };
    let secs = dur.as_secs();
    *max_secs = Some(max_secs.map_or(secs, |cur| cur.max(secs)));
}

fn normalize_artifact_path(resolved: &Path, workspace_root: &Path) -> String {
    if let (Ok(canon_file), Ok(canon_root)) =
        (resolved.canonicalize(), workspace_root.canonicalize())
    {
        if let Ok(rel) = canon_file.strip_prefix(&canon_root) {
            return crate::path_identity::normalize(&rel.to_string_lossy());
        }
    }
    let lex_file = crate::path_identity::lexical_normalize(resolved);
    let lex_root = crate::path_identity::lexical_normalize(workspace_root);
    if let Ok(rel) = lex_file.strip_prefix(&lex_root) {
        return crate::path_identity::normalize(&rel.to_string_lossy());
    }
    crate::path_identity::normalize(&resolved.to_string_lossy())
}

#[derive(Deserialize)]
struct SidecarProvenanceFile {
    repo_head_sha: Option<String>,
    head: Option<String>,
}
