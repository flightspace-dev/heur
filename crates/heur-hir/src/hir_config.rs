//! Loader for `$HEURISTIC_RUN_DIR/hir_config.json` written by `heur`.
//!
//! All user-authored configuration flows exclusively through `hir_config.json`
//! written by `heur` from `.heur/{domain,policy}.toml` (`[[HE1109]]` Part II §3).
//! When invoked directly without orchestration (Mode 1, where `HEURISTIC_RUN_DIR`
//! is unset or `hir_config.json` is absent), built-in defaults apply without
//! consulting any `HEUR_*` / `HEURISTIC_*` environment variables.

use heur_core::cfg::ProductionFilter;
use heur_core::wire::{HirConfigSnapshot, HIR_CONFIG_FILENAME, SCHEMA_VERSION};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static HIR_CONFIG: OnceLock<Result<Option<HirConfigSnapshot>, String>> = OnceLock::new();

fn read_hir_config_file(path: &Path) -> Result<Option<HirConfigSnapshot>, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("could not read {}: {err}", path.display())),
    };
    let cfg = serde_json::from_str::<HirConfigSnapshot>(&raw)
        .map_err(|err| format!("could not parse {}: {err}", path.display()))?;
    if cfg.wire_schema_version != SCHEMA_VERSION {
        return Err(format!(
            "{} has wire_schema_version {}, expected {SCHEMA_VERSION}",
            path.display(),
            cfg.wire_schema_version
        ));
    }
    Ok(Some(cfg))
}

/// Load and validate `$HEURISTIC_RUN_DIR/hir_config.json` once per process.
///
/// Returns `Ok(None)` when `HEURISTIC_RUN_DIR` is unset or `hir_config.json`
/// does not exist (Mode 1 direct-driver invocation without `heur`). Returns
/// `Err` if `hir_config.json` exists but is unreadable, malformed, or carries
/// a mismatched `wire_schema_version`.
pub fn load_and_validate() -> Result<Option<&'static HirConfigSnapshot>, &'static str> {
    match HIR_CONFIG.get_or_init(|| {
        let Some(run_dir) = std::env::var_os("HEURISTIC_RUN_DIR").map(PathBuf::from) else {
            return Ok(None);
        };
        read_hir_config_file(&run_dir.join(HIR_CONFIG_FILENAME))
    }) {
        Ok(cfg) => Ok(cfg.as_ref()),
        Err(msg) => Err(msg.as_str()),
    }
}

pub fn loaded() -> Option<&'static HirConfigSnapshot> {
    load_and_validate().ok().flatten()
}

pub fn run_id() -> Option<String> {
    loaded()
        .map(|cfg| cfg.run_id.as_str())
        .filter(|id| !id.is_empty())
        .map(str::to_string)
}

pub fn is_strict_mode_enabled() -> bool {
    loaded().is_some_and(|cfg| cfg.strict_mode)
}

pub fn production_filter() -> ProductionFilter {
    loaded()
        .map(|cfg| ProductionFilter::new(cfg.dev_only_features.iter().cloned()))
        .unwrap_or_default()
}

pub fn workspace_crates() -> Vec<String> {
    loaded()
        .map(|cfg| cfg.workspace_crates.clone())
        .unwrap_or_default()
}

pub fn blocking_callees() -> Vec<String> {
    loaded()
        .map(|cfg| cfg.blocking_callees.clone())
        .unwrap_or_default()
}

pub fn unbounded_channel_paths() -> Vec<String> {
    loaded()
        .map(|cfg| cfg.unbounded_channel_paths.clone())
        .unwrap_or_default()
}

pub fn application_libraries() -> Vec<String> {
    loaded()
        .map(|cfg| cfg.application_libraries.clone())
        .unwrap_or_default()
}

pub fn durability_hints() -> Option<Vec<String>> {
    loaded().and_then(|cfg| cfg.durability_hints.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_hir_config_file_handles_absent_valid_malformed_and_schema_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(HIR_CONFIG_FILENAME);

        // Absent file -> Ok(None) (Mode 1 direct-driver fallback).
        assert!(read_hir_config_file(&path).unwrap().is_none());

        // Valid snapshot -> Ok(Some(..)).
        let valid = HirConfigSnapshot {
            wire_schema_version: SCHEMA_VERSION,
            run_id: "r1".to_string(),
            strict_mode: true,
            ..Default::default()
        };
        std::fs::write(&path, serde_json::to_vec(&valid).unwrap()).unwrap();
        let loaded = read_hir_config_file(&path).unwrap().unwrap();
        assert_eq!(loaded.run_id, "r1");
        assert!(loaded.strict_mode);

        // Malformed JSON -> Err (fail closed).
        std::fs::write(&path, "{not-valid-json").unwrap();
        let err = read_hir_config_file(&path).unwrap_err();
        assert!(err.contains("could not parse"), "got: {err}");

        // Schema version mismatch -> Err (fail closed).
        let wrong = HirConfigSnapshot {
            wire_schema_version: SCHEMA_VERSION + 99,
            run_id: "r2".to_string(),
            ..Default::default()
        };
        std::fs::write(&path, serde_json::to_vec(&wrong).unwrap()).unwrap();
        let err = read_hir_config_file(&path).unwrap_err();
        assert!(err.contains("wire_schema_version"), "got: {err}");

        // Unreadable path (directory where file expected) -> Err (fail closed).
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let err = read_hir_config_file(&path).unwrap_err();
        assert!(err.contains("could not read"), "got: {err}");
    }
}
