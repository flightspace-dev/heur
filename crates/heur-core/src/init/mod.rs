//! Workspace initialization (`heur init`) and pre-scan initialization guard ([[HE1103]], [[HE1109]]).
//!
//! `heuristic-rs` is strictly project-agnostic ([[HE1024]]): all workspace-specific
//! doctrine — application-library exemptions, unbounded-channel prefixes, dev-only
//! features, peer classes, and advisory structural import-isolation rules — lives in the
//! consuming repository's schema v2 `.heur/domain.toml` and `.heur/policy.toml` files.
//!
//! This module provides:
//! 1. Unified workspace root discovery and default `.heur/baseline.json` / `.heur/reports`
//!    path helpers so every subcommand agrees on the target root.
//! 2. Project-agnostic Cargo workspace introspection (member paths, crate names,
//!    and `lib`/`bin` target shapes) used only as commented starter hints.
//! 3. Self-documenting, schema v2-validated `.heur/domain.toml` + `.heur/policy.toml`
//!    scaffolding (`heur init`), idempotent `.gitignore` hygiene, and a copy-pasteable
//!    `[workspace.lints.clippy]` snippet (`--print-workspace-lints`).

mod summary;
mod templates;
#[cfg(test)]
mod tests;
mod workspace;

pub use summary::{
    ensure_gitignore_hygiene, execute_init, plan_init, render_init_summary, run_init,
    GitignoreOutcome, InitOptions, InitSummary,
};
pub use templates::{render_domain_toml, render_policy_toml, render_workspace_lints_snippet};
pub use workspace::{
    introspect_workspace, manifest_dir_from_command, resolve_default_baseline_path,
    resolve_default_report_dir, resolve_workspace_root, WorkspaceInfo, WorkspaceMember,
    DEFAULT_BASELINE_REL_PATH, DEFAULT_REPORT_DIR_REL_PATH,
};

use std::path::Path;

/// Recognized schema v2 `.heur/*.toml` configuration files. A workspace is considered
/// initialized when `<root>/.heur/` exists and contains at least one of these.
pub const RECOGNIZED_CONFIG_FILES: &[&str] = crate::config::ALLOWED_HEUR_TOML_FILES;

/// Core schema v2 `.heur/*.toml` files scaffolded by `heur init`.
pub const CORE_CONFIG_FILES: &[&str] = &[
    crate::config::DOMAIN_TOML_NAME,
    crate::config::POLICY_TOML_NAME,
];

/// Result of checking whether a workspace is initialized before a scan-like subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitState {
    Initialized,
    BypassedByFlag,
}

impl InitState {
    pub fn is_uninitialized_bypass(self) -> bool {
        matches!(self, Self::BypassedByFlag)
    }
}

/// Returns `true` when `<root>/.heur/` exists and contains at least one
/// recognized schema v2 `.heur/*.toml` configuration file (`domain.toml` or `policy.toml`).
pub fn is_workspace_initialized(root: &Path) -> bool {
    let heur_dir = root.join(crate::config::HEUR_DIR_NAME);
    if !heur_dir.is_dir() {
        return false;
    }
    RECOGNIZED_CONFIG_FILES
        .iter()
        .any(|name| heur_dir.join(name).is_file())
}

/// Returns `true` when `<root>/.heur/policy.toml` exists as a file.
///
/// `heur gate` requires `.heur/policy.toml` explicitly rather than falling back
/// to built-in defaults when only `.heur/domain.toml` is present.
pub fn has_policy_toml(root: &Path) -> bool {
    root.join(crate::config::HEUR_DIR_NAME)
        .join(crate::config::POLICY_TOML_NAME)
        .is_file()
}

/// Check the pre-scan initialization guard for `subcommand`.
///
/// Fails closed with a formatted signpost message when `root` is not initialized
/// and `--allow-uninitialized` was not set.
pub fn check_workspace_init(
    subcommand: &str,
    root: &Path,
    cwd: &Path,
    allow_flag: bool,
) -> Result<InitState, String> {
    if is_workspace_initialized(root) {
        return Ok(InitState::Initialized);
    }
    if allow_flag {
        return Ok(InitState::BypassedByFlag);
    }
    Err(format_uninitialized_signpost(subcommand, root, cwd))
}

/// Format an actionable error message when `.heur/policy.toml` is missing for `heur gate`.
pub fn format_missing_policy_signpost(subcommand: &str, root: &Path, cwd: &Path) -> String {
    let init_cmd = if paths_match(root, cwd) {
        "heur init".to_string()
    } else {
        format!("heur init --root {}", shell_display_path(root))
    };
    format!(
        "heur {subcommand}: missing required policy file {}/.heur/policy.toml\n\
         \n\
         Why: `heur gate` refuses to fall back to implicit default policy settings when `.heur/policy.toml` is absent.\n\
         \n\
         Initialize this workspace:\n\
           {init_cmd}",
        root.display(),
    )
}

/// Concise one-line stderr notice emitted when scanning an uninitialized
/// workspace via `--allow-uninitialized`.
pub fn format_bypass_notice(subcommand: &str, root: &Path, state: InitState) -> Option<String> {
    let via = match state {
        InitState::Initialized => return None,
        InitState::BypassedByFlag => "--allow-uninitialized",
    };
    Some(format!(
        "heur {subcommand}: note: scanning uninitialized workspace ({}/.heur/ has no schema v2 config) via {via}; contextual lints and workspace doctrine are using defaults",
        root.display()
    ))
}

fn format_uninitialized_signpost(subcommand: &str, root: &Path, cwd: &Path) -> String {
    let init_cmd = if paths_match(root, cwd) {
        "heur init".to_string()
    } else {
        format!("heur init --root {}", shell_display_path(root))
    };
    format!(
        "heur {subcommand}: workspace is not initialized (no recognized schema v2 config files in {}/.heur/)\n\
         \n\
         Why: contextual lints and workspace metrics (`public_error_api`, `unbounded_channel`,\n\
              `dev_only_features`, `advisory_structural_zones`, and peer classes) rely on\n\
              `.heur/domain.toml` and `.heur/policy.toml` to avoid misclassifying application\n\
              crates, dev-only features, or architectural boundaries.\n\
         \n\
         Initialize this workspace:\n\
           {init_cmd}",
        root.display(),
    )
}

fn paths_match(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn shell_display_path(path: &Path) -> String {
    let s = path.display().to_string();
    if s.chars()
        .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '$' | '`'))
    {
        format!("{s:?}")
    } else {
        s
    }
}
