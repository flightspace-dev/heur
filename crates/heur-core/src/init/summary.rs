use super::templates::{render_domain_toml, render_policy_toml, render_workspace_lints_snippet};
use super::workspace::{
    introspect_workspace, resolve_workspace_root, WorkspaceInfo, WorkspaceMember,
};
use crate::config::{DOMAIN_TOML_NAME, HEUR_DIR_NAME, POLICY_TOML_NAME};
use crate::lenses::push_fmt;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitignoreOutcome {
    Updated(Vec<String>),
    AlreadyCovered,
    NoGitignore,
    Warning(String),
}

const REQUIRED_GITIGNORE_ENTRIES: &[(&str, &[&str])] = &[
    (
        ".heur/out/",
        &[
            ".heur/out/",
            ".heur/out",
            "/.heur/out/",
            "/.heur/out",
            ".heur/",
            "/.heur/",
            ".heur",
            "/.heur",
        ],
    ),
    (
        ".heur/reports/",
        &[
            ".heur/reports/",
            ".heur/reports",
            "/.heur/reports/",
            "/.heur/reports",
            ".heur/",
            "/.heur/",
            ".heur",
            "/.heur",
        ],
    ),
];

fn missing_gitignore_entries(content: &str) -> Vec<String> {
    let existing_lines: BTreeSet<&str> = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    REQUIRED_GITIGNORE_ENTRIES
        .iter()
        .filter_map(|(entry, aliases)| {
            let covered = aliases.iter().any(|alias| existing_lines.contains(alias));
            (!covered).then(|| (*entry).to_string())
        })
        .collect()
}

/// Inspect `<root>/.gitignore` read-only and report what `ensure_gitignore_hygiene` would do.
fn plan_gitignore_hygiene(root: &Path) -> GitignoreOutcome {
    let path = root.join(".gitignore");
    if !path.is_file() {
        return GitignoreOutcome::NoGitignore;
    }
    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            return GitignoreOutcome::Warning(format!("could not read {}: {e}", path.display()));
        }
    };
    let missing = missing_gitignore_entries(&content);
    if missing.is_empty() {
        GitignoreOutcome::AlreadyCovered
    } else {
        GitignoreOutcome::Updated(missing)
    }
}

/// Idempotently ensure `.heur/out/` and `.heur/reports/` are ignored when
/// `<root>/.gitignore` already exists. Never creates `.gitignore` if absent.
pub fn ensure_gitignore_hygiene(root: &Path) -> GitignoreOutcome {
    let path = root.join(".gitignore");
    if !path.is_file() {
        return GitignoreOutcome::NoGitignore;
    }
    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            return GitignoreOutcome::Warning(format!("could not read {}: {e}", path.display()));
        }
    };
    let missing = missing_gitignore_entries(&content);
    if missing.is_empty() {
        return GitignoreOutcome::AlreadyCovered;
    }

    let mut updated = content;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    if !updated.is_empty() && !updated.ends_with("\n\n") {
        updated.push('\n');
    }
    updated.push_str("# heuristic-rs\n");
    for entry in &missing {
        updated.push_str(entry);
        updated.push('\n');
    }

    match std::fs::write(&path, updated) {
        Ok(()) => GitignoreOutcome::Updated(missing),
        Err(e) => GitignoreOutcome::Warning(format!("could not update {}: {e}", path.display())),
    }
}

#[derive(Debug, Clone, Default)]
pub struct InitOptions {
    pub root: Option<PathBuf>,
    pub force: bool,
    pub print_workspace_lints: bool,
}

#[derive(Debug, Clone)]
pub struct InitSummary {
    pub root: PathBuf,
    pub workspace: WorkspaceInfo,
    pub created: Vec<String>,
    pub overwritten: Vec<String>,
    pub skipped: Vec<String>,
    pub gitignore: GitignoreOutcome,
}

fn scaffold_files(workspace: &WorkspaceInfo) -> [(&'static str, String); 2] {
    [
        (DOMAIN_TOML_NAME, render_domain_toml(workspace)),
        (POLICY_TOML_NAME, render_policy_toml(workspace)),
    ]
}

/// Preview what `execute_init` would create, overwrite, or preserve without
/// mutating the filesystem.
pub fn plan_init(options: &InitOptions, cwd: &Path) -> InitSummary {
    let root = resolve_workspace_root(options.root.as_deref(), &[], cwd);
    let workspace = introspect_workspace(&root);
    let heur_dir = root.join(HEUR_DIR_NAME);

    let mut created = Vec::new();
    let mut overwritten = Vec::new();
    let mut skipped = Vec::new();

    for (name, _) in scaffold_files(&workspace) {
        let path = heur_dir.join(name);
        let rel = format!("{HEUR_DIR_NAME}/{name}");
        if path.exists() {
            if options.force {
                overwritten.push(rel);
            } else {
                skipped.push(rel);
            }
        } else {
            created.push(rel);
        }
    }

    let gitignore = plan_gitignore_hygiene(&root);

    InitSummary {
        root,
        workspace,
        created,
        overwritten,
        skipped,
        gitignore,
    }
}

/// Pure filesystem execution for `heur init` (testable without spawning processes).
///
/// Scaffolds `.heur/domain.toml` and `.heur/policy.toml` (schema v2) without
/// overwriting existing files unless `options.force` is `true`, and updates
/// `.gitignore` idempotently when present.
pub fn execute_init(options: &InitOptions, cwd: &Path) -> Result<InitSummary, String> {
    let root = resolve_workspace_root(options.root.as_deref(), &[], cwd);
    let workspace = introspect_workspace(&root);
    let heur_dir = root.join(HEUR_DIR_NAME);
    std::fs::create_dir_all(&heur_dir)
        .map_err(|e| format!("could not create {}: {e}", heur_dir.display()))?;

    let mut created = Vec::new();
    let mut overwritten = Vec::new();
    let mut skipped = Vec::new();

    for (name, content) in scaffold_files(&workspace) {
        let path = heur_dir.join(name);
        let rel = format!("{HEUR_DIR_NAME}/{name}");
        if path.exists() {
            if options.force {
                std::fs::write(&path, content)
                    .map_err(|e| format!("could not write {}: {e}", path.display()))?;
                overwritten.push(rel);
            } else {
                skipped.push(rel);
            }
        } else {
            std::fs::write(&path, content)
                .map_err(|e| format!("could not write {}: {e}", path.display()))?;
            created.push(rel);
        }
    }

    let gitignore = ensure_gitignore_hygiene(&root);

    Ok(InitSummary {
        root,
        workspace,
        created,
        overwritten,
        skipped,
        gitignore,
    })
}

const NEXT_STEPS_BANNER: &str = "\n\
Schema v2 configuration layout:
- .heur/domain.toml  — ungated advisory vocabulary & Human Review Lens display thresholds
                       (safe to tune freely; edits never trigger `PolicyRelaxed`)
- .heur/policy.toml  — gated Invariant Plane policy, lockable via Git `CODEOWNERS`
                       (100% canonicalized; relaxing any field triggers `PolicyRelaxed`)

Highest-leverage knobs to calibrate for this workspace:
1. .heur/policy.toml  — [trigger_lists] (`application_libraries`, `unbounded_channel_paths`)
2. .heur/policy.toml  — [exclusions] (`dev_only_features`) & [gate] (`coverage_floor`)
3. .heur/domain.toml  — [[peer_classes]] & [[advisory_structural_zones]] (ungated advisory)
4. .heur/domain.toml  — [diagnostic_shape] (`file_loc`, `fn_loc`, `nesting` display thresholds)

Next steps:
  heur baseline capture -- cargo check --workspace --all-targets
  heur gate --stage fast
";

/// Format the post-init operator/agent signpost printed to stdout.
pub fn render_init_summary(summary: &InitSummary, options: &InitOptions) -> String {
    let mut out = String::new();
    push_fmt(
        &mut out,
        format_args!(
            "Initialized heuristic-rs workspace (schema v2) at {}\n",
            summary.root.display()
        ),
    );
    append_workspace_crates_line(&mut out, &summary.workspace);
    append_file_changes(&mut out, summary);
    append_gitignore_status(&mut out, &summary.gitignore);
    out.push_str(NEXT_STEPS_BANNER);

    if !options.print_workspace_lints {
        out.push_str(
            "\nOptional: run `heur init --print-workspace-lints` to print a copy-pasteable [workspace.lints.clippy] snippet for Cargo.toml.\n",
        );
    } else {
        out.push_str("\n---\n");
        out.push_str(&render_workspace_lints_snippet());
    }

    out
}

fn append_workspace_crates_line(out: &mut String, ws: &WorkspaceInfo) {
    if ws.members.is_empty() {
        if ws.has_cargo_toml {
            out.push_str("Workspace crates: none discovered in Cargo.toml\n");
        } else {
            out.push_str("Workspace crates: no Cargo.toml found (using generic starter hints)\n");
        }
        return;
    }
    let labels: Vec<String> = ws
        .members
        .iter()
        .map(WorkspaceMember::summary_label)
        .collect();
    push_fmt(
        out,
        format_args!(
            "Workspace crates ({}): {}\n",
            labels.len(),
            labels.join(", ")
        ),
    );
}

fn append_file_changes(out: &mut String, summary: &InitSummary) {
    if !summary.created.is_empty() {
        push_fmt(
            out,
            format_args!("Created: {}\n", summary.created.join(", ")),
        );
    }
    if !summary.overwritten.is_empty() {
        push_fmt(
            out,
            format_args!(
                "Overwritten (--force): {}\n",
                summary.overwritten.join(", ")
            ),
        );
    }
    if !summary.skipped.is_empty() {
        push_fmt(
            out,
            format_args!(
                "Preserved (already exists; pass --force to overwrite): {}\n",
                summary.skipped.join(", ")
            ),
        );
    }
}

fn append_gitignore_status(out: &mut String, gitignore: &GitignoreOutcome) {
    match gitignore {
        GitignoreOutcome::Updated(entries) => {
            push_fmt(
                out,
                format_args!(".gitignore: appended {}\n", entries.join(", ")),
            );
        }
        GitignoreOutcome::AlreadyCovered => {
            out.push_str(".gitignore: already ignores .heur/out/ and .heur/reports/\n");
        }
        GitignoreOutcome::NoGitignore => {
            out.push_str(
                ".gitignore: not found — add `.heur/out/` and `.heur/reports/` if this repo uses git\n",
            );
        }
        GitignoreOutcome::Warning(msg) => {
            push_fmt(out, format_args!(".gitignore: warning ({msg})\n"));
        }
    }
}

/// CLI entrypoint for `heur init`.
pub fn run_init(options: InitOptions) -> ExitCode {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    match execute_init(&options, &cwd) {
        Ok(summary) => {
            print!("{}", render_init_summary(&summary, &options));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("heur init: {err}");
            ExitCode::FAILURE
        }
    }
}
