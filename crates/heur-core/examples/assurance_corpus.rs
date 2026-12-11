//! Source-only assurance corpus runner.
//!
//! `cargo run --example assurance_corpus -- <root> [--section <field>]`
//!
//! Walks `<root>` for `.rs` files (skipping `target/`, `.git/`, `.scratch/`, `.worktrees/`
//! and hidden directories), runs `AssuranceMetrics::compute_for_paths` over them, and prints
//! the envelope as JSON. `--section` narrows the output to one top-level field, such as
//! `macro_opacity`.
//!
//! Unlike `heur scan`, this does not wrap `cargo check` and never invokes rustc, so it is
//! fast and writes nothing into the scanned tree. The price is that it sees every `.rs` file
//! on disk, including cfg-eliminated ones.

use std::path::{Path, PathBuf};

use heur_core::metrics::assurance::AssuranceMetrics;

const SKIP_DIRS: &[&str] = &["target", ".git", ".scratch", ".worktrees", "node_modules"];

fn collect_rs(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    entries.sort();
    for path in entries {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if path.is_dir() {
            if name.starts_with('.') || SKIP_DIRS.contains(&name) {
                continue;
            }
            collect_rs(root, &path, out);
        } else if name.ends_with(".rs") {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().into_owned());
            }
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(root) = args.first().map(PathBuf::from) else {
        eprintln!("usage: assurance_corpus <root> [--section <field>]");
        std::process::exit(2);
    };
    let section = args
        .iter()
        .position(|a| a == "--section")
        .and_then(|i| args.get(i + 1).cloned());
    let clippy_json = args
        .iter()
        .position(|a| a == "--clippy-json")
        .and_then(|i| args.get(i + 1).cloned());

    let mut paths = Vec::new();
    collect_rs(&root, &root, &mut paths);
    eprintln!(
        "assurance_corpus: {} .rs files under {}",
        paths.len(),
        root.display()
    );

    let mut config = heur_core::config::WorkspaceConfigV2::load(&root)
        .map(|ws| ws.policy.to_assurance_config())
        .unwrap_or_default();
    if let Some(cj) = clippy_json {
        config.clippy_json = Some(cj);
    }
    let metrics = AssuranceMetrics::compute_for_paths_with_config(&paths, &root, &config);
    let mut value = serde_json::to_value(&metrics).expect("assurance metrics serialise");
    if let Some(field) = section {
        value = value.get(&field).cloned().unwrap_or_else(|| {
            eprintln!("assurance_corpus: no top-level field `{field}`");
            std::process::exit(2);
        });
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&value).expect("json renders")
    );
}
