use std::path::Path;

/// Returns `true` when `path` is a production source path relative to `root`
/// (not under a Cargo `tests/`, `benches/`, or `examples/` target directory).
///
/// When `path` lies beneath `root`, `root` is stripped before classification so
/// host ancestor directories named `tests`, `benches`, or `examples` never
/// exclude production files inside the workspace.
pub fn is_production_source_path_in_root(root: &Path, path: &Path) -> bool {
    let norm_path_str = crate::path_identity::normalize(&path.to_string_lossy());
    let norm_path = Path::new(&norm_path_str);
    let norm_root_str = crate::path_identity::normalize(&root.to_string_lossy());
    let norm_root = Path::new(&norm_root_str);

    if !norm_root_str.is_empty() {
        if let Ok(rel) = norm_path.strip_prefix(norm_root) {
            return is_production_relative_path(&crate::path_identity::normalize(
                &rel.to_string_lossy(),
            ));
        }
    }

    if norm_path.is_absolute() && !norm_root.is_absolute() {
        if let Ok(cwd) = std::env::current_dir() {
            let abs_root = crate::path_identity::lexical_normalize(&cwd.join(norm_root));
            if let Ok(rel) = norm_path.strip_prefix(&abs_root) {
                return is_production_relative_path(&crate::path_identity::normalize(
                    &rel.to_string_lossy(),
                ));
            }
        }
    }

    if !norm_path.is_absolute() {
        return is_production_relative_path(&norm_path_str);
    }

    is_production_source_path(&norm_path_str)
}

fn is_production_relative_path(normalized: &str) -> bool {
    let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    is_production_relative_segments(&segments)
}

fn is_production_relative_segments(segments: &[&str]) -> bool {
    if segments.len() < 2 {
        return true;
    }
    let dirs = &segments[..segments.len() - 1];
    for (idx, dir) in dirs.iter().enumerate() {
        if !matches!(*dir, "tests" | "benches" | "examples") {
            continue;
        }
        let Some(src_idx) = dirs[..idx].iter().rposition(|d| *d == "src") else {
            return false;
        };
        if dirs[src_idx + 1..idx].contains(&"target") {
            return false;
        }
    }
    true
}

/// Walk upward from `dirs` to locate the nearest existing `Cargo.toml` on disk,
/// stopping at a `target` directory (unless that directory itself contains a
/// `Cargo.toml`, e.g. a crate legitimately named `target`).
fn nearest_cargo_root_depth(dirs: &[&str]) -> Option<usize> {
    for depth in (1..=dirs.len()).rev() {
        let candidate = format!("/{}", dirs[..depth].join("/"));
        if Path::new(&candidate).join("Cargo.toml").is_file() {
            return Some(depth);
        }
        if dirs[depth - 1] == "target" {
            break;
        }
    }
    None
}

/// Returns `true` when an ancestor Cargo package owns `dirs[idx]` as a
/// non-production target directory (`tests/`, `benches/`, or `examples/`).
fn ancestor_cargo_owns_dir_at(dirs: &[&str], idx: usize) -> bool {
    for depth in (1..=idx).rev() {
        let candidate = format!("/{}", dirs[..depth].join("/"));
        if Path::new(&candidate).join("Cargo.toml").is_file() {
            return true;
        }
        if matches!(dirs[depth - 1], "src" | "target") {
            break;
        }
    }
    false
}

fn ancestor_cargo_owns_non_prod_target_dir(prefix_dirs: &[&str]) -> bool {
    for (idx, dir) in prefix_dirs.iter().enumerate() {
        if matches!(*dir, "tests" | "benches" | "examples")
            && ancestor_cargo_owns_dir_at(prefix_dirs, idx)
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `path` is a production source path (not under a Cargo
/// `tests/`, `benches/`, or `examples/` target directory).
///
/// Paths inside a `src/` tree such as `src/tests/mod.rs` remain production
/// paths.
pub fn is_production_source_path(path: &str) -> bool {
    let normalized = crate::path_identity::normalize(path);
    let is_abs = normalized.starts_with('/');
    if !is_abs {
        return is_production_relative_path(&normalized);
    }
    let segments: Vec<&str> = normalized.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return true;
    }
    let dirs = &segments[..segments.len() - 1];

    if let Some(pkg_depth) = nearest_cargo_root_depth(dirs) {
        if !is_production_relative_segments(&segments[pkg_depth..]) {
            return false;
        }
        return !ancestor_cargo_owns_non_prod_target_dir(&dirs[..pkg_depth]);
    }

    for (idx, dir) in dirs.iter().enumerate() {
        if !matches!(*dir, "tests" | "benches" | "examples") {
            continue;
        }
        let parent_has_cargo = ancestor_cargo_owns_dir_at(dirs, idx);
        let Some(src_idx) = dirs[..idx].iter().rposition(|d| *d == "src") else {
            if dirs[idx + 1..].contains(&"src") && !parent_has_cargo {
                continue;
            }
            return false;
        };
        if dirs[src_idx + 1..idx].contains(&"target") {
            if dirs[idx + 1..].contains(&"src") && !parent_has_cargo {
                continue;
            }
            return false;
        }
        let parent = format!("/{}", dirs[..idx].join("/"));
        let parent_path = Path::new(&parent);
        if parent_path.join("Cargo.toml").is_file() || parent_path.join("src").is_dir() {
            return false;
        }
    }
    true
}
