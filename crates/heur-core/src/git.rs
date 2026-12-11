//! Thin git interface — only what the `--since` flag needs.
//!
//! The gate uses this to compute the set of files changed since a given
//! reference. The comparison starts at the reference/HEAD merge base and
//! ends at the working tree, because that is the source tree the gate scans.
//! Untracked, non-ignored files are included as well. Returned paths are
//! absolute and lexical (not canonicalised), giving the audit layer one path
//! frame without making results depend on symlink resolution or file existence.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[derive(Debug, Clone)]
pub struct TouchedFiles {
    paths: BTreeSet<String>,
    repo_root: PathBuf,
}

impl TouchedFiles {
    pub fn repo_root(&self) -> &Path {
        &self.repo_root
    }

    pub fn iter(&self) -> std::collections::btree_set::Iter<'_, String> {
        self.paths.iter()
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    pub fn contains(&self, path: &str) -> bool {
        self.paths.contains(path)
    }
}

impl IntoIterator for TouchedFiles {
    type Item = String;
    type IntoIter = std::collections::btree_set::IntoIter<String>;

    fn into_iter(self) -> Self::IntoIter {
        self.paths.into_iter()
    }
}

pub fn touched_files_since(git_ref: &str) -> Result<TouchedFiles, String> {
    let cwd = std::env::current_dir().map_err(|e| format!("read current directory: {e}"))?;
    touched_files_since_in(git_ref, &cwd)
}

pub fn touched_files_since_in(git_ref: &str, cwd: &Path) -> Result<TouchedFiles, String> {
    let root_output = run_git(cwd, &["rev-parse", "--show-toplevel"])?;
    let root = PathBuf::from(output_text(&root_output, "git rev-parse")?.trim());

    let merge_base_output = run_git(cwd, &["merge-base", git_ref, "HEAD"])?;
    let merge_base = output_text(&merge_base_output, "git merge-base")?
        .trim()
        .to_string();

    let output = run_git(cwd, &["diff", "--name-only", "-z", &merge_base])?;
    let untracked = run_git(cwd, &["ls-files", "--others", "--exclude-standard", "-z"])?;

    let mut paths = BTreeSet::new();
    insert_nul_paths(&mut paths, &root, &output.stdout);
    insert_nul_paths(&mut paths, &root, &untracked.stdout);
    Ok(TouchedFiles {
        paths,
        repo_root: root,
    })
}

/// Resolve `git rev-parse HEAD` in `cwd`, returning `None` when not inside a
/// git repository or when `HEAD` is unborn.
pub fn head_sha(cwd: &Path) -> Option<String> {
    let output = run_git(cwd, &["rev-parse", "HEAD"]).ok()?;
    let sha = output_text(&output, "git rev-parse HEAD").ok()?.trim();
    (!sha.is_empty()).then(|| sha.to_string())
}

fn run_git(cwd: &Path, args: &[&str]) -> Result<Output, String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("failed to run git: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {} exited {}: {}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(output)
}

fn output_text<'a>(output: &'a Output, label: &str) -> Result<&'a str, String> {
    std::str::from_utf8(&output.stdout)
        .map_err(|e| format!("{label} returned non-UTF-8 output: {e}"))
}

fn insert_nul_paths(paths: &mut BTreeSet<String>, root: &Path, bytes: &[u8]) {
    for raw in bytes.split(|b| *b == 0).filter(|part| !part.is_empty()) {
        let relative = String::from_utf8_lossy(raw);
        paths.insert(crate::path_identity::normalize(
            &root.join(relative.as_ref()).display().to_string(),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn git(dir: &Path, args: &[&str]) {
        let output = Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn touched_files_include_tracked_and_untracked_worktree_changes_as_absolute_paths() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("heur-git-test-{}-{nonce}", std::process::id()));
        fs::create_dir_all(root.join("src")).unwrap();
        git(&root, &["init", "-q"]);
        git(
            &root,
            &["config", "user.email", "heur-test@example.invalid"],
        );
        git(&root, &["config", "user.name", "heur test"]);
        fs::write(root.join("src/tracked.rs"), "before\n").unwrap();
        git(&root, &["add", "."]);
        git(&root, &["commit", "-qm", "initial"]);
        fs::write(root.join("src/tracked.rs"), "after\n").unwrap();
        fs::write(root.join("src/untracked.rs"), "new\n").unwrap();

        let touched = touched_files_since_in("HEAD", &root).unwrap();
        let git_root = fs::canonicalize(&root).unwrap();
        assert!(touched.contains(&git_root.join("src/tracked.rs").display().to_string()));
        assert!(touched.contains(&git_root.join("src/untracked.rs").display().to_string()));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nul_paths_are_normalized_before_set_insertion() {
        let mut paths = BTreeSet::new();
        insert_nul_paths(
            &mut paths,
            Path::new("/repo"),
            b"src/generated/../lib.rs\0src/lib.rs\0",
        );
        assert_eq!(
            paths.into_iter().collect::<Vec<_>>(),
            vec!["/repo/src/lib.rs"]
        );
    }
}
