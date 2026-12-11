//! F698 Phase 1 — semantic corpus discovery.
//!
//! The pre-F698 semantic pass only saw files that already produced
//! a structural finding via `metrics.per_file`. That coupled "did
//! semantic see anything?" to "did a lint fire here?", which masked
//! the original app-gateway regression where every semantic count was
//! zero because report paths were workspace-relative while semantic
//! source reads happened in the wrapper's CWD.
//!
//! This module separates discovery from filtering:
//!
//! 1. Walk the configured source root for `.rs` files (or fold in
//!    the existing per_file list when `scope = FindingsOnly`).
//! 2. Classify each file's [`CorpusKind`] — analyzed, test, example,
//!    bench, generated, suppressed, unreadable.
//! 3. Produce a `(Vec<CorpusFile>, CorpusStats)` pair the
//!    orchestrator hands to `compute_semantic_with_base` along with
//!    the existing `SemanticConfig`.
//!
//! The walker is intentionally lightweight: a recursive
//! `read_dir` driver, no `walkdir` dep, hard-coded skip list for
//! `target/` / `.git/` / `node_modules/` / `.heur/`. Anything
//! finer-grained belongs in `[suppress]` in
//! `.heur/semantic.toml`.

use super::boundary::SemanticConfig;
use super::CorpusStats;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Default depth limit for the recursive walker. The semantic pass
/// reads file contents, so unbounded recursion against a workspace
/// containing a vendored monorepo is a real foot-gun. 32 levels is
/// well above any sane Rust source layout.
const MAX_WALK_DEPTH: u32 = 32;

/// Fixed directory names the walker never descends into. These are
/// not user-configurable because `target/` etc. always cause grief
/// (build outputs, vendor caches) and reading them is never the
/// right thing.
const SKIP_DIR_NAMES: &[&str] = &[
    "target",
    ".git",
    "node_modules",
    ".heur",
    ".idea",
    ".vscode",
    ".cargo",
    ".rustup",
];

/// Classification of a file the walker visited. Every file ends up
/// in exactly one bucket; `CorpusStats` is the bucket-count rollup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorpusKind {
    /// File survived every filter and feeds `compute_semantic`.
    Analyzed,
    /// File looks like a test (path contains conventional test
    /// segments such as `test/`, `tests/`, `test_suite/`, filename
    /// is `test.rs` / `tests.rs`, or filename has common
    /// `test_*` / `*_test` naming).
    Test,
    /// File lives under `examples/`.
    Example,
    /// File lives under `benches/` (or directly named `bench.rs`).
    Bench,
    /// File matched `crate::sloc::is_generated`.
    Generated,
    /// File matched a `[suppress].paths` glob.
    Suppressed,
    /// Walker could not read the file (permission / IO error).
    Unreadable,
}

/// Discovery scope. Phase 1's default is `AllSrc`; legacy callers requesting
/// the pre-F698 behaviour pass `FindingsOnly`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CorpusScope {
    /// Walk the filesystem under `source_root` for every `.rs` file.
    #[default]
    AllSrc,
    /// Use the report's `metrics.per_file` list instead of walking.
    /// Reproduces the pre-F698 behaviour for legacy / perf-sensitive
    /// runs.
    FindingsOnly,
}

/// Options the orchestrator passes to [`collect_corpus`]. All knobs
/// originate from CLI flags.
#[derive(Debug, Clone)]
pub struct CorpusOptions {
    /// Absolute path the walker treats as the corpus root. The
    /// orchestrator resolves this from `--semantic-source-root` or
    /// the cargo workspace root (cargo metadata).
    pub source_root: PathBuf,
    pub scope: CorpusScope,
    /// When `true`, files classified as `Test` are still included as
    /// `Analyzed`. Default `false`.
    pub include_tests: bool,
    /// When `true`, examples / benches still feed analysis.
    /// Default `false`. Provided for symmetry with `include_tests`
    /// but currently driven by the same `--semantic-include-tests`
    /// flag.
    pub include_examples: bool,
    /// Optional path list provided by the orchestrator (used when
    /// `scope = FindingsOnly`). The walker resolves these against
    /// `source_root`.
    pub findings_paths: Vec<String>,
}

impl Default for CorpusOptions {
    fn default() -> Self {
        Self {
            source_root: PathBuf::from("."),
            scope: CorpusScope::default(),
            include_tests: false,
            include_examples: false,
            findings_paths: Vec::new(),
        }
    }
}

/// One file the walker saw, classified.
#[derive(Debug, Clone)]
pub struct CorpusFile {
    /// Path as it should appear in the report (relative to
    /// `source_root` when possible, otherwise the absolute path).
    pub path: String,
    /// Absolute path on disk for I/O.
    pub absolute_path: PathBuf,
    pub kind: CorpusKind,
    pub source: String,
}

/// Walk the corpus and classify every file. Returns the list of
/// files the orchestrator should hand to `compute_semantic` (every
/// file with `kind == Analyzed`) and the breakdown stats.
///
/// IO errors on individual files are swallowed and counted under
/// `skipped_unreadable`; the walker never panics or short-circuits
/// on a transient error.
pub fn collect_corpus(
    options: &CorpusOptions,
    config: &SemanticConfig,
) -> (Vec<CorpusFile>, CorpusStats) {
    let mut stats = CorpusStats {
        source_root: options.source_root.display().to_string(),
        scope: match options.scope {
            CorpusScope::AllSrc => "all-src".to_string(),
            CorpusScope::FindingsOnly => "findings-only".to_string(),
        },
        include_tests: options.include_tests,
        ..Default::default()
    };

    let absolute_paths = discover_corpus_paths(options);
    let mut files = Vec::with_capacity(absolute_paths.len());
    for absolute in absolute_paths {
        stats.discovered_files += 1;
        files.push(classify_corpus_file(absolute, options, config, &mut stats));
    }

    (files, stats)
}

fn discover_corpus_paths(options: &CorpusOptions) -> Vec<PathBuf> {
    match options.scope {
        CorpusScope::AllSrc => walk_rust_files(&options.source_root),
        CorpusScope::FindingsOnly => options
            .findings_paths
            .iter()
            .map(|p| {
                let pb = Path::new(p);
                if pb.is_absolute() {
                    pb.to_path_buf()
                } else {
                    options.source_root.join(pb)
                }
            })
            .collect(),
    }
}

fn classify_corpus_file(
    absolute: PathBuf,
    options: &CorpusOptions,
    config: &SemanticConfig,
    stats: &mut CorpusStats,
) -> CorpusFile {
    let display_path = display_path_for(&absolute, &options.source_root);
    let skipped = |kind: CorpusKind| CorpusFile {
        path: display_path.clone(),
        absolute_path: absolute.clone(),
        kind,
        source: String::new(),
    };

    if config.suppression_reason(&display_path).is_some() {
        stats.skipped_suppressed += 1;
        return skipped(CorpusKind::Suppressed);
    }

    let path_kind = classify_by_path(&display_path);
    if !options.include_tests && matches!(path_kind, Some(CorpusKind::Test)) {
        stats.skipped_tests += 1;
        return skipped(CorpusKind::Test);
    }
    if !options.include_examples {
        if let Some(kind @ (CorpusKind::Example | CorpusKind::Bench)) = path_kind {
            stats.skipped_examples += 1;
            return skipped(kind);
        }
    }

    let Ok(source) = std::fs::read_to_string(&absolute) else {
        stats.skipped_unreadable += 1;
        return skipped(CorpusKind::Unreadable);
    };

    if crate::sloc::is_generated(&source) {
        stats.skipped_generated += 1;
        return skipped(CorpusKind::Generated);
    }

    stats.analyzed_files += 1;
    CorpusFile {
        path: display_path,
        absolute_path: absolute,
        kind: CorpusKind::Analyzed,
        source,
    }
}

fn walk_rust_files(root: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut visited_dirs = HashSet::new();
    walk_recursive(root, 0, &mut out, &mut visited_dirs);
    out.sort();
    out
}

fn walk_recursive(
    dir: &Path,
    depth: u32,
    acc: &mut Vec<PathBuf>,
    visited_dirs: &mut HashSet<PathBuf>,
) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    // `canonicalize` follows directory symlinks. Recording the target once
    // makes symlinked source trees visible while terminating back-edges and
    // longer cycles. If canonicalization fails, `read_dir` below remains the
    // authority on whether the directory is traversable.
    if let Ok(identity) = std::fs::canonicalize(dir) {
        if !visited_dirs.insert(identity) {
            return;
        }
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(it) => it,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let file_name = match path.file_name().and_then(|s| s.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };
        // `metadata` follows symlinks; `DirEntry::file_type` does not.
        let metadata = match std::fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.is_dir() {
            // Skip hidden dirs (`.git`, `.heur`, dotfiles)
            // unconditionally — they never carry source the
            // semantic pass should ingest.
            if SKIP_DIR_NAMES.contains(&file_name.as_str()) || file_name.starts_with('.') {
                continue;
            }
            walk_recursive(&path, depth + 1, acc, visited_dirs);
        } else if metadata.is_file() && has_rust_extension(&path) {
            acc.push(path);
        }
    }
}

fn has_rust_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s == "rs")
        .unwrap_or(false)
}

fn display_path_for(absolute: &Path, root: &Path) -> String {
    if let Ok(rel) = absolute.strip_prefix(root) {
        return rel.display().to_string();
    }
    absolute.display().to_string()
}

/// Classify a file's role from its path components alone. Returns
/// `None` when the path looks like a normal source file.
pub(crate) fn classify_by_path(path: &str) -> Option<CorpusKind> {
    let p = path.replace('\\', "/");
    let segments: Vec<&str> = p.split('/').collect();
    let file_name = segments.last().copied().unwrap_or("");
    let stem = file_name.strip_suffix(".rs").unwrap_or(file_name);
    if segments.iter().any(|s| is_test_segment(s))
        || stem == "test"
        || stem == "tests"
        || stem.starts_with("test_")
        || stem.ends_with("_test")
        || stem.ends_with("_tests")
        || stem.contains("_test_")
    {
        return Some(CorpusKind::Test);
    }
    if segments.iter().any(|s| *s == "examples") {
        return Some(CorpusKind::Example);
    }
    if segments.iter().any(|s| *s == "benches") || file_name == "bench.rs" {
        return Some(CorpusKind::Bench);
    }
    None
}

fn is_test_segment(segment: &str) -> bool {
    matches!(
        segment,
        "test"
            | "tests"
            | "testdata"
            | "test_data"
            | "test-fixtures"
            | "test_fixtures"
            | "fixtures"
            | "test_suite"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;

    fn write(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let mut f = fs::File::create(path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
    }

    fn tmp(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("heur-corpus-test-{}-{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn classifies_path_segments() {
        assert_eq!(classify_by_path("src/foo.rs"), None);
        assert_eq!(
            classify_by_path("test/ripgrep/crates/core/flags/defs.rs"),
            Some(CorpusKind::Test)
        );
        assert_eq!(
            classify_by_path("tests/integration.rs"),
            Some(CorpusKind::Test)
        );
        assert_eq!(classify_by_path("src/iter/test.rs"), Some(CorpusKind::Test));
        assert_eq!(
            classify_by_path("test_suite/tests/test_de.rs"),
            Some(CorpusKind::Test)
        );
        assert_eq!(
            classify_by_path("src/test_helpers.rs"),
            Some(CorpusKind::Test)
        );
        assert_eq!(classify_by_path("src/foo_test.rs"), Some(CorpusKind::Test));
        assert_eq!(classify_by_path("src/tests.rs"), Some(CorpusKind::Test));
        assert_eq!(
            classify_by_path("examples/demo.rs"),
            Some(CorpusKind::Example)
        );
        assert_eq!(
            classify_by_path("benches/throughput.rs"),
            Some(CorpusKind::Bench)
        );
    }

    #[test]
    fn production_file_with_inline_tests_is_analyzed() {
        // F698 follow-up — files that happen to contain a
        // `#[cfg(test)] mod tests { … }` block are still real
        // source. The corpus walker must classify them as
        // `Analyzed`; the downstream pipeline strips test
        // function units when `include_tests = false`.
        let root = tmp("inline-tests-analyzed");
        write(
            &root.join("src/lib.rs"),
            "fn live() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn sanity() {}\n}\n",
        );
        let opts = CorpusOptions {
            source_root: root.clone(),
            scope: CorpusScope::AllSrc,
            include_tests: false,
            include_examples: false,
            findings_paths: Vec::new(),
        };
        let cfg = SemanticConfig::empty();
        let (files, stats) = collect_corpus(&opts, &cfg);
        assert_eq!(stats.discovered_files, 1, "{files:?}");
        assert_eq!(stats.analyzed_files, 1);
        assert_eq!(stats.skipped_tests, 0);
        assert_eq!(files[0].kind, CorpusKind::Analyzed);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn walker_finds_rust_files_and_skips_target() {
        let root = tmp("walker-finds");
        write(&root.join("src/a.rs"), "fn a() {}\n");
        write(&root.join("src/inner/b.rs"), "fn b() {}\n");
        write(&root.join("target/debug/deps/c.rs"), "fn c() {}\n");
        write(&root.join("tests/d.rs"), "fn d() {}\n");
        let mut out = walk_rust_files(&root);
        out.sort();
        let rels: Vec<String> = out
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap().display().to_string())
            .collect();
        assert!(rels.iter().any(|p| p == "src/a.rs"), "got {rels:?}");
        assert!(rels.iter().any(|p| p == "src/inner/b.rs"));
        assert!(rels.iter().any(|p| p == "tests/d.rs"));
        assert!(rels.iter().all(|p| !p.contains("target/")));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn walker_follows_symlinked_files_and_trees_without_cycles() {
        use std::os::unix::fs::symlink;

        let root = tmp("walker-symlinks");
        let outside = tmp("walker-symlinks-outside");
        write(&outside.join("tree/nested.rs"), "fn nested() {}\n");
        write(&outside.join("single.rs"), "fn single() {}\n");
        fs::create_dir_all(root.join("src")).unwrap();
        symlink(outside.join("tree"), root.join("src/linked_tree")).unwrap();
        symlink(outside.join("single.rs"), root.join("src/linked.rs")).unwrap();
        symlink(root.join("src"), outside.join("tree/back")).unwrap();

        let rels: Vec<String> = walk_rust_files(&root)
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap().display().to_string())
            .collect();
        assert_eq!(rels, vec!["src/linked.rs", "src/linked_tree/nested.rs"]);

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn collect_corpus_classifies_each_bucket() {
        let root = tmp("classify-buckets");
        write(&root.join("src/lib.rs"), "fn live() {}\n");
        write(&root.join("src/iter/test.rs"), "fn helper() {}\n");
        write(
            &root.join("test/ripgrep/src/lib.rs"),
            "fn corpus_test() {}\n",
        );
        // F698 follow-up — production source that happens to
        // carry an inline `#[cfg(test)] mod tests {}` block. The
        // file name deliberately avoids the `_tests.rs` suffix
        // because that suffix triggers path-based test
        // classification and would mask the content-side fix.
        write(
            &root.join("src/repository.rs"),
            "fn live() {}\n#[cfg(test)]\nmod tests {}\n",
        );
        write(&root.join("tests/it.rs"), "fn it() {}\n");
        write(&root.join("examples/demo.rs"), "fn demo() {}\n");
        write(
            &root.join("src/generated.rs"),
            "// @generated\nfn auto() {}\n",
        );

        let cfg = SemanticConfig::empty();
        let opts = CorpusOptions {
            source_root: root.clone(),
            scope: CorpusScope::AllSrc,
            include_tests: false,
            include_examples: false,
            findings_paths: Vec::new(),
        };
        let (files, stats) = collect_corpus(&opts, &cfg);
        assert_eq!(stats.discovered_files, 7, "files: {files:?}");
        assert_eq!(stats.analyzed_files, 2);
        assert_eq!(stats.skipped_tests, 3);
        assert_eq!(stats.skipped_examples, 1);
        assert_eq!(stats.skipped_generated, 1);
        let analyzed: Vec<_> = files
            .iter()
            .filter(|f| f.kind == CorpusKind::Analyzed)
            .collect();
        assert_eq!(analyzed.len(), 2);
        assert!(analyzed.iter().any(|f| f.path.contains("lib.rs")));
        assert!(analyzed.iter().any(|f| f.path.contains("repository.rs")));
        assert_eq!(stats.scope, "all-src");
        assert!(!stats.source_root.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn include_tests_keeps_test_files_analyzed() {
        let root = tmp("include-tests");
        write(&root.join("tests/it.rs"), "fn it() {}\n");
        let opts = CorpusOptions {
            source_root: root.clone(),
            scope: CorpusScope::AllSrc,
            include_tests: true,
            include_examples: false,
            findings_paths: Vec::new(),
        };
        let cfg = SemanticConfig::empty();
        let (files, stats) = collect_corpus(&opts, &cfg);
        assert_eq!(stats.analyzed_files, 1);
        assert_eq!(stats.skipped_tests, 0);
        assert_eq!(files[0].kind, CorpusKind::Analyzed);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn findings_only_uses_per_file_list() {
        let root = tmp("findings-only");
        write(&root.join("src/a.rs"), "fn a() {}\n");
        write(&root.join("src/b.rs"), "fn b() {}\n");
        let opts = CorpusOptions {
            source_root: root.clone(),
            scope: CorpusScope::FindingsOnly,
            include_tests: false,
            include_examples: false,
            findings_paths: vec!["src/a.rs".to_string()],
        };
        let cfg = SemanticConfig::empty();
        let (_files, stats) = collect_corpus(&opts, &cfg);
        assert_eq!(stats.discovered_files, 1);
        assert_eq!(stats.analyzed_files, 1);
        assert_eq!(stats.scope, "findings-only");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unreadable_path_lands_in_unreadable_bucket() {
        let root = tmp("unreadable");
        let opts = CorpusOptions {
            source_root: root.clone(),
            scope: CorpusScope::FindingsOnly,
            include_tests: false,
            include_examples: false,
            findings_paths: vec!["src/missing.rs".to_string()],
        };
        let cfg = SemanticConfig::empty();
        let (_files, stats) = collect_corpus(&opts, &cfg);
        assert_eq!(stats.skipped_unreadable, 1);
        assert_eq!(stats.analyzed_files, 0);
        let _ = fs::remove_dir_all(&root);
    }
}
