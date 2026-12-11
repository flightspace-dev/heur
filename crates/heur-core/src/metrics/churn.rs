//! Git-derived churn inputs and lint-independent structural hotspots.
//!
//! Opt-in via `heur scan --with-churn`. For each window (30 / 90 / 180
//! days) we collect per-file:
//!
//! - commit count touching the file,
//! - lines added + removed,
//! - unique authors,
//! - commits whose subject matches a "bugfix / revert" marker.
//!
//! Windows and bugfix ages are relative to the scanned HEAD's committer
//! time. The ranking includes scanned production files even without findings:
//!
//! ```text
//! bug_cache = sum(exp(-age_days / 60)) over bugfix commits in 180 days
//! structural_hotspot = commits_90d * log10(1 + sloc) * (1 + bug_cache)
//! ```
//!
//! The original lint-dependent score remains available for compatibility:
//!
//! ```text
//! churn_adjusted = weighted_per_ksloc
//!                * ln(1 + lines_changed_90d)
//!                * ln(1 + unique_authors)
//! ```

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

// `%aE` deliberately applies the repository's `.mailmap`. That file is the
// repository's own declaration of author identity, so it outranks our fallback
// email-key heuristic. `%s` is Git's single-line subject, separated from
// the first numstat record by a newline; header fields are NUL-separated.
const LOG_FORMAT: &str = "--pretty=format:__HEUR_COMMIT__%x00%H%x00%ct%x00%an%x00%aE%x00%s";

/// Exponential bug-cache decay time constant, in days.
pub const BUG_CACHE_TAU_DAYS: f64 = 60.0;
const SECONDS_PER_DAY: i64 = 86_400;

fn is_zero(value: &f64) -> bool {
    *value == 0.0
}

/// F699 — caveat surfaced on `Metrics.churn_caveat` when the
/// `--with-churn` collection produced no usable data, or when the
/// underlying repository state means the churn signal should be
/// treated with extra caution.
///
/// The caveat does not change pass/fail behaviour — `heur gate`
/// continues to ignore the churn lane. It exists so reports
/// disclose *why* the structural hotspot list is empty (or
/// suspicious), which previously required interpreting an absent
/// `hotspots_by_churn` rollup against silent log output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ChurnCaveat {
    /// `git rev-parse --is-shallow-repository` returned `true`. The
    /// 90/180-day windows are bounded by clone depth, so older
    /// activity is invisible. Cold legacy debt may falsely score
    /// low.
    ShallowHistory,
    /// Collection succeeded but the index is empty — `git log` ran
    /// but found no commits in the configured windows. Common when
    /// the workspace was cloned shortly before the scan.
    NoRows,
    /// `git` itself failed (binary not on `$PATH`, repo missing,
    /// permission error). The carried `reason` mirrors `git`'s own
    /// stderr where possible.
    GitUnavailable { reason: String },
}

impl ChurnCaveat {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChurnCaveat::ShallowHistory => "shallow_history",
            ChurnCaveat::NoRows => "no_rows",
            ChurnCaveat::GitUnavailable { .. } => "git_unavailable",
        }
    }
}

/// True when the repository at `repo_root` is a shallow clone.
/// Returns `false` on any kind of git failure — the caller treats
/// that as `GitUnavailable` separately.
pub fn is_shallow_repository(repo_root: &Path) -> bool {
    Command::new("git")
        .current_dir(repo_root)
        .args(["rev-parse", "--is-shallow-repository"])
        .output()
        .ok()
        .map(|out| {
            out.status.success()
                && String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

/// F699 — emit a [`ChurnCaveat`] when the index suggests the churn
/// lane is unreliable. Returns `None` when the index has rows and
/// the repository is not shallow — the lane is then treated as
/// normal.
pub fn detect_caveat(repo_root: &Path, index: &ChurnIndex) -> Option<ChurnCaveat> {
    if index.is_empty() {
        return Some(ChurnCaveat::NoRows);
    }
    if is_shallow_repository(repo_root) {
        return Some(ChurnCaveat::ShallowHistory);
    }
    None
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileChurn {
    pub commits_30d: u32,
    pub commits_90d: u32,
    pub commits_180d: u32,
    pub lines_changed_30d: u32,
    pub lines_changed_90d: u32,
    pub lines_changed_180d: u32,
    pub unique_authors: u32,
    pub bugfix_commits_90d: u32,
    /// Sum of exponentially decayed, distinct bugfix commits in 180 days.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bug_cache_score: f64,
}

/// Keyed by file path.
pub type ChurnIndex = BTreeMap<String, FileChurn>;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ChurnHotspot {
    pub path: String,
    pub weighted: f64,
    pub weighted_per_ksloc: f64,
    pub sloc: u64,
    pub churn_adjusted_hotspot: f64,
    /// Ranking score, independent of lint findings.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub structural_hotspot: f64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bug_cache_score: f64,
    pub commits_90d: u32,
    pub lines_changed_90d: u32,
    pub unique_authors: u32,
    pub bugfix_commits_90d: u32,
}

/// Walk the git history over the three windows and build a per-file
/// churn index. Files outside the user's workspace (dep vendored code,
/// registry paths) are filtered at call-site against scanned production
/// source files. All windows use the same HEAD commit and its committer time.
pub fn collect_churn(repo_root: &std::path::Path) -> Result<ChurnIndex, String> {
    let mut index: ChurnIndex = ChurnIndex::new();

    let head = Command::new("git")
        .current_dir(repo_root)
        .args(["show", "-s", "--format=%H%x00%ct", "HEAD"])
        .output()
        .map_err(|e| format!("git show HEAD failed: {e}"))?;
    if !head.status.success() {
        return Err(format!(
            "git show HEAD exited {}: {}",
            head.status,
            String::from_utf8_lossy(&head.stderr)
        ));
    }
    let head = String::from_utf8_lossy(&head.stdout);
    let (head_id, head_time) = head
        .trim()
        .split_once('\0')
        .ok_or("git show HEAD omitted commit id or committer time")?;
    let head_time: i64 = head_time
        .parse()
        .map_err(|e| format!("invalid HEAD committer time: {e}"))?;

    for (window_days, key) in [
        (30u32, ChurnWindow::D30),
        (90u32, ChurnWindow::D90),
        (180u32, ChurnWindow::D180),
    ] {
        let since = format!(
            "--since-as-filter=@{}",
            head_time - i64::from(window_days) * SECONDS_PER_DAY
        );
        let output = Command::new("git")
            .current_dir(repo_root)
            .args(["log", &since, "--numstat", "-z", LOG_FORMAT, head_id])
            .output()
            .map_err(|e| format!("git log failed: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "git log exited {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        merge_log(&mut index, &stdout, key, head_time);
    }

    Ok(index)
}

#[derive(Debug, Clone, Copy)]
enum ChurnWindow {
    D30,
    D90,
    D180,
}

struct CommitContext<'a> {
    commit: &'a str,
    commit_time: i64,
    author: Option<String>,
    is_bugfix: bool,
}

fn parse_commit_header<'a>(
    fields: &mut std::str::Split<'a, char>,
    head_time: i64,
) -> (CommitContext<'a>, &'a str) {
    let commit = fields.next().unwrap_or("");
    let commit_time = fields
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(head_time);
    let display_name = fields.next().unwrap_or("").trim();
    let email = fields.next().unwrap_or("").trim();
    let subject_and_record = fields.next().unwrap_or("");
    let (subject, record) = subject_and_record
        .split_once('\n')
        .unwrap_or((subject_and_record, ""));
    let author = Some(if email.is_empty() {
        if display_name.is_empty() {
            "name:<unknown-author>".to_string()
        } else {
            format!("name:{}", display_name.to_lowercase())
        }
    } else {
        format!("email:{}", email.to_ascii_lowercase())
    });
    let ctx = CommitContext {
        commit,
        commit_time,
        author,
        is_bugfix: is_bugfix_subject(subject),
    };
    (ctx, record)
}

struct FileTouch {
    path: String,
    first_touch: bool,
    delta: u32,
}

struct ChurnWindowMerge {
    window: ChurnWindow,
    head_time: i64,
    authors_by_file: BTreeMap<String, BTreeSet<String>>,
}

impl ChurnWindowMerge {
    fn record(&mut self, entry: &mut FileChurn, touch: FileTouch, ctx: &CommitContext<'_>) {
        match self.window {
            ChurnWindow::D30 => {
                entry.commits_30d += u32::from(touch.first_touch);
                entry.lines_changed_30d += touch.delta;
            }
            ChurnWindow::D90 => {
                entry.commits_90d += u32::from(touch.first_touch);
                entry.lines_changed_90d += touch.delta;
                if ctx.is_bugfix && touch.first_touch {
                    entry.bugfix_commits_90d += 1;
                }
            }
            ChurnWindow::D180 => {
                entry.commits_180d += u32::from(touch.first_touch);
                entry.lines_changed_180d += touch.delta;
                if ctx.is_bugfix && touch.first_touch {
                    entry.bug_cache_score +=
                        bug_cache_contribution(self.head_time, ctx.commit_time);
                }
                if let Some(email) = ctx.author.as_ref() {
                    self.authors_by_file
                        .entry(touch.path)
                        .or_default()
                        .insert(email.clone());
                }
            }
        }
    }
}

fn merge_log(index: &mut ChurnIndex, stdout: &str, window: ChurnWindow, head_time: i64) {
    let mut ctx = CommitContext {
        commit: "",
        commit_time: head_time,
        author: None,
        is_bugfix: false,
    };
    let mut seen_commit_files = BTreeSet::new();
    let mut merge = ChurnWindowMerge {
        window,
        head_time,
        authors_by_file: BTreeMap::new(),
    };

    let mut fields = stdout.split('\0');
    while let Some(raw_record) = fields.next() {
        let record = if raw_record == "__HEUR_COMMIT__" {
            let (next_ctx, first_record) = parse_commit_header(&mut fields, head_time);
            ctx = next_ctx;
            first_record
        } else {
            raw_record
        };
        let mut parts = record.splitn(3, '\t');
        let added = parts.next().and_then(|s| s.parse::<u32>().ok());
        let removed = parts.next().and_then(|s| s.parse::<u32>().ok());
        let Some(path) = parts.next() else { continue };
        let path = if path.is_empty() {
            let Some(_old) = fields.next() else { break };
            let Some(new) = fields.next() else { break };
            new
        } else {
            path
        };
        if path.is_empty() {
            continue;
        }
        let (Some(added), Some(removed)) = (added, removed) else {
            continue;
        };
        let norm = crate::path_identity::normalize(path);
        let first_touch = seen_commit_files.insert((ctx.commit, norm.clone()));
        let entry = index.entry(norm.clone()).or_default();
        let touch = FileTouch {
            path: norm,
            first_touch,
            delta: added + removed,
        };
        merge.record(entry, touch, &ctx);
    }

    if matches!(window, ChurnWindow::D180) {
        for (path, authors) in merge.authors_by_file {
            if let Some(entry) = index.get_mut(&path) {
                entry.unique_authors = authors.len() as u32;
            }
        }
    }
}

fn bug_cache_contribution(head_time: i64, commit_time: i64) -> f64 {
    // Clock skew can place an ancestor after HEAD; treat it as age zero.
    let age_days = head_time.saturating_sub(commit_time).max(0) as f64 / SECONDS_PER_DAY as f64;
    (-age_days / BUG_CACHE_TAU_DAYS).exp()
}

fn is_bugfix_subject(subject: &str) -> bool {
    // Conservative pattern match. Not case-sensitive. Common noise words
    // ("prefix", "suffix") are excluded to avoid false positives on
    // conventional-commit-style messages ("fix(foo):", "fixup!",
    // "revert...").
    let lc = subject.to_ascii_lowercase();
    let tokens = ["fix", "bug", "revert", "regression", "hotfix"];
    tokens.iter().any(|t| {
        // word boundary on either side — cheap-n-cheerful
        lc.match_indices(t).any(|(idx, _)| {
            let before_ok = idx == 0 || !lc.as_bytes()[idx - 1].is_ascii_alphabetic();
            let after = idx + t.len();
            let after_ok = after >= lc.len() || !lc.as_bytes()[after].is_ascii_alphabetic();
            before_ok && after_ok
        })
    })
}

/// Lint-independent structural score: commit frequency × size × bug cache.
pub fn structural_hotspot(commits_90d: u32, sloc: u64, bug_cache_score: f64) -> f64 {
    f64::from(commits_90d) * (1.0 + sloc as f64).log10() * (1.0 + bug_cache_score)
}

/// Rank scanned production source files by structural hotspot descending,
/// breaking ties by path. `per_file` includes the full scanned SLOC population,
/// including files without findings. Require positive SLOC and churn data;
/// exclude test, example and bench paths using the semantic corpus classifier.
pub fn rank_hotspots(
    per_file: &[crate::metrics::rollup::FileMetrics],
    churn: &ChurnIndex,
    limit: usize,
) -> Vec<ChurnHotspot> {
    let mut out: Vec<ChurnHotspot> = Vec::new();
    for f in per_file {
        if f.sloc == 0 || super::semantic::corpus::classify_by_path(&f.path).is_some() {
            continue;
        }
        let Some(c) = churn.get(&f.path) else {
            continue;
        };
        let lines = c.lines_changed_90d as f64;
        let authors = c.unique_authors as f64;
        let score = f.weighted_per_ksloc * (1.0 + lines).ln() * (1.0 + authors).ln();
        out.push(ChurnHotspot {
            path: f.path.clone(),
            weighted: f.weighted,
            weighted_per_ksloc: f.weighted_per_ksloc,
            sloc: f.sloc,
            churn_adjusted_hotspot: score,
            structural_hotspot: structural_hotspot(c.commits_90d, f.sloc, c.bug_cache_score),
            bug_cache_score: c.bug_cache_score,
            commits_90d: c.commits_90d,
            lines_changed_90d: c.lines_changed_90d,
            unique_authors: c.unique_authors,
            bugfix_commits_90d: c.bugfix_commits_90d,
        });
    }
    out.sort_by(|a, b| {
        b.structural_hotspot
            .partial_cmp(&a.structural_hotspot)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });
    out.truncate(limit);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bug_cache_decays_from_head_committer_time() {
        let head = 200 * SECONDS_PER_DAY;
        let log = format!(
            "__HEUR_COMMIT__\0a\0{head}\0Ada\0ada@example.com\0fix now\n1\t0\tsrc/lib.rs\0\0\
             __HEUR_COMMIT__\0b\0{}\0Ada\0ada@example.com\0fix older\n1\t0\tsrc/lib.rs\0\0\
             __HEUR_COMMIT__\0c\0{}\0Ada\0ada@example.com\0fix oldest\n1\t0\tsrc/lib.rs\0",
            head - 60 * SECONDS_PER_DAY,
            head - 120 * SECONDS_PER_DAY,
        );
        let mut index = ChurnIndex::new();
        merge_log(&mut index, &log, ChurnWindow::D180, head);
        let expected = 1.0 + (-1.0_f64).exp() + (-2.0_f64).exp();
        assert!((index["src/lib.rs"].bug_cache_score - expected).abs() < 1e-12);

        // Advancing the reference HEAD by 60 days decays every term by e^-1.
        let mut later = ChurnIndex::new();
        merge_log(
            &mut later,
            &log,
            ChurnWindow::D180,
            head + 60 * SECONDS_PER_DAY,
        );
        assert!((later["src/lib.rs"].bug_cache_score - expected * (-1.0_f64).exp()).abs() < 1e-12);
        assert_eq!(bug_cache_contribution(head, head + 1), 1.0);
        assert!(
            (bug_cache_contribution(head, head - SECONDS_PER_DAY / 2)
                - (-0.5 / BUG_CACHE_TAU_DAYS).exp())
            .abs()
                < 1e-12
        );
    }

    #[test]
    fn bug_cache_counts_distinct_commits_once_per_file() {
        let log = "__HEUR_COMMIT__\0a\x000\0Ada\0ada@example.com\0fix parser\n\
                   1\t0\tsrc/a.rs\0\
                   1\t0\tsrc/./a.rs\0\
                   1\t0\tsrc/b.rs\0\0\
                   __HEUR_COMMIT__\0a\x000\0Ada\0ada@example.com\0fix parser\n1\t0\tsrc/a.rs\0\0\
                   __HEUR_COMMIT__\0b\x000\0Ada\0ada@example.com\0fix again\n1\t0\tsrc/a.rs\0\0\
                   __HEUR_COMMIT__\0c\x000\0Ada\0ada@example.com\0refactor\n1\t0\tsrc/a.rs\0";
        let mut index = ChurnIndex::new();
        for window in [ChurnWindow::D30, ChurnWindow::D90, ChurnWindow::D180] {
            merge_log(&mut index, log, window, 0);
        }
        assert_eq!(index["src/a.rs"].bug_cache_score, 2.0);
        assert_eq!(index["src/b.rs"].bug_cache_score, 1.0);
        assert_eq!(index["src/a.rs"].commits_90d, 3);
        assert_eq!(index["src/a.rs"].bugfix_commits_90d, 2);
    }

    #[test]
    fn structural_score_uses_commits_size_and_bug_cache() {
        assert_eq!(structural_hotspot(5, 99, 0.5), 15.0);
        assert_eq!(structural_hotspot(0, 99, 2.0), 0.0);
        assert_eq!(structural_hotspot(5, 0, 2.0), 0.0);
    }

    #[test]
    fn ranking_includes_clean_scanned_files_and_breaks_ties_by_path() {
        use crate::metrics::rollup::{rollup_by_file, SlocIndex};
        let mut sloc = SlocIndex::new();
        for path in ["src/b.rs", "src/a.rs", "src/dirty.rs", "src/no_churn.rs"] {
            sloc.insert(path, 99);
        }
        let mut per_file = rollup_by_file(&[], &sloc);
        let dirty = per_file
            .iter_mut()
            .find(|f| f.path == "src/dirty.rs")
            .unwrap();
        dirty.count = 1;
        dirty.weighted = 10.0;
        dirty.weighted_per_ksloc = 10.0 / 0.099;
        let churn = [
            (
                "src/b.rs".into(),
                FileChurn {
                    commits_90d: 10,
                    ..Default::default()
                },
            ),
            (
                "src/a.rs".into(),
                FileChurn {
                    commits_90d: 10,
                    ..Default::default()
                },
            ),
            (
                "src/dirty.rs".into(),
                FileChurn {
                    commits_180d: 1,
                    ..Default::default()
                },
            ),
            // Churn alone must not introduce an unscanned source file.
            (
                "src/unscanned.rs".into(),
                FileChurn {
                    commits_90d: 100,
                    ..Default::default()
                },
            ),
        ]
        .into_iter()
        .collect();
        let ranked = rank_hotspots(&per_file, &churn, 10);
        assert_eq!(
            ranked.iter().map(|h| h.path.as_str()).collect::<Vec<_>>(),
            ["src/a.rs", "src/b.rs", "src/dirty.rs"]
        );
        assert_eq!(ranked[0].weighted, 0.0);
        assert_eq!(ranked[0].churn_adjusted_hotspot, 0.0);
        assert_eq!(ranked[0].structural_hotspot, 20.0);
        assert_eq!(rank_hotspots(&per_file, &churn, 1).len(), 1);
        assert!(rank_hotspots(&per_file, &churn, 0).is_empty());
    }

    #[test]
    fn ranking_excludes_nonproduction_and_zero_sloc_files() {
        use crate::metrics::rollup::{rollup_by_file, SlocIndex};
        let mut sloc = SlocIndex::new();
        let mut churn = ChurnIndex::new();
        for path in [
            "src/lib.rs",
            "src/empty.rs",
            "tests/api.rs",
            "src/tests/unit.rs",
            "src/parser_tests.rs",
            "src/test_parser.rs",
            "crate/benches/speed.rs",
            "crate/examples/demo.rs",
            "bench.rs",
            "fixtures/demo/src/lib.rs",
        ] {
            sloc.insert(path, if path == "src/empty.rs" { 0 } else { 99 });
            churn.insert(
                path.into(),
                FileChurn {
                    commits_90d: 10,
                    ..Default::default()
                },
            );
        }
        let ranked = rank_hotspots(&rollup_by_file(&[], &sloc), &churn, 10);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].path, "src/lib.rs");
    }

    #[test]
    fn ranking_uses_bug_cache_instead_of_legacy_risk_score() {
        use crate::metrics::rollup::FileMetrics;
        let files = [
            FileMetrics {
                path: "a.rs".into(),
                sloc: 99,
                weighted_per_ksloc: 1000.0,
                ..Default::default()
            },
            FileMetrics {
                path: "b.rs".into(),
                sloc: 99,
                ..Default::default()
            },
        ];
        let churn = [
            (
                "a.rs".into(),
                FileChurn {
                    commits_90d: 10,
                    lines_changed_90d: 100,
                    unique_authors: 2,
                    ..Default::default()
                },
            ),
            (
                "b.rs".into(),
                FileChurn {
                    commits_90d: 5,
                    bug_cache_score: 2.0,
                    ..Default::default()
                },
            ),
        ]
        .into_iter()
        .collect();
        let ranked = rank_hotspots(&files, &churn, 10);
        assert_eq!(ranked[0].path, "b.rs");
        assert_eq!(ranked[0].structural_hotspot, 30.0);
        assert_eq!(ranked[0].bug_cache_score, 2.0);
        assert!(ranked[1].churn_adjusted_hotspot > ranked[0].churn_adjusted_hotspot);
    }

    #[test]
    fn new_scores_default_when_reading_older_artifacts() {
        let old = ChurnHotspot::default();
        let json = serde_json::to_string(&old).unwrap();
        assert!(!json.contains("structural_hotspot"));
        assert!(!json.contains("bug_cache_score"));
        let parsed: ChurnHotspot = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, old);
        let mut value = serde_json::to_value(FileChurn::default()).unwrap();
        assert!(value.get("bug_cache_score").is_none());
        assert_eq!(
            serde_json::from_value::<FileChurn>(value.clone())
                .unwrap()
                .bug_cache_score,
            0.0
        );
        value["bug_cache_score"] = 0.5.into();
        assert_eq!(
            serde_json::from_value::<FileChurn>(value)
                .unwrap()
                .bug_cache_score,
            0.5
        );
    }

    #[test]
    fn dated_git_history_ranks_clean_hotspots_relative_to_head() {
        use crate::metrics::rollup::{rollup_by_file, SlocIndex};

        const HEAD_TIME: i64 = 1_600_000_000; // Fixed historical time, independent of test day.
        fn git(root: &Path, age_days: i64, args: &[&str]) {
            let date = format!("@{} +0000", HEAD_TIME - age_days * SECONDS_PER_DAY);
            let out = Command::new("git")
                .current_dir(root)
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                // Deliberately different author time: only committer time defines age.
                .env("GIT_AUTHOR_DATE", "2000-01-01T00:00:00Z")
                .env("GIT_COMMITTER_DATE", date)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        fn commit(root: &Path, age: i64, subject: &str, paths: &[&str]) {
            for path in paths {
                std::fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
                let mut source = std::fs::read_to_string(root.join(path)).unwrap_or_default();
                let _ = std::fmt::Write::write_fmt(
                    &mut source,
                    format_args!("fn change_{age}() {{}}\n"),
                );
                std::fs::write(root.join(path), source).unwrap();
            }
            git(root, age, &["add", "."]);
            git(root, age, &["commit", "--allow-empty", "-qm", subject]);
        }

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        git(root, 200, &["init", "-q"]);
        git(root, 200, &["config", "user.name", "Churn Test"]);
        git(root, 200, &["config", "user.email", "churn@example.com"]);
        commit(root, 200, "fix ancient code", &["src/ancient.rs"]);
        commit(root, 120, "fix warm code", &["src/warm.rs"]);
        commit(root, 100, "add cold code", &["src/cold.rs"]);
        commit(root, 91, "fix warm code again", &["src/warm.rs"]);
        commit(
            root,
            60,
            "fix shared defect",
            &["src/hot.rs", "src/warm.rs"],
        );
        commit(root, 30, "extend hot code", &["src/hot.rs"]);
        commit(
            root,
            10,
            "fix hot code",
            &[
                "src/hot.rs",
                "tests/api.rs",
                "benches/speed.rs",
                "examples/demo.rs",
            ],
        );
        commit(root, 0, "empty HEAD anchors scan time", &[]);

        let churn = collect_churn(root).unwrap();
        let hot = &churn["src/hot.rs"];
        assert_eq!(hot.commits_30d, 2);
        assert_eq!(hot.commits_90d, 3);
        assert_eq!(hot.commits_180d, 3);
        assert_eq!(hot.bugfix_commits_90d, 2);
        let hot_cache = (-1.0_f64).exp() + (-10.0_f64 / 60.0).exp();
        assert!((hot.bug_cache_score - hot_cache).abs() < 1e-12);
        let warm = &churn["src/warm.rs"];
        assert_eq!(warm.commits_90d, 1);
        assert_eq!(warm.commits_180d, 3);
        assert!(
            (warm.bug_cache_score
                - ((-2.0_f64).exp() + (-91.0_f64 / 60.0).exp() + (-1.0_f64).exp()))
            .abs()
                < 1e-12
        );
        assert_eq!(churn["src/cold.rs"].commits_90d, 0);
        assert_eq!(churn["src/cold.rs"].bug_cache_score, 0.0);
        assert!(!churn.contains_key("src/ancient.rs"));

        let mut sloc = SlocIndex::new();
        for path in [
            "src/hot.rs",
            "src/warm.rs",
            "src/cold.rs",
            "src/ancient.rs",
            "tests/api.rs",
            "benches/speed.rs",
            "examples/demo.rs",
        ] {
            sloc.insert(
                path,
                crate::sloc::count_sloc(&std::fs::read_to_string(root.join(path)).unwrap()) as u64,
            );
        }
        let mut files = rollup_by_file(&[], &sloc);
        let cold = files.iter_mut().find(|f| f.path == "src/cold.rs").unwrap();
        cold.count = 1;
        cold.weighted = 100.0;
        cold.weighted_per_ksloc = 100_000.0;
        let ranked = rank_hotspots(&files, &churn, 10);
        assert_eq!(
            ranked.iter().map(|h| h.path.as_str()).collect::<Vec<_>>(),
            ["src/hot.rs", "src/warm.rs", "src/cold.rs"]
        );
        assert_eq!(ranked[0].weighted, 0.0);
        assert!(
            (ranked[0].structural_hotspot - 3.0 * 4.0_f64.log10() * (1.0 + hot_cache)).abs()
                < 1e-12
        );
        // Rescanning the same historical HEAD produces identical scores and order.
        assert_eq!(
            ranked,
            rank_hotspots(&files, &collect_churn(root).unwrap(), 10)
        );
    }

    #[test]
    fn bugfix_subject_tokens_match_word_boundaries() {
        assert!(is_bugfix_subject("fix: handle null"));
        assert!(is_bugfix_subject("Revert \"something\""));
        assert!(is_bugfix_subject("hotfix for oncall"));
        assert!(!is_bugfix_subject("refactoring")); // "fac" not a token
        assert!(!is_bugfix_subject("prefixes are cool")); // "prefix" contains "fix" mid-word
    }

    #[test]
    fn bugfix_subject_checks_later_occurrences() {
        for subject in [
            "prefix cleanup: fix panic",
            "Fix: thing",
            "hotfix the build",
            "revert x",
            "fixture update; bug in y",
        ] {
            assert!(is_bugfix_subject(subject), "{subject}");
        }
        for subject in [
            "fixture update",
            "prefix only",
            "debugging output",
            "suffix",
        ] {
            assert!(!is_bugfix_subject(subject), "{subject}");
        }
    }

    #[test]
    fn rename_paths_resolve_to_destination() {
        for (old, destination) in [
            ("src/old.rs", "src/new.rs"),
            ("prefix/old/suffix", "prefix/new/suffix"),
            ("a/x.rs", "b/x.rs"),
            ("src/a.rs", "src/sub/a.rs"),
            ("src/sub/a.rs", "src/a.rs"),
            ("old.rs", "new.rs"),
            ("src/{x}.rs", "src/{y}.rs"),
            ("d/{a}/f.rs", "d/{b}/f.rs"),
            ("a => b.rs", "c.rs"),
        ] {
            let log = format!(
                "__HEUR_COMMIT__\0commit1\x000\0Ada\0ada@example.com\0rename\n1\t2\t\0{old}\0{destination}\0"
            );
            let mut index = ChurnIndex::new();
            merge_log(&mut index, &log, ChurnWindow::D90, 0);
            assert_eq!(index.keys().collect::<Vec<_>>(), vec![destination], "{old}");
            assert_eq!(index[destination].lines_changed_90d, 3);
        }
    }

    #[test]
    fn merge_log_records_rename_under_destination_path() {
        let log = "__HEUR_COMMIT__\0commit2\x000\0Ada\0ada@example.com\0fix renamed parser\n3\t4\t\0src/old.rs\0src/new.rs\0\0\
                   __HEUR_COMMIT__\0commit3\x000\0Grace\0grace@example.com\0original parser\n8\t1\tsrc/old.rs\0";
        let mut index = ChurnIndex::new();
        for window in [ChurnWindow::D30, ChurnWindow::D90, ChurnWindow::D180] {
            merge_log(&mut index, log, window, 0);
        }
        let churn = &index["src/new.rs"];
        assert_eq!(churn.commits_30d, 1);
        assert_eq!(churn.commits_90d, 1);
        assert_eq!(churn.commits_180d, 1);
        assert_eq!(churn.lines_changed_30d, 7);
        assert_eq!(churn.lines_changed_90d, 7);
        assert_eq!(churn.lines_changed_180d, 7);
        assert_eq!(churn.bugfix_commits_90d, 1);
        assert_eq!(churn.unique_authors, 1);
        assert_eq!(index["src/old.rs"].lines_changed_90d, 9);
        assert_eq!(index.len(), 2);
    }

    #[test]
    fn merge_log_preserves_literal_paths_and_skips_binary_renames() {
        let log = "__HEUR_COMMIT__\0commit4\x000\0Ada\0ada@example.com\0empty commit\0\
                   __HEUR_COMMIT__\0commit5\x000\0Ada\0ada@example.com\0fix paths\n\
                   -\t-\t\0old.bin\0new.bin\0\
                   2\t3\ta => b.rs\0\
                   4\t1\tsrc/{literal}.rs\0\
                   1\t0\t odd\tname\n.rs \0";
        let mut index = ChurnIndex::new();
        merge_log(&mut index, log, ChurnWindow::D90, 0);
        assert_eq!(
            index.keys().map(String::as_str).collect::<Vec<_>>(),
            vec![" odd\tname\n.rs ", "a => b.rs", "src/{literal}.rs"]
        );
        assert_eq!(index["a => b.rs"].lines_changed_90d, 5);
        assert_eq!(index["src/{literal}.rs"].lines_changed_90d, 5);
        assert_eq!(index[" odd\tname\n.rs "].lines_changed_90d, 1);
        assert_eq!(index["a => b.rs"].bugfix_commits_90d, 1);
    }

    #[test]
    fn collect_churn_tracks_literal_paths_and_edited_rename() {
        fn git(dir: &Path, args: &[&str]) {
            let output = Command::new("git")
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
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

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        git(root, &["init", "-q"]);
        git(root, &["config", "user.name", "Churn Test"]);
        git(root, &["config", "user.email", "churn@example.com"]);
        git(root, &["config", "diff.renames", "true"]);
        std::fs::create_dir(root.join("src")).unwrap();
        let original: String = (0..10).map(|n| format!("line {n}\n")).collect();
        std::fs::write(root.join("src/{x}.rs"), &original).unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "plain commit"]);

        git(root, &["mv", "src/{x}.rs", "src/{y}.rs"]);
        std::fs::write(
            root.join("src/{y}.rs"),
            original.replace("line 9\n", "edited 9\n"),
        )
        .unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "fix renamed file"]);

        std::fs::write(root.join("a => b.rs"), "new\nfile\n").unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-qm", "arrow path"]);
        git(root, &["commit", "--allow-empty", "-qm", "empty commit"]);

        let index = collect_churn(root).unwrap();
        assert_eq!(
            index.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["a => b.rs", "src/{x}.rs", "src/{y}.rs"]
        );
        for (path, lines, bugfixes) in [
            ("a => b.rs", 2, 0),
            ("src/{x}.rs", 10, 0),
            ("src/{y}.rs", 2, 1),
        ] {
            let churn = &index[path];
            assert_eq!(churn.commits_30d, 1, "{path}");
            assert_eq!(churn.commits_90d, 1, "{path}");
            assert_eq!(churn.commits_180d, 1, "{path}");
            assert_eq!(churn.lines_changed_30d, lines, "{path}");
            assert_eq!(churn.lines_changed_90d, lines, "{path}");
            assert_eq!(churn.lines_changed_180d, lines, "{path}");
            assert_eq!(churn.bugfix_commits_90d, bugfixes, "{path}");
            assert_eq!(churn.unique_authors, 1, "{path}");
        }
    }

    #[test]
    fn commit_header_keeps_full_author_separate_from_subject() {
        let log =
            "__HEUR_COMMIT__\0commit6\x000\0Alex Smith\0alex@example.com\0refactor parser\n1\t2\tsrc/lib.rs\0\0\
                   __HEUR_COMMIT__\0commit7\x000\0Alex Jones\0jones@example.com\0fix parser\n3\t4\tsrc/lib.rs\0";
        let mut index = ChurnIndex::new();
        merge_log(&mut index, log, ChurnWindow::D90, 0);
        merge_log(&mut index, log, ChurnWindow::D180, 0);
        let churn = &index["src/lib.rs"];
        assert_eq!(churn.unique_authors, 2);
        assert_eq!(churn.bugfix_commits_90d, 1);
    }

    #[test]
    fn he1010_unique_authors_key_on_email_not_display_name() {
        let log = "__HEUR_COMMIT__\0commit8\x000\0Alice\0alice@example.com\0first\n1\t2\tsrc/lib.rs\0\0\
                   __HEUR_COMMIT__\0commit9\x000\0Alice Smith\0alice@example.com\0second\n3\t4\tsrc/lib.rs\0";
        let mut index = ChurnIndex::new();
        merge_log(&mut index, log, ChurnWindow::D180, 0);
        assert_eq!(index["src/lib.rs"].commits_180d, 2);
        assert_eq!(index["src/lib.rs"].unique_authors, 1);
    }

    #[test]
    fn empty_author_emails_fall_back_to_distinct_display_names() {
        use crate::metrics::rollup::FileMetrics;

        // Synthetic parser input: Git's author validation does not reliably
        // permit creating empty-email commits, but historical log text can omit
        // that field and merge_log explicitly accepts it.
        let log = "__HEUR_COMMIT__\0commit10\x000\0Ada\0\0change one\n1\t2\tsrc/lib.rs\0\0\
                   __HEUR_COMMIT__\0commit11\x000\0Grace\0\0change two\n3\t4\tsrc/lib.rs\0";
        let mut index = ChurnIndex::new();
        merge_log(&mut index, log, ChurnWindow::D90, 0);
        merge_log(&mut index, log, ChurnWindow::D180, 0);
        assert_eq!(index["src/lib.rs"].unique_authors, 2);

        let ranked = rank_hotspots(
            &[FileMetrics {
                path: "src/lib.rs".into(),
                weighted: 10.0,
                weighted_per_ksloc: 5.0,
                sloc: 100,
                ..Default::default()
            }],
            &index,
            10,
        );
        assert_eq!(ranked.len(), 1);
        assert!(ranked[0].churn_adjusted_hotspot > 0.0);
    }

    #[test]
    fn collect_churn_applies_mailmap_identity() {
        use std::fs;
        use std::process::Command;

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

        let tmp = tempfile::tempdir().unwrap();
        git(tmp.path(), &["init", "-q"]);
        git(tmp.path(), &["config", "user.name", "Alias"]);
        git(tmp.path(), &["config", "user.email", "alias@example.com"]);
        fs::write(tmp.path().join("tracked.rs"), "one\n").unwrap();
        git(tmp.path(), &["add", "."]);
        git(tmp.path(), &["commit", "-qm", "fix parser"]);

        git(tmp.path(), &["config", "user.name", "Canonical"]);
        git(
            tmp.path(),
            &["config", "user.email", "canonical@example.com"],
        );
        fs::write(tmp.path().join("tracked.rs"), "one\ntwo\n").unwrap();
        fs::write(
            tmp.path().join(".mailmap"),
            "Canonical <canonical@example.com> Alias <alias@example.com>\n",
        )
        .unwrap();
        git(tmp.path(), &["add", "."]);
        git(tmp.path(), &["commit", "-qm", "second change"]);

        let index = collect_churn(tmp.path()).unwrap();
        let churn = &index["tracked.rs"];
        assert_eq!(churn.commits_180d, 2, "both commits must contribute churn");
        assert_eq!(churn.unique_authors, 1, ".mailmap must collapse aliases");
        assert_eq!(churn.bugfix_commits_90d, 1);
    }

    #[test]
    fn bug_word_in_author_name_does_not_mark_subject_as_bugfix() {
        let log = "__HEUR_COMMIT__\0commit12\x000\0Bob Bug\0bob@example.com\0refactor parser\n1\t2\tsrc/lib.rs\0";
        let mut index = ChurnIndex::new();
        merge_log(&mut index, log, ChurnWindow::D90, 0);
        assert_eq!(index["src/lib.rs"].bugfix_commits_90d, 0);
    }

    /// F699 — empty index → `NoRows` caveat regardless of repo
    /// state. Pure logic; doesn't shell out to git in this branch.
    #[test]
    fn detect_caveat_returns_no_rows_for_empty_index() {
        let idx = ChurnIndex::new();
        // Use a known-non-existent path so `is_shallow_repository`
        // also fails gracefully (returns false).
        let caveat = detect_caveat(Path::new("/tmp/heur-no-repo"), &idx);
        assert_eq!(caveat, Some(ChurnCaveat::NoRows));
    }

    /// F699 — non-empty index AND non-shallow repo → no caveat.
    /// The shallow-repo probe falls through to `false` when the
    /// directory isn't a git repo at all.
    #[test]
    fn detect_caveat_returns_none_when_index_populated_and_not_shallow() {
        let mut idx = ChurnIndex::new();
        idx.insert("foo.rs".into(), FileChurn::default());
        let dir = tempfile::tempdir().unwrap();
        // A missing child cannot inherit the checkout's git repository.
        let caveat = detect_caveat(&dir.path().join("not-a-repo"), &idx);
        assert_eq!(caveat, None);
    }

    /// F699 — `ChurnCaveat` round-trips through serde with the
    /// internally tagged shape (`{"kind": "no_rows"}` etc.).
    #[test]
    fn churn_caveat_round_trips_via_serde() {
        let cases = [
            ChurnCaveat::ShallowHistory,
            ChurnCaveat::NoRows,
            ChurnCaveat::GitUnavailable {
                reason: "git: command not found".into(),
            },
        ];
        for c in &cases {
            let json = serde_json::to_string(c).unwrap();
            assert!(json.contains("kind"), "missing tag: {json}");
            let back: ChurnCaveat = serde_json::from_str(&json).unwrap();
            assert_eq!(*c, back);
        }
    }

    #[test]
    fn rank_scales_with_churn_and_authors() {
        use crate::metrics::rollup::FileMetrics;
        let per_file = vec![
            FileMetrics {
                path: "hot.rs".into(),
                weighted: 100.0,
                weighted_per_ksloc: 10.0,
                sloc: 10_000,
                ..Default::default()
            },
            FileMetrics {
                path: "cold.rs".into(),
                weighted: 100.0,
                weighted_per_ksloc: 10.0,
                sloc: 10_000,
                ..Default::default()
            },
        ];
        let mut churn = ChurnIndex::new();
        churn.insert(
            "hot.rs".into(),
            FileChurn {
                commits_90d: 20,
                lines_changed_90d: 500,
                unique_authors: 5,
                ..Default::default()
            },
        );
        churn.insert(
            "cold.rs".into(),
            FileChurn {
                commits_90d: 1,
                lines_changed_90d: 3,
                unique_authors: 1,
                ..Default::default()
            },
        );
        let ranked = rank_hotspots(&per_file, &churn, 10);
        assert_eq!(ranked[0].path, "hot.rs");
        assert!(ranked[0].churn_adjusted_hotspot > ranked[1].churn_adjusted_hotspot);
    }
}
