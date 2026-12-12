//! Single-pass, bounded git-churn inquiry collector and stateless Layer B
//! scoring helpers.
//!
//! Opt-in via `heur scan --with-churn` (and `--with-churn` on `gate` /
//! `fix-plan`). Layer A persists strictly raw integer counts, bounded raw
//! per-file touch tuples (`[age_secs, commit_lag, files_touched]`), recent
//! commit pointers, and a typed [`ChurnReceipt`]. Layer B computes continuous
//! dual-clock recency mass ([`active_mass`]) and activity state
//! ([`classify_activity`]) statelessly in memory.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Current schema version of [`ChurnInquiry`].
pub const CHURN_INQUIRY_SCHEMA_VERSION: u32 = 1;

const COMMIT_MARKER: &[u8] = b"__HEUR_COMMIT__";
const LOG_FORMAT: &str = "--pretty=format:__HEUR_COMMIT__%x00%H%x00%ct%x00%s%x00";
const SECONDS_PER_DAY: i64 = 86_400;
const WINDOW_30D_SECS: u64 = 30 * 86_400;
const WINDOW_180D_SECS: u64 = 180 * 86_400;
const CLOCK_SKEW_BUFFER_DAYS: i64 = 14;
const MAX_COMMITS_SCANNED: usize = 5_000;
const MAX_TOUCHES_PER_FILE: usize = 64;
const MAX_RECENT_COMMITS: usize = 3;
const MAX_STDERR_BYTES: usize = 4_096;
const GIT_LOG_TIMEOUT: Duration = Duration::from_secs(5);
const LOW_CONFIDENCE_MIN_COMMITS: u32 = 50;
const LOW_CONFIDENCE_SMOOTHED_FLOOR: f64 = 0.04;
const ACTIVE_MASS_THRESHOLD: f64 = 0.15;
const FOCUSED_COMMIT_MAX_FILES: u32 = 50;
const DECAY_TAU_TIME_DAYS: f64 = 14.0;
const DECAY_TAU_COMMIT_LAG: f64 = 100.0;

/// Legacy 3-variant caveat surfaced on `Metrics.churn_caveat` and
/// `metrics_snapshot.churn_caveat` when `--with-churn` data is degraded or
/// unavailable. Retained unchanged for `LEDGER_SCHEMA_VERSION = 2` wire
/// compatibility.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ChurnCaveat {
    /// `git rev-parse --is-shallow-repository` returned `true`.
    ShallowHistory,
    /// Collection succeeded but no live workspace files matched.
    NoRows,
    /// `git` itself failed or the workspace is not a git work tree.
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

/// Canonical Layer A churn inquiry payload persisted under
/// `metrics_snapshot["churn_inquiry"]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChurnInquiry {
    pub schema_version: u32,
    pub receipt: ChurnReceipt,
    pub files: BTreeMap<String, FileChurnInquiry>,
}

/// Collection provenance, scan denominators, integrity counters, and factual
/// caveats for a `--with-churn` run. Never contains host-local absolute paths.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChurnReceipt {
    pub state: ChurnCollectionState,
    pub workspace_prefix: String,
    pub head_sha: Option<String>,
    pub head_committer_time: Option<i64>,
    pub oldest_commit_time: Option<i64>,
    pub history_span_days: Option<u32>,
    pub is_shallow: bool,
    pub commits_scanned: u32,
    pub invalid_timestamp_commits: u32,
    pub clock_skew_commits: u32,
    pub unmatched_churn_paths: u32,
    pub bugfix_matched_commits: u32,
    pub bugfix_rate: f64,
    pub caveats: Vec<ChurnInquiryCaveat>,
}

/// Collection outcome for [`ChurnReceipt`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ChurnCollectionState {
    Measured,
    Degraded,
    Failed {
        exit_code: Option<i32>,
        stderr_excerpt: String,
    },
}

/// Why a bounded `git log` walk was truncated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TruncationReason {
    Timeout,
    MaxCommits,
}

/// Typed factual caveats recorded on [`ChurnReceipt`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ChurnInquiryCaveat {
    ShallowHistory,
    NoRows,
    GitUnavailable {
        reason: String,
    },
    Truncated {
        reason: TruncationReason,
        limit_value: u64,
        unit: String,
    },
    LowClassificationConfidence {
        bugfix_matched: u32,
        commits_scanned: u32,
        bugfix_rate: f64,
    },
}

/// Strictly raw Layer A per-file churn observations (present iff
/// `commits_180d >= 1`). Zero floats, weights, or display thresholds live here.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FileChurnInquiry {
    pub commits_30d: u32,
    pub commits_180d: u32,
    pub bugfix_commits_30d: u32,
    pub bugfix_commits_180d: u32,
    /// Up to 64 most recent touches in the 180d window, newest-first:
    /// `[age_secs, commit_lag, files_touched]` (`age_secs` clamped `>= 0`).
    pub touches: Vec<[u32; 3]>,
    pub recent_commits: Vec<CommitPointer>,
}

/// Concise pointer to a recent commit touching a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitPointer {
    pub short_sha: String,
    pub age_days: u32,
    pub files_touched: u32,
}

/// Stateless Layer B activity classification (never persisted in Layer A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChurnActivityState {
    Active,
    Cooling,
}

impl ChurnInquiry {
    /// Project typed caveats onto the closed 3-variant legacy [`ChurnCaveat`]
    /// with precedence `GitUnavailable > ShallowHistory > NoRows`.
    /// `Truncated` and `LowClassificationConfidence` never project into the
    /// legacy enum.
    pub fn primary_legacy_caveat(&self) -> Option<ChurnCaveat> {
        for caveat in &self.receipt.caveats {
            if let ChurnInquiryCaveat::GitUnavailable { reason } = caveat {
                return Some(ChurnCaveat::GitUnavailable {
                    reason: reason.clone(),
                });
            }
        }
        if self
            .receipt
            .caveats
            .iter()
            .any(|c| matches!(c, ChurnInquiryCaveat::ShallowHistory))
        {
            return Some(ChurnCaveat::ShallowHistory);
        }
        if self
            .receipt
            .caveats
            .iter()
            .any(|c| matches!(c, ChurnInquiryCaveat::NoRows))
        {
            return Some(ChurnCaveat::NoRows);
        }
        None
    }
}

/// Stateless continuous dual-clock recency mass over raw Layer A touches.
pub fn active_mass(entry: &FileChurnInquiry) -> f64 {
    entry
        .touches
        .iter()
        .map(|&[age_secs, lag_k, n_files]| {
            let fanout = 1.0 / f64::from(n_files.max(1)).sqrt();
            let time_decay = (-(f64::from(age_secs) / 86_400.0) / DECAY_TAU_TIME_DAYS).exp();
            let lag_decay = (-(f64::from(lag_k)) / DECAY_TAU_COMMIT_LAG).exp();
            fanout * time_decay * lag_decay
        })
        .filter(|v| v.is_finite())
        .sum::<f64>()
        .max(0.0)
}

/// Stateless two-state activity classification for a live file with
/// `commits_180d >= 1`.
pub fn classify_activity(entry: &FileChurnInquiry) -> ChurnActivityState {
    let window_30d = WINDOW_30D_SECS as u32;
    if active_mass(entry) >= ACTIVE_MASS_THRESHOLD
        && entry.touches.iter().any(|&[age_secs, _, n_files]| {
            age_secs <= window_30d && n_files < FOCUSED_COMMIT_MAX_FILES
        })
    {
        ChurnActivityState::Active
    } else {
        ChurnActivityState::Cooling
    }
}

/// Collect single-pass bounded git-churn observations for live scanned Rust
/// files under `workspace_root`.
pub fn collect_churn_inquiry(
    workspace_root: &Path,
    scanned_paths: &BTreeSet<String>,
) -> ChurnInquiry {
    collect_churn_inquiry_with_limits(
        workspace_root,
        scanned_paths,
        MAX_COMMITS_SCANNED,
        GIT_LOG_TIMEOUT,
    )
}

fn collect_churn_inquiry_with_limits(
    workspace_root: &Path,
    scanned_paths: &BTreeSet<String>,
    max_commits: usize,
    timeout: Duration,
) -> ChurnInquiry {
    let probe = match probe_git_repo(workspace_root) {
        Ok(p) => p,
        Err(err) => {
            return failed_inquiry(
                String::new(),
                false,
                None,
                None,
                err.exit_code,
                err.stderr_excerpt,
                err.reason,
            );
        }
    };

    let head = match resolve_head(workspace_root) {
        HeadResolution::Resolved(head) => head,
        HeadResolution::Unborn => {
            let mut caveats = Vec::new();
            if probe.is_shallow {
                caveats.push(ChurnInquiryCaveat::ShallowHistory);
            }
            caveats.push(ChurnInquiryCaveat::NoRows);
            let state = if probe.is_shallow {
                ChurnCollectionState::Degraded
            } else {
                ChurnCollectionState::Measured
            };
            return ChurnInquiry {
                schema_version: CHURN_INQUIRY_SCHEMA_VERSION,
                receipt: ChurnReceipt {
                    state,
                    workspace_prefix: probe.workspace_prefix,
                    head_sha: None,
                    head_committer_time: None,
                    oldest_commit_time: None,
                    history_span_days: None,
                    is_shallow: probe.is_shallow,
                    commits_scanned: 0,
                    invalid_timestamp_commits: 0,
                    clock_skew_commits: 0,
                    unmatched_churn_paths: 0,
                    bugfix_matched_commits: 0,
                    bugfix_rate: 0.0,
                    caveats,
                },
                files: BTreeMap::new(),
            };
        }
        HeadResolution::Failed(err) => {
            return failed_inquiry(
                probe.workspace_prefix,
                probe.is_shallow,
                None,
                None,
                err.exit_code,
                err.stderr_excerpt,
                err.reason,
            );
        }
    };

    let normalized_scanned: BTreeSet<String> = scanned_paths
        .iter()
        .map(|p| crate::path_identity::normalize(p))
        .collect();

    let since_epoch = head.committer_time - (180 + CLOCK_SKEW_BUFFER_DAYS) * SECONDS_PER_DAY;
    let since_arg = format!("--since=@{since_epoch}");
    let max_count_arg = format!("--max-count={}", max_commits.saturating_add(1));

    let mut cmd = Command::new("git");
    cmd.current_dir(workspace_root)
        .args([
            "log",
            "--no-merges",
            "--no-renames",
            "--name-only",
            "-z",
            &since_arg,
            &max_count_arg,
            LOG_FORMAT,
            &head.sha,
            "--",
            ":(top)*.rs",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    run_bounded_git_log(
        cmd,
        &probe,
        &head,
        &normalized_scanned,
        max_commits,
        timeout,
    )
}

struct GitProbe {
    workspace_prefix: String,
    is_shallow: bool,
}

struct HeadInfo {
    sha: String,
    committer_time: i64,
}

struct GitError {
    exit_code: Option<i32>,
    stderr_excerpt: String,
    reason: String,
}

enum HeadResolution {
    Resolved(HeadInfo),
    Unborn,
    Failed(GitError),
}

fn probe_git_repo(workspace_root: &Path) -> Result<GitProbe, GitError> {
    let output = Command::new("git")
        .current_dir(workspace_root)
        .args([
            "rev-parse",
            "--is-inside-work-tree",
            "--show-toplevel",
            "--show-prefix",
            "--is-shallow-repository",
        ])
        .output()
        .map_err(|e| GitError {
            exit_code: None,
            stderr_excerpt: String::new(),
            reason: format!("git rev-parse spawn failed: {e}"),
        })?;

    let stderr_excerpt = truncate_stderr_bytes(&output.stderr);
    if !output.status.success() {
        let reason = if stderr_excerpt.is_empty() {
            format!("git rev-parse exited {}", output.status)
        } else {
            stderr_excerpt.clone()
        };
        return Err(GitError {
            exit_code: output.status.code(),
            stderr_excerpt,
            reason,
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines();
    let inside = lines.next().unwrap_or("").trim();
    let git_toplevel = lines.next().unwrap_or("").trim();
    let raw_prefix = lines.next().unwrap_or("");
    let shallow_raw = lines.next().unwrap_or("").trim();

    if !inside.eq_ignore_ascii_case("true") {
        return Err(GitError {
            exit_code: output.status.code(),
            stderr_excerpt,
            reason: "workspace is not inside a git work tree".to_owned(),
        });
    }

    let is_shallow = if shallow_raw.eq_ignore_ascii_case("true") {
        true
    } else if shallow_raw.eq_ignore_ascii_case("false") {
        false
    } else {
        return Err(GitError {
            exit_code: output.status.code(),
            stderr_excerpt,
            reason: format!("unexpected --is-shallow-repository output: {shallow_raw:?}"),
        });
    };

    let workspace_prefix = resolve_workspace_prefix(raw_prefix, git_toplevel, workspace_root);
    Ok(GitProbe {
        workspace_prefix,
        is_shallow,
    })
}

fn normalize_workspace_prefix(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let trimmed = replaced
        .trim_matches(['\r', '\n'])
        .trim_start_matches("./")
        .trim_start_matches('/');
    let trimmed = trimmed.trim_end_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

fn resolve_workspace_prefix(raw_prefix: &str, git_toplevel: &str, workspace_root: &Path) -> String {
    let normalized = normalize_workspace_prefix(raw_prefix);
    if !normalized.is_empty() {
        return normalized;
    }
    if git_toplevel.is_empty() {
        return String::new();
    }
    if let (Ok(canon_top), Ok(canon_ws)) = (
        std::fs::canonicalize(git_toplevel),
        std::fs::canonicalize(workspace_root),
    ) {
        if let Ok(rel) = canon_ws.strip_prefix(&canon_top) {
            return normalize_workspace_prefix(&rel.to_string_lossy());
        }
    }
    String::new()
}

fn resolve_head(workspace_root: &Path) -> HeadResolution {
    let output = match Command::new("git")
        .current_dir(workspace_root)
        .args(["show", "-s", "--format=%H%x00%ct", "HEAD"])
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            return HeadResolution::Failed(GitError {
                exit_code: None,
                stderr_excerpt: String::new(),
                reason: format!("git show HEAD spawn failed: {e}"),
            });
        }
    };

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let trimmed = stdout.trim_end_matches(['\r', '\n']);
        let Some((sha, ct_str)) = trimmed.split_once('\0') else {
            return HeadResolution::Failed(GitError {
                exit_code: output.status.code(),
                stderr_excerpt: truncate_stderr_bytes(&output.stderr),
                reason: "git show HEAD omitted commit sha or committer time".to_owned(),
            });
        };
        let Ok(committer_time) = ct_str.trim().parse::<i64>() else {
            return HeadResolution::Failed(GitError {
                exit_code: output.status.code(),
                stderr_excerpt: truncate_stderr_bytes(&output.stderr),
                reason: format!("invalid HEAD committer time: {ct_str:?}"),
            });
        };
        return HeadResolution::Resolved(HeadInfo {
            sha: sha.trim().to_owned(),
            committer_time,
        });
    }

    if is_unborn_head(workspace_root) {
        return HeadResolution::Unborn;
    }

    let stderr_excerpt = truncate_stderr_bytes(&output.stderr);
    let reason = if stderr_excerpt.is_empty() {
        format!("git show HEAD exited {}", output.status)
    } else {
        stderr_excerpt.clone()
    };
    HeadResolution::Failed(GitError {
        exit_code: output.status.code(),
        stderr_excerpt,
        reason,
    })
}

fn is_unborn_head(workspace_root: &Path) -> bool {
    let sym = Command::new("git")
        .current_dir(workspace_root)
        .args(["symbolic-ref", "-q", "HEAD"])
        .output();
    let Ok(sym) = sym else {
        return false;
    };
    if !sym.status.success() {
        return false;
    }
    let verify = Command::new("git")
        .current_dir(workspace_root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output();
    matches!(verify, Ok(out) if !out.status.success())
}

fn run_bounded_git_log(
    mut cmd: Command,
    probe: &GitProbe,
    head: &HeadInfo,
    scanned_paths: &BTreeSet<String>,
    max_commits: usize,
    timeout: Duration,
) -> ChurnInquiry {
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            return failed_inquiry(
                probe.workspace_prefix.clone(),
                probe.is_shallow,
                Some(head.sha.clone()),
                Some(head.committer_time),
                None,
                String::new(),
                format!("git log spawn failed: {e}"),
            );
        }
    };

    let Some(stdout) = child.stdout.take() else {
        let reason = match terminate_child(&mut child) {
            Some(note) => format!("git log stdout pipe unavailable ({note})"),
            None => "git log stdout pipe unavailable".to_owned(),
        };
        return failed_inquiry(
            probe.workspace_prefix.clone(),
            probe.is_shallow,
            Some(head.sha.clone()),
            Some(head.committer_time),
            None,
            String::new(),
            reason,
        );
    };
    let Some(stderr) = child.stderr.take() else {
        let reason = match terminate_child(&mut child) {
            Some(note) => format!("git log stderr pipe unavailable ({note})"),
            None => "git log stderr pipe unavailable".to_owned(),
        };
        return failed_inquiry(
            probe.workspace_prefix.clone(),
            probe.is_shallow,
            Some(head.sha.clone()),
            Some(head.committer_time),
            None,
            String::new(),
            reason,
        );
    };

    let workspace_prefix_owned = probe.workspace_prefix.clone();
    let scanned_owned = scanned_paths.clone();
    let head_time = head.committer_time;

    let stderr_handle = std::thread::spawn(move || drain_bounded_stderr(stderr));
    let stdout_handle = std::thread::spawn(move || {
        parse_log_stream(
            stdout,
            head_time,
            &workspace_prefix_owned,
            &scanned_owned,
            max_commits,
        )
    });

    let wait_outcome = wait_child_with_timeout(&mut child, timeout);
    let parsed_res = stdout_handle.join();
    let stderr_excerpt = stderr_handle.join().unwrap_or_default();

    match wait_outcome {
        WaitOutcome::TimedOut(cleanup_note) => timeout_inquiry(probe, head, timeout, cleanup_note),
        WaitOutcome::WaitError(err, cleanup_note) => {
            let reason = match cleanup_note {
                Some(note) => format!("git log wait failed: {err} ({note})"),
                None => format!("git log wait failed: {err}"),
            };
            failed_inquiry(
                probe.workspace_prefix.clone(),
                probe.is_shallow,
                Some(head.sha.clone()),
                Some(head.committer_time),
                None,
                stderr_excerpt,
                reason,
            )
        }
        WaitOutcome::Exited(status) => {
            if !status.success() {
                let reason = if stderr_excerpt.is_empty() {
                    format!("git log exited {status}")
                } else {
                    stderr_excerpt.clone()
                };
                return failed_inquiry(
                    probe.workspace_prefix.clone(),
                    probe.is_shallow,
                    Some(head.sha.clone()),
                    Some(head.committer_time),
                    status.code(),
                    stderr_excerpt,
                    reason,
                );
            }
            let parsed = match parsed_res {
                Ok(Ok(acc)) => acc,
                Ok(Err(io_err)) => {
                    return failed_inquiry(
                        probe.workspace_prefix.clone(),
                        probe.is_shallow,
                        Some(head.sha.clone()),
                        Some(head.committer_time),
                        status.code(),
                        stderr_excerpt,
                        format!("git log stdout read failed: {io_err}"),
                    );
                }
                Err(_) => {
                    return failed_inquiry(
                        probe.workspace_prefix.clone(),
                        probe.is_shallow,
                        Some(head.sha.clone()),
                        Some(head.committer_time),
                        status.code(),
                        stderr_excerpt,
                        "git log parser thread panicked".to_owned(),
                    );
                }
            };
            finalize_inquiry(probe, head, parsed, max_commits)
        }
    }
}

enum WaitOutcome {
    Exited(std::process::ExitStatus),
    TimedOut(Option<String>),
    WaitError(std::io::Error, Option<String>),
}

fn terminate_child(child: &mut Child) -> Option<String> {
    let mut notes = Vec::new();
    if let Err(err) = child.kill() {
        if err.kind() != std::io::ErrorKind::InvalidInput {
            notes.push(format!("kill failed: {err}"));
        }
    }
    if let Err(err) = child.wait() {
        notes.push(format!("reap failed: {err}"));
    }
    if notes.is_empty() {
        None
    } else {
        Some(notes.join("; "))
    }
}

fn wait_child_with_timeout(child: &mut Child, timeout: Duration) -> WaitOutcome {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return WaitOutcome::Exited(status),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let cleanup_note = terminate_child(child);
                    return WaitOutcome::TimedOut(cleanup_note);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                let cleanup_note = terminate_child(child);
                return WaitOutcome::WaitError(err, cleanup_note);
            }
        }
    }
}

fn drain_bounded_stderr<R: Read>(mut reader: R) -> String {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 1_024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if kept.len() < MAX_STDERR_BYTES {
                    let take = (MAX_STDERR_BYTES - kept.len()).min(n);
                    kept.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    String::from_utf8_lossy(&kept).trim().to_owned()
}

fn truncate_stderr_bytes(bytes: &[u8]) -> String {
    let take = bytes.len().min(MAX_STDERR_BYTES);
    String::from_utf8_lossy(&bytes[..take]).trim().to_owned()
}

#[derive(Default)]
struct StreamAccumulator {
    files: BTreeMap<String, FileChurnInquiry>,
    commits_scanned: u32,
    oldest_commit_time: Option<i64>,
    invalid_timestamp_commits: u32,
    clock_skew_commits: u32,
    unmatched_churn_paths: u32,
    bugfix_matched_commits: u32,
    truncated_max_commits: bool,
}

#[derive(Default)]
struct PendingCommit {
    active: bool,
    sha: String,
    ct_raw: String,
    subject: String,
    files: BTreeSet<String>,
}

#[derive(Clone, Copy)]
enum ParseState {
    Paths { first: bool },
    ExpectSha,
    ExpectTime,
    ExpectSubject,
}

fn parse_log_stream<R: Read>(
    reader: R,
    head_time: i64,
    workspace_prefix: &str,
    scanned_paths: &BTreeSet<String>,
    max_commits: usize,
) -> std::io::Result<StreamAccumulator> {
    let mut buf_reader = BufReader::new(reader);
    let mut token_buf: Vec<u8> = Vec::with_capacity(256);
    let mut acc = StreamAccumulator::default();
    let mut pending = PendingCommit::default();
    let mut state = ParseState::Paths { first: false };
    let mut raw_commits_seen: usize = 0;

    loop {
        token_buf.clear();
        let bytes_read = buf_reader.read_until(0, &mut token_buf)?;
        if bytes_read == 0 {
            break;
        }
        if token_buf.last() == Some(&0) {
            token_buf.pop();
        }
        let token = token_buf.as_slice();

        match state {
            ParseState::ExpectSha => {
                pending.sha = String::from_utf8_lossy(token).into_owned();
                state = ParseState::ExpectTime;
            }
            ParseState::ExpectTime => {
                pending.ct_raw = String::from_utf8_lossy(token).into_owned();
                state = ParseState::ExpectSubject;
            }
            ParseState::ExpectSubject => {
                pending.subject = String::from_utf8_lossy(token).into_owned();
                state = ParseState::Paths { first: true };
            }
            ParseState::Paths { first } => {
                if token.is_empty() {
                    continue;
                }
                if token == COMMIT_MARKER {
                    flush_pending_commit(
                        &mut acc,
                        &mut pending,
                        head_time,
                        workspace_prefix,
                        scanned_paths,
                    );
                    raw_commits_seen += 1;
                    if raw_commits_seen > max_commits {
                        acc.truncated_max_commits = true;
                        // Drain remaining stdout to EOF so git exits cleanly without SIGPIPE.
                        std::io::copy(&mut buf_reader, &mut std::io::sink())?;
                        return Ok(acc);
                    }
                    pending.active = true;
                    state = ParseState::ExpectSha;
                    continue;
                }
                if !pending.active {
                    continue;
                }
                let path_bytes = if first {
                    token.strip_prefix(b"\n").unwrap_or(token)
                } else {
                    token
                };
                state = ParseState::Paths { first: false };
                if !path_bytes.is_empty() {
                    let decoded = String::from_utf8_lossy(path_bytes);
                    pending.files.insert(decoded.replace('\\', "/"));
                }
            }
        }
    }

    flush_pending_commit(
        &mut acc,
        &mut pending,
        head_time,
        workspace_prefix,
        scanned_paths,
    );
    Ok(acc)
}

fn flush_pending_commit(
    acc: &mut StreamAccumulator,
    pending: &mut PendingCommit,
    head_time: i64,
    workspace_prefix: &str,
    scanned_paths: &BTreeSet<String>,
) {
    if !pending.active {
        return;
    }
    pending.active = false;
    let sha = std::mem::take(&mut pending.sha);
    let ct_raw = std::mem::take(&mut pending.ct_raw);
    let subject = std::mem::take(&mut pending.subject);
    let commit_files = std::mem::take(&mut pending.files);

    let Ok(commit_time) = ct_raw.trim().parse::<i64>() else {
        acc.invalid_timestamp_commits += 1;
        return;
    };

    let age_i128 = i128::from(head_time) - i128::from(commit_time);
    if age_i128 > i128::from(WINDOW_180D_SECS) {
        return;
    }

    if commit_files.is_empty() {
        return;
    }

    let (clamped_time, age_secs) = if commit_time > head_time {
        acc.clock_skew_commits += 1;
        (head_time, 0u64)
    } else {
        (commit_time, age_i128 as u64)
    };

    let k_c = acc.commits_scanned;
    acc.commits_scanned = acc.commits_scanned.saturating_add(1);
    acc.oldest_commit_time = Some(match acc.oldest_commit_time {
        Some(prev) => prev.min(clamped_time),
        None => clamped_time,
    });

    let is_bugfix = is_bugfix_subject(&subject);
    if is_bugfix {
        acc.bugfix_matched_commits = acc.bugfix_matched_commits.saturating_add(1);
    }

    let n_files = commit_files.len().min(u32::MAX as usize) as u32;
    let short_sha: String = sha.chars().take(12).collect();
    let age_secs_u32 = age_secs.min(u64::from(u32::MAX)) as u32;
    let age_days = (age_secs / 86_400).min(u64::from(u32::MAX)) as u32;
    let in_30d = age_secs <= WINDOW_30D_SECS;

    for repo_path in commit_files {
        let relative = if workspace_prefix.is_empty() {
            repo_path.as_str()
        } else {
            let Some(stripped) = repo_path.strip_prefix(workspace_prefix) else {
                acc.unmatched_churn_paths = acc.unmatched_churn_paths.saturating_add(1);
                continue;
            };
            stripped
        };
        let norm = crate::path_identity::normalize(relative);
        if !scanned_paths.contains(&norm) {
            acc.unmatched_churn_paths = acc.unmatched_churn_paths.saturating_add(1);
            continue;
        }
        let entry = acc.files.entry(norm).or_default();
        entry.commits_180d = entry.commits_180d.saturating_add(1);
        if in_30d {
            entry.commits_30d = entry.commits_30d.saturating_add(1);
        }
        if is_bugfix {
            entry.bugfix_commits_180d = entry.bugfix_commits_180d.saturating_add(1);
            if in_30d {
                entry.bugfix_commits_30d = entry.bugfix_commits_30d.saturating_add(1);
            }
        }
        if entry.touches.len() < MAX_TOUCHES_PER_FILE {
            entry.touches.push([age_secs_u32, k_c, n_files]);
        }
        if entry.recent_commits.len() < MAX_RECENT_COMMITS {
            entry.recent_commits.push(CommitPointer {
                short_sha: short_sha.clone(),
                age_days,
                files_touched: n_files,
            });
        }
    }
}

fn finalize_inquiry(
    probe: &GitProbe,
    head: &HeadInfo,
    acc: StreamAccumulator,
    max_commits: usize,
) -> ChurnInquiry {
    let history_span_days = acc
        .oldest_commit_time
        .map(|t| (head.committer_time.saturating_sub(t).max(0) / SECONDS_PER_DAY) as u32);
    let bugfix_rate = if acc.commits_scanned == 0 {
        0.0
    } else {
        f64::from(acc.bugfix_matched_commits) / f64::from(acc.commits_scanned)
    };

    let mut caveats = Vec::new();
    if probe.is_shallow {
        caveats.push(ChurnInquiryCaveat::ShallowHistory);
    }
    if acc.truncated_max_commits {
        caveats.push(ChurnInquiryCaveat::Truncated {
            reason: TruncationReason::MaxCommits,
            limit_value: max_commits as u64,
            unit: "commits".to_owned(),
        });
    }
    if acc.files.is_empty() {
        caveats.push(ChurnInquiryCaveat::NoRows);
    }
    let smoothed_rate =
        (f64::from(acc.bugfix_matched_commits) + 1.0) / (f64::from(acc.commits_scanned) + 2.0);
    if acc.commits_scanned >= LOW_CONFIDENCE_MIN_COMMITS
        && smoothed_rate < LOW_CONFIDENCE_SMOOTHED_FLOOR
    {
        caveats.push(ChurnInquiryCaveat::LowClassificationConfidence {
            bugfix_matched: acc.bugfix_matched_commits,
            commits_scanned: acc.commits_scanned,
            bugfix_rate,
        });
    }

    let state = if probe.is_shallow || acc.truncated_max_commits {
        ChurnCollectionState::Degraded
    } else {
        ChurnCollectionState::Measured
    };

    ChurnInquiry {
        schema_version: CHURN_INQUIRY_SCHEMA_VERSION,
        receipt: ChurnReceipt {
            state,
            workspace_prefix: probe.workspace_prefix.clone(),
            head_sha: Some(head.sha.clone()),
            head_committer_time: Some(head.committer_time),
            oldest_commit_time: acc.oldest_commit_time,
            history_span_days,
            is_shallow: probe.is_shallow,
            commits_scanned: acc.commits_scanned,
            invalid_timestamp_commits: acc.invalid_timestamp_commits,
            clock_skew_commits: acc.clock_skew_commits,
            unmatched_churn_paths: acc.unmatched_churn_paths,
            bugfix_matched_commits: acc.bugfix_matched_commits,
            bugfix_rate,
            caveats,
        },
        files: acc.files,
    }
}

fn timeout_inquiry(
    probe: &GitProbe,
    head: &HeadInfo,
    timeout: Duration,
    cleanup_note: Option<String>,
) -> ChurnInquiry {
    let mut caveats = Vec::new();
    if probe.is_shallow {
        caveats.push(ChurnInquiryCaveat::ShallowHistory);
    }
    caveats.push(ChurnInquiryCaveat::Truncated {
        reason: TruncationReason::Timeout,
        limit_value: timeout.as_millis() as u64,
        unit: "ms".to_owned(),
    });
    if let Some(note) = cleanup_note {
        caveats.push(ChurnInquiryCaveat::GitUnavailable {
            reason: format!("git log timeout cleanup failed: {note}"),
        });
    }
    caveats.push(ChurnInquiryCaveat::NoRows);

    ChurnInquiry {
        schema_version: CHURN_INQUIRY_SCHEMA_VERSION,
        receipt: ChurnReceipt {
            state: ChurnCollectionState::Degraded,
            workspace_prefix: probe.workspace_prefix.clone(),
            head_sha: Some(head.sha.clone()),
            head_committer_time: Some(head.committer_time),
            oldest_commit_time: None,
            history_span_days: None,
            is_shallow: probe.is_shallow,
            commits_scanned: 0,
            invalid_timestamp_commits: 0,
            clock_skew_commits: 0,
            unmatched_churn_paths: 0,
            bugfix_matched_commits: 0,
            bugfix_rate: 0.0,
            caveats,
        },
        files: BTreeMap::new(),
    }
}

fn failed_inquiry(
    workspace_prefix: String,
    is_shallow: bool,
    head_sha: Option<String>,
    head_committer_time: Option<i64>,
    exit_code: Option<i32>,
    stderr_excerpt: String,
    reason: String,
) -> ChurnInquiry {
    ChurnInquiry {
        schema_version: CHURN_INQUIRY_SCHEMA_VERSION,
        receipt: ChurnReceipt {
            state: ChurnCollectionState::Failed {
                exit_code,
                stderr_excerpt,
            },
            workspace_prefix,
            head_sha,
            head_committer_time,
            oldest_commit_time: None,
            history_span_days: None,
            is_shallow,
            commits_scanned: 0,
            invalid_timestamp_commits: 0,
            clock_skew_commits: 0,
            unmatched_churn_paths: 0,
            bugfix_matched_commits: 0,
            bugfix_rate: 0.0,
            caveats: vec![ChurnInquiryCaveat::GitUnavailable { reason }],
        },
        files: BTreeMap::new(),
    }
}

fn is_bugfix_subject(subject: &str) -> bool {
    // Word-boundary ASCII token match (case-insensitive). Common noise words
    // ("prefix", "suffix") are excluded, and `"fixup!"` does NOT match as a
    // bugfix because `"u"` is ASCII alphabetic (whereas `"fix:"` and
    // `"fix(foo):"` match because `:` and `(` are non-alphabetic).
    let lc = subject.to_ascii_lowercase();
    let tokens = ["fix", "bug", "revert", "regression", "hotfix"];
    tokens.iter().any(|t| {
        lc.match_indices(t).any(|(idx, _)| {
            let before_ok = idx == 0 || !lc.as_bytes()[idx - 1].is_ascii_alphabetic();
            let after = idx + t.len();
            let after_ok = after >= lc.len() || !lc.as_bytes()[after].is_ascii_alphabetic();
            before_ok && after_ok
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;

    fn git(dir: &Path, args: &[&str], env: &[(&str, &str)]) {
        let mut cmd = Command::new("git");
        cmd.current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com");
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn init_repo(dir: &Path) {
        git(dir, &["init", "-b", "main"], &[]);
        git(dir, &["config", "commit.gpgsign", "false"], &[]);
    }

    fn commit_files(dir: &Path, files: &[(&str, &str)], message: &str, epoch: i64) {
        for (rel, body) in files {
            let path = dir.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, body).unwrap();
            git(dir, &["add", rel], &[]);
        }
        let date = format!("{epoch} +0000");
        git(
            dir,
            &["commit", "-m", message],
            &[("GIT_AUTHOR_DATE", &date), ("GIT_COMMITTER_DATE", &date)],
        );
    }

    #[test]
    fn historically_hot_file_with_two_today_commits_classifies_active() {
        let mut historical_only = FileChurnInquiry {
            commits_30d: 0,
            commits_180d: 20,
            ..Default::default()
        };
        for lag in 200u32..220 {
            historical_only.touches.push([45 * 86_400, lag, 1]);
        }
        let cooled_mass = active_mass(&historical_only);
        assert!(
            cooled_mass > 0.08 && cooled_mass < 0.12,
            "expected ~0.099 residual mass, got {cooled_mass}"
        );
        assert_eq!(
            classify_activity(&historical_only),
            ChurnActivityState::Cooling
        );

        let mut revived = historical_only;
        revived.commits_30d = 2;
        revived.commits_180d = 22;
        revived.touches.insert(0, [0, 1, 1]);
        revived.touches.insert(0, [0, 0, 1]);
        let revived_mass = active_mass(&revived);
        assert!(
            (revived_mass - 2.089).abs() < 0.02,
            "expected ~2.089 active mass, got {revived_mass}"
        );
        assert_eq!(classify_activity(&revived), ChurnActivityState::Active);
    }

    #[test]
    fn five_file_commit_today_active_while_bulk_sweeps_cool() {
        let five_file = FileChurnInquiry {
            commits_30d: 1,
            commits_180d: 1,
            touches: vec![[0, 0, 5]],
            ..Default::default()
        };
        assert!((active_mass(&five_file) - 1.0 / 5.0_f64.sqrt()).abs() < 1e-9);
        assert_eq!(classify_activity(&five_file), ChurnActivityState::Active);

        let sweep_50 = FileChurnInquiry {
            commits_30d: 1,
            commits_180d: 1,
            touches: vec![[0, 0, 50]],
            ..Default::default()
        };
        assert!((active_mass(&sweep_50) - 1.0 / 50.0_f64.sqrt()).abs() < 1e-9);
        assert_eq!(classify_activity(&sweep_50), ChurnActivityState::Cooling);

        let sweep_500 = FileChurnInquiry {
            commits_30d: 1,
            commits_180d: 1,
            touches: vec![[0, 0, 500]],
            ..Default::default()
        };
        assert!((active_mass(&sweep_500) - 1.0 / 500.0_f64.sqrt()).abs() < 1e-9);
        assert_eq!(classify_activity(&sweep_500), ChurnActivityState::Cooling);
    }

    #[test]
    fn cooldown_after_30d_and_high_commit_lag() {
        let older_than_30d = FileChurnInquiry {
            commits_30d: 0,
            commits_180d: 3,
            touches: vec![
                [31 * 86_400, 0, 1],
                [32 * 86_400, 1, 1],
                [33 * 86_400, 2, 1],
            ],
            ..Default::default()
        };
        assert!(active_mass(&older_than_30d) > 0.15);
        assert_eq!(
            classify_activity(&older_than_30d),
            ChurnActivityState::Cooling
        );

        let low_cadence_20d = FileChurnInquiry {
            commits_30d: 1,
            commits_180d: 1,
            touches: vec![[20 * 86_400, 10, 1]],
            ..Default::default()
        };
        let high_tempo_20d = FileChurnInquiry {
            commits_30d: 1,
            commits_180d: 1,
            touches: vec![[20 * 86_400, 500, 1]],
            ..Default::default()
        };
        assert!(active_mass(&low_cadence_20d) > 0.20);
        assert_eq!(
            classify_activity(&low_cadence_20d),
            ChurnActivityState::Active
        );
        assert!(active_mass(&high_tempo_20d) < 0.005);
        assert_eq!(
            classify_activity(&high_tempo_20d),
            ChurnActivityState::Cooling
        );
    }

    #[test]
    fn subdirectory_sibling_sweep_and_symlink_prefix_normalization() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        init_repo(&repo);

        let base = 1_700_000_000i64;
        // Commit 1: focused edit inside crates/pkg/src/lib.rs.
        commit_files(
            &repo,
            &[
                ("crates/pkg/src/lib.rs", "pub fn a() {}\n"),
                ("crates/pkg-extra/src/lib.rs", "pub fn e() {}\n"),
            ],
            "feat: initial",
            base,
        );

        // Commit 2: repo-wide sweep touching crates/pkg/src/lib.rs + 55 sibling .rs files.
        let mut sweep_files: Vec<(String, String)> = vec![(
            "crates/pkg/src/lib.rs".into(),
            "pub fn a() { /* fmt */ }\n".into(),
        )];
        for i in 0..55 {
            sweep_files.push((
                format!("crates/pkg-extra/src/f{i}.rs"),
                format!("pub fn f{i}() {{}}\n"),
            ));
        }
        let sweep_refs: Vec<(&str, &str)> = sweep_files
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_str()))
            .collect();
        commit_files(&repo, &sweep_refs, "style: cargo fmt", base + 86_400);

        let scanned: BTreeSet<String> = ["src/lib.rs".to_owned()].into_iter().collect();
        let pkg_dir = repo.join("crates/pkg");

        // Also test through a symlinked path to ensure prefix & root stay accurate.
        #[cfg(unix)]
        let query_dir = {
            let link = tmp.path().join("pkg-link");
            std::os::unix::fs::symlink(&pkg_dir, &link).unwrap();
            link
        };
        #[cfg(not(unix))]
        let query_dir = pkg_dir.clone();

        let inq = collect_churn_inquiry(&query_dir, &scanned);
        assert_eq!(inq.receipt.state, ChurnCollectionState::Measured);
        assert_eq!(inq.receipt.workspace_prefix, "crates/pkg/");
        assert_eq!(inq.files.len(), 1);
        let entry = &inq.files["src/lib.rs"];
        assert_eq!(entry.commits_180d, 2);
        // Newest touch is the 56-file repo-wide sweep, attenuated by sibling crate files.
        assert_eq!(entry.touches[0], [0, 0, 56]);
        // Older touch is the 2-file commit (pkg + pkg-extra); pkg-extra never leaked into files.
        assert_eq!(entry.touches[1], [86_400, 1, 2]);
        assert!(inq.receipt.unmatched_churn_paths >= 56);
        assert!(!inq.files.contains_key("extra/src/lib.rs"));

        // Zero host-local absolute paths in serialized ChurnReceipt.
        let json = serde_json::to_string(&inq.receipt).unwrap();
        let tmp_str = tmp.path().to_string_lossy();
        assert!(!json.contains(tmp_str.as_ref()), "leaked host path: {json}");
    }

    #[test]
    fn nul_framing_handles_newlines_empty_tokens_empty_subject_and_non_utf8() {
        let head = 1_700_000_000i64;
        let mut stream = Vec::new();
        // Commit 1: empty subject, filename containing an embedded newline, trailing empty NUL.
        stream.extend_from_slice(b"__HEUR_COMMIT__\0");
        stream.extend_from_slice(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\0");
        stream.extend_from_slice(format!("{head}\0").as_bytes());
        stream.extend_from_slice(b"\0"); // empty subject
        stream.extend_from_slice(b"\nsrc/line\nbreak.rs\0");
        stream.extend_from_slice(b"src/bad_\xff_name.rs\0");
        stream.extend_from_slice(b"\0");
        // Commit 2: normal path after empty inter-commit token.
        stream.extend_from_slice(b"__HEUR_COMMIT__\0");
        stream.extend_from_slice(b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\0");
        stream.extend_from_slice(format!("{}\0", head - 86_400).as_bytes());
        stream.extend_from_slice(b"fix: bug\0");
        stream.extend_from_slice(b"\nsrc/clean.rs\0");
        stream.extend_from_slice(b"\0");

        let bad_lossy = String::from_utf8_lossy(b"src/bad_\xff_name.rs").into_owned();
        let scanned: BTreeSet<String> = [
            "src/line\nbreak.rs".to_owned(),
            bad_lossy.clone(),
            "src/clean.rs".to_owned(),
        ]
        .into_iter()
        .collect();

        let acc = parse_log_stream(Cursor::new(stream), head, "", &scanned, 5_000).unwrap();
        assert_eq!(acc.commits_scanned, 2);
        assert_eq!(acc.files["src/line\nbreak.rs"].commits_30d, 1);
        assert_eq!(acc.files["src/line\nbreak.rs"].touches[0], [0, 0, 2]);
        assert_eq!(acc.files[&bad_lossy].commits_30d, 1);
        assert_eq!(acc.files["src/clean.rs"].bugfix_commits_30d, 1);
        assert_eq!(acc.files["src/clean.rs"].touches[0], [86_400, 1, 1]);
    }

    #[test]
    fn unborn_head_returns_measured_no_rows() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let scanned: BTreeSet<String> = ["src/lib.rs".to_owned()].into_iter().collect();
        let inq = collect_churn_inquiry(tmp.path(), &scanned);
        assert_eq!(inq.receipt.state, ChurnCollectionState::Measured);
        assert_eq!(inq.receipt.head_sha, None);
        assert_eq!(inq.receipt.head_committer_time, None);
        assert!(inq.files.is_empty());
        assert_eq!(inq.receipt.caveats, vec![ChurnInquiryCaveat::NoRows]);
        assert_eq!(inq.primary_legacy_caveat(), Some(ChurnCaveat::NoRows));
    }

    #[test]
    fn non_git_directory_persists_failed_git_unavailable_receipt() {
        let tmp = tempfile::tempdir().unwrap();
        let scanned: BTreeSet<String> = ["src/lib.rs".to_owned()].into_iter().collect();
        let inq = collect_churn_inquiry(tmp.path(), &scanned);
        assert!(matches!(
            inq.receipt.state,
            ChurnCollectionState::Failed { .. }
        ));
        assert!(inq.files.is_empty());
        assert!(matches!(
            inq.receipt.caveats.as_slice(),
            [ChurnInquiryCaveat::GitUnavailable { .. }]
        ));
        assert!(matches!(
            inq.primary_legacy_caveat(),
            Some(ChurnCaveat::GitUnavailable { .. })
        ));
    }

    #[test]
    fn max_commits_truncation_drains_stdout_without_sigpipe() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let base = 1_700_000_000i64;
        for i in 0..4 {
            commit_files(
                tmp.path(),
                &[("src/lib.rs", &format!("pub const N: usize = {i};\n"))],
                &format!("feat: commit {i}"),
                base + i * 3_600,
            );
        }
        let scanned: BTreeSet<String> = ["src/lib.rs".to_owned()].into_iter().collect();
        let inq =
            collect_churn_inquiry_with_limits(tmp.path(), &scanned, 2, Duration::from_secs(5));
        assert_eq!(inq.receipt.state, ChurnCollectionState::Degraded);
        assert_eq!(inq.receipt.commits_scanned, 2);
        assert_eq!(inq.files["src/lib.rs"].commits_180d, 2);
        assert!(inq.receipt.caveats.iter().any(|c| matches!(
            c,
            ChurnInquiryCaveat::Truncated {
                reason: TruncationReason::MaxCommits,
                limit_value: 2,
                unit,
            } if unit == "commits"
        )));
        assert_eq!(inq.primary_legacy_caveat(), None);
    }

    #[test]
    fn timeout_truncation_discards_partial_files_deterministically() {
        let probe = GitProbe {
            workspace_prefix: String::new(),
            is_shallow: false,
        };
        let head = HeadInfo {
            sha: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            committer_time: 1_700_000_000,
        };
        let scanned: BTreeSet<String> = ["src/lib.rs".to_owned()].into_iter().collect();
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            "printf '__HEUR_COMMIT__\\00123456789abcdef\\01700000000\\0feat\\0\\nsrc/lib.rs\\0'; sleep 5",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

        let inq = run_bounded_git_log(
            cmd,
            &probe,
            &head,
            &scanned,
            5_000,
            Duration::from_millis(80),
        );
        assert_eq!(inq.receipt.state, ChurnCollectionState::Degraded);
        assert!(inq.files.is_empty(), "partial files must be discarded");
        assert_eq!(inq.receipt.commits_scanned, 0);
        assert!(inq.receipt.caveats.iter().any(|c| matches!(
            c,
            ChurnInquiryCaveat::Truncated {
                reason: TruncationReason::Timeout,
                unit,
                ..
            } if unit == "ms"
        )));
        assert!(inq
            .receipt
            .caveats
            .iter()
            .any(|c| matches!(c, ChurnInquiryCaveat::NoRows)));
    }

    #[test]
    fn oldest_commit_history_span_invalid_timestamps_and_clock_skew() {
        let head = 1_700_000_000i64;
        let mut stream = Vec::new();
        // Commit 1: invalid timestamp -> skipped, increments invalid_timestamp_commits.
        stream.extend_from_slice(
            b"__HEUR_COMMIT__\x00111111111111111111111111\x00not-a-num\x00fix: bad\x00\nsrc/lib.rs\x00\x00",
        );
        // Commit 2: future clock skew (+1000s) -> clamped to head, age_secs = 0.
        stream.extend_from_slice(
            format!(
                "__HEUR_COMMIT__\x00222222222222222222222222\x00{}\x00feat: future\x00\nsrc/lib.rs\x00\x00",
                head + 1_000
            )
            .as_bytes(),
        );
        // Commit 3: 10 days ago.
        stream.extend_from_slice(
            format!(
                "__HEUR_COMMIT__\x00333333333333333333333333\x00{}\x00feat: old\x00\nsrc/lib.rs\x00\x00",
                head - 10 * SECONDS_PER_DAY
            )
            .as_bytes(),
        );
        // Commit 4: 185 days ago (within 14d --since buffer, outside 180d cutoff) -> skipped.
        stream.extend_from_slice(
            format!(
                "__HEUR_COMMIT__\x00444444444444444444444444\x00{}\x00feat: ancient\x00\nsrc/lib.rs\x00\x00",
                head - 185 * SECONDS_PER_DAY
            )
            .as_bytes(),
        );

        let scanned: BTreeSet<String> = ["src/lib.rs".to_owned()].into_iter().collect();
        let acc = parse_log_stream(Cursor::new(stream), head, "", &scanned, 5_000).unwrap();
        let probe = GitProbe {
            workspace_prefix: String::new(),
            is_shallow: false,
        };
        let head_info = HeadInfo {
            sha: "222222222222222222222222".to_owned(),
            committer_time: head,
        };
        let inq = finalize_inquiry(&probe, &head_info, acc, 5_000);
        assert_eq!(inq.receipt.invalid_timestamp_commits, 1);
        assert_eq!(inq.receipt.clock_skew_commits, 1);
        assert_eq!(inq.receipt.commits_scanned, 2);
        assert_eq!(
            inq.receipt.oldest_commit_time,
            Some(head - 10 * SECONDS_PER_DAY)
        );
        assert_eq!(inq.receipt.history_span_days, Some(10));
        assert_eq!(inq.files["src/lib.rs"].touches[0], [0, 0, 1]);
        assert_eq!(inq.files["src/lib.rs"].touches[1], [10 * 86_400, 1, 1]);
    }

    #[test]
    fn primary_legacy_caveat_precedence_and_exclusions() {
        let mk = |caveats: Vec<ChurnInquiryCaveat>| ChurnInquiry {
            schema_version: CHURN_INQUIRY_SCHEMA_VERSION,
            receipt: ChurnReceipt {
                state: ChurnCollectionState::Degraded,
                workspace_prefix: String::new(),
                head_sha: None,
                head_committer_time: None,
                oldest_commit_time: None,
                history_span_days: None,
                is_shallow: false,
                commits_scanned: 0,
                invalid_timestamp_commits: 0,
                clock_skew_commits: 0,
                unmatched_churn_paths: 0,
                bugfix_matched_commits: 0,
                bugfix_rate: 0.0,
                caveats,
            },
            files: BTreeMap::new(),
        };

        // GitUnavailable outranks ShallowHistory and NoRows.
        assert_eq!(
            mk(vec![
                ChurnInquiryCaveat::NoRows,
                ChurnInquiryCaveat::ShallowHistory,
                ChurnInquiryCaveat::GitUnavailable {
                    reason: "boom".into()
                },
            ])
            .primary_legacy_caveat(),
            Some(ChurnCaveat::GitUnavailable {
                reason: "boom".into()
            })
        );
        // ShallowHistory outranks NoRows.
        assert_eq!(
            mk(vec![
                ChurnInquiryCaveat::NoRows,
                ChurnInquiryCaveat::ShallowHistory,
            ])
            .primary_legacy_caveat(),
            Some(ChurnCaveat::ShallowHistory)
        );
        // Truncated and LowClassificationConfidence never project into legacy ChurnCaveat.
        assert_eq!(
            mk(vec![
                ChurnInquiryCaveat::Truncated {
                    reason: TruncationReason::MaxCommits,
                    limit_value: 5_000,
                    unit: "commits".into(),
                },
                ChurnInquiryCaveat::LowClassificationConfidence {
                    bugfix_matched: 0,
                    commits_scanned: 60,
                    bugfix_rate: 0.0,
                },
            ])
            .primary_legacy_caveat(),
            None
        );
    }

    #[test]
    fn bugfix_subject_excludes_fixup_and_noise_words() {
        assert!(is_bugfix_subject("fix: handle empty slice"));
        assert!(is_bugfix_subject("fix(parser): guard overflow"));
        assert!(is_bugfix_subject("Revert \"feat: broken\""));
        assert!(is_bugfix_subject("hotfix for race"));
        assert!(is_bugfix_subject("prevent regression in cache"));
        assert!(is_bugfix_subject("BUG-42 crash"));
        assert!(!is_bugfix_subject("fixup! feat: initial"));
        assert!(!is_bugfix_subject("prefix/suffix cleanup"));
        assert!(!is_bugfix_subject("ENG-412 refactor parser"));
    }

    #[test]
    fn low_classification_confidence_smoothed_floor_boundaries() {
        let probe = GitProbe {
            workspace_prefix: String::new(),
            is_shallow: false,
        };
        let head = HeadInfo {
            sha: "abcdef012345".to_owned(),
            committer_time: 1_700_000_000,
        };
        let eval = |commits_scanned: u32, bugfix_matched: u32| {
            let mut acc = StreamAccumulator {
                commits_scanned,
                bugfix_matched_commits: bugfix_matched,
                ..Default::default()
            };
            acc.files.insert(
                "src/lib.rs".to_owned(),
                FileChurnInquiry {
                    commits_30d: 1,
                    commits_180d: 1,
                    touches: vec![[0, 0, 1]],
                    ..Default::default()
                },
            );
            finalize_inquiry(&probe, &head, acc, 5_000)
        };

        let has_lcc = |inq: &ChurnInquiry| {
            inq.receipt
                .caveats
                .iter()
                .any(|c| matches!(c, ChurnInquiryCaveat::LowClassificationConfidence { .. }))
        };

        // < 50 commits: always silent.
        assert!(!has_lcc(&eval(49, 0)));
        // 0/50 -> (1/52 = 0.0192 < 0.04): triggers.
        assert!(has_lcc(&eval(50, 0)));
        // 1/50 -> (2/52 = 0.0385 < 0.04): triggers smoothly (no cliff).
        assert!(has_lcc(&eval(50, 1)));
        // 3/50 -> (4/52 = 0.0769 >= 0.04): silent.
        assert!(!has_lcc(&eval(50, 3)));
    }

    #[test]
    fn deterministic_pinned_head_rescan_and_legacy_caveat_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let base = 1_700_000_000i64;
        commit_files(
            tmp.path(),
            &[("src/lib.rs", "pub fn a() {}\n")],
            "fix: initial",
            base,
        );
        commit_files(
            tmp.path(),
            &[("src/lib.rs", "pub fn a() { let _ = 1; }\n")],
            "feat: follow up",
            base + 86_400,
        );

        let scanned: BTreeSet<String> = ["src/lib.rs".to_owned()].into_iter().collect();
        let first = collect_churn_inquiry(tmp.path(), &scanned);
        let second = collect_churn_inquiry(tmp.path(), &scanned);
        assert_eq!(first, second);
        let json = serde_json::to_string(&first).unwrap();
        assert!(!json.contains(tmp.path().to_string_lossy().as_ref()));

        let cases = [
            ChurnCaveat::ShallowHistory,
            ChurnCaveat::NoRows,
            ChurnCaveat::GitUnavailable {
                reason: "git: command not found".into(),
            },
        ];
        for c in &cases {
            let encoded = serde_json::to_string(c).unwrap();
            assert!(encoded.contains("kind"), "missing tag: {encoded}");
            let decoded: ChurnCaveat = serde_json::from_str(&encoded).unwrap();
            assert_eq!(*c, decoded);
        }
    }
}
