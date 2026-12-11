#!/usr/bin/env python3
"""Offline zero-checkout longitudinal churn corpus probe for `heur`.

Evaluates three churn ranking candidates across historical checkpoints
(T0 = HEAD-90d, T1 = HEAD-60d, T2 = HEAD-30d) using strictly read-only
single-pass `git log --no-merges` extraction (zero working-tree checkouts,
zero writes inside corpus repositories):

  1. Baseline (`name_only_dual_clock`): single-pass `--name-only` dual-clock
     decay (tau_days=14/60, tau_commits=100/500) x 1/sqrt(n_files) sweep
     attenuation with short-lag repeat boost.
  2. Candidate A (`numstat_rework`): `--numstat` replacement ratio
     `2*min(add,del)/(add+del)` weighting over dual-clock decay.
  3. Candidate B (`eb_bug_ratio`): Empirical-Bayes bugfix shrinkage
     `(k_eff + alpha_0) / (n_eff + alpha_0 + beta_0)` over decayed activity.

Promotion bar (from docs/designs/churn-inquiry-signaling.md):
  - >= 10% forward-prediction lift across >= 75% of evaluated repo styles, AND
  - < 1.0 s wall-clock latency on `apps/ruff` for the required git log mode.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import datetime as dt
import json
import math
from pathlib import Path
import statistics
import subprocess
import sys
import time
from typing import Any, Iterable, Sequence

SECONDS_PER_DAY = 86_400
COMMIT_MARKER = "__HEUR_COMMIT__"
LOG_FORMAT = f"--pretty=format:{COMMIT_MARKER}%x00%H%x00%ct%x00%s"

FAST_TAU_DAYS = 14.0
FAST_TAU_COMMITS = 100.0
SLOW_TAU_DAYS = 60.0
SLOW_TAU_COMMITS = 500.0
SHORT_LAG_DAYS = 7.0
SHORT_LAG_WEIGHT = 0.10
ACTIVE_RATIO_THRESHOLD = 0.35

EB_PRIOR_STRENGTH = 4.0
EB_DEFAULT_PRIOR_RATE = 0.25
BULK_SWEEP_THRESHOLD = 50
SYNTHETIC_SWEEP_FILES = 500

LIFT_GATE_PCT = 10.0
STYLE_COVERAGE_GATE = 0.75
RUFF_LATENCY_GATE_SECONDS = 1.0

BUGFIX_TOKENS = ("fix", "bug", "revert", "regression", "hotfix")
MODELS = ("name_only_dual_clock", "numstat_rework", "eb_bug_ratio")
CANDIDATE_MODELS = ("numstat_rework", "eb_bug_ratio")
CANDIDATE_GIT_MODE = {
    "name_only_dual_clock": "name_only",
    "numstat_rework": "numstat",
    "eb_bug_ratio": "name_only",
}

DEFAULT_CORPUS_REPOS: tuple[tuple[str, str, str], ...] = (
    ("valid/clap", "valid/clap", "merge_pr_library"),
    ("valid/hyper", "valid/hyper", "merge_pr_library"),
    ("valid/rayon", "valid/rayon", "merge_pr_library"),
    ("valid/serde", "valid/serde", "merge_pr_library"),
    ("valid/tokio", "valid/tokio", "linear_subsystem_library"),
    ("test/fd", "test/fd", "merge_pr_library"),
    ("test/mini-redis", "test/mini-redis", "linear_subsystem_library"),
    ("test/regex", "test/regex", "linear_subsystem_library"),
    ("test/ripgrep", "test/ripgrep", "linear_subsystem_library"),
    ("test/thiserror", "test/thiserror", "merge_pr_library"),
    ("apps/helix", "apps/helix", "squash_app_monorepo"),
    ("apps/ruff", "apps/ruff", "squash_app_monorepo"),
    ("apps/typst", "apps/typst", "squash_app_monorepo"),
    ("apps/yazi", "apps/yazi", "squash_app_monorepo"),
)


@dataclass(frozen=True)
class FileTouch:
    path: str
    added: int | None = None
    deleted: int | None = None

    @property
    def replacement_ratio(self) -> float:
        if self.added is None or self.deleted is None:
            return 0.0
        total = self.added + self.deleted
        if total <= 0:
            return 0.0
        return (2.0 * min(self.added, self.deleted)) / float(total)


@dataclass(frozen=True)
class CommitRecord:
    sha: str
    commit_time: int
    subject: str
    is_bugfix: bool
    files: tuple[FileTouch, ...]

    @property
    def n_files(self) -> int:
        return len(self.files)


@dataclass(frozen=True)
class FileModelSignals:
    path: str
    fast_mass: float
    slow_mass: float
    rework_fast_mass: float
    bugfix_slow_mass: float
    short_lag_repeats: int
    commits_30d: int
    commits_window: int
    eb_bug_rate: float
    activity_state: str
    scores: dict[str, float]


@dataclass(frozen=True)
class RepoSpec:
    name: str
    path: Path
    style: str


def normalize_path(raw: str) -> str:
    cleaned = raw.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def is_bugfix_subject(subject: str) -> bool:
    """Word-boundary matcher aligned with churn.rs (excluding prefix/suffix/fixup!)."""
    lc = subject.lower()
    for token in BUGFIX_TOKENS:
        start = 0
        tlen = len(token)
        while True:
            idx = lc.find(token, start)
            if idx == -1:
                break
            before_ok = idx == 0 or not ("a" <= lc[idx - 1] <= "z")
            after = idx + tlen
            after_ok = after >= len(lc) or not ("a" <= lc[after] <= "z")
            if before_ok and after_ok:
                return True
            start = idx + 1
    return False


def _finalize_commit(
    sha: str,
    commit_time: int,
    subject: str,
    file_map: dict[str, tuple[int | None, int | None]],
) -> CommitRecord | None:
    if not sha or not file_map:
        return None
    touches = tuple(
        FileTouch(path=path, added=vals[0], deleted=vals[1])
        for path, vals in sorted(file_map.items())
    )
    return CommitRecord(
        sha=sha,
        commit_time=commit_time,
        subject=subject,
        is_bugfix=is_bugfix_subject(subject),
        files=touches,
    )


def _merge_touch(
    file_map: dict[str, tuple[int | None, int | None]],
    path: str,
    added: int | None,
    deleted: int | None,
) -> None:
    norm = normalize_path(path)
    if not norm or not norm.endswith(".rs"):
        return
    if norm not in file_map:
        file_map[norm] = (added, deleted)
        return
    prev_a, prev_d = file_map[norm]
    if prev_a is None or added is None:
        new_a = prev_a if added is None else added
    else:
        new_a = prev_a + added
    if prev_d is None or deleted is None:
        new_d = prev_d if deleted is None else deleted
    else:
        new_d = prev_d + deleted
    file_map[norm] = (new_a, new_d)


def parse_git_log_z(raw_bytes: bytes, mode: str) -> tuple[list[CommitRecord], int]:
    """Parse NUL-delimited `git log -z` output for `--name-only` or `--numstat`.

    Returns `(commits, invalid_timestamp_commits)`. Commits stay in git log
    order (newest-first).
    """
    if mode not in ("name_only", "numstat"):
        raise ValueError(f"unsupported log mode: {mode}")

    text = raw_bytes.decode("utf-8", errors="replace")
    tokens = text.split("\0")
    commits: list[CommitRecord] = []
    invalid_ts = 0

    cur_sha = ""
    cur_time: int | None = None
    cur_subject = ""
    cur_files: dict[str, tuple[int | None, int | None]] = {}

    def flush() -> None:
        nonlocal cur_sha, cur_time, cur_subject, cur_files
        if cur_sha and cur_time is not None:
            rec = _finalize_commit(cur_sha, cur_time, cur_subject, cur_files)
            if rec is not None:
                commits.append(rec)
        cur_sha = ""
        cur_time = None
        cur_subject = ""
        cur_files = {}

    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        i += 1
        stripped = tok.lstrip("\n")
        if stripped == COMMIT_MARKER:
            flush()
            if i + 2 >= n:
                break
            sha = tokens[i].strip()
            ct_str = tokens[i + 1].strip()
            subj_and_first = tokens[i + 2]
            i += 3
            try:
                commit_time = int(ct_str)
            except ValueError:
                invalid_ts += 1
                cur_sha = ""
                cur_time = None
                cur_subject = ""
                cur_files = {}
                continue
            if "\n" in subj_and_first:
                subject, first_entry = subj_and_first.split("\n", 1)
            else:
                subject, first_entry = subj_and_first, ""
            cur_sha = sha
            cur_time = commit_time
            cur_subject = subject
            cur_files = {}
            entry = first_entry
        else:
            entry = tok

        if cur_time is None or not entry:
            continue

        if mode == "name_only":
            _merge_touch(cur_files, entry, None, None)
        else:
            parts = entry.split("\t", 2)
            if len(parts) != 3:
                continue
            add_s, del_s, path_part = parts
            if path_part == "":
                # Rename record under `--numstat -z`: add\tdel\t\0old\0new\0
                if i + 1 >= n:
                    break
                _old_path = tokens[i]
                new_path = tokens[i + 1]
                i += 2
                path_part = new_path
            if not path_part:
                continue
            try:
                added = int(add_s)
                deleted = int(del_s)
            except ValueError:
                added = 0
                deleted = 0
            _merge_touch(cur_files, path_part, added, deleted)

    flush()
    return commits, invalid_ts


def _run_git_readonly(repo_path: Path, args: Sequence[str], timeout_s: float = 120.0) -> tuple[bytes, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["git", "-C", str(repo_path), *args],
        capture_output=True,
        check=True,
        timeout=timeout_s,
    )
    elapsed = time.perf_counter() - t0
    return proc.stdout, elapsed


def read_head_info(repo_path: Path) -> tuple[str, int, bool]:
    out, _ = _run_git_readonly(repo_path, ["show", "-s", "--format=%H%x00%ct", "HEAD"])
    parts = out.decode("utf-8", errors="replace").strip().split("\0")
    if len(parts) != 2:
        raise RuntimeError(f"unexpected git show HEAD output for {repo_path}")
    sha, ct = parts[0], int(parts[1])
    shallow_out, _ = _run_git_readonly(repo_path, ["rev-parse", "--is-shallow-repository"])
    is_shallow = shallow_out.decode("utf-8", errors="replace").strip().lower() == "true"
    return sha, ct, is_shallow


def fetch_git_log_pass(
    repo_path: Path,
    head_sha: str,
    mode: str,
    max_count: int = 5000,
    since_epoch: int | None = None,
) -> tuple[list[CommitRecord], int, float, int]:
    """Run one strictly read-only `git log --no-merges` pass."""
    mode_flag = "--name-only" if mode == "name_only" else "--numstat"
    args: list[str] = [
        "log",
        "--no-merges",
        f"--max-count={max_count}",
        "-z",
        LOG_FORMAT,
        mode_flag,
    ]
    if since_epoch is not None:
        args.append(f"--since=@{since_epoch}")
    args.extend([head_sha, "--", "*.rs"])
    raw, elapsed_s = _run_git_readonly(repo_path, args)
    commits, invalid_ts = parse_git_log_z(raw, mode)
    return commits, invalid_ts, elapsed_s, len(raw)


def slice_window(
    commits: Sequence[CommitRecord],
    start_inclusive: int,
    end_inclusive: int,
    *,
    strict_start: bool = False,
) -> list[CommitRecord]:
    """Slice in-memory commits to [start, end] (or (start, end] if strict_start)."""
    selected: list[CommitRecord] = []
    for c in commits:
        if c.commit_time > end_inclusive:
            continue
        if strict_start:
            if c.commit_time <= start_inclusive:
                continue
        else:
            if c.commit_time < start_inclusive:
                continue
        selected.append(c)
    selected.sort(key=lambda c: (-c.commit_time, c.sha))
    return selected


def score_checkpoint(
    lookback_commits: Sequence[CommitRecord],
    anchor_time: int,
) -> dict[str, FileModelSignals]:
    """Score all active files in `lookback_commits` under all 3 models."""
    ordered = sorted(lookback_commits, key=lambda c: (-c.commit_time, c.sha))

    fast_mass: dict[str, float] = {}
    slow_mass: dict[str, float] = {}
    rework_fast_mass: dict[str, float] = {}
    bugfix_slow_mass: dict[str, float] = {}
    commits_30d: dict[str, int] = {}
    commits_window: dict[str, int] = {}
    touch_times: dict[str, list[int]] = {}

    for lag_k, commit in enumerate(ordered):
        n_files = commit.n_files
        if n_files <= 0:
            continue
        age_sec = max(0, anchor_time - commit.commit_time)
        age_days = age_sec / float(SECONDS_PER_DAY)
        w_focus = 1.0 / math.sqrt(float(n_files))
        d_fast = math.exp(-age_days / FAST_TAU_DAYS) * math.exp(-lag_k / FAST_TAU_COMMITS)
        d_slow = math.exp(-age_days / SLOW_TAU_DAYS) * math.exp(-lag_k / SLOW_TAU_COMMITS)
        fast_inc = d_fast * w_focus
        slow_inc = d_slow * w_focus
        in_30d = age_sec <= 30 * SECONDS_PER_DAY

        for touch in commit.files:
            p = touch.path
            fast_mass[p] = fast_mass.get(p, 0.0) + fast_inc
            slow_mass[p] = slow_mass.get(p, 0.0) + slow_inc
            rework_weight = 0.5 + touch.replacement_ratio
            rework_fast_mass[p] = rework_fast_mass.get(p, 0.0) + (fast_inc * rework_weight)
            if commit.is_bugfix:
                bugfix_slow_mass[p] = bugfix_slow_mass.get(p, 0.0) + slow_inc
            else:
                bugfix_slow_mass.setdefault(p, 0.0)
            commits_window[p] = commits_window.get(p, 0) + 1
            if in_30d:
                commits_30d[p] = commits_30d.get(p, 0) + 1
            else:
                commits_30d.setdefault(p, 0)
            touch_times.setdefault(p, []).append(commit.commit_time)

    # Empirical-Bayes repo-level prior centered on observed decayed bugfix rate.
    total_n_eff = sum(slow_mass.values())
    total_k_eff = sum(bugfix_slow_mass.values())
    if total_n_eff > 0.0:
        raw_prior = total_k_eff / total_n_eff
        prior_rate = min(0.95, max(0.05, raw_prior))
    else:
        prior_rate = EB_DEFAULT_PRIOR_RATE
    alpha_0 = EB_PRIOR_STRENGTH * prior_rate
    beta_0 = EB_PRIOR_STRENGTH * (1.0 - prior_rate)

    results: dict[str, FileModelSignals] = {}
    for p in sorted(fast_mass.keys()):
        times = sorted(touch_times[p])
        short_repeats = 0
        for prev_t, next_t in zip(times, times[1:]):
            if 0 <= (next_t - prev_t) <= int(SHORT_LAG_DAYS * SECONDS_PER_DAY):
                short_repeats += 1

        fm = fast_mass[p]
        sm = slow_mass[p]
        rfm = rework_fast_mass[p]
        k_eff = bugfix_slow_mass[p]
        c30 = commits_30d[p]
        cw = commits_window[p]

        repeat_mult = 1.0 + SHORT_LAG_WEIGHT * math.log1p(short_repeats)
        eb_rate = (k_eff + alpha_0) / (sm + alpha_0 + beta_0)

        ratio = fm / max(sm, 1e-9)
        if c30 > 0 and ratio >= ACTIVE_RATIO_THRESHOLD:
            state = "active"
        elif sm > 0.0:
            state = "cooling"
        else:
            state = "quiet"

        base_score = fm * repeat_mult
        numstat_score = rfm * repeat_mult
        eb_score = base_score * eb_rate

        results[p] = FileModelSignals(
            path=p,
            fast_mass=fm,
            slow_mass=sm,
            rework_fast_mass=rfm,
            bugfix_slow_mass=k_eff,
            short_lag_repeats=short_repeats,
            commits_30d=c30,
            commits_window=cw,
            eb_bug_rate=eb_rate,
            activity_state=state,
            scores={
                "name_only_dual_clock": base_score,
                "numstat_rework": numstat_score,
                "eb_bug_ratio": eb_score,
            },
        )
    return results


def rank_files(signals: dict[str, FileModelSignals], model: str) -> list[str]:
    """Return paths ordered by descending model score, tie-broken by path."""
    return sorted(
        signals.keys(),
        key=lambda p: (-signals[p].scores[model], p),
    )


def build_forward_ground_truth(
    forward_commits: Sequence[CommitRecord],
    bulk_threshold: int = BULK_SWEEP_THRESHOLD,
) -> set[str]:
    """Files with concentrated multi-commit rework (>=2 focused touches) or >=1 focused bugfix."""
    focused_touches: dict[str, int] = {}
    focused_bugfixes: dict[str, int] = {}
    for commit in forward_commits:
        if commit.n_files <= 0 or commit.n_files >= bulk_threshold:
            continue
        for touch in commit.files:
            p = touch.path
            focused_touches[p] = focused_touches.get(p, 0) + 1
            if commit.is_bugfix:
                focused_bugfixes[p] = focused_bugfixes.get(p, 0) + 1
    positives = {
        p
        for p, cnt in focused_touches.items()
        if cnt >= 2 or focused_bugfixes.get(p, 0) >= 1
    }
    return positives


def precision_recall_at_k(
    ranked: Sequence[str],
    positives: set[str],
    k: int = 10,
) -> tuple[float, float, int]:
    """Return (precision@k, recall@k, hits_at_k)."""
    if not ranked or not positives:
        return 0.0, 0.0, 0
    top = ranked[:k]
    denom_p = min(k, len(ranked))
    hits = sum(1 for p in top if p in positives)
    precision = hits / float(denom_p)
    recall = hits / float(len(positives))
    return precision, recall, hits


def relative_lift_pct(candidate: float, baseline: float) -> float | None:
    if baseline <= 0.0:
        if candidate <= 0.0:
            return 0.0
        return None
    return 100.0 * (candidate - baseline) / baseline


def spearman_rank_correlation(
    rank_a: dict[str, int],
    rank_b: dict[str, int],
) -> float:
    """Compute Spearman rank correlation over keys shared by rank_a and rank_b."""
    keys = [k for k in rank_a if k in rank_b]
    n = len(keys)
    if n < 2:
        return 1.0
    xs = [float(rank_a[k]) for k in keys]
    ys = [float(rank_b[k]) for k in keys]
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    num = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    den_x = math.sqrt(sum((x - mean_x) ** 2 for x in xs))
    den_y = math.sqrt(sum((y - mean_y) ** 2 for y in ys))
    if den_x == 0.0 or den_y == 0.0:
        return 1.0
    return num / (den_x * den_y)


def evaluate_post_refactor_cooldown(
    commits: Sequence[CommitRecord],
    anchor_times: Sequence[int],
    lookback_days: int = 180,
) -> dict[str, dict[str, Any]]:
    """Measure rank decay for files heavily active in [T-60d, T-30d] and quiet in (T-30d, T]."""
    per_model_drops: dict[str, list[int]] = {m: [] for m in MODELS}
    per_model_score_ratios: dict[str, list[float]] = {m: [] for m in MODELS}
    per_model_top10_before: dict[str, int] = {m: 0 for m in MODELS}
    per_model_exited_top10: dict[str, int] = {m: 0 for m in MODELS}
    cohort_observations = 0

    for t_now in anchor_times:
        t_prev = t_now - 30 * SECONDS_PER_DAY
        t_burst_start = t_now - 60 * SECONDS_PER_DAY

        burst_commits = slice_window(commits, t_burst_start, t_prev)
        quiet_commits = slice_window(commits, t_prev, t_now, strict_start=True)

        burst_counts: dict[str, int] = {}
        for c in burst_commits:
            if c.n_files >= BULK_SWEEP_THRESHOLD:
                continue
            for touch in c.files:
                burst_counts[touch.path] = burst_counts.get(touch.path, 0) + 1

        quiet_touched: set[str] = set()
        for c in quiet_commits:
            for touch in c.files:
                quiet_touched.add(touch.path)

        cooled_files = sorted(
            p for p, cnt in burst_counts.items() if cnt >= 2 and p not in quiet_touched
        )
        if not cooled_files:
            continue

        hist_prev = slice_window(commits, t_prev - lookback_days * SECONDS_PER_DAY, t_prev)
        hist_now = slice_window(commits, t_now - lookback_days * SECONDS_PER_DAY, t_now)
        if not hist_prev or not hist_now:
            continue

        sig_prev = score_checkpoint(hist_prev, t_prev)
        sig_now = score_checkpoint(hist_now, t_now)
        cohort_observations += len(cooled_files)

        for model in MODELS:
            ranked_prev = rank_files(sig_prev, model)
            ranked_now = rank_files(sig_now, model)
            pos_prev = {p: idx + 1 for idx, p in enumerate(ranked_prev)}
            pos_now = {p: idx + 1 for idx, p in enumerate(ranked_now)}
            fallback_rank = len(ranked_now) + 1
            for p in cooled_files:
                if p not in pos_prev:
                    continue
                r_before = pos_prev[p]
                r_after = pos_now.get(p, fallback_rank)
                per_model_drops[model].append(r_after - r_before)
                s_before = sig_prev[p].scores[model]
                s_after = sig_now[p].scores[model] if p in sig_now else 0.0
                if s_before > 0.0:
                    per_model_score_ratios[model].append(s_after / s_before)
                if r_before <= 10:
                    per_model_top10_before[model] += 1
                    if r_after > 10:
                        per_model_exited_top10[model] += 1

    out: dict[str, dict[str, Any]] = {}
    for model in MODELS:
        drops = per_model_drops[model]
        ratios = per_model_score_ratios[model]
        t10_before = per_model_top10_before[model]
        t10_exited = per_model_exited_top10[model]
        out[model] = {
            "cohort_observations": cohort_observations,
            "median_rank_drop": statistics.median(drops) if drops else None,
            "median_score_decay_ratio": round(statistics.median(ratios), 4) if ratios else None,
            "top10_before": t10_before,
            "exited_top10": t10_exited,
            "exited_top10_rate": (
                round(t10_exited / float(t10_before), 4) if t10_before > 0 else None
            ),
        }
    return out


def evaluate_bulk_sweep_immunity(
    commits: Sequence[CommitRecord],
    head_time: int,
    lookback_days: int = 180,
    sweep_size: int = SYNTHETIC_SWEEP_FILES,
) -> dict[str, dict[str, Any]]:
    """Inject a synthetic 500-file 1:1 formatting commit at HEAD and measure displacement."""
    hist_clean = slice_window(commits, head_time - lookback_days * SECONDS_PER_DAY, head_time)
    if not hist_clean:
        return {
            m: {
                "active_files": 0,
                "spearman_rho": None,
                "top10_overlap": None,
                "mean_top10_displacement": None,
                "max_top10_displacement": None,
                "sweep_intruders_in_top10": None,
            }
            for m in MODELS
        }

    sig_clean = score_checkpoint(hist_clean, head_time)
    base_ranked = rank_files(sig_clean, "name_only_dual_clock")

    # Select up to half the sweep from existing lowest-ranked files (maximum
    # opportunity to disturb rankings) and pad to `sweep_size` with synthetic files.
    tail_existing = list(reversed(base_ranked))[: min(len(base_ranked), sweep_size // 2)]
    sweep_paths = list(tail_existing)
    synth_idx = 0
    existing_set = set(sig_clean.keys())
    while len(sweep_paths) < sweep_size:
        cand = f"__synthetic_fmt__/mod_{synth_idx:04d}.rs"
        synth_idx += 1
        if cand not in existing_set:
            sweep_paths.append(cand)

    # Worst-case replacement ratio (add=20, del=20 -> r=1.0) mirroring `cargo fmt`.
    synthetic_commit = CommitRecord(
        sha="0" * 40,
        commit_time=head_time + 1,
        subject="style: synthetic 500-file cargo fmt bulk sweep",
        is_bugfix=False,
        files=tuple(FileTouch(path=p, added=20, deleted=20) for p in sorted(sweep_paths)),
    )
    hist_swept = [synthetic_commit, *hist_clean]
    sig_swept = score_checkpoint(hist_swept, head_time + 1)

    out: dict[str, dict[str, Any]] = {}
    for model in MODELS:
        r_clean = rank_files(sig_clean, model)
        r_swept = rank_files(sig_swept, model)
        pos_clean = {p: idx + 1 for idx, p in enumerate(r_clean)}
        pos_swept = {p: idx + 1 for idx, p in enumerate(r_swept)}
        rho = spearman_rank_correlation(pos_clean, pos_swept)

        k = min(10, len(r_clean))
        top_clean = r_clean[:k]
        top_swept = r_swept[:k]
        overlap = len(set(top_clean) & set(top_swept)) / float(k) if k > 0 else 1.0
        disps = [abs(pos_swept[p] - pos_clean[p]) for p in top_clean]
        intruders = sum(1 for p in top_swept if p not in existing_set)

        out[model] = {
            "active_files": len(r_clean),
            "spearman_rho": round(rho, 6),
            "top10_overlap": round(overlap, 4),
            "mean_top10_displacement": round(sum(disps) / float(len(disps)), 4) if disps else 0.0,
            "max_top10_displacement": max(disps) if disps else 0,
            "sweep_intruders_in_top10": intruders,
        }
    return out


def evaluate_repo_checkpoints(
    commits: Sequence[CommitRecord],
    head_time: int,
    checkpoint_days: Sequence[int] = (90, 60, 30),
    lookback_days: int = 180,
    forward_days: int = 30,
) -> dict[str, Any]:
    """Evaluate all 3 models across historical checkpoints T0, T1, T2."""
    checkpoints: list[dict[str, Any]] = []
    evaluated_count = 0

    for idx, offset_days in enumerate(checkpoint_days):
        t_cut = head_time - offset_days * SECONDS_PER_DAY
        lookback = slice_window(commits, t_cut - lookback_days * SECONDS_PER_DAY, t_cut)
        forward = slice_window(
            commits,
            t_cut,
            t_cut + forward_days * SECONDS_PER_DAY,
            strict_start=True,
        )
        positives = build_forward_ground_truth(forward)
        signals = score_checkpoint(lookback, t_cut)
        active_files = set(signals.keys())
        evaluable_positives = positives & active_files

        cp_entry: dict[str, Any] = {
            "label": f"T{idx}",
            "offset_days": offset_days,
            "cutoff_epoch": t_cut,
            "lookback_commits": len(lookback),
            "forward_commits": len(forward),
            "active_files": len(active_files),
            "ground_truth_positives": len(positives),
            "evaluable_positives": len(evaluable_positives),
            "skipped": False,
            "models": {},
        }

        if not positives or not active_files:
            cp_entry["skipped"] = True
            checkpoints.append(cp_entry)
            continue

        evaluated_count += 1
        for model in MODELS:
            ranked = rank_files(signals, model)
            p10, r10, hits = precision_recall_at_k(ranked, positives, k=10)
            f1 = (2.0 * p10 * r10 / (p10 + r10)) if (p10 + r10) > 0.0 else 0.0
            cp_entry["models"][model] = {
                "precision_at_10": round(p10, 6),
                "recall_at_10": round(r10, 6),
                "f1_at_10": round(f1, 6),
                "hits_at_10": hits,
            }
        checkpoints.append(cp_entry)

    # Aggregate mean P@10, R@10, F1@10 across evaluated checkpoints.
    model_means: dict[str, dict[str, float | None]] = {}
    for model in MODELS:
        p_vals = [
            cp["models"][model]["precision_at_10"]
            for cp in checkpoints
            if not cp["skipped"]
        ]
        r_vals = [
            cp["models"][model]["recall_at_10"]
            for cp in checkpoints
            if not cp["skipped"]
        ]
        f_vals = [
            cp["models"][model]["f1_at_10"]
            for cp in checkpoints
            if not cp["skipped"]
        ]
        if p_vals:
            model_means[model] = {
                "mean_precision_at_10": round(sum(p_vals) / len(p_vals), 6),
                "mean_recall_at_10": round(sum(r_vals) / len(r_vals), 6),
                "mean_f1_at_10": round(sum(f_vals) / len(f_vals), 6),
            }
        else:
            model_means[model] = {
                "mean_precision_at_10": None,
                "mean_recall_at_10": None,
                "mean_f1_at_10": None,
            }

    lifts: dict[str, dict[str, float | None]] = {}
    base_p = model_means["name_only_dual_clock"]["mean_precision_at_10"]
    base_r = model_means["name_only_dual_clock"]["mean_recall_at_10"]
    for cand in CANDIDATE_MODELS:
        cand_p = model_means[cand]["mean_precision_at_10"]
        cand_r = model_means[cand]["mean_recall_at_10"]
        if base_p is None or base_r is None or cand_p is None or cand_r is None:
            lifts[cand] = {
                "precision_lift_pct": None,
                "recall_lift_pct": None,
                "combined_lift_pct": None,
            }
            continue
        p_lift = relative_lift_pct(cand_p, base_p)
        r_lift = relative_lift_pct(cand_r, base_r)
        if p_lift is not None and r_lift is not None:
            combined = round(0.5 * (p_lift + r_lift), 4)
        else:
            combined = None
        lifts[cand] = {
            "precision_lift_pct": round(p_lift, 4) if p_lift is not None else None,
            "recall_lift_pct": round(r_lift, 4) if r_lift is not None else None,
            "combined_lift_pct": combined,
        }

    return {
        "evaluated_checkpoints": evaluated_count,
        "total_checkpoints": len(checkpoints),
        "checkpoints": checkpoints,
        "model_means": model_means,
        "lifts_vs_baseline": lifts,
    }


def aggregate_by_style_and_evaluate_gate(
    repo_results: Sequence[dict[str, Any]],
    *,
    lift_bar_pct: float = LIFT_GATE_PCT,
    style_coverage_bar: float = STYLE_COVERAGE_GATE,
    ruff_latency_bar_s: float = RUFF_LATENCY_GATE_SECONDS,
) -> dict[str, Any]:
    """Aggregate metrics by repo style and compute the keep/reject promotion verdict."""
    styles_map: dict[str, list[dict[str, Any]]] = {}
    for res in repo_results:
        styles_map.setdefault(res["style"], []).append(res)

    style_summaries: dict[str, dict[str, Any]] = {}
    for style, repos in sorted(styles_map.items()):
        # Pool all evaluated checkpoints within the style (equal weight per checkpoint).
        eval_cps = [
            cp
            for r in repos
            for cp in r["forward_prediction"]["checkpoints"]
            if not cp["skipped"]
        ]
        model_agg: dict[str, dict[str, float | None]] = {}
        for m in MODELS:
            if eval_cps:
                p_mean = sum(cp["models"][m]["precision_at_10"] for cp in eval_cps) / len(eval_cps)
                r_mean = sum(cp["models"][m]["recall_at_10"] for cp in eval_cps) / len(eval_cps)
                f_mean = sum(cp["models"][m]["f1_at_10"] for cp in eval_cps) / len(eval_cps)
                model_agg[m] = {
                    "mean_precision_at_10": round(p_mean, 6),
                    "mean_recall_at_10": round(r_mean, 6),
                    "mean_f1_at_10": round(f_mean, 6),
                }
            else:
                model_agg[m] = {
                    "mean_precision_at_10": None,
                    "mean_recall_at_10": None,
                    "mean_f1_at_10": None,
                }

        lifts: dict[str, dict[str, Any]] = {}
        bp = model_agg["name_only_dual_clock"]["mean_precision_at_10"]
        br = model_agg["name_only_dual_clock"]["mean_recall_at_10"]
        for cand in CANDIDATE_MODELS:
            cp_val = model_agg[cand]["mean_precision_at_10"]
            cr_val = model_agg[cand]["mean_recall_at_10"]
            if bp is None or br is None or cp_val is None or cr_val is None:
                lifts[cand] = {
                    "precision_lift_pct": None,
                    "recall_lift_pct": None,
                    "combined_lift_pct": None,
                    "meets_lift_bar": False,
                }
                continue
            pl = relative_lift_pct(cp_val, bp)
            rl = relative_lift_pct(cr_val, br)
            comb = round(0.5 * (pl + rl), 4) if (pl is not None and rl is not None) else None
            lifts[cand] = {
                "precision_lift_pct": round(pl, 4) if pl is not None else None,
                "recall_lift_pct": round(rl, 4) if rl is not None else None,
                "combined_lift_pct": comb,
                "meets_lift_bar": (comb is not None and comb >= lift_bar_pct),
            }

        # Aggregate cooldown and sweep immunity across repos in this style.
        cooldown_agg: dict[str, dict[str, float | None]] = {}
        sweep_agg: dict[str, dict[str, float | None]] = {}
        for m in MODELS:
            drops = [
                r["post_refactor_cooldown"][m]["median_rank_drop"]
                for r in repos
                if r["post_refactor_cooldown"][m]["median_rank_drop"] is not None
            ]
            decays = [
                r["post_refactor_cooldown"][m]["median_score_decay_ratio"]
                for r in repos
                if r["post_refactor_cooldown"][m]["median_score_decay_ratio"] is not None
            ]
            rhos = [
                r["bulk_sweep_immunity"][m]["spearman_rho"]
                for r in repos
                if r["bulk_sweep_immunity"][m]["spearman_rho"] is not None
            ]
            overlaps = [
                r["bulk_sweep_immunity"][m]["top10_overlap"]
                for r in repos
                if r["bulk_sweep_immunity"][m]["top10_overlap"] is not None
            ]
            cooldown_agg[m] = {
                "median_rank_drop": round(statistics.median(drops), 4) if drops else None,
                "median_score_decay_ratio": round(statistics.median(decays), 4) if decays else None,
            }
            sweep_agg[m] = {
                "mean_spearman_rho": round(sum(rhos) / len(rhos), 6) if rhos else None,
                "mean_top10_overlap": round(sum(overlaps) / len(overlaps), 4) if overlaps else None,
            }

        style_summaries[style] = {
            "repos": [r["name"] for r in repos],
            "evaluated_checkpoints": len(eval_cps),
            "model_means": model_agg,
            "lifts_vs_baseline": lifts,
            "cooldown": cooldown_agg,
            "sweep_immunity": sweep_agg,
        }

    # Global pooled summary across all evaluated checkpoints.
    all_eval_cps = [
        cp
        for r in repo_results
        for cp in r["forward_prediction"]["checkpoints"]
        if not cp["skipped"]
    ]
    global_means: dict[str, dict[str, float | None]] = {}
    for m in MODELS:
        if all_eval_cps:
            global_means[m] = {
                "mean_precision_at_10": round(
                    sum(cp["models"][m]["precision_at_10"] for cp in all_eval_cps) / len(all_eval_cps),
                    6,
                ),
                "mean_recall_at_10": round(
                    sum(cp["models"][m]["recall_at_10"] for cp in all_eval_cps) / len(all_eval_cps),
                    6,
                ),
                "mean_f1_at_10": round(
                    sum(cp["models"][m]["f1_at_10"] for cp in all_eval_cps) / len(all_eval_cps),
                    6,
                ),
            }
        else:
            global_means[m] = {
                "mean_precision_at_10": None,
                "mean_recall_at_10": None,
                "mean_f1_at_10": None,
            }

    global_lifts: dict[str, dict[str, float | None]] = {}
    gbp = global_means["name_only_dual_clock"]["mean_precision_at_10"]
    gbr = global_means["name_only_dual_clock"]["mean_recall_at_10"]
    for cand in CANDIDATE_MODELS:
        gcp = global_means[cand]["mean_precision_at_10"]
        gcr = global_means[cand]["mean_recall_at_10"]
        if gbp is None or gbr is None or gcp is None or gcr is None:
            global_lifts[cand] = {
                "precision_lift_pct": None,
                "recall_lift_pct": None,
                "combined_lift_pct": None,
            }
        else:
            pl = relative_lift_pct(gcp, gbp)
            rl = relative_lift_pct(gcr, gbr)
            global_lifts[cand] = {
                "precision_lift_pct": round(pl, 4) if pl is not None else None,
                "recall_lift_pct": round(rl, 4) if rl is not None else None,
                "combined_lift_pct": (
                    round(0.5 * (pl + rl), 4) if (pl is not None and rl is not None) else None
                ),
            }

    # Locate apps/ruff latency record.
    ruff_entry = next((r for r in repo_results if r["name"] == "apps/ruff"), None)
    ruff_latency = ruff_entry["latency"] if ruff_entry is not None else None

    # Promotion gate per candidate.
    evaluated_styles = [
        style for style, sdata in style_summaries.items() if sdata["evaluated_checkpoints"] > 0
    ]
    promotion_gate: dict[str, dict[str, Any]] = {}
    for cand in CANDIDATE_MODELS:
        passing_styles = [
            style
            for style in evaluated_styles
            if style_summaries[style]["lifts_vs_baseline"][cand]["meets_lift_bar"]
        ]
        style_frac = (
            len(passing_styles) / float(len(evaluated_styles)) if evaluated_styles else 0.0
        )
        lift_passed = bool(evaluated_styles) and style_frac >= style_coverage_bar

        git_mode = CANDIDATE_GIT_MODE[cand]
        ruff_mode_180d_s: float | None = None
        ruff_mode_5000_s: float | None = None
        if ruff_latency is not None:
            ruff_mode_180d_s = ruff_latency.get(f"{git_mode}_180d_s")
            ruff_mode_5000_s = ruff_latency.get(f"{git_mode}_5000_s")
        # Gate latency uses the production 180d single-pass query when available,
        # falling back to full 5000-commit latency if 180d wasn't measured.
        gated_latency_s = ruff_mode_180d_s if ruff_mode_180d_s is not None else ruff_mode_5000_s
        latency_passed = gated_latency_s is not None and gated_latency_s < ruff_latency_bar_s

        reasons: list[str] = []
        if not lift_passed:
            reasons.append(
                f"lift_failed: {len(passing_styles)}/{len(evaluated_styles)} styles "
                f"({style_frac * 100:.1f}%) reached >={lift_bar_pct:.1f}% lift "
                f"(need >={style_coverage_bar * 100:.0f}%)"
            )
        if not latency_passed:
            lat_str = f"{gated_latency_s:.3f}s" if gated_latency_s is not None else "missing"
            reasons.append(
                f"latency_failed: apps/ruff {git_mode} latency {lat_str} >= {ruff_latency_bar_s:.2f}s"
            )

        verdict = "PROMOTE" if (lift_passed and latency_passed) else "REJECT"
        promotion_gate[cand] = {
            "verdict": verdict,
            "required_git_mode": git_mode,
            "styles_evaluated": len(evaluated_styles),
            "styles_passing_lift": len(passing_styles),
            "passing_style_names": passing_styles,
            "style_pass_fraction": round(style_frac, 4),
            "lift_gate_passed": lift_passed,
            "apps_ruff_180d_s": ruff_mode_180d_s,
            "apps_ruff_5000_s": ruff_mode_5000_s,
            "latency_gate_passed": latency_passed,
            "reasons": reasons if reasons else ["all promotion criteria satisfied"],
        }

    overall_verdict = (
        "KEEP_BASELINE_ONLY"
        if all(g["verdict"] == "REJECT" for g in promotion_gate.values())
        else "PROMOTE_CANDIDATE"
    )

    return {
        "styles": style_summaries,
        "global": {
            "evaluated_checkpoints": len(all_eval_cps),
            "model_means": global_means,
            "lifts_vs_baseline": global_lifts,
        },
        "apps_ruff_latency": ruff_latency,
        "promotion_gate": promotion_gate,
        "overall_verdict": overall_verdict,
    }


def classify_extra_repo_style(
    repo_path: Path,
    commits: Sequence[CommitRecord],
) -> str:
    """Infer a repo style label for supplementary repos not in the default manifest."""
    if not commits:
        return "other"
    span_days = max(1.0, (commits[0].commit_time - commits[-1].commit_time) / float(SECONDS_PER_DAY))
    commits_per_day = len(commits) / span_days
    try:
        merge_out, _ = _run_git_readonly(repo_path, ["rev-list", "--count", "--merges", "HEAD"])
        merge_count = int(merge_out.decode("utf-8").strip())
    except (subprocess.SubprocessError, ValueError):
        merge_count = 0
    merge_ratio = merge_count / max(1, len(commits))
    if commits_per_day >= 3.0 and merge_ratio >= 0.15:
        return "high_tempo_agentic"
    if merge_ratio < 0.03 and len(commits) >= 1000:
        return "squash_app_monorepo"
    if merge_ratio >= 0.15:
        return "merge_pr_library"
    return "linear_subsystem_library"


def probe_repository(
    spec: RepoSpec,
    *,
    checkpoint_days: Sequence[int] = (90, 60, 30),
    lookback_days: int = 180,
    forward_days: int = 30,
    max_count: int = 5000,
) -> dict[str, Any]:
    """Run the full read-only longitudinal probe for one repository."""
    head_sha, head_time, is_shallow = read_head_info(spec.path)

    # One in-memory pass for --name-only and one for --numstat (bounded --max-count=5000).
    no_commits, no_invalid_ts, no_5000_s, no_5000_bytes = fetch_git_log_pass(
        spec.path, head_sha, mode="name_only", max_count=max_count
    )
    ns_commits, ns_invalid_ts, ns_5000_s, ns_5000_bytes = fetch_git_log_pass(
        spec.path, head_sha, mode="numstat", max_count=max_count
    )

    # Also measure single-window 180d production query latency (--since=@HEAD-180d).
    since_180 = head_time - lookback_days * SECONDS_PER_DAY
    _, _, no_180_s, no_180_bytes = fetch_git_log_pass(
        spec.path, head_sha, mode="name_only", max_count=max_count, since_epoch=since_180
    )
    _, _, ns_180_s, ns_180_bytes = fetch_git_log_pass(
        spec.path, head_sha, mode="numstat", max_count=max_count, since_epoch=since_180
    )

    # Use the numstat commit list (which carries identical commits/paths + add/del)
    # for apples-to-apples checkpoint slicing; record parity check against name-only.
    commits = ns_commits if ns_commits else no_commits
    bugfix_count = sum(1 for c in commits if c.is_bugfix)
    bugfix_rate = bugfix_count / float(len(commits)) if commits else 0.0
    span_days = (
        (commits[0].commit_time - commits[-1].commit_time) / float(SECONDS_PER_DAY)
        if len(commits) >= 2
        else 0.0
    )
    bulk_sweeps = sum(1 for c in commits if c.n_files >= BULK_SWEEP_THRESHOLD)

    style = spec.style if spec.style != "auto" else classify_extra_repo_style(spec.path, commits)

    forward_eval = evaluate_repo_checkpoints(
        commits,
        head_time,
        checkpoint_days=checkpoint_days,
        lookback_days=lookback_days,
        forward_days=forward_days,
    )
    cooldown_anchors = [head_time, *(head_time - d * SECONDS_PER_DAY for d in (30, 60))]
    cooldown_eval = evaluate_post_refactor_cooldown(
        commits, cooldown_anchors, lookback_days=lookback_days
    )
    sweep_eval = evaluate_bulk_sweep_immunity(
        commits, head_time, lookback_days=lookback_days
    )

    return {
        "name": spec.name,
        "path": str(spec.path),
        "style": style,
        "head_sha": head_sha,
        "head_committer_time": head_time,
        "head_date_utc": dt.datetime.fromtimestamp(head_time, tz=dt.timezone.utc).strftime("%Y-%m-%d"),
        "is_shallow": is_shallow,
        "commits_parsed_name_only": len(no_commits),
        "commits_parsed_numstat": len(ns_commits),
        "invalid_timestamp_commits": max(no_invalid_ts, ns_invalid_ts),
        "history_span_days": round(span_days, 1),
        "bugfix_matched_commits": bugfix_count,
        "bugfix_rate": round(bugfix_rate, 4),
        "bulk_sweep_commits_ge_50": bulk_sweeps,
        "latency": {
            "name_only_5000_s": round(no_5000_s, 4),
            "numstat_5000_s": round(ns_5000_s, 4),
            "name_only_5000_bytes": no_5000_bytes,
            "numstat_5000_bytes": ns_5000_bytes,
            "name_only_180d_s": round(no_180_s, 4),
            "numstat_180d_s": round(ns_180_s, 4),
            "name_only_180d_bytes": no_180_bytes,
            "numstat_180d_bytes": ns_180_bytes,
            "numstat_vs_name_only_180d_ratio": round(ns_180_s / max(no_180_s, 1e-6), 2),
            "numstat_vs_name_only_5000_ratio": round(ns_5000_s / max(no_5000_s, 1e-6), 2),
        },
        "forward_prediction": forward_eval,
        "post_refactor_cooldown": cooldown_eval,
        "bulk_sweep_immunity": sweep_eval,
    }


def _fmt_opt(val: float | None, fmt: str = ".3f", suffix: str = "") -> str:
    if val is None:
        return "n/a"
    return f"{val:{fmt}}{suffix}"


def _fmt_signed(val: float | None, fmt: str = "+.2f", suffix: str = "%") -> str:
    if val is None:
        return "n/a"
    return f"{val:{fmt}}{suffix}"


def render_markdown_summary(report: dict[str, Any]) -> str:
    """Render a concise, evidence-backed Markdown summary of the probe results."""
    agg = report["aggregate"]
    repos = report["repositories"]
    lines: list[str] = []

    lines.append("# Offline Zero-Checkout Longitudinal Churn Corpus Probe")
    lines.append("")
    lines.append(f"- **Generated (UTC):** `{report['generated_at_utc']}`")
    lines.append(f"- **Repositories probed:** `{len(repos)}` (strictly read-only, zero checkouts)")
    lines.append(
        f"- **Checkpoints:** `T0=HEAD-{report['config']['checkpoint_days'][0]}d`, "
        + ", ".join(f"`T{i}=HEAD-{d}d`" for i, d in enumerate(report["config"]["checkpoint_days"][1:], 1))
        + f" (lookback `{report['config']['lookback_days']}d`, forward `{report['config']['forward_days']}d`, cap `{report['config']['max_count']}`)"
    )
    lines.append(f"- **Overall verdict:** **{agg['overall_verdict']}**")
    lines.append("")

    # Promotion gate table
    lines.append("## Promotion Gate Verdict")
    lines.append("")
    lines.append(
        "Promotion bar: `>= 10.0%` combined forward-prediction lift (P@10 & R@10) across `>= 75%` of evaluated repo styles **AND** `< 1.00 s` on `apps/ruff` for the candidate's required git log mode."
    )
    lines.append("")
    lines.append("| Candidate | Git Mode | Styles Passing Lift | Global P@10 Lift | Global R@10 Lift | Global Combined Lift | `apps/ruff` 180d | `apps/ruff` 5k | Verdict | Reasons |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for cand in CANDIDATE_MODELS:
        g = agg["promotion_gate"][cand]
        gl = agg["global"]["lifts_vs_baseline"][cand]
        lines.append(
            f"| `{cand}` | `{g['required_git_mode']}` | "
            f"{g['styles_passing_lift']}/{g['styles_evaluated']} ({g['style_pass_fraction']*100:.1f}%) | "
            f"{_fmt_signed(gl['precision_lift_pct'])} | "
            f"{_fmt_signed(gl['recall_lift_pct'])} | "
            f"{_fmt_signed(gl['combined_lift_pct'])} | "
            f"{_fmt_opt(g['apps_ruff_180d_s'], '.3f', 's')} | "
            f"{_fmt_opt(g['apps_ruff_5000_s'], '.3f', 's')} | "
            f"**{g['verdict']}** | {'; '.join(g['reasons'])} |"
        )
    lines.append("")

    # apps/ruff latency comparison
    ruff = agg.get("apps_ruff_latency")
    if ruff:
        lines.append("## `apps/ruff` Wall-Clock Latency")
        lines.append("")
        lines.append("| Pass Scope | `--name-only` | `--numstat` | Slowdown Ratio | `--name-only` Bytes | `--numstat` Bytes |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        lines.append(
            f"| Production 180d (`--since=@HEAD-180d`) | `{ruff['name_only_180d_s']:.3f}s` | "
            f"`{ruff['numstat_180d_s']:.3f}s` | `{ruff['numstat_vs_name_only_180d_ratio']:.2f}x` | "
            f"{ruff['name_only_180d_bytes']:,} | {ruff['numstat_180d_bytes']:,} |"
        )
        lines.append(
            f"| Longitudinal 5,000 commits | `{ruff['name_only_5000_s']:.3f}s` | "
            f"`{ruff['numstat_5000_s']:.3f}s` | `{ruff['numstat_vs_name_only_5000_ratio']:.2f}x` | "
            f"{ruff['name_only_5000_bytes']:,} | {ruff['numstat_5000_bytes']:,} |"
        )
        lines.append("")

    # Aggregate lift by repo style
    lines.append("## Aggregate Forward Prediction by Repo Style")
    lines.append("")
    lines.append("| Repo Style | Eval CPs | Baseline P@10 / R@10 | `numstat_rework` P@10 / R@10 (Lift) | `eb_bug_ratio` P@10 / R@10 (Lift) |")
    lines.append("| --- | --- | --- | --- | --- |")
    for style, sdata in sorted(agg["styles"].items()):
        bm = sdata["model_means"]["name_only_dual_clock"]
        nm = sdata["model_means"]["numstat_rework"]
        em = sdata["model_means"]["eb_bug_ratio"]
        nl = sdata["lifts_vs_baseline"]["numstat_rework"]
        el = sdata["lifts_vs_baseline"]["eb_bug_ratio"]
        lines.append(
            f"| `{style}` | {sdata['evaluated_checkpoints']} | "
            f"{_fmt_opt(bm['mean_precision_at_10'])} / {_fmt_opt(bm['mean_recall_at_10'])} | "
            f"{_fmt_opt(nm['mean_precision_at_10'])} / {_fmt_opt(nm['mean_recall_at_10'])} ({_fmt_signed(nl['combined_lift_pct'])}) | "
            f"{_fmt_opt(em['mean_precision_at_10'])} / {_fmt_opt(em['mean_recall_at_10'])} ({_fmt_signed(el['combined_lift_pct'])}) |"
        )
    gm = agg["global"]["model_means"]
    gl_n = agg["global"]["lifts_vs_baseline"]["numstat_rework"]
    gl_e = agg["global"]["lifts_vs_baseline"]["eb_bug_ratio"]
    lines.append(
        f"| **ALL (pooled)** | **{agg['global']['evaluated_checkpoints']}** | "
        f"**{_fmt_opt(gm['name_only_dual_clock']['mean_precision_at_10'])} / {_fmt_opt(gm['name_only_dual_clock']['mean_recall_at_10'])}** | "
        f"**{_fmt_opt(gm['numstat_rework']['mean_precision_at_10'])} / {_fmt_opt(gm['numstat_rework']['mean_recall_at_10'])} ({_fmt_signed(gl_n['combined_lift_pct'])})** | "
        f"**{_fmt_opt(gm['eb_bug_ratio']['mean_precision_at_10'])} / {_fmt_opt(gm['eb_bug_ratio']['mean_recall_at_10'])} ({_fmt_signed(gl_e['combined_lift_pct'])})** |"
    )
    lines.append("")

    # Cooldown and bulk-sweep summary by style
    lines.append("## Cooldown & Bulk-Sweep Immunity by Repo Style")
    lines.append("")
    lines.append("| Repo Style | Model | Median Rank Drop (Cooldown) | Median Score Decay | Sweep Spearman rho | Sweep Top-10 Overlap |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for style, sdata in sorted(agg["styles"].items()):
        for m in MODELS:
            cd = sdata["cooldown"][m]
            sw = sdata["sweep_immunity"][m]
            lines.append(
                f"| `{style}` | `{m}` | {_fmt_opt(cd['median_rank_drop'], '+.1f')} | "
                f"{_fmt_opt(cd['median_score_decay_ratio'], '.3f')} | "
                f"{_fmt_opt(sw['mean_spearman_rho'], '.4f')} | "
                f"{_fmt_opt(sw['mean_top10_overlap'], '.3f')} |"
            )
    lines.append("")

    # Per-repo breakdown
    lines.append("## Per-Repository Results")
    lines.append("")
    lines.append("| Repo | Style | Commits (5k) | Bugfix Rate | Eval CPs | Base P@10/R@10 | Numstat Lift | EB Lift | Cooldown Med Drop (Base) | Sweep rho (Base/NS/EB) | 180d Latency (NO/NS) |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for r in repos:
        fp = r["forward_prediction"]
        bm = fp["model_means"]["name_only_dual_clock"]
        nl = fp["lifts_vs_baseline"]["numstat_rework"]["combined_lift_pct"]
        el = fp["lifts_vs_baseline"]["eb_bug_ratio"]["combined_lift_pct"]
        cd_b = r["post_refactor_cooldown"]["name_only_dual_clock"]["median_rank_drop"]
        sw = r["bulk_sweep_immunity"]
        lat = r["latency"]
        lines.append(
            f"| `{r['name']}` | `{r['style']}` | {r['commits_parsed_numstat']} | "
            f"{r['bugfix_rate']*100:.1f}% | {fp['evaluated_checkpoints']}/{fp['total_checkpoints']} | "
            f"{_fmt_opt(bm['mean_precision_at_10'])}/{_fmt_opt(bm['mean_recall_at_10'])} | "
            f"{_fmt_signed(nl)} | {_fmt_signed(el)} | "
            f"{_fmt_opt(cd_b, '+.1f')} | "
            f"{_fmt_opt(sw['name_only_dual_clock']['spearman_rho'], '.4f')}/"
            f"{_fmt_opt(sw['numstat_rework']['spearman_rho'], '.4f')}/"
            f"{_fmt_opt(sw['eb_bug_ratio']['spearman_rho'], '.4f')} | "
            f"{lat['name_only_180d_s']:.3f}s/{lat['numstat_180d_s']:.3f}s |"
        )
    lines.append("")
    return "\n".join(lines)


def build_default_repo_specs(
    script_root: Path,
    corpus_root: Path,
    include_local_extras: bool = True,
    extra_args: Sequence[str] = (),
) -> list[RepoSpec]:
    specs: list[RepoSpec] = []
    for name, rel_path, style in DEFAULT_CORPUS_REPOS:
        p = (corpus_root / rel_path).resolve()
        if p.is_dir():
            specs.append(RepoSpec(name=name, path=p, style=style))

    if include_local_extras:
        hr_path = script_root.resolve()
        if hr_path.is_dir():
            specs.append(RepoSpec(name="heuristic-rs", path=hr_path, style="high_tempo_agentic"))

    for item in extra_args:
        if "=" in item:
            name, raw_path = item.split("=", 1)
            path = Path(raw_path).resolve()
        else:
            path = Path(item).resolve()
            name = path.name
        specs.append(RepoSpec(name=name, path=path, style="auto"))
    return specs


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    script_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Run the offline zero-checkout longitudinal churn corpus probe."
    )
    parser.add_argument(
        "--corpus-root",
        type=Path,
        default=script_root.parent / "heuristic-rs-corpus",
        help="Path to heuristic-rs-corpus (default: ../heuristic-rs-corpus).",
    )
    parser.add_argument(
        "--extra-repo",
        action="append",
        default=[],
        help="Additional read-only repo (PATH or NAME=PATH); may be repeated.",
    )
    parser.add_argument(
        "--no-default-extras",
        action="store_true",
        help="Do not automatically include the local repository root.",
    )
    parser.add_argument(
        "--checkpoint-days",
        default="90,60,30",
        help="Comma-separated checkpoint offsets in days before HEAD (default: 90,60,30).",
    )
    parser.add_argument(
        "--lookback-days",
        type=int,
        default=180,
        help="Lookback window in days at each checkpoint (default: 180).",
    )
    parser.add_argument(
        "--forward-days",
        type=int,
        default=30,
        help="Forward ground-truth window in days after each checkpoint (default: 30).",
    )
    parser.add_argument(
        "--max-count",
        type=int,
        default=5000,
        help="Maximum non-merge commits read per repo (default: 5000).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Optional path to write full JSON results.",
    )
    parser.add_argument(
        "--md-out",
        type=Path,
        default=None,
        help="Optional path to write Markdown summary.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    script_root = Path(__file__).resolve().parent.parent
    checkpoint_days = tuple(int(x.strip()) for x in args.checkpoint_days.split(",") if x.strip())
    if not checkpoint_days:
        raise ValueError("checkpoint-days must contain at least one integer offset")

    specs = build_default_repo_specs(
        script_root=script_root,
        corpus_root=args.corpus_root,
        include_local_extras=not args.no_default_extras,
        extra_args=args.extra_repo,
    )
    if not specs:
        raise RuntimeError(f"no repositories found under {args.corpus_root}")

    repo_results: list[dict[str, Any]] = []
    for spec in specs:
        res = probe_repository(
            spec,
            checkpoint_days=checkpoint_days,
            lookback_days=args.lookback_days,
            forward_days=args.forward_days,
            max_count=args.max_count,
        )
        repo_results.append(res)

    aggregate = aggregate_by_style_and_evaluate_gate(repo_results)
    report: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": dt.datetime.now(tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "config": {
            "checkpoint_days": list(checkpoint_days),
            "lookback_days": args.lookback_days,
            "forward_days": args.forward_days,
            "max_count": args.max_count,
            "lift_gate_pct": LIFT_GATE_PCT,
            "style_coverage_gate": STYLE_COVERAGE_GATE,
            "ruff_latency_gate_seconds": RUFF_LATENCY_GATE_SECONDS,
        },
        "repositories": repo_results,
        "aggregate": aggregate,
    }

    md = render_markdown_summary(report)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.md_out is not None:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md + "\n", encoding="utf-8")

    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
