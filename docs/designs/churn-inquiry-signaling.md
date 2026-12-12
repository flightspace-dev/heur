# Single-Pass Churn Inquiry Signaling for `heur`

*   **Author:** Aeron
*   **Status:** Proposed (Revision 3 — Verification Review Resolved)
*   **Date:** 2026-12-11

--------------------------------------------------------------------------------

## Overview

`heur` provides stable-Rust static telemetry (`T0`/`T1`), optional nightly HIR checks (`T2`), and ungated Diagnostic Shape rankings to help reviewers and coding agents focus maintenance work where structural issues create ongoing change cost. This design replaces `heur`'s fragmented, slow, and partially dead git-churn pipeline with a single, typed, strictly advisory churn inquiry signal built on three architectural principles: delete unused and split-brain code first, ship only complexity proven by falsifiable offline evaluation, and keep Layer A strictly immutable raw observations while computing all decay curves, thresholds, and rankings statelessly in Layer B.

An offline zero-checkout longitudinal corpus probe across 16 Rust repositories and 33 historical checkpoints settled the metric-complexity gate with verdict **`KEEP_BASELINE_ONLY`**: both `--numstat` replacement ratios and Empirical-Bayes bug-to-churn ratios failed the forward-prediction lift bar (`-1.14%` and `-5.05%` pooled lift respectively), and `--numstat` failed the latency bar (`4.370 s` vs. `0.346 s` for `--name-only` on `apps/ruff`). Accordingly, this design ships the single-pass bounded `--name-only` collector and a pure raw-touch Layer A contract that lets Layer B execute the exact continuous dual-clock exponential formula validated by the probe.

## The Problem

When reviewing a large Rust workspace, static size and nesting checks alone cannot tell a reviewer whether a large file is stable legacy code that nobody touches or an active defect magnet absorbing repeated fixes every week. Equally, a historically troubled file that was refactored and stabilized should cool down over time instead of remaining pinned at the top of review lists for half a year.

`heur-core` currently fails to answer this inquiry for four structural reasons:

1. **Split-brain formulas and discarded work:** Multiple incompatible churn paths coexist in `heur-core`. One path (`rank_hotspots` / `Metrics.hotspots_by_churn`) is unreachable from the v2 CLI, while the library triage adapter (`metrics::triage::lanes::apply_churn`, not currently invoked by the v2 CLI) runs a separate formula (`(1 + commits_90d).ln() * (1 + lines_changed_90d).ln()`). Meanwhile, the sole live v2 CLI producer invokes a three-pass `git log --numstat` collector (`30d`, `90d`, `180d`) that computes nine fields per file, discards eight of them, and writes a single flat `commits_180d` integer into untyped JSON (`metrics_snapshot["per_file_churn"]`).
2. **Distorted signals across repository tempos and commit styles:** Using flat 180-day counts conflates past-quarter architecture work with current rework — especially on high-tempo repositories (such as a 4,300-commit longitudinal high-tempo Rust repository with dozens of bulk sweeps touching `>= 50` files). Deleted and split files remain in `per_file_churn`, and keyword-only bugfix matching (`fix`, `bug`, `revert`, `regression`, `hotfix`) degrades silently on squash merges, ticket-ID subjects, and non-English logs.
3. **Silent failure and zero explainability:** Git failures print to stderr without recording `GitUnavailable` in the ledger; the human lens ignores `churn_caveat` altogether; running from a workspace subdirectory or symlinked path mismatches repository-root paths and silently defaults churn to `0`; unparseable commit timestamps default to `HEAD` time (maximum recency); and Layer B prints weighted hotspot ranks without showing why a file ranked high or dropped off.
4. **Excessive I/O latency:** Measured on `apps/ruff` (`18,209` commits; `2,895` in 180d), a single 180-day `--numstat` pass takes `4.370 s` (`12.64x` slower than the `0.346 s` single-pass `--name-only` scan), and the current three-pass `--numstat` collector multiplies that cost across three sequential walks.

## Goals

*   **Single home for churn:** Delete dead v1 churn code (`ChurnHotspot`, `structural_hotspot`, `rank_hotspots`, `ChurnHotspot.churn_adjusted_hotspot`, `Metrics.hotspots_by_churn`, `Metrics::with_churn`, `FileChurn`, `ChurnIndex`, `BUG_CACHE_TAU_DAYS`, `detect_caveat`, and now-dead `is_zero`) and rewire the library triage adapter (`metrics::triage::lanes::apply_churn`) onto the single canonical `ChurnInquiry` producer and stateless `active_mass()` helper so `heur-core` maintains one churn owner and formula.
*   **Strict Layer A / Layer B separation:** Persist strictly raw integer counts and bounded raw per-file touch tuples (`[age_secs, commit_lag, files_touched]`) in Layer A (`metrics_snapshot.churn_inquiry`). Persist zero floats, zero `1 / sqrt(n)` weights, zero decay constants, and zero classification thresholds in Layer A; compute recency decay, activity classification (`Active` vs. `Cooling`), and hotspot weights statelessly in Layer B.
*   **Current vs. stabilized separation without false cooldowns:** Distinguish actively churning files from historically noisy files that have stabilized across both low-cadence libraries and high-tempo repositories, dampen high-fanout bulk sweeps (`cargo fmt`, mass migrations), classify normal multi-file commits today (e.g., 5 files) as `Active`, and guarantee that a historically hot file absorbing recent focused commits classifies `Active` immediately.
*   **Fast, bounded, reliable collection:** Collapse three `git log --numstat` passes into one streamed, 180-day-bounded `--name-only` pass using `std`-only pipe/timeout handling (`< 0.5 s` target on `apps/ruff`, `5 s` wall-clock timeout, `5,000`-commit cap, `4 KiB` bounded stderr drain).
*   **Zero silent failures and full explainability:** Persist a typed `ChurnReceipt` in Layer A recording collection state (`Measured`, `Degraded`, or `Failed`), integrity counters, and factual caveats (`GitUnavailable`, `ShallowHistory`, `NoRows`, `Truncated`, and volume-floored `LowClassificationConfidence` with exact denominators); resolve subdirectory and symlinked paths accurately against `cache.workspace_root()`; intersect strictly with production-scanned live files (`telemetry.sloc_index`); and surface caveats in Layer B.
*   **Respect Layer B budgets and Two-Plane isolation:** Keep churn strictly advisory and ungated across every consumer (at most `1` dedicated churn caveat line plus inline hotspot tags inside the `35`-line default `pretty` cap; full decomposition in `--verbose` and `json`; inline recency suffix on existing invariant findings only in `fix-plan`; zero churn bytes in `agent-json`; zero impact on `heur gate` verdicts, exit codes, audit deltas, or `sarif`).

## Non-Goals

*   **Gating merges or scoring agents on churn:** Churn never affects `heur gate` verdicts, exit codes, `BaselineV2`, or `--require-improvement`.
*   **`--numstat` line-turnover ratios or Empirical-Bayes bug-ratio weighting:** Empirically rejected by the 16-repository longitudinal corpus probe (`KEEP_BASELINE_ONLY`; see Resolved Decisions and Alternatives Considered).
*   **Rename tracking (`-M`) across moved files:** Explicitly deferred out of this release; the collector disables rename detection to keep `--name-only` scans fast and predictable.
*   **SARIF alerts, `agent-json` payloads, or standalone `fix-plan` tasks:** Churn is an inquiry cue, not a proven defect; `sarif` and `agent-json` remain strictly Invariant-only and `fix-plan` emits tasks only for required invariant fixes.
*   **User-tunable churn config in `.heur/policy.toml` or `.heur/domain.toml`:** No new TOML schema knobs or policy weights are added.
*   **Network calls, external issue trackers, or prescriptive commit-message linting:** `heur` operates offline using local git history only and reports classifier coverage limits factually rather than enforcing commit conventions.
*   **Churn collection in `--tier T0`-only runs:** Churn attaches to `T1` telemetry (`build_metrics_snapshot`); `--tier T0 --with-churn` remains a no-op and emits a one-line stderr warning mirroring `--clippy` without `T1`.
*   **Modifying frozen corpus expectations:** `scripts/verify_corpus_expectations.py` and frozen `test/` / `apps/` expectations remain untouched.

## Resolved Decisions

*   **Empirical Complexity Gate — RESOLVED: `KEEP_BASELINE_ONLY`.**
    The standalone zero-checkout longitudinal probe (`scripts/probe_churn_corpus.py`) evaluated 16 Rust repositories across 33 historical checkpoints (`C0 = HEAD-90d`, `C1 = HEAD-60d`, `C2 = HEAD-30d`, `180d` lookback, `30d` forward window, `5,000`-commit cap). Forward ground truth over `(C, C + 30d]` marked files receiving `>= 2` focused touches (`n_files < 50`) or `>= 1` focused bugfix touch so ticket-ID and non-English logs were evaluated non-circularly. Promotion required `>= 10.0%` relative combined forward-prediction lift (Precision@10 and Recall@10) across `>= 75%` of repo styles and `< 1.00 s` wall-clock latency on `apps/ruff`:

    | Candidate | Git Mode | Styles Passing Lift | Pooled P@10 Lift | Pooled R@10 Lift | Pooled Combined Lift | `apps/ruff` 180d | Verdict |
    | --- | --- | --- | --- | --- | --- | --- | --- |
    | `name_only_dual_clock` (baseline) | `--name-only` | — | `0.365` (abs) | `0.195` (abs) | — | `0.346 s` | **KEEP** |
    | `numstat_rework` | `--numstat` | `0/4 (0.0%)` | `-1.66%` | `-0.61%` | `-1.14%` | `4.370 s` | **REJECT** |
    | `eb_bug_ratio` | `--name-only` | `0/4 (0.0%)` | `-6.64%` | `-3.47%` | `-5.05%` | `0.346 s` | **REJECT** |

    The `name_only_dual_clock` continuous exponential baseline (`sum((1/sqrt(n_files)) * exp(-age_days / 14) * exp(-lag_k / 100))`) also demonstrated post-refactor cooldown (median rank drop `+267.5` on `high_tempo_agentic`, `+401.5` on `squash_app_monorepo`) and Top-10 sweep stability (`1.000` Top-10 overlap on 3 of 4 styles, `0.900` on `linear_subsystem_library`; note that full-rank Spearman rho under a synthetic 500-file sweep drops to `0.4655` on `squash_app_monorepo` and `0.0037` on `apps/typst` due to low-rank tail re-ordering, while Top-10 hotspots stay stable). Neither `--numstat` nor Empirical-Bayes shrinkage ships in this design.
*   **Wire compatibility strategy:** `LEDGER_SCHEMA_VERSION` remains `2`. Churn observations are added under `metrics_snapshot.churn_inquiry` (no `"churn"` key is added, avoiding collision with legacy reader paths), while `metrics_snapshot.per_file_churn` remains live-filtered 180-day commit counts (`u64`) and `metrics_snapshot.churn_caveat` remains the closed 3-variant legacy enum.
*   **Crate SemVer target (`0.2.0`):** Deleting the 11 dead `pub` churn symbols, changing `pub fn compute_triage` / `lanes::compute` to `Option<&ChurnInquiry>`, and adding fields to `pub struct RankedDiagnosticHotspot` is a pre-1.0 breaking library change in `heur_core`; accordingly, this change ships as **`heur 0.2.0`** (clean deletion with zero deprecated shims) while CLI flags, `.heur/` configs, and `LEDGER_SCHEMA_VERSION = 2` remain 100% backward compatible.
*   **`agent-json` isolation:** `--format agent-json` omits churn completely so zero bytes are consumed from its `32 KiB` summary cap and automated agent loops remain isolated from advisory churn signals.

## Critical User Journeys (CUJs)

### CUJ 1: Reviewer Separates Active Churn from Stabilized Historical Debt

*   **Given**: A Rust repository with months of git history containing (a) a large module that churned heavily 45–120 days ago, was refactored, and has been quiet for over 30 days, (b) a historically active module that just absorbed 2 focused edits today, (c) a module modified today in a normal 5-file feature commit, and (d) a recent 500-file `cargo fmt` sweep.
*   **When**: The reviewer runs `heur scan --with-churn` (default `pretty`) and then `heur scan --with-churn --verbose`.
*   **Then**:
    *   Default `pretty` stays within `<= 35` lines, classifies both the recently edited module and the 5-file feature commit as active (`[churn: N/30d]`) — never misclassifying either as cooling — marks the stabilized module `[cooling]`, does not inflate untouched files from the 500-file `cargo fmt` sweep, and avoids colliding with the existing `[active]` percentile marker.
    *   `--verbose` shows the `Churn Receipt` summary, per-hotspot score decomposition (`raw_pressure`, `active_mass`, `churn_weight`, touched multiplier, cohort size `n`), up to `3` recent commit pointers (`short_sha`, `age_days`, `files_touched`), and up to `3` top actively churning files that carry no Diagnostic Shape items.

### CUJ 2: Scanning a Shallow Clone, Subdirectory, Symlinked Path, Empty Repo, or Non-Git Tree

*   **Given**: A repository checked out as a shallow CI clone (`--depth 50`), a workspace invoked from a subdirectory or through a symlinked path (such as macOS `/var` -> `/private/var`), a newly initialized repository with an unborn `HEAD`, or a source archive with no `.git` directory.
*   **When**: A user or pipeline runs `heur scan --with-churn` (`pretty` and `--format json`).
*   **Then**:
    *   In a subdirectory, submodule, or symlinked workspace path, paths resolve relative to `cache.workspace_root()` via Git's repo-relative prefix and match live scanned files without silently falling back to `0`, while repo-wide formatting sweeps spanning sibling crates still attenuate `n_files(c)` properly.
    *   An unborn/empty `HEAD` records `Measured` with `NoRows` rather than `GitUnavailable`.
    *   On a shallow clone, missing git repo, failed git command, or timeout/commit-cap truncation, Layer A records a typed `ChurnReceipt` with exact caveats, and default `pretty` renders at most `1` caveat line (using high display priority for `Failed`, `Truncated`, and `ShallowHistory` so failing gates do not evict it).
    *   Deleted or out-of-workspace paths never appear in `churn_inquiry.files` or `per_file_churn`.

### CUJ 3: Maintainer Inspects Degraded Commit Classification

*   **Given**: A high-volume repository (`commits_scanned >= 50`) whose commits use ticket-ID subjects (`ENG-412`) or non-English logs that rarely match English bugfix tokens.
*   **When**: A maintainer runs `heur scan --with-churn --format json` (and `--verbose`).
*   **Then**:
    *   Primary churn ranking and active/cooling cues remain functional because they do not depend on commit-subject keywords.
    *   `ChurnReceipt` records exact classifier denominators (`commits_scanned`, `bugfix_matched_commits`, `bugfix_rate`, `history_span_days`) and emits a factual `LowClassificationConfidence` caveat when the Laplace-smoothed match rate falls below floor (`(bugfix_matched_commits + 1) / (commits_scanned + 2) < 0.04`), without a fragile `0/50` vs. `1/50` cliff.
    *   Low-volume repositories (`commits_scanned < 50`) do not emit false confidence caveats.

## Technical Plan (Architecture)

### Architecture Overview and Data Flow

Churn collection moves into a single canonical producer in `metrics::churn`, producing strictly raw observations for Layer A (`ObservationLedger` v2). Layer B lenses and the library triage adapter read `ChurnInquiry` and invoke shared stateless helpers in `metrics::churn` to compute continuous dual-clock recency mass and activity classification, guaranteeing one formula across the codebase while keeping Layer A free of floats, mutable weights, and display thresholds.

```text
  Git repo metadata (single rev-parse probe + unborn-HEAD check + HEAD anchor)
  Single 180d-bounded non-merge --name-only NUL-delimited log walk (-- ':(top)*.rs')
    (5 s wall-clock deadline, 5,000-commit cap, 4 KiB bounded stderr)
                           │
                           ▼
            ┌───────────────────────────────────────────┐
            │ metrics::churn (single canonical owner)   │
            │  • strip repo prefix, intersect live      │
            │    production-scanned files (sloc_index)  │
            │  • raw 30d/180d & bugfix integer counts   │
            │  • <= 64 raw touches [age_s, lag, n_files]│
            │  • <= 3 recent commit pointers (12-hex)   │
            │  • stateless Layer B helpers:             │
            │    active_mass() & classify_activity()    │
            └────────────────────┬──────────────────────┘
                                 │ ChurnInquiry (Layer A raw facts only)
                                 ▼
            ┌───────────────────────────────────────────┐
            │ Layer A metrics_snapshot (v2 additive)    │
            │  • churn_inquiry   (new canonical object) │
            │  • per_file_churn  (live commits_180d u64)│
            │  • churn_caveat    (legacy 3-variant)     │
            └─────┬──────────────────┬──────────────────┘
                  │                  │
         ┌────────▼────────┐  ┌──────▼──────────────────────────┐
         │ Human Lens      │  │ Other Consumers                 │
         │ • pretty <=35L  │  │ • fix-plan: inline suffix on    │
         │   (<=1 caveat L │  │   existing invariant findings   │
         │    + inline cue)│  │ • library triage: rewired onto  │
         │ • --verbose full│  │   shared active_mass() helper   │
         │ • json verbatim │  │ • agent-json: omitted (0 bytes) │
         └─────────────────┘  │ • sarif & gate: strictly excluded│
                              └─────────────────────────────────┘
```

### 1. Single-Pass Bounded Git Collector

The three sequential `--numstat` walks (`30d`, `90d`, `180d`) are replaced by one streamed, 180-day-bounded `--name-only` pass with rename detection disabled:

*   **Symlink-safe root and prefix resolution:** Query Git from `cache.workspace_root()` (matching `telemetry.sloc_index`, never invocation cwd or `--semantic-source-root`) for its repo-relative prefix, normalizing any non-empty prefix to forward slashes ending in `/` (with canonicalized path fallback when needed). Use repo-wide Rust pathspec `-- ':(top)*.rs'` so repo-wide formatting sweeps spanning sibling crates still attenuate `n_files(c)` properly.
*   **Unborn `HEAD` and deterministic anchoring:** Distinguish an initialized work tree with an unborn `HEAD` (`Measured` + `NoRows`) from bare/invalid repositories or unavailable Git (`Failed` + `GitUnavailable`). For valid `HEAD`, anchor all window boundaries strictly to `HEAD`'s committer timestamp (`%ct`) so rescanning a pinned commit is deterministic regardless of wall-clock date.
*   **180-day window and latency guard:** Bound the `git log` traversal with `--since` plus a 14-day clock-skew buffer (`head_time - (180 + 14) * 86_400`) and enforce the exact inclusive `age_secs <= 180 * 86_400` cutoff in Rust. Avoid `--since-as-filter`, which walks full history to the root commit (`1.058 s` on `apps/ruff`, 2.17x slower than `--since` at `0.487 s` and failing the `< 0.5 s` target).
*   **Unambiguous NUL framing and non-UTF-8 tolerance:** Emit NUL-delimited commit headers and `-z --name-only` paths, stripping the trailing `\0`, the single Git-inserted separator `\n` before the first path token of each commit, and empty inter-commit NUL tokens, and decoding paths lossily so filenames containing newlines or non-UTF-8 bytes never corrupt parsing.
*   **Bounded execution and deterministic degradation:** Enforce a `5 s` wall-clock timeout, a `5,000`-commit cap, and a `4 KiB` stderr cap. On hitting commit `5,001`, flag `Truncated(MaxCommits)` (`Degraded`) and drain stdout to EOF so Git exits cleanly without `SIGPIPE`. On `5 s` timeout, kill/reap Git and **discard partial `files`** (`Degraded` + `[Truncated(Timeout), NoRows]`) so `files` and `per_file_churn` are never load-dependent. On spawn, probe, or mid-stream non-zero exit errors, discard partial `files` and emit `Failed` + `GitUnavailable`.
*   **Integrity accounting and live intersection:**
    *   Unparseable `%ct` timestamps skip the commit and increment `invalid_timestamp_commits` (without incrementing `commits_scanned` or commit lag `k_c`).
    *   Future-skewed timestamps (`commit_time > head_time`) clamp `age_secs` to `0` and increment `clock_skew_commits`.
    *   Shallow-repository probe errors surface as `Failed` + `GitUnavailable` instead of silently returning `false`.
    *   Paths are intersected strictly against production-scanned Rust files (`telemetry.sloc_index`); deleted, non-production, or out-of-workspace `.rs` paths increment `unmatched_churn_paths` and never enter `files` or `per_file_churn`. (Sibling-crate `.rs` commits in a monorepo count toward repo-wide `n_files(c)`, `commits_scanned`, `k_c`, and the `5,000`-commit cap.)

### 2. Layer A Raw Touch Observations vs. Layer B Stateless Scoring

Layer A persists zero floats, zero decay constants, zero `1 / sqrt(n)` weights, and zero classification thresholds. Instead, Layer A records bounded raw per-file touch tuples and exact integer counts, and Layer B computes the exact probe-validated continuous dual-clock exponential score statelessly.

*   **Layer A raw per-file observations (live production-scanned files with `commits_180d >= 1` only; zero-commit live files are omitted):**
    *   **Exact integer counts:** `commits_30d`, `commits_180d`, `bugfix_commits_30d`, `bugfix_commits_180d` (inclusive `age_secs <= 30 * 86_400` and `<= 180 * 86_400`). Keeping `commits_30d` explicit preserves exact `[churn: N/30d]` display even on hyper-active files exceeding `64` commits in 30 days.
    *   **Bounded raw touches (`touches: Vec<[u32; 3]>`):** Up to `64` most recent touches within the 180-day window in newest-first log order, each stored as `[age_secs, commit_lag, files_touched]`, where `age_secs` is clamped `>= 0`, `commit_lag` (`k_c`) is the 0-based ordinal index of valid scanned commits from `HEAD`, and `files_touched` (`n_files(c)`) is the count of unique `.rs` paths touched by commit `c` before live-workspace intersection. For typical 1–5 commit files this serializes to ~40–70 bytes; at the 64-touch cap, touch #65 has `commit_lag >= 64` and `exp(-64/100)` decay tail bounded cleanly.
        *   *Scope tradeoff:* Retaining `-- ':(top)*.rs'` keeps 180-day scans `< 0.5 s` on `apps/ruff`; polyglot sweeps touching hundreds of non-Rust files and one `.rs` file are not attenuated by non-Rust paths.
    *   **Recent commit pointers:** Up to `3` newest-first `CommitPointer` entries (`short_sha` 12 hex chars, `age_days`, `files_touched`).
    *   **Secondary subject-marker channel:** Match bugfix subjects using word-boundary ASCII token matching (`fix`, `bug`, `revert`, `regression`, `hotfix`; note that `"fixup!"` does **not** match because `"u"` is ASCII alphabetic). Store repo-level denominators (`commits_scanned`, `bugfix_matched_commits`, raw `bugfix_rate`) on `ChurnReceipt`, and emit `LowClassificationConfidence` (carrying the same raw `bugfix_rate`) only when `commits_scanned >= 50` and the Laplace-smoothed rate `(bugfix_matched_commits + 1) / (commits_scanned + 2) < 0.04`. Across the 16-repo probe's longitudinal walks (`<= 5,000` commits), the lowest English corpus bugfix rate observed was `5.9%` (`test/thiserror`, `29/490` commits over `2,314.6` days, silent), while low-match ticket-ID or non-English histories trigger smoothly without a `0/50` vs. `1/50` cliff.
*   **Layer B stateless dual-clock scoring and activity classification (computed in memory, never stored in Layer A):**
    *   **Continuous dual-clock recency mass (`active_mass`):** Sum over `[age_secs, lag_k, n_files]` in `entry.touches`:
        `active_mass(entry) = sum( (1.0 / sqrt(max(n_files, 1))) * exp(-(age_secs / 86_400.0) / 14.0) * exp(-lag_k / 100.0) )`
        clamping non-finite or negative values to `0.0`. This executes the **exact** continuous exponential formula validated by the 16-repo probe (`KEEP_BASELINE_ONLY`), with zero step cliffs and zero unvalidated repeat multipliers.
        *   A 1-file edit today (`age=0d, lag=0, n=1`) scores `1.000`; a normal 5-file feature commit today (`n=5`) scores `0.447`; a 500-file `cargo fmt` sweep today (`n=500`) scores `0.045`.
        *   A historically hot file (20 focused commits 45d ago at lags `200..219` -> `~0.099` residual, `Cooling`) absorbing 2 focused commits today (`lag=0, 1`) immediately jumps to `active_mass ≈ 2.089` (`Active`), outranking cooled files immediately.
        *   A file with 1 focused commit 20d ago scores `0.217` (`Active`) at lag `10` on a low-cadence library, and `0.0016` (`Cooling`) at lag `500` on a high-tempo repository.
    *   **Two-state activity classification (`Active` | `Cooling`):** Because zero-commit live files are absent from `files`, every present entry classifies statelessly as:
        *   **`Active`** iff `active_mass(entry) >= 0.15` **AND** at least one touch in `entry.touches` satisfies `age_secs <= 30 * 86_400` and `files_touched < 50`.
        *   **`Cooling`** otherwise (including files touched only by `>= 50`-file bulk sweeps, files untouched for `> 30` days, or edits cooled below `0.15` by high commit lag). Because `1 / sqrt(5) = 0.447 >= 0.15` while `1 / sqrt(50) = 0.141 < 0.15`, normal multi-file commits today classify `Active` while `>= 50`-file bulk sweeps classify `Cooling` with zero score/label inversions.

### 3. Layer A Wire Contract (`LEDGER_SCHEMA_VERSION = 2`, Additive)

`LEDGER_SCHEMA_VERSION` stays `2` and all churn additions remain strictly additive inside `metrics_snapshot`:

*   **Canonical object (`metrics_snapshot.churn_inquiry`):** Self-versioned (`schema_version = 1`) object carrying `receipt` (collection state, repo-relative `workspace_prefix` with zero host-local absolute paths, scan denominators, integrity counters, and full typed caveats) and `files` (map of normalized live production-scanned paths with `commits_180d >= 1` to raw per-file observations). The single authoritative serde schema is specified in Detailed Implementation Item 1.
*   **No `"churn"` key:** Avoids colliding with legacy reader keys.
*   **Backward-compatible `metrics_snapshot.per_file_churn`:** Retained as `Map<String, u64>` mapped to live-filtered `commits_180d` (matching existing v2 semantics so rolled-back binaries see no 180d -> 30d drop and v2 diffs stay consistent). Omitted on `Failed`; emitted as `{}` when git succeeds with `NoRows` (including `Timeout` where partial files are discarded).
*   **Backward-compatible `metrics_snapshot.churn_caveat`:** Retained as the closed 3-variant legacy `ChurnCaveat` enum, projected from `churn_inquiry.receipt.caveats` using strict precedence `GitUnavailable > ShallowHistory > NoRows` (omitted when `None`). `Truncated` and `LowClassificationConfidence` remain strictly inside `churn_inquiry.receipt.caveats` so legacy 3-variant deserializers never fail.

### 4. Layer B Consumer Routing and Strict Budgets

*   **Shared read helper:** A single `pub(crate)` deserializer in `lenses/mod.rs` reads `metrics_snapshot.churn_inquiry` (returning `None` if absent, malformed, or `schema_version != 1`) for both the human and fix-plan lenses.
*   **Human lens (`--format pretty`, default `<= 35` lines):**
    *   Prefers `metrics_snapshot.churn_inquiry` and falls back to `metrics_snapshot.per_file_churn` (and legacy `metrics_snapshot.churn_caveat`) when rendering older saved v2 ledgers.
    *   Computes `churn_weight = (1.0 + active_mass.ln_1p()) * (if touched { 1.5 } else { 1.0 })` and `final_score = raw_pressure * churn_weight`, where `touched` is membership in normalized `ledger.touched_files` (populated from `--since`). Diagnostic Shape files absent from `churn_inquiry.files` (`0` commits in 180d or `Failed`) use `active_mass = 0.0` (`churn_weight = 1.0 * touched_mult`) and render no inline churn tag.
    *   Uses at most `1` dedicated churn caveat line inside the 35-line cap when caveats are non-empty, collapsing multiple caveats by precedence `GitUnavailable > Truncated > ShallowHistory > NoRows > LowClassificationConfidence` (appending ` (+N more; run --verbose)` when more than one caveat is present): `Failed`, `Truncated`, and `ShallowHistory` emit at `High` priority so failing gates do not evict them, while `NoRows` and `LowClassificationConfidence` use `Normal` priority.
    *   Appends inline plain-English cues to existing Diagnostic Shape hotspot rows using `[churn: N/30d]` (for `Active`) or `[cooling]` (for `Cooling`), avoiding collision with the existing `[active]` percentile marker (legacy `per_file_churn` fallback rows emit no churn tag).
    *   *Scope of default hotspot list:* Diagnostic Shape ranking only ranks files carrying `DiagnosticShapeItem`s (or `fn_shapes` fallback when no shape items exist); actively churning files without structural shape issues are not injected into the default 35-line hotspot list.
*   **Human lens (`--format pretty --verbose`):**
    *   When `churn_inquiry` is present, renders a `Churn Receipt` summary block (state, history span, commits scanned, all caveats with exact denominators), expands each ranked hotspot with `raw_pressure`, `active_mass`, `churn_weight`, touched multiplier, cohort size `n`, and up to `3` recent commit pointers, and prints a compact `Active Churn Outside Shape Hotspots` section listing up to `3` top `Active` files absent from the Diagnostic Shape list (omitted if empty). When `churn_inquiry` is absent, retains existing `--verbose` formatting.
*   **Fix-plan lens (`--format fix-plan`):**
    *   Remains strictly invariant-only (`- [ ]` tasks for required fixes only). When `churn_inquiry` is present and an emitted invariant finding's file classifies as `Active`, appends an inline suffix `[active churn: N commit(s) in 30d]` after the finding ID with singular/plural agreement.
*   **Excluded consumers:** `agent-json` emits zero churn fields (`0` bytes from the `32 KiB` cap); `sarif`, `heur gate` verdicts/exit codes/audit deltas, `BaselineV2`, and `--require-improvement` remain completely decoupled from churn.

### 5. Dead Code Removal and Single-Formula Alignment

*   Delete unreachable v1 churn types, formulas, and helpers (`ChurnHotspot`, `structural_hotspot`, `rank_hotspots`, `ChurnHotspot.churn_adjusted_hotspot`, `FileChurn`, `ChurnIndex`, `BUG_CACHE_TAU_DAYS`, `detect_caveat`, dead `is_zero`, `Metrics.hotspots_by_churn`, `Metrics::with_churn`, and the lint-contract preservation hook).
*   Rewire the library triage adapter (`metrics::triage::lanes::apply_churn`) so `LANE_CHANGE_AMPLIFICATION` reads `ChurnInquiry` and derives `change_amplification` from the shared stateless `active_mass()` helper instead of maintaining a separate `(1 + commits_90d).ln() * (1 + lines_changed_90d).ln()` formula.

## Alternatives Considered

### Alternative A: Persist Precomputed Decay Masses (`fast_mass`/`slow_mass`) or 12 Cumulative Band Buckets in Layer A

*   **Pros**: Avoids running an exponential loop in Layer B.
*   **Cons**: Persisting `fast_mass`/`slow_mass` and `fast/slow >= 0.35` bakes mutable decay constants and thresholds into immutable Layer A ledgers and misclassifies historically hot files absorbing 2 fresh commits today as `cooling` (`0.24 < 0.35`). The intermediate compromise of persisting 12 cumulative calendar/lag bucket fields (`commits_*` + `focused_mass_*`, ~470 bytes/file) still leaks `1 / sqrt(n)` into Layer A, creates 15x–17.5x step cliffs, diverges from the probe-validated continuous exponential formula, and breaks normal 5-file commits under a `>= 0.5` cutoff.
*   **Reason for Rejection**: Persisting bounded raw per-file touch tuples (`touches: Vec<[u32; 3]>`, `<= 64`) keeps Layer A 100% pure integers, shrinks typical per-file JSON by ~85%, and lets Layer B execute the exact continuous exponential dual-clock formula validated by the 16-repository probe.

### Alternative B: Ship `--numstat` Replacement Ratios or Empirical-Bayes Bug Shrinkage

*   **Pros**: Attempts to weight rewrite-heavy edits (`2 * min(add, del) / (add + del)` weighting `0.5 + replacement_ratio`) and historical bugfix ratios (Empirical-Bayes shrinkage with prior strength `S = 4.0`, clamped repo prior `p_hat in [0.05, 0.95]`, fallback `0.25`) directly into churn ranking.
*   **Cons**: Empirically failed the 16-repository longitudinal probe (`scripts/probe_churn_corpus.py`): `numstat_rework` achieved `-1.14%` pooled lift (`0/4` styles passing `>= 10%`) at `4.370 s` on `apps/ruff` (`12.64x` slower than `--name-only`); `eb_bug_ratio` achieved `-5.05%` pooled lift (`0/4` styles passing).
*   **Reason for Rejection**: Rejected by empirical gate (`KEEP_BASELINE_ONLY`); neither metric clears the lift or latency bar.

### Alternative C: Retain Three `git log --numstat` Passes and Keep Divergent Triage/V1 Code

*   **Pros**: Avoids deleting legacy churn types and keeps 30d/90d/180d line-count fields.
*   **Cons**: Pays multi-second `--numstat` I/O across three sequential git walks, discards 8 of 9 fields in the live CLI path, and leaves dead and split-brain churn formulas in `heur-core`.
*   **Reason for Rejection**: Unacceptable latency overhead and maintenance drag from split-brain code.

### Alternative D: Redefine `metrics_snapshot.per_file_churn` to `commits_30d`

*   **Pros**: Exposes 30-day recency to older consumers reading `per_file_churn`.
*   **Cons**: Silently breaks `LEDGER_SCHEMA_VERSION = 2` semantics (previously `commits_90d.max(commits_180d)`), creating a silent ~6x count drop for rolled-back binaries and corrupting longitudinal v2 ledger diffs.
*   **Reason for Rejection**: Keep `per_file_churn` as live-filtered `commits_180d` (`u64`) while new readers consume `metrics_snapshot.churn_inquiry`.

### Alternative E: Prescriptive Commit-Hygiene Warnings or Hard `0/50` vs. `1/50` Rate Cliff

*   **Pros**: Flags non-conventional repositories directly with a simple `rate < 0.02` rule.
*   **Cons**: Blaming commit hygiene on ticket-ID or non-English repositories creates false warnings, and `commits_scanned >= 50 && bugfix_rate < 0.02` triggers at `0/50` (`0%`) while silencing immediately at `1/50` (`2.0%`).
*   **Reason for Rejection**: Replaced by a factual `LowClassificationConfidence` caveat using the smoothed floor `commits_scanned >= 50 && (bugfix_matched_commits + 1) / (commits_scanned + 2) < 0.04`.

### Alternative F: Include Advisory Churn in `--format agent-json` and Standalone `fix-plan` Tasks

*   **Pros**: Gives agents churn data in one call alongside remediation tasks.
*   **Cons**: Risks evicting `Deny`/`Hazard` findings from `agent-json`'s `32 KiB` cap and tempting automated agent loops to split files to manipulate churn.
*   **Reason for Rejection**: Kept `agent-json` strictly Invariant-only (`0` churn bytes) and limited `fix-plan` to optional inline suffixes on existing invariant findings.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Performance & Latency:** Single-pass streamed `--name-only` collection MUST complete in `< 0.5 s` on `apps/ruff` (`0.346 s` measured in probe; `0.487 s` live-timed with `--since`) and enforce a hard `5 s` wall-clock timeout and `5,000`-commit cap on monorepos. Memory stays `O(live_workspace_files + files_in_current_commit)` with stderr capped at `4 KiB`.
*   **Determinism & Offline Execution:** Zero network access; zero machine-local absolute paths in serialized `ChurnReceipt`; all window boundaries and ages anchor strictly to `HEAD`'s committer time (`%ct`), and timeouts discard partial `files`, so non-timed-out rescans of a pinned commit yield bit-identical `ChurnInquiry` output across machines and dates.
*   **Rollout & Backward Compatibility:** Ships as **`heur 0.2.0`** (honest pre-1.0 Cargo SemVer minor bump for deleting dead `pub` library symbols and updating `compute_triage` / `lanes::compute` / `RankedDiagnosticHotspot`, with zero deprecated shims). CLI usage, `.heur/` configs, and `LEDGER_SCHEMA_VERSION = 2` remain backward compatible: older saved v2 ledgers with only `per_file_churn` (and legacy `churn_caveat`) render via fallback in the human lens, and rolled-back binaries continue reading live-filtered `per_file_churn` (`commits_180d`) and 3-variant `churn_caveat` without deserialization errors.
*   **Anti-Gaming Isolation:** `heur gate` verdicts/exit codes/audit deltas, `BaselineV2`, `--require-improvement`, `sarif`, and `agent-json` remain decoupled from churn signals.

--------------------------------------------------------------------------------

## Additional Resources

*   Empirical corpus probe harness & unit tests (added on this branch): `scripts/probe_churn_corpus.py`, `scripts/test_probe_churn_corpus.py`
*   Corpus tier manifest (external companion repo): `../heuristic-rs-corpus/tiers.toml`
*   Existing metrics & gate reference: `README.md`, `METRICS.md`

## Future Improvements

*   **Bounded rename propagation (`-M -l200`):** Evaluate offline whether bounded rename tracking improves recall on moved modules enough to justify added git-log cost.
*   **Cross-file co-change coupling:** Separate post-`0.1.0` structural metric detecting files that repeatedly change together across crate boundaries in focused commits.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Target Files to Create/Modify

#### 1. `./crates/heur-core/src/metrics/churn.rs` (Modify)

*   **Type / Scope**: Single canonical churn collector, authoritative Layer A serde schema, stateless Layer B scoring helpers, and unit tests (`heur-core`).
*   **Authoritative Serde Schema (Layer A + Derived Layer B Enum)**:
    ```rust
    // Layer A wire types (persisted under metrics_snapshot["churn_inquiry"]):
    // Zero floats, decay constants, 1/sqrt(n) weights, or display thresholds persisted here.

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct ChurnInquiry {
      pub schema_version: u32,                           // constant 1
      pub receipt: ChurnReceipt,
      pub files: BTreeMap<String, FileChurnInquiry>,     // live production-scanned files with commits_180d >= 1 only
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct ChurnReceipt {
      pub state: ChurnCollectionState,                   // single source of failure details
      pub workspace_prefix: String,                      // repo-relative ("" or "path/"), zero host absolute paths
      pub head_sha: Option<String>,
      pub head_committer_time: Option<i64>,
      pub oldest_commit_time: Option<i64>,               // min(clamped_commit_time) in 180d window; None if commits_scanned == 0
      pub history_span_days: Option<u32>,                // oldest_commit_time.map(|t| ((head_time - t).max(0) / 86_400) as u32)
      pub is_shallow: bool,
      pub commits_scanned: u32,                          // valid parsed commits in 180d window touching >=1 .rs file
      pub invalid_timestamp_commits: u32,
      pub clock_skew_commits: u32,
      pub unmatched_churn_paths: u32,
      pub bugfix_matched_commits: u32,
      pub bugfix_rate: f64,                              // raw ratio (0.0 when commits_scanned == 0)
      pub caveats: Vec<ChurnInquiryCaveat>,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case", tag = "kind")]
    pub enum ChurnCollectionState {
      Measured,
      Degraded,
      Failed { exit_code: Option<i32>, stderr_excerpt: String },
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum TruncationReason {
      Timeout,
      MaxCommits,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case", tag = "kind")]
    pub enum ChurnInquiryCaveat {
      ShallowHistory,
      NoRows,
      GitUnavailable { reason: String },
      Truncated { reason: TruncationReason, limit_value: u64, unit: String },
      LowClassificationConfidence {
        bugfix_matched: u32,
        commits_scanned: u32,
        bugfix_rate: f64,                                // raw ratio matching ChurnReceipt.bugfix_rate
      },
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct FileChurnInquiry {                        // present iff commits_180d >= 1
      pub commits_30d: u32,                              // exact count (age_secs <= 30 * 86_400)
      pub commits_180d: u32,                             // exact count (age_secs <= 180 * 86_400)
      pub bugfix_commits_30d: u32,
      pub bugfix_commits_180d: u32,
      /// Up to 64 most recent touches in the 180d window, newest-first:
      /// `[age_secs, commit_lag, files_touched]` (age_secs clamped >= 0).
      pub touches: Vec<[u32; 3]>,
      pub recent_commits: Vec<CommitPointer>,            // <= 3 newest-first entries
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CommitPointer {
      pub short_sha: String,                             // exact 12-char prefix of %H (matching human.rs:814)
      pub age_days: u32,                                 // floor: age_secs / 86_400
      pub files_touched: u32,                            // n_files(c) for that commit
    }

    // Derived stateless Layer B / triage enum (NOT serialized on FileChurnInquiry):
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ChurnActivityState {
      Active,
      Cooling,
    }
    ```
*   **Collector Implementation (`collect_churn_inquiry(workspace_root: &Path, scanned_paths: &BTreeSet<String>) -> ChurnInquiry`)**:
    1. **Metadata & unborn-HEAD probes** (all run with `.current_dir(workspace_root)`):
       - Run one combined probe: `git rev-parse --is-inside-work-tree --show-toplevel --show-prefix --is-shallow-repository`. If the process fails or `--is-inside-work-tree != "true"`, return `Failed` + `GitUnavailable` with empty `files`. Keep `git_toplevel` as an internal local variable only (never serialized on `ChurnReceipt`). Normalize non-empty `workspace_prefix` to forward slashes with a trailing `/` (falling back to canonicalized `git_toplevel` / `workspace_root` comparison only if `--show-prefix` is empty/unavailable, preventing macOS `/var -> /private/var` symlink mismatches and `crates/heur-core` vs. `crates/heur-core-extra` prefix collisions). Propagate probe errors as `Failed` + `GitUnavailable` instead of silently returning `is_shallow = false`.
       - Resolve `HEAD` via `git show -s --format=%H%x00%ct HEAD`. If `HEAD` fails, distinguish an unborn/empty `HEAD` by checking `git symbolic-ref -q HEAD` succeeds while `git rev-parse --verify HEAD` fails (confirming an initialized branch with zero commits rather than a corrupt `HEAD` or bare repo) -> return `ChurnCollectionState::Measured`, `is_shallow`, `caveats: [ChurnInquiryCaveat::NoRows]`, empty `files`. Any other git/IO failure returns `ChurnCollectionState::Failed { exit_code, stderr_excerpt }` with `ChurnInquiryCaveat::GitUnavailable { reason }` and empty `files`.
    2. **Single bounded `std`-only `git log` pass**:
       - Spawn:
         `git log --no-merges --no-renames --name-only -z --since=@<head_time - (180 + 14) * 86400> --max-count=5001 --pretty=format:__HEUR_COMMIT__%x00%H%x00%ct%x00%s%x00 <head_sha> -- ':(top)*.rs'`
         with `.current_dir(workspace_root).stdout(Stdio::piped()).stderr(Stdio::piped())`.
         (Using `--since` with a 14-day clock-skew buffer keeps traversal `O(window)` at `< 0.5 s` on `apps/ruff`, while `-- ':(top)*.rs'` preserves repo-wide `n_files(c)` attenuation and cadence in subdirectory workspaces.)
       - Spawn a `stderr` reader thread that drains `child.stderr` to EOF while retaining at most `4096` bytes (`4 KiB`) so the stderr pipe can never fill and deadlock the child.
       - Spawn a `stdout` worker thread reading `child.stdout` via `BufReader::read_until(0, &mut buf)`:
         - Strip the trailing `0x00` delimiter byte kept by `read_until(0)`.
         - Skip empty tokens (`b""`, emitted by Git between commits under `-z`).
         - Strip at most one leading `\n` from the first path token immediately following `subject` (never blanket `.trim()`), decode paths via `String::from_utf8_lossy`, and clear `seen_commit_files` at every `__HEUR_COMMIT__` boundary.
         - On encountering the **5,001st raw commit marker** (`raw_commits_seen > 5000`), set `truncated_max_commits = true` and **continue draining `child.stdout` to EOF** (discarding bytes without accumulating) so `git` exits `0` instead of dying from `SIGPIPE` (`Failed` + `GitUnavailable`).
       - Main thread polls `child.try_wait()` on a `10 ms` interval until child exit or `Instant::now() >= start + Duration::from_secs(5)`:
         - **Timeout (`>= 5 s`):** call `let _ = child.kill(); // discarded-error-ok: best-effort kill on timeout` and `let _ = child.wait(); // discarded-error-ok: reap killed child`, join both reader threads, **discard partial `files`** (guaranteeing determinism — never persisting load-dependent partial maps), set `state = ChurnCollectionState::Degraded`, and emit caveats `[Truncated { reason: Timeout, limit_value: 5000, unit: "ms".into() }, NoRows]` (plus `ShallowHistory` if `is_shallow`).
         - **Non-zero exit / spawn error:** join both reader threads, **discard partial `files`**, set `state = ChurnCollectionState::Failed { exit_code, stderr_excerpt }`, and emit `[ChurnInquiryCaveat::GitUnavailable { reason }]`.
         - **Normal exit (`0`):** join both reader threads; if `truncated_max_commits`, append `ChurnInquiryCaveat::Truncated { reason: TruncationReason::MaxCommits, limit_value: 5000, unit: "commits".into() }`.
    3. **Per-commit accounting, integrity & state mapping**:
       - Invalid `%ct` timestamps increment `invalid_timestamp_commits` and skip the commit without incrementing `commits_scanned` or `k_c`.
       - Buffered commits older than 180 days (`head_time - commit_time > 180 * 86_400`) are skipped silently without incrementing `commits_scanned` or `k_c`.
       - Valid commits within the inclusive 180-day window (`age_secs <= 180 * 86_400`): clamp future timestamps (`commit_time > head_time`) to `clamped_time = head_time` (`age_secs = 0`) and increment `clock_skew_commits`; assign `k_c = commits_scanned`, increment `commits_scanned`, update `oldest_commit_time = min(oldest_commit_time, clamped_time)`, and count `bugfix_matched_commits` via `is_bugfix_subject`.
       - `n_files(c)` counts all unique `.rs` paths emitted for commit `c` before live-workspace filtering.
       - For each unique path in commit `c`: if `workspace_prefix` is non-empty, strip it (`strip_prefix` failure counts as `unmatched_churn_paths`); normalize via `path_identity::normalize`; intersect strictly with `scanned_paths` (non-matches increment `unmatched_churn_paths`).
       - For each matched live file: increment `commits_180d` (and `commits_30d` when `age_secs <= 30 * 86_400`), increment `bugfix_commits_180d` / `bugfix_commits_30d` when bugfix-matched, push `[age_secs.min(u32::MAX as u64) as u32, k_c, n_files]` onto `touches` if `touches.len() < 64`, and push `CommitPointer { short_sha: sha.chars().take(12).collect(), age_days: (age_secs / 86_400) as u32, files_touched: n_files }` onto `recent_commits` if `recent_commits.len() < 3`.
       - Compute `history_span_days = oldest_commit_time.map(|t| ((head_time - t).max(0) / 86_400) as u32)` and raw `bugfix_rate = if commits_scanned == 0 { 0.0 } else { bugfix_matched_commits as f64 / commits_scanned as f64 }`.
       - Fix the misleading inline `//` comment at `metrics/churn.rs:368` inside `is_bugfix_subject`: explicitly state that `"fixup!"` does **not** match as a bugfix because `"u"` is ASCII alphabetic.
       - **Caveat & state mapping:**
         - Emit `ShallowHistory` if `is_shallow`; emit `NoRows` if `files.is_empty()` and collection did not fail; emit `LowClassificationConfidence { bugfix_matched: bugfix_matched_commits, commits_scanned, bugfix_rate }` strictly when `commits_scanned >= 50 && ((bugfix_matched_commits as f64 + 1.0) / (commits_scanned as f64 + 2.0)) < 0.04`.
         - `ChurnCollectionState`: `Failed` on spawn/probe/non-zero exit; `Degraded` on `is_shallow` or `Truncated`; `Measured` otherwise.
*   **Stateless Layer B Helpers & Legacy Projection**:
    *   `pub fn active_mass(entry: &FileChurnInquiry) -> f64`:
        `entry.touches.iter().map(|&[age_secs, lag_k, n_files]| (1.0 / (n_files.max(1) as f64).sqrt()) * (-(age_secs as f64 / 86_400.0) / 14.0).exp() * (-(lag_k as f64) / 100.0).exp()).filter(|v| v.is_finite()).sum::<f64>().max(0.0)`
    *   `pub fn classify_activity(entry: &FileChurnInquiry) -> ChurnActivityState`: returns `Active` iff `active_mass(entry) >= 0.15 && entry.touches.iter().any(|&[age_secs, _, n_files]| age_secs <= 30 * 86_400 && n_files < 50)`, else `Cooling`.
    *   `ChurnInquiry::primary_legacy_caveat(&self) -> Option<ChurnCaveat>`: projects strictly onto the unchanged closed 3-variant `ChurnCaveat` (`metrics/churn.rs:58-72`) with precedence `GitUnavailable > ShallowHistory > NoRows`. `Truncated` and `LowClassificationConfidence` never project into legacy `ChurnCaveat`.
*   **Dead Symbol Deletions**:
    *   Delete `BUG_CACHE_TAU_DAYS` (`L39`), dead helper `is_zero` (`L42-44`), `is_shallow_repository` (`L87`), `detect_caveat` (`L106`) and its unit tests (`L1056-1075`), `FileChurn`, `ChurnIndex`, `ChurnHotspot` (including its `churn_adjusted_hotspot` field at `L140`), `structural_hotspot`, `rank_hotspots`, and the 3-pass `--numstat` `collect_churn` collector. Keep `ChurnCaveat` unchanged.
    *   Replace deleted tests with defect-replay unit tests covering: historically hot file (20 commits 45d ago) + 2 focused commits today classifying `Active` (`~2.09`, never `Cooling`), normal 5-file commit today (`0.447` -> `Active`), cooldown after 30d or high commit lag (`k_c = 500`), 50-file and 500-file bulk sweep attenuation (`Cooling`), subdirectory `-- ':(top)*.rs'` sibling-crate sweep attenuation & symlinked `workspace_prefix` trailing-slash normalization, filenames containing `\n` and empty NUL tokens under `-z` framing, non-UTF-8 lossy decoding, unborn/empty `HEAD` (`symbolic-ref`) -> `Measured` + `NoRows`, `GitUnavailable` receipt persistence, `Truncated(MaxCommits)` stdout-drain (no `SIGPIPE`) & `Truncated(Timeout)` partial-discard caveats, `oldest_commit_time` / `history_span_days` computation, `primary_legacy_caveat` precedence (`GitUnavailable > ShallowHistory > NoRows`, excluding `Truncated`/`LowClassificationConfidence`), `"fixup!"` non-match, `LowClassificationConfidence` smoothed floor (`< 50` silent, `0/50` and `1/50` trigger, `3/50` silent), and deterministic pinned-`HEAD` rescanning with zero host absolute paths in JSON.

#### 2. `./crates/heur-core/src/metrics/mod.rs` (Modify)

*   **Type / Scope**: Metrics container struct (`heur-core`).
*   **Proposed Changes**:
    *   Remove dead `pub hotspots_by_churn: Vec<churn::ChurnHotspot>` field and `Metrics::with_churn` builder method. Retain `pub churn_caveat: Option<churn::ChurnCaveat>`.

#### 3. `./crates/heur-core/src/lint_contracts.rs` (Modify)

*   **Type / Scope**: Internal lint contract adapter (`heur-core`).
*   **Proposed Changes**:
    *   Remove the dead `preserved_churn` / `report.metrics.hotspots_by_churn` swap block (`L437-444`).

#### 4. `./crates/heur-core/src/metrics/triage/mod.rs` & `./crates/heur-core/src/metrics/triage/lanes/mod.rs` (Modify)

*   **Type / Scope**: Library triage lane adapter (`heur-core`; library-only in v2 CLI — `cli/triage.rs` passes `&TriageMetrics::default()` to semantic analysis).
*   **Proposed Changes**:
    *   Update `compute_triage`, `compute_base_triage`, `compute_base_triage_with_comments`, and `lanes::compute` / `compute_with_comments` to accept `Option<&ChurnInquiry>` instead of `Option<&ChurnIndex>`. Clean up stale `hotspots_by_churn` doc comment at `metrics/triage/mod.rs:39`.
    *   Update `lanes/mod.rs:199` from `churn.is_some_and(|idx| !idx.is_empty())` to `churn.is_some_and(|inq| !inq.files.is_empty())` and `L217` from `churn.and_then(|idx| idx.get(&f.path))` to `churn.and_then(|inq| inq.files.get(&crate::path_identity::normalize(&f.path)))`.
    *   Rewrite `apply_churn` (`L243-268`) to replace `(1.0 + commits_90d).ln() * (1.0 + lines_changed_90d).ln()` with `raw.change_amplification = crate::metrics::churn::active_mass(entry).ln_1p()` and emit `churn_30d` (from `entry.commits_30d`), `bugfix_commits_30d` when non-zero, and a fallback `churn_180d` evidence entry when `raw.change_amplification > 0.0 && entry.commits_30d == 0` so contributing files always carry evidence.

#### 5. `./crates/heur-core/src/metrics/triage/tests.rs` (Modify)

*   **Type / Scope**: Triage unit tests (`heur-core`).
*   **Proposed Changes**:
    *   Update Slice 6 `change_amplification` tests (`L710-873`) to construct `ChurnInquiry` / `FileChurnInquiry` fixtures instead of `ChurnIndex` / `FileChurn`, updating `L811-814` from `"bugfix_commits_90d"` to `"bugfix_commits_30d"` (and verifying `"churn_30d"` and fallback `"churn_180d"` evidence).
    *   Delete the obsolete `existing_hotspots_by_churn_unchanged_by_triage` test (`L1286-1331`).

#### 6. `./crates/heur-core/src/cli/triage.rs` & `./crates/heur-core/src/cli/runner.rs` (Modify)

*   **Type / Scope**: Layer A `metrics_snapshot` builder (`heur-core`, invoked when `run_t1` is true at `cli/runner.rs:645, 843`).
*   **Proposed Changes**:
    *   In `cli/runner.rs`, emit a one-line stderr warning when `req.with_churn && !run_t1` (mirroring `cli/runner.rs:328-339` for `--clippy` without `T1`).
    *   In `cli/triage.rs::build_metrics_snapshot`, when `with_churn` is true, build `scanned_set: BTreeSet<String>` from normalized keys of `telemetry.sloc_index` (`L55-59`) and call `collect_churn_inquiry(cache.workspace_root(), &scanned_set)` (using `cache.workspace_root()` to match `telemetry.sloc_index` and `runner.rs:374,417`).
    *   Insert `metrics_snapshot["churn_inquiry"] = serde_json::to_value(&inquiry)` (never inserting a `"churn"` key).
    *   When `!matches!(inquiry.receipt.state, ChurnCollectionState::Failed { .. })`, insert backward-compatible `metrics_snapshot["per_file_churn"]` as `Map<String, u64>` mapping each live entry to `u64::from(entry.commits_180d)` (empty `{}` on `NoRows` / `Timeout`; omitted on `Failed` to match current `L110-112` behavior).
    *   When `inquiry.primary_legacy_caveat()` is `Some(caveat)`, insert `metrics_snapshot["churn_caveat"]` (including `ChurnCaveat::GitUnavailable` when git fails, removing the stderr-only silent drop at `L110-112`); omit the key when `None`.

#### 7. `./crates/heur-core/src/lenses/mod.rs` (Modify)

*   **Type / Scope**: Shared Layer B lens utilities (`heur-core`).
*   **Proposed Changes**:
    *   Add `pub(crate) fn extract_churn_inquiry(snapshot: &serde_json::Value) -> Option<ChurnInquiry>` (matching `pub(crate)` visibility of `invariant_kind` at `L185` and `push_fmt` at `L192`) deserializing `snapshot.get("churn_inquiry")` and returning `None` if absent, malformed, or `schema_version != 1`.

#### 8. `./crates/heur-core/src/lenses/human.rs` (Modify)

*   **Type / Scope**: Layer B Human Review Lens (`--format pretty` and `--verbose`, `heur-core`). Use `super::push_fmt` to satisfy `format_push_string = "warn"` (`Cargo.toml:36`).
*   **Proposed Changes**:
    *   Read churn via `super::extract_churn_inquiry(&ledger.metrics_snapshot)` and fall back to `extract_per_file_churn` (`Map<String, u64>`) + legacy `metrics_snapshot["churn_caveat"]` only when `churn_inquiry` is absent (older saved v2 ledgers).
    *   Update `rank_diagnostic_hotspots` (`L77-205`) to compute `churn_weight = (1.0 + active_mass.ln_1p()) * (if touched { 1.5 } else { 1.0 })` and `final_score = raw_pressure * churn_weight` when `churn_inquiry` is present (defaulting `active_mass = 0.0` for Diagnostic Shape files absent from `churn_inquiry.files`, and retaining the legacy `u64` fallback formula otherwise). Add exact fields to public `RankedDiagnosticHotspot` (`L49-59`):
        - `pub churn_inquiry: Option<FileChurnInquiry>`
        - `pub churn_activity: Option<ChurnActivityState>`
        - `pub active_mass: Option<f64>`
        - `pub raw_pressure: f64`
        - `pub cohort_size: usize`
    *   In `render_default` (`<= 35` lines):
        - Emit at most `1` dedicated churn caveat line when caveats are non-empty (or legacy `churn_caveat` on fallback): select the highest-precedence caveat (`GitUnavailable > Truncated > ShallowHistory > NoRows > LowClassificationConfidence`), truncate `GitUnavailable.reason` via `truncate_chars(&single_line(reason), 120)` (`human.rs:892`), and append ` (+N more; run --verbose)` if `caveats.len() > 1`. Use `LinePriority::High` for `Failed` / `GitUnavailable` / `Truncated` / `ShallowHistory`, and `LinePriority::Normal` for `NoRows` / `LowClassificationConfidence`.
        - Append inline plain-English cues on existing Diagnostic Shape hotspot rows (`L454-468`): ` [churn: {N}/30d]` when `Some(ChurnActivityState::Active)` and ` [cooling]` when `Some(ChurnActivityState::Cooling)` (none when `None`, i.e., 0-commit files or legacy fallback; never colliding with existing ` [active]` at `L454` or ` [touched]` at `L455`).
        - Document that `rank_diagnostic_hotspots` only ranks files with `DiagnosticShapeItem`s (or `fn_shapes` fallback); non-shape churning files are surfaced in `--verbose` and `--format json`.
    *   In `render_verbose`:
        - When `churn_inquiry` is absent, retain existing `--verbose` output unchanged.
        - When `churn_inquiry` is present: render a `Churn Receipt` summary block (state, span, commits scanned, all caveats with exact denominators); print per-hotspot decomposition (`raw_pressure`, `active_mass`, `churn_weight`, touched multiplier, cohort size `n`, and up to `3` recent `CommitPointer` SHAs/ages/file counts); and render `Active Churn Outside Shape Hotspots` listing up to `3` top `Active` files (ordered by `active_mass` descending, tie-broken by path ascending) absent from `hotspots` (omitting the block when empty).

#### 9. `./crates/heur-core/src/lenses/fix_plan.rs` (Modify)

*   **Type / Scope**: Layer B Remediation Plan Lens (`heur-core`). Use `super::push_fmt` for formatting.
*   **Proposed Changes**:
    *   Preserve strict invariant-only `- [ ]` task generation (`L90-182`).
    *   Read `super::extract_churn_inquiry(&ledger.metrics_snapshot)`. For each emitted invariant finding whose normalized path maps to a `FileChurnInquiry` classified as `ChurnActivityState::Active`, append after `` (`{id}`) `` (`L168`):
        ` [active churn: {N} {commit|commits} in 30d]` (using `"commit"` when `N == 1`, `"commits"` otherwise). Never emit standalone churn tasks.

#### 10. `./crates/heur-core/src/lenses/tests.rs` (Modify)

*   **Type / Scope**: Layer B lens unit tests (`heur-core`).
*   **Proposed Changes**:
    *   Add tests verifying: (a) historically hot file with recent focused commits and 5-file recent commits classify `Active` and outrank cooled historical files through `rank_diagnostic_hotspots`, (b) saved legacy v2 ledgers with only `per_file_churn` (`u64`) and `churn_caveat` still rank and display caveats via fallback, (c) default `render_human` stays `<= 35` lines, prints `[churn: N/30d]` / `[cooling]` without colliding with `[active]`, collapses multiple caveats onto `1` line with `(+N more; run --verbose)`, preserves `High`-priority `Failed`/`Truncated`/`ShallowHistory` caveat lines under failing-gate line pressure, and emits no caveat line when healthy, (d) `--verbose` outputs `Churn Receipt` denominators, score decomposition, `<= 3` commit pointers, and `Active Churn Outside Shape Hotspots` (and omits them when absent/empty), (e) `render_fix_plan` appends `[active churn: 1 commit in 30d]` / `[active churn: N commits in 30d]` after `` (`{id}`) `` on existing invariant findings only, and (f) `build_agent_json_envelope` emits zero churn fields even when `churn_inquiry` is populated.

#### 11. `./crates/heur-core/src/cli/args.rs` (Modify)

*   **Type / Scope**: CLI flag documentation (`heur-core`).
*   **Proposed Changes**:
    *   Update `--with-churn` help strings (`L144` on `SubCmd::Scan`, `L218` on `SubCmd::Gate`, `L247` on `SubCmd::FixPlan`) to describe bounded single-pass `--name-only` churn inquiry signaling and note that churn requires `T1` (emits warning / no-op under `--tier T0`), differentiating `Gate` (strictly advisory, never gates pass/fail) and `FixPlan` (appends inline active-churn suffixes to existing invariant findings only).

#### 12. `./scripts/probe_churn_corpus.py` & `./scripts/test_probe_churn_corpus.py` (Add / Maintain on feature branch)

*   **Type / Scope**: Offline empirical corpus validation harness and Python unit tests introduced alongside this design.
*   **Proposed Changes**:
    *   Accept supplementary repositories strictly via `--extra-repo` (zero hardcoded external repository paths), and retain both scripts as reproducible verification artifacts covered by `sh scripts/gate` via `unittest discover -s scripts -p 'test_*.py'`.

#### 13. `./README.md`, `./METRICS.md`, `./skills/heur/SKILL.md`, & `./skills/heur/references/rules-and-metrics.md` (Modify)

*   **Type / Scope**: Project and skill documentation.
*   **Proposed Changes**:
    *   Update `README.md:72` (`--with-churn` quick-start command & comment at `L71`) and the reference docs to document the single-pass bounded `--name-only` collector, pure raw-touch Layer A `ChurnInquiry` / `ChurnReceipt` additive schema under `LEDGER_SCHEMA_VERSION = 2`, stateless Layer B continuous exponential `active_mass` and `Active` vs. `Cooling` derivation, factual `LowClassificationConfidence` and `Truncated` caveats, `T1` requirement (`--tier T0 --with-churn` warning/no-op), Layer B consumer routing (`pretty`, `--verbose`, `json`, `fix-plan` inline suffix; `agent-json`, `sarif`, `gate` excluded), and updated `jq` recipe for `metrics_snapshot.churn_inquiry`.

### Verification Plan

*   **Compilation & Unit Tests**:
    *   `RUSTC_WRAPPER="" SCCACHE_DISABLE=1 cargo +stable build --locked -p heur` (zero warnings, zero `rustc_private` dependencies).
    *   `RUSTC_WRAPPER="" SCCACHE_DISABLE=1 cargo +stable test --locked -p heur` (all existing core tests plus new `churn.rs`, `triage/tests.rs`, and `lenses/tests.rs` defect-replay tests pass).
    *   `PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s scripts -p 'test_*.py'`.
*   **Repository Gate & Static Analysis**:
    *   `RUSTC_WRAPPER="" SCCACHE_DISABLE=1 sh scripts/gate` (runs `cargo +stable fmt --all -- --check`, `cargo +stable check --workspace --exclude heur-hir --locked`, `sembed-rs` tree check, `cargo +stable test --locked -p heur`, `cargo +stable build --locked -p heur --bin heur`, `cargo +nightly build --locked -p heur-hir --bin heur-hir`, `cargo +nightly test --locked -p heur-hir`, `scripts/test_*.py`, and all `fixtures/*/verify.sh`).
    *   `RUSTC_WRAPPER="" SCCACHE_DISABLE=1 cargo +stable clippy --workspace --exclude heur-hir --all-targets --locked -- -D warnings` (run separately; not included in `sh scripts/gate`).
    *   Dogfood gate runs (run separately; not included in `sh scripts/gate`):
        - `RUSTC_WRAPPER="" SCCACHE_DISABLE=1 ./target/debug/heur gate --stage fast --no-report-file`
        - `RUSTC_WRAPPER="" SCCACHE_DISABLE=1 ./target/debug/heur gate --stage full --no-report-file -- cargo +nightly check --workspace --locked`
*   **Performance & E2E Benchmark** (`heur scan` takes no positional path argument, so invoke from each target repository):
    *   `(cd ../heuristic-rs-corpus/apps/ruff && "$HEUR_BIN" scan --with-churn --format pretty --no-report-file)` and `--format json` / `--format agent-json`; verify churn collection completes in `< 0.5 s`, default `pretty` output is `<= 35` lines, `per_file_churn` / `churn_inquiry.files` contain zero deleted paths, `per_file_churn` matches `commits_180d`, `ChurnReceipt` contains zero host-local absolute paths, and `agent-json` output contains zero churn keys.
    *   Run on any high-tempo `> 4,000`-commit Rust repository via `(cd <repo> && "$HEUR_BIN" scan --with-churn --format pretty --no-report-file)` and `--verbose`; verify bulk-sweep attenuation, commit-lag cooldown, and `Truncated` / `ChurnReceipt` reporting.
