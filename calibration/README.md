# Frozen calibration benchmark

`2026-11-16-calibration.jsonl` contains 127 immutable labels from a historical multi-crate Rust workspace calibration pass:

- 118 precision rows: the 2026-10-31 manual review of sampled heur findings on
  a multi-crate workspace at commit `e280ee66`. Each row preserves the review's grade, reason,
  family attribution and any overriding re-grade (`tp` is the final verdict, including overrides;
  `grade` is descriptive).
- Nine recall rows: real error-swallowing defects at commit `697cb31`.
  Their inclusive source ranges, and function names where
  available, identify defects that `error_swallowing` should report.

The source review reports and benchmark repository source are not vendored here. The
labels were transcribed from the review, not independently re-reviewed in this
repository. For public release hygiene, crate path prefixes were deterministically
anonymized (`crates/workspace-{core,rpc,api,sync,types}/...`) and verbatim source quotes
and internal tracker references were scrubbed, while **preserving each row's exact
original `sealed`/`tuning` split** from the pre-anonymization paths so the frozen
held-out split was never re-split or contaminated. Because `split` preserves the
original pre-anonymization hash assignment, it cannot be re-derived from the published
anonymized paths, and scoring a report from an un-anonymized checkout requires matching
its paths against the anonymized prefix mapping.
SHA-256 of the anonymized JSONL bytes:
`492cd57ce2d4190b6a675a5b9b413491768310c1603aa30f67ecc8e425ab3f05`.

The original split was grouped by file: `sealed` when the integer represented by
**the first eight hexadecimal digits of SHA-256(original_path), modulo 10, is below 3**;
otherwise `tuning`. Paths were hashed as UTF-8, without a newline. Do not re-split
or tune rules against the sealed labels. Both splits are scored separately.

From this repository, with Python 3.9 or newer and a built heur binary:

```sh
calibration/run.sh [--sibling DIR[@REV]]... [--keep DIR] [--data FILE] <checkout> [heur]

# If a path dependency sits beside the workspace, pass --sibling DIR[@REV] for repeatability:
calibration/run.sh --sibling ../sibling-dep@REV --keep ./calibration-reports \
    /path/to/workspace /absolute/path/to/heur
# Or score an existing scan report at its exact source commit:
python3 calibration/score.py report.json e280ee66
python3 calibration/score.py recall-report.json 697cb31
# Offline synthetic/schema fixture, also discovered by scripts/gate:
fixtures/calibration_score/verify.sh
fixtures/calibration_harness/verify.sh
```

`run.sh` makes detached temporary Git worktrees at each recorded commit in
`$scratch/<commit>/<checkout-basename>/`. After creating each worktree, it runs
`git submodule update --init --recursive`. The checkout should be a clone whose
`origin` is the real remote: relative URLs in `.gitmodules` resolve against that
remote. Submodule commits must be available locally or fetchable from it.

Repeat `--sibling DIR[@REV]` for dependencies outside the checkout. Each sibling
is placed beside the scanned worktree at `$scratch/<commit>/<basename DIR>/`.
With `@REV`, it is a detached worktree of that repository, with its submodules
initialized recursively. Without `@REV`, it is a symlink to the current directory
contents, including uncommitted edits. Sibling basenames must be unique and
must differ from the checkout's basename. Relative option paths resolve from
the directory where the harness is invoked. Before scanning, the harness reads
Cargo manifests and lists all missing external path dependencies, exits 2, and
suggests `--sibling`. On Python 3.11+, it uses the standard library's
`tomllib`. When unavailable, a conservative standard-library fallback reads
single-line inline dependency tables, dotted `dep.path` keys, and `path` lines
in dependency tables, including dev/build, workspace and target-specific
dependencies. Unsupported or malformed entries and unreadable manifests are
skipped; this reader serves only the missing-path diagnostic, not Cargo
validation. Set `HEUR_CALIBRATION_NO_TOMLLIB=1` to exercise the fallback on
newer Python versions too.

The harness keeps each commit's own `.heur/` configuration, runs semantic analysis,
churn and Clippy, and uses a fresh temporary `CARGO_TARGET_DIR` per commit.
Clippy is run by `heur` and its lint-set provenance is recorded. Worktrees
and temporary targets are removed on exit, including scan failure. The checkout's
working files and branches are untouched; Git's worktree administration is
updated normally. All commit objects, dependencies and toolchains must be
available. A failed scan stops the run, names the commit, and prints the last
30 lines of scan stderr. Failed, empty or malformed reports are never scored;
a valid report may contain zero findings.

Stdout contains one JSON summary per commit (a JSON stream); tables and scan
logs go to stderr. `--keep DIR` copies each `report-<commit>.json` before cleanup,
including failed scan output for diagnosis. Existing files with the same name
are overwritten. Without it, reports are temporary. `--data FILE` selects an
alternate calibration JSONL for both commit selection and scoring; the frozen
benchmark is the default. `TMPDIR` controls temporary storage. The harness
fixture uses only Git, sh and Python, local repositories and a stub scanner;
it requires no network, Cargo invocation or real heur scan.

The mapping table in `score.py` is the authoritative family-to-report-field
map, derived from `crates/heur-core/src/ledger/` and `crates/heur-core/src/metrics/`. Only the row's final
`family` is matched; `family_candidates` and `family_match` preserve review
provenance, not alternative matching rules. Paths compare exactly and must be
workspace-relative as in the benchmark; there is no basename or suffix match.
Precision rows match the same family and path at a finding line within ±3
(inclusive). `stringly_typed` and `file_loc_warn` are
file-level and match on path alone. Duplication uses each participant's
`start_line`; structural zones use `rule`, not `zone`. Guard hazards use active
Clippy findings, never suppressions. For both precision and recall, error
swallowing uses only site findings whose `kind` is `swallowed` or
`blind_default`; `panic`, `poison_bypass`, `acknowledged`, and `handled` sites
are not hits. Recall rows require a matching site within the row's inclusive
`line..end_line` range. Function entries never count: their line identifies
the function start, not an error site. Full per-file arrays are used rather
than truncated hotspots.

Each row is scored once regardless of duplicate observations. One observation
may satisfy multiple nearby rows; labels are the unit of scoring. Per family
and split, precision is **TP rows still reported / all graded rows still
reported** (`null` when none remain). FP gains list false-positive rows no
longer reported; TP losses list every true-positive row no longer reported by
its benchmark id. Recall is **known defect rows reported / recall rows**, with
each id's hit/miss also emitted. This is sampled precision and recall over the
nine known defects, not an estimate of whole-repository recall. New ungraded
findings do not enter either denominator. Missing optional metric arrays count
as no reports, so a disabled analysis appears as losses/misses; use the fixed
recipe and inspect scan provenance before attributing changes to a rule.

The fixture serializes a schema v2 `ObservationLedger` using the real Rust wire types in
`crates/heur-core/examples/calibration_report.rs`, then asserts the entire JSON score against
an independent oracle. It covers all mapped families (including the currently
unsampled `file_loc_warn`), both splits, tolerance boundaries, file-level
matching, TP losses, FP gains, blind-default precision/recall sites, rejected
function entries, wrong families/paths, ignored error kinds, duplicate
observations, absent arrays, and commit selection. Field or envelope renames
therefore break the fixture rather than silently producing an empty score.
It requires no external repository checkout.
