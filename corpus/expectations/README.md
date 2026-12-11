# Corpus metric expectations (Schema v2 / `ObservationLedger` v2)

`scripts/verify_corpus_expectations.py` turns the sibling
`heuristic-rs-corpus` repository into a falsifiable regression contract. It
copies each selected crate into this repository's ignored `target/` directory,
gives each scan a fresh `CARGO_TARGET_DIR`, installs the fixed schema v2
`corpus/domain.toml` fixture, and never writes to the corpus checkout.

## What is scanned and pinned

Each standard crate (`fast_pr`, `valid`, `test`) runs stable `heur` (`HEUR_HIR_BIN=none`) without requiring nightly `rustc`:

```bash
heur scan --no-report-file --tier T0,T1 --format json --semantic
```

Large multi-crate `apps/` sentinels (`apps/helix`, `apps/ruff`, `apps/typst`, `apps/yazi`) run in `T1`-only mode per `tiers.toml` (`heur scan --no-report-file --tier T1 --format json`), omitting `semantic` and verifying ephemeral `target/heur` cleanup inside the isolated staging copy.

The harness validates `ObservationLedger` `schema_version == 2` fail-closed and
projects deterministic, path-free aggregates:

- `tier_receipts` (`t0`, `t1`, `t2`): state, `files_measured`, `files_total`,
  `skipped_file_count`, and `invocation_count` (excluding wall-clock
  `duration_ms`).
- `sloc_scanned`, `files_analyzed_count`, and sorted `per_file_sloc`
  distribution.
- `findings` counts and histograms (`by_lint`, `by_axis`, `by_severity`,
  `by_plane`, `by_evidence_grade`).
- `suppressions` (`total`, `hazard_count`, `non_hazard_count`, `by_kind`,
  `by_scope`).
- `diagnostic_shape` hotspot counters (`file_loc_hotspots`, `fn_loc_hotspots`,
  `nesting_hotspots`), `function_count`, and sorted distributions (`fn_sloc`,
  `nesting_depth`, `cyclomatic`, `param_count`).
- `density` (workspace + per-crate allow/expect/unsafe counts) and scalar
  `assurance` counters across all six families (`allocation_intensity`,
  `contract_density`, `error_swallowing`, `global_state`, `loop_boundedness`,
  `macro_opacity`), omitting file paths and hotspot line lists.
- `semantic` (`schema_version == 2`, `mode`, `engines`, `unit_counts`,
  path-free `corpus_stats`, duplication clusters and optional blocking
  disclosure, concept sprawl distributions, `structural_taxonomy` coverage,
  `parameter_mixups_count`, suppression counts, and sorted notes). Any
  embedding-derived output is refused.

Timestamps, run IDs, `heur_git_sha`, `duration_ms`, absolute paths,
`source_root`, and `rustc` release/commit hashes are excluded or ignored during
comparison. Floats use a combined absolute/relative epsilon of `1e-9`.

## Usage

Verify all recorded expectations or select a tier from `tiers.toml` (`fast_pr`, `valid`, `test`, `apps`, `all`):

```bash
scripts/verify_corpus_expectations.py --corpus ../heuristic-rs-corpus --tier all
```

Use a prebuilt release binary:

```bash
scripts/verify_corpus_expectations.py \
  --heur-bin target/release/heur \
  --corpus ../heuristic-rs-corpus \
  --tier fast_pr
```

Record or refresh selected crates (updating frozen `test/` crates requires `--allow-frozen-test-update`):

```bash
scripts/verify_corpus_expectations.py --corpus ../heuristic-rs-corpus --update --yes \
  valid/hyper

scripts/verify_corpus_expectations.py --corpus ../heuristic-rs-corpus --update --yes \
  --allow-frozen-test-update test/mini-redis
```

When upgrading expectations across an `expectation_schema_version` bump, pass
`--migrate-schema` explicitly alongside `--update --yes`. The harness refuses
`--migrate-schema` once files are already at the current schema version and
refuses unused `--accept-vanished` patterns so stale migration flags cannot
mask real coverage loss.
