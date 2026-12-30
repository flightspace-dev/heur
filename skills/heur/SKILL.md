---
name: heur
description: >-
  Run, configure, gate, and interpret Rust static-analysis scans using `heur`
  (`heuristic-rs`): `heur init`, stable `T0`/`T1` syntactic & statistical
  telemetry, single-pass bounded `--with-churn` inquiry signaling, Two-Plane
  Clippy hazard ingestion, optional nightly `heur-hir` (`T2`) HIR lints,
  schema v2 `.heur/{domain,policy}.toml`, `BaselineV2`, tiered `heur gate`
  with `--require-improvement`, `heur fix-plan`, and bounded Layer B lenses.
  Use when asked to scan a Rust repo with `heur`, set up or calibrate schema
  v2 `.heur/` configs, run or debug `heur gate` or baselines, investigate
  hotspots/findings, or compare longitudinal scan reports. Not for replacing
  `cargo clippy` or running dynamic/formal verifiers.
---

# heur: Project-Agnostic Rust Static Telemetry & Tiered Quality Gate

`heur` (`heuristic-rs`, `0.2.0`) splits static analysis cleanly across a stable-Rust core and an optional floating-nightly compiler companion:

- **`heur` (`crates/heur-core`, stable Rust, `crates.io`):** Zero `rustc_private`, zero network egress. Runs `heur --help`, `heur --version`, `heur init`, `T0` diff/policy/suppression checks, `T1` single-parse AST/statistical telemetry, Diagnostic Shape checks, bounded `--with-churn` inquiry signaling, Two-Plane `--clippy-json` ingestion, `heur fix-plan`, `heur baseline`, and `heur gate --stage fast` without nightly.
- **`heur-hir` (`crates/heur-hir`, optional floating nightly):** Supplies `T2` compiler-proven HIR lints (15 hazard lints + 2 advisory `DiagnosticShape` lints) and 3 type-dependent observational passes (`boolean_trap`, `call_graph_recursion`, `error_swallowing` wildcard `Result` discards) for `heur gate --stage full` and nightly CI.

**Doctrine boundary:** `heur` ships only generic detectors and loaders. All project-specific vocabulary lives in `.heur/domain.toml` (ungated advisory telemetry) and `.heur/policy.toml` (gated, `CODEOWNERS`-lockable policy).

## When to use, and when not

- **Use it** to run fast stable `T0`/`T1` scans or `--stage fast` gates, configure schema v2 `.heur/{domain,policy}.toml`, capture/merge `BaselineV2` and run `heur gate` (including `--require-improvement` agent loops), run `T2` compiler-proven HIR scans via `heur-hir`, produce a prioritized `fix-plan`, or execute reproducible longitudinal workspace audits.
- **Do not use it** to replace native `rustc`/`clippy`, `#![forbid(unsafe_code)]`, or `clippy.toml` (`disallowed-types`/`disallowed-methods`), to execute dynamic/formal verifiers (`Kani`/`miri`/`loom`/`turmoil`/`cargo-audit`), or to treat every emitted finding as a proven defect without reading source.

## Installation & binary hygiene

```bash
# Stable primary CLI (no nightly required)
cargo install heur

# Optional floating-nightly T2 companion (requires rustc-dev)
rustup toolchain install nightly --component rustc-dev llvm-tools-preview rust-src
cargo +nightly install --git https://github.com/flightspace-dev/heur heur-hir

# Verify installed binaries (heur prints semver; heur-hir prints JSON provenance)
heur --version
heur-hir --version --json
```

- **`heur-hir` discovery order:** `HEUR_HIR_BIN` -> sibling of the `heur` executable -> `$PATH`. Setting `HEUR_HIR_BIN=none` (case-insensitive) explicitly disables sibling and `$PATH` discovery so `T2` fails closed as absent.
- **Nightly ABI drift:** `heur-hir` bakes a build-time `librustc_driver` rpath, `rustc -vV`, and sysroot. When `rustup update nightly` invalidates that rpath, stable `heur` (`--help`, `init`, `T0`, `T1`, `--clippy-json`, `heur gate --stage fast`) keeps working, and `T2` emits typed `GateRefusal::NightlyAbiDrift` (exit `2`) with the exact rebuild command.
- **`T2` isolation & warm re-scans:** `heur` passes resolved run settings via `$HEURISTIC_RUN_DIR/hir_config.json`, pins `RUSTC=<heur-hir-sysroot>/bin/rustc`, sets `RUSTC_WORKSPACE_WRAPPER=<heur-hir>` and `CARGO_TARGET_DIR=target/heur` (unless already set), automatically invalidates workspace member Cargo fingerprints (preserving external dependency caches) on wrapped `cargo` runs, and forces a sequential rustc frontend (`frontend_threads = 1`).
- **Managed Clippy isolation:** `heur scan --clippy` defaults `CARGO_TARGET_DIR` to `target/heur-clippy` when unset, strips `RUSTC`/`RUSTC_WORKSPACE_WRAPPER`/`RUSTC_WRAPPER`/`HEURISTIC_RUN_DIR`, and runs `cargo clippy --message-format=json ... -- --cap-lints warn -W <lints>`.
- **Automatic report copies:** `scan`, `gate`, and `fix-plan` save the exact printed report under `<workspace-root>/.heur/reports/<UTC>-<run_id>-<subcommand>.<ext>`. Pass `--no-report-file` when redirecting stdout or scanning a clean worktree, or `--report-dir DIR` to relocate copies.

## Core workflows

### 0. Zero-config read-only scan vs. `heur init`

- **`heur scan` and `heur fix-plan` are zero-config and read-only by default** (running `T0,T1` on stable Rust without requiring `.heur/`; note Cargo's `cargo metadata` may create a missing `Cargo.lock` if the crate does not commit one). `--allow-uninitialized` is accepted as a deprecated no-op on `scan` and `fix-plan`, as an explicit opt-in bypass on `baseline capture`, and is absent on `gate`.
- **`heur gate` fails closed** (exit `2`) on missing `.heur/policy.toml` (even if `.heur/domain.toml` exists), invalid config, extra `.heur/*.toml` files, legacy `.heuristic/*.toml`, v1 baselines, or forbidden `HEUR_*`/`HEURISTIC_*` env vars. `heur baseline capture` requires at least one of `.heur/{domain,policy}.toml` unless `--allow-uninitialized` is explicitly passed.

Scaffold the **strictly two** schema v2 config files once per workspace (`heur init` also idempotently adds `.heur/out/` and `.heur/reports/` to an existing `.gitignore`, without creating `.gitignore` if absent):

```bash
# Scaffold .heur/domain.toml and .heur/policy.toml (non-destructive unless --force)
heur init

# Print a copy-pasteable [workspace.lints.clippy] snippet (37 lints) for Cargo.toml
heur init --print-workspace-lints

# Target a specific workspace root or overwrite starter files
heur init --root /path/to/workspace [--force]
```

### 1. Workspace scan (`heur scan`) & remediation checklist (`heur fix-plan`)

```bash
# Default <= 35-line plain-English Human Review Lens (stable T0,T1)
heur scan

# Verbose human summary with single-pass bounded churn inquiry signaling (requires T1)
heur scan --verbose --with-churn

# Full verbatim Layer A ObservationLedger v2 JSON
heur scan --format json --no-report-file > /tmp/heur-ledger.json

# Bounded agent-ready JSON diff
heur scan --since origin/main --format agent-json --no-report-file

# Stable T0,T1 + verified Clippy JSON ingestion
# (requires <path>.lints and, in a git repo, <path>.provenance.json with repo_head_sha)
heur scan --clippy-json target/clippy.json --format json

# Managed Clippy run (no hardcoded +nightly; preserves --cap-lints warn)
heur scan --clippy --format json

# Full T0,T1,T2 scan with optional heur-hir companion
# (omitting `-- <cmd>` with `--stage full` or `--tier ...,T2` defaults to `cargo check`)
heur scan --stage full -- cargo check --workspace --all-targets

# Prioritized Invariant-only Markdown checklist (Deny -> Safety -> Hazard -> Anti-gaming)
heur fix-plan --with-churn --stage full -- cargo check --workspace

# SARIF 2.1.0 for code scanning (Invariant findings only)
heur scan --format sarif --no-report-file --stage full -- cargo check --workspace
```

Key `heur scan` options:

| Option | Effect |
| :--- | :--- |
| `--format pretty\|json\|agent-json\|sarif\|fix-plan` | Output lens (default `pretty`). |
| `--verbose` | Full Human Review Lens breakdown (overrides default `<= 35`-line cap). |
| `--stage fast\|full` | Select stage tiers from `.heur/policy.toml` (`fast` = `T0,T1`; `full` = `T0,T1,T2`). |
| `--tier T0,T1[,T2]` | Explicit comma-separated tier set (overrides `--stage`). Passing `-- <cmd>` implies `T2` unless `--tier` excludes it; requesting `T2` without `-- <cmd>` defaults to `cargo check`. |
| `--since <GIT_REF>` | Scope `T0` touched-file metadata (never narrows `T1`/`T2` workspace coverage). |
| `--with-churn` | Single-pass bounded `--name-only` git churn inquiry (`180d`, `5,000`-commit cap, `5 s` timeout) persisted as raw Layer A `metrics_snapshot.churn_inquiry` (`LEDGER_SCHEMA_VERSION = 2`); weights Layer B Diagnostic Shape hotspots (`[churn: N/30d]` / `[cooling]`), adds inline active-churn suffixes on `fix-plan` invariant items, and is strictly excluded from `agent-json`, `sarif`, and `gate` pass/fail. Requires `T1` (`--tier T0 --with-churn` warns and is a no-op). |
| `--semantic[=dual\|lexical\|structural]` | Enable optional semantic advisory telemetry (`--semantic-source-root`, `--semantic-scope`, `--semantic-include-tests`). |
| `--strict` | Promote strict-candidate `panic_in_drop` to `Deny`. |
| `--clippy` | `scan` only (conflicts with `--clippy-json`): run managed `cargo clippy` (`--cap-lints warn`) and ingest Two-Plane results. |
| `--clippy-json <PATH>` | Repeatable; ingest external Clippy NDJSON with verified `<PATH>.lints` sidecar (and `<PATH>.provenance.json` in git repos for `verified: true`). |
| `--allow-unverified-clippy` | `scan` only: allow advisory Clippy telemetry when `<PATH>.lints` is absent (malformed sidecars still fail closed). |
| `--no-report-file` / `--report-dir <DIR>` | Disable or relocate automatic `.heur/reports/` copies. |
| `--keep-artifacts` | Retain `.heur/out/runs/<run_id>/` after aggregation. |

- **`heur fix-plan` flags:** Accepts `--stage`, `--tier`, `--since`, `--clippy-json` (repeatable), `--strict`, `--with-churn`, `--keep-artifacts`, `--no-report-file`, `--report-dir`, `--allow-uninitialized` (deprecated no-op), and `[-- <cmd>...]`. Groups strictly by priority (`Deny` -> `Safety` -> `Hazard` -> `Anti-gaming`), excluding `DiagnosticShape` and `Wip`.
- **`scan` / `fix-plan` exit codes:** `0` success, `1` wrapped `T2` command exited non-zero, `2` config/sidecar/tier refusal (including missing/drifted `heur-hir` when `T2` is requested), `3` internal/I/O error.

### 2. Baseline v2 & Tiered Gating (`heur baseline`, `heur gate`)

```bash
# Capture schema v2 baseline (.heur/baseline.json, or --baseline/--output <PATH>)
heur baseline capture --stage fast --clippy-json target/clippy.json
heur baseline capture --stage full -- cargo check --workspace

# Overwrite stronger-tier baseline entries explicitly when intentionally lowering tiers
heur baseline capture --stage fast --replace-tiers

# Merge an ObservationLedger v2 JSON under the EvidenceGrade non-downgrade firewall
heur baseline merge ledger.json [--baseline <PATH>] [--keep-resolved]

# Inspect baseline summary or raw JSON
heur baseline show [--baseline <PATH>] [--format pretty|json]

# Fast stable gate (T0,T1 + verified Clippy JSON; T2 recorded as Skipped)
heur gate --stage fast --since origin/main --clippy-json target/clippy.json

# Full T0+T1+T2 gate (omitting --stage while passing `-- <cmd>` defaults stage to `full`)
heur gate --stage full --since origin/main -- cargo check --workspace

# Agentic improvement loop (requires verified hazard reduction + all 7 invariants)
heur gate --stage fast --since origin/main --clippy-json target/clippy.json \
  --require-improvement --format agent-json
```

Key `baseline` and `gate` details:

- **`heur baseline capture`:** Accepts `--baseline`/`--output`, `--stage`, `--tier`, `--clippy-json`, `--replace-tiers`, `--strict`, `--keep-artifacts`, `--allow-uninitialized`, `[-- <cmd>...]`. Refuses (exit `2`) on forbidden `HEUR_*`/`HEURISTIC_*` env vars, missing `.heur/` (without `--allow-uninitialized`), failed tiers, `files_total == 0` on `T1`/`T2`, non-zero wrapped command, or stronger-tier replacement without `--replace-tiers`.
- **`heur baseline merge`:** Enforces the `HEUR_*`/`HEURISTIC_*` env-var ban and refuses (exit `2`) on failed source-ledger tiers, `PolicyRelaxed`, or `FeatureFlagsRegressed`.
- **`heur gate`:** Accepts `--stage fast|full` (defaults to `fast`, or `full` automatically when `-- <cmd>` is supplied and `--tier` does not exclude `T2`), `--tier`, `--since`, `--baseline`, `--require-improvement`, `--clippy-json` (refuses with `InvalidConfig` if `T1` is excluded; `--clippy` and `--allow-unverified-clippy` are not accepted on `gate`), `--strict`, `--verbose`, `--with-churn` (advisory only), `--format pretty|json|agent-json|sarif|fix-plan`, `--keep-artifacts`, `--no-report-file`, `--report-dir`, `[-- <cmd>...]`.
- **Retained post-mortem artifacts:** On `Fail` or `Refused` (or `--keep-artifacts`), `heur gate` writes `gate.json` alongside `ledger.json` in `run_dir`. With `--format agent-json`, even pre-run refusals (`EnvOverrideForbidden`, `InvalidConfig`, `BaselineIncompatible`) print a structured `AgentJsonEnvelope` to stdout.

**Exit codes (exact `heur gate` contract):**

- **`0` (`Pass`):** Gate passed (all policy rules and `--require-improvement`, if requested, succeeded).
- **`1` (`Fail`):** Code regressed (`NewDenies`, `NewHazards`, `NewAntiGaming`, `ExpiredExemptions`, `NewHazardSuppressions`, `NewNonHazardSuppressions`, or `RequireImprovementNotMet`). **Retains `run_dir` on disk and prints its path.**
- **`2` (`Refused`):** Fail-closed refusal (`EnvOverrideForbidden`, `PolicyRelaxed`, `MissingRequiredTier`, `NightlyAbiDrift`, `InsufficientCoverage` [workspace-wide `T1`/`T2` only; `files_total == 0` refuses], `InvalidConfig`, or `BaselineIncompatible` [including v1 baselines]). **Retains `run_dir` on disk and prints its path.**
- **`3`:** Internal tool or I/O error.

### 3. Configuring `.heur/` (Schema v2)

Schema v2 permits **strictly two** TOML files in `.heur/` (both require `schema_version = 2` and `#[serde(deny_unknown_fields)]`):

| File | Gate Impact | Purpose |
| :--- | :--- | :--- |
| `.heur/domain.toml` | **Ungated** (never triggers `PolicyRelaxed`) | Advisory vocabulary (`peer_classes`, `cross_boundary_peer_classes`, `advisory_structural_zones`, `duplication_filters`, `invariant_terms`, `ceremony_markers`, `comment_rules`) and Layer B `[diagnostic_shape]` display thresholds (`file_loc`, `fn_loc`, `nesting`). |
| `.heur/policy.toml` | **Gated** (`CODEOWNERS`-lockable; 100% canonicalized into `PolicySnapshot`) | Workflow stages (`[tiers]`), gate switches & `coverage_floor` (`[gate]`), Two-Plane Clippy hazard ingestion (`[clippy_ingest]`), exclusions (`[exclusions]`), and detector trigger lists (`[trigger_lists]`). |

**Before creating or editing `.heur/domain.toml` or `.heur/policy.toml`, read [references/config-reference.md](./references/config-reference.md) in full** for exact TOML schemas, `PolicyDiff` relaxation rules, and the `HEUR_*`/`HEURISTIC_*` env-var ban.

Key configuration lessons:

- **Never put extra `.heur/*.toml` files in `.heur/`** — unrecognized TOML files (or legacy `.heuristic/*.toml`) fail closed with exit `2`.
- **Never pass user `HEUR_*` / `HEURISTIC_*` env vars to `heur gate` or `heur baseline capture|merge`** — only internal IPC vars (`HEURISTIC_RUN_DIR`, `HEUR_HIR_BIN`) are permitted; all others refuse with `EnvOverrideForbidden` (exit `2`).
- **Directory globs need `**`** — a single `*` stays within one path segment.
- **Crate names use underscores** — `[trigger_lists].application_libraries` matches Rust crate names (`my_app`), not Cargo package hyphens (`my-app`).
- **Prefer `match_mode = "token"` or `"identifier"`** in `[[invariant_terms]]` to strip comments and string literals.
- **Never put style/shape Clippy lints in `[clippy_ingest].lints`** — `DiagnosticShape` lints, unknown lints, and lint groups fail closed at config load.

### 4. Reproducible longitudinal workspace audit

When tracking trends across commits without polluting the working tree:

1. **Mount a clean detached worktree** at the pinned commit (with a `trap` cleanup) and record `comparability` (`heur_version`, `heur_git_sha`, `lint_set_version`, `rustc_version_verbose`, `repo_head_sha`, `policy_snapshot`).
2. **Isolate `CARGO_TARGET_DIR` per worktree audit:** `heur` automatically invalidates workspace member fingerprints in `CARGO_TARGET_DIR` (default `target/heur`) on wrapped `cargo` runs, and pointing `CARGO_TARGET_DIR` at a scratch directory (deleted in the cleanup `trap`) keeps worktrees clean and prevents cross-commit artifact bleed.
3. **Verify `tier_receipts` before comparing deltas:** never mistake `Skipped`, `Unverified`, `Degraded`, or `Failed` for `0` findings.
4. **Pass `--no-report-file`** when writing JSON to a managed path so the worktree stays clean.

### 5. Interpreting results

**Before explaining `DetectorCatalog`, Two-Plane Split, `EvidenceGrade` rules, `--require-improvement` invariants, churn inquiry routing, or `ObservationLedger` v2 fields, read [references/rules-and-metrics.md](./references/rules-and-metrics.md).**

1. **Check `tier_receipts` first:** Verify each required tier's `state` (`measured`, `degraded`, `skipped`, `unverified`, `failed`) and `files_measured / files_total`.
2. **Respect the Two-Plane Split:** Gated findings live in `ledger.findings` (`Invariant(Hazard | AntiGaming)`); size/nesting/proxy-shape items live strictly in ungated `ledger.diagnostic_shape`; experimental `Wip` items live in `ledger.experimental`.
3. **Use plain-English names in human reports:** Default `--format pretty` (`<= 35` lines) prints plain-English labels (**Unbounded loop risk**, **Error-swallowing risk**, **Invariant contract density**, **Hot-path allocation intensity**, **Call-graph recursion risk**) — zero opaque acronyms.
4. **Read source before recommending fixes:** Treat every finding as a signal until verified against the pinned source lines.

## Common failure modes

- **`GateRefusal::NightlyAbiDrift` (exit `2`)** -> `rustup update nightly` invalidated `heur-hir`'s baked `librustc_driver` rpath. Rebuild `heur-hir` (`cargo +nightly install --git https://github.com/flightspace-dev/heur heur-hir`); stable `heur` (`--stage fast`) keeps working immediately.
- **`GateRefusal::MissingRequiredTier` (exit `2`)** -> A required tier was not measured (`heur-hir` missing or disabled via `HEUR_HIR_BIN=none`, `heur-hir` wire schema mismatch, `T2` recorded `invocation_count == 0`, or wrapped command failed). Check `heur-hir --version --json` and `tier_receipts`.
- **`GateRefusal::EnvOverrideForbidden` (exit `2`)** -> A user `HEUR_*` or `HEURISTIC_*` env var (including `HEUR_CHECK_WIP_TTL`) is set. Unset it and configure `.heur/policy.toml` instead.
- **`GateRefusal::PolicyRelaxed` (exit `2`)** -> `.heur/policy.toml` was weakened relative to `.heur/baseline.json` (even in a mixed edit). Revert the relaxation or commit a human-reviewed `heur baseline capture`.
- **`GateRefusal::BaselineIncompatible` (exit `2`)** -> Legacy v1 baseline, policy-snapshot-corrupted baseline, or missing baseline when `--require-improvement` is set. Without `--require-improvement`, a missing baseline warns and treats all findings as new (allowing a clean tree to exit `0`). Run `heur baseline capture` to generate a schema v2 baseline.
- **`GateRefusal::InsufficientCoverage` (exit `2`)** -> Required workspace-wide tier (`T1` or `T2`) fell below `policy.gate.coverage_floor` or measured `files_total == 0`.
- **Clippy findings not granting `Resolved` credit** -> External `--clippy-json <path>` lacked `<path>.lints`, lacked matching `<path>.provenance.json` (`{"repo_head_sha":"<HEAD>"}`) in a git repo, lacked `build-finished: true`, was older than workspace production source/`Cargo.toml` mtimes or HEAD commit time, hit a `cargo metadata` failure, or did not compile the deepest owning workspace-member crate.
- **Empty `T2` findings (`invocation_count == 0`) on a re-scan** -> `heur` auto-invalidates workspace member fingerprints on wrapped `cargo` runs; if a custom build wrapper or target layout still skipped `heur-hir`, point `CARGO_TARGET_DIR` to a fresh scratch directory and pass `-- cargo check --workspace --all-targets`.
