# heur (`heuristic-rs`)

Project-agnostic Rust static telemetry, statistical triage, and tiered quality gating.

`heur` measures structural, hazard, assurance, and diagnostic-shape properties once—at the cheapest analysis tier capable of proving each claim—and serves two consumers from the same immutable Layer A facts (`ObservationLedger` v2):

1. **Human reviewers (Human Review Lens):** One-screen (`<= 35` lines) default terminal summary with plain-English metric labels, churn-weighted Diagnostic Shape hotspots, and explicit tier measurement states.
2. **Coding agents & CI (Agentic Diff Lens & Tiered Gate):** Bounded JSON diffs (`--format agent-json`), fail-closed schema v2 policy/baseline gating, and `--require-improvement` enforcement.

---

## Two-Crate Architecture & Installation

`heuristic-rs` is a two-crate Cargo workspace with no root `rust-toolchain.toml`:

| Crate | Package / Bin | Toolchain | Publish | Role |
| :--- | :--- | :--- | :--- | :--- |
| `crates/heur-core` | `heur` (`lib: heur_core`) | **Stable Rust** | `true` (`crates.io`) | Primary CLI (`--help`, `init`, `scan`, `gate`, `baseline`, `fix-plan`), `T0` & `T1` passes, `WorkspaceSourceCache`, Two-Plane `--clippy-json` ingestion, Layer A `ObservationLedger` v2, `BaselineV2`, and Layer B lenses. Zero `rustc_private`, zero network egress. |
| `crates/heur-hir` | `heur-hir` (`lib: heur_hir`) | **Floating Nightly** | `false` | Optional `RUSTC_WORKSPACE_WRAPPER` companion supplying `T2` compiler-proven HIR lints (15 hazard lints + 2 advisory `DiagnosticShape` lints) and 3 type-dependent observational passes (`boolean_trap`, `call_graph_recursion`, `error_swallowing` wildcard `Result` discards). |

### Install stable `heur`

```bash
# From crates.io
cargo install heur

# Or from a local checkout
cargo +stable install --path crates/heur-core --force
```

### Install optional nightly `heur-hir` (for `T2` / `--stage full`)

```bash
rustup toolchain install nightly --component rustc-dev llvm-tools-preview rust-src
cargo +nightly install --git https://github.com/flightspace-dev/heur heur-hir

# Or from a local checkout
cargo +nightly install --path crates/heur-hir --force
```

`heur` discovers `heur-hir` in strict order: `HEUR_HIR_BIN` -> sibling of the `heur` binary -> `$PATH`. During `T2` runs, `heur` queries `heur-hir --version --json`, pins `RUSTC=<heur-hir-sysroot>/bin/rustc` and `RUSTC_WORKSPACE_WRAPPER=<heur-hir>`, and passes resolved config through `$HEURISTIC_RUN_DIR/hir_config.json`. If `rustup update nightly` breaks `heur-hir`'s baked `librustc_driver` rpath, stable `heur` (`--help`, `init`, `T0`, `T1`, `--clippy-json`, `heur gate --stage fast`) keeps working and `T2` surfaces a typed `GateRefusal::NightlyAbiDrift` (exit `2`) with rebuild instructions.

---

## Execution Tiers & Evidence-Grade Firewall

| Tier | Toolchain | Scope | Max Evidence Grade |
| :--- | :--- | :--- | :--- |
| **`T0`** | Stable Rust (`heur`) | Git `--since` touched-file scoping, schema v2 config/policy validation, canonical production suppression accounting (excluding `#[cfg(test)]`) | `SyntacticApprox` |
| **`T1`** | Stable Rust (`heur`) | Single-parse `WorkspaceSourceCache` AST & statistical passes (`sloc`, `shape`, `unsafe_density`, `file_loc_warn`, `fn_loc_warn`, `deep_nesting`, assurance & semantic telemetry) + read-only Two-Plane `--clippy-json` ingestion | `SyntacticApprox`, `Statistical`, `ExternalIngested` |
| **`T2`** | Floating Nightly (`heur-hir`) | Compiler-proven HIR lints + `boolean_trap`, `call_graph_recursion`, and `error_swallowing` wildcard `Result` discards | `CompilerProven` |

**Evidence-Grade Non-Downgrade Partial Order:**

`CompilerProven > ExternalIngested > SyntacticApprox` (`Statistical` is incomparable with finding grades and never resolves finding entries).

A weaker tier can never resolve or overwrite a baseline entry captured at a stronger evidence grade. Unmeasured tiers emit `TierReceipt { state: Skipped { .. } }` so absence of measurement is never mistaken for zero findings. Overwriting stronger-tier entries during `heur baseline capture` requires explicit `--replace-tiers`.

---

## Quick Start

### 1. Zero-config read-only scan (`heur scan`)

`heur scan` is zero-config and read-only by default (running `T0,T1` on stable Rust without requiring `.heur/`; note that Cargo's own `cargo metadata` invocation may generate a missing `Cargo.lock` on crates that do not commit one). `--allow-uninitialized` is accepted as a deprecated no-op on `scan` and `fix-plan`, as an explicit opt-in bypass on `baseline capture`, and is absent on `gate`.

```bash
# Default <= 35-line plain-English Human Review Lens (T0,T1 on stable Rust)
heur scan

# Single-pass bounded `--name-only` churn inquiry signaling (requires T1; `--verbose` prints Churn Receipt, score decomposition, commit pointers, and active churn outside shape hotspots)
heur scan --verbose --with-churn

# Full verbatim Layer A ObservationLedger v2 JSON
heur scan --format json

# Include T2 HIR analysis (automatically enables T2 when `-- <cmd>` is supplied)
heur scan -- cargo check --workspace

# Managed Clippy run (uses stable cargo clippy unless overridden; preserves --cap-lints warn)
heur scan --clippy --format json
```

### 2. Initialize fail-closed schema v2 config (`heur init`)

`heur init` scaffolds strictly **two** schema v2 files under `.heur/` (non-destructive; preserves existing files unless `--force` is passed) and idempotently adds `.heur/out/` and `.heur/reports/` to `.gitignore`:

```bash
# Scaffold .heur/domain.toml and .heur/policy.toml
heur init

# Print a copy-pasteable [workspace.lints.clippy] snippet (37 lints) for Cargo.toml
heur init --print-workspace-lints

# Target a specific workspace root or overwrite starter files
heur init --root /path/to/workspace --force
```

### 3. Baseline v2 & Tiered Gating (`heur baseline` & `heur gate`)

`heur gate` fails closed on missing `.heur/` (no bypass flag), and `heur baseline capture` fails closed unless `--allow-uninitialized` is explicitly passed; invalid or extra `.heur/*.toml` files, schema version skew, v1 baselines, or forbidden `HEUR_*`/`HEURISTIC_*` environment variables refuse with exit code `2`.

```bash
# Capture a schema v2 baseline (.heur/baseline.json)
heur baseline capture --stage fast --clippy-json target/clippy.json
heur baseline capture --stage full -- cargo check --workspace

# Inspect or merge a schema v2 ObservationLedger JSON into the baseline
heur baseline show
heur baseline merge ledger.json

# Fast stable gate (T0,T1 + verified Clippy JSON; T2 recorded as Skipped)
heur gate --stage fast --since origin/main --clippy-json target/clippy.json

# Full compiler-proven gate (T0,T1,T2)
heur gate --stage full --since origin/main -- cargo check --workspace

# Bounded agent loop requiring verified hazard reduction
heur gate --stage fast --since origin/main --clippy-json target/clippy.json \
  --require-improvement --format agent-json
```

---

## Configuration (Schema v2 — Fail-Closed)

Schema v2 permits **strictly two** TOML files inside `.heur/` (both require `schema_version = 2` and reject unknown fields via `#[serde(deny_unknown_fields)]`):

1. **`.heur/domain.toml` — Ungated Advisory Vocabulary & Display Thresholds:**
   - `peer_classes`, `cross_boundary_peer_classes`, `advisory_structural_zones`, `duplication_filters`, `invariant_terms`, `ceremony_markers`, `comment_rules`, and `[diagnostic_shape]` (`file_loc`, `fn_loc`, `nesting` display thresholds).
   - Edits here never alter gated findings and never trigger `GateRefusal::PolicyRelaxed`.
2. **`.heur/policy.toml` — Gated Policy & Trigger Lists (`CODEOWNERS`-lockable):**
   - `[tiers]` (`fast`, `full`), `[gate]` (`fail_on_new_denies`, `fail_on_new_hazards`, `fail_on_new_anti_gaming`, `fail_on_expired_exemptions`, `suppression_gate = "off" | "hazard_only" | "all"`, `coverage_floor` in `0.0..=100.0`), `[clippy_ingest]` (`use_defaults`, additive curated hazard `lints`), `[exclusions]` (`dev_only_features`, `justification_comment_markers`), and `[trigger_lists]` (`durability_hints`, `blocking_callees`, `unbounded_channel_paths`, `application_libraries`).
   - 100% canonicalized into `PolicySnapshot` with zero ungated carve-outs. Any edit that weakens policy relative to `.heur/baseline.json` (including mixed edits) refuses with `GateRefusal::PolicyRelaxed` (exit `2`).

Any unrecognized `.heur/*.toml` file or legacy config directory fails closed with exit `2`.

### Environment-Variable Ban

User-supplied `HEUR_*` and `HEURISTIC_*` environment variables are banned from overriding policy:

- In `heur gate`: any `HEUR_*` or `HEURISTIC_*` variable other than internal runner IPC (`HEURISTIC_RUN_DIR`, `HEUR_HIR_BIN`) refuses with `GateRefusal::EnvOverrideForbidden` (exit `2`).
- In `heur scan`: forbidden `HEUR_*`/`HEURISTIC_*` variables emit a warning and are ignored.
- Effective `RUSTFLAGS` is always stamped in `ComparabilityTuple.rustflags`.

---

## Two-Plane Architecture & Clippy Ingestion

All detectors and metrics partition cleanly across two planes in `DetectorCatalog` (`LINT_SET_VERSION = "0.1.0-v2"`):

- **Invariant Plane (gated `GateEligible` + Advisory telemetry — `ObservationLedger.findings` & `metrics_snapshot.assurance`):**
  - `Invariant(Hazard)` (`GateEligible`): 15 `T2` compiler-proven HIR hazard lints + 9 built-in `ClippyIngest` hazard lints (4 `guard_hazards`: `await_holding_lock`, `await_holding_refcell_ref`, `significant_drop_tightening`, `significant_drop_in_scrutinee`; 5 safety/correctness `api_hygiene`: `fallible_impl_from`, `undocumented_unsafe_blocks`, `missing_safety_doc`, `panic_in_result_fn`, `unwrap_used`) + curated additive `[clippy_ingest].lints`.
  - `Invariant(Hazard)` (`Advisory`, `emits_findings = false`): 5 `T1` syntactic/statistical assurance detectors (`loop_boundedness`, `error_swallowing`, `contract_density`, `macro_opacity`, `global_state`) plus `T2` compiler-proven `call_graph_recursion` and `error_swallowing_wildcard_discard`.
  - `Invariant(AntiGaming)` (`GateEligible`): canonical `T0` production suppression accounting (`suppression_site`, excluding `#[cfg(test)]`) and fail-closed `policy_validation`.
- **Diagnostic Shape Plane (ungated — `ObservationLedger.diagnostic_shape`):**
  - `file_loc_warn`, `fn_loc_warn`, `deep_nesting`, `abstraction_without_generality` (`single_impl_trait`, `pass_through_function`), `fn_shapes`, `boolean_trap`, `duplication`, `parameter_mixup`, `stringly_typed`, `advisory_structural_zones`, `allocation_intensity`, and the 28 style/shape Clippy lints (`struct_excessive_bools`, `fn_params_excessive_bools`, `large_enum_variant`, etc.).
  - Strictly excluded from gated axis ledgers, gate failures, and `--require-improvement`. Adding a `DiagnosticShape` Clippy lint to `[clippy_ingest].lints` fails closed.
- **Experimental (`Wip` — `ObservationLedger.experimental`):**
  - Unvalidated experimental clustering (`semantic/sprawl`, `semantic/vector`, `semantic/taxonomy`) carries a fixed 90-day TTL (`expires_on`, enforced in maintainer CI under `HEUR_CHECK_WIP_TTL=1`) and is strictly excluded from baselines and gates.

### Verified `--clippy-json` Ingestion

External `--clippy-json <path>` files are verified before granting `ExternalIngested` finding resolution:

- Requires `<path>.lints` sidecar (one `clippy::<name>` per line), a `build-finished: true` record, HEAD/mtime freshness validation, and deepest owning workspace-member root coverage (`ExternalArtifactProvenance.compiled_roots` / `workspace_roots`).
- On `heur scan`, `--allow-unverified-clippy` permits advisory telemetry without a `.lints` sidecar; `heur gate` always enforces verified provenance.

---

## Tiered Gate, `--require-improvement`, Lenses & Exit Codes

### Gate Verdict & Exit Codes

| Exit Code | Meaning | Artifact Retention |
| :---: | :--- | :--- |
| **`0`** | `Pass` — gate passed (or scan/init/baseline succeeded) | Cleaned unless `--keep-artifacts` |
| **`1`** | `Fail` — code regressed or `--require-improvement` unmet | **Retains `run_dir`** and prints path |
| **`2`** | `Refused` — config/schema error, `PolicyRelaxed`, `EnvOverrideForbidden`, `MissingRequiredTier`, `NightlyAbiDrift`, `InsufficientCoverage` (workspace-wide `T1`/`T2` only; `files_total == 0` refuses), or `BaselineIncompatible` (including v1 baselines) | **Retains `run_dir`** and prints path |
| **`3`** | Internal tool or I/O error | Diagnostic on stderr |

### `--require-improvement` Invariants

`heur gate --require-improvement` passes only when **all seven** invariants hold simultaneously:

1. `hazard.current_count < hazard.baseline_count` via verified findings only (zero credit from `unverified_disappearances`).
2. `safety.new_count == 0` (Safety hazards are independently conserved; never traded against other axes).
3. `new_denies == 0`.
4. Zero new unbaselined suppressions under the active `policy.gate.suppression_gate` mode (`hazard_only` or `all`).
5. `anti_gaming.new_count == 0`.
6. Workspace coverage ratio does not regress (`files_total > 0`, `files_measured / files_total >= baseline_coverage_ratio` from persisted `Baseline.tier_receipts`, and `>= coverage_floor`).
7. `ComparabilityTuple.feature_flags` is a semantic superset of the baseline's active features.

### Layer B Output Formats (`--format`)

| Format | Contract |
| :--- | :--- |
| **`pretty`** *(default)* | Human Review Lens: hard `<= 35`-line cap by default (`--verbose` for full breakdown), stateless 80th-percentile Diagnostic Shape hotspot ranking, plain-English labels (**Unbounded loop risk**, **Error-swallowing risk**, **Invariant contract density**, **Hot-path allocation intensity**, **Call-graph recursion risk** — zero raw acronyms in default headers). |
| **`agent-json`** | Bounded `AgentJsonEnvelope`: `<= 32 KiB` summary envelope, `<= 20 KiB` `culprit_finding_ids`, `<= 256 KiB` touched-file detail (Hazard + Deny first), with deterministic `TruncationNotice { omitted_count, full_ledger_path }`. |
| **`json`** | Full verbatim Layer A `ObservationLedger` (schema v2). |
| **`sarif`** | SARIF 2.1.0 for code-scanning platforms. |
| **`fix-plan`** | Prioritized Markdown remediation checklist grouped by batch key. |

`scan`, `gate`, and `fix-plan` also save the exact printed report under `<workspace-root>/.heur/reports/<UTC>-<run_id>-<subcommand>.<ext>` (override with `--report-dir DIR` or disable with `--no-report-file`).

---

## Development & Validation

```bash
# Stable core checks (zero nightly, zero rustc_private)
cargo +stable fmt --all -- --check
cargo +stable check --locked --workspace --exclude heur-hir
cargo +stable test --locked -p heur

# Nightly HIR companion tests
cargo +nightly test --locked -p heur-hir

# Full repository gate (fmt, stable + nightly tests, and all fixture verifiers)
sh scripts/gate

# Packaging verification (crates.io dry-run)
cargo +stable package --list --locked -p heur
cargo +stable package --locked -p heur
```

See [METRICS.md](METRICS.md) for the complete detector catalog, Layer A/B schemas, and scoring formulas, and [AGENTS.md](AGENTS.md) for contributor architecture notes.

---

## Agent Skill

This repository ships the `heur` agent skill under [`skills/heur/`](skills/heur/SKILL.md) with progressive-disclosure references in [`skills/heur/references/`](skills/heur/references/).

Install with [`npx skills`](https://skills.sh/):

```bash
# From GitHub
npx skills add flightspace-dev/heur -s heur -g -y

# Or from a local checkout
npx skills add /path/to/heur -s heur -g -y
```

Or install locally via [`just`](https://just.systems/):

```bash
just check-core             # cargo +stable check --locked --workspace --exclude heur-hir
just test-core              # cargo +stable test --locked -p heur
just build-hir              # cargo +nightly build --locked -p heur-hir --bin heur-hir
just test-hir               # build heur + cargo +nightly test --locked -p heur-hir
just install-bin            # install stable heur (+ optional nightly heur-hir) into ~/.cargo/bin
just install-skill          # symlink skills/heur into claude, codex, agy, agents
just skill-status           # inspect installed skill symlinks
just gate                   # sh scripts/gate
```
