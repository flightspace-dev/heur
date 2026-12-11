# heur

Project-agnostic static telemetry, statistical triage, and tiered quality gating for Rust workspaces.

`heur` splits analysis along a clean stable/nightly boundary:

- **`heur` (stable Rust, this crate):** Zero `rustc_private`, zero network egress. Runs `heur --help`, `heur init`, `T0` diff/policy/suppression checks, `T1` single-parse AST/statistical telemetry and Diagnostic Shape checks, Two-Plane `--clippy-json` ingestion, `heur baseline`, and `heur gate --stage fast` on stable Rust.
- **`heur-hir` (optional floating-nightly companion):** Supplies `T2` compiler-proven HIR lints and type-dependent observational passes (`boolean_trap`, `call_graph_recursion`, `error_swallowing` wildcard `Result` discards) for `heur gate --stage full` and nightly CI.

## Installation

Install the stable `heur` CLI from crates.io:

```sh
cargo install heur
```

Optionally install the floating-nightly `heur-hir` companion for `T2` compiler-proven HIR analysis:

```sh
rustup toolchain install nightly --component rustc-dev llvm-tools-preview rust-src
cargo +nightly install --git https://github.com/flightspace-dev/heur heur-hir
```

`heur` discovers `heur-hir` in strict order: `HEUR_HIR_BIN`, sibling of the `heur` executable, then `$PATH`. If `rustup update nightly` invalidates `heur-hir`'s dynamic `librustc_driver` rpath, stable `heur` continues working and `T2` runs surface a typed `NightlyAbiDrift` refusal (exit `2`) with rebuild instructions.

## Quick Start

```sh
# Zero-config read-only scan on stable Rust (T0,T1; <= 35-line plain-English summary)
heur scan

# Scaffold fail-closed schema v2 configuration (.heur/domain.toml + .heur/policy.toml)
heur init

# Capture a schema v2 baseline and enforce a fast stable gate with Clippy hazard ingestion
heur baseline capture --stage fast --clippy-json target/clippy.json
heur gate --stage fast --since main --clippy-json target/clippy.json

# Full T0+T1+T2 merge/CI gate (requires optional heur-hir companion)
heur gate --stage full --since main -- cargo check --workspace
```

## Two-Plane Architecture & Configuration

- **`.heur/domain.toml` (`schema_version = 2`):** Ungated advisory vocabulary (peer classes, advisory structural zones, duplication filters, invariant terms, ceremony markers, comment rules) and Human Review Lens display thresholds (`[diagnostic_shape]`). Edits here never alter gated findings and never trigger policy-relaxation refusals.
- **`.heur/policy.toml` (`schema_version = 2`, `CODEOWNERS`-lockable):** Gated workflow stages (`[tiers]`), gate switches and `coverage_floor` (`[gate]`), Two-Plane Clippy hazard ingestion (`[clippy_ingest]`), exclusions (`[exclusions]`), and detector trigger lists (`[trigger_lists]`). 100% canonicalized into `PolicySnapshot`; any relaxation relative to `.heur/baseline.json` refuses with exit `2`.
- **Two-Plane Split:** Gated `Invariant(Hazard | AntiGaming)` findings live in `ObservationLedger.findings` and gate verdicts; size, nesting, and style/proxy-shape signals live strictly in ungated `ObservationLedger.diagnostic_shape` for Layer B human review prioritization.
- **Exit codes:** `0` = Pass, `1` = Fail (code regressed; retains `run_dir`), `2` = Refused (config, policy relaxation, coverage, schema, ABI drift, or forbidden `HEUR_*`/`HEURISTIC_*` env var; retains `run_dir`), `3` = internal I/O error.

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
