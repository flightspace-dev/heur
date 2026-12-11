# heuristic-rs (`heur`)

Project-agnostic Rust static-telemetry, statistical-triage, and tiered-gating framework. Intentionally repository- and orchestrator-agnostic: never hardcode a consuming repo's path prefixes, method names, or domain concepts into `heur` or `heur-hir` — all project-specific vocabulary lives in the consuming workspace's `.heur/domain.toml` and `.heur/policy.toml`.

## Two-Crate Workspace Topology & Toolchains

Virtual Cargo workspace with **no root `rust-toolchain.toml`** so stable `cargo check` works from the repo root while the optional compiler companion builds with `+nightly`:

- **`crates/heur-core`** (`[package] name = "heur"`, `[lib] name = "heur_core"`, `[[bin]] name = "heur"`, `publish = true`)
  - **Stable Rust only.** Zero `#![feature(rustc_private)]`, zero `extern crate rustc_*`, zero network egress.
  - Owns CLI (`--help`, `init`, `scan`, `gate`, `baseline`, `fix-plan`), `WorkspaceSourceCache` (1x `cargo metadata`, 1x `syn::parse_file` + `SlocIndex`), unified `DetectorCatalog`, fail-closed schema v2 config loader & `PolicyDiff`, `T0` & `T1` passes, Two-Plane `--clippy-json` ingestion, Layer A `ObservationLedger` v2 & `BaselineV2`, tiered `gate` engine, and Layer B stateless lenses (`pretty`, `agent-json`, `json`, `sarif`, `fix-plan`).
- **`crates/heur-hir`** (`[package] name = "heur-hir"`, `[lib] name = "heur_hir"`, `[[bin]] name = "heur-hir"`, `publish = false`)
  - **Floating nightly (`rustc_private` + `default_field_values`).** Migrate callsites forward when upstream `rustc` internals drift rather than pinning to an old nightly date.
  - `crates/heur-hir/build.rs` bakes `-Wl,-rpath,<sysroot>/lib`, `HEUR_HIR_RUSTC_VERSION_VERBOSE` (`rustc -vV`), and `HEUR_HIR_SYSROOT` (`rustc --print sysroot`).
  - **Rebuild `heur-hir` after every `rustup update nightly`** or `T2` runs surface `GateRefusal::NightlyAbiDrift` (exit `2`); stable `heur` (`--help`, `init`, `T0`, `T1`, `--clippy-json`, `heur gate --stage fast`) stays unaffected.

Common commands:

```bash
cargo +stable check --locked --workspace --exclude heur-hir
cargo +stable test --locked -p heur
cargo +nightly build --locked -p heur-hir --bin heur-hir
cargo +nightly test --locked -p heur-hir
sh scripts/gate
```

## Binaries & Orchestration Handshake

1. **`heur` (`crates/heur-core/src/bin/heur.rs`):** Pure `clap` CLI (`init`, `scan`, `gate`, `baseline`, `fix-plan`, `--help`, `--version`). Exit codes: `0` = Pass, `1` = Fail (retains `run_dir`), `2` = Refused (retains `run_dir`), `3` = internal I/O error.
2. **`heur-hir` (`crates/heur-hir/src/bin/heur-hir.rs`):** Pure compiler driver with zero `clap` subcommands:
   - `--version --json` — prints compile-time `rustc_version_verbose`, `sysroot`, and `wire_schema_version`.
   - **Direct `rustc` driver** — `heur-hir --edition=2021 file.rs`.
   - **`RUSTC_WORKSPACE_WRAPPER`** — cargo invokes `heur-hir <rustc> <args...>`; strips `argv[1]`, forces single-threaded frontend (`JobsMode::Sequential` to prevent `rustc 1.102+` late-lint deadlocks and protect thread-local collector state), and flushes `InvocationReport` atomically (returning `Result<(), io::Error>` and exiting non-zero on failure).

### `heur` -> `heur-hir` Transport (`T2`)

- **Discovery order:** `$HEUR_HIR_BIN` -> sibling of `std::env::current_exe()` -> `$PATH`.
- **Config transport:** `heur` writes resolved run settings (`run_id`, `strict_mode`, `workspace_crates`, `dev_only_features`, `blocking_callees`, `unbounded_channel_paths`, `application_libraries`, `durability_hints`) into `$HEURISTIC_RUN_DIR/hir_config.json`.
- **ABI pinning:** `heur` sets `RUSTC=<heur-hir-sysroot>/bin/rustc`, `RUSTC_WORKSPACE_WRAPPER=<heur-hir>`, `HEURISTIC_RUN_DIR=<run_dir>`, and `CARGO_TARGET_DIR=target/heur` (unless caller overrides `CARGO_TARGET_DIR`) so dependencies and `heur-hir` share one `rustc` ABI even in stable-pinned workspaces.
- **Dynamic loader drift:** If `heur-hir --version --json` aborts with `dyld`/`ld.so` `librustc_driver` errors, `heur` emits typed `GateRefusal::NightlyAbiDrift` (exit `2`).

## Data Model: Layer A vs. Layer B & Two-Plane Split

All wire types live in `crates/heur-core/src/wire/`; Layer A ledger and baseline logic lives in `crates/heur-core/src/ledger/`.

```text
WorkspaceSourceCache (heur-core: 1x cargo metadata, 1x read + syn::parse_file + SlocIndex)
  ├── T0 (heur): git --since diff, schema v2 config/policy check, canonical SuppressionSite
  ├── T1 (heur): sloc, shape, unsafe_density, file_loc_warn, fn_loc_warn, deep_nesting,
  │              assurance/semantic telemetry, Two-Plane --clippy-json ingestion
  └── T2 (heur-hir, optional): 15 hazard HIR lints, abstraction_without_generality (2),
                               analyzed_files + 3 type-dependent passes (boolean_trap,
                               call_graph_recursion, error_swallowing wildcard discards)
                                        │
                                        ▼
         Layer A: ObservationLedger (schema_version = 2, --format json verbatim)
         - comparability (ComparabilityTuple: schema_version, heur_version, heur_git_sha,
           lint_set_version, rustc_version_verbose, wrapped_command, feature_flags,
           rustflags, repo_head_sha, external_artifacts, policy_snapshot)
         - tier_receipts: Vec<TierReceipt> (Measured|Unverified|Skipped|Degraded|Failed)
         - findings: Vec<LedgerFinding> (Invariant(Hazard|AntiGaming) ONLY, 4 KiB evidence cap)
         - experimental: Vec<LedgerFinding> (Wip ONLY; excluded from baselines & gates)
         - suppressions: Vec<SuppressionSite> (canonical T0 production suppressions)
         - diagnostic_shape: DiagnosticShapeSummary (UNGATED size/nesting/shape/fn_shapes)
         (ZERO workspace-relative percentiles, ZERO mutable display weights)
                                        │
                      ┌─────────────────┴──────────────────┐
                      ▼                                    ▼
         Layer B: Human Review Lens           Layer B: Agentic Diff Lens / SARIF / FixPlan
         (--format pretty: <= 35 lines        (--format agent-json: <= 32 KiB summary,
          default, stateless 80th-pct          <= 20 KiB culprit IDs, <= 256 KiB touched
          hotspots, plain-English names,       detail + TruncationNotice; --format sarif;
          --verbose for full breakdown)        --format fix-plan)
```

## Configuration v2 & Anti-Gaming Invariants

- **Strictly two TOML files** in `.heur/`, both `schema_version = 2` with `#[serde(deny_unknown_fields)]`:
  - `.heur/domain.toml` — ungated advisory vocabulary & `[diagnostic_shape]` display thresholds (`file_loc`, `fn_loc`, `nesting`). Never alters gated findings or triggers `PolicyRelaxed`.
  - `.heur/policy.toml` — `CODEOWNERS`-lockable gated policy (`[tiers]`, `[gate]`, `[clippy_ingest]`, `[exclusions]`, `[trigger_lists]`). 100% canonicalized into `PolicySnapshot` with zero carve-outs; any weakening triggers `GateRefusal::PolicyRelaxed` (exit `2`).
- Any extra `.heur/*.toml` file or legacy config directory fails closed with exit `2`.
- **Env-var ban:** Any `HEUR_*` or `HEURISTIC_*` env var outside `["HEURISTIC_RUN_DIR", "HEUR_HIR_BIN"]` refuses `heur gate` (`GateRefusal::EnvOverrideForbidden`, exit `2`) and is warned/ignored in `heur scan`.
- **Two-Plane Clippy ingestion:** `[clippy_ingest]` enables the 9 built-in hazard Clippy lints (`use_defaults = true`) plus curated additive hazard lints; `DiagnosticShape` Clippy lints (28 style/shape lints) are routed strictly to `DiagnosticShapeSummary` and rejected fail-closed if placed in `[clippy_ingest].lints`.

## Adding or Modifying Detectors

Every detector or metric family MUST be registered in `crates/heur-core/src/catalog/` (`DetectorCatalog`, `LINT_SET_VERSION = "0.1.0-v2"`) with explicit `tier`, `engine`, `plane` (`Invariant(Hazard | AntiGaming)` vs. `DiagnosticShape`), `portability`, `evidence_grade`, `lifecycle` (`Wip { expires_on }`, `Advisory`, `GateEligible`, `Retired`), `plain_english_name`, `emits_findings`, and `rule_revision`.

### Authoring a `T2` HIR Lint (`crates/heur-hir/src/lints/<name>.rs`)

1. Add pure-data `LintContract` in `crates/heur-core/src/lint_contracts.rs` and register the `DetectorSpec` in `crates/heur-core/src/catalog/entries.rs`.
2. In `crates/heur-hir/src/lints/<name>.rs`, `declare_lint!`, `impl_lint_pass!`, and `impl<'tcx> LateLintPass<'tcx>`, emitting `FindingDraft` through `collector::emit(cx, LINT, span, draft)` (preserving optional metadata into `Finding.evidence`, capped at `4 KiB`).
3. Register the lint in `crates/heur-hir/src/lib.rs::register_lints` and reuse HIR helpers from `crates/heur-hir/src/hir/`.
4. **Emission gotchas:**
   - Set `report_in_external_macro` on `declare_lint!` when a lint must fire inside external macros; use `span.source_callsite()` to point at the user's callsite.
   - Guard `tcx.associated_item(def_id)` with a `tcx.hir_node_by_def_id(def_id)` `ImplItem | TraitItem` check to avoid ICEs on free functions/closures.
   - Observational late passes in `crates/heur-hir/src/hir_passes/` MUST declare a marker lint at `Warn` or higher (rustc skips `check_*` hooks when all declared lints are `Allow`).
5. `Wip` detectors serialize exclusively to `ObservationLedger.experimental`, carry a fixed 90-day `expires_on`, and are checked in maintainer CI via `HEUR_CHECK_WIP_TTL=1` (never breaking reproducible tagged `cargo test`).

### ID & Evidence-Grade Policy

- Primary finding ID: `F-{lint}-{crate_name}-{target_kind}-{enclosing_owner_path}-ctx{ordinal}`.
- Reconciliation keys never include `batch:<batch_key>`.
- `EvidenceGrade` partial order: `CompilerProven > ExternalIngested > SyntacticApprox` (`Statistical` is incomparable). Weaker tiers never resolve or prune stronger-tier `BaselineV2` entries without explicit `--replace-tiers`.

## Workspace File Map

```text
heuristic-rs/
├── Cargo.toml                         Virtual workspace + [workspace.lints.clippy]
├── justfile                           check-core / test-core / build-hir / test-hir / gate
├── scripts/gate                       Full repository gate (fmt, stable + nightly tests, fixtures)
├── fixtures/                          End-to-end fixture suites (excluded from .crate package)
├── crates/heur-core/                  STABLE RUST — published as `heur` (lib `heur_core`)
│   ├── Cargo.toml                     publish = true, explicit include allowlist (< 1 MiB)
│   ├── build.rs                       Stamps BUILD_GIT_SHA (zero rpath injection)
│   └── src/
│       ├── bin/heur.rs                Pure clap CLI entry point (exit codes 0/1/2/3)
│       ├── wire/                      Finding, FindingDraft, InvocationReport, DiagnosticShapeItem (re-exported by ledger/)
│       ├── catalog/                   Unified DetectorCatalog (T0/T1/T2/ClippyIngest)
│       ├── config/                    domain.toml + policy.toml v2 fail-closed loader, PolicyDiff
│       ├── cfg/                       ProductionFilter & syn #[cfg] masking
│       ├── source/                    WorkspaceSourceCache (1x cargo metadata, 1x parse/file)
│       ├── passes/                    t0 (diff/policy/suppressions), t1_diagnostic_shape,
│       │                              t1_telemetry, syn_control_flow
│       ├── clippy.rs & clippy/        Managed Clippy + Two-Plane --clippy-json verification
│       ├── ledger/                    ObservationLedger v2, BaselineV2, EvidenceGrade firewall
│       ├── gate/                      Two-Plane AuditMetrics, GateOutcome/GateRefusal, --require-improvement
│       ├── lenses/                    Layer B human (<= 35 lines), agent-json, sarif, fix-plan
│       ├── cli/                       Subcommand handlers, hir_driver discovery & ABI checks
│       ├── init/                      2-file schema v2 scaffolding + --print-workspace-lints
│       └── metrics/                   weights, rollup, concentration, churn, triage, assurance, semantic
└── crates/heur-hir/                   FLOATING NIGHTLY — `heur-hir` (publish = false)
    ├── Cargo.toml                     Depends on heur (path = "../heur-core")
    ├── build.rs                       Sysroot rpath + compile-time rustc -vV & sysroot
    └── src/
        ├── bin/heur-hir.rs            Direct rustc driver, RUSTC_WORKSPACE_WRAPPER, --version --json
        ├── hir/                       HIR expr, control_flow, ty, items, call_graph, unwrap_proof
        ├── lints/                     15 hazard HIR lints + abstraction_without_generality
        ├── hir_passes/                analyzed_files + boolean_trap, call_graph_recursion, wildcard discards
        ├── collector/                 Buffer, resolve (4 KiB evidence), fail-closed flush_invocation
        ├── cfg_hir.rs                 rustc_attr_ir::CfgEntry bridge
        └── diag.rs                    LintDiag adapter
```

## What This Crate Is NOT

- Not a replacement for `rustc` or `clippy` (never duplicates native checks like `static_mut_refs`, `#![forbid(unsafe_code)]`, or `clippy.toml` `disallowed-types`/`disallowed-methods`).
- Not a dynamic/formal test runner (never invokes `Kani`, `miri`, `loom`, `turmoil`, or `cargo-audit`).
- Not a project-specific linter or orchestrator (zero repo-specific presets, zero embedded ML/HTTP runtimes).
