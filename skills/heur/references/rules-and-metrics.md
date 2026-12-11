# `heur` Detector Catalog, Scoring & Layer A/B Schema Reference

`DetectorCatalog` (`LINT_SET_VERSION = "0.1.0-v2"`) is the single source of truth for every `T0`, `T1`, `T2`, and `ClippyIngest` detector and metric family in `heuristic-rs`.

---

## 1. Execution Tiers, Planes & Evidence Grades

- **Execution tiers:**
  - `T0` (stable `heur`): git `--since` diff scoping, schema v2 config/policy validation, canonical production suppression accounting (excluding `#[cfg(test)]`).
  - `T1` (stable `heur`): single-parse `WorkspaceSourceCache` AST & statistical passes + read-only Two-Plane `--clippy-json` ingestion.
  - `T2` (optional floating-nightly `heur-hir`): compiler-proven HIR lints + 3 type-dependent observational passes.
- **Two-Plane Split:**
  - **`Invariant(Hazard | AntiGaming)`:** Emitted into `ObservationLedger.findings`; eligible for `BaselineV2`, `heur gate`, and `--require-improvement`.
  - **`DiagnosticShape`:** Emitted strictly into ungated `ObservationLedger.diagnostic_shape`; zero weight in `GateOutcome` or `--require-improvement`; ranked statelessly in Layer B Human Review Lens.
  - **`Wip` (`expires_on`, 90-day TTL):** Emitted strictly into `ObservationLedger.experimental`; excluded from baselines and gates; expiration checked under `HEUR_CHECK_WIP_TTL=1` in maintainer CI.
- **Evidence-grade partial order:** `CompilerProven > ExternalIngested > SyntacticApprox` (`Statistical` is incomparable and never resolves findings). Weaker tiers never resolve or overwrite stronger-tier baseline entries without `--replace-tiers`.

---

## 2. `GateEligible` Detectors (Invariant Plane)

### 2.1 `T0` Anti-Gaming (`SyntacticApprox`, stable)

| Catalog ID | Plane | Role |
| :--- | :--- | :--- |
| `t0::suppression_site` | `Invariant(AntiGaming)` | Canonical AST pass recording production `#[allow]`/`#[expect]`, `dev_only_features`, and `justification_comment_markers` (excludes `#[cfg(test)]`). |
| `t0::policy_validation` | `Invariant(AntiGaming)` | Fail-closed schema v2 `.heur/{domain,policy}.toml` validation, `HEUR_*` env ban, and 100% set-inclusion `PolicyDiff`. |

### 2.2 `T1` / `ClippyIngest` Built-In Hazards (`ExternalIngested`, stable, 9 lints)

Emitted into `ObservationLedger.findings` when ingested via verified `--clippy-json` or managed `--clippy`:

| Catalog ID | Axis | Plain-English Name | Group |
| :--- | :--- | :--- | :--- |
| `clippy::await_holding_lock` | `Safety` | Mutex or RwLock guard held across await | Guard hazards |
| `clippy::await_holding_refcell_ref` | `Safety` | RefCell borrow held across await | Guard hazards |
| `clippy::significant_drop_tightening` | `Correctness` | Lock or significant drop guard held longer than needed | Guard hazards |
| `clippy::significant_drop_in_scrutinee` | `Correctness` | Temporary lock guard extended through match scrutinee | Guard hazards |
| `clippy::fallible_impl_from` | `Correctness` | Fallible panic inside infallible From impl | Safety/correctness API hygiene |
| `clippy::undocumented_unsafe_blocks` | `Safety` | Unsafe block missing SAFETY comment | Safety/correctness API hygiene |
| `clippy::missing_safety_doc` | `Safety` | Unsafe function missing Safety documentation | Safety/correctness API hygiene |
| `clippy::panic_in_result_fn` | `Correctness` | Explicit panic inside Result-returning function | Safety/correctness API hygiene |
| `clippy::unwrap_used` | `Correctness` | Unchecked unwrap call | Safety/correctness API hygiene |

Additional curated non-shape Clippy hazard lints can be enabled in `.heur/policy.toml` under `[clippy_ingest].lints`.

### 2.3 `T2` / `RustcHir` Compiler-Proven Hazards (`CompilerProven`, optional `heur-hir`, 15 lints)

| Lint (`hir::<name>`) | Portability | Axis | Default Sev | Conf | Notes |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `panic_in_drop` | Portable | `Wcet` | `Deny`* | 1.00 | **Strict candidate** (`Warn` unless `--strict`). |
| `unwrap_in_result_fn` | Portable | `Correctness` | `Warn` | 0.90 | `.unwrap()`, `.expect()`, and `unreachable!()` with dominating-guard `unwrap_proof`. |
| `path_to_str_unwrap` | Portable | `Correctness` | `Warn` | 0.85 | Hard corroborator; non-UTF-8 `Path`/`OsStr` panic hazard. |
| `io_in_constructor` | Portable | `Interface` | `Warn` | 0.80 | Filesystem or network I/O hidden inside constructors. |
| `code_before_main` | Portable | `Correctness` | `Info` | 0.60 | Init sections / ctor/dtor hooks; visible panics raise weight. |
| `blocking_call_in_async` | Contextual | `Correctness` | `Warn` | 0.90 | Std blocking waits in async; extend in `.heur/policy.toml` `[trigger_lists].blocking_callees`. |
| `public_error_api` | Contextual | `Interface` | `Warn` | 0.90 | Erased errors in public library APIs; opt out crates in `[trigger_lists].application_libraries`. |
| `cancellation_unsafe_select` | Contextual | `Correctness` | `Warn` | 0.85 | Non-cancel-safe losing `select!` branch hazards. |
| `sync_block_on_runtime` | Contextual | `Correctness` | `Warn` | 0.80 | Hard corroborator; `block_on`/`block_in_place` inside async runtime. |
| `dynamic_library_handle_escape` | Contextual | `Safety` | `Warn` | 0.75 | Hard corroborator; `libloading::Symbol` outliving `Library`. |
| `detached_infinite_task` | Contextual | `Correctness` | `Warn` | 0.70 | Hard corroborator; dropped `JoinHandle` on infinite task. |
| `unsafe_impl_send_sync` | Contextual | `Safety` | `Warn` | 0.70 | Hard corroborator; `unsafe impl Send`/`Sync` with raw-pointer/vtable evidence. |
| `durability_drain_before_commit` | Contextual | `Correctness` | `Warn` | 0.65 | Hard corroborator; configured via `[trigger_lists].durability_hints`. |
| `deref_polymorphism` | Contextual | `Interface` | `Info` | 0.60 | Multi-field struct `Deref` to field; exempts Drop guards, transparent, ZSTs. |
| `unbounded_channel` | Configured | `Correctness` | `Warn` | 0.95 | Off until `[trigger_lists].unbounded_channel_paths` is non-empty. |

---

## 3. Advisory & Ungated Detectors

### 3.1 Advisory Invariant Telemetry (Plain-English Names, `emits_findings = false`)

Default Human Review Lens output uses plain-English names rather than raw telemetry acronyms:

| Plain-English Name | Catalog ID | Tier / Grade | Meaning |
| :--- | :--- | :--- | :--- |
| **Unbounded loop risk** | `t1::loop_boundedness` | `T1` / `SyntacticApprox` | Syntactic bounded vs. unbounded loop inventory. |
| **Error-swallowing risk** | `t1::error_swallowing` | `T1` / `SyntacticApprox` | Syntactic swallowed errors, blind defaults, and `PoisonError::into_inner` recovery (excluding wildcard `let _ = <Result>`). |
| **Silent Result wildcard discard** | `hir::error_swallowing_wildcard_discard` | `T2` / `CompilerProven` | Type-checked HIR detection of `let _ = <Result>` discards. |
| **Invariant contract density** | `t1::contract_density` | `T1` / `Statistical` | Defensive assertion and typed-invariant density per function. |
| **Call-graph recursion risk** | `hir::call_graph_recursion` | `T2` / `CompilerProven` | DefId-resolved HIR call graph with Tarjan SCC direct & mutual recursion detection. |
| **Macro opacity** | `t1::macro_opacity` | `T1` / `Statistical` | Macro invocation opacity and expansion complexity ratio. |
| **Global mutable state footprint** | `t1::global_state` | `T1` / `SyntacticApprox` | Global statics, interior-mutable singletons, and shared mutable state fan-in. |

### 3.2 Ungated `DiagnosticShape` Detectors (`ObservationLedger.diagnostic_shape`)

- **`T1` size & nesting (relocated from `heur-hir`):** `t1::file_loc_warn` (excludes `include_str!`-only files via Cargo target roots + `mod` walk), `t1::fn_loc_warn`, `t1::deep_nesting` (source nesting excluding `.await`/`for`/`while` desugaring).
- **`T1` pure-syntactic telemetry:** `t1::sloc`, `t1::shape` (`FnShape` percentiles), `t1::unsafe_density`.
- **`T1` semantic & statistical shape:** `t1::allocation_intensity` (**Hot-path allocation intensity**), `t1::duplication`, `t1::stringly_typed`, `t1::parameter_mixup`, `t1::structural_zones` (`.heur/domain.toml` `advisory_structural_zones`).
- **`T2` HIR shape:** `hir::single_impl_trait`, `hir::pass_through_function` (`abstraction_without_generality`), `hir::boolean_trap`.
- **`ClippyIngest` style/shape (28 lints):** `clippy::struct_excessive_bools`, `clippy::large_enum_variant`, `clippy::fn_params_excessive_bools`, plus the 25 remaining `DEFAULT_STYLE_LINTS` (routed strictly to `diagnostic_shape.proxy_shape_notes`, rejected fail-closed in `[clippy_ingest].lints`).

### 3.3 Experimental `Wip` (`ObservationLedger.experimental`, 90-day TTL)

`semantic/sprawl`, `semantic/vector`, and `semantic/taxonomy` emit strictly into `ledger.experimental` and never enter baselines or gate verdicts.

---

## 4. Local Scoring, Layer B Caps & Verified Clippy Sidecars

### Local `ScoreBreakdown` (Layer A)

```text
total = severity_weight × axis_weight × context_multiplier × confidence_weight × excess_multiplier
```

- `severity_weight`: `Deny = 10.0`, `Warn = 3.0`, `Info = 1.0`.
- `axis_weight`: `Wcet = 5.0`, `Safety = 5.0`, `Correctness = 4.0`, `Interface = 3.0`, `Complexity = 2.0`.
- `context_multiplier`: `inside_drop × 3.0`, `inside_unsafe × 2.0`, `inside_loop × 1.3`, public `Fn`/`Method` `× 1.5`, private `Fn`/`Method` `× 0.8`.
- `confidence_weight`: `false_positive_shape` -> `0.10`, else explicit finding confidence, else built-in catalog default (no user-mutable weight overrides).
- `Finding.evidence`: capped at `4,096` bytes (`4 KiB`) per finding.

### Layer B Consumer Budgets & Churn Inquiry Routing

- **`--format pretty` (Human Review Lens):** `<= 35` lines by default (`--verbose` for full output); stateless 80th-percentile Diagnostic Shape hotspot ranking (`ACTIVE_LANE_PCT_THRESHOLD = 80.0`), plain-English labels, zero raw acronyms. With `--with-churn` (requires `T1`; warns and no-ops under `--tier T0`), adds at most `1` prioritized churn caveat line (`(+N more; run --verbose)` when multiple) and inline `[churn: N/30d]` / `[cooling]` cues derived statelessly from raw Layer A `metrics_snapshot.churn_inquiry` (`active_mass = Σ (1 / sqrt(n_files)) * exp(-age_days / 14) * exp(-lag_k / 100)`, `Active` iff `active_mass >= 0.15` with a `<= 30d`, `< 50`-file touch). `--verbose` renders `Churn Receipt` denominators (`ShallowHistory`, `NoRows`, `GitUnavailable`, `Truncated`, Laplace-smoothed `LowClassificationConfidence`), score decomposition, `<= 3` recent commit pointers, and `Active Churn Outside Shape Hotspots`.
- **`--format fix-plan`:** Invariant-only Markdown checklist; with `--with-churn`, appends `[active churn: N commit(s) in 30d]` inline after `` (`{id}`) `` on existing `Active` invariant findings only (never emits standalone churn tasks).
- **`--format agent-json` (Agentic Diff Lens):** `<= 32 KiB` summary envelope, `<= 20 KiB` `culprit_finding_ids`, `<= 256 KiB` touched-file detail (Hazard + Deny first), plus `TruncationNotice { omitted_count, full_ledger_path }`. Strictly omits all churn fields (`0` churn bytes).
- **`--format sarif` & `heur gate`:** Strictly decoupled from churn signals (`gate` verdicts, exit codes, `BaselineV2`, and `--require-improvement` ignore churn).
- **`--format json`:** Full verbatim Layer A `ObservationLedger` v2 (including additive `metrics_snapshot.churn_inquiry`, live `per_file_churn`, and legacy 3-variant `churn_caveat`).

### External `--clippy-json` Verification Requirements

For `--clippy-json <path>` to verify as `ExternalArtifactProvenance { verified: true }` and grant `ExternalIngested` resolution credit:

1. Companion `<path>.lints` sidecar exists listing one enabled `clippy::<name>` per line.
2. NDJSON contains a `{"reason":"build-finished","success":true}` record.
3. Artifact mtime / git `HEAD` freshness passes against the workspace.
4. `compiled_roots` covers the deepest owning workspace-member crate for each baseline entry path.

---

## 5. Useful `jq` Recipes (`ObservationLedger` v2 & `agent-json`)

```bash
# 1. Inspect comparability tuple, tier receipts, and external Clippy provenance
jq '{
  schema_version,
  heur_version: .comparability.heur_version,
  lint_set_version: .comparability.lint_set_version,
  rustc: .comparability.rustc_version_verbose,
  tiers: [.tier_receipts[] | {tier, state, measured: .files_measured, total: .files_total, invocations: .invocation_count}],
  external_artifacts: .comparability.external_artifacts
}' ledger.json

# 2. Separate Invariant Plane findings, Diagnostic Shape, Wip experimental, and T0 suppressions
jq '{
  invariant_findings: (.findings | length),
  by_detector: (.findings | group_by(.detector_id) | map({(.[0].detector_id): length}) | add // {}),
  suppressions: (.suppressions | length),
  diagnostic_shape: {
    file_loc: .diagnostic_shape.file_loc_hotspots,
    fn_loc: .diagnostic_shape.fn_loc_hotspots,
    nesting: .diagnostic_shape.nesting_hotspots,
    proxy_notes: (.diagnostic_shape.proxy_shape_notes | length)
  },
  experimental_wip: (.experimental // [] | length)
}' ledger.json

# 3. Inspect bounded agent-json gate verdict and culprit IDs
jq '{
  outcome,
  audit: .audit_summary,
  culprits: (.culprit_finding_ids | length),
  omitted_culprits: .omitted_culprit_count,
  truncated,
  retained_run_dir
}' gate-agent.json

# 4. Inspect Layer A churn inquiry receipt, caveats, and top recent-30d files
jq '{
  schema_version: .metrics_snapshot.churn_inquiry.schema_version,
  receipt: .metrics_snapshot.churn_inquiry.receipt,
  top_30d: (
    (.metrics_snapshot.churn_inquiry.files // {})
    | to_entries
    | sort_by(-.value.commits_30d, -.value.commits_180d, .key)
    | .[:10]
    | map({path: .key, c30: .value.commits_30d, c180: .value.commits_180d, touches: (.value.touches | length)})
  )
}' ledger.json
```
