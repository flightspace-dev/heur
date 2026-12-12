# heuristic-rs (`heur`) Metrics, Ledger & Gate Reference

Authoritative reference for Layer A (`ObservationLedger` v2), Layer B stateless consumer lenses, the Two-Plane Split, the unified `DetectorCatalog`, scoring formulas, `BaselineV2`, tiered gating, and fail-closed schema v2 configuration.

---

## 1. Two-Layer Consumer Model & Two-Plane Split

All outputs divide strictly into two layers:

- **Layer A — Immutable `ObservationLedger` (`schema_version = 2`, `--format json` verbatim):**
  Absolute, local, provenance-stamped facts, findings, canonical `T0` suppression sites, `TierReceipt`s, and `ComparabilityTuple`. Contains **zero** workspace-relative percentiles, **zero** mutable display weights, and **zero** cross-axis composite scores. `heur baseline`, `heur gate`, longitudinal history, and Layer B lenses read exclusively from Layer A.
- **Layer B — Stateless Consumer Lenses:** Pure projections computed on demand from Layer A:
  - **Human Review Lens (`--format pretty`, default):** Hard `<= 35`-line cap (`--verbose` for full breakdown), stateless 80th-percentile Diagnostic Shape hotspot ranking (`ACTIVE_LANE_PCT_THRESHOLD = 80.0`, churn-weighted when `--with-churn` is passed), and plain-English metric names (zero raw telemetry acronyms in default headers).
  - **Agentic Diff Lens (`--format agent-json`):** Bounded JSON `AgentJsonEnvelope` (`<= 32 KiB` summary, `<= 20 KiB` `culprit_finding_ids`, `<= 256 KiB` touched-file detail, Hazard + Deny prioritized) with deterministic `TruncationNotice { omitted_count, full_ledger_path }`.
  - **Code Scanning (`--format sarif`) & Remediation (`--format fix-plan`):** SARIF 2.1.0 and Markdown batch-grouped fix plans.

### Two-Plane Split

Every detector in `DetectorCatalog` belongs to exactly one plane:

1. **Invariant Plane (gated — `ObservationLedger.findings`):**
   - `Invariant(Hazard)`: Compiler-proven `T2` HIR hazards (`Safety`, `Correctness`, `Wcet`, soundness-bearing `Interface`) and verified `ExternalIngested` Clippy hazards (`guard_hazards` + safety/correctness `api_hygiene` + curated additive `[clippy_ingest].lints`).
   - `Invariant(AntiGaming)`: Deterministic `T0` production suppression accounting (`suppression_site`, excluding `#[cfg(test)]`) and fail-closed schema v2 / `PolicyDiff` validation.
2. **Diagnostic Shape Plane (ungated — `ObservationLedger.diagnostic_shape`):**
   - `file_loc_warn`, `fn_loc_warn`, `deep_nesting`, `abstraction_without_generality` (`single_impl_trait`, `pass_through_function`), `fn_shapes`, `boolean_trap`, `duplication`, `parameter_mixup`, `stringly_typed`, `advisory_structural_zones`, `allocation_intensity`, and the 28 style/shape Clippy lints (`struct_excessive_bools`, `fn_params_excessive_bools`, `large_enum_variant`, etc.).
   - Strictly excluded from `ObservationLedger.findings`, gated `AxisLedger`s, gate failures, and `--require-improvement` targets.
3. **Experimental (`Wip` — `ObservationLedger.experimental`):**
   - Unvalidated experimental clustering (`semantic/sprawl`, `semantic/vector`, `semantic/taxonomy`). Carries a fixed 90-day TTL (`expires_on`, checked under `HEUR_CHECK_WIP_TTL=1` in maintainer CI; never breaks default `cargo test`). Strictly excluded from baselines and gates.

---

## 2. Execution Tiers, Receipts & `EvidenceGrade` Firewall

| Tier | Toolchain & Engine | What Runs | Max Evidence Grade |
| :--- | :--- | :--- | :--- |
| **`T0`** | Stable (`heur`) | Git `--since` diff scoping, schema v2 config/policy validation, canonical production `SuppressionSite` extraction | `SyntacticApprox` |
| **`T1`** | Stable (`heur`) | Single-parse `WorkspaceSourceCache` (`1x cargo metadata`, `1x syn::parse_file` + `SlocIndex`), `file_loc_warn` / `fn_loc_warn` / `deep_nesting`, `sloc` / `shape` / `unsafe_density`, assurance & semantic telemetry, Two-Plane `--clippy-json` ingestion | `SyntacticApprox`, `Statistical`, `ExternalIngested` |
| **`T2`** | Floating Nightly (`heur-hir`) | 15 `GateEligible` HIR hazard lints, 2 `DiagnosticShape` HIR lints (`abstraction_without_generality`), `analyzed_files`, and 3 type-dependent observational passes (`boolean_trap`, `call_graph_recursion`, `error_swallowing` wildcard `Result` discards) | `CompilerProven` |

### Universal `MeasurementState` & `TierReceipt`

Every tier emits a `TierReceipt { tier, state, files_measured, files_total, skipped_files, duration_ms, invocation_count }` where `state` is one of:

- `Measured` — full measurement succeeded (`T2` also requires `invocation_count > 0`).
- `Degraded { reason }` — executed with partial skips (e.g., `T1` skipping `> 2 MiB` or `@generated` files recorded in `skipped_files`, or single-file parse errors).
- `Skipped { reason }` — tier not requested (e.g., `T2` during `--stage fast`). Never mistaken for zero findings.
- `Unverified { reason }` — evidence lacked required provenance (e.g., missing `.lints` sidecar).
- `Failed { reason }` — tier execution failed (e.g., missing `heur-hir`, wire mismatch, or wrapped command failure).

### `EvidenceGrade` Non-Downgrade Partial Order

```text
CompilerProven  >  ExternalIngested  >  SyntacticApprox
(Statistical is incomparable with finding grades and never resolves findings)
```

During `heur gate` (`classify_with_resolved`), `heur baseline merge`, and `heur baseline capture`:

- A weaker or incomparable tier can never mark a stronger-tier baseline entry as `Resolved`; absent entries whose tier was `Skipped`, `Failed`, `Unverified`, degraded on that file (`skipped_files`), or whose `rule_revision` changed route to `unverified_disappearances` (zero resolved credit) and remain preserved in the baseline.
- `heur baseline capture` refuses to overwrite existing entries captured at a stronger `EvidenceGrade` unless `--replace-tiers` is passed.

---

## 3. Unified `DetectorCatalog` & Plain-English Labels

`DetectorCatalog` (`crates/heur-core/src/catalog/`, `LINT_SET_VERSION = "0.1.0-v2"`) registers every `T0`, `T1`, `T2`, and `ClippyIngest` detector and metric family.

### Plain-English Telemetry Labels (Layer B Human Review Lens)

Default `--format pretty` output uses plain-English metric names rather than opaque acronyms:

| Plain-English Name | Catalog ID | Tier / Engine | Plane | Stage |
| :--- | :--- | :--- | :--- | :--- |
| **Unbounded loop risk** | `t1::loop_boundedness` | `T1` / `SynAst` | `Invariant(Hazard)` | `Advisory` |
| **Error-swallowing risk** | `t1::error_swallowing` | `T1` / `SynAst` | `Invariant(Hazard)` | `Advisory` |
| **Silent Result wildcard discard** | `hir::error_swallowing_wildcard_discard` | `T2` / `RustcHir` | `Invariant(Hazard)` | `Advisory` |
| **Invariant contract density** | `t1::contract_density` | `T1` / `Statistical` | `Invariant(Hazard)` | `Advisory` |
| **Hot-path allocation intensity** | `t1::allocation_intensity` | `T1` / `Statistical` | `DiagnosticShape` | `Advisory` |
| **Call-graph recursion risk** | `hir::call_graph_recursion` | `T2` / `RustcHir` | `Invariant(Hazard)` | `Advisory` |
| **Macro opacity** | `t1::macro_opacity` | `T1` / `Statistical` | `Invariant(Hazard)` | `Advisory` |
| **Global mutable state footprint** | `t1::global_state` | `T1` / `SynAst` | `Invariant(Hazard)` | `Advisory` |

### Lifecycle Stages

- **`Wip { expires_on }`** — Experimental; serialized strictly under `ledger.experimental`; ineligible for baselines or gates; fixed 90-day expiration enforced under `HEUR_CHECK_WIP_TTL=1`.
- **`Advisory`** — Measured and emitted in Layer A/B telemetry; never fails gates by default; eligible for corpus promotion.
- **`GateEligible`** — Validated and eligible for enforcement on the Invariant Plane.
- **`Retired`** — Removed; cannot emit active findings.

### `GateEligible` Finding Emitters

1. **`T0` (`Invariant(AntiGaming)`, `SyntacticApprox`):** `t0::suppression_site` (`suppression_site`).
2. **`T1` / `ClippyIngest` (`Invariant(Hazard)`, `ExternalIngested` — 9 built-in):**
   - Guard hazards (4): `clippy::await_holding_lock`, `clippy::await_holding_refcell_ref`, `clippy::significant_drop_tightening`, `clippy::significant_drop_in_scrutinee`.
   - Safety / correctness API hygiene (5): `clippy::fallible_impl_from`, `clippy::undocumented_unsafe_blocks`, `clippy::missing_safety_doc`, `clippy::panic_in_result_fn`, `clippy::unwrap_used`.
   - Plus any curated non-shape Clippy hazard lint listed in `[clippy_ingest].lints`.
3. **`T2` / `RustcHir` (`Invariant(Hazard)`, `CompilerProven` — 15 lints):**
   `panic_in_drop` (strict candidate; `deny` under `--strict`), `unsafe_impl_send_sync`, `blocking_call_in_async`, `cancellation_unsafe_select`, `detached_infinite_task`, `durability_drain_before_commit`, `dynamic_library_handle_escape`, `path_to_str_unwrap`, `sync_block_on_runtime`, `unbounded_channel`, `unwrap_in_result_fn` (covers `.unwrap()`, `.expect()`, and `unreachable!()` with dominating-guard `unwrap_proof`), `code_before_main`, `io_in_constructor`, `deref_polymorphism`, `public_error_api`.

### Ungated `DiagnosticShape` Detectors (`ObservationLedger.diagnostic_shape`)

- **`T1` syntactic lints (3):** `t1::file_loc_warn` (excludes `include_str!`-only files via Cargo target roots + `mod` walk), `t1::fn_loc_warn`, `t1::deep_nesting` (source nesting excluding `.await`/`for`/`while` desugaring). `#[allow(...)]` does not silently suppress Diagnostic Shape telemetry.
- **`T1` pure-syntactic telemetry (3):** `t1::sloc`, `t1::shape` (`FnShape` percentiles), `t1::unsafe_density`.
- **`T1` semantic advisory (4):** `t1::duplication`, `t1::stringly_typed`, `t1::parameter_mixup`, `t1::structural_zones`.
- **`T2` HIR advisory (3):** `hir::single_impl_trait`, `hir::pass_through_function`, `hir::boolean_trap`.
- **`ClippyIngest` style/shape (28):** `clippy::struct_excessive_bools`, `clippy::large_enum_variant`, `clippy::fn_params_excessive_bools`, and the remaining 25 `DEFAULT_STYLE_LINTS` (`borrowed_box`, `clone_on_ref_ptr`, `collapsible_str_replace`, `dbg_macro`, `derivable_impls`, `enum_glob_use`, `format_push_string`, `implicit_clone`, `inefficient_to_string`, `len_without_is_empty`, `match_wildcard_for_single_variants`, `needless_for_each`, `new_without_default`, `ptr_arg`, `rc_buffer`, `rc_mutex`, `redundant_clone`, `ref_option`, `should_implement_trait`, `string_add`, `todo`, `unimplemented`, `unnecessary_unwrap`, `wildcard_imports`, `wrong_self_convention`).

---

## 4. Local Finding Scoring (`ScoreBreakdown`)

Every `LedgerFinding` carries a local, deterministic `ScoreBreakdown` computed strictly from finding attributes (zero workspace-relative percentiles, zero user-mutable weight overrides):

```text
total = severity_weight × axis_weight × context_multiplier × confidence_weight × excess_multiplier
```

- **Severity:** `Deny = 10.0`, `Warn = 3.0`, `Info = 1.0`.
- **Axis:** `Wcet = 5.0`, `Safety = 5.0`, `Correctness = 4.0`, `Interface = 3.0`, `Complexity = 2.0`.
- **Context (multiplicative):** `inside_drop × 3.0`, `inside_unsafe × 2.0`, `inside_loop × 1.3`, public `Fn`/`Method` `× 1.5`, private `Fn`/`Method` `× 0.8`, `pub(crate)`/other `× 1.0`.
- **Confidence:** `false_positive_shape` set -> fixed `0.10`; else explicit finding `confidence`; else built-in catalog default (`1.00` for `panic_in_drop`, `0.95` for `ClippyIngest` hazards and `unbounded_channel`, `0.90` for `unwrap_in_result_fn` / `blocking_call_in_async` / `public_error_api`, etc.); else `0.60`.
- **Excess:** `1.0` unless threshold-relative `Excess` is present (`NestingDepth`: `1 + (depth - threshold) / threshold` capped at `3.0`; `FnSloc`: `1 + 0.5 * log2(actual / threshold)` capped at `2.5`; `FileSloc`: `1 + 0.25 * log2(actual / threshold)` capped at `1.8`).
- **`Finding.evidence`:** Preserved through `collector::resolve` with a hard `4,096`-byte (`4 KiB`) serialized JSON cap per finding.

---

## 5. Two-Plane Clippy Ingestion & Provenance

External `--clippy-json <path>` and managed `heur scan --clippy` (which invokes `cargo clippy` without hardcoded `+nightly` and preserves `--cap-lints warn`) partition diagnostics strictly across the Two-Plane Split:

- **9 built-in hazard lints** (+ curated additive `[clippy_ingest].lints`) emit `LedgerFinding` records with `EvidenceGrade::ExternalIngested` into `ObservationLedger.findings`.
- **28 style/shape lints** route strictly to `ObservationLedger.diagnostic_shape.proxy_shape_notes` (never entering `findings`, `AxisLedger`, or `GateOutcome`). Adding any `DiagnosticShape` lint or Clippy lint group (`clippy::all`, `clippy::pedantic`, etc.) to `[clippy_ingest].lints` fails closed at config load.
- **Verification checks for `ExternalArtifactProvenance` (`verified: true`):**
  1. Matching `<path>.lints` sidecar listing enabled `clippy::<name>` lints (one per line).
  2. `build-finished: true` record in the Clippy NDJSON stream.
  3. Freshness against git `HEAD` and workspace file mtimes.
  4. Deepest owning workspace-member root coverage (`compiled_roots` vs `workspace_roots`) so compiling only one workspace crate cannot claim zero findings in an uncompiled member crate.

---

## 6. Layer A Wire Schemas (`ObservationLedger` v2 & `BaselineV2`)

### `ObservationLedger` (`schema_version = 2`)

Top-level keys emitted by `--format json`:

- `schema_version`: `2` (validated fail-closed on load).
- `run_id`, `generated_at`
- `comparability` (`ComparabilityTuple`): `schema_version` (`2`), `heur_version`, `heur_git_sha`, `lint_set_version` (`"0.1.0-v2"`), `rustc_version_verbose`, `wrapped_command`, `feature_flags`, `rustflags`, `repo_head_sha`, `external_artifacts`, `policy_snapshot`.
- `tier_receipts`: `Vec<TierReceipt>` (`T0`, `T1`, `T2`).
- `findings`: `Vec<LedgerFinding>` — `Invariant(Hazard | AntiGaming)` findings only.
- `experimental`: `Vec<LedgerFinding>` — `Wip` output only (omitted when empty).
- `suppressions`: `Vec<SuppressionSite>` — canonical `T0` production suppressions (excluding `#[cfg(test)]`).
- `diagnostic_shape`: `DiagnosticShapeSummary` (`file_loc_hotspots`, `fn_loc_hotspots`, `nesting_hotspots`, `proxy_shape_notes`, `file_loc_items`, `fn_loc_items`, `nesting_items`, `fn_shapes`).
- `per_file_sloc`: `BTreeMap<String, FileSloc>`.
- `touched_files`, `since_ref` (when `--since` is provided).
- `metrics_snapshot`: absolute assurance, churn, semantic, and legacy rollup facts (zero relative percentiles or mutable display weights).

### `BaselineV2` (`.heur/baseline.json`, `schema_version = 2`)

- `schema_version`: `2` (v1 baselines refuse with exit `2` and guidance to run `heur baseline capture`).
- `comparability`: `ComparabilityTuple` including `policy_snapshot` (100% of `.heur/policy.toml`).
- `tier_receipts`: persisted `Vec<TierReceipt>` for `baseline_coverage_ratio` calculation.
- `entries`: `Vec<BaselineEntryV2>` (`id`, `reconciliation_keys`, `detector_id`, `lint`, `path`, `line`, `severity`, `axis`, `evidence_grade`, `rule_revision`, `first_seen`, `last_seen`, optional `allowed_until`, `rationale`, `owner_review`, `accepted_weight`).
- `approved_suppressions`: `Vec<ApprovedSuppression>` (`path`, `kind`: `allow | expect | dev_only_feature | justification_comment`, `lint_or_feature`, `count` multiplicity anchor, optional `rationale`, `allowed_until`). Count multiplicity prevents a single baseline entry from silently whitelisting unlimited new suppressions in the same file.

---

## 7. Two-Plane `AuditMetrics`, Gate Contract & `--require-improvement`

### Two-Plane `AuditMetrics`

- `safety: AxisLedger` — independently conserved under `--require-improvement`.
- `hazard: AxisLedger` — all `Invariant(Hazard)` axes (`Safety` + `Correctness` + `Wcet` + gated `Interface`).
- `anti_gaming: AxisLedger` — `Invariant(AntiGaming)` findings.
- `suppressions: SuppressionSummary` (`hazard_unbaselined_new`, `non_hazard_unbaselined_new`, `baseline_approved`):
  - **Hazard bucket:** suppressions targeting `Invariant(Hazard)` / `Invariant(AntiGaming)` lints (`heur::*`, gated Clippy hazard lints), blanket groups (`warnings`, `clippy::all`, `clippy::pedantic`, etc.), `clippy::too_many_arguments`, `dev_only_features` exclusions, and `justification_comment_markers`.
  - **Non-hazard bucket:** benign style / `DiagnosticShape` `#[allow]`/`#[expect]` attributes (gated when `suppression_gate = "all"`).
  - Inline comments are unprivileged declarations; justification authority lives strictly in `.heur/baseline.json`'s `approved_suppressions`.
- `diagnostic_shape: DiagnosticShapeSummary` — ungated; carries zero weight in `GateOutcome`.
- `per_file_deltas: Vec<FileAxisDelta>` — per-file `new`/`resolved`/`unverified_disappearances`.

Each `AxisLedger` tracks `{ baseline_count, current_count, new_count, resolved_count, unverified_disappearances }`.

### 3-State `GateOutcome`, `GateRefusal` & Exit Codes

| Exit | `GateOutcome` | Details |
| :---: | :--- | :--- |
| **`0`** | `Pass` | All enabled policy checks (and `--require-improvement`, if set) passed. |
| **`1`** | `Fail` | Code regressed (`NewDenies`, `NewHazards`, `NewAntiGaming`, `ExpiredExemptions`, `NewHazardSuppressions`, `NewNonHazardSuppressions`, or `RequireImprovementNotMet`). **Retains `run_dir`.** |
| **`2`** | `Refused(GateRefusal)` | Typed refusal: `EnvOverrideForbidden`, `PolicyRelaxed`, `MissingRequiredTier`, `NightlyAbiDrift`, `InsufficientCoverage` (workspace-wide `T1`/`T2` only; `files_total == 0` refuses), `InvalidConfig`, or `BaselineIncompatible`. **Retains `run_dir`.** |
| **`3`** | *(process error)* | Internal tool or I/O crash. |

### `--require-improvement` (7 Invariants)

Passes only when **all seven** hold:

1. `hazard.current_count < hazard.baseline_count` via verified findings only (zero credit from `unverified_disappearances`).
2. `safety.new_count == 0`.
3. `new_denies == 0`.
4. Zero new unbaselined suppressions under the active `policy.gate.suppression_gate` mode.
5. `anti_gaming.new_count == 0`.
6. Coverage ratio conserved (`files_total > 0`, `files_measured / files_total >= baseline_coverage_ratio` from persisted `BaselineV2.tier_receipts`, and `>= policy.gate.coverage_floor`).
7. `ComparabilityTuple.feature_flags` is a semantic superset of the baseline's active features.

---

## 8. Layer B Lenses, Churn & Advisory Telemetry

- **Human Review Lens (`--format pretty`):** Default mode caps output at `<= 35` lines (`DEFAULT_HUMAN_MAX_LINES = 35`), surfaces `ComparabilityTuple` summary, `TierReceipt` states, Invariant Plane counts/deltas, at most `1` prioritized churn caveat line (collapsing extra caveats via `(+N more; run --verbose)`), and top `5` churn-weighted Diagnostic Shape hotspots computed statelessly via 80th-percentile ranking (`ACTIVE_LANE_PCT_THRESHOLD = 80.0`) with inline `[churn: N/30d]` / `[cooling]` cues. Pass `--verbose` for full breakdowns (`Churn Receipt` denominators, `raw_pressure`/`active_mass`/`churn_weight` decomposition, up to `3` recent commit pointers, and `Active Churn Outside Shape Hotspots`).
- **Agentic Diff Lens (`--format agent-json`):** Hard caps: `culprit_finding_ids <= 20 KiB`, summary envelope `<= 32 KiB`, full touched-file detail `<= 256 KiB`. Prioritizes `Hazard` then `Deny` findings; omits `DiagnosticShape`, `Wip`, and all churn fields (`0` churn bytes); sets `truncated: Some(TruncationNotice { omitted_count, full_ledger_path })` whenever truncated.
- **Git Churn Inquiry (`--with-churn`):** Requires tier `T1` (`--tier T0 --with-churn` emits a one-line stderr warning and is a no-op). Runs a single bounded `git log --no-merges --no-renames --name-only -z -- ':(top)*.rs'` pass anchored to `HEAD`'s committer time (`180d` window with 14d `--since` buffer, `5,000`-commit cap, `5 s` wall-clock timeout discarding partial files on timeout, `4 KiB` bounded stderr) intersected strictly against live production-scanned files (`sloc_index`). Persists strictly raw observations in Layer A under additive `metrics_snapshot.churn_inquiry` (`schema_version = 1`, `LEDGER_SCHEMA_VERSION = 2`) with a typed `ChurnReceipt` (zero host absolute paths, collection state `Measured | Degraded | Failed`, integrity counters, and factual caveats `ShallowHistory`, `NoRows`, `GitUnavailable`, `Truncated`, and Laplace-smoothed `LowClassificationConfidence`), alongside backward-compatible live `per_file_churn` (`commits_180d`) and legacy 3-variant `churn_caveat`. Layer B computes continuous dual-clock `active_mass = Σ (1 / sqrt(n_files)) * exp(-age_days / 14) * exp(-lag_k / 100)` and classifies `Active` (`active_mass >= 0.15` with a `<= 30d`, `< 50`-file touch) vs. `Cooling` statelessly in memory. Routing: `pretty` (`<= 1` caveat line + inline tags), `--verbose` (full receipt + decomposition + outside-shape list), `json` (verbatim), `fix-plan` (inline `[active churn: N commit(s) in 30d]` suffix on existing invariant findings only); strictly excluded from `agent-json`, `sarif`, `heur gate` verdicts/exit codes, `BaselineV2`, and `--require-improvement`.
- **Pure-Syntactic `T1` Telemetry (`WorkspaceSourceCache`):** Single `cargo metadata` call and single read + `syn::parse_file` + `SlocIndex` per workspace `.rs` file. Skips files `> 2 MiB` or `@generated`, recording them in `TierReceipt.skipped_files` (`MeasurementState::Degraded`).

---

## 9. Fail-Closed Schema v2 Configuration & Reproducibility

Strictly two TOML files are permitted inside `.heur/` (both require `schema_version = 2` and `#[serde(deny_unknown_fields)]`):

1. **`.heur/domain.toml`** — Ungated advisory vocabulary & `[diagnostic_shape]` display thresholds (`file_loc`, `fn_loc`, `nesting`). Edits never trigger `PolicyRelaxed`.
2. **`.heur/policy.toml`** — Gated, `CODEOWNERS`-lockable policy (`[tiers]`, `[gate]`, `[clippy_ingest]`, `[exclusions]`, `[trigger_lists]`). 100% canonicalized into `PolicySnapshot` with zero carve-outs. Any policy edit removing a tier, lowering `coverage_floor`, disabling a `fail_on_*` flag, weakening `suppression_gate` (`all -> hazard_only -> off`), disabling `clippy_ingest.use_defaults` or removing a lint, adding to `[exclusions]` or `application_libraries`, or removing from `durability_hints`/`blocking_callees`/`unbounded_channel_paths` evaluates as `PolicyDiff::Relaxed` (including mixed edits) and refuses `heur gate` with exit `2`.

Any extra `.heur/*.toml` file, legacy config directory, or user-supplied `HEUR_*`/`HEURISTIC_*` env var (other than internal IPC `HEURISTIC_RUN_DIR` and `HEUR_HIR_BIN`) fails closed in `heur gate` with exit `2`.

### Reproducibility Checklist

Every `ObservationLedger` v2 and `BaselineV2` records its full comparability tuple (`schema_version`, `heur_version`, `heur_git_sha`, `lint_set_version`, `rustc_version_verbose`, `wrapped_command`, `feature_flags`, `rustflags`, `repo_head_sha`, `external_artifacts`, `policy_snapshot`) alongside `tier_receipts` so every audit verdict is reproducible and self-explaining.
