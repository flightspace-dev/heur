# heuristic-rs (`heur`) — Contributor Notes

See [AGENTS.md](AGENTS.md) for the authoritative workspace architecture, build commands, two-crate stable/nightly boundary, schema v2 configuration rules, and lint-authoring guide.

## Key Invariants to Preserve

1. **Stable/nightly split:** `crates/heur-core` (`heur`) MUST stay 100% stable Rust with zero `rustc_private` imports and zero network egress. Only `crates/heur-hir` (`heur-hir`) uses `#![feature(rustc_private)]` and floating nightly.
2. **Fail-closed schema v2 config:** Only `.heur/domain.toml` (ungated advisory vocabulary & `[diagnostic_shape]` display thresholds) and `.heur/policy.toml` (gated, `CODEOWNERS`-lockable, 100% canonicalized into `PolicySnapshot`) are allowed. Extra `.heur/*.toml` files, legacy config directories, and user `HEUR_*`/`HEURISTIC_*` env vars (outside internal IPC `HEURISTIC_RUN_DIR` and `HEUR_HIR_BIN`) fail closed with exit `2`.
3. **Two-Plane Split:** Gated `Invariant(Hazard | AntiGaming)` findings go to `ObservationLedger.findings`; size, nesting, and proxy-shape telemetry (`file_loc_warn`, `fn_loc_warn`, `deep_nesting`, `abstraction_without_generality`, `fn_shapes`, and the 28 style/shape Clippy lints) go exclusively to ungated `ObservationLedger.diagnostic_shape`; `Wip` detectors go exclusively to `ObservationLedger.experimental`.
4. **Evidence-Grade firewall:** `CompilerProven > ExternalIngested > SyntacticApprox` (`Statistical` is incomparable). Weaker tiers never resolve or overwrite stronger-tier `BaselineV2` entries without explicit `--replace-tiers`.
5. **Single-parse `T1` discipline:** All `heur-core` syntactic/statistical passes read from `&WorkspaceSourceCache` (1x `cargo metadata`, 1x `syn::parse_file` per file).
6. **Verification before commit:**
   ```bash
   cargo +stable fmt --all -- --check
   cargo +stable test --locked -p heur
   cargo +nightly test --locked -p heur-hir
   sh scripts/gate
   ```
