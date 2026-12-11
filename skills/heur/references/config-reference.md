# `heur` Configuration Reference (Schema v2)

All workspace configuration lives in `<workspace>/.heur/` across **strictly two** fail-closed TOML files — `.heur/domain.toml` and `.heur/policy.toml` — both requiring `schema_version = 2` and rejecting unknown fields (`#[serde(deny_unknown_fields)]`).

Run `heur init` once per workspace to scaffold both starter files (non-destructive unless `--force` is passed) and idempotently add `.heur/out/` and `.heur/reports/` to `.gitignore`. Run `heur init --print-workspace-lints` to print a copy-pasteable 37-lint `[workspace.lints.clippy]` snippet for `Cargo.toml`.

**Fail-closed directory & schema rules:**

- Any unrecognized `.heur/*.toml` filename or legacy configuration directory fails closed with exit code `2`.
- Syntax errors, unknown keys, invalid globs, or `schema_version != 2` fail closed with exit code `2`.
- `heur scan` and `heur fix-plan` run zero-config and read-only when `.heur/` is absent (using built-in schema v2 defaults; `--allow-uninitialized` is accepted only as a deprecated no-op on both). `heur gate` fails closed on missing `.heur/` (no bypass flag), while `heur baseline capture` fails closed unless `--allow-uninitialized` is explicitly passed.

---

## Environment variables (Strict Ban in `heur gate`)

User-supplied `HEUR_*` and `HEURISTIC_*` configuration or strictness overrides are banned:

- **`heur gate`:** Refuses with `GateRefusal::EnvOverrideForbidden` (exit code `2`) if ANY `HEUR_*` or `HEURISTIC_*` variable is set outside the two internal IPC variables below.
- **`heur scan`:** Warns and ignores forbidden `HEUR_*` / `HEURISTIC_*` variables.
- **`RUSTFLAGS`:** Always stamped verbatim into `ComparabilityTuple.rustflags` for auditability.

| Variable | Role | Notes |
| :--- | :--- | :--- |
| `HEUR_HIR_BIN` | Internal IPC / binary discovery | Optional explicit path to the `heur-hir` binary (checked before sibling-of-`heur` and `$PATH`). |
| `HEURISTIC_RUN_DIR` | Internal orchestrator IPC | Directory carrying `hir_config.json` and per-invocation reports during `T2` runs. Set automatically by `heur`. |
| `CARGO_TARGET_DIR` | Cargo build isolation (`T2`) | Defaults to `target/heur` during wrapped `T2` runs; point to a fresh directory for repeatable audits. |
| `RUSTC` / `RUSTC_WORKSPACE_WRAPPER` | `T2` compiler wiring | Set automatically by `heur` to `<heur-hir-sysroot>/bin/rustc` and `<heur-hir>` during `T2` runs so dependencies and `heur-hir` share one ABI. |

---

## 1. `.heur/domain.toml` — Ungated Advisory Vocabulary & Display Thresholds

Edits to `.heur/domain.toml` **never** alter gated Invariant Plane findings and **never** trigger `GateRefusal::PolicyRelaxed`. Teams may iterate freely on domain vocabulary and human display thresholds without recapturing `.heur/baseline.json`.

```toml
schema_version = 2

# Peer-class labels that qualify mixed-class duplication for advisory escalation.
cross_boundary_peer_classes = ["authority", "boundary"]

# Boilerplate token markers excluded/tracked for advisory boundary-friction ceremony.
ceremony_markers = [
    ".as_object()",
    ".as_object_mut()",
    ".map_err(",
]

# Ungated Human Review Lens display thresholds ONLY (never alter gate verdicts).
[diagnostic_shape]
file_loc = 500       # >= 1 (default: 500 SLOC)
fn_loc = 80          # >= 1 (default: 80 SLOC)
nesting = 4          # >= 1 (default: 4; fires at source nesting depth >= 5)

# Advisory normative comment-contract vocabulary (scoring weights are fixed).
[comment_rules]
terms = ["must", "idempotent", "atomic", "never", "invariant"]
context_peer_classes = ["authority", "store", "protocol"]

# Ordered peer-class glob rules (first match wins; unmatched -> "core").
[[peer_classes]]
class = "authority"
globs = ["crates/core/src/store/**", "crates/core/src/model/**"]

[[peer_classes]]
class = "boundary"
globs = ["crates/api/src/**", "crates/cli/src/**"]

# Advisory syntactic import-isolation zones (T1 DiagnosticShape telemetry).
# For hard enforcement, use Rust crate boundaries, #![forbid(unsafe_code)], and clippy.toml.
[[advisory_structural_zones]]
name = "domain_isolation"
paths = ["crates/core/src/model/**"]
disallowed_imports = ["std::fs::*", "std::net::*", "tokio::io::*"]
allowed_imports = ["std::net::IpAddr", "std::net::SocketAddr"]
exempt_paths = ["crates/core/src/model/wiring.rs"]

# Path-scoped vocabulary removed from advisory duplication cosine scoring only.
[[duplication_filters]]
glob = "crates/ui/src/views/**"
terms = ["styled", "span", "frame", "rect", "block", "border"]

# Domain-specific invariant terms for advisory invariant-density telemetry.
[[invariant_terms]]
term = "apply_changeset"
weight = 1.5                # finite, > 0.0 (default: 1.0)
match_mode = "identifier"   # "token" (default) | "substring" | "identifier"

[[invariant_terms]]
term = "TransactionGuard::"
weight = 1.2
match_mode = "token"        # strips Rust comments and string/char literals
```

Validation rules for `.heur/domain.toml`:

- `schema_version` must equal `2`.
- All globs are validated with `globset` at load time; use `**` to cross directory separators.
- `match_mode = "identifier"` rejects non-identifier strings fail-closed.
- `diagnostic_shape.{file_loc, fn_loc, nesting}` must each be `>= 1` and fit in `u32`.

---

## 2. `.heur/policy.toml` — Gated Policy & Trigger Lists (`CODEOWNERS`-Lockable)

**100% of `.heur/policy.toml` is canonicalized into `PolicySnapshot` with zero ungated carve-outs.** Lock this file via Git `CODEOWNERS` independently from `.heur/domain.toml`.

```toml
schema_version = 2

# Workflow stages selected by `--stage fast` (default for `heur gate`) or `--stage full`.
[tiers]
fast = ["T0", "T1"]
full = ["T0", "T1", "T2"]

# Gate enforcement switches and coverage floor.
[gate]
fail_on_new_denies = true
fail_on_new_hazards = true
fail_on_new_anti_gaming = true
fail_on_expired_exemptions = true
# Baseline-anchored suppression gating: "off" | "hazard_only" (default) | "all"
suppression_gate = "hazard_only"
# Workspace-wide required-tier coverage percentage in 0.0..=100.0 (default: 80.0).
# Fraction-shaped values in (0.0, 1.0) like 0.8 are rejected fail-closed.
coverage_floor = 80.0

# Two-Plane Clippy hazard ingestion policy.
[clippy_ingest]
# Enables the 9 built-in hazard Clippy lints (4 guard_hazards + 5 safety/correctness api_hygiene).
use_defaults = true
# Additive curated hazard Clippy lints (`clippy::<snake_case>`).
# Lint groups (`clippy::all`, `clippy::pedantic`, etc.) and DiagnosticShape lints fail closed.
lints = []

# Exclusions masking or annotating gated checks (adding entries relaxes policy).
[exclusions]
dev_only_features = []
justification_comment_markers = ["// discarded-error-ok:"]

# Detector trigger lists controlling gated Invariant Plane checks.
[trigger_lists]
# Module-name hints for `durability_drain_before_commit`.
# An empty list (`[]`) expands to the 11 built-in defaults (`DEFAULT_DURABILITY_HINTS`);
# replacing `[]` with custom entries without keeping those defaults removes them and triggers `PolicyDiff::Relaxed`.
durability_hints = []
# Additional exact resolved callee paths for `blocking_call_in_async`.
blocking_callees = []
# Relative workspace path prefixes enabling `unbounded_channel` (no `..` or absolute paths).
unbounded_channel_paths = []
# Underscored Rust crate names exempted from `public_error_api` (adding entries relaxes policy).
application_libraries = []
```

### Monotonic `PolicyDiff` Rules (`Unchanged`, `Tightened`, `Relaxed`)

Every `BaselineV2` records `comparability.policy_snapshot`. On `heur gate`, comparing current `.heur/policy.toml` against the baseline snapshot uses strict set inclusion; **any mixed edit containing at least one relaxation evaluates as `PolicyDiff::Relaxed`** and refuses the gate with exit code `2`:

| Field | Triggers `PolicyRelaxed` when... |
| :--- | :--- |
| `[tiers].{fast, full}` | Any tier is removed from `fast` or `full`. |
| `[gate].fail_on_*` | Any boolean flips `true -> false`. |
| `[gate].suppression_gate` | Weakens along `all -> hazard_only -> off`. |
| `[gate].coverage_floor` | Decreases below the baseline floor. |
| `[clippy_ingest].use_defaults` | Flips `true -> false`. |
| `[clippy_ingest].lints` | Any previously enabled lint is removed. |
| `[exclusions].*` | Any entry is added to `dev_only_features` or `justification_comment_markers`. |
| `[trigger_lists].{durability_hints, blocking_callees, unbounded_channel_paths}` | Any effective entry is removed (note: empty `durability_hints = []` expands to the 11 built-in `DEFAULT_DURABILITY_HINTS`, so replacing `[]` with `["custom"]` without keeping the defaults removes them and triggers `PolicyRelaxed`). |
| `[trigger_lists].application_libraries` | Any crate exemption is added. |

To intentionally adopt a relaxed policy, commit a human-reviewed `heur baseline capture`.

---

## 3. `.heur/baseline.json` — Schema v2 Baseline (`BaselineV2`)

Managed via `heur baseline capture`, `heur baseline merge`, and `heur baseline show`. Legacy v1 baselines are refused with exit code `2` and guidance to run `heur baseline capture`.

Key persisted fields:

- `schema_version`: `2`.
- `comparability`: full `ComparabilityTuple` (`heur_version`, `heur_git_sha`, `lint_set_version`, `rustc_version_verbose`, `wrapped_command`, `feature_flags`, `rustflags`, `repo_head_sha`, `external_artifacts`, `policy_snapshot`).
- `tier_receipts`: persisted per-tier `(files_measured, files_total)` receipts used to enforce coverage-ratio conservation under `--require-improvement`.
- `entries`: `Vec<BaselineEntryV2>` carrying `id`, `reconciliation_keys`, `detector_id`, `lint`, `path`, `line`, `severity`, `axis`, `evidence_grade`, `rule_revision`, `first_seen`, `last_seen`, and optional human-reviewed `allowed_until`, `rationale`, `owner_review`.
- `approved_suppressions`: `Vec<ApprovedSuppression>` carrying `{ path, kind, lint_or_feature, count, rationale?, allowed_until? }` where `kind` is `allow | expect | dev_only_feature | justification_comment` and `count` anchors the exact approved multiplicity in that file so one entry cannot whitelist unlimited new suppressions.

**`EvidenceGrade` capture & merge guard:**

- `heur baseline merge` never removes a stronger-grade entry when a weaker tier ran (or when a tier was `Skipped`, `Failed`, `Unverified`, or `Degraded` on that file).
- `heur baseline capture` refuses to overwrite existing entries captured at a stronger `EvidenceGrade` unless `--replace-tiers` is passed.
