use super::workspace::{WorkspaceInfo, WorkspaceMember};
use crate::config::domain::{
    DEFAULT_DIAGNOSTIC_FILE_LOC, DEFAULT_DIAGNOSTIC_FN_LOC, DEFAULT_DIAGNOSTIC_NESTING,
};
use crate::config::{CONFIG_SCHEMA_VERSION, DEFAULT_COVERAGE_FLOOR};
use crate::lenses::push_fmt;
use crate::metrics::assurance::{api_hygiene, guard_hazards};

const DOMAIN_TOML_HEADER: &str = "\
# `.heur/domain.toml` — Schema v2 ungated advisory vocabulary & Human Review Lens display thresholds.
#
# Strictly validated with `#[serde(deny_unknown_fields)]`.
# IMPORTANT: Editing `.heur/domain.toml` NEVER alters gated Invariant Plane findings
# and NEVER triggers `PolicyRelaxed` — teams may tune vocabulary and display thresholds
# freely without `CODEOWNERS` approval.
#
# All top-level keys (`cross_boundary_peer_classes`, `ceremony_markers`) must stay
# above the first `[table]` / `[[array]]` header when uncommented.
";

const DOMAIN_TOML_TOP_LEVEL_HINTS: &str = "\
# Peer-class labels treated as cross-boundary for advisory telemetry
# (defaults shown):
# cross_boundary_peer_classes = [\"authority\", \"boundary\"]

# Boundary-friction / ceremony token markers counted in advisory telemetry:
# ceremony_markers = [\".as_object()\", \"std::env::var(\"]
";

const DOMAIN_TOML_DIAGNOSTIC_SHAPE_HEADER: &str = "\n\
# --- Human Review Lens display thresholds (ungated) ---
# Controls Human Review Lens highlighting only; never enters `AxisLedger` or `heur gate`.
[diagnostic_shape]
";

const DOMAIN_TOML_PEER_CLASSES_HEADER: &str = "\n\
# --- Advisory peer-class classification ---
# Rules are evaluated top-to-bottom; the first matching glob wins.
# Any unmatched file falls through to the built-in `\"core\"` peer class.
";

const DOMAIN_TOML_DEFAULT_PEER_CLASSES: &str = "\
# [[peer_classes]]
# class = \"authority\"
# globs = [\"src/store/**\", \"src/model/**\"]
#
# [[peer_classes]]
# class = \"boundary\"
# globs = [\"src/api/**\", \"src/cli/**\"]
";

const DOMAIN_TOML_STRUCTURAL_HEADER: &str = "\n\
# --- Advisory AST structural import-isolation zones ---
# Defining any `[[advisory_structural_zones]]` replaces built-in automated defaults.
";

const DOMAIN_TOML_DEFAULT_STRUCTURAL_ZONE: &str = "\
# [[advisory_structural_zones]]
# name = \"core_domain_isolation\"
# paths = [\"src/domain/**\"]
# disallowed_imports = [\"std::fs::*\", \"std::net::*\", \"std::process::*\"]
# allowed_imports = [\"std::process::ExitCode\"]
# exempt_paths = [\"src/domain/wiring.rs\"]
";

const DOMAIN_TOML_DUPLICATION_HEADER: &str = "\n\
# --- Advisory duplication token filters ---
# Path-scoped boilerplate tokens ignored during advisory duplication clustering.
";

const DOMAIN_TOML_INVARIANTS_AND_COMMENTS: &str = "\n\
# --- Advisory invariant-density vocabulary ---
# Prefer `match_mode = \"identifier\"` or `\"token\"` over `\"substring\"` so comments
# and string literals do not inflate counts.
# [[invariant_terms]]
# term = \"apply_transition\"
# weight = 1.5
# match_mode = \"identifier\"   # \"token\" (default) | \"identifier\" | \"substring\"
#
# [[invariant_terms]]
# term = \"StateMachine::\"
# weight = 1.0
# match_mode = \"token\"

# --- Advisory comment-contract vocabulary ---
# [comment_rules]
# terms = [\"must\", \"idempotent\", \"atomic\", \"never\", \"invariant\"]
# context_peer_classes = [\"authority\", \"store\", \"protocol\"]
";

/// Render a self-documenting schema v2 `.heur/domain.toml` starter template.
///
/// Introspected workspace crates appear ONLY as commented hints (`[[HE1024]]`).
/// The rendered document round-trips cleanly through `DomainConfig::from_toml`
/// and matches `DomainConfig::default_v2()`.
pub fn render_domain_toml(ws: &WorkspaceInfo) -> String {
    let mut out = String::from(DOMAIN_TOML_HEADER);
    push_fmt(
        &mut out,
        format_args!("schema_version = {CONFIG_SCHEMA_VERSION}\n\n"),
    );
    out.push_str(DOMAIN_TOML_TOP_LEVEL_HINTS);
    out.push_str(DOMAIN_TOML_DIAGNOSTIC_SHAPE_HEADER);
    push_fmt(
        &mut out,
        format_args!(
            "file_loc = {DEFAULT_DIAGNOSTIC_FILE_LOC}\n\
             fn_loc = {DEFAULT_DIAGNOSTIC_FN_LOC}\n\
             nesting = {DEFAULT_DIAGNOSTIC_NESTING}\n"
        ),
    );
    out.push_str(DOMAIN_TOML_PEER_CLASSES_HEADER);
    append_peer_class_hints(&mut out, ws);
    out.push_str(DOMAIN_TOML_STRUCTURAL_HEADER);
    append_advisory_zone_hints(&mut out, ws);
    out.push_str(DOMAIN_TOML_DUPLICATION_HEADER);
    append_duplication_filter_hint(&mut out, ws);
    out.push_str(DOMAIN_TOML_INVARIANTS_AND_COMMENTS);
    out
}

fn append_peer_class_hints(out: &mut String, ws: &WorkspaceInfo) {
    if ws.members.is_empty() {
        out.push_str(DOMAIN_TOML_DEFAULT_PEER_CLASSES);
        return;
    }
    out.push_str("# Starter peer classes based on discovered workspace members:\n");
    for (idx, member) in ws.members.iter().take(3).enumerate() {
        let class_hint = match idx {
            0 => "authority",
            1 => "boundary",
            _ => "interface",
        };
        push_fmt(
            out,
            format_args!(
                "# [[peer_classes]]\n\
                 # class = \"{class_hint}\"\n\
                 # globs = [\"{}\"]\n",
                member.src_glob()
            ),
        );
        if idx + 1 < ws.members.len().min(3) {
            out.push_str("#\n");
        }
    }
}

fn append_advisory_zone_hints(out: &mut String, ws: &WorkspaceInfo) {
    if ws.members.is_empty() {
        out.push_str(DOMAIN_TOML_DEFAULT_STRUCTURAL_ZONE);
        return;
    }
    let limit = ws.members.len().min(3);
    for (idx, member) in ws.members.iter().take(limit).enumerate() {
        let rule_name = member
            .lib_crate_name
            .as_deref()
            .unwrap_or(&member.package_name)
            .replace('-', "_");
        push_fmt(
            out,
            format_args!(
                "# [[advisory_structural_zones]]\n\
                 # name = \"{rule_name}_isolation\"\n\
                 # paths = [\"{}\"]\n\
                 # disallowed_imports = [\"std::fs::*\", \"std::net::*\", \"std::process::*\"]\n\
                 # allowed_imports = [\"std::process::ExitCode\"]\n\
                 # exempt_paths = []\n",
                member.src_glob()
            ),
        );
        if idx + 1 < limit {
            out.push_str("#\n");
        }
    }
}

fn append_duplication_filter_hint(out: &mut String, ws: &WorkspaceInfo) {
    let sample_glob = ws
        .members
        .first()
        .map(WorkspaceMember::src_glob)
        .unwrap_or_else(|| "src/views/**".to_string());
    push_fmt(
        out,
        format_args!(
            "# [[duplication_filters]]\n\
             # glob = \"{sample_glob}\"\n\
             # terms = [\"layout\", \"frame\", \"border\"]\n"
        ),
    );
}

const POLICY_TOML_HEADER: &str = "\
# `.heur/policy.toml` — Schema v2 gated Invariant Plane enforcement policy.
#
# Lockable via Git `CODEOWNERS`; 100% canonicalized into `PolicySnapshot` with zero
# ungated carve-outs and validated strictly (`#[serde(deny_unknown_fields)]`).
#
# IMPORTANT: Any edit that relaxes a field relative to `.heur/baseline.json`
# (removing a stage tier, disabling a `fail_on_*` switch, weakening `suppression_gate`,
# lowering `coverage_floor`, disabling `clippy_ingest.use_defaults` or removing a lint,
# adding to `[exclusions]` or `application_libraries`, or removing a trigger-list entry)
# triggers `GateRefusal::PolicyRelaxed` (exit code 2).
#
# User `HEUR_*` / `HEURISTIC_*` environment overrides are forbidden during `heur gate`
# (only internal runner IPC variables `HEURISTIC_RUN_DIR` and `HEUR_HIR_BIN` are exempt).
";

const POLICY_TOML_TIERS_AND_GATE_PREFIX: &str = "\n\
# Named workflow stage tier sets (`heur gate --stage fast|full`).
[tiers]
fast = [\"T0\", \"T1\"]
full = [\"T0\", \"T1\", \"T2\"]

# Gate enforcement switches, suppression policy, and minimum workspace coverage floor.
# Exit codes: 0 = Pass, 1 = Fail, 2 = Refused (policy relaxed / insufficient coverage / missing tier).
[gate]
fail_on_new_denies = true
fail_on_new_hazards = true
fail_on_new_anti_gaming = true
fail_on_expired_exemptions = true
# Baseline-anchored suppression gating: \"off\" | \"hazard_only\" | \"all\".
suppression_gate = \"hazard_only\"
# Minimum reachable-source coverage percentage in `0.0..=100.0` (e.g. `80.0` for 80%).
# Fractional values in `(0.0, 1.0)` are rejected fail-closed at config load time.
";

const POLICY_TOML_CLIPPY_AND_EXCLUSIONS: &str = "\n\
# External Clippy JSON hazard ingestion (`--clippy-json <path>`).
# `use_defaults = true` enables built-in `guard_hazards` + safety/correctness `api_hygiene`.
# Additive `lints` must be hazard/safety lints; `DiagnosticShape` style lints are rejected fail-closed.
[clippy_ingest]
use_defaults = true
lints = []
# Example additive hazard lints:
# lints = [\"clippy::indexing_slicing\"]

# Exclusions that suppress or mask gated detectors.
# Adding any entry weakens policy (`PolicyRelaxed`).
[exclusions]
# Cargo features that exist only for tests, local harnesses, or dev tooling.
# Code gated by `#[cfg(feature = \"<name>\")]` is excluded from production analysis.
# Example: dev_only_features = [\"test-helpers\", \"dev-fixtures\"]
dev_only_features = []
# Comment markers that explicitly justify a discarded error on the same line or
# immediately preceding contiguous `//` lines (tracked as hazard suppressions).
# Example: justification_comment_markers = [\"discarded-error-ok:\"]
justification_comment_markers = []

# Vocabulary and path lists controlling gated Invariant Plane triggers.
# Removing from `durability_hints`, `blocking_callees`, or `unbounded_channel_paths`
# — or adding to `application_libraries` — weakens policy (`PolicyRelaxed`).
[trigger_lists]
# Module-path segment hints for `durability_drain_before_commit`.
# An empty list (`[]`) activates the 11 built-in defaults (`audit`, `journal`, `log`,
# `cache`, `transaction`, `rollback`, `compensation`, `wal`, `replay`, `checkpoint`, `outbox`).
# A non-empty list REPLACES the built-in defaults, so include them when extending:
# Example: durability_hints = [\"audit\", \"journal\", \"log\", \"cache\", \"transaction\", \"rollback\", \"compensation\", \"wal\", \"replay\", \"checkpoint\", \"outbox\", \"ledger\"]
durability_hints = []
# Additional resolved callee paths flagged by `blocking_call_in_async`.
# Example: blocking_callees = [\"my_crate::io::blocking_sync\"]
blocking_callees = []
";

/// Render a self-documenting schema v2 `.heur/policy.toml` starter template.
///
/// Introspected workspace crates appear ONLY as commented hints (`[[HE1024]]`).
/// The rendered document round-trips cleanly through `PolicyConfig::from_toml`
/// and produces an identical `PolicySnapshot` to `PolicyConfig::default_v2()`.
pub fn render_policy_toml(ws: &WorkspaceInfo) -> String {
    let mut out = String::from(POLICY_TOML_HEADER);
    push_fmt(
        &mut out,
        format_args!("schema_version = {CONFIG_SCHEMA_VERSION}\n"),
    );
    out.push_str(POLICY_TOML_TIERS_AND_GATE_PREFIX);
    push_fmt(
        &mut out,
        format_args!("coverage_floor = {DEFAULT_COVERAGE_FLOOR:.1}\n"),
    );
    out.push_str(POLICY_TOML_CLIPPY_AND_EXCLUSIONS);
    append_unbounded_channel_hints(&mut out, ws);
    out.push_str("unbounded_channel_paths = []\n");
    append_public_error_api_hints(&mut out, ws);
    out.push_str("application_libraries = []\n");
    out
}

fn append_unbounded_channel_hints(out: &mut String, ws: &WorkspaceInfo) {
    out.push_str(
        "# Workspace-relative source prefixes for `unbounded_channel` (servers/daemons/watchers).\n",
    );
    if !ws.members.is_empty() {
        let prefixes: Vec<String> = ws
            .members
            .iter()
            .take(4)
            .map(|m| format!("\"{}\"", m.src_prefix()))
            .collect();
        push_fmt(
            out,
            format_args!(
                "# Example: unbounded_channel_paths = [{}]\n",
                prefixes.join(", ")
            ),
        );
    } else {
        out.push_str("# Example: unbounded_channel_paths = [\"src/server\", \"src/watcher\"]\n");
    }
}

fn append_public_error_api_hints(out: &mut String, ws: &WorkspaceInfo) {
    out.push_str(
        "# Internal application crates exempt from `public_error_api` (use Rust underscore crate names).\n",
    );
    let app_libs = ws.app_lib_candidates();
    let pure_libs = ws.pure_lib_crates();
    if !app_libs.is_empty() {
        let quoted: Vec<String> = app_libs
            .iter()
            .filter_map(|m| m.lib_crate_name.as_deref())
            .map(|n| format!("\"{n}\""))
            .collect();
        push_fmt(
            out,
            format_args!(
                "# Discovered lib+bin application crate candidate(s):\n\
                 # Example: application_libraries = [{}]\n",
                quoted.join(", ")
            ),
        );
        if !pure_libs.is_empty() {
            let lib_names: Vec<&str> = pure_libs
                .iter()
                .filter_map(|m| m.lib_crate_name.as_deref())
                .collect();
            push_fmt(
                out,
                format_args!(
                    "# Pure library crate(s) (usually kept IN scope): {}\n",
                    lib_names.join(", ")
                ),
            );
        }
    } else if !pure_libs.is_empty() {
        let quoted: Vec<String> = pure_libs
            .iter()
            .filter_map(|m| m.lib_crate_name.as_deref())
            .map(|n| format!("\"{n}\""))
            .collect();
        push_fmt(
            out,
            format_args!(
                "# Discovered library crate(s) (exempt only internal application crates):\n\
                 # Example: application_libraries = [{}]\n",
                quoted.join(", ")
            ),
        );
    } else {
        out.push_str("# Example: application_libraries = [\"my_app_crate\"]\n");
    }
}

/// Render a copy-pasteable `[workspace.lints.clippy]` snippet for `Cargo.toml`,
/// sourced directly from `GUARD_HAZARD_LINTS`, `api_hygiene::LINTS`, and
/// `api_hygiene::DEFAULT_STYLE_LINTS` (37 project-agnostic lints total).
pub fn render_workspace_lints_snippet() -> String {
    let mut out = String::from(
        "# Copy-pasteable `[workspace.lints.clippy]` snippet for your root `Cargo.toml`.\n\
         # Opt each workspace member in by adding:\n\
         #   [lints]\n\
         #   workspace = true\n\
         # Matches the 37 project-agnostic lints ingested by `heur` Clippy integration\n\
         # (4 guard-hazard + 5 core API-hygiene + 28 Google Rust Style Guide defaults).\n\
         [workspace.lints.clippy]\n\
         # Guard hazards & lock lifetimes (P10 Rule 6)\n",
    );
    for lint in guard_hazards::GUARD_HAZARD_LINTS {
        let name = lint.strip_prefix("clippy::").unwrap_or(lint);
        push_fmt(&mut out, format_args!("{name} = \"warn\"\n"));
    }
    out.push_str("\n# Core API hygiene & safety documentation\n");
    for lint in api_hygiene::LINTS {
        let name = lint.strip_prefix("clippy::").unwrap_or(lint);
        push_fmt(&mut out, format_args!("{name} = \"warn\"\n"));
    }
    out.push_str("\n# Built-in Google Rust Style Guide API-shape & hygiene lints\n");
    for lint in api_hygiene::DEFAULT_STYLE_LINTS {
        let name = lint.strip_prefix("clippy::").unwrap_or(lint);
        push_fmt(&mut out, format_args!("{name} = \"warn\"\n"));
    }
    out
}
