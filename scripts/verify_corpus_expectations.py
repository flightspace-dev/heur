#!/usr/bin/env python3
"""Assert stable heuristic-rs ObservationLedger v2 metrics against vendored corpus crates.

The corpus is copied before each scan: neither Cargo nor `heur` writes into the
corpus repository.  Floating-point comparisons use a relative/absolute 1e-9
epsilon, enough to ignore JSON representation tails while still detecting any
meaningful scoring change.
"""

import argparse
import fnmatch
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


EPSILON = 1e-9
ROOT = Path(__file__).resolve().parent.parent
EXPECTATIONS = ROOT / "corpus" / "expectations"
DOMAIN_DOCTRINE = ROOT / "corpus" / "domain.toml"
BUILD_TARGET = ROOT / "target" / "corpus-harness-build"

EXPECTATION_SCHEMA_VERSION = 5
SUPPORTED_LEDGER_SCHEMA_VERSION = 2
SUPPORTED_SEMANTIC_SCHEMA_VERSION = 2
SUPPORTED_STRUCTURAL_SCHEMA_VERSION = 1

IGNORED_COMPARISON_PATHS = {
    "$.recorded_with.heur_git_sha",
    "$.recorded_with.toolchain.commit-hash",
    "$.recorded_with.toolchain.release",
}

SCRUBBED_ENV_PREFIXES = ("HEUR_", "HEURISTIC_")
TIER_ORDER = ("fast_pr", "valid", "test", "apps")

DYNAMIC_PREFIXES = (
    "$.observations.findings_by_lint.",
    "$.observations.findings_by_axis.",
    "$.observations.findings_by_severity.",
    "$.observations.findings_by_plane.",
    "$.observations.findings_by_evidence_grade.",
    "$.observations.suppressions.by_kind.",
    "$.observations.suppressions.by_scope.",
    "$.observations.density.per_crate.",
    "$.observations.semantic.suppression.reason_histogram.",
)

ASSURANCE_SCALAR_FIELDS = {
    "allocation_intensity": (
        "total_functions",
        "total_allocs",
        "depth_0_allocs",
        "depth_1_allocs",
        "depth_2_plus_allocs",
        "mean_aiher",
        "max_aiher",
    ),
    "contract_density": (
        "total_functions",
        "total_assertions",
        "total_guards",
        "total_mutations",
        "total_typed_invariants",
        "min_idcd",
        "mean_idcd",
        "max_idcd",
    ),
    "error_swallowing": (
        "total_functions",
        "total_error_sites",
        "handled_count",
        "acknowledged_count",
        "blind_default_count",
        "swallowed_count",
        "panic_count",
        "mean_espei",
        "max_espei",
    ),
    "global_state": (
        "total_findings",
        "static_mut_count",
        "lock_count",
        "atomic_count",
        "cell_count",
        "thread_local_count",
        "pub_count",
        "pub_crate_count",
        "pub_super_count",
        "private_count",
        "unresolved",
    ),
    "loop_boundedness": (
        "total_loops",
        "bounded_loops",
        "unbounded_loops",
        "mean_lbrir",
        "max_lbrir",
    ),
    "macro_opacity": (
        "total_functions",
        "total_macros",
        "standard_macros",
        "custom_macros",
        "hidden_exit_macros",
        "mean_moem",
        "max_moem",
    ),
}

# Scalar assurance counters decorated with `#[serde(default, skip_serializing_if = "is_zero")]`
# in Rust; omitting them on the wire explicitly represents zero.
ASSURANCE_OPTIONAL_ZERO_FIELDS = {
    "error_swallowing": ("poison_bypass_count",),
    "global_state": ("candidates", "resolved"),
    "macro_opacity": ("hidden_exits", "argument_exits", "ambiguous_macros"),
}


def require_field(d, key, fallback_key=None):
    """Read a required field from a report dictionary, failing loudly if absent.

    Using .get(name, default) silently hides missing or renamed fields by
    manufacturing data that matches the default. Any field the ledger schema is
    expected to carry must fail closed when absent.
    """
    if key in d:
        return d[key]
    if fallback_key is not None and fallback_key in d:
        return d[fallback_key]
    key_desc = f"'{key}'" if fallback_key is None else f"'{key}' or '{fallback_key}'"
    raise KeyError(f"missing required report field: {key_desc}")


def format_detector_plane(raw):
    """Project Rust `DetectorPlane` (`#[serde(tag = "plane", content = "kind")]`) to a string key."""
    if not isinstance(raw, dict):
        raise ValueError(
            "expected DetectorPlane JSON object with 'plane' field, got {}".format(
                type(raw).__name__
            )
        )
    extra_keys = set(raw) - {"plane", "kind"}
    if extra_keys:
        raise ValueError(
            "unexpected keys in DetectorPlane object: {}".format(
                ", ".join(sorted(extra_keys))
            )
        )
    plane = raw.get("plane")
    if not isinstance(plane, str) or not plane:
        raise ValueError(
            "DetectorPlane object missing non-empty string 'plane' field: {!r}".format(raw)
        )
    kind = raw.get("kind")
    if plane == "invariant":
        if not isinstance(kind, str) or not kind:
            raise ValueError(
                "DetectorPlane 'invariant' requires non-empty string 'kind' field: {!r}".format(
                    raw
                )
            )
        return "{}/{}".format(plane, kind)
    if kind is not None:
        if not isinstance(kind, str) or not kind:
            raise ValueError(
                "DetectorPlane 'kind' must be a non-empty string when present: {!r}".format(raw)
            )
        return "{}/{}".format(plane, kind)
    return plane


def _parse_tiers_toml_fallback(text):
    """Minimal stdlib TOML parser for `[tiers.<name>]` sections on Python < 3.11."""
    tiers = {}
    current = None
    in_array_key = None
    array_items = []

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if in_array_key is not None:
            if "]" in line:
                before = line.split("]", 1)[0]
                array_items.extend(re.findall(r'"([^"]*)"', before))
                current[in_array_key] = array_items
                in_array_key = None
                array_items = []
            else:
                array_items.extend(re.findall(r'"([^"]*)"', line))
            continue

        if re.match(r"^\[\[([^\]]+)\]\]$", line):
            current = None
            continue

        section_match = re.match(r"^\[([^\]]+)\]$", line)
        if section_match:
            header = section_match.group(1).strip()
            if header.startswith("tiers."):
                tier_name = header.split(".", 1)[1].strip()
                current = tiers.setdefault(tier_name, {})
            else:
                current = None
            continue

        if current is None or "=" not in line:
            continue

        key, raw_val = (part.strip() for part in line.split("=", 1))
        if raw_val.startswith("["):
            if "]" in raw_val:
                inside = raw_val[1 : raw_val.index("]")]
                current[key] = re.findall(r'"([^"]*)"', inside)
            else:
                in_array_key = key
                array_items = re.findall(r'"([^"]*)"', raw_val[1:])
        elif raw_val in ("true", "false"):
            current[key] = raw_val == "true"
        elif raw_val.startswith('"') and raw_val.endswith('"'):
            current[key] = raw_val[1:-1]
        elif re.fullmatch(r"-?\d+", raw_val):
            current[key] = int(raw_val)

    return {"tiers": tiers}


def load_tiers_manifest(manifest_path):
    """Load corpus `tiers.toml` using `tomllib` when available, with a Python 3.9 fallback."""
    if not manifest_path.is_file():
        raise RuntimeError("tiers manifest not found: {}".format(manifest_path))
    text = manifest_path.read_text(encoding="utf-8")
    try:
        import tomllib

        data = tomllib.loads(text)
    except ModuleNotFoundError:
        data = _parse_tiers_toml_fallback(text)
    tiers = data.get("tiers")
    if not isinstance(tiers, dict) or not tiers:
        raise RuntimeError("tiers manifest missing [tiers.*] definitions: {}".format(manifest_path))
    return tiers


def select_tier_crates(tiers_cfg, tier_name):
    """Resolve crate list for `--tier <fast_pr|valid|test|apps|all>`."""
    if tier_name == "all":
        selected = []
        seen = set()
        for name in TIER_ORDER:
            cfg = tiers_cfg.get(name)
            if not isinstance(cfg, dict):
                raise RuntimeError("tiers manifest missing required tier '{}'".format(name))
            for crate in cfg.get("crates", []):
                if crate not in seen:
                    seen.add(crate)
                    selected.append(crate)
        return selected
    cfg = tiers_cfg.get(tier_name)
    if not isinstance(cfg, dict) or not cfg.get("crates"):
        raise RuntimeError("tiers manifest has no crates for tier '{}'".format(tier_name))
    return list(cfg["crates"])


def is_t1_only_crate(crate, tiers_cfg=None):
    """Return True when a crate runs in T1-only mode (e.g. `apps/` sentinels)."""
    if tiers_cfg:
        for name, cfg in tiers_cfg.items():
            if crate in cfg.get("crates", []):
                if name == "apps" or cfg.get("mode") == "T1-only":
                    return True
    return crate.startswith("apps/")


def is_frozen_test_crate(crate, tiers_cfg=None):
    """Return True when a crate belongs to any frozen tier (`test/`, `fast_pr`, or `frozen = true`)."""
    if crate.startswith("test/"):
        return True
    if tiers_cfg:
        for cfg in tiers_cfg.values():
            if isinstance(cfg, dict) and cfg.get("frozen") and crate in cfg.get("crates", []):
                return True
    return False


def check_frozen_test_update_guard(crates, tiers_cfg, allow_frozen_test_update):
    """Refuse `--update` on frozen `test/` crates unless explicitly opted in."""
    if allow_frozen_test_update:
        return
    blocked = [crate for crate in crates if is_frozen_test_crate(crate, tiers_cfg)]
    if blocked:
        raise RuntimeError(
            "refusing --update on frozen crate(s) ({}); "
            "pass --allow-frozen-test-update to override explicitly".format(", ".join(blocked))
        )


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "crates",
        nargs="*",
        metavar="GROUP/CRATE",
        help="corpus crate(s), e.g. test/mini-redis; default: every recorded expectation",
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=ROOT / ".." / "heuristic-rs-corpus",
        help="corpus repository (default: ../heuristic-rs-corpus relative to this repo)",
    )
    parser.add_argument(
        "--tiers-manifest",
        type=Path,
        default=None,
        help="path to corpus tiers.toml (default: <corpus>/tiers.toml)",
    )
    parser.add_argument(
        "--tier",
        choices=("fast_pr", "valid", "test", "apps", "all"),
        default=None,
        help="select crates by corpus tier from tiers.toml (mutually exclusive with positional crates)",
    )
    parser.add_argument(
        "--update", action="store_true", help="record current observations as expectations"
    )
    parser.add_argument(
        "--allow-frozen-test-update",
        action="store_true",
        help="allow --update to modify expectations for frozen test/ crates (requires --update)",
    )
    parser.add_argument(
        "--yes", action="store_true", help="confirm writing every change (requires --update)"
    )
    parser.add_argument(
        "--migrate-schema",
        action="store_true",
        help=(
            "allow upgrading an expectation file from an older expectation_schema_version "
            "to the current schema version (requires --update; refused if already current)"
        ),
    )
    parser.add_argument(
        "--heur-bin",
        type=Path,
        help="use this prebuilt heur binary (primarily for testing the harness itself)",
    )
    parser.add_argument(
        "--accept-vanished",
        action="append",
        default=[],
        metavar="JSONPATH",
        help=(
            "acknowledge that a projected field was deliberately renamed or removed, "
            "so --update may record its disappearance. Repeatable; accepts fnmatch "
            "wildcards. Every pattern must match at least one field that actually "
            "vanished, or the run is refused — a pattern that has outlived its "
            "migration must not sit in a script silencing the next real loss."
        ),
    )
    return parser.parse_args()


def expectation_path(crate):
    return EXPECTATIONS / (crate.replace("/", "__") + ".json")


def recorded_crates():
    crates = []
    for path in sorted(EXPECTATIONS.glob("*.json")):
        crates.append(load_expectation(path)["corpus_crate"])
    return crates


def load_expectation(path):
    try:
        with path.open() as handle:
            return json.load(handle)
    except json.JSONDecodeError as error:
        raise RuntimeError("malformed expectation {}: {}".format(path, error)) from error


def run_checked(command, **kwargs):
    result = subprocess.run(command, text=True, **kwargs)
    if result.returncode:
        raise RuntimeError(
            "command failed ({}): {}".format(result.returncode, " ".join(map(str, command)))
        )
    return result


def build_heur(binary_override):
    if binary_override:
        binary = binary_override.resolve()
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError("--heur-bin is not executable: {}".format(binary))
        return binary
    print("BUILD  cargo build --release -p heur", flush=True)
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(BUILD_TARGET)
    run_checked(
        ["cargo", "build", "--release", "-p", "heur"],
        cwd=ROOT,
        env=env,
    )
    return BUILD_TARGET / "release" / "heur"


def toolchain_identity():
    output = run_checked(["rustc", "-vV"], capture_output=True, cwd=ROOT).stdout.splitlines()
    # Pin compiler identity, not its installation host. Host triples make an
    # otherwise identical expectation fail merely because CI runs on Linux.
    wanted = ("release:", "commit-hash:")
    identity = {
        key: value.strip()
        for line in output
        for key, marker in ((line.split(":", 1)[0], line.split(":", 1)[0] + ":"),)
        if marker in wanted
        for value in (line.split(":", 1)[1],)
    }
    release = identity.get("release", "")
    identity["channel"] = release.rsplit("-", 1)[-1] if "-" in release else "stable"
    return identity


def percentile(sorted_values, fraction):
    if not sorted_values:
        return None
    index = max(0, math.ceil(len(sorted_values) * fraction) - 1)
    return sorted_values[index]


def value_distribution(values):
    values = sorted(values)
    return {
        "count": len(values),
        "min": values[0] if values else None,
        "p50": percentile(values, 0.50),
        "p90": percentile(values, 0.90),
        "max": values[-1] if values else None,
        "sorted_values": values,
    }


def histogram(values, fixed=()):
    counts = {value: 0 for value in fixed}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def extract_tier_receipts(report, required_tiers=("t0", "t1")):
    receipts = require_field(report, "tier_receipts")
    if not isinstance(receipts, list) or not receipts:
        raise RuntimeError("report carries no tier_receipts")
    projected = {}
    for receipt in receipts:
        tier = require_field(receipt, "tier")
        state_obj = require_field(receipt, "state")
        if not isinstance(state_obj, dict):
            raise RuntimeError("tier receipt '{}' has non-object state".format(tier))
        entry = {
            "state": require_field(state_obj, "state"),
            "files_measured": require_field(receipt, "files_measured"),
            "files_total": require_field(receipt, "files_total"),
            "skipped_file_count": len(receipt.get("skipped_files", [])),
            "invocation_count": require_field(receipt, "invocation_count"),
        }
        if "reason" in state_obj and state_obj["reason"] is not None:
            entry["reason"] = state_obj["reason"]
        projected[tier] = entry
    for required_tier in required_tiers:
        if required_tier not in projected:
            raise RuntimeError(
                "report tier_receipts missing required tier '{}'".format(required_tier)
            )
    return dict(sorted(projected.items()))


def extract_diagnostic_shape(report):
    ds = require_field(report, "diagnostic_shape")
    if not isinstance(ds, dict):
        raise RuntimeError("report diagnostic_shape must be an object")
    fn_shapes = ds.get("fn_shapes", [])
    return {
        "file_loc_hotspots": require_field(ds, "file_loc_hotspots"),
        "fn_loc_hotspots": require_field(ds, "fn_loc_hotspots"),
        "nesting_hotspots": require_field(ds, "nesting_hotspots"),
        "function_count": len(fn_shapes),
        "fn_sloc": value_distribution(require_field(item, "fn_sloc") for item in fn_shapes),
        "nesting_depth": value_distribution(
            require_field(item, "nesting_depth") for item in fn_shapes
        ),
        "cyclomatic": value_distribution(
            require_field(item, "cyclomatic") for item in fn_shapes
        ),
        "param_count": value_distribution(
            require_field(item, "param_count") for item in fn_shapes
        ),
    }


def extract_assurance(metrics_snapshot):
    assurance = metrics_snapshot.get("assurance")
    if not isinstance(assurance, dict) or not assurance:
        raise RuntimeError("metrics_snapshot carries no assurance envelope")
    projected = {}
    for family, fields in sorted(ASSURANCE_SCALAR_FIELDS.items()):
        section = require_field(assurance, family)
        entry = {field: require_field(section, field) for field in fields}
        for opt_field in ASSURANCE_OPTIONAL_ZERO_FIELDS.get(family, ()):
            entry[opt_field] = section.get(opt_field, 0)
        projected[family] = entry
    return projected


def extract_structural_taxonomy(semantic):
    st = semantic.get("structural_taxonomy")
    if st is None:
        return None
    version = require_field(st, "schema_version")
    if version > SUPPORTED_STRUCTURAL_SCHEMA_VERSION or version < 1:
        raise RuntimeError(
            "unsupported structural_taxonomy schema_version {}: harness understands at most {}".format(
                version, SUPPORTED_STRUCTURAL_SCHEMA_VERSION
            )
        )
    result = {
        "schema_version": version,
        "total_violations": require_field(st, "total_violations"),
        "files_with_violations": require_field(st, "files_with_violations"),
    }
    coverage = st.get("coverage")
    if coverage is not None:
        per_rule = sorted(
            (
                {
                    "rule": require_field(item, "rule"),
                    "files_matched": require_field(item, "files_matched"),
                    "files_with_disallowed_imports": require_field(
                        item, "files_with_disallowed_imports"
                    ),
                }
                for item in require_field(coverage, "per_rule")
            ),
            key=lambda item: item["rule"],
        )
        result["coverage"] = {
            "rule_source": require_field(coverage, "rule_source"),
            "files_scanned": require_field(coverage, "files_scanned"),
            "unpoliced_count": len(coverage.get("unpoliced", [])),
            "per_rule": per_rule,
        }
    return result


def extract_semantic(metrics_snapshot):
    """Project deterministic, provider-free TF-IDF + structural semantic observations."""
    semantic = metrics_snapshot.get("semantic", {})
    if not isinstance(semantic, dict) or not semantic.get("enabled"):
        raise RuntimeError("semantic pass did not produce an enabled envelope")

    embedding_fields = (
        "embeddings",
        "embedding_clusters",
        "embedding_counterparts",
        "embedding_role_matches",
        "per_file",
    )
    present = [name for name in embedding_fields if semantic.get(name)]
    if present:
        raise RuntimeError(
            "refusing embedding-derived output in zero-egress harness: {}".format(
                ", ".join(present)
            )
        )

    semantic_version = require_field(semantic, "schema_version")
    if semantic_version > SUPPORTED_SEMANTIC_SCHEMA_VERSION or semantic_version < 1:
        raise RuntimeError(
            "unsupported semantic schema_version {}: this harness projection understands at most {}".format(
                semantic_version, SUPPORTED_SEMANTIC_SCHEMA_VERSION
            )
        )

    corpus_stats = dict(require_field(semantic, "corpus_stats"))
    corpus_stats.pop("source_root", None)
    duplication = semantic.get("duplication_clusters", [])
    # `duplication_blocking` is skip_serializing_if, so its absence means blocking
    # never ran (fewer than two eligible units) rather than "nothing was filtered".
    # Absent stays absent so the vanished-field guard catches real disappearance.
    blocking = semantic.get("duplication_blocking")
    blocking_filtered = blocking.get("filtered_terms", []) if blocking else []
    sprawl = semantic.get("concept_sprawl", [])
    suppressed = semantic.get("suppressed", [])
    structural_taxonomy = extract_structural_taxonomy(semantic)

    projected = {
        "schema_version": semantic_version,
        "enabled": bool(semantic.get("enabled", False)),
        "mode": require_field(semantic, "mode"),
        "engines": sorted(require_field(semantic, "engines")),
        "unit_counts": require_field(semantic, "unit_counts"),
        "corpus_stats": corpus_stats,
        "duplication": {
            "cluster_count": len(duplication),
            "participant_count": sum(
                len(require_field(item, "participants")) for item in duplication
            ),
            "cluster_sizes": sorted(
                len(require_field(item, "participants")) for item in duplication
            ),
            "similarity": value_distribution(
                require_field(item, "similarity") for item in duplication
            ),
            **(
                {
                    "blocking": {
                        "unit_count": require_field(blocking, "unit_count"),
                        "unit_df_cap": require_field(blocking, "unit_df_cap"),
                        "oversized_postings": require_field(blocking, "oversized_postings"),
                        "filtered_term_count": len(blocking_filtered),
                        "filtered_unit_df": value_distribution(
                            float(entry[1]) for entry in blocking_filtered if len(entry) > 1
                        ),
                    }
                }
                if blocking
                else {}
            ),
        },
        "sprawl": {
            "file_count": len(sprawl),
            "score": value_distribution(require_field(item, "score") for item in sprawl),
            "entropy": value_distribution(require_field(item, "entropy") for item in sprawl),
            "distinct_concepts": value_distribution(
                require_field(item, "distinct_concepts") for item in sprawl
            ),
            "function_count": value_distribution(
                require_field(item, "function_count") for item in sprawl
            ),
        },
        "parameter_mixups_count": len(semantic.get("parameter_mixups", [])),
        "suppression": {
            "count": len(suppressed),
            "reason_histogram": histogram(require_field(item, "reason") for item in suppressed),
        },
        "notes": sorted(semantic.get("notes", [])),
    }
    if structural_taxonomy is not None:
        projected["structural_taxonomy"] = structural_taxonomy
    return projected


def projection_field_count(value):
    """Count named projection leaves; list contents are values, not fields."""
    if isinstance(value, dict):
        if not value:
            return 1
        return sum(projection_field_count(child) for child in value.values())
    return 1


def extract(report, crate, toolchain, *, t1_only=False):
    ledger_version = require_field(report, "schema_version")
    if ledger_version != SUPPORTED_LEDGER_SCHEMA_VERSION:
        raise RuntimeError(
            "unsupported ledger schema_version {}: this harness projection expects {}".format(
                ledger_version, SUPPORTED_LEDGER_SCHEMA_VERSION
            )
        )

    comparability = require_field(report, "comparability")
    comp_version = require_field(comparability, "schema_version")
    if comp_version != SUPPORTED_LEDGER_SCHEMA_VERSION:
        raise RuntimeError(
            "unsupported comparability schema_version {}: expected {}".format(
                comp_version, SUPPORTED_LEDGER_SCHEMA_VERSION
            )
        )

    metrics_snapshot = require_field(report, "metrics_snapshot")
    if not isinstance(metrics_snapshot, dict):
        raise RuntimeError("report metrics_snapshot must be an object")

    tier_receipts = extract_tier_receipts(
        report, required_tiers=("t1",) if t1_only else ("t0", "t1")
    )

    findings = require_field(report, "findings")
    finding_payloads = [require_field(entry, "finding") for entry in findings]

    suppressions = report.get("suppressions", [])
    hazard_suppressions = sum(
        1 for item in suppressions if bool(require_field(item, "is_hazard"))
    )

    per_file_sloc = report.get("per_file_sloc", {})
    if not isinstance(per_file_sloc, dict):
        raise RuntimeError("report per_file_sloc must be an object")

    # `MetricsSnapshot.density` carries `#[serde(default, skip_serializing_if = "is_empty_density")]`
    # in `crates/heur-core/src/metrics/mod.rs`, so Rust omits the key when a crate has zero
    # allow/expect/unsafe counts. Materializing the canonical zero envelope mirrors serde default
    # rather than masking a renamed field.
    density = metrics_snapshot.get(
        "density",
        {
            "workspace": {
                "allow_count": 0,
                "expect_count": 0,
                "unsafe_block_count": 0,
                "unsafe_fn_count": 0,
                "unsafe_file_count": 0,
            },
            "per_crate": {},
        },
    )

    observations = {
        "ledger_schema_version": ledger_version,
        "tier_receipts": tier_receipts,
        "sloc_scanned": require_field(metrics_snapshot, "sloc_scanned"),
        "files_analyzed_count": len(per_file_sloc),
        "per_file_sloc": value_distribution(
            require_field(item, "sloc") for item in per_file_sloc.values()
        ),
        "finding_count": len(findings),
        "findings_by_lint": histogram(require_field(item, "lint") for item in finding_payloads),
        "findings_by_axis": histogram(require_field(item, "axis") for item in finding_payloads),
        "findings_by_severity": histogram(
            require_field(item, "severity") for item in finding_payloads
        ),
        "findings_by_plane": histogram(
            format_detector_plane(require_field(entry, "plane")) for entry in findings
        ),
        "findings_by_evidence_grade": histogram(
            require_field(entry, "evidence_grade") for entry in findings
        ),
        "suppressions": {
            "total": len(suppressions),
            "hazard_count": hazard_suppressions,
            "non_hazard_count": len(suppressions) - hazard_suppressions,
            "by_kind": histogram(require_field(item, "kind") for item in suppressions),
            "by_scope": histogram(require_field(item, "scope") for item in suppressions),
        },
        "diagnostic_shape": extract_diagnostic_shape(report),
        "density": density,
        "assurance": extract_assurance(metrics_snapshot),
    }
    if not t1_only or "semantic" in metrics_snapshot:
        observations["semantic"] = extract_semantic(metrics_snapshot)

    return {
        "expectation_schema_version": EXPECTATION_SCHEMA_VERSION,
        "corpus_crate": crate,
        "recorded_with": {
            "tool": "heur",
            "tool_version": require_field(comparability, "heur_version"),
            "heur_git_sha": comparability.get("heur_git_sha"),
            "lint_set_version": require_field(comparability, "lint_set_version"),
            "feature_flags": sorted(comparability.get("feature_flags", [])),
            "toolchain": toolchain,
        },
        "observations": observations,
    }


def compare(expected, actual, path="$", ignored_paths=frozenset()):
    if path in ignored_paths:
        return []
    differences = []
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(set(expected) | set(actual)):
            child = "{}.{}".format(path, key)
            if key not in expected:
                differences.append((child, "<missing>", actual[key]))
            elif key not in actual:
                differences.append((child, expected[key], "<missing>"))
            else:
                differences.extend(compare(expected[key], actual[key], child, ignored_paths))
    elif isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            differences.append((path + ".length", len(expected), len(actual)))
        for index, (left, right) in enumerate(zip(expected, actual)):
            differences.extend(
                compare(left, right, "{}[{}]".format(path, index), ignored_paths)
            )
    elif (
        isinstance(expected, (int, float))
        and not isinstance(expected, bool)
        and isinstance(actual, (int, float))
        and not isinstance(actual, bool)
        and (isinstance(expected, float) or isinstance(actual, float))
    ):
        if not math.isclose(expected, actual, rel_tol=EPSILON, abs_tol=EPSILON):
            differences.append((path, expected, actual))
    elif expected != actual:
        differences.append((path, expected, actual))
    return differences


def expectation_differences(expected, actual):
    return compare(expected, actual, ignored_paths=IGNORED_COMPARISON_PATHS)


def validate_update(expectation, *, t1_only=False):
    observations = expectation.get("observations", {})
    # Check envelope schema versions BEFORE inspecting any fields beneath them.
    if observations.get("ledger_schema_version") != SUPPORTED_LEDGER_SCHEMA_VERSION:
        raise RuntimeError(
            "refusing empty update: unsupported ledger_schema_version {} (expected {})".format(
                observations.get("ledger_schema_version"), SUPPORTED_LEDGER_SCHEMA_VERSION
            )
        )

    required = [
        "tier_receipts",
        "per_file_sloc",
        "findings_by_lint",
        "suppressions",
        "diagnostic_shape",
        "density",
        "assurance",
    ]
    if not t1_only:
        required.append("semantic")
    missing = [field for field in required if field not in observations]
    if missing:
        raise RuntimeError("refusing empty update: missing {}".format(", ".join(missing)))

    semantic = observations.get("semantic")
    if semantic is not None:
        if semantic.get("schema_version") != SUPPORTED_SEMANTIC_SCHEMA_VERSION:
            raise RuntimeError(
                "refusing empty update: unsupported semantic schema_version {} (expected {})".format(
                    semantic.get("schema_version"), SUPPORTED_SEMANTIC_SCHEMA_VERSION
                )
            )

    positive = [
        ("files_analyzed_count", observations.get("files_analyzed_count", 0)),
        ("sloc_scanned", observations.get("sloc_scanned", 0)),
        (
            "diagnostic_shape.function_count",
            observations.get("diagnostic_shape", {}).get("function_count", 0),
        ),
        (
            "tier_receipts.t1.files_measured",
            observations.get("tier_receipts", {}).get("t1", {}).get("files_measured", 0),
        ),
        (
            "assurance.allocation_intensity.total_functions",
            observations.get("assurance", {})
            .get("allocation_intensity", {})
            .get("total_functions", 0),
        ),
    ]
    if not t1_only:
        positive.insert(
            3,
            (
                "tier_receipts.t0.files_measured",
                observations.get("tier_receipts", {}).get("t0", {}).get("files_measured", 0),
            ),
        )
    empty = [name for name, value in positive if not isinstance(value, (int, float)) or value <= 0]
    if empty:
        raise RuntimeError("refusing empty update: {} must be > 0".format(", ".join(empty)))

    if semantic is not None:
        if not semantic.get("enabled") or semantic.get("unit_counts", {}).get("files", 0) <= 0:
            raise RuntimeError("refusing empty update: semantic pass has no analyzed files")

        st = semantic.get("structural_taxonomy")
        if st is not None and st.get("schema_version") != SUPPORTED_STRUCTURAL_SCHEMA_VERSION:
            raise RuntimeError(
                "refusing empty update: unsupported structural_taxonomy schema_version {} (expected {})".format(
                    st.get("schema_version"), SUPPORTED_STRUCTURAL_SCHEMA_VERSION
                )
            )


def validate_initial_recording(actual, crate="<crate>", *, t1_only=False):
    """Enforce strict completeness for a first recording or schema migration."""
    observations = actual.get("observations", {})
    if observations.get("ledger_schema_version") != SUPPORTED_LEDGER_SCHEMA_VERSION:
        raise RuntimeError(
            "refusing initial recording for {}: unsupported ledger_schema_version {} (expected {})".format(
                crate,
                observations.get("ledger_schema_version"),
                SUPPORTED_LEDGER_SCHEMA_VERSION,
            )
        )

    receipts = observations.get("tier_receipts", {})
    required_tiers = ("t1",) if t1_only else ("t0", "t1")
    for tier in required_tiers:
        rec = receipts.get(tier)
        if not isinstance(rec, dict):
            raise RuntimeError(
                "refusing initial recording for {}: missing tier receipt '{}'".format(crate, tier)
            )
        if rec.get("state") not in ("measured", "degraded"):
            raise RuntimeError(
                "refusing initial recording for {}: tier '{}' state is '{}'".format(
                    crate, tier, rec.get("state")
                )
            )
        if rec.get("files_measured", 0) <= 0:
            raise RuntimeError(
                "refusing initial recording for {}: tier '{}' files_measured must be > 0".format(
                    crate, tier
                )
            )

    files_analyzed = observations.get("files_analyzed_count", 0)
    per_file_sloc = observations.get("per_file_sloc", {})
    if files_analyzed <= 0 or per_file_sloc.get("count", 0) != files_analyzed:
        raise RuntimeError(
            "refusing initial recording for {}: per_file_sloc count ({}) does not match files_analyzed_count ({})".format(
                crate, per_file_sloc.get("count", 0), files_analyzed
            )
        )

    ds = observations.get("diagnostic_shape", {})
    fn_count = ds.get("function_count", 0)
    if fn_count <= 0:
        raise RuntimeError(
            "refusing initial recording for {}: diagnostic_shape.function_count must be > 0".format(
                crate
            )
        )
    for dist_name in ("fn_sloc", "nesting_depth", "cyclomatic", "param_count"):
        dist = ds.get(dist_name, {})
        if dist.get("count", 0) != fn_count:
            raise RuntimeError(
                "refusing initial recording for {}: diagnostic_shape.{} count ({}) does not match function_count ({})".format(
                    crate, dist_name, dist.get("count", 0), fn_count
                )
            )

    semantic = observations.get("semantic")
    if not t1_only or semantic is not None:
        if not isinstance(semantic, dict):
            raise RuntimeError(
                "refusing initial recording for {}: missing semantic observations".format(crate)
            )
        if semantic.get("schema_version") != SUPPORTED_SEMANTIC_SCHEMA_VERSION:
            raise RuntimeError(
                "refusing initial recording for {}: unsupported semantic schema_version {} (expected {})".format(
                    crate, semantic.get("schema_version"), SUPPORTED_SEMANTIC_SCHEMA_VERSION
                )
            )
        if semantic.get("unit_counts", {}).get("files", 0) <= 0:
            raise RuntimeError(
                "refusing initial recording for {}: semantic unit_counts.files must be > 0".format(
                    crate
                )
            )


def find_histograms(obj, prefix="$"):
    histograms = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = "{}.{}".format(prefix, k)
            is_v2_hist = (
                k.endswith("_histogram")
                or k.startswith("findings_by_")
                or (prefix == "$.observations.suppressions" and k.startswith("by_"))
            )
            if is_v2_hist and isinstance(v, dict):
                histograms.append((path, v))
            else:
                histograms.extend(find_histograms(v, path))
    return histograms


def validate_histogram_transitions(expected, actual, crate, accept_vanished=()):
    for path, exp_hist in find_histograms(expected.get("observations", {}), "$.observations"):
        act_hist = resolve_path(actual, path)
        if act_hist is None or not isinstance(act_hist, dict):
            matched = [
                pattern for pattern in accept_vanished if fnmatch.fnmatchcase(path, pattern)
            ]
            if matched:
                ACCEPTED_VANISHED_USED.update(matched)
                continue
            raise RuntimeError(
                "refusing update for {}: histogram vanished: {}".format(crate, path)
            )
        exp_positive = {
            k: v
            for k, v in exp_hist.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0
        }
        act_positive = {
            k: v
            for k, v in act_hist.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0
        }

        if not exp_positive:
            continue

        if not act_positive:
            if path == "$.observations.semantic.suppression.reason_histogram":
                supp_count = resolve_path(actual, "$.observations.semantic.suppression.count")
                if supp_count == 0:
                    continue
            matched = [
                pattern for pattern in accept_vanished if fnmatch.fnmatchcase(path, pattern)
            ]
            if matched:
                ACCEPTED_VANISHED_USED.update(matched)
                print("ACCEPT {}: recording deliberate histogram collapse for {}".format(crate, path))
                continue
            raise RuntimeError(
                "refusing update for {}: histogram collapsed to all-zeros: {}".format(
                    crate, path
                )
            )

        dropped_to_zero = [k for k in exp_positive if act_hist.get(k, 0) == 0]
        if len(dropped_to_zero) >= 3:
            matched = [
                pattern for pattern in accept_vanished if fnmatch.fnmatchcase(path, pattern)
            ]
            if matched:
                ACCEPTED_VANISHED_USED.update(matched)
                continue
            raise RuntimeError(
                "refusing update for {}: histogram partially collapsed ({} keys dropped to zero: {}): {}".format(
                    crate, len(dropped_to_zero), ", ".join(sorted(dropped_to_zero)), path
                )
            )
        if len(exp_positive) >= 2 and len(dropped_to_zero) == len(exp_positive):
            matched = [
                pattern for pattern in accept_vanished if fnmatch.fnmatchcase(path, pattern)
            ]
            if matched:
                ACCEPTED_VANISHED_USED.update(matched)
                continue
            raise RuntimeError(
                "refusing update for {}: histogram distribution collapsed (all previously positive keys {} dropped to zero): {}".format(
                    crate, ", ".join(sorted(exp_positive)), path
                )
            )


ACCEPTED_VANISHED_USED = set()


def validate_coverage_transition(expected, actual, crate="<crate>", accept_vanished=()):
    """Refuse an update if previously recorded coverage collapsed or vanished."""
    exp_tiers = set(expected.get("observations", {}).get("tier_receipts", {}))
    act_tiers = set(actual.get("observations", {}).get("tier_receipts", {}))
    vanished_tiers = exp_tiers - act_tiers
    unaccepted_tiers = []
    for tier in sorted(vanished_tiers):
        tier_path = "$.observations.tier_receipts.{}".format(tier)
        matched = [
            pattern for pattern in accept_vanished if fnmatch.fnmatchcase(tier_path, pattern)
        ]
        if matched:
            ACCEPTED_VANISHED_USED.update(matched)
            print("ACCEPT {}: recording deliberate disappearance of {}".format(crate, tier_path))
        else:
            unaccepted_tiers.append(tier)
    if unaccepted_tiers:
        raise RuntimeError(
            "refusing update for {}: tier receipt(s) vanished: {}".format(
                crate, ", ".join(unaccepted_tiers)
            )
        )

    validate_histogram_transitions(expected, actual, crate, accept_vanished=accept_vanished)

    differences = expectation_differences(expected, actual)
    for path, before, after in differences:
        if after == "<missing>":
            matched = [
                pattern for pattern in accept_vanished if fnmatch.fnmatchcase(path, pattern)
            ]
            if matched:
                ACCEPTED_VANISHED_USED.update(matched)
                print("ACCEPT {}: recording deliberate disappearance of {}".format(crate, path))
                continue
            if not any(path.startswith(prefix) for prefix in DYNAMIC_PREFIXES):
                raise RuntimeError(
                    "refusing update for {}: projected field vanished: {}\n"
                    "        If this field was deliberately renamed or removed, re-run with\n"
                    "        --accept-vanished '{}' to record that decision explicitly.".format(
                        crate, path, path
                    )
                )
        elif (
            path.endswith(".length")
            and isinstance(before, (int, float))
            and before > 0
            and after == 0
        ):
            matched = [
                pattern for pattern in accept_vanished if fnmatch.fnmatchcase(path, pattern)
            ]
            if matched:
                ACCEPTED_VANISHED_USED.update(matched)
                print("ACCEPT {}: recording deliberate empty list for {}".format(crate, path))
                continue
            raise RuntimeError(
                "refusing update for {}: projected list collapsed to empty: {}".format(crate, path)
            )
        elif before is not None and after is None:
            raise RuntimeError(
                "refusing update for {}: projected field resolved to null: {}".format(crate, path)
            )
        elif (
            (
                path.endswith(".file_count")
                or path.endswith(".files_measured")
                or path.endswith(".files_analyzed_count")
                or path.endswith(".function_count")
                or path.endswith(".sloc_scanned")
                or path == "$.observations.suppressions.total"
            )
            and isinstance(before, (int, float))
            and before > 0
            and after == 0
        ):
            matched = [
                pattern for pattern in accept_vanished if fnmatch.fnmatchcase(path, pattern)
            ]
            if matched:
                ACCEPTED_VANISHED_USED.update(matched)
                print("ACCEPT {}: recording deliberate zero transition for {}".format(crate, path))
                continue
            raise RuntimeError(
                "refusing update for {}: coverage dropped to zero: {} (was {})".format(
                    crate, path, before
                )
            )


def resolve_path(root, path):
    """Navigate a $-prefixed dot-separated path into a nested dictionary."""
    tokens = [p for p in path.split(".") if p and p != "$"]
    current = root
    for token in tokens:
        if isinstance(current, dict) and token in current:
            current = current[token]
        else:
            return None
    return current


def has_workspace_table(manifest_text):
    return re.search(r"(?m)^\s*\[workspace\]\s*(?:#.*)?$", manifest_text) is not None


def sanitized_scan_env(cargo_target_dir):
    """Build a deterministic environment for stable corpus scans."""
    env = os.environ.copy()
    for name in list(env):
        if any(name.startswith(prefix) for prefix in SCRUBBED_ENV_PREFIXES):
            env.pop(name, None)
    # Pin stable execution without invoking optional nightly heur-hir.
    env["HEUR_HIR_BIN"] = "none"
    # Prevent host rustc-wrapper shims (e.g. sccache guards) from interfering with
    # `cargo metadata` inside isolated disposable copies.
    env["RUSTC_WRAPPER"] = ""
    env["CARGO_TARGET_DIR"] = str(cargo_target_dir)
    return env


def scan(binary, corpus, crate, toolchain, *, t1_only=False):
    source = (corpus / crate).resolve()
    corpus_resolved = corpus.resolve()
    if corpus_resolved not in source.parents or not (source / "Cargo.toml").is_file():
        raise RuntimeError("not a populated corpus crate: {}".format(source))

    temp_root = ROOT / "target" / "corpus-expectations"
    temp_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=crate.replace("/", "-") + "-", dir=temp_root) as raw:
        work = Path(raw) / "crate"
        shutil.copytree(
            source,
            work,
            ignore=shutil.ignore_patterns(".git", ".heur", "target"),
        )
        # Consumer doctrine is intentionally excluded above. Install the
        # harness-owned schema v2 domain.toml fixture so peer classes and
        # structural taxonomy code paths execute deterministically.
        doctrine_dir = work / ".heur"
        doctrine_dir.mkdir()
        shutil.copyfile(DOMAIN_DOCTRINE, doctrine_dir / "domain.toml")
        # Preserve real corpus workspaces; detach standalone package manifests
        # so Cargo does not attach them to heuristic-rs's workspace.
        manifest = work / "Cargo.toml"
        manifest_text = manifest.read_text()
        if not has_workspace_table(manifest_text):
            manifest.write_text(manifest_text.rstrip() + "\n\n[workspace]\n")

        env = sanitized_scan_env(Path(raw) / "cargo-target")
        cmd = [
            str(binary),
            "scan",
            "--no-report-file",
            "--tier",
            "T1" if t1_only else "T0,T1",
            "--format",
            "json",
        ]
        if not t1_only:
            cmd.append("--semantic")
        try:
            result = subprocess.run(
                cmd,
                cwd=work,
                env=env,
                text=True,
                capture_output=True,
            )
        finally:
            if t1_only:
                ephemeral_heur = work / "target" / "heur"
                if ephemeral_heur.exists():
                    shutil.rmtree(ephemeral_heur)
        if t1_only and (work / "target" / "heur").exists():
            raise RuntimeError("ephemeral target/heur was not cleaned for {}".format(crate))
        if result.returncode:
            detail = "\n".join(result.stderr.splitlines()[-30:])
            raise RuntimeError(
                "heur scan failed with exit {}\n{}".format(result.returncode, detail)
            )
        try:
            report = json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise RuntimeError("scan did not emit valid JSON: {}".format(error))
        return extract(report, crate, toolchain, t1_only=t1_only)


def main():
    args = parse_args()
    if args.yes and not args.update:
        print("ERROR --yes requires --update", file=sys.stderr)
        return 2
    if args.migrate_schema and not args.update:
        print("ERROR --migrate-schema requires --update", file=sys.stderr)
        return 2
    if args.allow_frozen_test_update and not args.update:
        print("ERROR --allow-frozen-test-update requires --update", file=sys.stderr)
        return 2
    if args.tier and args.crates:
        print("ERROR cannot combine --tier with explicit crate arguments", file=sys.stderr)
        return 2
    corpus = args.corpus.resolve()
    if not corpus.is_dir():
        print("ERROR corpus repository not found: {}".format(corpus), file=sys.stderr)
        return 2
    try:
        manifest_path = (
            args.tiers_manifest.resolve() if args.tiers_manifest else corpus / "tiers.toml"
        )
        tiers_cfg = None
        if args.tier or args.tiers_manifest or manifest_path.is_file():
            tiers_cfg = load_tiers_manifest(manifest_path)

        if args.tier:
            crates = select_tier_crates(tiers_cfg, args.tier)
        else:
            crates = args.crates or recorded_crates()
        if not crates:
            raise RuntimeError("no crates selected and no expectations recorded")
        if args.update:
            check_frozen_test_update_guard(crates, tiers_cfg, args.allow_frozen_test_update)
        binary = build_heur(args.heur_bin)
        toolchain = toolchain_identity()
    except (OSError, RuntimeError, KeyError, TypeError, ValueError) as error:
        print("ERROR {}".format(error), file=sys.stderr)
        return 2

    failures = 0
    pending_updates = []
    migrated_any = False
    for crate in crates:
        t1_only = is_t1_only_crate(crate, tiers_cfg)
        print("SCAN   {}{}".format(crate, " (T1-only)" if t1_only else ""), flush=True)
        try:
            actual = scan(binary, corpus, crate, toolchain, t1_only=t1_only)
            path = expectation_path(crate)
            if args.update:
                validate_update(actual, t1_only=t1_only)
                expected = load_expectation(path) if path.is_file() else {}
                expected_version = expected.get("expectation_schema_version") if expected else None
                if expected and expected_version != EXPECTATION_SCHEMA_VERSION:
                    if not args.migrate_schema:
                        raise RuntimeError(
                            "expectation schema version mismatch for {} ({} -> {}); "
                            "pass --migrate-schema to record the schema upgrade explicitly".format(
                                crate, expected_version, EXPECTATION_SCHEMA_VERSION
                            )
                        )
                    validate_initial_recording(actual, crate, t1_only=t1_only)
                    migrated_any = True
                    print(
                        "MIGRATE {} (expectation_schema_version {} -> {})".format(
                            crate, expected_version, EXPECTATION_SCHEMA_VERSION
                        )
                    )
                    print(
                        "FIELD_COUNT {} {} -> {}".format(
                            crate,
                            projection_field_count(expected),
                            projection_field_count(actual),
                        )
                    )
                    pending_updates.append((crate, path, actual))
                    continue

                if expected:
                    validate_coverage_transition(
                        expected, actual, crate, args.accept_vanished
                    )
                else:
                    validate_initial_recording(actual, crate, t1_only=t1_only)
                differences = expectation_differences(expected, actual)
                if differences:
                    print("CHANGE {} ({} changed field(s))".format(crate, len(differences)))
                    print(
                        "FIELD_COUNT {} {} -> {}".format(
                            crate,
                            projection_field_count(expected) if expected else 0,
                            projection_field_count(actual),
                        )
                    )
                    for field, before, after in differences:
                        print(
                            "  {}: {} -> {}".format(
                                field, json.dumps(before), json.dumps(after)
                            )
                        )
                    pending_updates.append((crate, path, actual))
                else:
                    print("UNCHANGED {}".format(crate))
                continue

            if not path.is_file():
                raise RuntimeError("expectation missing: {} (run with --update)".format(path))
            expected = load_expectation(path)
            differences = expectation_differences(expected, actual)
            if differences:
                failures += 1
                print("FAIL   {} ({} changed field(s))".format(crate, len(differences)))
                for field, before, after in differences:
                    print("  {}: {} -> {}".format(field, json.dumps(before), json.dumps(after)))
            else:
                print("PASS   {}".format(crate))
        except (OSError, RuntimeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
            failures += 1
            print("FAIL   {}: {}".format(crate, error))

    if args.migrate_schema and not migrated_any and not failures:
        print(
            "REFUSE --migrate-schema matched no older expectation schema version; "
            "remove the flag once migration has completed.",
            file=sys.stderr,
        )
        return 2

    unused_patterns = sorted(set(args.accept_vanished) - ACCEPTED_VANISHED_USED)
    if unused_patterns and not failures:
        print(
            "REFUSE --accept-vanished pattern(s) matched no vanished field: {}\n"
            "       Remove them: a spent acknowledgement would silence the next real loss.".format(
                ", ".join(unused_patterns)
            ),
            file=sys.stderr,
        )
        return 2

    if args.update and not failures and pending_updates:
        confirmed = args.yes
        if not confirmed:
            try:
                confirmed = (
                    input(
                        "Write {} expectation file(s)? [y/N] ".format(len(pending_updates))
                    )
                    .strip()
                    .lower()
                    == "y"
                )
            except EOFError:
                confirmed = False
        if not confirmed:
            print(
                "REFUSE update not confirmed (pass --yes for non-interactive use)",
                file=sys.stderr,
            )
            return 2
        EXPECTATIONS.mkdir(parents=True, exist_ok=True)
        for crate, path, actual in pending_updates:
            with tempfile.NamedTemporaryFile(
                "w", dir=EXPECTATIONS, prefix=path.name + ".", delete=False
            ) as handle:
                json.dump(actual, handle, indent=2, sort_keys=True)
                handle.write("\n")
                temporary = Path(handle.name)
            temporary.replace(path)
            print("UPDATE {} -> {}".format(crate, path.relative_to(ROOT)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
