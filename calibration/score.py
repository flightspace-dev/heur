#!/usr/bin/env python3
"""Score frozen, manually graded rows against a heur ObservationLedger v2 (stdlib only)."""

import argparse
import json
from pathlib import Path
import re
import sys

DATA = Path(__file__).with_name("2026-11-16-calibration.jsonl")

# Family -> (ledger array path, discriminator field, discriminator value(s), line field).
# [] traverses every element, never a truncated hotspots list. Source types:
# ledger::{ObservationLedger, LedgerFinding, DiagnosticShapeSummary}, metrics::{semantic, assurance}.
FAMILIES = {
    "panic_in_drop": ("findings[].finding", "lint", "panic_in_drop", "line"),
    "unwrap_in_result_fn": ("findings[].finding", "lint", "unwrap_in_result_fn", "line"),
    "deep_nesting": ("diagnostic_shape.nesting_items[]", "lint", "deep_nesting", "line"),
    "fn_loc_warn": ("diagnostic_shape.fn_loc_items[]", "lint", "fn_loc_warn", "line"),
    "file_loc_warn": ("diagnostic_shape.file_loc_items[]", "lint", "file_loc_warn", None),
    "duplication": ("metrics_snapshot.semantic.duplication_clusters[].participants[]", None, None, "start_line"),
    "stringly_typed": ("metrics_snapshot.semantic.stringly_typed[]", None, None, None),
    "parameter_mixup": ("metrics_snapshot.semantic.parameter_mixups[]", None, None, "line"),
    "structural_zone:model_authority_isolation": ("metrics_snapshot.semantic.structural_zones[]", "rule", "model_authority_isolation", "line"),
    "structural_zone:protocol_server_isolation": ("metrics_snapshot.semantic.structural_zones[]", "rule", "protocol_server_isolation", "line"),
    "structural_zone:mirror_isolation": ("metrics_snapshot.semantic.structural_zones[]", "rule", "mirror_isolation", "line"),
    "significant_drop_tightening": ("metrics_snapshot.assurance.guard_hazards.findings[]", "lint", "clippy::significant_drop_tightening", "line"),
    "significant_drop_in_scrutinee": ("metrics_snapshot.assurance.guard_hazards.findings[]", "lint", "clippy::significant_drop_in_scrutinee", "line"),
    "global_state": ("metrics_snapshot.assurance.global_state.findings[]", None, None, "line"),
    "error_swallowing": ("metrics_snapshot.assurance.error_swallowing.per_file[].findings[]", "kind", ("swallowed", "blind_default"), "line"),
}

# Retired families kept out of `FAMILIES` so frozen historical JSONL rows still score as 0 hits.
RETIRED_FAMILIES = frozenset({"boundary_leakage"})


def entries(value, path):
    """Absent optional arrays mean no observations; malformed present fields fail."""
    values = [value]
    for part in path.split("."):
        many = part.endswith("[]")
        key = part[:-2] if many else part
        result = []
        for obj in values:
            if not isinstance(obj, dict):
                raise ValueError(f"{path}: expected an object before {key}")
            child = obj.get(key)
            if child is None:
                continue
            if many:
                if not isinstance(child, list):
                    raise ValueError(f"{path}: {key} must be an array")
                result.extend(child)
            else:
                result.append(child)
        values = result
    return values


def observations(report, family):
    if family in RETIRED_FAMILIES:
        return []
    path, field, expected, line_field = FAMILIES[family]
    result = []
    accepted = expected if isinstance(expected, tuple) else (expected,)
    for item in entries(report, path):
        if field and item[field] not in accepted:
            continue
        result.append((item["path"], item[line_field] if line_field else None))
    return result


def score(report, rows, commit):
    if report.get("schema_version") != 2 or not isinstance(report.get("findings"), list):
        raise ValueError("expected a schema_version=2 ObservationLedger with findings[]")
    if not re.fullmatch(r"[0-9a-fA-F]{7,40}", commit):
        raise ValueError("commit must be a hexadecimal commit id (7–40 characters)")
    commits = {r["commit"] for r in rows}
    matches = [c for c in commits if c.startswith(commit.lower()) or commit.lower().startswith(c)]
    if len(matches) != 1:
        raise ValueError("commit must identify exactly one commit in the calibration data")
    selected = [r for r in rows if r["commit"] == matches[0]]
    unknown = {r["family"] for r in selected} - FAMILIES.keys() - RETIRED_FAMILIES
    if unknown:
        raise ValueError(f"unmapped families: {sorted(unknown)}")
    groups = {}
    for row in selected:
        family = row["family"]
        sites = observations(report, family)
        if row["kind"] == "recall":
            hit = any(p == row["path"] and row["line"] <= line <= row["end_line"]
                      for p, line in sites)
        elif row["kind"] == "precision":
            hit = any(p == row["path"] and (line is None or abs(line - row["line"]) <= 3)
                      for p, line in sites)
        else:
            raise ValueError(f"unknown row kind: {row['kind']}")
        groups.setdefault((row["kind"], row["split"], family), []).append((row, hit))
    summary = {"schema_version": 1, "commit": matches[0], "row_count": len(selected),
               "precision": [], "recall": []}
    for (kind, split, family), group in sorted(groups.items()):
        reported = sum(hit for _, hit in group)
        entry = {"family": family, "split": split}
        if kind == "precision":
            tp_reported = sum(hit and row["tp"] for row, hit in group)
            entry.update(graded_rows=len(group), rows_reported=reported, tp_reported=tp_reported,
                         precision=tp_reported / reported if reported else None,
                         fp_gains=sorted(row["id"] for row, hit in group if not hit and not row["tp"]),
                         tp_losses=sorted(row["id"] for row, hit in group if not hit and row["tp"]))
        else:
            entry.update(rows=len(group), reported=reported, recall=reported / len(group),
                         results=sorted(({"id": row["id"], "reported": hit} for row, hit in group),
                                        key=lambda r: r["id"]))
        summary[kind].append(entry)
    return summary


def human(summary):
    print(f"commit {summary['commit']} — {summary['row_count']} calibration rows", file=sys.stderr)
    print(f"{'split':8} {'family':43} {'graded':>6} {'seen':>5} {'TP':>4} {'precision':>9} {'FP gains':>8} {'TP losses':>9}", file=sys.stderr)
    for row in summary["precision"]:
        precision = "n/a" if row["precision"] is None else f"{row['precision']:.1%}"
        print(f"{row['split']:8} {row['family']:43} {row['graded_rows']:6} {row['rows_reported']:5} {row['tp_reported']:4} {precision:>9} {len(row['fp_gains']):8} {len(row['tp_losses']):9}", file=sys.stderr)
        for loss in row["tp_losses"]:
            print(f"  TP loss: {loss}", file=sys.stderr)
    for row in summary["recall"]:
        print(f"{row['split']:8} {row['family']:43} recall {row['reported']}/{row['rows']} ({row['recall']:.1%})", file=sys.stderr)
        for result in row["results"]:
            print(f"  {result['id']}: {'reported' if result['reported'] else 'MISSING'}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="heur scan --format json output")
    parser.add_argument("commit", help="commit scanned (abbreviated or full SHA)")
    parser.add_argument("--data", type=Path, default=DATA, help="alternate JSONL rows (fixtures)")
    args = parser.parse_args()
    try:
        report = json.loads(args.report.read_text())
        rows = [json.loads(line) for line in args.data.read_text().splitlines() if line.strip()]
        summary = score(report, rows, args.commit)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(2, f"score: {exc}\n")
    human(summary)
    json.dump(summary, sys.stdout, indent=2, sort_keys=True, allow_nan=False)
    print()


if __name__ == "__main__":
    main()
