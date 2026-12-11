"""Independent row/summary oracle for the typed synthetic ObservationLedger v2."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(sys.argv[1])
COMMIT = "abcdef01"
# Keep independent of score.py: adding a mapping requires adding fixture coverage.
FAMILIES = sorted([
    "panic_in_drop", "unwrap_in_result_fn", "deep_nesting", "fn_loc_warn", "file_loc_warn",
    "duplication", "stringly_typed", "parameter_mixup",
    "structural_zone:model_authority_isolation", "structural_zone:protocol_server_isolation",
    "structural_zone:mirror_isolation", "significant_drop_tightening",
    "significant_drop_in_scrutinee", "global_state", "error_swallowing",
])
rows = []
expected = {"schema_version": 1, "commit": COMMIT, "row_count": 134, "precision": [], "recall": []}
for split in ["sealed", "tuning"]:
    for family in FAMILIES:
        for case, line, tp in [("tp-hit", 100, True), ("fp-hit", 200, False),
                               ("tp-loss", 300, True), ("fp-gain", 400, False)]:
            rows.append(dict(id=f"{split}/{family}/{case}", commit=COMMIT, kind="precision",
                             split=split, family=family, path=f"cases/{split}/{family}/{case}.rs",
                             line=line, tp=tp))
        expected["precision"].append(dict(
            family=family, split=split, graded_rows=4, rows_reported=2, tp_reported=1,
            precision=0.5, fp_gains=[f"{split}/{family}/fp-gain"],
            tp_losses=[f"{split}/{family}/tp-loss"]))
    results = []
    for case, line, end_line, hit in [
        ("site-hit", 500, 510, True), ("blind-site-hit", 540, 550, True),
        ("function-miss", 600, 620, False), ("panic-miss", 650, 660, False),
        ("handled-miss", 700, 710, False), ("outside-miss", 800, 810, False),
        ("after-miss", 800, 810, False),
    ]:
        row_id = f"{split}/{case}"
        rows.append(dict(id=row_id, commit=COMMIT, kind="recall", split=split,
                         family="error_swallowing", path=f"recall/{split}/{case}.rs",
                         line=line, end_line=end_line, tp=True))
        results.append(dict(id=row_id, reported=hit))
    expected["recall"].append(dict(family="error_swallowing", split=split, rows=7,
                                   reported=2, recall=2 / 7, results=sorted(results, key=lambda r: r["id"])))
# A different commit's rows must not leak into this score.
rows.append(dict(rows[0], id="wrong-commit", commit="12345678"))
(OUT / "rows.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


def run(report="report.json", commit=COMMIT):
    return subprocess.run([sys.executable, str(ROOT / "calibration/score.py"),
                           str(OUT / report), commit, "--data", str(OUT / "rows.jsonl")],
                          capture_output=True, text=True)


def assert_summary(report, wanted, commit=COMMIT):
    result = run(report, commit)
    assert result.returncode == 0, result.stderr
    actual = json.loads(result.stdout)
    assert actual == wanted, json.dumps({"actual": actual, "expected": wanted}, indent=2)
    for entry in wanted["precision"]:
        for loss in entry["tp_losses"]:
            assert f"TP loss: {loss}" in result.stderr
    for entry in wanted["recall"]:
        for row in entry["results"]:
            assert f"{row['id']}: {'reported' if row['reported'] else 'MISSING'}" in result.stderr


assert_summary("report.json", expected)
assert_summary("report.json", expected, COMMIT + "0" * 32)
# File-level matching must ignore even a very distant line number.
report = json.loads((OUT / "report.json").read_text())
for item in report.get("diagnostic_shape", {}).get("file_loc_items", []):
    item["line"] = 9000
for finding in report["metrics_snapshot"]["semantic"]["stringly_typed"]:
    finding["line"] = 9000
(OUT / "far-file-level.json").write_text(json.dumps(report))
assert_summary("far-file-level.json", expected)

# Unrelated families, wrong paths, and excluded error kinds are misses.
report = json.loads((OUT / "report.json").read_text())
for entry in report["findings"]:
    entry["finding"]["lint"] = "unrelated_lint"
shape = report.get("diagnostic_shape", {})
for key in ("file_loc_items", "fn_loc_items", "nesting_items"):
    for item in shape.get(key, []):
        item["lint"] = "unrelated_lint"
semantic = report["metrics_snapshot"]["semantic"]
for finding in semantic["structural_zones"]:
    finding["rule"] = "unrelated_rule"
for family in ["stringly_typed", "parameter_mixups"]:
    for finding in semantic[family]:
        finding["path"] = "wrong/" + finding["path"]
for cluster in semantic["duplication_clusters"]:
    for finding in cluster["participants"]:
        finding["path"] = "wrong/" + finding["path"]
assurance = report["metrics_snapshot"]["assurance"]
for finding in assurance["guard_hazards"]["findings"]:
    finding["lint"] = "clippy::unrelated_lint"
for finding in assurance["global_state"]["findings"]:
    finding["path"] = "wrong/" + finding["path"]
for file in assurance["error_swallowing"]["per_file"]:
    for function in file.get("functions", []):
        function["swallowed"] = 0
missing = copy.deepcopy(expected)
for entry in missing["precision"]:
    prefix = f"{entry['split']}/{entry['family']}"
    entry.update(rows_reported=0, tp_reported=0, precision=None,
                 fp_gains=[f"{prefix}/fp-gain", f"{prefix}/fp-hit"],
                 tp_losses=[f"{prefix}/tp-hit", f"{prefix}/tp-loss"])
for entry in missing["recall"]:
    entry.update(reported=0, recall=0.0)
    for result in entry["results"]:
        result["reported"] = False
for kind in ["panic", "poison_bypass", "acknowledged", "handled"]:
    for file in assurance["error_swallowing"]["per_file"]:
        for finding in file.get("findings", []):
            finding["kind"] = kind
    (OUT / "wrong.json").write_text(json.dumps(report))
    assert_summary("wrong.json", missing)
(OUT / "empty.json").write_text(json.dumps({"schema_version": 2, "findings": []}))
assert_summary("empty.json", missing)
for report, commit in [("report.json", "deadbee"), ("report.json", "not-a-commit")]:
    result = run(report, commit)
    assert result.returncode == 2 and not result.stdout, result
(OUT / "bad.json").write_text('{"schema_version": 999, "findings": []}')
result = run("bad.json")
assert result.returncode == 2 and not result.stdout, result

# Retired families (e.g. boundary_leakage removed in HE1110) must parse without error and yield 0 hits.
retired_rows = [dict(id="sealed/boundary_leakage/retired-tp", commit=COMMIT, kind="precision",
                     split="sealed", family="boundary_leakage", path="cases/retired.rs", line=10, tp=True)]
(OUT / "retired_rows.jsonl").write_text("".join(json.dumps(r) + "\n" for r in retired_rows))
retired_res = subprocess.run([sys.executable, str(ROOT / "calibration/score.py"),
                              str(OUT / "report.json"), COMMIT, "--data", str(OUT / "retired_rows.jsonl")],
                             capture_output=True, text=True)
assert retired_res.returncode == 0, retired_res.stderr
retired_summary = json.loads(retired_res.stdout)
retired_by_family = {e["family"]: e for e in retired_summary["precision"]}
assert "boundary_leakage" in retired_by_family, retired_summary
assert retired_by_family["boundary_leakage"]["rows_reported"] == 0

# Mapping coverage and frozen bytes are part of the gate as well.
namespace = {"__file__": str(ROOT / "calibration/score.py"), "__name__": "fixture_import"}
exec(compile((ROOT / "calibration/score.py").read_text(), "score.py", "exec"), namespace)
assert set(namespace["FAMILIES"]) == set(FAMILIES)
assert namespace["RETIRED_FAMILIES"] == frozenset({"boundary_leakage"})
data = (ROOT / "calibration/2026-11-16-calibration.jsonl").read_bytes()
assert hashlib.sha256(data).hexdigest() == "492cd57ce2d4190b6a675a5b9b413491768310c1603aa30f67ecc8e425ab3f05"
assert len(data.splitlines()) == 127
print("calibration_score: exact summaries passed for all 15 families, both splits, recall and negative cases")
