#!/usr/bin/env bash
# HE1081: #[path] parent segments must not create a second, orphan analysis.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-$HERE/../../target/debug/heur}"
OUT="$(mktemp -d "$HERE/.verify.XXXXXX")"
trap 'rm -rf "$OUT" "$HERE/.heur"' EXIT
cd "$HERE"
CARGO_TARGET_DIR="$OUT/target" "$HEUR_BIN" scan --allow-uninitialized --format json -- \
    cargo +nightly check --offline --locked > "$OUT/report.json"

python3 - "$OUT/report.json" <<'PY'
import json
import posixpath
import sys

with open(sys.argv[1]) as fh:
    report = json.load(fh)
g = report["metrics_snapshot"]["assurance"]["global_state"]
assert (g["candidates"], g["resolved"], g["unresolved"]) == (3, 3, 0), g
assert not g.get("unresolved_samples"), g
assert not g.get("orphaned_files"), g
assert g["total_findings"] == 2, g
findings = {f["name"]: f for f in g["findings"]}
parent = findings["CALLS"]
assert parent["path"] == "src/a/mod.rs", parent
assert parent["fan_in_functions"]["names"] == [
    "crate::a::helper::qualified_name",
    "crate::a::helper::short_name",
], parent
helper = findings["HELPER_CALLS"]
assert helper["path"] == "tests/support/helper.rs", helper
assert helper["fan_in_functions"]["names"] == ["crate::a::helper::helper_calls"], helper

# Check every path field and the coverage lists, including other report layers.
def check_paths(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "path" and isinstance(item, str):
                assert ".." not in item.split("/"), item
                assert posixpath.normpath(item) == item, item
            check_paths(item)
    elif isinstance(value, list):
        for item in value:
            check_paths(item)

check_paths(report)
for path in report.get("per_file_sloc", {}).keys():
    assert ".." not in path.split("/"), path
assert "tests/support/helper.rs" in report.get("per_file_sloc", {}), report.get("per_file_sloc")
print("PASS: HE1081 parent and helper statics resolve once, with normalized paths and no orphans")
PY
