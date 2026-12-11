#!/usr/bin/env bash
# HE1081: thread-local siblings reached through a parent glob, including macro arguments.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-$HERE/../../target/debug/heur}"
OUT="$(mktemp -d "$HERE/.verify.XXXXXX")"
trap 'rm -rf "$OUT" "$HERE/.heur"' EXIT
cd "$HERE"
CARGO_TARGET_DIR="$OUT/target" "$HEUR_BIN" scan --allow-uninitialized --format json -- \
    cargo +nightly test --no-run --offline --locked > "$OUT/report.json"

# Current production metrics deliberately skip the cfg(test) support module.
# Include that same file without its declaration gate to exercise resolution.
mkdir -p "$OUT/included"
cp -R src tests Cargo.toml Cargo.lock "$OUT/included/"
python3 - "$OUT/included/src/tui/mod.rs" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
path.write_text(path.read_text().replace('#[cfg(test)]\n', ''))
PY
(
    cd "$OUT/included"
    CARGO_TARGET_DIR="$OUT/target-included" "$HEUR_BIN" scan --allow-uninitialized --format json -- \
        cargo +nightly test --no-run --offline --locked > "$OUT/included.json"
)

python3 - "$OUT/report.json" "$OUT/included.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as fh:
    original = json.load(fh)["metrics_snapshot"]["assurance"]["global_state"]
assert (original["candidates"], original["resolved"], original["unresolved"]) == (2, 2, 0), original
assert not original.get("unresolved_samples"), original
with open(sys.argv[2]) as fh:
    g = json.load(fh)["metrics_snapshot"]["assurance"]["global_state"]
assert (g["candidates"], g["resolved"], g["unresolved"]) == (6, 6, 0), g
assert not g.get("unresolved_samples"), g
assert not g.get("orphaned_files"), g
assert g["total_findings"] == g["thread_local_count"] == g["pub_super_count"] == 2, g
assert {f["name"] for f in g["findings"]} == {"TEST_RELOAD_CALLS", "TEST_RELOAD_TIMINGS"}, g
for finding in g["findings"]:
    assert finding["path"] == "src/tui/app.rs", finding
    assert finding["fan_in_functions"]["names"] == [
        "crate::tui::app::reload",
        "crate::tui::watcher_tests::watcher",
    ], finding
print("PASS: HE1081 thread-local sibling references resolve through globs and macro arguments")
PY
