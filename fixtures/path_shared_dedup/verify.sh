#!/usr/bin/env bash
# End-to-end verification for HE1071:
# 1. A source file included via `#[path = "..."]` across multiple modules in
#    the same crate/target produces 1 finding per physical source site (not N),
#    retaining all enclosing owners' `rk:v3:...:owner` reconciliation keys.
# 2. Physical SLOC for a `#[path]`-shared file is counted once per crate/target.
# 3. A nested closure returning `Result` inside a `Result`-returning fn is
#    visited once (not double-emitted by both outer `Find` and `check_fn`),
#    and does not inflate `ctx{ordinal}` on subsequent sites in the outer fn.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
HEUR_BIN="${HEUR_BIN:-$TARGET_DIR/debug/heur}"

if [[ ! -x "$HEUR_BIN" ]]; then
    cargo +stable build --manifest-path "$ROOT/Cargo.toml" -p heur --bin heur >/dev/null
    cargo +nightly build --manifest-path "$ROOT/Cargo.toml" -p heur-hir --bin heur-hir >/dev/null
fi

OUT="$(mktemp -d "${TMPDIR:-/tmp}/heur-path-shared-dedup.XXXXXX")"
trap 'rm -rf "$OUT" "$HERE/target" "$HERE/.heur"' EXIT

REPORT="$OUT/scan.json"
(
    cd "$HERE"
    CARGO_TARGET_DIR="$OUT/target" "$HEUR_BIN" scan --allow-uninitialized --format json -- cargo +nightly check > "$REPORT"
)

python3 - "$REPORT" <<'PY'
import json
import sys

with open(sys.argv[1]) as fh:
    report = json.load(fh)

findings = [
    e["finding"] for e in report["findings"]
    if e["finding"]["lint"] == "unwrap_in_result_fn"
]

shared = [f for f in findings if f["path"].endswith("src/shared.rs")]
if len(shared) != 1:
    sys.stderr.write(f"expected exactly 1 finding in src/shared.rs, got {len(shared)}: {shared}\n")
    sys.exit(1)

sf = shared[0]
expected_id = "F-unwrap_in_result_fn-path_shared_dedup-lib-m1::shared_helper-ctx0"
if sf["id"] != expected_id:
    sys.stderr.write(f"expected canonical shared finding id {expected_id}, got {sf['id']}\n")
    sys.exit(1)

expected_rkeys = [
    "rk:v3:unwrap_in_result_fn:path_shared_dedup:lib:m1::shared_helper:owner",
    "rk:v3:unwrap_in_result_fn:path_shared_dedup:lib:m2::shared_helper:owner",
    "rk:v3:unwrap_in_result_fn:path_shared_dedup:lib:m3::shared_helper:owner",
    "rk:v1:unwrap_in_result_fn:src/shared.rs:2",
]
if sf["reconciliation_keys"] != expected_rkeys:
    sys.stderr.write(
        f"expected merged reconciliation_keys {expected_rkeys}, got {sf['reconciliation_keys']}\n"
    )
    sys.exit(1)

lib_findings = [f for f in findings if f["path"].endswith("src/lib.rs")]
if len(lib_findings) != 2:
    sys.stderr.write(
        f"expected 2 findings in src/lib.rs (1 closure unwrap + 1 outer unwrap), got {len(lib_findings)}: {lib_findings}\n"
    )
    sys.exit(1)

closure_line = [f for f in lib_findings if f["line"] == 15]
outer_line = [f for f in lib_findings if f["line"] == 19]
if len(closure_line) != 1 or len(outer_line) != 1:
    sys.stderr.write(f"unexpected lib.rs finding lines: {lib_findings}\n")
    sys.exit(1)

if not outer_line[0]["id"].endswith("-outer_with_result_closure-ctx0"):
    sys.stderr.write(
        f"expected outer finding ordinal ctx0 (not inflated by closure), got {outer_line[0]['id']}\n"
    )
    sys.exit(1)

# Total SLOC must count src/shared.rs (4 SLOC) once + src/lib.rs (18 SLOC) = 22 SLOC.
sloc_scanned = report["metrics_snapshot"]["sloc_scanned"]
if sloc_scanned != 22:
    sys.stderr.write(f"expected single-counted sloc_scanned == 22, got {sloc_scanned}\n")
    sys.exit(1)

files_with_sloc = list(report.get("per_file_sloc", {}).keys())
if files_with_sloc.count("src/shared.rs") != 1:
    sys.stderr.write(f"expected src/shared.rs once in per_file_sloc, got {files_with_sloc}\n")
    sys.exit(1)

print("PASS: path_shared_dedup fixture verified")
PY
