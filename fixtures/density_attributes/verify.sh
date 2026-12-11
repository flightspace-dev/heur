#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
HEUR_BIN="${HEUR_BIN:-../../target/debug/heur}"
report=.verify-out.json
trap 'rm -f "$report"' EXIT
# A fresh target ensures the compiler callbacks run even when invoked twice.
cargo clean >/dev/null
"$HEUR_BIN" scan --allow-uninitialized --format json -- cargo +nightly check --offline > "$report"
python3 - "$report" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1]))
density = report['metrics_snapshot']['density']
for bucket in (density['workspace'], density['per_crate']['density_attributes_fixture']):
    assert bucket['allow_count'] == 4, bucket
    assert bucket['expect_count'] == 1, bucket
print('PASS: density counts original attributes once across flattened lint entries')
PY
