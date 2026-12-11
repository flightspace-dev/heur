#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
HEUR_BIN="${HEUR_BIN:-../../target/debug/heur}"
export CARGO_TARGET_DIR="$PWD/target/verify"
trap 'rm -f .verify.json; rm -rf "$CARGO_TARGET_DIR"' EXIT
rm -rf "$CARGO_TARGET_DIR"
"$HEUR_BIN" scan --allow-uninitialized --semantic structural --format json -- cargo +nightly check --offline > .verify.json
python3 - <<'PY'
import json
from collections import Counter
from pathlib import Path
report = json.loads(Path('.verify.json').read_text())
hits = [e['finding'] for e in report['findings'] if e['finding']['lint'] == 'unwrap_in_result_fn']
source = Path('src/lib.rs').read_text().splitlines()
expected_lines = {i for i, line in enumerate(source, 1) if '// report' in line}
actual_lines = {f['line'] for f in hits}
assert actual_lines == expected_lines, (expected_lines - actual_lines, actual_lines - expected_lines, Counter(f['enclosing_owner']['path'] for f in hits))
assert len(hits) == len(expected_lines), hits
print(f'PASS: all three proof families exempt; {len(hits)} near misses still reported')
PY
