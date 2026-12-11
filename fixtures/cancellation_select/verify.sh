#!/usr/bin/env bash
set -euo pipefail
fixture_dir="$(cd "$(dirname "$0")" && pwd)"
heur_bin="${HEUR_BIN:-${fixture_dir}/../../target/debug/heur}"
cd "$fixture_dir"
trap 'rm -f .verify-out.json' EXIT
cargo clean >/dev/null
"$heur_bin" scan --allow-uninitialized --format json -- cargo +nightly check --offline > .verify-out.json
python3 - <<'PY'
import json
report = json.load(open('.verify-out.json'))
lines = sorted(e['finding']['line'] for e in report['findings'] if e['finding']['lint'] == 'cancellation_unsafe_select')
expected = [6, 13, 31, 36, 44, 64, 72]
assert lines == expected, f'cancellation_unsafe_select lines: expected {expected}, got {lines}'
print(f'ok cancellation_unsafe_select: {len(lines)} direct branch futures; pinned/handler/plain calls silent')
PY
