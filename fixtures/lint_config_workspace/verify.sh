#!/usr/bin/env bash
set -euo pipefail
fixture="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$fixture/../.." && pwd)"
report="$root/.scratch-lane/lint-config-workspace.json"
mkdir -p "$root/.scratch-lane"
cd "$fixture"
cargo clean >/dev/null
"$root/target/debug/heur" scan --format json -- cargo +nightly check --offline > "$report"
python3 - "$report" <<'PY'
import json, sys
from collections import Counter
report=json.load(open(sys.argv[1]))
hits=Counter((e['finding']['lint'], e['finding']['path'].split('/')[0]) for e in report['findings'])
expected={
 ('blocking_call_in_async','active'):1,
 ('blocking_call_in_async','exempt'):1,
 ('unbounded_channel','active'):1,
 ('unbounded_channel','exempt'):1,
 ('public_error_api','active'):1,
 ('public_error_api','exempt'):0,
}
for key, wanted in expected.items():
    actual=hits[key]
    print(('PASS' if actual==wanted else 'FAIL'), key, actual, 'expected', wanted)
assert all(hits[key]==wanted for key,wanted in expected.items())
PY
