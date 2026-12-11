#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixture="$root/fixtures/public_error_api"
report="$root/.scratch-lane/public_error_api.json"
mkdir -p "$root/.scratch-lane"
cd "$fixture"
trap 'rm -f "$fixture/.heur/policy.toml"' EXIT
rm -f "$fixture/.heur/policy.toml"
touch "$fixture/src/lib.rs" "$fixture/src/main.rs"
"$root/target/debug/heur" scan --allow-uninitialized --format json -- cargo +nightly check --manifest-path "$fixture/Cargo.toml" --offline > "$report"
python3 - "$report" <<'PY'
import json,sys
hits=[e['finding'] for e in json.load(open(sys.argv[1]))['findings'] if e['finding']['lint']=='public_error_api']
assert all(f['path'].endswith('src/lib.rs') for f in hits), hits
assert len(hits)==8, f'expected 8 exported API findings, got {len(hits)}'
print('public_error_api fixture: 8 exported library findings; private, unreachable, typed and binary APIs silent')
PY
mkdir -p "$fixture/.heur"
cat > "$fixture/.heur/policy.toml" <<'TOML'
schema_version = 2
[tiers]
fast = ["T0", "T1"]
full = ["T0", "T1", "T2"]
[gate]
fail_on_new_denies = true
fail_on_new_hazards = true
fail_on_new_anti_gaming = true
fail_on_expired_exemptions = true
suppression_gate = "hazard_only"
coverage_floor = 80.0
[trigger_lists]
application_libraries = ["he1058_fixture"]
TOML
touch "$fixture/src/lib.rs" "$fixture/src/main.rs"
"$root/target/debug/heur" scan --format json -- cargo +nightly check --manifest-path "$fixture/Cargo.toml" --offline > "$report"
python3 - "$report" <<'PY'
import json,sys
hits=[e['finding'] for e in json.load(open(sys.argv[1]))['findings'] if e['finding']['lint']=='public_error_api']
assert len(hits)==0, f'expected exemption to suppress findings, got {len(hits)}'
print('public_error_api exemption: 0 findings')
PY
rm -f "$fixture/.heur/policy.toml"
