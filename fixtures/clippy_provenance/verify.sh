#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
HEUR_BIN="${HEUR_BIN:-../../target/debug/heur}"
export CARGO_NET_OFFLINE=true
out=.verify-out
mkdir -p "$out"
cp .heur/policy.toml "$out/policy.toml.saved"
trap 'cp "$out/policy.toml.saved" .heur/policy.toml; rm -rf "$out" .heur/out' EXIT

"$HEUR_BIN" scan --clippy --format json -- cargo +nightly check --offline > "$out/managed.json" 2> "$out/managed.err"
# Exercise the shorthand without a wrapped command too (offline via environment).
"$HEUR_BIN" scan --clippy --format json > "$out/default.json" 2> "$out/default.err"
# An independent producer supplied no enablement evidence, and no lock finding.
cargo +nightly clippy --offline --message-format=json > "$out/external.json"
# Without --allow-unverified-clippy, a missing <json>.lints sidecar must fail closed.
if "$HEUR_BIN" scan --clippy-json "$out/external.json" --format json -- cargo +nightly check --offline > "$out/fail-closed.json" 2> "$out/fail-closed.err"; then
    echo "FAIL: --clippy-json without sidecar succeeded without --allow-unverified-clippy" >&2
    exit 1
fi
grep -q 'external.json.lints' "$out/fail-closed.err"
grep -q -- '--allow-unverified-clippy' "$out/fail-closed.err"
# With --allow-unverified-clippy, degraded/unverified provenance is explicitly allowed.
"$HEUR_BIN" scan --clippy-json "$out/external.json" --allow-unverified-clippy --format json -- cargo +nightly check --offline > "$out/unknown.json" 2> "$out/unknown.err"
printf '%s\n' clippy::await_holding_lock clippy::ptr_arg > "$out/external.json.lints"
"$HEUR_BIN" scan --clippy-json "$out/external.json" --format json -- cargo +nightly check --offline > "$out/partial.json" 2> "$out/partial.err"
# A full sidecar proves zeroes, without requiring a diagnostic from every lint.
python3 - <<'PY'
import json
from pathlib import Path
out = Path('.verify-out')
managed = json.loads((out/'managed.json').read_text())
(out/'external.json.lints').write_text('\n'.join(managed['metrics_snapshot']['clippy_coverage']['lints_enabled']))
PY
"$HEUR_BIN" scan --clippy-json "$out/external.json" --format json -- cargo +nightly check --offline > "$out/verified.json" 2> "$out/verified.err"
# Explicit opt-out of built-in style defaults leaves 9 base lints + explicit additive hazard lints.
cat > .heur/policy.toml <<'TOML'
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

[clippy_ingest]
use_defaults = false
lints = ["clippy::expect_used"]
TOML
"$HEUR_BIN" scan --clippy --format json -- cargo +nightly check --offline > "$out/optout.json" 2> "$out/optout.err"
cat > .heur/policy.toml <<'TOML'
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

[clippy_ingest]
use_defaults = false
TOML
"$HEUR_BIN" scan --clippy --format json -- cargo +nightly check --offline > "$out/optout_empty.json" 2> "$out/optout_empty.err"
cp "$out/policy.toml.saved" .heur/policy.toml
python3 - <<'PY'
import json, subprocess
from pathlib import Path
out = Path('.verify-out')
def report(name):
    return json.loads((out/f'{name}.json').read_text())
def guard(r):
    return r['metrics_snapshot']['assurance']['guard_hazards']
def api(r):
    return r['metrics_snapshot']['assurance']['api_hygiene']
def clippy_cov(r):
    return r['metrics_snapshot']['clippy_coverage']
managed, unknown, partial, verified, optout, optout_empty = map(
    report, ['managed', 'unknown', 'partial', 'verified', 'optout', 'optout_empty']
)
assert guard(report('default'))['active_counts']['await_holding_lock'] == 0
c = clippy_cov(managed)
assert c['provenance'] == 'heur', c
assert 'clippy::await_holding_lock' in c['lints_enabled'], c
assert 'clippy::ptr_arg' in c['lints_enabled'], c
assert 'clippy::unwrap_used' in c['lints_enabled'], c
assert len(c['lints_enabled']) == 37, c
assert 'clippy' in c['toolchain'] and 'rustc' in c['toolchain'], c
assert c['head'] == subprocess.check_output(['git','rev-parse','HEAD'], text=True).strip(), c
assert guard(managed)['active_counts']['await_holding_lock'] == 0, guard(managed)
assert guard(managed)['total_active'] == 0, guard(managed)
assert len(api(managed)['additional_counts']) == 28, api(managed)
assert api(managed)['additional_counts']['clippy::ptr_arg'] == 0, api(managed)
assert api(managed)['additional_counts']['clippy::unwrap_used'] == 0, api(managed)
# Opting out of built-in style defaults leaves only 9 base lints + explicit additive hazard lints.
c_opt = clippy_cov(optout)
assert len(c_opt['lints_enabled']) == 10, c_opt
assert list(api(optout)['additional_counts'].keys()) == ['clippy::expect_used'], api(optout)
assert api(optout)['additional_counts']['clippy::expect_used'] == 0, api(optout)
c_opt_empty = clippy_cov(optout_empty)
assert len(c_opt_empty['lints_enabled']) == 9, c_opt_empty
assert api(optout_empty).get('additional_counts', {}) == {}, api(optout_empty)
c = clippy_cov(unknown)
assert c['provenance'] == 'external' and c['lints_enabled'] is None and c['toolchain'] is None, c
assert set(guard(unknown)['active_counts'].values()) == {'unverified'}, guard(unknown)
assert guard(unknown)['total_active'] == 'unverified', guard(unknown)
assert set(api(unknown)['counts'].values()) == {'unverified'}, api(unknown)
assert api(unknown)['additional_counts']['clippy::ptr_arg'] == 'unverified', api(unknown)
assert guard(partial)['active_counts']['await_holding_lock'] == 0, guard(partial)
assert guard(partial)['active_counts']['await_holding_refcell_ref'] == 'unverified', guard(partial)
assert guard(partial)['total_active'] == 'unverified', guard(partial)
assert api(partial)['additional_counts']['clippy::ptr_arg'] == 0, api(partial)
assert clippy_cov(verified)['provenance'] == 'external'
assert guard(verified)['total_active'] == 0, guard(verified)
assert set(api(verified)['counts'].values()) == {0}, api(verified)
for name in ['unknown', 'partial']:
    errors = (out/f'{name}.err').read_text()
    assert errors.count('heur: warning: Clippy counts unverified') == 1, errors
    assert 'guard-hazards' in errors and 'api-hygiene' in errors, errors
for name in ['managed', 'verified']:
    assert 'Clippy counts unverified' not in (out/f'{name}.err').read_text()
print('PASS: Clippy provenance, measured zeroes, unverified counts, partial sidecar, one warning per run')
PY
