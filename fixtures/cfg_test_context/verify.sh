#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
HEUR_BIN="${HEUR_BIN:-../../target/debug/heur}"
export CARGO_TARGET_DIR="$PWD/target/verify"
trap 'rm -f .verify-*.json; rm -rf "$CARGO_TARGET_DIR"' EXIT
rm -rf "$CARGO_TARGET_DIR"
"$HEUR_BIN" scan --semantic structural --format json -- cargo +nightly check --offline > .verify-prod.json
# One harness invocation ensures the test statements are actually compiled and
# cannot be hidden by deduplication against an ordinary library compilation.
"$HEUR_BIN" scan --semantic structural --format json -- cargo +nightly rustc --offline --lib -- --test > .verify-test.json
# Keep rlib visibility for the API lint while compiling cfg(test) source.
RUSTFLAGS="${RUSTFLAGS:-} --cfg test" "$HEUR_BIN" scan --semantic structural --semantic-include-tests --format json -- cargo +nightly check --offline > .verify-include.json
python3 - <<'PY'
import json
from collections import Counter
from pathlib import Path

for mode in ('prod', 'test', 'include'):
    report = json.loads(Path(f'.verify-{mode}.json').read_text())
    findings = [e['finding'] for e in report['findings']]
    assert all(f['scope'] in ('prod', 'test') for f in findings)
    hits = [f for f in findings if f['lint'] == 'unwrap_in_result_fn']
    owners = Counter(f['enclosing_owner']['path'] for f in hits)
    expected = {
        'production_statement': 1,
        'conditional_cfg_item': 1,
        'conditional_test_marker': 1,
        'mixed_same_line': 1,
        'nested_closure': 1,
        'any_and_cfg_attr_stay_production': 3,
    }
    # --cfg test enables cfg source, but #[test] functions still require a
    # harness build; rustc strips this conditional marker in the rlib scan.
    if mode == 'include':
        del expected['conditional_test_marker']
    assert owners == expected, (mode, owners)
    assert all(f['scope'] == 'prod' for f in hits), hits
    retained = [f for f in findings if f['lint'] == 'public_error_api']
    if mode != 'test':
        assert any(f['enclosing_owner']['path'] == 'retained_production_api' and f['scope'] == 'prod' for f in retained)
    if mode == 'include':
        assert any(f['enclosing_owner']['path'] == 'retained_test_api' and f['scope'] == 'test' for f in retained), retained
    violations = report['metrics_snapshot']['semantic']['structural_zones']
    assert Counter(v['scope'] for v in violations) == ({'prod': 1, 'test': 1} if mode == 'include' else {'prod': 1}), (mode, violations)
    source = Path('src/lib.rs').read_text().splitlines()
    for violation in violations:
        assert source[violation['line'] - 1].strip() == 'use std::os::unix::net::UnixListener;', violation
    print(f'PASS: {mode}: gated sites exempt, production controls present, finding scopes explicit')
PY
