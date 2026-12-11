#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
fixture="$root/fixtures/abstraction_without_generality"
default_report="$root/.scratch-lane/abstraction-default.json"
report="$root/.scratch-lane/abstraction-enabled.json"
mkdir -p "$root/.scratch-lane"
touch "$fixture/src/lib.rs"
RUSTFLAGS='' "$root/target/debug/heur" scan --allow-uninitialized --format json -- cargo +nightly test --no-run --manifest-path "$fixture/Cargo.toml" > "$default_report"
RUSTFLAGS='-Wsingle_impl_trait -Wpass_through_function' \
    "$root/target/debug/heur" scan --allow-uninitialized --format json -- cargo +nightly test --no-run --manifest-path "$fixture/Cargo.toml" > "$report"
python3 - "$default_report" "$report" <<'PY'
import json, re, sys

def parse_proxy_hits(ledger):
    # Under schema v2, single_impl_trait and pass_through_function are ungated
    # Diagnostic Shape lints and must NEVER appear in ledger["findings"].
    invariant_hits = [
        e['finding'] for e in ledger['findings']
        if e['finding']['lint'] in {'single_impl_trait', 'pass_through_function'}
    ]
    assert not invariant_hits, f'diagnostic shape lints leaked into findings: {invariant_hits}'
    notes = ledger.get('diagnostic_shape', {}).get('proxy_shape_notes', [])
    hits = set()
    for note in notes:
        m = re.match(r'^(single_impl_trait|pass_through_function) @ [^ ]+ \[([^\]]+)\]:', note)
        if m:
            hits.add((m.group(1), m.group(2)))
    return hits

default_report = json.load(open(sys.argv[1]))
default_hits = parse_proxy_hits(default_report)
assert not default_hits, f'opt-in lints emitted by default: {default_hits}'
report = json.load(open(sys.argv[2]))
actual = parse_proxy_hits(report)
for owner in ('BoxLocal', 'ArcLocal', 'RcLocal', 'PinBoxLocal', 'CrateVisibleTrait', 'private_mod::UnexportedTrait'):
    assert ('single_impl_trait', owner) in actual, f'{owner} must still fire'
assert ('single_impl_trait', 'ResultLocal') not in actual, 'ResultLocal must stay exempt'
assert ('single_impl_trait', 'OptionLocal') not in actual, 'OptionLocal must stay exempt'
assert ('single_impl_trait', 'ExportedRootTrait') not in actual, 'ExportedRootTrait must stay exempt'
expected = {('single_impl_trait', 'One'), ('single_impl_trait', 'LocalControl'),
            ('single_impl_trait', 'BoxLocal'), ('single_impl_trait', 'ArcLocal'),
            ('single_impl_trait', 'RcLocal'), ('single_impl_trait', 'PinBoxLocal'),
            ('single_impl_trait', 'CrateVisibleTrait'),
            ('single_impl_trait', 'private_mod::UnexportedTrait'),
            ('pass_through_function', 'wrapper'), ('pass_through_function', 'public_wrapper'),
            ('pass_through_function', 'narrow_wrapper'), ('pass_through_function', 'crate_over_public'),
            ('pass_through_function', 'private_over_crate'), ('pass_through_function', 'crate_over_private'),
            ('pass_through_function', 'Method::wrapper')}
assert actual == expected, f'expected {sorted(expected)}, got {sorted(actual)}'
for owner in ('NestedDynamic', 'ImplMethodDynamic', 'TestImported', 'TestBare', 'TestGlob', 'TestAlias', 'ForeignExtension', 'ResultLocal', 'OptionLocal', 'ExportedRootTrait'):
    assert ('single_impl_trait', owner) not in actual, f'{owner} must be exempt'
assert ('pass_through_function', 'deprecated_wrapper') not in actual, 'deprecated shim must be exempt'
assert ('single_impl_trait', 'LocalControl') in actual, 'local-type control must still fire'
print(f'abstraction fixture: ok; default 0, enabled {len(actual)} diagnostic-shape notes (0 in findings), all exemptions clear')
PY
