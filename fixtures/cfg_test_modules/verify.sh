#!/usr/bin/env bash
# HE1079: declaration cfgs apply to out-of-line files and their descendants.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-$HERE/../../target/debug/heur}"
OUT="$(mktemp -d "$HERE/.verify.XXXXXX")"
trap 'rm -rf "$OUT" "$HERE/.heur/out"' EXIT
for mode in gated plain all any include; do
    CASE="$OUT/$mode"
    mkdir -p "$CASE"
    cp -R "$HERE/src" "$HERE/.heur" "$HERE/Cargo.toml" "$HERE/Cargo.lock" "$CASE/"
    python3 - "$CASE/src/lib.rs" "$mode" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
s = path.read_text()
mode = sys.argv[2]
if mode == 'plain':
    s = s.replace('#[cfg(test)]\n', '').replace('#[cfg(all(test, unix))]\n', '')
elif mode == 'all':
    s = s.replace('#[cfg(test)]', '#[cfg(all(test, unix))]')
elif mode == 'any':
    s = s.replace('#[cfg(test)]', '#[cfg(any(test, unix))]').replace('#[cfg(all(test, unix))]', '#[cfg(any(test, unix))]')
path.write_text(s)
# Apply the same variation to the declaration in an ordinary non-mod.rs file.
parent = path.parent / 'parent.rs'
if mode in ('plain', 'any'):
    parent.write_text(parent.read_text().replace('#[cfg(all(test, unix))]', '' if mode == 'plain' else '#[cfg(any(test, unix))]'))
PY
    (
        cd "$CASE"
        export CARGO_TARGET_DIR="$CASE/target"
        if [ "$mode" = include ]; then
            RUSTFLAGS="${RUSTFLAGS:-} --cfg test" "$HEUR_BIN" scan --semantic structural --semantic-include-tests --format json -- \
                cargo +nightly check --offline --locked > "$OUT/$mode.json"
        else
            "$HEUR_BIN" scan --semantic structural --format json -- \
                cargo +nightly rustc --offline --locked --lib -- --test > "$OUT/$mode.json"
        fi
    )
done
python3 - "$OUT" <<'PY'
import json
from pathlib import Path
import sys

out = Path(sys.argv[1])
for mode in ('gated', 'plain', 'all', 'any', 'include'):
    r = json.loads((out / f'{mode}.json').read_text())
    prod = mode in ('plain', 'any')
    hits = [e['finding'] for e in r['findings'] if e['finding']['lint'] in ('path_to_str_unwrap', 'unwrap_in_result_fn')]
    for path in ('src/helpers_parity.rs', 'src/helpers_dotdot.rs', 'src/descendants/deep.rs', 'src/probe/nested.rs', 'src/parent/deeper.rs'):
        found = {f['lint'] for f in hits if f['path'] == path and f['scope'] == 'prod'}
        assert found == ({'path_to_str_unwrap', 'unwrap_in_result_fn'} if prod else set()), (mode, path, found)
    semantic = r['metrics_snapshot']['semantic']
    zones = semantic.get('structural_zones', [])
    assert bool(zones) == (prod or mode == 'include'), (mode, zones)
    assert all(v['scope'] == ('prod' if prod else 'test') for v in zones), (mode, zones)
    assurance = r['metrics_snapshot'].get('assurance', {})
    for family in ('allocation_intensity', 'contract_density', 'error_swallowing', 'recursion', 'macro_opacity', 'loop_boundedness'):
        rows = assurance.get(family, {}).get('per_file', [])
        assert bool(rows) == prod, (mode, family, rows)
    assert bool(assurance.get('global_state', {}).get('findings', [])) == prod, (mode, assurance.get('global_state'))
    assert bool(semantic.get('parameter_mixups', [])) == (prod or mode == 'include'), (mode, semantic.get('parameter_mixups'))
    print(f'PASS: {mode}: HIR, semantic, structural and assurance declaration context')
PY
