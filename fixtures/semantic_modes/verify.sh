#!/usr/bin/env bash
# HE1085: each semantic mode actually selects its boundary/taxonomy engines.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-$HERE/../../target/debug/heur}"
OUT="$(mktemp -d "$HERE/.verify.XXXXXX")"
trap 'rm -rf "$OUT" "$HERE/.heur/out"' EXIT
cd "$HERE"
for mode in structural lexical dual; do
    # A separate target ensures each scan invokes the wrapper.
    CARGO_TARGET_DIR="$OUT/target-$mode" "$HEUR_BIN" scan \
        --semantic="$mode" --format json -- \
        cargo +nightly check --offline --locked > "$OUT/$mode.json"
done
python3 - "$OUT" <<'PY'
import json
from pathlib import Path
import sys

out = Path(sys.argv[1])
reports = {mode: json.loads((out / f'{mode}.json').read_text())
           for mode in ('structural', 'lexical', 'dual')}
for mode, report in reports.items():
    sem = report['metrics_snapshot']['semantic']
    lexical = mode != 'structural'
    structural = mode != 'lexical'
    assert sem['mode'] == mode
    assert sem['engines'] == [e for e, ran in (('lexical', lexical), ('structural', structural)) if ran]
    assert bool(sem.get('structural_zones')) == structural, (mode, sem)
    assert bool(sem.get('structural_taxonomy', {}).get('per_file')) == structural, (mode, sem)
    assert sem['unit_counts']['files'] == 1
    assert sem['unit_counts']['functions'] == 1
    print(f'PASS: {mode}: selected engines and report fields')

lexical = reports['lexical']['metrics_snapshot']['semantic']
dual = reports['dual']['metrics_snapshot']['semantic']
structural = reports['structural']['metrics_snapshot']['semantic']
assert structural['structural_taxonomy'] == dual['structural_taxonomy']
for key in ('unit_counts', 'duplication_clusters', 'concept_sprawl'):
    assert lexical.get(key) == dual.get(key) == structural.get(key), key
PY
