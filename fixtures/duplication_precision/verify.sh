#!/usr/bin/env bash
# HE1078: enum dispatch vocabulary, consumer scaffolding, and peer boundaries.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-$HERE/../../target/debug/heur}"
OUT="$(mktemp -d "$HERE/.verify.XXXXXX")"
trap 'rm -rf "$OUT" "$HERE/.heur/out"' EXIT
cd "$HERE"
CARGO_TARGET_DIR="$OUT/target-configured" "$HEUR_BIN" scan --semantic --format json -- \
    cargo +nightly check --offline --locked > "$OUT/configured.json" 2> "$OUT/configured.log" || {
    cat "$OUT/configured.log" >&2; exit 1;
}
# Copy into an isolated source root to remove only the vocabulary filter, while
# leaving thresholds, source, peer classes, and the original config untouched.
mkdir -p "$OUT/plain/.heur"
cp Cargo.toml Cargo.lock "$OUT/plain/"
cp -R src "$OUT/plain/"
python3 - "$HERE/.heur/domain.toml" "$OUT/plain/.heur/domain.toml" <<'PY'
from pathlib import Path
import sys
Path(sys.argv[2]).write_text(Path(sys.argv[1]).read_text().split('[[duplication_filters]]')[0])
PY
(cd "$OUT/plain" && CARGO_TARGET_DIR="$OUT/target-plain" "$HEUR_BIN" scan --semantic --format json -- \
    cargo +nightly check --offline --locked > "$OUT/plain.json" 2> "$OUT/plain.log") || {
    cat "$OUT/plain.log" >&2; exit 1;
}
python3 - "$OUT" <<'PY'
import json
from pathlib import Path
import sys
out = Path(sys.argv[1])
reports = {mode: json.loads((out / f'{mode}.json').read_text()) for mode in ('configured', 'plain')}
def names(cluster):
    return {p['function_name'] for p in cluster['participants']}
for mode, report in reports.items():
    sem = report['metrics_snapshot']['semantic']
    main = sem.get('duplication_clusters', [])
    cross = sem.get('cross_peer_class_clusters', [])
    assert any(names(c) == {'repair_primary', 'repair_secondary'} for c in main), (mode, main)
    assert all(not names(c) & {'count_routes', 'rotate_buffer'} for c in main + cross), (mode, main, cross)
    assert len(cross) == 1 and names(cross[0]) == {'translate_boundary'}, (mode, cross)
    assert {p['peer_class'] for p in cross[0]['participants']} == {'authority', 'adapter'}, cross
    assert len(cross[0]['participants']) == 2
    assert all('translate_boundary' not in names(c) for c in main), (mode, main)
    assert all(len({p['peer_class'] for p in c['participants']}) == 1 for c in main)
    render_pair = {'invoice_footer', 'inventory_dialog'}
    assert any(render_pair <= names(c) for c in main) == (mode == 'plain'), (mode, main)
    print(f'PASS: {mode}: enum dispatchers separate, real clones stay, scaffolding filter and peer partition verified')
# Filters affect duplication only; corpus counts and file-level scoring stay equal.
for key in ('unit_counts', 'concept_sprawl', 'taxonomy', 'structural_taxonomy'):
    assert reports['configured']['metrics_snapshot']['semantic'].get(key) == reports['plain']['metrics_snapshot']['semantic'].get(key), key
PY
