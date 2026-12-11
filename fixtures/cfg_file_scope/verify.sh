#!/usr/bin/env bash
# HE1076: a file anchor must not inherit a test item at line 1.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-$HERE/../../target/debug/heur}"
OUT="$(mktemp -d "$HERE/.verify.XXXXXX")"
trap 'rm -rf "$OUT" "$HERE/.heur/out" "$HERE/.heur/domain.toml"' EXIT
cd "$HERE"
# Keep source files small while exercising real threshold-based emission via v2 domain.toml.
mkdir -p "$HERE/.heur"
printf 'schema_version = 2\n[diagnostic_shape]\nfile_loc = 8\n' > "$HERE/.heur/domain.toml"
for mode in prod harness include targets; do
    export CARGO_TARGET_DIR="$OUT/target-$mode"
    case "$mode" in
        prod) "$HEUR_BIN" scan --format json -- cargo +nightly check --offline --locked > "$OUT/$mode.json" ;;
        harness) "$HEUR_BIN" scan --format json -- cargo +nightly rustc --offline --locked --lib -- --test > "$OUT/$mode.json" ;;
        include) RUSTFLAGS="${RUSTFLAGS:-} --cfg test" "$HEUR_BIN" scan --format json -- cargo +nightly check --offline --locked --lib > "$OUT/$mode.json" ;;
        targets) "$HEUR_BIN" scan --format json -- cargo +nightly check --offline --locked --all-targets > "$OUT/$mode.json" ;;
    esac
done
python3 - "$OUT" <<'PY'
import json
from pathlib import Path
import sys

out = Path(sys.argv[1])
production = {'src/lib.rs', 'src/macro_first.rs', 'src/mod_first.rs'}
gated = {'src/x.rs', 'src/custom/helper.rs', 'src/inline/child.rs'}
for mode in ('prod', 'harness', 'include', 'targets'):
    report = json.loads((out / f'{mode}.json').read_text())
    findings = [e['finding'] for e in report['findings']]
    assert not any(f['lint'] == 'file_loc_warn' for f in findings), (mode, findings)
    files = report.get('diagnostic_shape', {}).get('file_loc_items', [])
    expected = {p: 'prod' for p in production}
    if mode != 'prod':
        expected.update({p: 'test' for p in gated})
    if mode == 'targets':
        expected.update({f'targets/{t}.rs': 'test' for t in ('test', 'bench', 'example')})
    actual = {item['path']: item.get('scope') for item in files}
    assert actual == expected, (mode, actual, expected)
    assert len(files) == len(expected), (mode, files)
    assert all(item['line'] == 1 for item in files), (mode, files)
    if mode == 'targets':
        assert {item.get('target_kind') for item in files if item['path'].startswith('targets/')} == {'test', 'bench', 'example'}, (mode, files)
    # Per-file assurance rows already use the same declaration index: a
    # leading test item must not hide the production functions that follow.
    assurance = report['metrics_snapshot']['assurance']
    for family in ('allocation_intensity', 'contract_density', 'error_swallowing', 'recursion', 'macro_opacity', 'loop_boundedness'):
        paths = {r['path'] for r in assurance[family]['per_file']}
        assert production <= paths, (mode, family, paths)
        assert not gated & paths, (mode, family, paths)
    if mode == 'include':
        items = [f for f in findings if f['lint'] == 'public_error_api']
        for path in production:
            assert any(f['path'] == path and f['enclosing_owner']['path'].endswith('test_api') and f['scope'] == 'test' for f in items), (path, items)
            assert any(f['path'] == path and f['enclosing_owner']['path'].endswith('production_api') and f['scope'] == 'prod' for f in items), (path, items)
    print(f'PASS: {mode}: whole-file scope, per-file metrics and item scope')
PY
