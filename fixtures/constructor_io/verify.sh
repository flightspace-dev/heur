#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
HEUR_BIN="${HEUR_BIN:-../../target/debug/heur}"
report=.verify-out.json
trap 'rm -f "$report"' EXIT
cargo clean >/dev/null
"$HEUR_BIN" scan --allow-uninitialized --format json -- cargo +nightly check > "$report"
python3 - "$report" <<'PY'
import json
import sys
from collections import Counter

report = json.load(open(sys.argv[1]))
hits = [e['finding'] for e in report['findings'] if e['finding']['lint'] == 'io_in_constructor']
expected = {
    'Blob::new', 'Blob::with_path',
    '<Blob as std::default::Default>::default',
    'Listener::with_listener', 'Alias::new',
}
counts = Counter(f['enclosing_owner']['path'] for f in hits)
checks = {
    'original findings': all(counts[x] == 1 for x in expected),
    'option setters silent, terminal open fires': (
        counts['BuilderOnly::new'] == 0
        and counts['BuilderTerminal::new'] == 1
        and counts['DirTerminal::new'] == 1
        and counts['TokioBuilderOnly::new'] == 0
    ),
    'named and wrapped return types': all(
        counts[f'Named::{name}'] == 1
        for name in (
            'new', 'with_box', 'with_result', 'with_option',
            'with_std_result', 'with_named_result',
        )
    ),
    'generic impl return identity': (
        counts['Generic::<T>::new'] == 0
        and counts['Generic::<T>::with_same'] == 1
    ),
    'inline closure': (
        counts['InlineClosure::new'] == 1
        and counts['InlineMethodClosure::new'] == 1
    ),
    'tokio fs and net': counts['TokioIo::new'] == 2,
    'Arc and Rc constructors': counts['Shared::with_arc'] == 1 and counts['Shared::with_rc'] == 1,
    'Tokio DirBuilder setters and create': counts['TokioDirOnly::new'] == 0 and counts['TokioDirCreate::new'] == 1,
}
for name, passed in checks.items():
    print(('PASS' if passed else 'FAIL') + ': ' + name)
assert all(checks.values()), counts
