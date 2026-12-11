#!/usr/bin/env bash
# Prove that an existing finding which becomes heavier fails the gate.
#
# The fixture starts with fn_loc_warn already present and file_loc_warn already
# at its excess cap. Growing the function therefore creates no new finding; it
# only increases the existing fn_loc_warn weight. A passing gate is a
# regression. All fixture and Cargo output is isolated in a temporary directory.
#
# Usage: scripts/assert_gate_detects_worsened_finding.sh [path/to/heur]
set -euo pipefail

HEUR_BIN="${1:-$(cd "$(dirname "$0")/.." && pwd)/target/release/heur}"
if [[ ! -x "$HEUR_BIN" ]]; then
  echo "not executable: $HEUR_BIN (build with cargo +nightly build --release --bin heur)" >&2
  exit 2
fi
HEUR_BIN="$(cd "$(dirname "$HEUR_BIN")" && pwd)/$(basename "$HEUR_BIN")"

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$REPO_ROOT/target/gate-probes"
PROBE_ROOT="$(mktemp -d "$REPO_ROOT/target/gate-probes/worsening.XXXXXX")"
trap 'rm -rf "$PROBE_ROOT"' EXIT
mkdir -p "$PROBE_ROOT/src"
cd "$PROBE_ROOT"

cat > Cargo.toml <<'EOF'
[package]
name = "worsenprobe"
version = "0.1.0"
edition = "2021"
[workspace]
EOF

python3 - <<'PY'
from pathlib import Path

pad = ''.join(f'pub fn pad{i}() -> i64 {{ {i} }}\n' for i in range(5200))
def big(lines):
    body = ''.join(f'  let v{i} = {i}i64; let _ = v{i};\n' for i in range(lines))
    return 'pub fn big() -> i64 {\n' + body + '  0\n}\n'

Path('src/lib.rs').write_text(big(85) + pad)
Path('after.rs').write_text(big(700) + pad)
PY

echo "capture: fn_loc_warn at its initial weight"
"$HEUR_BIN" baseline capture -- cargo +nightly check --offline >/dev/null 2>&1
cp after.rs src/lib.rs
rm -rf target/heur

set +e
GATE_OUTPUT="$("$HEUR_BIN" gate -- cargo +nightly check --offline 2>&1)"
GATE_STATUS=$?
set -e
printf '%s\n' "$GATE_OUTPUT" | grep -E 'worsened:|net weighted|^gate:|^  - ' || true

if [[ $GATE_STATUS -eq 0 ]]; then
  echo "FAIL: gate passed after an existing finding became heavier" >&2
  exit 1
fi
if ! grep -Eq 'worsened: [1-9]|worsened existing findings|net weighted delta: \+[1-9]' <<<"$GATE_OUTPUT"; then
  echo "FAIL: gate failed, but output did not report the weighted worsening" >&2
  exit 1
fi
echo "PASS: weighted worsening was reported and the gate failed"
