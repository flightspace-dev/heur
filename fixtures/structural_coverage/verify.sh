#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
HEUR_BIN="${HEUR_BIN:-$ROOT/target/debug/heur}"
mkdir -p "$HERE/target"
OUT="$(mktemp -d "$HERE/target/coverage.XXXXXX")"
trap 'rm -rf "$OUT"' EXIT

# Use identical source trees so removing the configured rules cannot change the
# denominator. Keep all generated files inside target/, outside the corpus walk.
for mode in config defaults; do
    corpus="$OUT/$mode"
    mkdir -p "$corpus/.heur"
    cp "$HERE/Cargo.toml" "$corpus/"
    cp -R "$HERE/src" "$HERE/tests" "$HERE/examples" "$HERE/benches" "$corpus/"
    if [[ "$mode" == config ]]; then
        cp "$HERE/.heur/domain.toml" "$corpus/.heur/domain.toml"
    else
        printf 'schema_version = 2\n' > "$corpus/.heur/domain.toml"
    fi
    (
        cd "$corpus"
        CARGO_TARGET_DIR="$OUT/build-$mode" "$HEUR_BIN" scan --semantic=structural \
            --semantic-source-root "$corpus" --format json -- \
            cargo +nightly check --offline > "$OUT/$mode.json"
    )
done

python3 - "$OUT/config.json" "$OUT/defaults.json" <<'PY'
import json
import sys

def structural(path):
    with open(path) as report:
        return json.load(report)["metrics_snapshot"]["semantic"]["structural_taxonomy"]

configured, defaults = map(structural, sys.argv[1:])
expected = {
    "rule_source": "config",
    "files_scanned": 9,
    "unpoliced": ["src/blank.rs", "src/lib.rs", "src/utility.rs"],
    "per_rule": [
        {"rule": "filesystem", "files_matched": 4, "files_with_disallowed_imports": 3},
        {"rule": "unused_network", "files_matched": 2, "files_with_disallowed_imports": 0},
    ],
}
assert configured["coverage"] == expected, configured["coverage"]
assert configured["total_violations"] == 1, configured
assert configured["violations"][0]["path"] == "src/model/qualified.rs", configured

expected["rule_source"] = "defaults"
expected["unpoliced"] = [
    "src/blank.rs", "src/lib.rs", "src/plain/mod.rs", "src/plain/value.rs", "src/utility.rs"
]
expected["per_rule"] = [
    {"rule": "model_authority_isolation", "files_matched": 4, "files_with_disallowed_imports": 3},
    {"rule": "ui_presentation_isolation", "files_matched": 0, "files_with_disallowed_imports": 0},
    {"rule": "cli_isolation", "files_matched": 0, "files_with_disallowed_imports": 0},
    {"rule": "contracts_isolation", "files_matched": 0, "files_with_disallowed_imports": 0},
]
assert defaults["coverage"] == expected, defaults["coverage"]
assert defaults["files_with_violations"] == 3, defaults
print("PASS: structural coverage uses configured/default rules and the production corpus")
PY
