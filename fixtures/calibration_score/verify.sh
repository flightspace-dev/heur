#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT=$(mktemp -d "${TMPDIR:-/tmp}/heur-calibration-score.XXXXXX")
trap 'rm -rf -- "$OUT"' EXIT
cd "$ROOT"
cargo +stable run --locked --quiet -p heur --example calibration_report > "$OUT/report.json"
python3 fixtures/calibration_score/verify.py "$OUT"
