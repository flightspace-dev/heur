#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-${SCRIPT_DIR}/../../target/debug/heur}"
OUT="${SCRIPT_DIR}/.verify-out.json"
trap 'rm -f "${OUT}"' EXIT

if [[ ! -x "${HEUR_BIN}" ]]; then
    echo "missing heur binary: ${HEUR_BIN}" >&2
    exit 2
fi
if ! command -v jq >/dev/null 2>&1; then
    echo "verify.sh requires jq" >&2
    exit 2
fi

cd "${SCRIPT_DIR}"
cargo clean >/dev/null
# The expression-bodied closure form occurs in production at src/sloc.rs:165.
# Two closures share one line here so the fixture also distinguishes line-only
# deduplication from source-position identity; that arrangement is synthetic.
"${HEUR_BIN}" scan --allow-uninitialized --format json -- cargo +nightly check --all-targets >"${OUT}"

invocations="$(jq -r '.tier_receipts[] | select(.tier == "t2") | .invocation_count' "${OUT}")"
shapes="$(jq -r '(.diagnostic_shape.fn_shapes // []) | length' "${OUT}")"
if [[ "${invocations}" -lt 2 ]]; then
    echo "FAIL: fixture did not execute multiple targets (${invocations} invocations)" >&2
    exit 1
fi
if [[ "${shapes}" != 5 ]]; then
    echo "FAIL: expected 5 unique source-position shapes, got ${shapes}" >&2
    exit 1
fi
echo "PASS: ${invocations} target invocations collapsed to ${shapes} unique shapes"
