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
# Synthetic fixture: there is no application source site for Cargo assigning
# two compilation modes to one logical target. These are ordinary Cargo
# lib/bin/example/bench targets; `check --all-targets` validates their syntax
# while producing the six compiler invocations this identity check needs.
"${HEUR_BIN}" scan --allow-uninitialized --format json -- cargo +nightly check --all-targets >"${OUT}"

finding_count="$(jq -r '[.findings[].finding | select(.lint == "unwrap_in_result_fn" and .enclosing_owner.path == "same_owner")] | length' "${OUT}")"
ids="$(jq -r '[.findings[].finding | select(.lint == "unwrap_in_result_fn" and .enclosing_owner.path == "same_owner") | .id] | sort | join("\n")' "${OUT}")"
expected_ids=$'F-unwrap_in_result_fn-identity_same_name_targets-bin-same_owner-ctx0\nF-unwrap_in_result_fn-identity_same_name_targets-lib-same_owner-ctx0\nF-unwrap_in_result_fn-ordinary-bench-same_owner-ctx0\nF-unwrap_in_result_fn-ordinary-example-same_owner-ctx0'

if [[ "${finding_count}" != "4" ]]; then
    echo "FAIL: expected one finding for each of four logical targets, got ${finding_count}" >&2
    exit 1
fi
if [[ "${ids}" != "${expected_ids}" ]]; then
    echo "FAIL: unexpected logical-target ids:" >&2
    printf '%s\n' "${ids}" >&2
    exit 1
fi

# Non-production target kinds (bench, example) must stamp scope="test" so they
# never inflate prod_findings_count or prod_weighted_per_ksloc.
scopes="$(jq -r '[.findings[].finding | select(.lint == "unwrap_in_result_fn" and .enclosing_owner.path == "same_owner") | "\(.target_kind)=\(.scope)"] | sort | join("\n")' "${OUT}")"
expected_scopes=$'bench=test\nbin=prod\nexample=test\nlib=prod'
if [[ "${scopes}" != "${expected_scopes}" ]]; then
    echo "FAIL: unexpected target-kind scopes:" >&2
    printf '%s\n' "${scopes}" >&2
    exit 1
fi
prod_count="$(jq -r '[.findings[].finding | select(.scope == "prod")] | length' "${OUT}")"
if [[ "${prod_count}" != "2" ]]; then
    echo "FAIL: expected prod_findings_count=2 (lib + bin only), got ${prod_count}" >&2
    exit 1
fi

echo "PASS: four source targets retained four logical identities and production/test scopes across six Cargo invocations"
