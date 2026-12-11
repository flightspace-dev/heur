#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-${SCRIPT_DIR}/../../target/debug/heur}"
OUT="${SCRIPT_DIR}/.verify-out.json"
WARM_OUT="${SCRIPT_DIR}/.verify-warm-out.json"
IDENTITY_CARGO_TARGET_DIR="$(mktemp -d "${TMPDIR:-/tmp}/heur-identity-target.XXXXXX")"
export CARGO_TARGET_DIR="${IDENTITY_CARGO_TARGET_DIR}"
trap 'rm -rf "${IDENTITY_CARGO_TARGET_DIR}" "${OUT}" "${WARM_OUT}"' EXIT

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
"${HEUR_BIN}" scan --allow-uninitialized --format json -- cargo +nightly check >"${OUT}"
"${HEUR_BIN}" scan --allow-uninitialized --format json -- cargo +nightly check >"${WARM_OUT}"

warm_ids="$(jq -r '[.findings[].finding | select(.lint == "unwrap_in_result_fn" and .enclosing_owner.path == "same_owner") | .id] | sort | join("\n")' "${WARM_OUT}")"
if [[ "${warm_ids}" != $'F-unwrap_in_result_fn-identity_crate_a-lib-same_owner-ctx0\nF-unwrap_in_result_fn-identity_crate_b-lib-same_owner-ctx0' ]]; then
    echo "FAIL: warm re-scan lost findings:" >&2
    printf '%s\n' "${warm_ids}" >&2
    exit 1
fi

finding_count="$(jq -r '[.findings[].finding | select(.lint == "unwrap_in_result_fn" and .enclosing_owner.path == "same_owner")] | length' "${OUT}")"
unique_id_count="$(jq -r '[.findings[].finding | select(.lint == "unwrap_in_result_fn" and .enclosing_owner.path == "same_owner") | .id] | unique | length' "${OUT}")"
unique_owner_key_count="$(jq -r '[.findings[].finding | select(.lint == "unwrap_in_result_fn" and .enclosing_owner.path == "same_owner") | .reconciliation_keys[] | select(endswith(":owner"))] | unique | length' "${OUT}")"
ids="$(jq -r '[.findings[].finding | select(.lint == "unwrap_in_result_fn" and .enclosing_owner.path == "same_owner") | .id] | sort | join("\n")' "${OUT}")"
owner_keys="$(jq -r '[.findings[].finding | select(.lint == "unwrap_in_result_fn" and .enclosing_owner.path == "same_owner") | .reconciliation_keys[] | select(endswith(":owner"))] | sort | join("\n")' "${OUT}")"
expected_ids=$'F-unwrap_in_result_fn-identity_crate_a-lib-same_owner-ctx0\nF-unwrap_in_result_fn-identity_crate_b-lib-same_owner-ctx0'
expected_owner_keys=$'rk:v3:unwrap_in_result_fn:identity_crate_a:lib:same_owner:owner\nrk:v3:unwrap_in_result_fn:identity_crate_b:lib:same_owner:owner'

if [[ "${finding_count}" != "2" ]]; then
    echo "FAIL: expected two same-owner findings, got ${finding_count}" >&2
    exit 1
fi
if [[ "${unique_id_count}" != "2" || "${unique_owner_key_count}" != "2" ]]; then
    echo "FAIL: finding identities collided (ids=${unique_id_count}, owner_keys=${unique_owner_key_count})" >&2
    exit 1
fi
if [[ "${ids}" != "${expected_ids}" ]]; then
    echo "FAIL: unexpected ids:" >&2
    printf '%s\n' "${ids}" >&2
    exit 1
fi
if [[ "${owner_keys}" != "${expected_owner_keys}" ]]; then
    echo "FAIL: unexpected owner keys:" >&2
    printf '%s\n' "${owner_keys}" >&2
    exit 1
fi

echo "PASS: 2 findings retained ${unique_id_count} ids and ${unique_owner_key_count} owner keys"
