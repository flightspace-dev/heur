#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-${SCRIPT_DIR}/../../target/debug/heur}"

if ! command -v jq >/dev/null 2>&1; then
    echo "verify.sh requires jq" >&2
    exit 2
fi
if [[ ! -x "${HEUR_BIN}" ]]; then
    echo "heur binary not found at ${HEUR_BIN}" >&2
    exit 2
fi

cd "${SCRIPT_DIR}"
MACRO_OUT="${SCRIPT_DIR}/.verify-out-macro.json"
GUARD_OUT="${SCRIPT_DIR}/.verify-out-guard.json"
TOKIO_OUT="${SCRIPT_DIR}/.verify-out-tokio.json"
NESTED_OUT="${SCRIPT_DIR}/.verify-out-nested.json"
TOKIO_RUN_DIR=""
cleanup() {
    rm -f "${MACRO_OUT}" "${GUARD_OUT}" "${TOKIO_OUT}" "${NESTED_OUT}" "${SCRIPT_DIR}/.heur/domain.toml"
    if [[ -n "${TOKIO_RUN_DIR}" && -d "${TOKIO_RUN_DIR}" ]]; then
        rm -rf "${TOKIO_RUN_DIR}"
    fi
}
trap cleanup EXIT

fail=0
assert_eq() {
    local label="$1" expected="$2" actual="$3"
    if [[ "${expected}" == "${actual}" ]]; then
        echo "  ok   ${label}: ${actual}"
    else
        echo "  FAIL ${label}: expected ${expected}, got ${actual}"
        fail=1
    fi
}

run_scan() {
    local feature="$1" output="$2" keep_artifacts="${3:-0}"
    cargo clean >/dev/null
    if [[ "${keep_artifacts}" == "1" ]]; then
        CARGO_NET_OFFLINE=true "${HEUR_BIN}" scan --allow-uninitialized --keep-artifacts --format json -- \
            cargo +nightly check --offline --features "${feature}" >"${output}"
    else
        CARGO_NET_OFFLINE=true "${HEUR_BIN}" scan --allow-uninitialized --format json -- \
            cargo +nightly check --offline --features "${feature}" >"${output}"
    fi
    if ! jq -e '(.diagnostic_shape.fn_shapes // []) | length > 0' "${output}" >/dev/null; then
        echo "FAIL ${feature}: scan did not collect function shapes" >&2
        exit 2
    fi
}

echo "==> Four source-visible ifs ending in tracing::warn!"
mkdir -p "${SCRIPT_DIR}/.heur"
printf 'schema_version = 2\n[diagnostic_shape]\nnesting = 3\n' > "${SCRIPT_DIR}/.heur/domain.toml"
run_scan macro-shape "${MACRO_OUT}"
rm -f "${SCRIPT_DIR}/.heur/domain.toml"
MACRO_FILTER='.lint == "deep_nesting" and .owner == "four_visible_ifs_end_in_tracing"'
assert_eq "macro-shape not in invariant findings" "0" "$(jq -r '[.findings[].finding | select(.lint == "deep_nesting")] | length' "${MACRO_OUT}")"
assert_eq "macro-shape diagnostic item count" "1" "$(jq -r "[(.diagnostic_shape.nesting_items // [])[] | select(${MACRO_FILTER})] | length" "${MACRO_OUT}")"
assert_eq "source-visible nesting depth" "4" "$(jq -r "[(.diagnostic_shape.nesting_items // [])[] | select(${MACRO_FILTER})][0].excess.depth" "${MACRO_OUT}")"
assert_eq "source-visible cyclomatic max" "5" "$(jq -r '[(.diagnostic_shape.fn_shapes // [])[].cyclomatic] | max' "${MACRO_OUT}")"

echo "==> Genuine six-level source nesting remains visible"
run_scan source-depth-guard "${GUARD_OUT}"
GUARD_FILTER='.lint == "deep_nesting" and .owner == "six_visible_ifs_still_report"'
assert_eq "source-depth guard diagnostic item count" "1" "$(jq -r "[(.diagnostic_shape.nesting_items // [])[] | select(${GUARD_FILTER})] | length" "${GUARD_OUT}")"
assert_eq "source-depth guard depth" "6" "$(jq -r "[(.diagnostic_shape.nesting_items // [])[] | select(${GUARD_FILTER})][0].excess.depth" "${GUARD_OUT}")"

echo "==> tokio::main generated unwraps are not findings"
run_scan tokio-regression "${TOKIO_OUT}" 1
TOKIO_RUN_DIR="${SCRIPT_DIR}/.heur/out/runs/$(jq -r '.run_id' "${TOKIO_OUT}")"
if ! compgen -G "${TOKIO_RUN_DIR}/invocations/*.json" >/dev/null; then
    echo "FAIL tokio-regression: scan kept no invocation reports" >&2
    exit 2
fi
TOKIO_FILTER='.lint == "unwrap_in_result_fn" and (.enclosing_owner.path == "service_rpc_main_regression" or .enclosing_owner.path == "service_api_main_regression")'
CONTROL_FILTER='.lint == "unwrap_in_result_fn" and (.enclosing_owner.path as $owner | ["source_unwrap_control", "unwrap_after_block_comment", "unwrap_after_line_comment", "unwrap_before_commented_parens", "raw_expect_control"] | index($owner))'
assert_eq "generated unwrap findings at named sites" "0" "$(jq -r "[.findings[].finding | select(${TOKIO_FILTER})] | length" "${TOKIO_OUT}")"
assert_eq "comment/raw-ident source unwrap controls" "5" "$(jq -r "[.findings[].finding | select(${CONTROL_FILTER})] | length" "${TOKIO_OUT}")"
RPC_LINE="$(rg -n '^async fn service_rpc_main_regression' src/lib.rs | cut -d: -f1)"
API_LINE="$(rg -n '^async fn service_api_main_regression' src/lib.rs | cut -d: -f1)"
assert_eq "service_rpc_main_regression compiled" "1" "$(jq -r --argjson line "${RPC_LINE}" '[(.diagnostic_shape.fn_shapes // [])[] | select(.path | test("src/lib.rs$")) | select(.line == $line)] | length' "${TOKIO_OUT}")"
assert_eq "service_api_main_regression compiled" "1" "$(jq -r --argjson line "${API_LINE}" '[(.diagnostic_shape.fn_shapes // [])[] | select(.path | test("src/lib.rs$")) | select(.line == $line)] | length' "${TOKIO_OUT}")"

echo "==> Source expect beneath two proc-macro closure bodies remains visible"
run_scan nested-proc-macro "${NESTED_OUT}"
NESTED_FILTER='.lint == "unwrap_in_result_fn" and .enclosing_owner.path == "expect_two_closure_layers_down" and .snippet == "result.expect(\"source expect two closure layers down\")"'
assert_eq "two-layer nested source expect" "1" "$(jq -r "[.findings[].finding | select(${NESTED_FILTER})] | length" "${NESTED_OUT}")"

if (( fail )); then
    echo "==> FAIL — expanded-HIR regression"
    exit 1
fi
echo "==> PASS — expanded HIR excluded; source structure retained"
