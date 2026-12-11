#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-${SCRIPT_DIR}/../../target/debug/heur}"
OUTPUT="${SCRIPT_DIR}/.verify-out.json"
RUN_DIR=""

cleanup() {
    rm -f "${OUTPUT}"
    if [[ -n "${RUN_DIR}" && -d "${RUN_DIR}" ]]; then
        rm -rf "${RUN_DIR}"
    fi
}
trap cleanup EXIT

if ! command -v jq >/dev/null 2>&1; then
    echo "verify.sh requires jq" >&2
    exit 2
fi
if [[ ! -x "${HEUR_BIN}" ]]; then
    echo "heur binary not found at ${HEUR_BIN}" >&2
    exit 2
fi

cd "${SCRIPT_DIR}"
CARGO_NET_OFFLINE=true cargo clean >/dev/null
CARGO_NET_OFFLINE=true \
    "${HEUR_BIN}" scan --format json -- \
    cargo +nightly check --offline >"${OUTPUT}"

# Fail closed before checking any expected depth: an empty observation set is
# a broken measurement, not passing zero-finding assertions.
if ! jq -e '[(.diagnostic_shape.fn_shapes // [])[] | select(.path | test("src/lib.rs$"))] | length > 0' \
    "${OUTPUT}" >/dev/null; then
    echo "FAIL loop-depth: scan collected no function shapes" >&2
    exit 2
fi

fail=0
assert_shape() {
    local name="$1" expected="$2" line next_line end_line count actual expected_count
    line="$(rg -n "^pub (async )?fn ${name}\\b" src/lib.rs | cut -d: -f1)"
    next_line="$(rg -n '^(pub )?(async )?fn ' src/lib.rs | awk -F: -v start="${line}" '$1 > start { print $1; exit }')"
    end_line="${next_line:+$((next_line - 1))}"
    end_line="${end_line:-$(wc -l < src/lib.rs)}"
    # T1 syn telemetry records 1 shape per function body plus 1 per closure
    # (no synthetic HIR async-coroutine bodies). A third argument specifies
    # functions containing an explicit closure body.
    expected_count="${3:-1}"
    count="$(jq -r --argjson start "${line}" --argjson end "${end_line}" '[(.diagnostic_shape.fn_shapes // [])[] | select(.path | test("src/lib.rs$")) | select(.line >= $start and .line <= $end)] | length' "${OUTPUT}")"
    if [[ "${count}" != "${expected_count}" ]]; then
        echo "  FAIL ${name}: expected ${expected_count} compiled shape(s), got ${count}"
        fail=1
        return
    fi
    actual="$(jq -r --argjson start "${line}" --argjson end "${end_line}" '[(.diagnostic_shape.fn_shapes // [])[] | select(.path | test("src/lib.rs$")) | select(.line >= $start and .line <= $end) | .nesting_depth] | max' "${OUTPUT}")"
    if [[ "${actual}" == "${expected}" ]]; then
        echo "  ok   ${name}: ${actual}"
    else
        echo "  FAIL ${name}: expected ${expected}, got ${actual}"
        fail=1
    fi
}

echo "==> Verifying source-level loop nesting depth"
assert_shape single_if 1
assert_shape single_loop 2
assert_shape single_while 1
assert_shape single_for 1
assert_shape nested_for_twice 2
assert_shape one_if_inside_a_for 2
assert_shape ifs_inside_a_for 4
assert_shape ifs_inside_a_loop 4
assert_shape one_await 0
assert_shape if_await 1
assert_shape nested_if_await 3
assert_shape if_try 1
assert_shape if_println 1
assert_shape async_block_if 1
assert_shape while_let_one 1
assert_shape if_let_one 1
assert_shape let_else_one 0
assert_shape async_closure_if 1 2
assert_shape let_try_one 0
assert_shape if_let_try 1
assert_shape flat_else_if_chain 1
assert_shape five_nested_ifs 5
assert_shape else_block_with_siblings 2
assert_shape else_block_with_only_if 1
assert_shape else_if_let_chain 1
assert_shape chain_in_match_arm 2
assert_shape chain_in_closure 1 2

if (( fail )); then
    echo "==> FAIL — loop depth drift"
    exit 1
fi
echo "==> PASS — lowered loops count once and their bodies remain visible"
