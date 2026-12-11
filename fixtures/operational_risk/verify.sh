#!/usr/bin/env bash
# F697 operational-risk fixture verifier.
#
# Compiles this fixture crate under heur's RUSTC_WORKSPACE_WRAPPER and
# asserts the per-detector hit counts and per-FP suppression behavior
# documented in `src/<detector>.rs`.
#
# Usage:
#   ./verify.sh            # check + test-context build
#   ./verify.sh --check    # cargo check only (skips test-context)
#
# Exit codes:
#   0 = all detectors verified
#   1 = drift detected (specific detector printed)
#   2 = setup failure (missing heur binary, missing jq, etc.)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-${SCRIPT_DIR}/../../target/debug/heur}"

if ! command -v jq >/dev/null 2>&1; then
    echo "verify.sh requires jq (https://stedolan.github.io/jq/). Install via your package manager." >&2
    exit 2
fi
if [[ ! -x "${HEUR_BIN}" ]]; then
    echo "heur binary not found at ${HEUR_BIN}." >&2
    echo "Build it first: (cd $(realpath "${SCRIPT_DIR}/../..") && cargo +stable build -p heur --bin heur && cargo +nightly build -p heur-hir --bin heur-hir)" >&2
    exit 2
fi

cd "${SCRIPT_DIR}"

mode="${1:---all}"
case "${mode}" in
    --check)   run_test_context=0 ;;
    --all|"")  run_test_context=1 ;;
    *) echo "unknown mode: ${mode}" >&2; exit 2 ;;
esac

echo "==> Cleaning fixture build cache (forced recompilation for fresh report)"
cargo clean >/dev/null

CHECK_OUT="${SCRIPT_DIR}/.verify-out-check.json"
TEST_OUT="${SCRIPT_DIR}/.verify-out-test.json"
trap 'rm -f "${CHECK_OUT}" "${TEST_OUT}"' EXIT

echo "==> Running heur scan against \`cargo +nightly check\`"
"${HEUR_BIN}" scan --format json -- cargo +nightly check >"${CHECK_OUT}" || true
if ! jq -e '.findings | length > 0' "${CHECK_OUT}" >/dev/null 2>&1; then
    echo "verify.sh: heur scan produced no findings (was the report empty?)" >&2
    head -c 2000 "${CHECK_OUT}" >&2 || true
    exit 2
fi

count_for() {
    local report="$1"; local filter="$2"
    jq -r "[.findings[].finding | select(${filter})] | length" "${report}"
}

assert_eq() {
    local label="$1"; local expected="$2"; local actual="$3"
    if [[ "${expected}" == "${actual}" ]]; then
        echo "  ok   ${label}: ${actual}"
    else
        echo "  FAIL ${label}: expected ${expected}, got ${actual}"
        FAIL=1
    fi
}

FAIL=0

echo "==> Verifying detector counts against ${CHECK_OUT}"

# path_to_str_unwrap — TP1, TP2, TP3 = 3 hits; FPs must not fire.
assert_eq "path_to_str_unwrap hits" "3" \
    "$(count_for "${CHECK_OUT}" '.lint == "path_to_str_unwrap"')"

# sync_block_on_runtime — TP1 = 1 hit.
assert_eq "sync_block_on_runtime hits" "1" \
    "$(count_for "${CHECK_OUT}" '.lint == "sync_block_on_runtime"')"

# Blocking std calls, trait-dispatched File I/O, and one configured callee.
assert_eq "blocking_call_in_async hits" "17" \
    "$(count_for "${CHECK_OUT}" '.lint == "blocking_call_in_async"')"
for owner in offloaded std_offloads tokio_fs_is_async unrelated_name; do
    assert_eq "blocking_call_in_async ${owner} suppression" "0" \
        "$(count_for "${CHECK_OUT}" ".lint == \"blocking_call_in_async\" and .enclosing_owner.path == \"blocking_call_in_async::${owner}\"")"
done
assert_eq "blocking_call_in_async configured callee" "1" \
    "$(count_for "${CHECK_OUT}" '.lint == "blocking_call_in_async" and .enclosing_owner.path == "blocking_call_in_async::configured_call"')"
assert_eq "blocking_call_in_async stdin reads" "3" \
    "$(count_for "${CHECK_OUT}" '.lint == "blocking_call_in_async" and .enclosing_owner.path == "blocking_call_in_async::stdin_calls"')"
assert_eq "blocking_call_in_async other readers" "0" \
    "$(count_for "${CHECK_OUT}" '.lint == "blocking_call_in_async" and .enclosing_owner.path == "blocking_call_in_async::other_readers_are_not_stdin"')"

# unsafe_impl_send_sync — TP1 (Send + Sync = 2), TP2 (Send), TP3 (Send) = 4 hits.
assert_eq "unsafe_impl_send_sync hits" "5" \
    "$(count_for "${CHECK_OUT}" '.lint == "unsafe_impl_send_sync"')"

# durability_drain_before_commit — TP1, TP2 = 2 hits (one per fn body).
assert_eq "durability_drain_before_commit hits" "2" \
    "$(count_for "${CHECK_OUT}" '.lint == "durability_drain_before_commit"')"

# detached_infinite_task — TP1, TP2, TP3, TP4 = 4 hits.
assert_eq "detached_infinite_task hits" "4" \
    "$(count_for "${CHECK_OUT}" '.lint == "detached_infinite_task"')"

# dynamic_library_handle_escape — TP1, TP2 = 2 hits.
assert_eq "dynamic_library_handle_escape hits" "2" \
    "$(count_for "${CHECK_OUT}" '.lint == "dynamic_library_handle_escape"')"

# Risk-category coverage — every TP carries its risk_category.
for cat in portability runtime_concurrency ffi_boundary durability resource_lifecycle; do
    actual="$(count_for "${CHECK_OUT}" ".risk_category == \"${cat}\"")"
    if [[ "${actual}" -lt "1" ]]; then
        echo "  FAIL risk_category(${cat}): expected at least 1, got ${actual}"
        FAIL=1
    else
        echo "  ok   risk_category(${cat}): ${actual}"
    fi
done

# ----------------------------------------------------------------
# Test-context suppression
# ----------------------------------------------------------------

if (( run_test_context )); then
    echo "==> Running heur scan against \`cargo +nightly test --no-run\`"
    cargo clean >/dev/null
    "${HEUR_BIN}" scan --format json -- cargo +nightly test --no-run >"${TEST_OUT}" || true
    if ! jq -e '.findings | length > 0' "${TEST_OUT}" >/dev/null 2>&1; then
        echo "verify.sh: --test heur scan produced no findings" >&2
        exit 2
    fi

    echo "==> Verifying test-context suppression against ${TEST_OUT}"
    # Each detector's `tests::*` modules carry a labelled FP — none should leak.
    for lint in path_to_str_unwrap sync_block_on_runtime blocking_call_in_async unsafe_impl_send_sync \
                durability_drain_before_commit detached_infinite_task \
                dynamic_library_handle_escape; do
        leaked="$(count_for "${TEST_OUT}" \
            ".lint == \"${lint}\" and ((.enclosing_owner.path // \"\") | contains(\"::tests::\"))")"
        assert_eq "${lint} test-context leakage" "0" "${leaked}"
    done
fi

if (( FAIL )); then
    echo "==> FAIL — F697 detector drift detected"
    exit 1
fi

echo "==> PASS — all F697 detectors match expected envelope"
