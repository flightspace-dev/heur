#!/usr/bin/env bash
# HE1070 empirical verifier for multi-file integration-test context.
#
# Verifies:
# 1. `tests/it/main.rs` with `#[path = "../a.rs"] mod a;` emits 0 findings
#    from `is_test_context` lints (`fn_loc_warn`, `unwrap_in_result_fn`).
# 2. Flat `tests/a.rs` emits 0 findings from `is_test_context` lints.
# 3. Library crate `src/lib.rs` with `#[path = "tests/mod.rs"] pub mod tests_dir;`
#    keeps its `fn_loc_warn` and `unwrap_in_result_fn` findings, including when
#    compiled with `--test` (`cargo +nightly rustc --lib -- --test`).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_TARGET_DIR="${CARGO_TARGET_DIR:-${SCRIPT_DIR}/../../target}"
HEUR_BIN="${HEUR_BIN:-${DEFAULT_TARGET_DIR}/debug/heur}"

if ! command -v jq >/dev/null 2>&1; then
    echo "verify.sh requires jq" >&2
    exit 2
fi
if [[ ! -x "${HEUR_BIN}" ]]; then
    echo "heur binary not found at ${HEUR_BIN}" >&2
    exit 2
fi

# Isolate fixture target directory so `cargo clean` here never wipes an
# external `CARGO_TARGET_DIR` that holds `HEUR_BIN`.
unset CARGO_TARGET_DIR

cd "${SCRIPT_DIR}"

ALL_OUT="${SCRIPT_DIR}/.verify-out-all.json"
IT_OUT="${SCRIPT_DIR}/.verify-out-it.json"
LIB_TEST_OUT="${SCRIPT_DIR}/.verify-out-lib-test.json"
trap 'rm -rf "${ALL_OUT}" "${IT_OUT}" "${LIB_TEST_OUT}" "${SCRIPT_DIR}/.heur/out"' EXIT

count_for() {
    local report="$1"; local filter="$2"
    jq -r "[.findings[].finding | select(${filter})] | length" "${report}"
}

shape_fn_count_for() {
    local report="$1"; local filter="$2"
    jq -r "[(.diagnostic_shape.fn_loc_items // [])[] | select(${filter})] | length" "${report}"
}

FAIL=0
assert_eq() {
    local label="$1"; local expected="$2"; local actual="$3"
    if [[ "${expected}" == "${actual}" ]]; then
        echo "  ok   ${label}: ${actual}"
    else
        echo "  FAIL ${label}: expected ${expected}, got ${actual}"
        FAIL=1
    fi
}

echo "==> 1. Scanning cargo +nightly test --no-run (all targets)"
cargo clean >/dev/null
"${HEUR_BIN}" scan --strict --keep-artifacts --format json -- cargo +nightly test --no-run >"${ALL_OUT}" || true
ALL_RUN_ID="$(jq -r '.run_id' "${ALL_OUT}")"
ALL_INV_DIR="${SCRIPT_DIR}/.heur/out/runs/${ALL_RUN_ID}/invocations"

assert_eq "all targets T2 invocation count >= 3" "true" \
    "$(jq -r '(.tier_receipts[] | select(.tier == "t2") | .invocation_count) >= 3' "${ALL_OUT}")"
assert_eq "all targets analyzed integration target it (tests/it/main.rs)" "1" \
    "$(jq -s '[.[] | select(.invocation.crate_name == "it" and ((.invocation.source_root // "") | endswith("tests/it/main.rs")))] | length' "${ALL_INV_DIR}"/*.json)"
assert_eq "all targets analyzed integration target a (tests/a.rs)" "1" \
    "$(jq -s '[.[] | select(.invocation.crate_name == "a" and ((.invocation.source_root // "") | endswith("tests/a.rs")))] | length' "${ALL_INV_DIR}"/*.json)"
rm -rf "${SCRIPT_DIR}/.heur/out/runs/${ALL_RUN_ID}"

assert_eq "tests/it/main.rs + tests/a.rs fn_loc_warn count" "0" \
    "$(shape_fn_count_for "${ALL_OUT}" '.path == "tests/a.rs" or .path == "tests/it/main.rs" or .crate_name == "it" or .crate_name == "a"')"
assert_eq "tests/it/main.rs + tests/a.rs unwrap_in_result_fn count" "0" \
    "$(count_for "${ALL_OUT}" '.lint == "unwrap_in_result_fn" and (.path == "tests/a.rs" or .crate_name == "it" or .crate_name == "a")')"

assert_eq "src/tests/mod.rs fn_loc_warn count under test --no-run" "1" \
    "$(shape_fn_count_for "${ALL_OUT}" '.path == "src/tests/mod.rs"')"
assert_eq "src/tests/mod.rs unwrap_in_result_fn count under test --no-run" "1" \
    "$(count_for "${ALL_OUT}" '.lint == "unwrap_in_result_fn" and .path == "src/tests/mod.rs"')"

echo "==> 2. Scanning cargo +nightly test --test it --no-run (multi-file target only)"
cargo clean >/dev/null
"${HEUR_BIN}" scan --strict --keep-artifacts --format json -- cargo +nightly test --test it --no-run >"${IT_OUT}" || true
IT_RUN_ID="$(jq -r '.run_id' "${IT_OUT}")"
IT_INV_DIR="${SCRIPT_DIR}/.heur/out/runs/${IT_RUN_ID}/invocations"

assert_eq "isolated it target analyzed crate it with tests/it/main.rs and tests/a.rs" "1" \
    "$(jq -s '[.[] | select(.invocation.crate_name == "it" and ((.invocation.source_root // "") | endswith("tests/it/main.rs")) and ([.analyzed_files[] | endswith("tests/a.rs")] | any))] | length' "${IT_INV_DIR}"/*.json)"
rm -rf "${SCRIPT_DIR}/.heur/out/runs/${IT_RUN_ID}"
assert_eq "isolated it target fn_loc_warn count" "0" \
    "$(shape_fn_count_for "${IT_OUT}" '.crate_name == "it" or .path == "tests/a.rs" or .path == "tests/it/main.rs"')"
assert_eq "isolated it target unwrap_in_result_fn count" "0" \
    "$(count_for "${IT_OUT}" '.lint == "unwrap_in_result_fn" and .crate_name == "it"')"

echo "==> 3. Scanning cargo +nightly rustc --lib -- --test (library --test guard)"
cargo clean >/dev/null
"${HEUR_BIN}" scan --strict --format json -- cargo +nightly rustc --lib -- --test >"${LIB_TEST_OUT}" || true

assert_eq "lib --test invocation count" "1" \
    "$(jq -r '.tier_receipts[] | select(.tier == "t2") | .invocation_count' "${LIB_TEST_OUT}")"
assert_eq "src/tests/mod.rs fn_loc_warn count under lib --test" "1" \
    "$(shape_fn_count_for "${LIB_TEST_OUT}" '.path == "src/tests/mod.rs"')"
assert_eq "src/tests/mod.rs unwrap_in_result_fn count under lib --test" "1" \
    "$(count_for "${LIB_TEST_OUT}" '.lint == "unwrap_in_result_fn" and .path == "src/tests/mod.rs"')"

if (( FAIL )); then
    echo "==> FAIL — HE1070 verification failed"
    exit 1
fi

echo "==> PASS — HE1070 multi-file integration-test context verified"
