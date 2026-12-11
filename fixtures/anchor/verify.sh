#!/usr/bin/env bash
# F695 anchor empirical verifier.
#
# Compiles this fixture crate under heur's RUSTC_WORKSPACE_WRAPPER
# and asserts each anchor's structural fields and weighted rollups. The
# report's rollups are produced by metrics::weights; this script compares
# them with hand-written expectations rather than duplicating the formula.
#
# Usage:
#   ./verify.sh            # check + test-context build
#   ./verify.sh --check    # cargo check only (skips test-context)
#
# Exit codes:
#   0 = all anchors verified
#   1 = drift detected (specific anchor printed)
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

ANCHOR_CARGO_TARGET_DIR="$(mktemp -d "${TMPDIR:-/tmp}/heur-anchor-target.XXXXXX")"
export CARGO_TARGET_DIR="${ANCHOR_CARGO_TARGET_DIR}"

echo "==> Cleaning fixture build cache (forced recompilation for fresh report)"
cargo clean >/dev/null

CHECK_OUT="${SCRIPT_DIR}/.verify-out-check.json"
WARM_CHECK_OUT="${SCRIPT_DIR}/.verify-out-warm-check.json"
TEST_OUT="${SCRIPT_DIR}/.verify-out-test.json"
PROD_TEST_OUT="${SCRIPT_DIR}/.verify-out-production-test.json"
SHAPE_OUT="${SCRIPT_DIR}/.verify-out-shape.json"
TEST_LIST_OUT="${SCRIPT_DIR}/.verify-out-test-list.txt"
trap 'rm -rf "${ANCHOR_CARGO_TARGET_DIR}" "${CHECK_OUT}" "${WARM_CHECK_OUT}" "${TEST_OUT}" "${PROD_TEST_OUT}" "${SHAPE_OUT}" "${TEST_LIST_OUT}" "${SCRIPT_DIR}/.heur"' EXIT

echo "==> Running heur scan against \`cargo +nightly check\` (--strict)"
# `panic_in_drop` is a deny-level lint, so the wrapped cargo check
# exits nonzero while still emitting findings and producing the JSON
# report. `--strict` preserves the lint's declared severity while this
# fixture checks the structural finding fields.
"${HEUR_BIN}" scan --strict --format json -- cargo +nightly check >"${CHECK_OUT}" || true
if ! jq -e '.findings | length > 0' "${CHECK_OUT}" >/dev/null 2>&1; then
    echo "verify.sh: heur scan produced no findings (was the report empty?)" >&2
    head -c 2000 "${CHECK_OUT}" >&2 || true
    exit 2
fi

# ----------------------------------------------------------------
# Helpers — extract findings filtered by lint and a custom predicate
# ----------------------------------------------------------------

count_for() {
    local report="$1"; local filter="$2"
    jq -r "[.findings[].finding | select(${filter})] | length" "${report}"
}

field_for() {
    local report="$1"; local filter="$2"; local path="$3"
    jq -r "[.findings[].finding | select(${filter})][0] | ${path}" "${report}"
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

assert_close() {
    local label="$1"; local expected="$2"; local actual="$3"
    if jq -ne --argjson expected "${expected}" --argjson actual "${actual}" \
        '($actual - $expected) | abs < 1e-9' >/dev/null; then
        echo "  ok   ${label}: ${actual}"
    else
        echo "  FAIL ${label}: expected ${expected}, got ${actual}"
        FAIL=1
    fi
}

FAIL=0

# Read the shipped default instead of copying it into this fixture. The
# threshold is intentionally tunable and this verifier must move with the
# production constant rather than silently pinning an obsolete number.
NESTING_THRESHOLD="$(sed -nE 's/^pub const NESTING_THRESHOLD: usize = ([0-9]+);$/\1/p' "${SCRIPT_DIR}/../../crates/heur-core/src/lint_contracts.rs")"
if [[ -z "${NESTING_THRESHOLD}" ]]; then
    echo "verify.sh: could not read NESTING_THRESHOLD" >&2
    exit 2
fi
UNWRAP_WEIGHT_EXPECTED="47.7"
PANIC_WEIGHT_EXPECTED="675"
TOTAL_WEIGHT_EXPECTED="$(jq -nr \
    --argjson unwrap "${UNWRAP_WEIGHT_EXPECTED}" \
    --argjson panic "${PANIC_WEIGHT_EXPECTED}" \
    '$unwrap + $panic')"

echo "==> Verifying anchors against ${CHECK_OUT}"

# A1 — public unwrap, io_result
A1_FILTER='.lint=="unwrap_in_result_fn" and .enclosing_owner.path=="anchor_a1_public_unwrap"'
assert_eq    "A1 public unwrap count"        "1"    "$(count_for "${CHECK_OUT}" "${A1_FILTER}")"
assert_eq    "A1 owner visibility"           "public" "$(field_for "${CHECK_OUT}" "${A1_FILTER}" ".enclosing_owner.visibility")"
assert_eq    "A1 batch_key"                  "unwrap-qmark:io_result" "$(field_for "${CHECK_OUT}" "${A1_FILTER}" ".batch_key")"

# A2 — nested-private unwrap
A2_FILTER='.lint=="unwrap_in_result_fn" and (.enclosing_owner.path | tostring | endswith("anchor_a2_nested_private_unwrap"))'
assert_eq    "A2 nested-private count"       "1"      "$(count_for "${CHECK_OUT}" "${A2_FILTER}")"
assert_eq    "A2 owner visibility"           "private" "$(field_for "${CHECK_OUT}" "${A2_FILTER}" ".enclosing_owner.visibility")"

# A3 — public loop unwrap
A3_FILTER='.lint=="unwrap_in_result_fn" and .enclosing_owner.path=="anchor_a3_public_loop_unwrap"'
assert_eq    "A3 public-loop count"          "1"      "$(count_for "${CHECK_OUT}" "${A3_FILTER}")"
assert_eq    "A3 inside_loop"                "true"   "$(field_for "${CHECK_OUT}" "${A3_FILTER}" ".local_context.inside_loop")"

# A4 — typed Ok::<(),io::Error>(()).unwrap() FP shape
A4_FILTER='.lint=="unwrap_in_result_fn" and .enclosing_owner.path=="anchor_a4_typed_ok_unit_unwrap"'
assert_eq    "A4 fp-shape tag"               "ok_unit_return" "$(field_for "${CHECK_OUT}" "${A4_FILTER}" ".false_positive_shape")"

# B1 — panic_in_drop on AnchorB1DropPanic
B1_FILTER='.lint=="panic_in_drop" and (.enclosing_owner.path | tostring | startswith("<AnchorB1DropPanic"))'
assert_eq    "B1 panic_in_drop count"        "1"     "$(count_for "${CHECK_OUT}" "${B1_FILTER}")"
assert_eq    "B1 inside_drop"                "true"  "$(field_for "${CHECK_OUT}" "${B1_FILTER}" ".local_context.inside_drop")"
assert_eq    "B1 inside_unsafe"              "false" "$(field_for "${CHECK_OUT}" "${B1_FILTER}" ".local_context.inside_unsafe")"

# B2 — panic_in_drop inside unsafe
B2_FILTER='.lint=="panic_in_drop" and (.enclosing_owner.path | tostring | startswith("<AnchorB2UnsafeDropPanic"))'
assert_eq    "B2 unsafe panic_in_drop count" "1"    "$(count_for "${CHECK_OUT}" "${B2_FILTER}")"
assert_eq    "B2 inside_unsafe"              "true" "$(field_for "${CHECK_OUT}" "${B2_FILTER}" ".local_context.inside_unsafe")"

# C1 — deep_nesting depth 6 / shipped default threshold (Diagnostic Shape, NOT in .findings)
C1_FILTER='.lint=="deep_nesting" and .owner=="anchor_c1_deep_nesting"'
assert_eq    "C1 deep_nesting not in findings" "0"     "$(count_for "${CHECK_OUT}" '.lint=="deep_nesting"')"
assert_eq    "C1 deep_nesting diagnostic count" "1"    "$(jq -r "[(.diagnostic_shape.nesting_items // [])[] | select(${C1_FILTER})] | length" "${CHECK_OUT}")"
assert_eq    "C1 emitted depth"              "6"     "$(jq -r "[(.diagnostic_shape.nesting_items // [])[] | select(${C1_FILTER})][0].excess.depth" "${CHECK_OUT}")"
assert_eq    "C1 emitted threshold"          "${NESTING_THRESHOLD}" "$(jq -r "[(.diagnostic_shape.nesting_items // [])[] | select(${C1_FILTER})][0].excess.threshold" "${CHECK_OUT}")"

# Exact local ScoreBreakdown totals on Invariant findings (Diagnostic Shape has 0 weight).
assert_close "weighted total"                "${TOTAL_WEIGHT_EXPECTED}" "$(jq -r '[.findings[].score_breakdown.total] | add' "${CHECK_OUT}")"
assert_close "unwrap batch weighted"         "${UNWRAP_WEIGHT_EXPECTED}" "$(jq -r '[.findings[] | select(.finding.batch_key == "unwrap-qmark:io_result") | .score_breakdown.total] | add' "${CHECK_OUT}")"
assert_close "panic batch weighted"          "${PANIC_WEIGHT_EXPECTED}" "$(jq -r '[.findings[] | select(.finding.batch_key == "panic-in-drop") | .score_breakdown.total] | add' "${CHECK_OUT}")"

normalize_report() {
    local file="$1"
    jq -S 'del(.run_id, .generated_at) | .tier_receipts = ((.tier_receipts // []) | map(del(.duration_ms)))' "${file}" 2>/dev/null || echo ""
}

expected_anchor_sloc="$(jq -r '.metrics_snapshot.sloc_scanned' "${CHECK_OUT}")"
echo "==> Verifying warm re-scan against unchanged tree and warm CARGO_TARGET_DIR"
# Note: the initial `--strict` scan above intentionally fails compilation on
# `panic_in_drop` (deny), so Cargo does not record a success fingerprint for it.
# Run one non-strict scan to populate a succeeded fingerprint in
# `ANCHOR_CARGO_TARGET_DIR`, then immediately re-scan against the same warm target dir.
"${HEUR_BIN}" scan --format json -- cargo +nightly check >"${WARM_CHECK_OUT}.cold"
if "${HEUR_BIN}" scan --format json -- cargo +nightly check >"${WARM_CHECK_OUT}"; then
    warm_exit=0
else
    warm_exit=$?
fi
assert_eq "warm re-scan exit code"       "0"  "${warm_exit}"
assert_eq "warm re-scan finding count"   "6"  "$(jq -r '.findings | length' "${WARM_CHECK_OUT}" 2>/dev/null || echo 0)"
assert_eq "warm re-scan nesting items"   "1"  "$(jq -r '(.diagnostic_shape.nesting_items // []) | length' "${WARM_CHECK_OUT}" 2>/dev/null || echo 0)"
assert_eq "warm re-scan sloc_scanned"    "${expected_anchor_sloc}" "$(jq -r '.metrics_snapshot.sloc_scanned' "${WARM_CHECK_OUT}" 2>/dev/null || echo 0)"
assert_eq "warm re-scan finding IDs match cold run" \
    "$(jq -r '[.findings[].finding.id] | sort | join(",")' "${CHECK_OUT}")" \
    "$(jq -r '[.findings[].finding.id] | sort | join(",")' "${WARM_CHECK_OUT}" 2>/dev/null || echo "")"
assert_eq "warm re-scan normalized report matches cold report" \
    "$(normalize_report "${WARM_CHECK_OUT}.cold")" \
    "$(normalize_report "${WARM_CHECK_OUT}")"
rm -f "${WARM_CHECK_OUT}.cold"

echo "==> Verifying warm re-scan with CARGO_TARGET_DIR unset (default target/heur)"
DEFAULT_TARGET_WS="$(mktemp -d "${TMPDIR:-/tmp}/heur-default-target-ws.XXXXXX")"
cp "${SCRIPT_DIR}/Cargo.toml" "${DEFAULT_TARGET_WS}/Cargo.toml"
cp -R "${SCRIPT_DIR}/src" "${DEFAULT_TARGET_WS}/src"
if (cd "${DEFAULT_TARGET_WS}" && env -u CARGO_TARGET_DIR "${HEUR_BIN}" scan --format json -- cargo +nightly check >"${DEFAULT_TARGET_WS}/cold.json"); then
    def_cold_exit=0
else
    def_cold_exit=$?
fi
if (cd "${DEFAULT_TARGET_WS}" && env -u CARGO_TARGET_DIR "${HEUR_BIN}" scan --format json -- cargo +nightly check >"${DEFAULT_TARGET_WS}/warm.json"); then
    def_warm_exit=0
else
    def_warm_exit=$?
fi
assert_eq "default target/heur cold exit"          "0"  "${def_cold_exit}"
assert_eq "default target/heur warm exit"          "0"  "${def_warm_exit}"
assert_eq "default target/heur cold finding count" "6"  "$(jq -r '.findings | length' "${DEFAULT_TARGET_WS}/cold.json" 2>/dev/null || echo 0)"
assert_eq "default target/heur warm finding count" "6"  "$(jq -r '.findings | length' "${DEFAULT_TARGET_WS}/warm.json" 2>/dev/null || echo 0)"
assert_eq "default target/heur warm sloc_scanned"  "${expected_anchor_sloc}" "$(jq -r '.metrics_snapshot.sloc_scanned' "${DEFAULT_TARGET_WS}/warm.json" 2>/dev/null || echo 0)"
assert_eq "default target/heur warm normalized report matches cold report" \
    "$(normalize_report "${DEFAULT_TARGET_WS}/cold.json")" \
    "$(normalize_report "${DEFAULT_TARGET_WS}/warm.json")"
rm -rf "${DEFAULT_TARGET_WS}"

echo "==> Verifying partial-freshness multi-crate workspace re-scan"
PARTIAL_WS="$(mktemp -d "${TMPDIR:-/tmp}/heur-partial-ws.XXXXXX")"
PARTIAL_TARGET="${PARTIAL_WS}/target-shared"
cp -R "${SCRIPT_DIR}/../finding_identity/"* "${PARTIAL_WS}/"
rm -rf "${PARTIAL_WS}/target"
if (cd "${PARTIAL_WS}" && CARGO_TARGET_DIR="${PARTIAL_TARGET}" "${HEUR_BIN}" scan --format json -- cargo +nightly check >"${PARTIAL_WS}/run1.json"); then
    partial_exit_1=0
else
    partial_exit_1=$?
fi
sleep 1
touch "${PARTIAL_WS}/crate_b/src/lib.rs"
if (cd "${PARTIAL_WS}" && CARGO_TARGET_DIR="${PARTIAL_TARGET}" "${HEUR_BIN}" scan --format json -- cargo +nightly check >"${PARTIAL_WS}/run2.json"); then
    partial_exit_2=0
else
    partial_exit_2=$?
fi
expected_partial_ids="F-unwrap_in_result_fn-identity_crate_a-lib-same_owner-ctx0,F-unwrap_in_result_fn-identity_crate_b-lib-same_owner-ctx0"
assert_eq "partial-freshness run 1 exit"         "0" "${partial_exit_1}"
assert_eq "partial-freshness run 2 exit"         "0" "${partial_exit_2}"
assert_eq "partial-freshness run 2 finding IDs"  "${expected_partial_ids}" \
    "$(jq -r '[.findings[].finding.id] | sort | join(",")' "${PARTIAL_WS}/run2.json" 2>/dev/null || echo "")"
rm -rf "${PARTIAL_WS}"

echo "==> Verifying empty capture refusal on non-compiler command"
EMPTY_OUT_FILE="${SCRIPT_DIR}/.verify-empty-out.json"
EMPTY_ERR_FILE="${SCRIPT_DIR}/.verify-empty-err.txt"
"${HEUR_BIN}" scan --no-report-file --format json -- true >"${EMPTY_OUT_FILE}" 2>"${EMPTY_ERR_FILE}" || true
assert_eq "empty capture T2 receipt failed" "failed" \
    "$(jq -r '.tier_receipts[] | select(.tier == "t2") | .state.state' "${EMPTY_OUT_FILE}")"
assert_eq "empty capture T2 invocation count" "0" \
    "$(jq -r '.tier_receipts[] | select(.tier == "t2") | .invocation_count' "${EMPTY_OUT_FILE}")"
mkdir -p "${SCRIPT_DIR}/.heur"
cat > "${SCRIPT_DIR}/.heur/policy.toml" <<'TOML'
schema_version = 2
[tiers]
fast = ["T0", "T1"]
full = ["T0", "T1", "T2"]
[gate]
fail_on_new_denies = true
fail_on_new_hazards = true
fail_on_new_anti_gaming = true
fail_on_expired_exemptions = true
suppression_gate = "hazard_only"
coverage_floor = 80.0
TOML
EMPTY_GATE_OUT="${SCRIPT_DIR}/.verify-empty-gate-out.json"
if "${HEUR_BIN}" gate --no-report-file --stage full --format agent-json -- true >"${EMPTY_GATE_OUT}" 2>"${EMPTY_ERR_FILE}"; then
    empty_exit=0
else
    empty_exit=$?
fi
rm -rf "${SCRIPT_DIR}/.heur"
assert_eq "empty capture gate --stage full refusal exit" "2" "${empty_exit}"
assert_eq "empty capture gate refusal kind" "missing_required_tier" \
    "$(jq -r '.outcome.refusal.kind' "${EMPTY_GATE_OUT}" 2>/dev/null || echo "")"
empty_reason="$(jq -r '.outcome.refusal.reason' "${EMPTY_GATE_OUT}" 2>/dev/null || echo "")"
if echo "${empty_reason}" | grep -q "zero rustc invocations"; then
    echo "  ok   empty capture gate refusal reason: ${empty_reason}"
else
    echo "  FAIL empty capture gate refusal reason: expected 'zero rustc invocations', got '${empty_reason}'"
    FAIL=1
fi
rm -f "${EMPTY_OUT_FILE}" "${EMPTY_ERR_FILE}" "${EMPTY_GATE_OUT}"

# Compile a dedicated shape probe separately so it validates real source shapes while
# remaining outside the scoring fixture above.
echo "==> Verifying structural counters on the shape probe"
cargo clean >/dev/null
"${HEUR_BIN}" scan --strict --format json -- \
    cargo +nightly check --features shape-probe >"${SHAPE_OUT}" || true
assert_eq    "shape question-mark max"        "1" "$(jq -r '[(.diagnostic_shape.fn_shapes // [])[].question_mark_count] | max' "${SHAPE_OUT}")"
assert_eq    "shape unwrap/expect max"        "2" "$(jq -r '[(.diagnostic_shape.fn_shapes // [])[].unwrap_expect_count] | max' "${SHAPE_OUT}")"
assert_eq    "shape assertion max"            "1" "$(jq -r '[(.diagnostic_shape.fn_shapes // [])[].assertion_sites] | max' "${SHAPE_OUT}")"

# ----------------------------------------------------------------
# F1 — test-context suppression empirical check
# ----------------------------------------------------------------

if (( run_test_context )); then
    echo "==> Running heur scan against \`cargo +nightly test --no-run\` (--strict)"
    cargo clean >/dev/null
    RUSTFLAGS="--cap-lints=warn" "${HEUR_BIN}" scan --strict --keep-artifacts --format json -- \
        cargo +nightly test --no-run --features test-context-production-guard >"${TEST_OUT}" || true
    if ! jq -e '.findings | length > 0' "${TEST_OUT}" >/dev/null 2>&1; then
        echo "verify.sh: --test heur scan produced no findings" >&2
        exit 2
    fi
    TEST_RUN_ID="$(jq -r '.run_id' "${TEST_OUT}")"
    TEST_INV_DIR="${SCRIPT_DIR}/.heur/out/runs/${TEST_RUN_ID}/invocations"

    echo "==> Verifying test-context suppression against ${TEST_OUT}"

    cargo +nightly test --features test-context-production-guard -- --list >"${TEST_LIST_OUT}"

    # Production anchors must still fire under --test (A1, A2, A3, A4),
    # including a shipped module whose name merely contains `test`.
    PROD_FILTER='.lint == "unwrap_in_result_fn" and ((.enclosing_owner.path // "") | (startswith("anchor_a") or contains("nested_private_a2") or contains("testing_infrastructure::production_name_contains_test")))'
    prod_count="$(count_for "${TEST_OUT}" "${PROD_FILTER}")"
    if [[ "${prod_count}" -lt "5" ]]; then
        echo "  FAIL test-context: only ${prod_count} production unwrap findings under --test (expected >= 5)"
        FAIL=1
    else
        echo "  ok   test-context: ${prod_count} production unwrap findings under --test"
    fi

    # Tests-module helpers and #[test] fns must NOT fire under --test
    # (post-F695 module-name heuristic + parent-chain walk).
    TEST_FILTER='.lint == "unwrap_in_result_fn" and ((.enclosing_owner.path // "") | (startswith("tests::") or contains("::tests::")))'
    test_count="$(count_for "${TEST_OUT}" "${TEST_FILTER}")"
    if [[ "${test_count}" == "0" ]]; then
        echo "  ok   test-context: 0 findings inside tests module"
    else
        echo "  FAIL test-context: ${test_count} unwrap findings leaked inside tests module"
        jq -r "[.findings[].finding | select(${TEST_FILTER})] | .[] | \"      leaked: \" + .lint + \" @ \" + .path + \":\" + (.line|tostring) + \" owner=\" + ((.enclosing_owner.path)//\"\")" "${TEST_OUT}"
        FAIL=1
    fi

    for module in outline_tests snapshot_tests participant_patch_tests; do
        SUFFIX_FILTER=".lint == \"unwrap_in_result_fn\" and ((.enclosing_owner.path // \"\") | (startswith(\"${module}::\") or contains(\"::${module}::\")))"
        assert_eq "test-context: 0 findings inside ${module}" "0" "$(count_for "${TEST_OUT}" "${SUFFIX_FILTER}")"
        listed_count="$(awk -v name="${module}::suffix_test_context_${module%_tests}" '$0 == name ": test" { count++ } END { print count + 0 }' "${TEST_LIST_OUT}")"
        assert_eq "test-context: ${module} fixture executed by test discovery" "1" "${listed_count}"
    done

    INTEGRATION_FILTER='.lint == "unwrap_in_result_fn" and ((.enclosing_owner.path // "") | contains("integration_crate_root_is_test_context"))'
    assert_eq "test-context: 0 findings in integration-test crate root" "0" "$(count_for "${TEST_OUT}" "${INTEGRATION_FILTER}")"
    assert_eq "test-context: integration-test crate was analyzed" "1" \
        "$(jq -s '[.[] | select(.invocation.crate_name == "integration_test_context" and ((.invocation.source_root // "") | endswith("tests/integration_test_context.rs")))] | length' "${TEST_INV_DIR}"/*.json)"
    rm -rf "${SCRIPT_DIR}/.heur/out/runs/${TEST_RUN_ID}"

    # The module name is not a fallback test name. This pins recursive
    # recognition of cfg(all(test, ...)) for function and item lints.
    for lint in unwrap_in_result_fn panic_in_drop; do
        COMPOUND_FILTER=".lint == \"${lint}\" and ((.enclosing_owner.path // \"\") | contains(\"compound_context\"))"
        assert_eq "test-context: ${lint} suppressed in cfg(all(test, ...))" "0" \
            "$(count_for "${TEST_OUT}" "${COMPOUND_FILTER}")"
    done
    assert_eq "test-context: compound cfg fixture executed by test discovery" "1" \
        "$(awk '$0 == "compound_context::compound_cfg_test_context_is_compiled: test" { count++ } END { print count + 0 }' "${TEST_LIST_OUT}")"

    # Compile exactly one `--test` target so the ordinary non-test lib build
    # cannot mask an over-broad module-name heuristic during aggregation.
    cargo clean >/dev/null
    RUSTFLAGS="--cap-lints=warn" "${HEUR_BIN}" scan --strict --format json -- \
        cargo +nightly rustc --lib --features test-context-production-guard -- --test >"${PROD_TEST_OUT}" || true
    assert_eq "test-context: production guard used one --test invocation" "1" \
        "$(jq -r '.tier_receipts[] | select(.tier == "t2") | .invocation_count' "${PROD_TEST_OUT}")"
    PRODUCTION_NAME_FILTER='.lint == "unwrap_in_result_fn" and ((.enclosing_owner.path // "") | contains("testing_infrastructure::production_name_contains_test"))'
    assert_eq "test-context: production name containing test remains linted" "1" "$(count_for "${PROD_TEST_OUT}" "${PRODUCTION_NAME_FILTER}")"
fi

if (( FAIL )); then
    echo "==> FAIL — anchor drift detected"
    exit 1
fi

echo "==> PASS — all anchors match expected envelope"
