#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HEUR_BIN="${HEUR_BIN:-${SCRIPT_DIR}/../../target/debug/heur}"
OUT="${SCRIPT_DIR}/.verify-out.json"
trap 'rm -f "${OUT}" "${SCRIPT_DIR}/.heur/domain.toml"' EXIT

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
cargo +nightly test --quiet
cargo clean >/dev/null
# Cross-target regression: an integration test includes ../src/lib.rs as string data.
# Self-include regression: a module includes its own source file via include_str!.
# The cfg-eliminated shape is a minimal non-degenerate regression case.
# The low threshold in v2 .heur/domain.toml makes all four source files eligible.
mkdir -p "${SCRIPT_DIR}/.heur"
printf 'schema_version = 2\n[diagnostic_shape]\nfile_loc = 3\n' > "${SCRIPT_DIR}/.heur/domain.toml"
"${HEUR_BIN}" scan --format json -- \
    cargo +nightly test --no-run >"${OUT}"

in_findings="$(jq '[.findings[].finding | select(.lint == "file_loc_warn")] | length' "${OUT}")"
total="$(jq '[(.diagnostic_shape.file_loc_items // [])[] | select(.lint == "file_loc_warn")] | length' "${OUT}")"
distinct="$(jq '[(.diagnostic_shape.file_loc_items // [])[] | select(.lint == "file_loc_warn") | .path] | unique | length' "${OUT}")"
self_include="$(jq '[(.diagnostic_shape.file_loc_items // [])[] | select(.lint == "file_loc_warn" and .crate_name == "he1019_include_str_scope" and (.path | endswith("src/self_include.rs")))] | length' "${OUT}")"
library="$(jq '[(.diagnostic_shape.file_loc_items // [])[] | select(.lint == "file_loc_warn" and .crate_name == "he1019_include_str_scope" and (.path | endswith("src/lib.rs")))] | length' "${OUT}")"
data_only="$(jq '[(.diagnostic_shape.file_loc_items // [])[] | select(.lint == "file_loc_warn" and .crate_name == "authority_boundary" and (.path | endswith("src/lib.rs")))] | length' "${OUT}")"
cfg_eliminated="$(jq '[(.diagnostic_shape.file_loc_items // [])[] | select(.lint == "file_loc_warn" and (.path | endswith("src/windows.rs")))] | length' "${OUT}")"
owner_mismatches="$(jq '[(.diagnostic_shape.file_loc_items // [])[] | select(.lint == "file_loc_warn" and .path != .owner)] | length' "${OUT}")"

if [[ "${in_findings}" != "0" ]]; then
    echo "FAIL: file_loc_warn leaked into invariant findings (${in_findings})" >&2
    exit 1
fi
if [[ "${total}" != "4" || "${distinct}" != "4" || "${library}" != "1" || "${self_include}" != "1" || "${data_only}" != "0" || "${cfg_eliminated}" != "1" ]]; then
    echo "FAIL: expected 4 diagnostic items over 4 paths, including library, self-include, and cfg-eliminated source once but no data-only source; got total=${total} distinct=${distinct} library=${library} self_include=${self_include} data_only=${data_only} cfg_eliminated=${cfg_eliminated}" >&2
    exit 1
fi
if [[ "${owner_mismatches}" != "0" ]]; then
    echo "FAIL: non-owned workspace source escaped local-crate scoping (${owner_mismatches} owner/path mismatches)" >&2
    exit 1
fi

echo "PASS: 4 file diagnostic items cover 4 distinct paths (0 in findings); library, self-include, and cfg-eliminated source emitted once"
