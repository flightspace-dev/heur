#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
heur_bin="${HEUR_BIN:-../../target/debug/heur}"
report="$(mktemp "${PWD}/.verify-unbounded.XXXXXX")"
err_log="$(mktemp "${PWD}/.verify-unbounded-err.XXXXXX")"
config=".heur/policy.toml"
cleanup() {
    if [[ -f "$config.disabled" ]]; then
        mv "$config.disabled" "$config"
    fi
    rm -f "$report" "$err_log"
}
trap cleanup EXIT

cargo clean >/dev/null
"$heur_bin" scan --format json -- cargo +nightly check --offline > "$report"
count="$(jq '[.findings[].finding | select(.lint == "unbounded_channel")] | length' "$report")"
outside="$(jq '[.findings[].finding | select(.lint == "unbounded_channel" and (.path | contains("outside")))] | length' "$report")"
sibling="$(jq '[.findings[].finding | select(.lint == "unbounded_channel" and (.path | contains("configured_other")))] | length' "$report")"
macro_line="$(rg -n 'let _ = crate::outside_channel!' src/configured/calls.rs | cut -d: -f1)"
macro_callsite="$(jq --argjson line "$macro_line" '[.findings[].finding | select(.lint == "unbounded_channel" and .path == "src/configured/calls.rs" and .line == $line)] | length' "$report")"
if [[ "$count" != 8 || "$outside" != 0 || "$sibling" != 0 ]]; then
    echo "FAIL configured: expected 8 configured hits (0 outside, 0 sibling), got count=$count outside=$outside sibling=$sibling"
    exit 1
fi
if [[ "$macro_callsite" != 1 ]]; then
    echo "FAIL configured: expected 1 macro callsite hit at line $macro_line, got $macro_callsite"
    exit 1
fi
echo "PASS configured: 8 hits in src/configured/, 0 outside/sibling, 1 macro callsite at line $macro_line"

mv "$config" "$config.disabled"
cargo clean >/dev/null
"$heur_bin" scan --format json -- cargo +nightly check --offline > "$report"
count="$(jq '[.findings[].finding | select(.lint == "unbounded_channel")] | length' "$report")"
if [[ "$count" != 0 ]]; then
    echo "FAIL unconfigured: expected 0 hits, got $count"
    exit 1
fi
echo "PASS unconfigured: unbounded_channel off by default with 0 hits"

# Schema v2 env-var ban: HEUR_* env vars are warned and ignored on `heur scan`
# (never applied as overrides) and refused fail-closed (exit 2, env_override_forbidden) on `heur gate`.
cargo clean >/dev/null
env "HEUR_UNBOUNDED_CHANNEL_PATHS=[\"src/configured/\"]" "$heur_bin" scan --no-report-file --format json -- cargo +nightly check --offline > "$report" 2> "$err_log"
if ! rg -q "HEUR_UNBOUNDED_CHANNEL_PATHS" "$err_log"; then
    echo "FAIL scan env warning: stderr did not warn about forbidden HEUR_UNBOUNDED_CHANNEL_PATHS"
    cat "$err_log"
    exit 1
fi
count="$(jq '[.findings[].finding | select(.lint == "unbounded_channel")] | length' "$report")"
if [[ "$count" != 0 ]]; then
    echo "FAIL scan env ignore: HEUR_UNBOUNDED_CHANNEL_PATHS unexpectedly acted as override (got $count hits)"
    exit 1
fi
echo "PASS scan env ban: HEUR_UNBOUNDED_CHANNEL_PATHS warned and ignored (0 hits)"

for variable in HEUR_UNBOUNDED_CHANNEL_PATHS HEUR_BLOCKING_CALLEES HEUR_APPLICATION_LIBRARIES; do
    cargo clean >/dev/null
    env "$variable=[\"src/configured/\"]" "$heur_bin" scan --no-report-file --format json -- cargo +nightly check --offline > "$report" 2> "$err_log"
    if ! rg -q "ignoring forbidden.*$variable" "$err_log"; then
        echo "FAIL scan env warning: stderr did not warn about ignoring forbidden $variable"
        cat "$err_log"
        exit 1
    fi
    jq -e '
        (.tier_receipts[] | select(.tier == "t2") | .invocation_count) > 0
        and (.comparability.policy_snapshot.trigger_lists.unbounded_channel_paths | length == 0)
        and (.comparability.policy_snapshot.trigger_lists.blocking_callees | length == 0)
        and (.comparability.policy_snapshot.trigger_lists.application_libraries | length == 0)
    ' "$report" >/dev/null
    count="$(jq '[.findings[].finding | select(.lint == "unbounded_channel")] | length' "$report")"
    if [[ "$count" != 0 ]]; then
        echo "FAIL scan env ignore: $variable unexpectedly acted as override (got $count unbounded_channel hits)"
        exit 1
    fi
    echo "PASS scan env ban: $variable warned and ignored under wrapped T2 scan"

    rc=0
    env "$variable=[\"src/configured/\"]" "$heur_bin" gate --no-report-file --format agent-json > "$report" 2> "$err_log" || rc=$?
    if [[ "$rc" -ne 2 ]]; then
        echo "FAIL gate env refusal: expected exit 2 for $variable, got $rc"
        cat "$err_log"
        exit 1
    fi
    jq -e --arg var "$variable" '.outcome.status == "refused" and .outcome.refusal.kind == "env_override_forbidden" and (.outcome.refusal.vars | index($var) != null)' "$report" >/dev/null
    echo "PASS gate env ban: $variable refused with exit 2 (env_override_forbidden)"
done
