#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root/fixtures/style_checks"
mkdir -p "$root/.scratch/style_checks"
cp .heur/policy.toml "$root/.scratch/style_checks/policy.saved"
trap 'cp "$root/.scratch/style_checks/policy.saved" .heur/policy.toml; rm -f .heur/assurance.toml clippy.json clippy.json.lints' EXIT

cargo +nightly clippy --message-format=json -- -W clippy::wildcard_imports -A clippy::if_let_mutex > clippy.json
printf '%s\n' clippy::wildcard_imports > clippy.json.lints
"$root/target/debug/heur" scan --semantic --clippy-json clippy.json --format json -- cargo +nightly check > "$root/.scratch/style_checks/default.json"
python3 check.py "$root/.scratch/style_checks/default.json"

cat > .heur/policy.toml <<'TOML'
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
[clippy_ingest]
lints = ["clippy::expect_used"]
TOML
"$root/target/debug/heur" scan --semantic --clippy-json clippy.json --format json -- cargo +nightly check > "$root/.scratch/style_checks/configured.json"
python3 check.py "$root/.scratch/style_checks/configured.json" --configured
# The test compilation repeats production sites; observations must deduplicate and
# #[cfg(test)] calls must stay excluded.
"$root/target/debug/heur" scan --semantic --clippy-json clippy.json --format json -- cargo +nightly test --no-run > "$root/.scratch/style_checks/test.json"
python3 check.py "$root/.scratch/style_checks/test.json" --configured

# Explicit opt-out of built-in defaults leaves only the explicit additive hazard lint list.
cat > .heur/policy.toml <<'TOML'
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
[clippy_ingest]
use_defaults = false
lints = ["clippy::expect_used"]
TOML
"$root/target/debug/heur" scan --semantic --clippy-json clippy.json --format json -- cargo +nightly check > "$root/.scratch/style_checks/optout.json"
python3 check.py "$root/.scratch/style_checks/optout.json" --opt-out
cp "$root/.scratch/style_checks/policy.saved" .heur/policy.toml

# Legacy v1 `.heur/assurance.toml` must be refused fail-closed with exit 2.
printf 'poison_bypass_weight = 3\n' > .heur/assurance.toml
rc=0
"$root/target/debug/heur" scan --format json -- cargo +nightly check > "$root/.scratch/style_checks/legacy.json" 2> "$root/.scratch/style_checks/legacy.err" || rc=$?
rm -f .heur/assurance.toml
if [[ "$rc" -ne 2 ]]; then
    echo "FAIL: legacy .heur/assurance.toml expected exit 2, got $rc" >&2
    exit 1
fi
grep -q 'assurance.toml' "$root/.scratch/style_checks/legacy.err"

# Reject unknown individual names, lint groups, DiagnosticShape/complexity lints,
# non-clippy namespaces, and malformed names fail-closed.
for lint in clippy::does_not_exist clippy::all clippy::too_many_lines clippy::cognitive_complexity clippy::ptr_arg clippy::wildcard_imports clippy::struct_excessive_bools wildcard_imports rustc::dead_code clippy::wildcard-imports; do
    cat > .heur/policy.toml <<TOML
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
[clippy_ingest]
lints = ["$lint"]
TOML
    rc=0
    "$root/target/debug/heur" scan --format json -- cargo +nightly check > "$root/.scratch/style_checks/invalid.json" 2> "$root/.scratch/style_checks/invalid.err" || rc=$?
    if [[ "$rc" -ne 2 ]]; then
        echo "invalid Clippy lint accepted (exit $rc): $lint" >&2
        exit 1
    fi
    grep -q 'clippy_ingest' "$root/.scratch/style_checks/invalid.err"
done
cp "$root/.scratch/style_checks/policy.saved" .heur/policy.toml
