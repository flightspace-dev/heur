#!/usr/bin/env bash
# HE1089: bound the real-crate deadlock and compare findings across frontend requests.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
HEUR_BIN="${HEUR_BIN:-$ROOT/target/debug/heur}"
HEUR_HIR_BIN="${HEUR_HIR_BIN:-$ROOT/target/debug/heur-hir}"
mkdir -p "$HERE/target"
OUT="$(mktemp -d "$HERE/target/frontend.XXXXXX")"
trap 'rm -rf "$OUT"' EXIT

python3 - "$ROOT" "$HEUR_BIN" "$HEUR_HIR_BIN" "$OUT" <<'PY'
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import time

root, heur, heur_hir, out = (Path(arg).resolve() for arg in sys.argv[1:])
warning = "heur: warning: overriding requested frontend parallelism"
env = dict(os.environ, CARGO_NET_OFFLINE="true")
# These tests own their rustflags and run provenance, even under another scan.
for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "HEURISTIC_RUN_DIR", "HEURISTIC_RUN_ID"):
    env.pop(key, None)


def run(label, command, cwd, extra_env=None):
    start = time.monotonic()
    with (out / f"{label}.stdout").open("w") as stdout, (out / f"{label}.stderr").open("w") as stderr:
        process = subprocess.Popen(command, cwd=cwd, env=dict(env, **(extra_env or {})),
                                   stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            status = process.wait(timeout=180)
        except BaseException:
            # Kill the complete scan/cargo/rustc group, including descendants
            # that survive their parent. Also clean up on interruption.
            try:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
            raise
    elapsed = time.monotonic() - start
    diagnostics = (out / f"{label}.stderr").read_text()
    assert status == 0, f"{label}: exit {status} after {elapsed:.2f}s\n{diagnostics}"
    print(f"{label}: exit 0 in {elapsed:.2f}s", flush=True)
    return (out / f"{label}.stdout").read_text(), diagnostics


def t2_receipt(report):
    receipts = [r for r in report.get("tier_receipts", []) if r.get("tier") == "t2"]
    assert len(receipts) == 1, report.get("tier_receipts")
    return receipts[0]


def scan(label, cwd, flags, target, *, require_findings=True, check_cleanup=False):
    args = [str(heur), "scan", "--format", "json"]
    if not check_cleanup:
        args.append("--keep-artifacts")
    args.extend(["--", "cargo", "+nightly", "check", "--offline"])
    stdout, diagnostics = run(label, args, cwd,
                              {"RUSTFLAGS": flags, "CARGO_TARGET_DIR": str(target)})
    report = json.loads(stdout)
    t2 = t2_receipt(report)
    assert t2["state"]["state"] == "measured", t2
    if require_findings:
        assert report["findings"], f"{label}: empty findings"
    assert t2["invocation_count"] > 0, t2
    assert t2["files_measured"] > 0, t2
    runs_dir = cwd / ".heur/out/runs"
    invocations = []
    if check_cleanup:
        assert not runs_dir.exists() or not any(runs_dir.iterdir()), f"{label}: run artifacts leaked"
    else:
        run_id = report["run_id"]
        inv_dir = runs_dir / run_id / "invocations"
        inv_files = sorted(inv_dir.glob("*.json"))
        assert len(inv_files) == t2["invocation_count"], (label, len(inv_files), t2["invocation_count"])
        invocations = [json.loads(p.read_text()) for p in inv_files]
        assert invocations, f"{label}: missing invocation JSONs"
        assert all(i["invocation"]["frontend_threads"] == 1 for i in invocations), (
            label, [i["invocation"].get("frontend_threads") for i in invocations]
        )
        shutil.rmtree(runs_dir / run_id, ignore_errors=True)
    analyzed_files = sorted({f for i in invocations for f in i.get("analyzed_files", [])})
    print(f'{label}: {len(report["findings"])} findings / '
          f'{t2["invocation_count"]} invocations', flush=True)
    return report, diagnostics, analyzed_files


# Copy a self-contained multi-file crate fixture into an isolated workspace.
# Cargo's lock file, fingerprints, and heur run artifacts must never dirty the fixture.
real = out / "crate"
real.mkdir()
shutil.copytree(root / "fixtures/duplication_precision/src", real / "src")
shutil.copyfile(root / "fixtures/duplication_precision/Cargo.toml", real / "Cargo.toml")
shutil.copyfile(root / "fixtures/duplication_precision/Cargo.lock", real / "Cargo.lock")
# Reuse only dependency artifacts between gate runs. heur invalidates workspace
# fingerprints, so the crate must actually be analyzed on each run. Require real
# file coverage and identical findings/coverage across frontend thread requests.
crate_default, _, crate_default_files = scan(
    "crate-default", real, "", out.parent / "crate-build", require_findings=False
)
crate_parallel, _, crate_parallel_files = scan(
    "crate-parallel-request",
    real,
    "-Zthreads=4",
    out.parent / "crate-build-parallel",
    require_findings=False,
)
assert crate_parallel["findings"] == crate_default["findings"], "crate: findings changed"
assert (
    t2_receipt(crate_parallel)["files_measured"]
    == t2_receipt(crate_default)["files_measured"]
), "crate: files_measured changed"
assert crate_parallel_files == crate_default_files, "crate: analyzed_files changed"
# Also verify default cleanup (without --keep-artifacts) leaves zero leaked run dirs.
scan("crate-cleanup-check", real, "", out.parent / "crate-build", require_findings=False, check_cleanup=True)

# Existing two-crate fixture: require identical complete findings, and exactly
# one warning across multiple wrapper invocations (and cargo's rustc probes).
small = out / "small"
shutil.copytree(root / "fixtures/finding_identity", small,
                ignore=shutil.ignore_patterns("target", ".heur", "Cargo.lock", ".verify*"))
baseline, diagnostics, base_files = scan("small-one", small, "-Zthreads=1", out / "small-build")
assert warning not in diagnostics, diagnostics
assert t2_receipt(baseline)["invocation_count"] >= 2, t2_receipt(baseline)
for label, flags, expected_warnings in [
        ("small-four", "-Zthreads=4", 1),
        ("small-jobs-frontend", "-Zunstable-options --jobs-frontend=4", 1),
        ("small-sync", "-Zunstable-options --jobs-frontend=sync", 0),
        ("small-auto", "-Zthreads=0", None)]:
    report, diagnostics, files = scan(label, small, flags, out / "small-build")
    assert report["findings"] == baseline["findings"], f"{label}: findings changed"
    assert t2_receipt(report)["files_measured"] == t2_receipt(baseline)["files_measured"], f"{label}: coverage changed"
    assert t2_receipt(report)["invocation_count"] == t2_receipt(baseline)["invocation_count"], f"{label}: invocation_count changed"
    assert files == base_files, f"{label}: analyzed_files changed"
    # Auto parallelism can resolve to one on single-core hosts.
    count = diagnostics.count(warning)
    assert count <= 1 if expected_warnings is None else count == expected_warnings, diagnostics

# Exercise the other two driver entry paths independently of orchestration.
source = out / "direct.rs"
source.write_text("pub fn example() {}\n")
for label, prefix, flags in [("direct", [], "-Zthreads=4"),
                             ("wrapper", ["rustc"], "-Zunstable-options --jobs-frontend=4")]:
    _, diagnostics = run(label, [str(heur_hir), *prefix, *shlex.split(flags), "--crate-type=lib",
                                "--emit=metadata", "--out-dir", str(out), str(source)], out)
    assert diagnostics.count(warning) == 1, diagnostics

print("PASS: real crate finishes; frontend requests preserve findings and warn once per run")
PY
