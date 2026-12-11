#!/usr/bin/env bash
# Benchmark and verify heuristic-rs across heuristic-rs-corpus tiers (schema v2).
#
# Usage:
#   scripts/bench_corpus_tiers.sh [--heur <path>] [--corpus <path>] [--tier <fast_pr|valid|test|apps|latency|all>]
#
# Contracts enforced:
#   - Pure stable T0 / T0,T1 / T1-only execution (HEUR_HIR_BIN=none).
#   - Validates ObservationLedger v2 JSON (schema_version == 2) on every scan.
#   - Stages each crate into an ephemeral temp copy and asserts corpus submodule
#     working trees remain byte-identical before and after every scan.
#   - Always deletes ephemeral <staged>/target/heur after every apps/ sentinel scan.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

HEUR_BIN="${REPO_ROOT}/target/release/heur"
CORPUS_DIR="${REPO_ROOT}/../heuristic-rs-corpus"
TIER="fast_pr"
CHECK_BUDGETS="0"

usage() {
    cat <<'EOF'
Usage: scripts/bench_corpus_tiers.sh [OPTIONS]

Options:
  --heur <path>     Path to heur binary (default: target/release/heur)
  --corpus <path>   Path to heuristic-rs-corpus checkout (default: ../heuristic-rs-corpus)
  --tier <name>     Tier to run: fast_pr | valid | test | apps | latency | all (default: fast_pr)
  --check-budgets   Exit non-zero if any latency budget (<500ms T0 --since, <2000ms T0,T1) is exceeded
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --heur)
            [[ $# -ge 2 ]] || { echo "ERROR: --heur requires a path" >&2; exit 2; }
            HEUR_BIN="$2"
            shift 2
            ;;
        --corpus)
            [[ $# -ge 2 ]] || { echo "ERROR: --corpus requires a path" >&2; exit 2; }
            CORPUS_DIR="$2"
            shift 2
            ;;
        --tier)
            [[ $# -ge 2 ]] || { echo "ERROR: --tier requires a tier name" >&2; exit 2; }
            TIER="$2"
            shift 2
            ;;
        --check-budgets)
            CHECK_BUDGETS="1"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "${TIER}" in
    fast_pr|valid|test|apps|latency|all) ;;
    *)
        echo "ERROR: unsupported --tier '${TIER}' (expected fast_pr|valid|test|apps|latency|all)" >&2
        exit 2
        ;;
esac

if [[ ! -x "${HEUR_BIN}" ]]; then
    echo "ERROR: heur binary is not executable: ${HEUR_BIN}" >&2
    exit 2
fi

if [[ ! -d "${CORPUS_DIR}" || ! -f "${CORPUS_DIR}/tiers.toml" ]]; then
    echo "ERROR: heuristic-rs-corpus with tiers.toml not found at: ${CORPUS_DIR}" >&2
    exit 2
fi

HEUR_ABS="$(cd "$(dirname "${HEUR_BIN}")" && pwd)/$(basename "${HEUR_BIN}")"
CORPUS_ABS="$(cd "${CORPUS_DIR}" && pwd)"

PYTHON_BIN="python3"
if command -v python3.11 >/dev/null 2>&1; then
    PYTHON_BIN="python3.11"
fi

exec "${PYTHON_BIN}" - "${HEUR_ABS}" "${CORPUS_ABS}" "${TIER}" "${CHECK_BUDGETS}" <<'PY'
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

try:
    import tomllib
except ModuleNotFoundError:
    print("ERROR: Python 3.11+ with tomllib is required to parse tiers.toml", file=sys.stderr)
    sys.exit(2)

heur_bin = pathlib.Path(sys.argv[1])
corpus_dir = pathlib.Path(sys.argv[2])
requested_tier = sys.argv[3]
check_budgets = sys.argv[4] == "1"

manifest = tomllib.loads((corpus_dir / "tiers.toml").read_text(encoding="utf-8"))
tiers_cfg = manifest["tiers"]

base_env = os.environ.copy()
for key in list(base_env):
    if key.startswith("HEUR_") or key.startswith("HEURISTIC_"):
        base_env.pop(key, None)
base_env["HEUR_HIR_BIN"] = "none"
# Prevent host rustc-wrapper shims from stalling cargo metadata in corpus scans.
base_env["RUSTC_WRAPPER"] = ""


def git_status_porcelain(crate_dir: pathlib.Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(crate_dir), "status", "--porcelain", "--ignored"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git status failed in {crate_dir}: {proc.stderr.strip()}")
    return proc.stdout


def cleanup_ephemeral(staged_dir: pathlib.Path) -> None:
    target_heur = staged_dir / "target" / "heur"
    if target_heur.exists():
        shutil.rmtree(target_heur)


def stage_crate(crate_dir: pathlib.Path, stage_root: pathlib.Path, *, with_git: bool = False) -> pathlib.Path:
    """Copy a corpus crate into an isolated ephemeral directory so submodules stay untouched."""
    work = stage_root / "crate"
    if with_git:
        proc = subprocess.run(
            ["git", "clone", "--quiet", "--shared", str(crate_dir), str(work)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"failed to stage git clone of {crate_dir}: {proc.stderr.strip()}")
    else:
        shutil.copytree(
            crate_dir,
            work,
            ignore=shutil.ignore_patterns(".git", "target"),
        )
    # Detach standalone staged crates from any enclosing Cargo workspace when TMPDIR
    # sits inside a workspace tree.
    manifest = work / "Cargo.toml"
    if manifest.is_file():
        text = manifest.read_text(encoding="utf-8")
        if "[workspace]" not in text:
            manifest.write_text(text + "\n[workspace]\n", encoding="utf-8")
    return work


def find_single_file_since_ref(work_dir: pathlib.Path):
    """Find a recent parent commit touching at least one .rs file for realistic --since T0 timing."""
    proc = subprocess.run(
        ["git", "log", "-n", "25", "--format=%H", "--", "*.rs"],
        cwd=work_dir,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    commits = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not commits:
        return None
    target = commits[0]
    parent_check = subprocess.run(
        ["git", "rev-parse", "--verify", f"{target}~1"],
        cwd=work_dir,
        capture_output=True,
        text=True,
    )
    if parent_check.returncode == 0:
        return f"{target}~1"
    return None


def _exec_heur_scan(work_dir: pathlib.Path, cargo_target_dir: pathlib.Path, crate_rel: str, tier_arg: str, extra_args=(), cleanup_apps: bool = False):
    cmd = [
        str(heur_bin),
        "scan",
        "--no-report-file",
        "--tier",
        tier_arg,
        "--format",
        "json",
        *extra_args,
    ]
    scan_env = base_env.copy()
    scan_env["CARGO_TARGET_DIR"] = str(cargo_target_dir)
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            cwd=work_dir,
            env=scan_env,
            capture_output=True,
            text=True,
        )
        wall_ms = (time.perf_counter() - t0) * 1000.0
    finally:
        if cleanup_apps:
            cleanup_ephemeral(work_dir)

    if cleanup_apps and (work_dir / "target" / "heur").exists():
        raise RuntimeError(f"ephemeral target/heur still present in staged {crate_rel}")

    if proc.returncode != 0:
        tail = "\n".join(proc.stderr.splitlines()[-15:])
        raise RuntimeError(
            f"{crate_rel} (--tier {tier_arg}) exited {proc.returncode}:\n{tail}"
        )

    try:
        ledger = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{crate_rel} (--tier {tier_arg}) emitted invalid JSON: {exc}") from exc

    if ledger.get("schema_version") != 2:
        raise RuntimeError(
            f"{crate_rel} (--tier {tier_arg}) unexpected schema_version: {ledger.get('schema_version')}"
        )

    receipts = {r["tier"]: r for r in ledger.get("tier_receipts", [])}
    return wall_ms, ledger, receipts


def fmt_receipt(rec):
    if not rec:
        return "missing"
    state = rec["state"]["state"]
    skipped = len(rec.get("skipped_files", []))
    measured = rec.get("files_measured", 0)
    total = rec.get("files_total", 0)
    dur = rec.get("duration_ms", 0)
    extra = f",skip={skipped}" if skipped else ""
    return f"{state}({measured}/{total}{extra},{dur}ms)"


def assert_submodule_unchanged(crate_rel: str, crate_dir: pathlib.Path, status_before: str) -> None:
    status_after = git_status_porcelain(crate_dir)
    if status_after != status_before:
        raise RuntimeError(
            f"corpus submodule {crate_rel} was mutated during scan!\n"
            f"before:\n{status_before}\nafter:\n{status_after}"
        )


def run_latency_bench():
    print("## Latency Benchmark (Cold vs Warm, Stable T0 / T0,T1, HEUR_HIR_BIN=none)")
    print(
        "| Crate | Files | T0 --since Cold (ms) | T0 --since Warm (ms) | T0 --since Receipt | "
        "T0 Full Warm (ms) | T0,T1 Cold (ms) | T0,T1 Warm (ms) | T0,T1 T1 Receipt | Budget |"
    )
    print("| --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- | --- |")

    targets = ["valid/clap", "valid/serde"] + list(tiers_cfg["fast_pr"]["crates"])
    failures = 0
    for crate_rel in targets:
        crate_dir = corpus_dir / crate_rel
        try:
            if not crate_dir.is_dir():
                raise RuntimeError(f"crate directory missing: {crate_dir}")
            status_before = git_status_porcelain(crate_dir)
            with tempfile.TemporaryDirectory(prefix="heur-bench-lat-") as raw:
                stage_root = pathlib.Path(raw)
                work_dir = stage_crate(crate_dir, stage_root, with_git=True)
                cargo_target = stage_root / "cargo-target"
                since_ref = find_single_file_since_ref(work_dir)
                since_args = ("--since", since_ref) if since_ref else ()

                t0_since_cold, _, _ = _exec_heur_scan(work_dir, cargo_target, crate_rel, "T0", since_args)
                t0_since_warm, _, r_t0_since = _exec_heur_scan(work_dir, cargo_target, crate_rel, "T0", since_args)
                t0_full_warm, _, _ = _exec_heur_scan(work_dir, cargo_target, crate_rel, "T0")
                t01_cold, _, _ = _exec_heur_scan(work_dir, cargo_target, crate_rel, "T0,T1")
                t01_warm, _, r_t01 = _exec_heur_scan(work_dir, cargo_target, crate_rel, "T0,T1")
            assert_submodule_unchanged(crate_rel, crate_dir, status_before)

            files_total = r_t01.get("t1", {}).get("files_total", 0)
            t0_ok = t0_since_warm < 500.0
            t1_ok = t01_warm < 2000.0
            if t0_ok and t1_ok:
                status = "PASS (T0<500ms, T0+T1<2s)"
            elif not t0_ok and t1_ok:
                status = "T0_WALL>500ms / T1_PASS<2s"
            else:
                status = "OVER_BUDGET"
            if check_budgets and not (t0_ok and t1_ok):
                failures += 1

            print(
                f"| `{crate_rel}` | {files_total} | {t0_since_cold:.1f} | {t0_since_warm:.1f} | "
                f"{fmt_receipt(r_t0_since.get('t0'))} | {t0_full_warm:.1f} | {t01_cold:.1f} | "
                f"{t01_warm:.1f} | {fmt_receipt(r_t01.get('t1'))} | {status} |",
                flush=True,
            )
        except Exception as exc:
            failures += 1
            reason = str(exc).splitlines()[0]
            print(
                f"| `{crate_rel}` | - | - | - | - | - | - | - | - | FAIL: {reason} |",
                flush=True,
            )
            print(f"FAIL `{crate_rel}`: {exc}", file=sys.stderr, flush=True)
    return failures


def run_tier_suite(tier_name: str):
    cfg = tiers_cfg[tier_name]
    crates = cfg["crates"]
    is_apps = tier_name == "apps" or cfg.get("mode") == "T1-only"
    cleanup_apps = bool(cfg.get("cleanup_target_heur", False))

    print(f"\n## Tier: {tier_name} ({len(crates)} crates, mode={'T1-only' if is_apps else 'T0 + T0,T1'})")
    if is_apps:
        print("| Crate | T1 Wall (ms) | Files | T1 Receipt | Cleanup target/heur |")
        print("| --- | ---: | ---: | --- | --- |")
    else:
        print("| Crate | T0 Wall (ms) | T0,T1 Wall (ms) | Files | T0 Receipt | T1 Receipt |")
        print("| --- | ---: | ---: | ---: | --- | --- |")

    failures = 0
    for crate_rel in crates:
        crate_dir = corpus_dir / crate_rel
        try:
            if not crate_dir.is_dir():
                raise RuntimeError(f"crate directory missing: {crate_dir}")
            status_before = git_status_porcelain(crate_dir)
            with tempfile.TemporaryDirectory(prefix="heur-bench-tier-") as raw:
                stage_root = pathlib.Path(raw)
                work_dir = stage_crate(crate_dir, stage_root, with_git=False)
                cargo_target = stage_root / "cargo-target"
                if is_apps:
                    t1_ms, _, receipts = _exec_heur_scan(
                        work_dir, cargo_target, crate_rel, "T1", cleanup_apps=cleanup_apps
                    )
                    t1_rec = receipts.get("t1", {})
                    print(
                        f"| `{crate_rel}` | {t1_ms:.1f} | {t1_rec.get('files_total', 0)} | "
                        f"{fmt_receipt(t1_rec)} | clean |",
                        flush=True,
                    )
                else:
                    t0_ms, _, _ = _exec_heur_scan(
                        work_dir, cargo_target, crate_rel, "T0", cleanup_apps=cleanup_apps
                    )
                    t01_ms, _, receipts = _exec_heur_scan(
                        work_dir, cargo_target, crate_rel, "T0,T1", cleanup_apps=cleanup_apps
                    )
                    t0_rec = receipts.get("t0", {})
                    t1_rec = receipts.get("t1", {})
                    print(
                        f"| `{crate_rel}` | {t0_ms:.1f} | {t01_ms:.1f} | {t1_rec.get('files_total', 0)} | "
                        f"{fmt_receipt(t0_rec)} | {fmt_receipt(t1_rec)} |",
                        flush=True,
                    )
            assert_submodule_unchanged(crate_rel, crate_dir, status_before)
        except Exception as exc:
            failures += 1
            print(f"FAIL `{crate_rel}`: {exc}", file=sys.stderr, flush=True)
    return failures


total_failures = 0
if requested_tier == "latency":
    total_failures += run_latency_bench()
elif requested_tier == "all":
    total_failures += run_latency_bench()
    for name in ("fast_pr", "valid", "test", "apps"):
        total_failures += run_tier_suite(name)
else:
    total_failures += run_tier_suite(requested_tier)

sys.exit(1 if total_failures else 0)
PY
