#!/bin/sh
# Keep orchestration in Python so paths, TOML and cleanup do not depend on shell quoting.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 - "$HERE" "$@" <<'PY'
import argparse
import json
import os
import re
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

here = Path(sys.argv.pop(1))
sys.path.insert(0, str(here))
from cargo_paths import manifest_dependency_paths
parser = argparse.ArgumentParser(
    usage="calibration/run.sh [--sibling DIR[@REV]]... [--keep DIR] [--data FILE] <checkout> [heur]"
)
parser.add_argument("--sibling", action="append", default=[], metavar="DIR[@REV]")
parser.add_argument("--keep", type=Path, metavar="DIR")
parser.add_argument("--data", type=Path, default=here / "2026-11-16-calibration.jsonl", metavar="FILE")
parser.add_argument("checkout", type=Path)
parser.add_argument("heur", nargs="?", default="heur")
args = parser.parse_args()
signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
signal.signal(signal.SIGINT, lambda *_: sys.exit(130))
checkout = args.checkout.resolve(strict=True)
heur = shutil.which(args.heur)
if not heur:
    parser.error(f"heur executable not found: {args.heur}")
heur = str(Path(heur).absolute())
data = args.data.resolve(strict=True)
keep = args.keep.resolve() if args.keep else None
if keep:
    keep.mkdir(parents=True, exist_ok=True)


def git(repo, *arguments):
    subprocess.run(["git", "-C", str(repo), *map(str, arguments)], check=True,
                   stdout=sys.stderr)


siblings = []
names = {checkout.name}
for spec in args.sibling:
    directory, separator, rev = spec.rpartition("@")
    if not separator:
        directory, rev = spec, None
    elif not directory or not rev:
        parser.error(f"invalid sibling: {spec}")
    source = Path(directory).resolve(strict=True)
    name = Path(os.path.abspath(directory)).name
    if not source.is_dir() or name in names:
        parser.error(f"sibling must be a directory with a unique basename: {spec}")
    names.add(name)
    siblings.append((source, name, rev))

with data.open() as stream:
    commits = sorted({json.loads(line)["commit"] for line in stream if line.strip()})
# Commit labels are also used as directory names and scorer arguments.
if not commits or any(not re.fullmatch(r"[0-9a-fA-F]{7,40}", c) for c in commits):
    parser.error("data must contain hexadecimal commit ids (7–40 characters)")


def missing_paths(worktree):
    missing = []
    for directory, dirs, files in os.walk(worktree):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "target"))
        if "Cargo.toml" not in files:
            continue
        manifest = Path(directory) / "Cargo.toml"
        for path in manifest_dependency_paths(manifest):
            try:
                resolved = (manifest.parent / path).resolve()
                if not resolved.is_relative_to(worktree) and not resolved.exists():
                    missing.append(f"  {manifest.relative_to(worktree)}: path = {json.dumps(path)} -> {resolved}")
            except (OSError, ValueError, RuntimeError):
                continue
    return missing


try:
    with tempfile.TemporaryDirectory(prefix="heur-calibration.") as scratch_dir:
        scratch = Path(scratch_dir)
        registered = []
        try:
            for commit in commits:
                layout = scratch / commit
                layout.mkdir()
                worktree = layout / checkout.name
                git(checkout, "worktree", "add", "--detach", worktree, commit)
                registered.append((checkout, worktree))
                for source, name, rev in siblings:
                    destination = layout / name
                    if rev is None:
                        destination.symlink_to(source, target_is_directory=True)
                    else:
                        git(source, "worktree", "add", "--detach", destination, rev)
                        registered.append((source, destination))
                        git(destination, "submodule", "update", "--init", "--recursive")
                git(worktree, "submodule", "update", "--init", "--recursive")
                missing = missing_paths(worktree)
                if missing:
                    print(f"calibration: missing external path dependencies at {commit}:\n" +
                          "\n".join(missing) + "\nSupply --sibling DIR[@REV] for each sibling repository.", file=sys.stderr)
                    sys.exit(2)
                report = scratch / f"report-{commit}.json"
                errors = scratch / f"stderr-{commit}.log"
                env = dict(os.environ, CARGO_TARGET_DIR=str(scratch / f"target-{commit}"))
                command = [heur, "scan", "--format", "json", "--semantic", "--with-churn", "--clippy", "--",
                           "env", "RUSTFLAGS=-Wsingle_impl_trait -Wpass_through_function",
                           "cargo", "+nightly", "check", "--workspace", "--all-targets"]
                with report.open("w") as output, errors.open("w") as stderr:
                    result = subprocess.run(command, cwd=worktree, env=env, stdout=output, stderr=stderr)
                # Preserve even a failed scan's output for inspection, but never score it.
                if keep:
                    shutil.copyfile(report, keep / report.name)
                if result.returncode:
                    print(f"calibration: heur scan failed at commit {commit} (exit {result.returncode})", file=sys.stderr)
                    print("".join(errors.read_text(errors="replace").splitlines(keepends=True)[-30:]),
                          end="", file=sys.stderr)
                    sys.exit(1)
                with errors.open() as stderr:
                    shutil.copyfileobj(stderr, sys.stderr)
                # Validate the report before scoring; an empty findings array is valid.
                try:
                    with report.open() as stream:
                        value = json.load(stream)
                except ValueError as error:
                    raise ValueError(f"invalid report at commit {commit}: {error}") from error
                if not isinstance(value, dict) or value.get("schema_version") != 2 or not isinstance(value.get("findings"), list):
                    raise ValueError(f"invalid or partial report at commit {commit}")
                subprocess.run([sys.executable, str(here / "score.py"), str(report), commit,
                                "--data", str(data)], check=True)
                # Completed worktrees can be released before the next scan.
                while registered:
                    source, destination = registered[-1]
                    git(source, "worktree", "remove", "--force", "--force", destination)
                    registered.pop()
        finally:
            for source, destination in reversed(registered):
                # A worktree containing initialized submodules needs two --force flags.
                subprocess.run(["git", "-C", str(source), "worktree", "remove", "--force", "--force", str(destination)],
                               stdout=sys.stderr)
except (OSError, ValueError, subprocess.CalledProcessError) as error:
    print(f"calibration: {error}", file=sys.stderr)
    sys.exit(1)
PY
