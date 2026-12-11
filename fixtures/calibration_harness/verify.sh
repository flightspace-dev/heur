#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
for fallback in 0 1; do
HEUR_CALIBRATION_NO_TOMLLIB=$fallback python3 - "$ROOT" <<'PY'
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "calibration"))
from cargo_paths import fallback_dependency_paths, manifest_dependency_paths, tomllib

if os.environ["HEUR_CALIBRATION_NO_TOMLLIB"] == "1":
    assert tomllib is None
manifest_text = "\n".join([
    "[dependencies]",
    'inline = { version = "1", path = "../inline", optional = true } # comment',
    "dotted.path = '../dotted'",
    'broken = { path = "unterminated }',
    'not_path = { note = "path = fake" }',
    'also_broken = { path = "../bad", nonsense }',
    'example = """',
    '[dependencies.example]',
    'path = "../example-ignored"',
    '"""',
    "[dependencies.normal]",
    'path = "../normal"',
    "[dev-dependencies.dev]",
    "path = '../dev'",
    "[build-dependencies.build]",
    'path = "../build"',
    "[target.'cfg(unix)'.dependencies.target_dep]",
    'path = "../target#with-comment-marker" # actual comment',
    "[workspace.dependencies]",
    'workspace_dep.path = "../workspace"',
    "[package]",
    'path = "ignored"',
])
assert list(fallback_dependency_paths(manifest_text)) == [
    "../inline", "../dotted", "../normal", "../dev", "../build",
    "../target#with-comment-marker", "../workspace",
]
assert manifest_dependency_paths(root / "nonexistent-manifest") == []



def run(*command, cwd=None, env=None):
    return subprocess.run(list(map(str, command)), cwd=cwd, env=env, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True).stdout.strip()


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def init(path):
    path.mkdir()
    run("git", "init", "-q", path)
    run("git", "-C", path, "config", "user.email", "fixture@example.invalid")
    run("git", "-C", path, "config", "user.name", "Calibration fixture")


def commit(path, message):
    run("git", "-C", path, "add", ".")
    run("git", "-C", path, "commit", "-qm", message)
    return run("git", "-C", path, "rev-parse", "HEAD")


with tempfile.TemporaryDirectory(prefix="heur-calibration-fixture.") as directory:
    base = Path(directory)
    unreadable = base / "invalid-utf8.toml"
    unreadable.write_bytes(b"\xff")
    assert manifest_dependency_paths(unreadable) == []
    # Explicit local transport permission is scoped to this offline fixture.
    os.environ["GIT_ALLOW_PROTOCOL"] = "file"
    os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
    os.environ["GIT_CONFIG_GLOBAL"] = os.devnull
    sibling = base / "sibling"
    init(sibling)
    write(sibling / "lib/Cargo.toml", '[package]\nname="sibling"\nversion="0.1.0"\nedition="2021"\n')
    write(sibling / "lib/src/lib.rs", "pub fn sibling() {}\n")
    sibling_rev = commit(sibling, "sibling")
    # The pinned run must use committed content rather than this working copy.
    write(sibling / "dirty-marker", "not in pinned worktree\n")
    module = base / "module-source"
    init(module)
    write(module / "Cargo.toml", '[package]\nname="module"\nversion="0.1.0"\nedition="2021"\n')
    write(module / "src/lib.rs", "pub fn module() {}\n")
    commit(module, "module")
    remotes = base / "remotes"
    remotes.mkdir()
    run("git", "clone", "-q", "--bare", module, remotes / "module.git")
    target = base / "target repo"
    init(target)
    run("git", "init", "-q", "--bare", remotes / "target.git")
    run("git", "-C", target, "remote", "add", "origin", remotes / "target.git")
    write(target / "Cargo.toml", '[workspace]\nmembers=["member"]\nresolver="2"\n[workspace.dependencies]\nsibling = { path = "../sibling/lib" }\n')
    write(target / "member/Cargo.toml", '''[package]
name="member"
version="0.1.0"
edition="2021"
[dependencies]
sibling = { path = "../../sibling/lib" }
module = { path = "../module" }
''')
    write(target / "member/src/lib.rs", "pub fn member() {}\n")
    run("git", "-C", target, "submodule", "add", "-q", "../module.git", "module")
    first = commit(target, "first")
    write(target / "second", "second revision\n")
    second = commit(target, "second")
    data = base / "data.jsonl"
    write(data, "".join(json.dumps(dict(id=f"row-{i}", commit=revision, kind="precision",
                                      split="tuning", family="panic_in_drop", path="member/src/lib.rs",
                                      line=1, tp=True)) + "\n" for i, revision in enumerate((first, second))))
    heur = base / "stub heur"
    write(heur, '''#!/bin/sh
set -eu
[ "$1" = scan ]
[ -f .git ]
[ -f ../sibling/lib/Cargo.toml ]
[ -f module/Cargo.toml ]
[ -f module/src/lib.rs ]
case "${EXPECT_PINNED:-}" in 1) [ ! -e ../sibling/dirty-marker ];; esac
printf '%s\\n' '{"schema_version":2,"findings":[]}'
''')
    heur.chmod(0o755)
    keep = base / "kept reports"
    command = [root / "calibration/run.sh", "--data", data, "--keep", keep, target, heur]

    def harness(arguments, expected, env=None):
        result = subprocess.run(list(map(str, arguments)), capture_output=True, text=True, env=env)
        assert result.returncode == expected, (result.returncode, result.stdout, result.stderr)
        return result

    harness(command + ["--sibling", sibling], 0)
    for revision in (first, second):
        assert json.loads((keep / f"report-{revision}.json").read_text())["schema_version"] == 2
    result = harness(command, 2)
    assert "../../sibling/lib" in result.stderr and "../sibling/lib" in result.stderr, result.stderr
    assert "Cargo.toml: path" in result.stderr and "--sibling" in result.stderr, result.stderr
    assert not result.stdout, result.stdout
    harness(command + ["--sibling", f"{sibling}@{sibling_rev}"], 0,
            dict(os.environ, EXPECT_PINNED="1"))
    # More than one repeatable sibling, including a path containing spaces.
    extra = base / "extra sibling"
    extra.mkdir()
    harness(command + ["--sibling", sibling, "--sibling", extra], 0)
    write(heur, '#!/bin/sh\necho "fixture scan exploded" >&2\nprintf "partial report"\nexit 1\n')
    result = harness(command + ["--sibling", sibling], 1)
    assert sorted((first, second))[0] in result.stderr, result.stderr
    assert "fixture scan exploded" in result.stderr and not result.stdout, result
    # Even a zero exit must not allow an empty or malformed report to be scored.
    write(heur, '#!/bin/sh\nprintf ""\n')
    result = harness(command + ["--sibling", sibling], 1)
    assert not result.stdout, result.stdout
    for repository in (target, sibling):
        listing = run("git", "-C", repository, "worktree", "list", "--porcelain")
        assert listing.count("worktree ") == 1, listing
print(f"calibration harness fixture: passed (Python {sys.version.split()[0]}, forced fallback={os.environ['HEUR_CALIBRATION_NO_TOMLLIB']})")
PY
done
