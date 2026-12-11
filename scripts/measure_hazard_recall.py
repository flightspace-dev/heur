#!/usr/bin/env python3
"""Measure source-shape recall for the two heuristic-rs hazard lints.

The source census is deliberately independent of `heur`: it masks Rust
comments and literals, discovers function bodies by balanced delimiters, and
then searches those bodies for the lint's source spellings.  A report produced
separately by `heur scan --format json` is used only for the final comparison.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess


METHOD_RE = re.compile(r"\.\s*(unwrap|expect)\s*\(")
TO_STR_RE = re.compile(r"\.\s*to_str\s*\(\s*\)\s*\.\s*(unwrap|expect)\s*\(")
LOSSY_RE = re.compile(r"\.\s*to_string_lossy\s*\(")
DISPLAY_RE = re.compile(r"\.\s*display\s*\(\s*\)\s*\.\s*to_string\s*\(")
FN_RE = re.compile(r"\bfn\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)")
CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\([^\]]*\btest\b[^\]]*\)\s*\]", re.S)

IDENTITY_TARGET_PARTS = {
    "cache",
    "dir",
    "directory",
    "exe",
    "file",
    "filename",
    "id",
    "identity",
    "key",
    "path",
    "root",
}
PRESENTATION_RE = re.compile(
    r"(?:"
    r"\b(?:e?println|format|json|write|writeln)!"
    r"|\b(?:debug|error|info|trace|warn)!"
    r"|\b(?:anyhow|bail|ensure)!"
    r"|\b(?:diagnostic|message|stderr|stdout)\b"
    r"|\.(?:errors|warnings)\s*\.\s*push\s*\("
    r")"
)

CLASSIFICATION_RULES = {
    "stored_identity_or_path": (
        "hazard_candidate",
        "lossy string is assigned to an identity-, cache-, file-, or path-named target",
    ),
    "stored_identity_or_path_collection": (
        "hazard_candidate",
        "lossy string is inserted into an identity-, cache-, file-, or path-named collection",
    ),
    "presentation_or_diagnostic": (
        "inert_presentation_or_diagnostic",
        "conversion occurs in formatting, logging, diagnostic, or report-output context",
    ),
    "unresolved_call_site": (
        "unresolved",
        "call-site syntax does not establish storage identity/path use or presentation-only use",
    ),
}


def run(*args: str, cwd: Path) -> str:
    return subprocess.run(args, cwd=cwd, text=True, check=True, capture_output=True).stdout.strip()


def git_identity(tree: Path) -> tuple[str, str]:
    head = run("git", "rev-parse", "HEAD", cwd=tree)
    dirty = "dirty" if run("git", "status", "--porcelain", "--untracked-files=normal", cwd=tree) else "clean"
    return head, dirty


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def mask_rust_noise(source: str) -> str:
    """Replace comments and literals with spaces while retaining newlines."""
    chars = list(source)
    n = len(source)
    i = 0

    def blank(start: int, end: int) -> None:
        for j in range(start, end):
            if chars[j] != "\n":
                chars[j] = " "

    while i < n:
        if source.startswith("//", i):
            end = source.find("\n", i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
        elif source.startswith("/*", i):
            start, depth = i, 1
            i += 2
            while i < n and depth:
                if source.startswith("/*", i):
                    depth += 1
                    i += 2
                elif source.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            blank(start, i)
        elif source[i] == "r" and i + 1 < n and source[i + 1] in {'"', '#'}:
            match = re.match(r'r(#{0,255})"', source[i:])
            if not match:
                i += 1
                continue
            hashes = match.group(1)
            start = i
            i += match.end()
            end_marker = '"' + hashes
            end = source.find(end_marker, i)
            i = n if end < 0 else end + len(end_marker)
            blank(start, i)
        elif source[i] == '"':
            start = i
            i += 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                elif source[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
            blank(start, min(i, n))
        elif source[i] == "'":
            # Lifetimes have no closing apostrophe. Only mask a plausible char
            # literal, including escaped characters.
            end = i + 2
            if i + 1 < n and source[i + 1] == "\\":
                end = i + 3
                while end < n and source[end] != "'" and end - i < 10:
                    end += 1
            if end < n and source[end] == "'":
                blank(i, end + 1)
                i = end + 1
            else:
                i += 1
        else:
            i += 1
    return "".join(chars)


def brace_pairs(code: str) -> dict[int, int]:
    stack: list[int] = []
    pairs: dict[int, int] = {}
    for i, char in enumerate(code):
        if char == "{":
            stack.append(i)
        elif char == "}" and stack:
            pairs[stack.pop()] = i
    return pairs


def line_at(source: str, offset: int) -> int:
    return source.count("\n", 0, offset) + 1


def statement_context(code: str, offset: int, limit: int = 1200) -> tuple[str, int]:
    """Return a bounded syntactic call-site context and relative offset.

    Semicolons alone are not statement boundaries for match arms, block
    expressions, or expression-bodied closures.  Bound those constructs too so
    syntax in a sibling expression cannot classify the current conversion.
    """
    floor = max(0, offset - limit)
    ceiling = min(len(code), offset + limit)
    start = code.rfind(";", floor, offset)
    start = floor if start < 0 else start + 1
    end = code.find(";", offset, ceiling)
    end = ceiling if end < 0 else end + 1

    braces = brace_pairs(code)
    open_braces: list[int] = []
    for index in range(floor, offset):
        if code[index] == "{":
            open_braces.append(index)
        elif code[index] == "}" and open_braces:
            open_braces.pop()
    if open_braces:
        brace = open_braces[-1]
        start = max(start, brace + 1)
        end = min(end, braces.get(brace, ceiling))

    # A match arm has no required semicolon. Keep the arm body, but exclude
    # sibling arms at the same delimiter depth.
    arrow = code.rfind("=>", start, offset)
    if arrow >= 0:
        depth = delimiter_depth(code, arrow)
        start = arrow + 2
        end = min(end, separator_at_depth(code, offset, end, depth, {","}))

    # Likewise, an expression-bodied closure ends at its enclosing delimiter,
    # not at the next semicolon in the containing statement.
    closures = list(re.finditer(r"(?:\bmove\s+)?\|[^|{}\n]*\|", code[start:offset]))
    for closure in reversed(closures):
        closure_end = start + closure.end()
        depth = delimiter_depth(code, closure_end)
        # A syntactically later closure may already have ended. Only use a
        # closure boundary when its expression still contains the target.
        if separator_at_depth(
            code, closure_end, offset, depth, {",", ")", "]", "}"}
        ) == offset:
            start = closure_end
            end = min(
                end,
                separator_at_depth(code, offset, end, depth, {",", ")", "]", "}"}),
            )
            break

    return code[start:end], offset - start


def delimiter_depth(code: str, end: int) -> int:
    """Return aggregate (), [], and {} nesting immediately before ``end``."""
    depth = 0
    for char in code[:end]:
        if char in "([{":
            depth += 1
        elif char in ")]}" and depth:
            depth -= 1
    return depth


def separator_at_depth(
    code: str, start: int, end: int, depth: int, separators: set[str]
) -> int:
    """Find the first separator reached at or outside the given nesting depth."""
    current = delimiter_depth(code, start)
    for index in range(start, end):
        char = code[index]
        if char in "([{":
            current += 1
        elif char in ")]}":
            current -= 1
            if char in separators and current < depth:
                return index
        elif char in separators and current == depth:
            return index
    return end


def identifier_parts(name: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()))


def identity_named(name: str) -> bool:
    parts = identifier_parts(name)
    singularized = {
        part[:-3] + "y" if part.endswith("ies") else part[:-1]
        for part in parts
        if part.endswith("s") and len(part) > 1
    }
    return bool((parts | singularized) & IDENTITY_TARGET_PARTS)


def classify_alternative(code: str, offset: int) -> tuple[str, str, str]:
    """Approximately classify a conversion from its immediate source context.

    This intentionally reports an unresolved class instead of guessing when a
    local syntactic use does not encode the later data flow.
    """
    context, relative = statement_context(code, offset)
    prefix = context[:relative]

    assignments = re.findall(
        r"(?<![=!<>])\b([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*=(?!=)",
        prefix,
    )
    if assignments:
        target = re.sub(r"\s+", "", assignments[-1])
        if identity_named(target):
            verdict, reason = CLASSIFICATION_RULES["stored_identity_or_path"]
            return verdict, "stored_identity_or_path", f"{reason}: {target}"

    collection_calls = re.findall(
        r"\b([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)"
        r"\s*\.\s*(?:entry|insert|push)\s*\(",
        prefix,
    )
    if collection_calls:
        target = re.sub(r"\s+", "", collection_calls[-1])
        if identity_named(target):
            verdict, reason = CLASSIFICATION_RULES["stored_identity_or_path_collection"]
            return verdict, "stored_identity_or_path_collection", f"{reason}: {target}"

    if PRESENTATION_RE.search(context):
        verdict, reason = CLASSIFICATION_RULES["presentation_or_diagnostic"]
        return verdict, "presentation_or_diagnostic", reason

    verdict, reason = CLASSIFICATION_RULES["unresolved_call_site"]
    return verdict, "unresolved_call_site", reason


def path_is_test(relative: Path) -> bool:
    parts = relative.parts
    if any(part in {"tests", "test", "examples", "benches"} for part in parts[:-1]):
        return True
    stem = relative.stem
    return stem in {"test", "tests"} or stem.endswith(("_test", "_tests"))


def cfg_test_ranges(code: str, pairs: dict[int, int]) -> list[tuple[int, int]]:
    ranges = []
    for attr in CFG_TEST_RE.finditer(code):
        brace = code.find("{", attr.end())
        semi = code.find(";", attr.end())
        if brace >= 0 and (semi < 0 or brace < semi) and brace in pairs:
            ranges.append((attr.start(), pairs[brace] + 1))
        elif semi >= 0:
            ranges.append((attr.start(), semi + 1))
    return ranges


def in_ranges(offset: int, ranges: list[tuple[int, int]]) -> bool:
    return any(start <= offset < end for start, end in ranges)


def function_records(source: str, code: str, pairs: dict[int, int]):
    records = []
    for match in FN_RE.finditer(code):
        brace = code.find("{", match.end())
        semi = code.find(";", match.end())
        if brace < 0 or (semi >= 0 and semi < brace) or brace not in pairs:
            continue
        signature = code[match.end():brace]
        arrow = signature.find("->")
        returns_result = arrow >= 0 and re.search(r"(?:^|[^A-Za-z0-9_])Result\s*<", signature[arrow + 2:]) is not None
        records.append({"name": match.group(1), "start": match.start(), "body": brace, "end": pairs[brace] + 1, "result": returns_result})
    return records


def site(path: Path, source: str, offset: int, kind: str, eligible: bool, owner: str | None = None):
    return {"path": path.as_posix(), "line": line_at(source, offset), "kind": kind, "eligible": eligible, "owner": owner}


def census(workspace: Path):
    unwrap_sites, path_sites, alternatives = [], [], []
    files = 0
    for absolute in sorted(workspace.rglob("*.rs")):
        if any(part in {"target", ".git", ".heur"} for part in absolute.parts):
            continue
        relative = absolute.relative_to(workspace)
        source = absolute.read_text(errors="replace")
        code = mask_rust_noise(source)
        pairs = brace_pairs(code)
        excluded = cfg_test_ranges(code, pairs)
        file_test = path_is_test(relative)
        functions = function_records(source, code, pairs)
        files += 1

        # Assign each unwrap/expect to the innermost Result-returning function.
        for match in METHOD_RE.finditer(code):
            owners = [f for f in functions if f["result"] and f["body"] < match.start() < f["end"]]
            if not owners:
                continue
            owner = min(owners, key=lambda f: f["end"] - f["body"])
            eligible = not file_test and not in_ranges(match.start(), excluded) and not in_ranges(owner["start"], excluded)
            unwrap_sites.append(site(relative, source, match.start(), match.group(1), eligible, owner["name"]))

        for match in TO_STR_RE.finditer(code):
            eligible = not file_test and not in_ranges(match.start(), excluded)
            path_sites.append(site(relative, source, match.start(), "to_str_" + match.group(1), eligible))
        for regex, kind in ((LOSSY_RE, "to_string_lossy"), (DISPLAY_RE, "display_to_string")):
            for match in regex.finditer(code):
                eligible = not file_test and not in_ranges(match.start(), excluded)
                row = site(relative, source, match.start(), kind, eligible)
                verdict, rule, reason = classify_alternative(code, match.start())
                row.update({"classification": verdict, "rule": rule, "reason": reason})
                alternatives.append(row)
    return files, unwrap_sites, path_sites, alternatives


def report_rows(report: dict, lint: str):
    return [f for f in report["findings"] if f["lint"] == lint]


def finding_method(finding: dict) -> str:
    snippet = finding.get("snippet", "")
    if re.search(r"\.\s*expect\s*\(", snippet):
        return "expect"
    return "unwrap"


def match_unwrap(sites: list[dict], findings: list[dict]):
    unmatched = set(range(len(sites)))
    matched = []
    extras = []
    for finding in findings:
        owner = finding.get("enclosing_owner", {}).get("path", "").split("::")[-1]
        method = finding_method(finding)
        candidates = [
            i
            for i in unmatched
            if sites[i]["path"] == finding["path"]
            and sites[i]["owner"] == owner
            and sites[i]["kind"] == method
            and abs(sites[i]["line"] - finding["line"]) <= 8
        ]
        if not candidates:
            extras.append(finding)
            continue
        chosen = min(candidates, key=lambda i: abs(sites[i]["line"] - finding["line"]))
        unmatched.remove(chosen)
        matched.append(chosen)
    return matched, sorted(unmatched), extras


def match_path(sites: list[dict], findings: list[dict]):
    unmatched = set(range(len(sites)))
    matched = []
    extras = []
    for finding in findings:
        candidates = [i for i in unmatched if sites[i]["path"] == finding["path"] and abs(sites[i]["line"] - finding["line"]) <= 8]
        if not candidates:
            extras.append(finding)
            continue
        chosen = min(candidates, key=lambda i: abs(sites[i]["line"] - finding["line"]))
        unmatched.remove(chosen)
        matched.append(chosen)
    return matched, sorted(unmatched), extras


def print_group(label: str, sites: list[dict], findings: list[dict], matcher) -> None:
    eligible = [site for site in sites if site["eligible"]]
    matched, missed, extras = matcher(eligible, findings)
    print(
        f"{label}: reported={len(matched)}/{len(eligible)} eligible source sites "
        f"basis=mechanical_source_report_match; report_findings={len(findings)}/{len(findings)}"
    )
    for index in missed:
        row = eligible[index]
        print(f"  MISS {row['path']}:{row['line']} {row['kind']} owner={row.get('owner') or '-'}")
    for finding in extras:
        print(f"  EXTRA {finding['path']}:{finding['line']} owner={finding.get('enclosing_owner', {}).get('path', '-')}")
    excluded = [site for site in sites if not site["eligible"]]
    print(
        f"  excluded_test_example_cfg_test={len(excluded)}/{len(sites)} source sites "
        "basis=mechanical_path_and_cfg_filter"
    )


def print_alternatives(alternatives: list[dict]) -> None:
    eligible = [row for row in alternatives if row["eligible"]]
    counts = Counter(row["classification"] for row in eligible)
    print(
        f"alternative_shapes: classified={len(eligible)}/{len(eligible)} eligible production sites "
        "basis=mechanical_call_site_context"
    )
    for verdict in ("hazard_candidate", "inert_presentation_or_diagnostic", "unresolved"):
        print(
            f"  classification={verdict} count={counts[verdict]}/{len(eligible)} "
            "basis=mechanical_call_site_context"
        )
    for kind in ("to_string_lossy", "display_to_string"):
        rows = [row for row in eligible if row["kind"] == kind]
        print(
            f"{kind}: enumerated={len(rows)}/{len(eligible)} eligible alternative-shape sites "
            "basis=mechanical_source_enumeration"
        )
        for row in rows:
            print(
                f"  SITE {row['path']}:{row['line']} classification={row['classification']} "
                f"rule={row['rule']} reason={row['reason']} basis=mechanical"
            )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--heur-bin", required=True, type=Path)
    parser.add_argument("--heur-tree", required=True, type=Path)
    args = parser.parse_args()

    workspace = args.workspace.resolve()
    binary = args.heur_bin.resolve()
    report = json.loads(args.report.read_text())
    workspace_head, workspace_dirty = git_identity(workspace)
    heur_head, heur_dirty = git_identity(args.heur_tree.resolve())
    stat = binary.stat()
    print("PROVENANCE")
    print(f"  heur_binary={binary}")
    print(f"  heur_binary_mtime_ns={stat.st_mtime_ns}")
    print(f"  heur_binary_sha256={sha256(binary)}")
    print(f"  heur_tree_head={heur_head} heur_tree_state={heur_dirty}")
    print(f"  workspace_head={workspace_head} workspace_state={workspace_dirty}")
    print(f"  report_run_id={report.get('run_id', '-')}")

    files, unwrap_sites, path_sites, alternatives = census(workspace)
    print(f"CENSUS rust_files={files}/{files} discovered_rust_files basis=mechanical_source_enumeration")
    print_group("unwrap_in_result_fn", unwrap_sites, report_rows(report, "unwrap_in_result_fn"), match_unwrap)
    print_group("path_to_str_unwrap", path_sites, report_rows(report, "path_to_str_unwrap"), match_path)
    print_alternatives(alternatives)


if __name__ == "__main__":
    main()
