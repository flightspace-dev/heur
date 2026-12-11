"""An INDEPENDENT cloc-style Rust SLOC counter, written to disagree with this crate.

WHY THIS EXISTS. `corpus/expectations/*.json` is generated from `heur`'s own output by
`verify_corpus_expectations.py --update`, so a passing harness proves STABILITY, never
CORRECTNESS: no external source constrains any recorded value, and every guard in that harness
checks the SHAPE of a change rather than the truth of a number. An audit of that harness
(HE989) found the expectations had twice pinned a defect, both times caught by a person reading
values rather than by the harness.

`sloc_scanned` is the one pinned field for which an external check is possible at all. This is
that check. It shares no code with `src/sloc.rs` deliberately — the point is a second
implementation, not a second call.

WHAT IT CHECKS, AND WHAT IT DOES NOT. It reads the tool's own per-file list from a report, so
file SELECTION is taken as given and only COUNTING is tested. A mismatch here is a counting
defect, not a disagreement about which files belong.

RESULT AT THE TIME OF WRITING (2026-09-20, `heur` at 4e36d01): exact agreement on fd,
mini-redis, thiserror, hyper and clap; ripgrep agrees to within 1 line in 31,535.

A CAUTION WORTH KEEPING. The first version of this counter reported ripgrep 4,543 lines short
and looked like a 14% defect in the tool. The defect was here: `crates/core/flags/defs.rs`
holds 19 multi-line raw strings of help text containing `//`, and this counter had no
raw-string support. An external oracle is only worth what its own validation is worth, which is
why `--selftest` exists and why it covers nested block comments, `//` and `/*` inside strings,
raw strings, and a line that both closes a raw string and carries code.

    scripts/independent_sloc_check.py --selftest
    scripts/independent_sloc_check.py <report.json> <crate-root>
"""

import json
import sys
from pathlib import Path


def count_sloc(text: str) -> int:
    """Lines containing at least one code character, cloc-style."""
    sloc = 0
    depth = 0
    raw_open = None  # nested block-comment depth
    for raw in text.splitlines():
        line = raw.strip()
        already_counted = False
        if raw_open is not None:
            close = '"' + "#" * raw_open
            end = line.find(close)
            sloc += 1
            already_counted = True
            if end == -1:
                continue
            raw_open = None
            line = line[end + len(close):]
            if not line.strip():
                continue
        if not line and depth == 0:
            continue
        i = 0
        saw_code = False
        in_str = False
        str_delim = ""
        while i < len(line):
            two = line[i : i + 2]
            if depth > 0:
                if two == "/*":
                    depth += 1
                    i += 2
                    continue
                if two == "*/":
                    depth -= 1
                    i += 2
                    continue
                i += 1
                continue
            if in_str:
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == str_delim:
                    in_str = False
                i += 1
                continue
            if two == "//":
                break  # rest of line is comment
            if two == "/*":
                depth += 1
                i += 2
                continue
            # Raw strings: r"..." / r#"..."# / r##"..."##. Their contents are
            # code, not comment, and they routinely contain `//` and `/*`.
            # Missing this undercounted ripgrep's flags/defs.rs by 4,542 lines
            # and briefly looked like a defect in the tool.
            if line[i] == "r":
                j = i + 1
                while j < len(line) and line[j] == "#":
                    j += 1
                if j < len(line) and line[j] == '"':
                    hashes = j - i - 1
                    close = '"' + "#" * hashes
                    end = line.find(close, j + 1)
                    saw_code = True
                    if end == -1:
                        raw_open = hashes
                        i = len(line)
                    else:
                        i = end + len(close)
                    continue
            if line[i] in "\"'":
                in_str = True
                str_delim = line[i]
                saw_code = True
                i += 1
                continue
            if not line[i].isspace():
                saw_code = True
            i += 1
        if saw_code and not already_counted:
            sloc += 1
    return sloc


SELFTEST_CASES = [
    ("blank and comment only", "\n// just a comment\n\n/* block */\n", 0),
    ("code plus trailing comment", "let x = 1; // note\n", 1),
    ("nested block comment", "/* outer /* inner */ still */\nlet y = 2;\n", 1),
    ("slashes inside a string", 'let s = "http://x";\n', 1),
    ("block comment opener in a string", 'let s = "/*";\nlet z = 3;\n', 2),
    ("multiline block comment", "/*\n a\n b\n*/\nlet w = 4;\n", 1),
    ("raw string on one line", 'let s = r#"a // b"#;\n', 1),
    ("raw string across lines", 'let s = r#"\nhttp://x\n"#;\n', 3),
]


def selftest() -> int:
    """The cases where a naive counter and a careful one diverge.

    Ripgrep's defs.rs is why the raw-string cases are here: without them this
    counter under-counted it by 4,542 lines and the tool looked wrong.
    """
    failed = 0
    for name, src, want in SELFTEST_CASES:
        got = count_sloc(src)
        ok = got == want
        failed += not ok
        print("  %s %-36s want=%s got=%s" % ("ok  " if ok else "FAIL", name, want, got))
    if failed:
        print("\n%d case(s) failed — this counter's agreement with the tool would prove nothing" % failed)
        return 1
    print("\nself-test passed: %d cases, counter discriminates" % len(SELFTEST_CASES))
    return 0


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--selftest":
        return selftest()
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    report = json.load(open(sys.argv[1]))
    per_file = report.get("metrics", {}).get("per_file", [])
    root = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(".")
    if not per_file:
        print("REFUSING: report carries no per_file list — nothing to check", file=sys.stderr)
        return 2

    checked = mismatched = missing = 0
    tool_total = mine_total = 0
    rows = []
    for entry in per_file:
        rel = entry.get("path")
        tool = entry.get("sloc")
        if rel is None or tool is None:
            continue
        path = root / rel
        if not path.is_file():
            missing += 1
            continue
        mine = count_sloc(path.read_text(errors="replace"))
        checked += 1
        tool_total += tool
        mine_total += mine
        if mine != tool:
            mismatched += 1
            rows.append((abs(mine - tool), rel, tool, mine))

    # A run that checked nothing must not print a clean result.
    if checked == 0:
        print("REFUSING: 0 files checked — the probe measured nothing", file=sys.stderr)
        return 2

    rows.sort(reverse=True)
    for delta, rel, tool, mine in rows[:12]:
        print("  %-52s tool=%-7s independent=%-7s delta=%s" % (rel[-52:], tool, mine, mine - tool))
    print()
    print("files checked      %d  (missing on disk: %d)" % (checked, missing))
    print("files disagreeing  %d  (%.1f%%)" % (mismatched, 100.0 * mismatched / checked))
    print("tool total         %d" % tool_total)
    print("independent total  %d  (delta %+d)" % (mine_total, mine_total - tool_total))
    return 0


if __name__ == "__main__":
    sys.exit(main())
