#!/usr/bin/env python3
"""Dump one corpus crate's RAW scan report, for checks the projection cannot make.

`verify_corpus_expectations.py` keeps only its projection, which is the right thing for a
regression baseline and the wrong thing for an audit: the per-file list, the participant names
and the unaggregated observations are exactly what an independent check needs, and exactly what
the projection drops.

Pairs with `independent_sloc_check.py`, which reads the report this writes.

    scripts/dump_raw_report.py <crate> <out.json> [--corpus PATH]
"""

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    crate, out = sys.argv[1], Path(sys.argv[2])
    corpus = Path(sys.argv[4]) if "--corpus" in sys.argv else ROOT / ".." / "heuristic-rs-corpus"

    spec = importlib.util.spec_from_file_location(
        "verify_corpus_expectations", ROOT / "scripts" / "verify_corpus_expectations.py"
    )
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)

    captured = {}
    real_extract = harness.extract

    def capture(report, crate_, toolchain):
        captured.update(report)
        return real_extract(report, crate_, toolchain)

    harness.extract = capture
    try:
        harness.scan(harness.build_heur(None), corpus.resolve(), crate, {"release": "raw-dump"})
    finally:
        harness.extract = real_extract

    # A run that captured nothing must not write an empty report and exit clean.
    if not captured:
        print("REFUSING: harness.extract was never called; nothing was captured", file=sys.stderr)
        return 2

    out.write_text(json.dumps(captured))
    per_file = captured.get("metrics", {}).get("per_file", [])
    print("wrote %s — %d findings, %d per_file entries" % (out, len(captured.get("findings", [])), len(per_file)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
