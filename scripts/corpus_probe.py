"""Scan one corpus crate through the expectation harness and keep the raw report.

The harness's `scan()` is what makes a corpus probe trustworthy: a disposable copy of
the crate, the harness-owned doctrine files, a private `CARGO_TARGET_DIR`, and the
tuning environment scrubbed — so the only difference between two runs is the `heur`
binary under test.  It returns the *projection* though, and the projection drops
exactly the detail a probe needs: participant names, per-kind unit counts.

This module reuses that isolation and hands back the whole report, so a probe reads
names rather than totals.  A total cannot tell a correct reclassification from a wrong
one; the two real defects this crate's semantic filter has shipped were both found by
enumerating names (see `dump_duplication_participants.py`).

Not a test.  These are hand-run probes for when the filter or the blocking step is
being changed; anything they prove that should hold unattended belongs in the suite.
"""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "scripts" / "verify_corpus_expectations.py"


def load_harness():
    """Import the expectation harness as a module without installing it."""
    spec = importlib.util.spec_from_file_location("verify_corpus_expectations", HARNESS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def add_common_args(parser):
    parser.add_argument("crate", help="corpus crate, e.g. valid/tokio")
    parser.add_argument(
        "--heur-bin",
        type=Path,
        default=None,
        help="prebuilt heur to probe (default: build one, as the harness does)",
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=ROOT / ".." / "heuristic-rs-corpus",
        help="corpus repository (default: ../heuristic-rs-corpus relative to this repo)",
    )
    return parser


def scan_raw(args):
    """Return the full scan report for one crate, rather than the harness projection."""
    harness = load_harness()
    corpus = args.corpus.resolve()
    if not corpus.is_dir():
        raise RuntimeError("corpus repository not found: {}".format(corpus))
    binary = harness.build_heur(args.heur_bin)

    captured = {}
    real_extract = harness.extract

    def capture(report, crate, toolchain):
        captured.update(report)
        return real_extract(report, crate, toolchain)

    harness.extract = capture
    try:
        harness.scan(binary, corpus, args.crate, {"release": "corpus-probe"})
    finally:
        harness.extract = real_extract

    # A probe that observed nothing prints cleanly and reads as a result.  If the
    # harness ever stops routing through extract(), fail here rather than report zeroes.
    if not captured:
        raise RuntimeError("scan completed without a report: harness.extract was not called")
    return captured


def semantic(report):
    return report.get("metrics", {}).get("semantic", {})
