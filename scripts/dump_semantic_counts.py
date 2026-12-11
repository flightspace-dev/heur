#!/usr/bin/env python3
"""Dump one corpus crate's semantic unit counts, cluster tally and blocking disclosure.

The cheap first read when a filter or calibration change is meant to move a number:
run it against the old and the new binary and compare.  It answers *how much* moved.

It cannot answer whether what moved was the right thing — a wrongly-skipped production
function increments `skipped_test_function_units` exactly as a rightly-skipped test
does, so these totals balance either way.  Pair it with
`dump_duplication_participants.py`, which reads the names.

    scripts/dump_semantic_counts.py valid/tokio --heur-bin OLD
    scripts/dump_semantic_counts.py valid/tokio --heur-bin NEW
"""

import argparse
import json
import sys

import corpus_probe


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    corpus_probe.add_common_args(parser)
    args = parser.parse_args()

    try:
        sem = corpus_probe.semantic(corpus_probe.scan_raw(args))
    except (OSError, RuntimeError, KeyError, TypeError) as error:
        print("ERROR {}".format(error), file=sys.stderr)
        return 2

    print(
        json.dumps(
            {
                "crate": args.crate,
                "unit_counts": sem.get("unit_counts"),
                "clusters": len(sem.get("duplication_clusters", [])),
                "sprawl_files": len(sem.get("concept_sprawl", [])),
                # Absent when blocking never ran; an absent disclosure is not a zeroed one.
                "blocking": sem.get("duplication_blocking"),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
