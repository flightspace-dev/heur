#!/usr/bin/env python3
"""Name every function a duplication cluster pairs, for one corpus crate.

Run this when the semantic filter, the blocking step or the clustering changes, and
read the names.  Both defects this area has shipped were invisible in the totals:

  * a 27-member "clone family" in ripgrep was `test_*` functions — the cluster count
    looked healthy, the names did not;
  * the `#[cfg(test)]` range scan deleted 41 *production* functions across fd, hyper
    and tokio — every one of them counted as a skipped test, so the conservation
    identity between `functions` and `skipped_test_function_units` balanced perfectly
    while production code was leaving every metric.

Diff two runs by name to see what a change actually moved:

    scripts/dump_duplication_participants.py valid/ripgrep --heur-bin OLD -o old.json
    scripts/dump_duplication_participants.py valid/ripgrep --heur-bin NEW -o new.json
    diff <(jq -r '.members[]' old.json) <(jq -r '.members[]' new.json)
"""

import argparse
import json
import sys
from pathlib import Path

import corpus_probe


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    corpus_probe.add_common_args(parser)
    parser.add_argument("-o", "--out", type=Path, default=None, help="write JSON here (default: stdout)")
    args = parser.parse_args()

    try:
        sem = corpus_probe.semantic(corpus_probe.scan_raw(args))
    except (OSError, RuntimeError, KeyError, TypeError) as error:
        print("ERROR {}".format(error), file=sys.stderr)
        return 2

    clusters = sem.get("duplication_clusters", [])
    members = sorted(
        "{}::{}@{}-{}".format(p["path"], p["function_name"], p["start_line"], p["end_line"])
        for c in clusters
        for p in c["participants"]
    )
    payload = {
        "crate": args.crate,
        "cluster_count": len(clusters),
        "participant_count": len(members),
        # Absent when the crate never reached the blocking step; absence is a state.
        "blocking": sem.get("duplication_blocking"),
        "clusters": [
            {
                "similarity": c["similarity"],
                "members": sorted("{}::{}".format(p["path"], p["function_name"]) for p in c["participants"]),
            }
            for c in clusters
        ],
        "members": members,
    }
    text = json.dumps(payload, indent=2)
    if args.out:
        args.out.write_text(text + "\n")
        print("{}: {} clusters, {} participants".format(args.out.name, len(clusters), len(members)))
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
