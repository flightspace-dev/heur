# HE1069 investigation

These are standalone probe crates, outside heuristic-rs's workspace and fixture gate.
Nothing registers a lint or changes a metric. The conclusions and all 138 manual
candidate grades are archived with the historical `HE1069` probe notes.

From the repository root, run:

```sh
sh probes/HE1069/run.sh
. probes/HE1069/env.sh
python3 probes/HE1069/run_gate.py
```

Requirements: the repository's installed nightly/rustc-dev components, Python 3,
GNU `timeout`, and the already populated Cargo registry cache. `run.sh` copies that
cache into the ignored `.work/cargo/` directory before setting `CARGO_HOME`.
All Cargo operations use offline mode. Historical evidence in `held-out.json`
was captured before `sembed-rs` was removed in `[[HE1110]]`; `run.sh` now scans
root `src/` only and `scripts/gate` no longer builds `sembed-rs`.

`run.sh` regenerates the 10/50/200-site dilution functions, builds heur, and scans
`repros/` from its own directory (source paths in assurance are relative to the
scan's working directory). Every scan uses `RUSTFLAGS=-Zthreads=1`, an equivalent
encoded flag, and a 180-second timeout with a five-second kill grace. A failure
stops the script. `repros/src/lib.rs` has all nine enclosing functions; 02, 04,
and 06 contain multiple collapse operations. The SQLite statements use real
rusqlite types; the store and network wrappers are std-only stubs. The 07 JSON
parser is replaced by a std integer parser, and 09's warning by `eprintln!`.
Those substitutions preserve the classifier's AST shapes, not domain behavior.

The gate runner invokes the exact `sh scripts/gate`. Its small Cargo wrapper
preserves fixture-specific lint/cfg flags and appends `-Zthreads=1`; encoded flags
are unset there so they cannot mask fixture overrides. The runner observes every
descendant `heur scan` and terminates the process group if one runs over 180
seconds. It also caps the entire gate at 1800 seconds. This Linux-only monitor
writes the exit code and timeout reason to `evidence/gate.json`, with full output
in `.work/gate.log`. Fixtures can leave `.scratch-lane/` outputs in the root;
these are generated gate reports, not part of this probe's deliverables.

`detector/` is a throwaway syn visitor. It emits all no-argument `.ok()` calls,
success-only `if let`, success `let-else` with a silent failure branch, and
success/fallback matches with a silent failure branch. `Err(...)`, panic, and
common log/print macros reject the latter branches. A `?` in a fallback does not
prove handling of the original error (01 demonstrates that). The visitor skips
`#[test]` functions and `#[cfg(test)]` modules, ignores string/comment contents,
and does not expand macros, resolve types, or trace callback effects. It never
matches a project path, receiver name, SQL name, or consuming-project concept.

The candidate list deliberately precedes manual checks for I/O provenance,
absence semantics, and error observability. It is not a production B detector.
The one adjustment from the initial prototype was to retain matches whose
fallback contains `?`, based on positive control 01; the held-out candidate list
was unchanged. No filtering was tuned against held-out grades.

Committed evidence:

- `repros.json`: selected raw function counts, every site finding in the nine
  reproductions, dilution controls, hotspot order, compiler version, and hashes.
- `held-out.json`: historical 2026-11 snapshot of every candidate from root
  `src/` and the then-present `sembed-rs` Rust files (`122` files parsed;
  `sembed-rs` was subsequently removed in `[[HE1110]]`). Test items
  are excluded; no features are compiled for this source traversal.
- `positive-controls.json`: all emitted candidates on the reproductions; the
  eight silent shapes are present and the logged ninth shape is excluded.
- `grades.tsv`: exact-site manual grades and one-clause code reasons.
- `precision.json`: the checked TP/FP tally.
- `gate.json`: successful final gate result; `gate-first-attempt.json` records
  the discarded harness attempt whose encoded flags hid fixture lint flags.

`python3 probes/HE1069/summarize.py` checks that the grades still match each
candidate's path, line, column, owner, shape, and producer expression. Source
changes require another manual review; the script never assigns new grades.
It regenerates the compact evidence and a Markdown candidate table in `.work/`.
The complete transient scan JSON and build/scan logs are also under `.work/`.
