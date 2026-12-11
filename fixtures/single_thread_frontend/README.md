# HE1089 frontend regression

`verify.sh` scans a self-contained multi-file crate fixture (`fixtures/duplication_precision`)
under a 180-second timeout, both with default rustflags and with `-Zthreads=4`. It copies
the fixture's manifest and library sources into an isolated workspace under this fixture's
`target/` so Cargo never dirties the source fixture. All Cargo commands run offline. On
timeout or interruption, the verifier terminates the entire scan process group.

The existing two-crate `finding_identity` fixture supplies the findings check:
complete findings and coverage must match `-Zthreads=1` for `-Zthreads=4`,
`--jobs-frontend=4`, `--jobs-frontend=sync`, and automatic thread selection.
Explicit requests for four threads must produce exactly one override warning
per run despite multiple compiler invocations. Direct-driver and standalone
wrapper entry paths also receive smoke checks.

Historical reproduction on Linux with rustc 1.102.0-nightly (`5f4effd57`,
2026-11-13): the unmodified driver reached the then-present `sembed-rs` crate
and stayed idle with four threads waiting on futexes; the process group was
terminated after 180.01 seconds. The fixed driver's first default scan completed
in 5.64 seconds with two findings and one invocation; an explicit four-thread
request completed in 4.78 seconds with the same counts. After `sembed-rs` was
removed in `[[HE1110]]`, `verify.sh` switched its scan target to the
self-contained `fixtures/duplication_precision` crate while preserving the
`frontend_threads == 1` and override-warning invariants.

`scripts/gate` discovers this verifier through its existing `fixtures/*/verify.sh`
loop.
