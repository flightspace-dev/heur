HE1081 exercises a module loaded by `#[path = "../../tests/support/helper.rs"]`
from `src/a/mod.rs`. The helper reads its parent's static once through an
imported short name and once through a module alias. It also defines and
references its own static through that alias.

Before the fix, the minimal parent-static case had 2 candidates, 2 resolved,
0 unresolved, no unresolved samples, and `tests/support/helper.rs` incorrectly
listed in `orphaned_files`.

Adding the helper-owned static, still before any production change, exposed the
false unresolved reference: 4 candidates, 3 resolved, 1 unresolved, with sample
`tests/support/helper.rs:18 app::helper::HELPER_CALLS`. The helper was orphaned,
and its static appeared twice: under `src/a/../../tests/support/helper.rs` in
the library target and under `tests/support/helper.rs` in a synthetic orphan
target. The latter pass lacks the parent's module/import graph.

The fixed expectation is 3 candidates, all resolved, 2 static findings, no
orphans, and normalized report paths. `verify.sh` builds offline with a fresh
target directory so an existing Cargo cache cannot hide the compiler pass.

This demonstrates the duplicate orphan-analysis cause; it does not establish
that all unresolved references in the external repository share that cause.
In particular, the unresolved sample here used the normalized orphan path,
whereas the reported external samples contained `..`.
