HE1081 reproduces thread-local state referenced from a sibling support module
through `use super::*`, including qualified paths inside `assert_eq!` arguments.
Both declarations use `pub(super)` and const block initializers.

Current main excludes cfg(test) support files from production global-state
metrics. The exact cfg-gated shape therefore reports 2 candidates, 2 resolved,
and 0 unresolved (the two references in app.rs) both before and after this fix.
The verifier also scans a copy with only the support module's cfg gate removed,
so those references reach the resolver. Before the fix this variant reported
6 candidates, 2 resolved, and 4 unresolved, all in tests/support/watcher.rs:
two `app::NAME` references and two incorrectly split bare names from macros.
After the fix it reports 6 candidates, 6 resolved, and 0 unresolved. Both
statics have fan-in from app::reload and watcher_tests::watcher.

The definition index already recognized these thread_local! statics and their
visibility. The resolver omitted glob imports when resolving module prefixes,
and the opaque macro token scanner split qualified paths into bare identifiers.
Unit tests additionally exercise the exact cfg-gated items directly, before
production file filtering.

Every newly generated `global_state.unresolved_samples` entry has a `reason`:

| Value | Meaning |
| --- | --- |
| `not-found` | Value lookup found no tracked definition or binding in the addressed module. |
| `outside-analyzed-crate` | An import or module prefix leaves the analyzed module graph; external crates and missing module sources cannot be resolved here. |
| `import-cycle` | Import traversal revisited the same module/name without reaching a definition. |
| `ambiguous-glob` | Multiple glob imports provide different modules for a qualified path prefix. |

These are resolution outcomes, not guesses about arbitrary macro expansion.
This source analyzer understands thread_local! and lazy_static! declarations;
it does not expand arbitrary macros. As before, only references whose lookup
chain mentions a tracked static name count as candidates. Legacy reports with
no reason still deserialize with an empty string. The former 20-entry sample
cap is removed, so every unresolved candidate is listed, including across
targets and orphan analyses. This can increase report size for unresolved-heavy
repositories. Paths retain round 1's lexical normalization.
