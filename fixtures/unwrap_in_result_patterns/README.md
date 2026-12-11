# Unwrap precondition proofs (HE1078)

`./verify.sh` compiles offline through the real wrapper and compares every
unwrap finding's line against the `// report` markers. Unmarked unwraps must
be exempt; all marked controls must remain visible. The crate uses only the
serde dependencies already needed by heuristic-rs.

The HIR rules prove JSON object construction, Option/collection guards, and
literal-key membership in an immutable static/const table accessed through a
single-expression `iter().find(...)` function. Native `HashMap`/`BTreeMap`
lookups also qualify when an immutable static `LazyLock` is initialized from
literal pairs, directly or through a single-expression accessor. Unknown mutation, closures,
loops, unsafe code, custom serializers and container-level serde attributes
invalidate or prevent the relevant proof. A successful derived serialization
can prove an object shape; deriving Serialize does not prove that serialization
itself succeeds, because a field serializer can return an error.
