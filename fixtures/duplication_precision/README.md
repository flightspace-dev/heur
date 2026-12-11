# Duplication precision fixture

Run `bash fixtures/duplication_precision/verify.sh` after building `heur`.
No external crate dependencies are needed. Both compiler-wrapper scans use
`cargo +nightly check --offline --locked`, with separate target directories.

The verifier checks four independent cases:

- `dispatch.rs`: `count_routes` and `rotate_buffer` dispatch over the same
  twelve enum variants into different operations. They must stay separate.
  A library regression test clears only their parsed pattern metadata and
  confirms that ordinary lexical similarity restores the false positive.
- `dispatch.rs`: `repair_primary` and `repair_secondary` share both those
  variants and executable checkpoint arithmetic. They must remain clustered.
- `render.rs`: the two functions share fixture-defined scaffolding names.
  `.heur/domain.toml` removes those terms only for `src/render.rs`, keeping
  the functions separate. An isolated copy with only that filter removed
  must cluster them, proving that consumer config supplies the vocabulary.
- `authority.rs` and `adapter.rs`: identical translations have different
  configured peer classes. Their component must appear only in
  `metrics.semantic.cross_peer_class_clusters`, with no duplication
  refactoring reason on triage rows.

The configured and unconfigured scans must retain identical corpus counts
and file-level semantic metrics. Temporary source copies, build artifacts,
and report files are created inside this fixture and cleaned on exit.
