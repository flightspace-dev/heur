//! Finding ID + reconciliation-key computation.
//!
//! IDs are derived from `lint + crate_name + target_kind + enclosing_owner +
//! structural ordinal`. They are NOT content hashes — snippet churn on small
//! edits must not invalidate a baseline entry. Reconciliation keys are a set
//! of weaker fingerprints that baseline-merge consults when the primary ID
//! has changed.

use super::finding::{EnclosingOwner, Finding, FindingDraft};
use std::collections::BTreeMap;

/// Physical source-position identity of a finding within a single crate and
/// compilation target:
/// `(crate_name, target_kind, lint_name, normalized_path, span.start, span.end)`.
///
/// Cross-crate (`crate_a` vs `crate_b`) and cross-target (`lib` vs `bin` vs
/// `test` vs `example` vs `bench`) findings have distinct `(crate_name,
/// target_kind)` pairs and remain distinct. Within a single `(crate_name,
/// target_kind)`, a physical source span is one source site even if reached
/// through multiple `#[path = "..."]` module inclusions or nested HIR walks.
pub type FindingSiteKey = (
    Option<String>,
    Option<String>,
    String,
    String,
    (u32, u32),
    (u32, u32),
);

/// Compute the within-crate/target source-position key for a [`Finding`].
pub fn finding_site_key(f: &Finding) -> FindingSiteKey {
    (
        f.crate_name.clone(),
        f.target_kind.clone(),
        f.lint.0.clone(),
        crate::path_identity::normalize(&f.path),
        f.span.start,
        f.span.end,
    )
}

fn owner_sort_key(f: &Finding) -> &str {
    f.enclosing_owner
        .as_ref()
        .map(EnclosingOwner::path_str)
        .unwrap_or("")
}

/// Merge `other` into `canonical` when both represent the same
/// [`FindingSiteKey`].
///
/// Picks the canonical primary finding deterministically by lexicographically
/// smallest `(enclosing_owner_path, id)` and merges all `reconciliation_keys`
/// (with the canonical owner's `:owner` key first, followed by sorted
/// alternate `:owner` keys and deduplicated non-`:owner` keys) so baseline
/// entries recorded under any module's owner path still reconcile.
pub fn merge_same_site_finding(canonical: &mut Finding, other: Finding) {
    let replace_primary = (owner_sort_key(&other), other.id.as_str())
        < (owner_sort_key(canonical), canonical.id.as_str());
    let loser = if replace_primary {
        std::mem::replace(canonical, other)
    } else {
        other
    };

    let mut owner_keys = Vec::new();
    let mut non_owner_keys = Vec::new();
    let mut primary_owner_key: Option<String> = None;

    for raw in canonical
        .reconciliation_keys
        .iter()
        .chain(loser.reconciliation_keys.iter())
    {
        let k = crate::path_identity::normalize_reconciliation_key(raw);
        if k.ends_with(":owner") {
            if primary_owner_key.is_none()
                && canonical
                    .reconciliation_keys
                    .iter()
                    .any(|wk| crate::path_identity::normalize_reconciliation_key(wk) == k)
            {
                primary_owner_key = Some(k.clone());
            }
            if !owner_keys.contains(&k) {
                owner_keys.push(k);
            }
        } else if !non_owner_keys.contains(&k) {
            non_owner_keys.push(k);
        }
    }

    owner_keys.sort();
    let mut merged_keys = Vec::with_capacity(owner_keys.len() + non_owner_keys.len());
    if let Some(primary) = primary_owner_key {
        merged_keys.push(primary.clone());
        for k in owner_keys {
            if k != primary {
                merged_keys.push(k);
            }
        }
    } else {
        merged_keys.extend(owner_keys);
    }
    merged_keys.extend(non_owner_keys);

    canonical.reconciliation_keys = merged_keys;
    canonical.path = crate::path_identity::normalize(&canonical.path);
}

/// Collapse duplicate findings that share a [`FindingSiteKey`], preserving
/// first-seen position and merging reconciliation keys across all owners that
/// reached the same physical source span.
pub fn dedup_findings_by_source_pos(findings: &mut Vec<Finding>) {
    let mut index_by_site: BTreeMap<FindingSiteKey, usize> = BTreeMap::new();
    let mut out: Vec<Finding> = Vec::with_capacity(findings.len());
    for mut f in std::mem::take(findings) {
        f.path = crate::path_identity::normalize(&f.path);
        let key = finding_site_key(&f);
        if let Some(&idx) = index_by_site.get(&key) {
            merge_same_site_finding(&mut out[idx], f);
        } else {
            let idx = out.len();
            index_by_site.insert(key, idx);
            out.push(f);
        }
    }
    *findings = out;
}

/// Build the primary stable ID for a draft at a given structural ordinal.
///
/// Shape: `F-{lint}-{crate_name}-{target_kind}-{owner_path}-ctx{ordinal}`.
///
/// `ordinal` is expected to be the structural ordinal within the enclosing
/// owner — same `(lint, owner)` pair on two consecutive findings must yield
/// distinct ordinals so two `.unwrap()` sites in the same fn do not collide.
pub fn compute_finding_id(
    draft: &FindingDraft,
    crate_name: &str,
    target_kind: &str,
    ordinal: usize,
) -> String {
    let lint = &draft.lint.0;
    let owner = draft
        .enclosing_owner
        .as_ref()
        .map(EnclosingOwner::path_str)
        .unwrap_or("<none>");
    format!("F-{lint}-{crate_name}-{target_kind}-{owner}-ctx{ordinal}")
}

/// Produce a small set of reconciliation keys ranked from most-specific to
/// least-specific. Baseline merge walks this list after a primary-ID miss.
/// Keys are intentionally lossy so they survive plausible refactors, but
/// they must still be specific enough to not collide with unrelated
/// findings of the same lint.
///
/// Deliberate policy: we do NOT emit a `batch:<key>` reconciliation key.
/// Batch keys group findings by *remediation strategy* (e.g. every
/// `.unwrap()` in an io-Result fn shares `unwrap-qmark:io_result`), which
/// is exactly the wrong granularity for identity matching — every new
/// finding in a batch would reconcile to an arbitrary existing baseline
/// entry in the same batch. Batch grouping still happens downstream via
/// `Finding.batch_key`; reconciliation just doesn't use it.
pub fn reconciliation_keys(
    draft: &FindingDraft,
    crate_name: &str,
    target_kind: &str,
    path: &str,
    line: u32,
) -> Vec<String> {
    let mut keys = Vec::new();
    let lint = &draft.lint.0;
    if let Some(owner) = draft.enclosing_owner.as_ref() {
        keys.push(format!(
            "rk:v3:{lint}:{crate_name}:{target_kind}:{}:owner",
            owner.path_str()
        ));
    }
    let path = crate::path_identity::normalize(path);
    keys.push(format!("rk:v1:{lint}:{path}:{line}"));
    keys
}

#[cfg(test)]
mod tests {
    use super::super::finding::{
        Axis, EnclosingOwner, Finding, FindingDraft, LintName, Severity, SpanRange, VisibilityKind,
    };
    use super::*;

    fn sample_finding(
        crate_name: &str,
        target_kind: &str,
        owner: &str,
        ordinal: usize,
        path: &str,
        line: u32,
        col_start: u32,
        col_end: u32,
    ) -> Finding {
        let mut draft = FindingDraft::new(
            "unwrap_in_result_fn",
            Severity::Warn,
            Axis::Correctness,
            "msg",
        );
        draft.enclosing_owner = Some(EnclosingOwner::Fn {
            path: owner.to_string(),
            visibility: VisibilityKind::Private,
        });
        let id = compute_finding_id(&draft, crate_name, target_kind, ordinal);
        let rkeys = reconciliation_keys(&draft, crate_name, target_kind, path, line);
        Finding {
            scope: Default::default(),
            schema_version: 1,
            id,
            reconciliation_keys: rkeys,
            crate_name: Some(crate_name.to_string()),
            target_kind: Some(target_kind.to_string()),
            lint: LintName("unwrap_in_result_fn".to_string()),
            severity: Severity::Warn,
            axis: Axis::Correctness,
            path: path.to_string(),
            line,
            col: col_start,
            span: SpanRange {
                start: (line, col_start),
                end: (line, col_end),
            },
            snippet: None,
            message: "msg".to_string(),
            enclosing_owner: draft.enclosing_owner,
            local_context: Default::default(),
            remediation: None,
            baseline_status: Default::default(),
            first_seen: None,
            batch_key: None,
            excess: None,
            confidence: None,
            false_positive_shape: None,
            risk_category: None,
            evidence: None,
        }
    }

    #[test]
    fn ids_are_stable_under_snippet_change() {
        let mut draft = FindingDraft::new("demo", Severity::Warn, Axis::Correctness, "msg");
        draft.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "crate::foo::bar".to_string(),
            visibility: VisibilityKind::Private,
        });
        let id_a = compute_finding_id(&draft, "demo_crate", "lib", 0);
        // A lint-invariant rename of the message must not change the ID.
        draft.message = "different message entirely".to_string();
        let id_b = compute_finding_id(&draft, "demo_crate", "lib", 0);
        assert_eq!(id_a, id_b);
    }

    #[test]
    fn two_findings_in_same_owner_get_distinct_ids() {
        let mut draft = FindingDraft::new("demo", Severity::Warn, Axis::Correctness, "msg");
        draft.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "crate::foo".to_string(),
            visibility: VisibilityKind::Private,
        });
        assert_ne!(
            compute_finding_id(&draft, "demo_crate", "lib", 0),
            compute_finding_id(&draft, "demo_crate", "lib", 1)
        );
    }

    #[test]
    fn same_owner_in_distinct_crates_gets_distinct_ids_and_owner_keys() {
        let mut draft = FindingDraft::new("demo", Severity::Warn, Axis::Correctness, "msg");
        draft.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "same_owner".to_string(),
            visibility: VisibilityKind::Private,
        });

        assert_ne!(
            compute_finding_id(&draft, "crate_a", "lib", 0),
            compute_finding_id(&draft, "crate_b", "lib", 0)
        );

        let crate_a = reconciliation_keys(&draft, "crate_a", "lib", "crate_a/src/lib.rs", 10);
        let crate_b = reconciliation_keys(&draft, "crate_b", "lib", "crate_b/src/lib.rs", 10);
        assert_ne!(crate_a[0], crate_b[0]);
        assert_eq!(crate_a[0], "rk:v3:demo:crate_a:lib:same_owner:owner");
    }

    #[test]
    fn reconciliation_keys_include_owner_and_path() {
        let mut draft = FindingDraft::new("demo", Severity::Warn, Axis::Correctness, "msg");
        draft.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "crate::foo".to_string(),
            visibility: VisibilityKind::Private,
        });
        let keys = reconciliation_keys(&draft, "demo_crate", "lib", "src/foo.rs", 10);
        assert!(keys.iter().any(|k| k.contains("owner")));
        assert!(keys.iter().any(|k| k.contains("src/foo.rs")));
    }

    #[test]
    fn reconciliation_keys_do_not_include_batch_key() {
        // Batch keys group by remediation strategy, not identity. Using
        // them for reconciliation causes unrelated findings in the same
        // batch to spuriously match existing baseline entries.
        let mut draft = FindingDraft::new("demo", Severity::Warn, Axis::Correctness, "msg")
            .with_batch_key("some-remediation-batch");
        draft.enclosing_owner = Some(EnclosingOwner::Fn {
            path: "crate::foo".to_string(),
            visibility: VisibilityKind::Private,
        });
        let keys = reconciliation_keys(&draft, "demo_crate", "lib", "src/foo.rs", 10);
        assert!(keys.iter().all(|k| !k.contains("batch:")));
    }

    #[test]
    fn dedup_by_source_pos_collapses_path_shared_owners_and_keeps_all_owner_rkeys() {
        // Reverse order (m3, m2, m1) verifies canonical owner selection is
        // deterministic regardless of compilation/traversal order.
        let f3 = sample_finding(
            "demo",
            "lib",
            "m3::shared::helper",
            0,
            "src/shared.rs",
            12,
            5,
            19,
        );
        let f2 = sample_finding(
            "demo",
            "lib",
            "m2::shared::helper",
            0,
            "src/shared.rs",
            12,
            5,
            19,
        );
        let f1 = sample_finding(
            "demo",
            "lib",
            "m1::shared::helper",
            0,
            "src/shared.rs",
            12,
            5,
            19,
        );

        let mut findings = vec![f3, f2, f1];
        dedup_findings_by_source_pos(&mut findings);

        assert_eq!(findings.len(), 1);
        let canonical = &findings[0];
        assert_eq!(
            canonical.id,
            "F-unwrap_in_result_fn-demo-lib-m1::shared::helper-ctx0"
        );
        assert_eq!(
            canonical.reconciliation_keys,
            vec![
                "rk:v3:unwrap_in_result_fn:demo:lib:m1::shared::helper:owner",
                "rk:v3:unwrap_in_result_fn:demo:lib:m2::shared::helper:owner",
                "rk:v3:unwrap_in_result_fn:demo:lib:m3::shared::helper:owner",
                "rk:v1:unwrap_in_result_fn:src/shared.rs:12",
            ]
        );
    }

    #[test]
    fn dedup_by_source_pos_preserves_distinct_crates_and_targets() {
        let lib_f = sample_finding(
            "demo",
            "lib",
            "shared::helper",
            0,
            "src/shared.rs",
            12,
            5,
            19,
        );
        let test_f = sample_finding(
            "demo",
            "test",
            "shared::helper",
            0,
            "src/shared.rs",
            12,
            5,
            19,
        );
        let other_crate_f = sample_finding(
            "other",
            "lib",
            "shared::helper",
            0,
            "src/shared.rs",
            12,
            5,
            19,
        );

        let mut findings = vec![lib_f, test_f, other_crate_f];
        dedup_findings_by_source_pos(&mut findings);

        assert_eq!(findings.len(), 3);
    }
}
