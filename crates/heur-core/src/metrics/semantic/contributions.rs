//! Per-signal contribution accumulation for the semantic advisory pipeline.

use super::pipeline::{cluster_crosses_boundary, SignalContributions, StructuralSnapshot};
use super::{
    SemanticConfig, SemanticMetrics, StructuredReason, DUPLICATION_LEVERAGE_CAP,
    DUPLICATION_REVIEW_RISK_CAP, SPRAWL_LEVERAGE_CAP, SPRAWL_REVIEW_RISK_CAP,
    STRUCTURAL_SUPPORT_FLOOR_REVIEW_RISK, TAXONOMY_REVIEW_RISK_CAP,
};
use std::collections::BTreeMap;

pub(super) fn accumulate_duplication_contributions(
    metrics: &SemanticMetrics,
    config: &SemanticConfig,
    contributions: &mut BTreeMap<String, SignalContributions>,
) {
    for cluster in metrics
        .duplication_clusters
        .iter()
        .chain(&metrics.cross_peer_class_clusters)
    {
        let same_peer = cluster
            .participants
            .iter()
            .all(|p| p.peer_class == cluster.participants[0].peer_class);
        let n = cluster.participants.len().max(1) as f64;
        let per_file = (DUPLICATION_LEVERAGE_CAP / n.sqrt()).min(DUPLICATION_LEVERAGE_CAP);
        let cross_boundary = cluster_crosses_boundary(cluster, config);
        for p in &cluster.participants {
            let entry = contributions.entry(p.path.clone()).or_default();
            if same_peer {
                entry.duplication.leverage += per_file;
                let reason_str = format!(
                    "semantic_duplication: cluster of {} (similarity {:.2})",
                    cluster.participants.len(),
                    cluster.similarity
                );
                entry.duplication.reasons.push(reason_str.clone());
                entry.duplication.structured_reasons.push(StructuredReason {
                    kind: "semantic_duplication".into(),
                    reason: reason_str,
                    cluster_size: Some(cluster.participants.len() as u32),
                    similarity: Some(cluster.similarity),
                    ..Default::default()
                });
            }
            if cross_boundary {
                entry.duplication.review_risk += DUPLICATION_REVIEW_RISK_CAP;
                entry.duplication.cross_boundary = true;
                let cross_reason =
                    "semantic_duplication_cross_boundary: cluster spans configured peer classes"
                        .to_string();
                entry.duplication.reasons.push(cross_reason.clone());
                entry.duplication.structured_reasons.push(StructuredReason {
                    kind: "semantic_duplication_cross_boundary".into(),
                    reason: cross_reason,
                    ..Default::default()
                });
            }
        }
    }
}

pub(super) fn accumulate_sprawl_contributions(
    metrics: &SemanticMetrics,
    snapshots: &BTreeMap<String, StructuralSnapshot>,
    contributions: &mut BTreeMap<String, SignalContributions>,
) {
    for sprawl_entry in &metrics.concept_sprawl {
        let frac = (sprawl_entry.score / 100.0).clamp(0.0, 1.0);
        let l_delta = SPRAWL_LEVERAGE_CAP * frac;
        let snap = snapshots.get(&sprawl_entry.path);
        let entry = contributions.entry(sprawl_entry.path.clone()).or_default();
        entry.sprawl.leverage += l_delta;
        let reason_str = format!(
            "concept_sprawl: {:.0} score across {} concept groups",
            sprawl_entry.score,
            sprawl_entry.top_concepts.len()
        );
        entry.sprawl.reasons.push(reason_str.clone());
        entry.sprawl.structured_reasons.push(StructuredReason {
            kind: "concept_sprawl".into(),
            reason: reason_str,
            score: Some(sprawl_entry.score),
            concept_groups: Some(sprawl_entry.top_concepts.len() as u32),
            ..Default::default()
        });
        // Review-risk gate: only when paired with structural
        // review-risk pressure (`base_review_risk >= 60`). Per
        // Slice 8: "concept sprawl does not raise review-risk by
        // itself."
        let base_review_risk = snap.map(|s| s.review_risk).unwrap_or(0.0);
        if base_review_risk >= STRUCTURAL_SUPPORT_FLOOR_REVIEW_RISK {
            let r_delta = SPRAWL_REVIEW_RISK_CAP * frac;
            entry.sprawl.review_risk += r_delta;
            let paired_reason = "concept_sprawl_paired_with_structural_review_risk".to_string();
            entry.sprawl.reasons.push(paired_reason.clone());
            entry.sprawl.structured_reasons.push(StructuredReason {
                kind: "concept_sprawl_paired_with_structural_review_risk".into(),
                reason: paired_reason,
                ..Default::default()
            });
        }
    }
}

fn push_taxonomy_flag(entry: &mut SignalContributions, tag: &str) {
    entry.taxonomy.reasons.push(tag.to_string());
    entry
        .taxonomy
        .structured_reasons
        .push(StructuredReason::new(tag, tag));
}

pub(super) fn accumulate_taxonomy_contributions(
    metrics: &mut SemanticMetrics,
    snapshots: &BTreeMap<String, StructuralSnapshot>,
    contributions: &mut BTreeMap<String, SignalContributions>,
) {
    for tx in metrics.taxonomy.per_file.iter_mut() {
        if tx.review_risk_delta <= 0.0 {
            continue;
        }
        let needs_support = tx
            .caps_applied
            .iter()
            .any(|c| c == "structural_support_required_for_strong");
        let has_support = snapshots
            .get(&tx.path)
            .map(|s| s.has_support())
            .unwrap_or(false);
        if needs_support && !has_support {
            tx.review_risk_delta *= 0.5;
            tx.caps_applied
                .push("strong_band_downgraded_no_support".into());
        }
        if tx.review_risk_delta > TAXONOMY_REVIEW_RISK_CAP {
            tx.review_risk_delta = TAXONOMY_REVIEW_RISK_CAP;
            tx.caps_applied.push("taxonomy_review_risk_cap".into());
        }
        let entry = contributions.entry(tx.path.clone()).or_default();
        entry.taxonomy.review_risk += tx.review_risk_delta;
        entry.taxonomy.has_conflict_terms = !tx.conflict_terms.is_empty();
        let summary = format!(
            "taxonomy: blend={:.2} mismatch={:.2} ({} conflict terms)",
            tx.taxonomy_boundary_blend,
            tx.taxonomy_role_mismatch,
            tx.conflict_terms.len()
        );
        entry.taxonomy.reasons.push(summary.clone());
        entry.taxonomy.structured_reasons.push(StructuredReason {
            kind: "taxonomy_summary".into(),
            reason: summary,
            boundary_blend: Some(tx.taxonomy_boundary_blend),
            role_mismatch: Some(tx.taxonomy_role_mismatch),
            conflict_term_count: Some(tx.conflict_terms.len() as u32),
            ..Default::default()
        });
        // Surface up to two specific conflict terms verbatim so
        // the SemanticPriority.primary_reasons surface stays
        // explainable without the consumer reading the full
        // taxonomy entry.
        for term in tx.conflict_terms.iter().take(2) {
            let term_reason = format!("taxonomy: {term}");
            entry.taxonomy.reasons.push(term_reason.clone());
            entry
                .taxonomy
                .structured_reasons
                .push(StructuredReason::new("taxonomy_conflict_term", term_reason));
        }
        if tx.adapter_dampened {
            push_taxonomy_flag(entry, "taxonomy_adapter_dampened");
        }
        if tx.test_chunks_excluded {
            push_taxonomy_flag(entry, "taxonomy_test_chunks_excluded_from_score");
        }
        if tx.test_path {
            push_taxonomy_flag(entry, "taxonomy_test_path_zeroed");
        }
    }
}

pub(super) fn accumulate_all_contributions(
    snapshots: &BTreeMap<String, StructuralSnapshot>,
    config: &SemanticConfig,
    metrics: &mut SemanticMetrics,
) -> BTreeMap<String, SignalContributions> {
    let mut contributions = BTreeMap::new();
    accumulate_duplication_contributions(metrics, config, &mut contributions);
    accumulate_sprawl_contributions(metrics, snapshots, &mut contributions);
    accumulate_taxonomy_contributions(metrics, snapshots, &mut contributions);
    contributions
}
