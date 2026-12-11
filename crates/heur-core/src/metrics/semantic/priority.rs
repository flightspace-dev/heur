//! Review-priority classification, per-signal/global clamping, and
//! triage-envelope adjustment application for the semantic advisory layer.

use super::pipeline::{SignalContributions, StructuralSnapshot};
use super::{
    SemanticAdjustments, SemanticConfig, StructuredReason, DUPLICATION_LEVERAGE_CAP,
    DUPLICATION_REVIEW_RISK_CAP, GLOBAL_REVIEW_RISK_CAP_NORMAL, MAX_LEVERAGE_DELTA,
    MAX_REVIEW_RISK_DELTA, SEMANTIC_NOISE_FLOOR, SEMANTIC_ONLY_MAX_SCORE, SPRAWL_LEVERAGE_CAP,
    SPRAWL_REVIEW_RISK_CAP, TAXONOMY_REVIEW_RISK_CAP, TEST_CONTEXT_PRIORITY_CEILING,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Slice 8 review-priority bands. `P1` is the most urgent, making the
/// direction explicit at every serialized and human-readable surface.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReviewPriority {
    #[serde(rename = "P1", alias = "A")]
    P1,
    #[serde(rename = "P2", alias = "B")]
    P2,
    #[serde(rename = "P3", alias = "C")]
    P3,
    #[serde(rename = "P4", alias = "D")]
    P4,
    #[default]
    #[serde(rename = "P5", alias = "E")]
    P5,
}

impl ReviewPriority {
    /// Slice 8 priority bands: P1 85-100 / P2 70-84 / P3 50-69 /
    /// P4 25-49 / P5 0-24.
    pub fn from_score(score: f64) -> Self {
        if score >= 85.0 {
            Self::P1
        } else if score >= 70.0 {
            Self::P2
        } else if score >= 50.0 {
            Self::P3
        } else if score >= 25.0 {
            Self::P4
        } else {
            Self::P5
        }
    }

    /// Numeric ceiling for clamping. Corresponds to the upper bound
    /// of the band.
    pub fn ceiling_score(self) -> f64 {
        match self {
            Self::P1 => 100.0,
            Self::P2 => 84.999,
            Self::P3 => 69.999,
            Self::P4 => 49.999,
            Self::P5 => 24.999,
        }
    }
}

/// Slice 8 evidence tier classification. The tier captures how
/// confident the semantic layer is in the file's review-risk
/// signal *before* caps are applied. The critical tier is the only
/// path to a `+10` review-risk delta.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceTier {
    #[default]
    None,
    Weak,
    Moderate,
    Strong,
    Critical,
}

/// Slice 8 — concise priority-explanation object emitted on every
/// triage file that received a semantic adjustment. The detailed
/// per-file evidence still lives on `metrics.semantic.*`; this
/// object is a review-UI surface.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SemanticPriority {
    pub evidence_tier: EvidenceTier,
    pub base_review_risk: f64,
    pub base_leverage: f64,
    pub semantic_review_risk_delta: f64,
    pub semantic_leverage_delta: f64,
    #[serde(alias = "final_review_risk_grade")]
    pub final_review_risk_priority: ReviewPriority,
    #[serde(alias = "final_leverage_grade")]
    pub final_leverage_priority: ReviewPriority,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub caps_applied: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub primary_reasons: Vec<String>,
}

/// Slice 9 noise floor predicate. Returns `true` when the
/// per-file signal warrants stamping `semantic_adjustments` /
/// `semantic_priority` onto the triage entry. The rule:
///
/// 1. Combined deltas at or above [`SEMANTIC_NOISE_FLOOR`] clear it.
/// 2. Boundary / taxonomy / duplication contributions always clear
///    it (they carry conflict-term evidence).
///
/// Applied caps do not clear the floor: a cap records suppression and
/// cannot turn thin evidence into a publishable signal. Otherwise the
/// entry is sub-threshold sprawl noise and is dropped from the JSON
/// envelope.
pub(super) fn signal_above_noise_floor(
    sig: &SignalContributions,
    adj: &SemanticAdjustments,
) -> bool {
    if adj.leverage_delta.abs() + adj.review_risk_delta.abs() >= SEMANTIC_NOISE_FLOOR {
        return true;
    }
    sig.taxonomy.review_risk > 0.0
        || sig.duplication.review_risk > 0.0
        || sig.duplication.cross_boundary
}

struct CappedSignalDeltas {
    dup_lev: f64,
    dup_rev: f64,
    sprawl_lev: f64,
    sprawl_rev: f64,
    taxonomy_rev: f64,
}

impl CappedSignalDeltas {
    fn from_contributions(sig: &SignalContributions) -> Self {
        Self {
            dup_lev: sig.duplication.leverage.min(DUPLICATION_LEVERAGE_CAP),
            dup_rev: sig.duplication.review_risk.min(DUPLICATION_REVIEW_RISK_CAP),
            sprawl_lev: sig.sprawl.leverage.min(SPRAWL_LEVERAGE_CAP),
            sprawl_rev: sig.sprawl.review_risk.min(SPRAWL_REVIEW_RISK_CAP),
            taxonomy_rev: sig.taxonomy.review_risk.min(TAXONOMY_REVIEW_RISK_CAP),
        }
    }

    fn total_leverage(&self) -> f64 {
        self.dup_lev + self.sprawl_lev
    }

    fn total_review_risk(&self) -> f64 {
        self.dup_rev + self.sprawl_rev + self.taxonomy_rev
    }
}

fn collect_all_reasons(sig: &SignalContributions) -> (Vec<String>, Vec<StructuredReason>) {
    let mut reasons = Vec::new();
    let mut structured = Vec::new();
    for (r_slice, sr_slice) in [
        (&sig.taxonomy.reasons, &sig.taxonomy.structured_reasons),
        (
            &sig.duplication.reasons,
            &sig.duplication.structured_reasons,
        ),
        (&sig.sprawl.reasons, &sig.sprawl.structured_reasons),
    ] {
        reasons.extend(r_slice.iter().cloned());
        structured.extend(sr_slice.iter().cloned());
    }
    (reasons, structured)
}

fn select_primary_reasons(sig: &SignalContributions, capped: &CappedSignalDeltas) -> Vec<String> {
    let mut primary = Vec::new();
    // primary_reasons orders by signal review-risk weight: taxonomy
    // first (the spec's preferred surface), then cross-boundary
    // duplication. Sprawl rarely makes the top-3.
    if capped.taxonomy_rev > 0.0 {
        let picked = sig
            .taxonomy
            .reasons
            .iter()
            .find(|r| {
                r.starts_with("taxonomy: ui ")
                    || r.starts_with("taxonomy: store ")
                    || r.contains("contains")
            })
            .or_else(|| sig.taxonomy.reasons.first());
        if let Some(r) = picked {
            primary.push(r.clone());
        }
    }
    if capped.dup_rev > 0.0 || capped.dup_lev > 0.0 {
        if let Some(r) = sig.duplication.reasons.first() {
            primary.push(r.clone());
        }
    }
    if capped.sprawl_rev > 0.0 && primary.len() < 3 {
        if let Some(r) = sig.sprawl.reasons.first() {
            primary.push(r.clone());
        }
    }
    primary.truncate(3);
    primary
}

fn classify_evidence_tier(
    sig: &SignalContributions,
    snap: Option<&StructuralSnapshot>,
    test_path: bool,
    config: &SemanticConfig,
) -> (EvidenceTier, bool) {
    let has_support = snap.map(|s| s.has_support()).unwrap_or(false);
    let auth_class = snap
        .map(|s| config.is_cross_boundary_peer_class(&s.peer_class))
        .unwrap_or(false);
    let invariant_high = snap
        .map(|s| s.has_elevated_invariant_density())
        .unwrap_or(false);
    let strong_evidence = sig.taxonomy.has_conflict_terms || sig.duplication.cross_boundary;
    let multi_signal = sig.signal_count() >= 2;

    let tier = if sig.signal_count() == 0 {
        EvidenceTier::None
    } else if !has_support {
        if strong_evidence {
            EvidenceTier::Moderate
        } else {
            EvidenceTier::Weak
        }
    } else if multi_signal && strong_evidence && (auth_class || invariant_high) && !test_path {
        EvidenceTier::Critical
    } else if strong_evidence {
        EvidenceTier::Strong
    } else {
        EvidenceTier::Moderate
    };
    (tier, has_support)
}

/// Slice 8 — combine per-signal contributions, the structural
/// snapshot, and test-context flags into a final
/// (`SemanticAdjustments`, `SemanticPriority`) pair.
pub(super) fn assemble_priority(
    path: &str,
    sig: &SignalContributions,
    snap: Option<&StructuralSnapshot>,
    test_path: bool,
    config: &SemanticConfig,
) -> (SemanticAdjustments, SemanticPriority) {
    let base_leverage = snap.map(|s| s.leverage).unwrap_or(0.0);
    let base_review_risk = snap.map(|s| s.review_risk).unwrap_or(0.0);
    let capped = CappedSignalDeltas::from_contributions(sig);
    let mut leverage_delta = capped.total_leverage();
    let mut review_risk_delta = capped.total_review_risk();

    let (adj_reasons, adj_structured_reasons) = collect_all_reasons(sig);
    let primary_reasons = select_primary_reasons(sig, &capped);
    let (evidence_tier, has_support) = classify_evidence_tier(sig, snap, test_path, config);

    let mut adj_caps = Vec::new();
    let mut priority_caps = Vec::new();
    let review_risk_global_cap = if matches!(evidence_tier, EvidenceTier::Critical) {
        MAX_REVIEW_RISK_DELTA
    } else {
        GLOBAL_REVIEW_RISK_CAP_NORMAL
    };
    if review_risk_delta > review_risk_global_cap {
        review_risk_delta = review_risk_global_cap;
        adj_caps.push("global_semantic_review_risk_cap".into());
        priority_caps.push("semantic_review_risk_cap".into());
    }
    if leverage_delta > MAX_LEVERAGE_DELTA {
        leverage_delta = MAX_LEVERAGE_DELTA;
        adj_caps.push("global_semantic_leverage_cap".into());
        priority_caps.push("semantic_leverage_cap".into());
    }
    if test_path {
        adj_caps.push("test_context_priority_ceiling".into());
        priority_caps.push("test_context_priority_ceiling".into());
    }
    // Semantic-only ceiling label (the actual numeric clamping
    // happens in `apply_adjustments` against the pre-adjustment
    // score). Slice 9 follow-up: only stamp the cap when the
    // file actually has semantic signal that *would* exceed the
    // cap; otherwise files without structural support and without
    // real signal all get the label and bypass the noise floor.
    if !has_support && (leverage_delta > 0.0 || review_risk_delta > 0.0) {
        adj_caps.push("semantic_only_max".into());
    }

    // Slice 9 Fix 3: don't derive `final_*_priority` here. The
    // numeric clamps for `semantic_only_max` and
    // `test_context_priority_ceiling` are applied in
    // `apply_adjustments_with_priorities`, and the final priority must be
    // derived FROM those clamped numeric scores so it matches the
    // numbers consumers see in `triage.per_file[].scores`. We
    // emit a placeholder priority here (using the unclamped
    // base+delta) that the apply step rewrites once the post-clamp
    // score is known.
    let unclamped_review_risk = (base_review_risk + review_risk_delta).clamp(0.0, 100.0);
    let unclamped_leverage = (base_leverage + leverage_delta).clamp(0.0, 100.0);
    let _ = path;

    let adj = SemanticAdjustments {
        leverage_delta,
        review_risk_delta,
        caps_applied: adj_caps,
        reasons: adj_reasons,
        structured_reasons: adj_structured_reasons,
    };
    let priority = SemanticPriority {
        evidence_tier,
        base_review_risk,
        base_leverage,
        semantic_review_risk_delta: review_risk_delta,
        semantic_leverage_delta: leverage_delta,
        final_review_risk_priority: ReviewPriority::from_score(unclamped_review_risk),
        final_leverage_priority: ReviewPriority::from_score(unclamped_leverage),
        caps_applied: priority_caps,
        primary_reasons,
    };
    (adj, priority)
}

fn clamp_adjusted_score(base: f64, delta: f64, caps_applied: &[String]) -> f64 {
    let semantic_only = caps_applied.iter().any(|c| c == "semantic_only_max");
    let test_context = caps_applied
        .iter()
        .any(|c| c == "test_context_priority_ceiling");
    let mut score = base + delta;
    if test_context && score > TEST_CONTEXT_PRIORITY_CEILING {
        score = TEST_CONTEXT_PRIORITY_CEILING;
    }
    if semantic_only && score > SEMANTIC_ONLY_MAX_SCORE {
        score = SEMANTIC_ONLY_MAX_SCORE;
    }
    score.clamp(0.0, 100.0)
}

/// Apply [`SemanticAdjustments`] in-place onto a fully populated
/// triage envelope. Honours `semantic_only_max` (cap at
/// [`SEMANTIC_ONLY_MAX_SCORE`]) and `test_context_priority_ceiling`
/// (cap at [`TEST_CONTEXT_PRIORITY_CEILING`]).
///
/// Called by the triage build path when a [`SemanticReport`] is
/// available; isolated here so the caps logic lives next to the
/// constants.
pub fn apply_adjustments(
    triage: &mut crate::metrics::triage::TriageMetrics,
    adjustments: &BTreeMap<String, SemanticAdjustments>,
) {
    apply_adjustments_with_priorities(triage, adjustments, &BTreeMap::new())
}

/// Slice 8 variant — also propagate per-file [`SemanticPriority`] values onto
/// the triage envelope. Existing callers can stay on
/// [`apply_adjustments`]; the semantic CLI path uses this richer
/// signature so the priority-explanation surface lands on every
/// file in the report.
pub fn apply_adjustments_with_priorities(
    triage: &mut crate::metrics::triage::TriageMetrics,
    adjustments: &BTreeMap<String, SemanticAdjustments>,
    priorities: &BTreeMap<String, SemanticPriority>,
) {
    for f in triage.per_file.iter_mut() {
        let adj = adjustments.get(&f.path);
        let priority = priorities.get(&f.path);
        if adj.is_none() && priority.is_none() {
            continue;
        }
        if let Some(adj) = adj {
            if adj.is_zero() && priority.is_none() {
                continue;
            }
            if let Some(lev) = f.scores.leverage {
                f.scores.leverage = Some(clamp_adjusted_score(
                    lev,
                    adj.leverage_delta,
                    &adj.caps_applied,
                ));
            }
            if let Some(rev) = f.scores.review_risk {
                f.scores.review_risk = Some(clamp_adjusted_score(
                    rev,
                    adj.review_risk_delta,
                    &adj.caps_applied,
                ));
            }
            f.semantic_adjustments = Some(adj.clone());
        }
        if let Some(g) = priority {
            // Slice 9 Fix 3: derive `final_*_priority` from the
            // post-clamp numeric scores so `SemanticPriority` stays
            // honest with respect to the numeric scores consumers see.
            let mut g = g.clone();
            if let Some(rev) = f.scores.review_risk {
                g.final_review_risk_priority = ReviewPriority::from_score(rev);
            }
            if let Some(lev) = f.scores.leverage {
                g.final_leverage_priority = ReviewPriority::from_score(lev);
            }
            f.semantic_priority = Some(g);
        }
    }

    let limit = crate::metrics::DEFAULT_HOTSPOT_LIMIT;
    triage.hotspots_by_leverage = crate::metrics::triage::aggregate::top_n_hotspots(
        &triage.per_file,
        |f| f.scores.leverage,
        limit,
    );
    triage.hotspots_by_review_risk = crate::metrics::triage::aggregate::top_n_hotspots(
        &triage.per_file,
        |f| f.scores.review_risk,
        limit,
    );
}
