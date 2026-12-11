//! Semantic duplication: cluster function units whose TF-IDF vectors
//! are pairwise close in cosine space.
//!
//! v1 algorithm:
//!
//! 1. Build an L2-normalised TF-IDF vector for every function unit
//!    above the minimum-token threshold. Below-threshold units are
//!    skipped so a near-empty `fn` doesn't look spuriously similar
//!    to many others.
//! 2. Generate a candidate-pair set via [`IdfStats::candidate_pairs`]
//!    (rare-term inverted-index blocking).
//! 3. Cosine each candidate pair; keep pairs above `pair_threshold`.
//! 4. Build connected components over the kept pairs (union-find).
//! 5. Emit clusters of size `>= min_cluster_members`. Each cluster
//!    reports its all-member-pairs average similarity, the participating
//!    paths/spans, and a few shared top terms for explanation.
//!
//! Suppression of test/fixture/generated files happens at the
//! upstream `compute_semantic` boundary — by the time we run, the
//! `function_units` slice already excludes them.

mod gates;

use super::units::FunctionUnit;
use super::vector::{cosine_similarity, top_terms, IdfStats, SparseVector};
use gates::{average_vector, passes_duplication_gates, vector_without_match_arms};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Maximum token-length ratio allowed between two compared functions.
/// Pairs where `longer > shorter * MAX_LENGTH_RATIO` are rejected so a short
/// helper is not spuriously matched against a large orchestrator sharing its terms.
pub const MAX_LENGTH_RATIO: usize = 3;

/// TF weight applied to tokens originating from `self.<field>.*` receiver
/// prefixes (down-weighted from `1.0`) so two methods touching the same struct
/// fields do not inflate TF-IDF cosine similarity.
pub const SELF_FIELD_TOKEN_WEIGHT: f64 = 0.15;

/// Minimum multiset 2-shingle Dice overlap over AST node kinds when both units
/// carry parsed AST structural fingerprints.
pub const MIN_AST_STRUCTURAL_OVERLAP: f64 = 0.35;

/// Minimum multiset 2-shingle Dice overlap over normalized identifier tokens
/// when AST fingerprints are present.
pub const MIN_TOKEN_SHINGLE_OVERLAP: f64 = 0.15;

/// Minimum multiset 2-shingle Dice overlap for synthetic units lacking AST data.
pub const MIN_TOKEN_SHINGLE_OVERLAP_SYNTHETIC: f64 = 0.20;

/// One participant in a duplicate cluster.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DuplicationParticipant {
    pub path: String,
    pub function_name: String,
    pub start_line: u32,
    pub end_line: u32,
    /// Echoed peer-class label so adjusters (and JSON consumers) can
    /// see whether a cluster crosses authority boundaries without
    /// re-classifying. Cluster construction requires a classifier.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer_class: String,
}

/// One semantic-duplication cluster.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DuplicationCluster {
    /// Average pairwise cosine similarity within the cluster.
    pub similarity: f64,
    /// Up to ~6 highest-weight shared terms across the centroid,
    /// rendered as concept hints for reviewers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_terms: Vec<String>,
    /// Participants in cluster order (path then start_line).
    pub participants: Vec<DuplicationParticipant>,
    /// Free-form reason string useful for triage UI.
    pub reason: String,
}

/// Detect duplicate clusters over the supplied function units.
///
/// `min_tokens` filters short functions out of comparison. The
/// `pair_threshold` is the minimum cosine for a pair to enter the
/// graph; `min_cluster_members` filters lone pairs out unless the
/// caller opts in to size-2 clusters by passing 2.
pub fn detect_clusters(
    function_units: &[FunctionUnit],
    idf: &IdfStats,
    min_tokens: usize,
    pair_threshold: f64,
    min_cluster_members: usize,
    peer_class_for: impl Fn(&str) -> String,
) -> Vec<DuplicationCluster> {
    detect_clusters_disclosed(
        function_units,
        idf,
        min_tokens,
        pair_threshold,
        min_cluster_members,
        peer_class_for,
    )
    .0
}

/// `detect_clusters`, additionally reporting what the blocking step discarded.
///
/// Blocking drops terms too common to discriminate, and a dropped term can no
/// longer connect a genuine clone family. The caller records the disclosure so a
/// duplication count can be attributed rather than guessed at.
struct PairSimilarityCache<'a> {
    function_units: &'a [FunctionUnit],
    eligible: &'a [usize],
    vecs: &'a [SparseVector],
    idf: &'a IdfStats,
    adjusted: BTreeMap<(usize, Vec<String>), SparseVector>,
}

impl<'a> PairSimilarityCache<'a> {
    fn similarity(&mut self, a: usize, b: usize) -> f64 {
        let left = &self.function_units[self.eligible[a]];
        let right = &self.function_units[self.eligible[b]];
        let shared: Vec<String> = if left.path == right.path {
            left.match_arm_tokens
                .keys()
                .filter(|key| right.match_arm_tokens.contains_key(*key))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        if shared.is_empty() {
            return cosine_similarity(&self.vecs[a], &self.vecs[b]);
        }
        for (i, unit) in [(a, left), (b, right)] {
            self.adjusted
                .entry((i, shared.clone()))
                .or_insert_with(|| vector_without_match_arms(unit, self.idf, &shared));
        }
        cosine_similarity(
            &self.adjusted[&(a, shared.clone())],
            &self.adjusted[&(b, shared)],
        )
    }
}

fn uf_find(p: &mut [usize], x: usize) -> usize {
    let mut r = x;
    while p[r] != r {
        r = p[r];
    }
    let mut cur = x;
    while p[cur] != r {
        let next = p[cur];
        p[cur] = r;
        cur = next;
    }
    r
}

fn build_connected_components(
    n: usize,
    accepted: &[(usize, usize, f64)],
) -> BTreeMap<usize, Vec<usize>> {
    let mut parent: Vec<usize> = (0..n).collect();
    for &(a, b, _) in accepted {
        let ra = uf_find(&mut parent, a);
        let rb = uf_find(&mut parent, b);
        if ra != rb {
            parent[ra] = rb;
        }
    }
    let mut by_root: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..n {
        let r = uf_find(&mut parent, i);
        by_root.entry(r).or_default().push(i);
    }
    by_root
}

fn build_duplication_cluster(
    members: &[usize],
    sim_cache: &mut PairSimilarityCache<'_>,
    peer_class_for: &impl Fn(&str) -> String,
) -> Option<DuplicationCluster> {
    let mut sims: Vec<f64> = Vec::new();
    for a_idx in 0..members.len() {
        for b_idx in (a_idx + 1)..members.len() {
            sims.push(sim_cache.similarity(members[a_idx], members[b_idx]));
        }
    }
    if sims.is_empty() {
        return None;
    }
    let avg = sims.iter().sum::<f64>() / sims.len() as f64;
    let first = &sim_cache.function_units[sim_cache.eligible[members[0]]];
    let shared_enums: Vec<String> = first
        .match_arm_tokens
        .keys()
        .filter(|key| {
            members.iter().all(|&i| {
                let unit = &sim_cache.function_units[sim_cache.eligible[i]];
                unit.path == first.path && unit.match_arm_tokens.contains_key(*key)
            })
        })
        .cloned()
        .collect();
    let explanation_vectors: Vec<_> = members
        .iter()
        .map(|&i| {
            vector_without_match_arms(
                &sim_cache.function_units[sim_cache.eligible[i]],
                sim_cache.idf,
                &shared_enums,
            )
        })
        .collect();
    let centroid = average_vector(&explanation_vectors.iter().collect::<Vec<_>>());
    let shared_terms = top_terms(&centroid, sim_cache.idf, 6)
        .into_iter()
        .map(|(t, _)| t)
        .collect::<Vec<_>>();
    let mut participants: Vec<DuplicationParticipant> = members
        .iter()
        .map(|&i| {
            let u = &sim_cache.function_units[sim_cache.eligible[i]];
            DuplicationParticipant {
                path: u.path.clone(),
                function_name: u.name.clone(),
                start_line: u.start_line,
                end_line: u.end_line,
                peer_class: peer_class_for(&u.path),
            }
        })
        .collect();
    participants.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.start_line.cmp(&b.start_line))
            .then_with(|| a.end_line.cmp(&b.end_line))
            .then_with(|| a.function_name.cmp(&b.function_name))
    });
    let reason = format!(
        "{} units share TF-IDF concept profile (avg cos {:.2})",
        participants.len(),
        avg
    );
    Some(DuplicationCluster {
        similarity: avg,
        shared_terms,
        participants,
        reason,
    })
}

pub fn detect_clusters_disclosed(
    function_units: &[FunctionUnit],
    idf: &IdfStats,
    min_tokens: usize,
    pair_threshold: f64,
    min_cluster_members: usize,
    peer_class_for: impl Fn(&str) -> String,
) -> (
    Vec<DuplicationCluster>,
    crate::metrics::semantic::vector::BlockingDisclosure,
) {
    if function_units.len() < 2 {
        return (Vec::new(), Default::default());
    }
    let eligible: Vec<usize> = function_units
        .iter()
        .enumerate()
        .filter(|(_, u)| u.token_count() >= min_tokens)
        .map(|(i, _)| i)
        .collect();
    if eligible.len() < 2 {
        return (Vec::new(), Default::default());
    }
    let vecs: Vec<SparseVector> = eligible
        .iter()
        .map(|&i| vector_without_match_arms(&function_units[i], idf, &[]))
        .collect();
    let token_view: Vec<&[String]> = eligible
        .iter()
        .map(|&i| function_units[i].tokens.as_slice())
        .collect();
    let df_cap = (eligible.len() as u32 / 4).max(8);
    let (raw_pairs, blocking) = idf.candidate_pairs_disclosed(&token_view, |u| u, df_cap);
    let mut sim_cache = PairSimilarityCache {
        function_units,
        eligible: &eligible,
        vecs: &vecs,
        idf,
        adjusted: BTreeMap::new(),
    };
    let mut accepted: Vec<(usize, usize, f64)> = Vec::new();
    for (a, b) in raw_pairs {
        if a >= vecs.len() || b >= vecs.len() {
            continue;
        }
        let left = &function_units[eligible[a]];
        let right = &function_units[eligible[b]];
        if !passes_duplication_gates(left, right) {
            continue;
        }
        let sim = sim_cache.similarity(a, b);
        if sim >= pair_threshold {
            accepted.push((a, b, sim));
        }
    }
    if accepted.is_empty() {
        return (Vec::new(), blocking);
    }
    let by_root = build_connected_components(eligible.len(), &accepted);
    let mut clusters: Vec<DuplicationCluster> = by_root
        .into_values()
        .filter(|members| members.len() >= min_cluster_members.max(2))
        .filter_map(|members| build_duplication_cluster(&members, &mut sim_cache, &peer_class_for))
        .collect();
    sort_and_dedupe_clusters(&mut clusters);
    (clusters, blocking)
}

fn sort_and_dedupe_clusters(clusters: &mut Vec<DuplicationCluster>) {
    clusters.sort_by(|a, b| {
        b.similarity
            .partial_cmp(&a.similarity)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                let a_keys = a
                    .participants
                    .iter()
                    .map(|p| (&p.path, p.start_line, p.end_line, &p.function_name));
                let b_keys = b
                    .participants
                    .iter()
                    .map(|p| (&p.path, p.start_line, p.end_line, &p.function_name));
                a_keys.cmp(b_keys)
            })
    });
    let mut seen: HashSet<Vec<String>> = HashSet::new();
    clusters.retain(|c| {
        let key: Vec<String> = c
            .participants
            .iter()
            .map(|p| format!("{}::{}", p.path, p.function_name))
            .collect();
        seen.insert(key)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::semantic::tokenize::tokenize_function;
    use crate::metrics::semantic::vector::FULL_POSTING_PAIR_LIMIT;

    #[test]
    fn shared_match_variants_do_not_hide_distinct_logic_or_real_clones() {
        let source =
            include_str!("../../../../../../fixtures/duplication_precision/src/dispatch.rs");
        let (file, units) = super::super::units::collect_units_from_source("dispatch.rs", source);
        let idf = IdfStats::build(&[&file.tokens]);
        let clusters = detect_clusters(&units, &idf, 8, 0.82, 2, |_| "core".into());
        let names: Vec<_> = clusters
            .iter()
            .map(|c| {
                c.participants
                    .iter()
                    .map(|p| p.function_name.as_str())
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(names, vec![vec!["repair_primary", "repair_secondary"]]);
        assert!(!clusters[0]
            .shared_terms
            .iter()
            .any(|t| t == "amber" || t == "lavender"));

        // Removing the AST evidence restores the original false-positive cluster.
        let mut lexical_only = units;
        for unit in &mut lexical_only {
            unit.match_arm_tokens.clear();
        }
        let lexical = detect_clusters(&lexical_only, &idf, 8, 0.82, 2, |_| "core".into());
        assert!(lexical.iter().any(|c| c
            .participants
            .iter()
            .any(|p| p.function_name == "count_routes")));
    }

    #[test]
    fn pattern_discount_is_same_file_and_same_enum_only_and_preserves_body_occurrences() {
        let (_, mut units) = super::super::units::collect_units_from_source(
            "a.rs",
            r#"
fn left(event: E) { match event { E::Alpha => alpha(), E::Beta => beta() } }
fn right(event: E) { match event { E::Alpha => other(), E::Beta => another() } }
"#,
        );
        let docs: Vec<_> = units.iter().map(|u| u.tokens.as_slice()).collect();
        let idf = IdfStats::build(&docs);
        let enums = vec!["E".to_string()];
        let expected = idf.vector(&tokenize_function("event alpha beta left"));
        let residual = vector_without_match_arms(&units[0], &idf, &enums);
        assert!((cosine_similarity(&residual, &expected) - 1.0).abs() < 1e-12);
        let baseline =
            cosine_similarity(&idf.vector(&units[0].tokens), &idf.vector(&units[1].tokens));
        let threshold = baseline - 0.001;
        assert!(detect_clusters(&units, &idf, 1, threshold, 2, |_| "core".into()).is_empty());
        units[1].path = "b.rs".into();
        assert_eq!(
            detect_clusters(&units, &idf, 1, threshold, 2, |_| "core".into()).len(),
            1
        );
        units[1].path = "a.rs".into();
        let patterns = units[1].match_arm_tokens.remove("E").unwrap();
        units[1].match_arm_tokens.insert("Other".into(), patterns);
        assert_eq!(
            detect_clusters(&units, &idf, 1, threshold, 2, |_| "core".into()).len(),
            1
        );
    }

    fn fu(path: &str, name: &str, body: &str) -> FunctionUnit {
        FunctionUnit {
            path: path.into(),
            name: name.into(),
            start_line: 1,
            end_line: 5,
            tokens: tokenize_function(body),
            ..Default::default()
        }
    }

    #[test]
    fn near_duplicates_are_clustered() {
        let body_a = r#"
            apply_changeset(ctx);
            occ_check(ctx);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
        "#;
        let body_b = r#"
            apply_changeset(ctx);
            occ_check(ctx);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
            workstream_resolve_authority(item);
        "#;
        let body_c = r#"
            render_pane(ui);
            handle_keypress(ev);
            recompute_layout();
            render_status_bar();
            redraw_all();
        "#;
        let pad = r#"
            sloc tracker padding for idf vocabulary baseline.
            metrics rollup audit gate fixture filler tokens unrelated.
            distinct keyword space avoiding overlap with other docs.
            disjoint vocabulary sample so corpus has n>=4.
        "#;
        let units = vec![
            fu("a.rs", "alpha", body_a),
            fu("b.rs", "beta", body_b),
            fu("c.rs", "gamma", body_c),
            fu("d.rs", "delta", pad),
        ];
        let docs: Vec<&[String]> = units.iter().map(|u| u.tokens.as_slice()).collect();
        let idf = IdfStats::build(&docs);
        let clusters = detect_clusters(&units, &idf, 5, 0.6, 2, |_| "core".into());
        assert!(!clusters.is_empty(), "expected at least one cluster");
        // Cluster should pair alpha and beta; gamma and delta stay out.
        let names: Vec<&str> = clusters[0]
            .participants
            .iter()
            .map(|p| p.function_name.as_str())
            .collect();
        assert!(names.contains(&"alpha"), "got {:?}", names);
        assert!(names.contains(&"beta"));
        assert!(!names.contains(&"gamma"));
    }

    #[test]
    fn below_min_tokens_excluded() {
        let body = "do_something();";
        let body_long = r#"
            workstream_changeset_apply(this);
            workstream_changeset_apply(this);
            workstream_changeset_apply(this);
            workstream_changeset_apply(this);
            workstream_changeset_apply(this);
        "#;
        let units = vec![
            fu("a.rs", "tiny_a", body),
            fu("b.rs", "tiny_b", body),
            fu("c.rs", "long_c", body_long),
        ];
        let docs: Vec<&[String]> = units.iter().map(|u| u.tokens.as_slice()).collect();
        let idf = IdfStats::build(&docs);
        // min_tokens=20 prevents tiny_a and tiny_b from clustering.
        let clusters = detect_clusters(&units, &idf, 20, 0.5, 2, |_| "core".into());
        for c in &clusters {
            for p in &c.participants {
                assert!(!p.function_name.starts_with("tiny"), "tiny clustered");
            }
        }
    }

    #[test]
    fn oversized_posting_becomes_reachable_at_quarter_cap_boundary() {
        let posting_size = FULL_POSTING_PAIR_LIMIT + 1;
        let first_reachable_unit_count = posting_size * 4;

        let run = |unit_count: usize| {
            let mut units: Vec<FunctionUnit> = (0..posting_size)
                .map(|i| FunctionUnit {
                    path: format!("shared_{i}.rs"),
                    name: format!("shared_{i}"),
                    start_line: 1,
                    end_line: 1,
                    tokens: vec!["boundary_term".to_string()],
                    ..Default::default()
                })
                .collect();
            units.extend((posting_size..unit_count).map(|i| FunctionUnit {
                path: format!("padding_{i}.rs"),
                name: format!("padding_{i}"),
                start_line: 1,
                end_line: 1,
                tokens: vec![format!("singleton_{i}")],
                ..Default::default()
            }));
            let docs: Vec<&[String]> = units.iter().map(|unit| unit.tokens.as_slice()).collect();
            let idf = IdfStats::build(&docs);
            detect_clusters_disclosed(&units, &idf, 1, 1.1, 2, |_| "test".into()).1
        };

        let below = run(first_reachable_unit_count - 1);
        assert_eq!(
            below.unit_df_cap as usize, FULL_POSTING_PAIR_LIMIT,
            "the quarter-population cap immediately below the boundary is the full-pair limit"
        );
        assert_eq!(below.oversized_postings, 0);
        assert_eq!(
            below.filtered_terms,
            vec![("boundary_term".to_string(), posting_size as u32)]
        );

        let at_boundary = run(first_reachable_unit_count);
        assert_eq!(at_boundary.unit_df_cap as usize, posting_size);
        assert!(at_boundary.filtered_terms.is_empty());
        assert_eq!(
            at_boundary.oversized_postings, 1,
            "the first surviving posting above the full-pair limit must take bucketing"
        );
    }

    #[test]
    fn nothing_is_clustered_below_threshold() {
        let body_a = r#"
            apply_changeset(); workstream(); item(); base_version();
            authority(); transition(); claim(); occ_check();
            schema_validate(); apply_overlay(); rebase();
        "#;
        let body_b = r#"
            render_status(); paint_pane(); cursor(); keystroke();
            scroll(); redraw(); selection(); event_loop();
            input_event(); ui_state(); refresh();
        "#;
        let pad = r#"
            corpus padding stable idf shape ensures non-trivial vocabulary
            spread across documents distinct subject matter unrelated.
        "#;
        let units = vec![
            fu("a.rs", "auth_a", body_a),
            fu("b.rs", "tui_b", body_b),
            fu("c.rs", "pad_c", pad),
        ];
        let docs: Vec<&[String]> = units.iter().map(|u| u.tokens.as_slice()).collect();
        let idf = IdfStats::build(&docs);
        let clusters = detect_clusters(&units, &idf, 5, 0.95, 2, |_| "core".into());
        assert!(clusters.is_empty(), "got: {clusters:?}");
    }

    #[test]
    fn transitive_cluster_similarity_covers_pair_never_compared_by_finder() {
        // A and C share no term, so rare-term blocking never offers that pair to the
        // finder. B bridges them with one vocabulary on each side. Both graph edges
        // clear the threshold, but the cluster's advertised similarity must include
        // the unscored A/C pair rather than average only its selected-high edges.
        let repeated = |term: &str| vec![term.to_string(); 6];
        let mut bridge = repeated("left_bridge");
        bridge.extend(repeated("right_bridge"));
        let units = vec![
            FunctionUnit {
                path: "a.rs".into(),
                name: "left".into(),
                start_line: 1,
                end_line: 1,
                tokens: repeated("left_bridge"),
                ..Default::default()
            },
            FunctionUnit {
                path: "b.rs".into(),
                name: "bridge".into(),
                start_line: 1,
                end_line: 1,
                tokens: bridge,
                ..Default::default()
            },
            FunctionUnit {
                path: "c.rs".into(),
                name: "right".into(),
                start_line: 1,
                end_line: 1,
                tokens: repeated("right_bridge"),
                ..Default::default()
            },
        ];
        let docs: Vec<&[String]> = units.iter().map(|u| u.tokens.as_slice()).collect();
        let idf = IdfStats::build(&docs);
        let (candidate_pairs, _) = idf.candidate_pairs_disclosed(&docs, |u| u, 8);
        assert_eq!(candidate_pairs, vec![(0, 1), (1, 2)]);

        let vectors: Vec<_> = units.iter().map(|u| idf.vector(&u.tokens)).collect();
        let edge_mean = (cosine_similarity(&vectors[0], &vectors[1])
            + cosine_similarity(&vectors[1], &vectors[2]))
            / 2.0;
        let all_pair_mean = (edge_mean * 2.0 + cosine_similarity(&vectors[0], &vectors[2])) / 3.0;
        let clusters = detect_clusters(&units, &idf, 1, 0.6, 2, |_| "core".into());

        assert_eq!(clusters.len(), 1, "probe must form one transitive cluster");
        assert_eq!(clusters[0].participants.len(), 3);
        assert!(
            edge_mean > 0.6,
            "both finder edges must clear the threshold"
        );
        assert!(
            cosine_similarity(&vectors[0], &vectors[2]) < 0.6,
            "the never-compared pair must not clear the threshold"
        );
        assert!((clusters[0].similarity - all_pair_mean).abs() < 1e-12);
        assert!(clusters[0].similarity < edge_mean);
    }

    #[test]
    fn tied_clusters_remain_deterministic_across_repeated_hash_seeds() {
        // Both clusters have similarity 1.0 and the same first path, which makes
        // the final cluster comparator return Equal. Candidate pairs are already
        // totally ordered in vector.rs, and BTreeMap root traversal therefore
        // gives the stable arrival order that stable slice::sort preserves.
        let alpha = "alpha_one alpha_two alpha_three alpha_four alpha_five alpha_six";
        let beta = "beta_one beta_two beta_three beta_four beta_five beta_six";
        let pad = "padding tokens remain wholly unrelated to both duplicate groups";
        let units = vec![
            fu("shared.rs", "alpha_a", alpha),
            fu("shared.rs", "alpha_b", alpha),
            fu("shared.rs", "beta_a", beta),
            fu("shared.rs", "beta_b", beta),
            fu("pad_1.rs", "pad_1", pad),
            fu(
                "pad_2.rs",
                "pad_2",
                "other disjoint vocabulary for idf shape only",
            ),
        ];
        let docs: Vec<&[String]> = units.iter().map(|u| u.tokens.as_slice()).collect();
        let idf = IdfStats::build(&docs);
        let render = || {
            detect_clusters(&units, &idf, 5, 0.999, 2, |_| "core".into())
                .into_iter()
                .map(|cluster| {
                    cluster
                        .participants
                        .into_iter()
                        .map(|participant| participant.function_name)
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        let expected = render();
        assert_eq!(expected.len(), 2, "probe must construct two tied clusters");
        for _ in 0..64 {
            assert_eq!(render(), expected);
        }
    }

    #[test]
    fn tied_clusters_order_is_independent_of_input_unit_order() {
        let alpha = "alpha_one alpha_two alpha_three alpha_four alpha_five alpha_six";
        let beta = "beta_one beta_two beta_three beta_four beta_five beta_six";
        let pad = "padding tokens remain wholly unrelated to both duplicate groups";
        let units_ab = vec![
            fu("shared.rs", "alpha_a", alpha),
            fu("shared.rs", "alpha_b", alpha),
            fu("shared.rs", "beta_a", beta),
            fu("shared.rs", "beta_b", beta),
            fu("pad_1.rs", "pad_1", pad),
            fu(
                "pad_2.rs",
                "pad_2",
                "other disjoint vocabulary for idf shape only",
            ),
        ];
        let units_ba = vec![
            fu("shared.rs", "beta_a", beta),
            fu("shared.rs", "beta_b", beta),
            fu("shared.rs", "alpha_a", alpha),
            fu("shared.rs", "alpha_b", alpha),
            fu("pad_1.rs", "pad_1", pad),
            fu(
                "pad_2.rs",
                "pad_2",
                "other disjoint vocabulary for idf shape only",
            ),
        ];
        let docs: Vec<&[String]> = units_ab.iter().map(|u| u.tokens.as_slice()).collect();
        let idf = IdfStats::build(&docs);
        let res_ab = detect_clusters(&units_ab, &idf, 5, 0.999, 2, |_| "core".into());
        let res_ba = detect_clusters(&units_ba, &idf, 5, 0.999, 2, |_| "core".into());
        assert_eq!(res_ab.len(), 2);
        assert_eq!(res_ba.len(), 2);
        let names_ab: Vec<Vec<_>> = res_ab
            .into_iter()
            .map(|c| {
                c.participants
                    .into_iter()
                    .map(|p| p.function_name)
                    .collect()
            })
            .collect();
        let names_ba: Vec<Vec<_>> = res_ba
            .into_iter()
            .map(|c| {
                c.participants
                    .into_iter()
                    .map(|p| p.function_name)
                    .collect()
            })
            .collect();
        assert_eq!(names_ab, names_ba);
    }

    #[test]
    fn participants_sharing_a_start_line_order_by_name_not_arrival() {
        // One macro expansion yields several functions at the same span, so (path,
        // start_line) is not unique. The existing tie test cannot catch this: every
        // unit it builds has start_line 1, but it lists `alpha_a` before `alpha_b` in
        // both input orders, so arrival order never actually differs for a tied pair.
        // Here the two tied participants are swapped between the two inputs.
        let body = "expanded_one expanded_two expanded_three expanded_four expanded_five";
        let pad = "padding tokens remain wholly unrelated to the duplicate group";
        let build = |first: &str, second: &str| {
            vec![
                fu("macro_site.rs", first, body),
                fu("macro_site.rs", second, body),
                fu("pad_1.rs", "pad_1", pad),
                fu(
                    "pad_2.rs",
                    "pad_2",
                    "other disjoint vocabulary for idf shape only",
                ),
            ]
        };
        let units_az = build("a_fn", "z_fn");
        let units_za = build("z_fn", "a_fn");
        // Precondition: the tied pair really does share path, start_line and end_line,
        // so the old (path, start_line) key compares them Equal.
        assert_eq!(units_az[0].path, units_az[1].path);
        assert_eq!(units_az[0].start_line, units_az[1].start_line);
        assert_eq!(units_az[0].end_line, units_az[1].end_line);

        let names = |units: &[FunctionUnit]| {
            let docs: Vec<&[String]> = units.iter().map(|u| u.tokens.as_slice()).collect();
            let idf = IdfStats::build(&docs);
            let clusters = detect_clusters(units, &idf, 5, 0.999, 2, |_| "core".into());
            assert_eq!(
                clusters.len(),
                1,
                "the tied pair must form exactly one cluster"
            );
            clusters
                .into_iter()
                .next()
                .unwrap()
                .participants
                .into_iter()
                .map(|p| p.function_name)
                .collect::<Vec<_>>()
        };

        assert_eq!(
            names(&units_az),
            vec!["a_fn".to_string(), "z_fn".to_string()]
        );
        assert_eq!(
            names(&units_za),
            vec!["a_fn".to_string(), "z_fn".to_string()]
        );
    }

    /// Regression test (`[[HE1097]]`): coincidental vocabulary matches with unrelated AST
    /// structure and low token-shingle overlap must be rejected even when raw bag-of-words
    /// TF-IDF cosine exceeds `0.82`, while true near-duplicate siblings still fire.
    /// Fails if `passes_structural_overlap` is removed.
    #[test]
    fn he1097_structural_and_shingle_gate_rejects_coincidental_vocab_matches() {
        let struct_builder = r#"
fn build_manifest(
    overlay: u32,
    changeset: u32,
    authority: u32,
    checkpoint: u32,
    snapshot: u32,
    journal: u32,
    projection: u32,
    transition: u32,
    ledger: u32,
    quorum: u32,
    epoch: u32,
    replica: u32,
) -> Manifest {
    Manifest {
        overlay,
        changeset,
        authority,
        checkpoint,
        snapshot,
        journal,
        projection,
        transition,
        ledger,
        quorum,
        epoch,
        replica,
    }
}
"#;
        let control_flow = r#"
fn audit_manifest(
    replica: u32,
    epoch: u32,
    quorum: u32,
    ledger: u32,
    transition: u32,
    projection: u32,
    journal: u32,
    snapshot: u32,
    checkpoint: u32,
    authority: u32,
    changeset: u32,
    overlay: u32,
) -> Result<(), Error> {
    for _ in 0..replica {
        if epoch > quorum {
            while ledger > transition {
                if projection > journal {
                    match snapshot {
                        0 => {
                            if checkpoint > authority {
                                changeset.apply(overlay)?;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
    }
    Ok(())
}
"#;
        let sibling_a = r#"
fn sync_primary(packet: u32) -> u32 {
    let checksum = packet.wrapping_mul(31);
    let rotated = checksum.rotate_left(5);
    let envelope = rotated ^ checksum;
    let payload = envelope.wrapping_add(17);
    let encoded = payload.rotate_right(3);
    let transfer = encoded ^ envelope;
    transfer.wrapping_sub(checksum)
}
"#;
        let sibling_b = r#"
fn sync_secondary(packet: u32) -> u32 {
    let checksum = packet.wrapping_mul(31);
    let rotated = checksum.rotate_left(5);
    let envelope = rotated ^ checksum;
    let payload = envelope.wrapping_add(17);
    let encoded = payload.rotate_right(3);
    let transfer = encoded ^ envelope;
    transfer.wrapping_sub(checksum)
}
"#;
        let pad1 = "fn pad_one() { alpha_pad(); beta_pad(); gamma_pad(); delta_pad(); }";
        let pad2 = "fn pad_two() { epsilon_pad(); zeta_pad(); theta_pad(); iota_pad(); }";
        let pad3 = "fn pad_three() { kappa_pad(); lambda_pad(); sigma_pad(); omega_pad(); }";

        let (f1, u1) = super::super::units::collect_units_from_source("a.rs", struct_builder);
        let (f2, u2) = super::super::units::collect_units_from_source("b.rs", control_flow);
        let (f3, u3) = super::super::units::collect_units_from_source("c.rs", sibling_a);
        let (f4, u4) = super::super::units::collect_units_from_source("d.rs", sibling_b);
        let (f5, u5) = super::super::units::collect_units_from_source("e.rs", pad1);
        let (f6, u6) = super::super::units::collect_units_from_source("f.rs", pad2);
        let (f7, u7) = super::super::units::collect_units_from_source("g.rs", pad3);

        let idf = IdfStats::build(&[
            f1.tokens.as_slice(),
            f2.tokens.as_slice(),
            f3.tokens.as_slice(),
            f4.tokens.as_slice(),
            f5.tokens.as_slice(),
            f6.tokens.as_slice(),
            f7.tokens.as_slice(),
        ]);

        // Precondition: raw bag-of-words cosine between struct_builder and control_flow exceeds 0.82.
        let raw_cos = cosine_similarity(&idf.vector(&u1[0].tokens), &idf.vector(&u2[0].tokens));
        assert!(
            raw_cos >= 0.82,
            "fixture must have raw bag-of-words cosine >= 0.82, got {raw_cos:.3}"
        );

        let all_units: Vec<_> = u1
            .into_iter()
            .chain(u2)
            .chain(u3)
            .chain(u4)
            .chain(u5)
            .chain(u6)
            .chain(u7)
            .collect();
        let clusters = detect_clusters(&all_units, &idf, 8, 0.82, 2, |p| p.to_string());
        let names: Vec<Vec<&str>> = clusters
            .iter()
            .map(|c| {
                c.participants
                    .iter()
                    .map(|p| p.function_name.as_str())
                    .collect()
            })
            .collect();
        assert_eq!(names, vec![vec!["sync_primary", "sync_secondary"]]);
    }

    /// Regression test (`[[HE1097]]`): pairs whose token length ratio exceeds `3x` must be
    /// rejected even with high TF-IDF cosine and identical structure/shingles, while pairs
    /// within `<= 3x` continue to cluster. Fails if the `MAX_LENGTH_RATIO` check is removed.
    #[test]
    fn he1097_length_ratio_gate_rejects_over_3x_disparity() {
        let short_body = "apply_changeset(ctx); validate_overlay(ctx); commit_ledger(ctx);";
        let long_body = short_body.repeat(4); // 4x longer -> > 3x
        let medium_body = short_body.repeat(2); // 2x longer -> <= 3x
        let pad = "unrelated_padding_one unrelated_padding_two unrelated_padding_three";

        let units_over = vec![
            fu("a.rs", "short_fn", short_body),
            fu("b.rs", "long_fn", &long_body),
            fu("c.rs", "pad_fn", pad),
        ];
        let docs_over: Vec<&[String]> = units_over.iter().map(|u| u.tokens.as_slice()).collect();
        let idf_over = IdfStats::build(&docs_over);
        let raw_cos = cosine_similarity(
            &idf_over.vector(&units_over[0].tokens),
            &idf_over.vector(&units_over[1].tokens),
        );
        assert!(raw_cos >= 0.99, "precondition: raw cosine={raw_cos}");
        assert!(
            detect_clusters(&units_over, &idf_over, 4, 0.82, 2, |p| p.into()).is_empty(),
            "4x length disparity must be rejected"
        );

        let units_ok = vec![
            fu("a.rs", "short_fn", short_body),
            fu("b.rs", "medium_fn", &medium_body),
            fu("c.rs", "pad_fn", pad),
        ];
        let docs_ok: Vec<&[String]> = units_ok.iter().map(|u| u.tokens.as_slice()).collect();
        let idf_ok = IdfStats::build(&docs_ok);
        let clusters_ok = detect_clusters(&units_ok, &idf_ok, 4, 0.82, 2, |p| p.into());
        assert_eq!(clusters_ok.len(), 1, "2x length ratio must remain allowed");
    }

    /// Regression test (`[[HE1097]]`): `self.<field>.*` receiver prefixes must be down-weighted
    /// so two methods accessing the same struct fields while performing distinct operations do not
    /// cross the `0.82` threshold, whereas true near-duplicate methods on the same fields still
    /// fire. Fails if `SELF_FIELD_TOKEN_WEIGHT` down-weighting is reverted to `1.0`.
    #[test]
    fn he1097_self_field_receiver_prefixes_are_downweighted() {
        let src_a = r#"
impl Coordinator {
    fn initialize_pipeline(&mut self) {
        self.workspace_config.bootstrap();
        self.workspace_config.seed();
        self.workspace_config.prepare();
        self.workspace_config.enable();
        self.workspace_config.prime();
        self.connection_pool.warm();
        self.connection_pool.reserve();
        self.connection_pool.preallocate();
        self.connection_pool.verify();
        self.connection_pool.connect();
        self.telemetry_sink.subscribe();
        self.telemetry_sink.register();
        self.telemetry_sink.activate();
        self.telemetry_sink.attach();
        self.telemetry_sink.announce();
    }
}
"#;
        let src_b = r#"
impl Coordinator {
    fn teardown_pipeline(&mut self) {
        self.workspace_config.archive();
        self.workspace_config.purge();
        self.workspace_config.finalize();
        self.workspace_config.disable();
        self.workspace_config.compact();
        self.connection_pool.evict();
        self.connection_pool.shutdown();
        self.connection_pool.reclaim();
        self.connection_pool.close();
        self.connection_pool.drop_idle();
        self.telemetry_sink.disconnect();
        self.telemetry_sink.flush();
        self.telemetry_sink.deactivate();
        self.telemetry_sink.detach();
        self.telemetry_sink.silence();
    }
}
"#;
        let src_a_clone = r#"
impl MirrorCoordinator {
    fn initialize_backup(&mut self) {
        self.workspace_config.bootstrap();
        self.workspace_config.seed();
        self.workspace_config.prepare();
        self.workspace_config.enable();
        self.workspace_config.prime();
        self.connection_pool.warm();
        self.connection_pool.reserve();
        self.connection_pool.preallocate();
        self.connection_pool.verify();
        self.connection_pool.connect();
        self.telemetry_sink.subscribe();
        self.telemetry_sink.register();
        self.telemetry_sink.activate();
        self.telemetry_sink.attach();
        self.telemetry_sink.announce();
    }
}
"#;
        let pad1 = "fn pad_a() { alpha_pad(); beta_pad(); gamma_pad(); delta_pad(); }";
        let pad2 = "fn pad_b() { epsilon_pad(); zeta_pad(); theta_pad(); iota_pad(); }";
        let pad3 = "fn pad_c() { kappa_pad(); lambda_pad(); sigma_pad(); omega_pad(); }";
        let pad4 = "fn pad_d() { quartz_pad(); basalt_pad(); granite_pad(); marble_pad(); }";

        let (fa, ua) = super::super::units::collect_units_from_source("a.rs", src_a);
        let (fb, ub) = super::super::units::collect_units_from_source("b.rs", src_b);
        let (fc, uc) = super::super::units::collect_units_from_source("c.rs", src_a_clone);
        let (fp1, up1) = super::super::units::collect_units_from_source("p1.rs", pad1);
        let (fp2, up2) = super::super::units::collect_units_from_source("p2.rs", pad2);
        let (fp3, up3) = super::super::units::collect_units_from_source("p3.rs", pad3);
        let (fp4, up4) = super::super::units::collect_units_from_source("p4.rs", pad4);

        let idf = IdfStats::build(&[
            fa.tokens.as_slice(),
            fb.tokens.as_slice(),
            fc.tokens.as_slice(),
            fp1.tokens.as_slice(),
            fp2.tokens.as_slice(),
            fp3.tokens.as_slice(),
            fp4.tokens.as_slice(),
        ]);

        // Precondition: unweighted TF-IDF cosine between initialize and teardown is inflated >= 0.82
        // solely because of repeated `self.<field>.*` prefixes!
        let unweighted = cosine_similarity(&idf.vector(&ua[0].tokens), &idf.vector(&ub[0].tokens));
        assert!(
            unweighted >= 0.82,
            "precondition: unweighted cosine should exceed 0.82 due to self.<field> inflation, got {unweighted:.3}"
        );

        let all_units: Vec<_> = ua
            .into_iter()
            .chain(ub)
            .chain(uc)
            .chain(up1)
            .chain(up2)
            .chain(up3)
            .chain(up4)
            .collect();
        let clusters = detect_clusters(&all_units, &idf, 8, 0.82, 2, |p| p.to_string());
        let names: Vec<Vec<&str>> = clusters
            .iter()
            .map(|c| {
                c.participants
                    .iter()
                    .map(|p| p.function_name.as_str())
                    .collect()
            })
            .collect();
        assert_eq!(
            names,
            vec![vec!["initialize_pipeline", "initialize_backup"]],
            "distinct methods sharing self.<field> prefixes must be excluded while true clones still fire"
        );
    }

    /// Regression test (`[[HE1097]]`): a caller and a helper it directly invokes must NOT be
    /// flagged as cross-peer duplicates, while two sibling functions with no direct call edge
    /// still fire. Fails if `is_direct_caller_callee` is removed.
    #[test]
    fn he1097_direct_caller_callee_excluded_from_cross_peer_duplication() {
        let caller_src = r#"
pub fn orchestrate_changeset(packet: u32) -> u32 {
    let checksum = packet.wrapping_mul(31);
    let rotated = checksum.rotate_left(5);
    let envelope = rotated ^ checksum;
    let payload = envelope.wrapping_add(17);
    let encoded = payload.rotate_right(3);
    apply_changeset_helper(encoded ^ envelope)
}
"#;
        let callee_src = r#"
pub fn apply_changeset_helper(packet: u32) -> u32 {
    let checksum = packet.wrapping_mul(31);
    let rotated = checksum.rotate_left(5);
    let envelope = rotated ^ checksum;
    let payload = envelope.wrapping_add(17);
    let encoded = payload.rotate_right(3);
    encoded ^ envelope
}
"#;
        let sibling_src = r#"
pub fn duplicate_changeset_sibling(packet: u32) -> u32 {
    let checksum = packet.wrapping_mul(31);
    let rotated = checksum.rotate_left(5);
    let envelope = rotated ^ checksum;
    let payload = envelope.wrapping_add(17);
    let encoded = payload.rotate_right(3);
    encoded ^ envelope
}
"#;
        let pad = "pub fn unrelated_pad() { quartz_token(); basalt_token(); granite_token(); }";

        let (f1, u1) = super::super::units::collect_units_from_source("src/auth.rs", caller_src);
        let (f2, u2) = super::super::units::collect_units_from_source("src/adapter.rs", callee_src);
        let (f3, u3) = super::super::units::collect_units_from_source("src/cli.rs", sibling_src);
        let (f4, u4) = super::super::units::collect_units_from_source("src/pad.rs", pad);

        let idf = IdfStats::build(&[
            f1.tokens.as_slice(),
            f2.tokens.as_slice(),
            f3.tokens.as_slice(),
            f4.tokens.as_slice(),
        ]);

        // Precondition: caller and callee have >= 0.82 TF-IDF cosine.
        let cos = cosine_similarity(&idf.vector(&u1[0].tokens), &idf.vector(&u2[0].tokens));
        assert!(cos >= 0.82, "precondition: caller-callee cosine={cos:.3}");

        // Caller + callee alone must produce zero clusters.
        let pair_only = vec![u1[0].clone(), u2[0].clone(), u4[0].clone()];
        let pair_clusters = detect_clusters(&pair_only, &idf, 8, 0.82, 2, |p| {
            if p.contains("auth") {
                "authority".into()
            } else {
                "adapter".into()
            }
        });
        assert!(
            pair_clusters.is_empty(),
            "direct caller-callee pair must not be flagged as duplicate: {pair_clusters:?}"
        );

        // Callee + unrelated cross-peer sibling (no call edge) MUST still cluster!
        let sibling_pair = vec![u2[0].clone(), u3[0].clone(), u4[0].clone()];
        let sibling_clusters = detect_clusters(&sibling_pair, &idf, 8, 0.82, 2, |p| {
            if p.contains("adapter") {
                "adapter".into()
            } else {
                "cli".into()
            }
        });
        assert_eq!(sibling_clusters.len(), 1);
        let names: Vec<&str> = sibling_clusters[0]
            .participants
            .iter()
            .map(|p| p.function_name.as_str())
            .collect();
        assert_eq!(
            names,
            vec!["apply_changeset_helper", "duplicate_changeset_sibling"]
        );
    }

    #[test]
    fn he1097_v6_external_qualified_call_does_not_suppress_unrelated_peer_duplicate() {
        let alpha_src = r#"
pub fn helper(packet: u32) -> u32 {
    let checksum = packet.wrapping_mul(31);
    let rotated = checksum.rotate_left(5);
    let envelope = rotated ^ checksum;
    let payload = envelope.wrapping_add(17);
    let encoded = payload.rotate_right(3);
    external::helper(encoded ^ envelope)
}
"#;
        let beta_src = r#"
pub fn helper(packet: u32) -> u32 {
    let checksum = packet.wrapping_mul(31);
    let rotated = checksum.rotate_left(5);
    let envelope = rotated ^ checksum;
    let payload = envelope.wrapping_add(17);
    let encoded = payload.rotate_right(3);
    encoded ^ envelope
}
"#;
        let gamma_calls_beta = r#"
pub fn helper(packet: u32) -> u32 {
    let checksum = packet.wrapping_mul(31);
    let rotated = checksum.rotate_left(5);
    let envelope = rotated ^ checksum;
    let payload = envelope.wrapping_add(17);
    let encoded = payload.rotate_right(3);
    beta::helper(encoded ^ envelope)
}
"#;
        let same_mod_src = r#"
pub fn orchestrate(packet: u32) -> u32 {
    let checksum = packet.wrapping_mul(31);
    let rotated = checksum.rotate_left(5);
    let envelope = rotated ^ checksum;
    let payload = envelope.wrapping_add(17);
    let encoded = payload.rotate_right(3);
    helper(encoded ^ envelope)
}
pub fn helper(packet: u32) -> u32 {
    let checksum = packet.wrapping_mul(31);
    let rotated = checksum.rotate_left(5);
    let envelope = rotated ^ checksum;
    let payload = envelope.wrapping_add(17);
    let encoded = payload.rotate_right(3);
    encoded ^ envelope
}
"#;
        let pad = "pub fn unrelated_pad() { quartz_token(); basalt_token(); granite_token(); }";

        let (fa, ua) = super::super::units::collect_units_from_source("src/alpha.rs", alpha_src);
        let (fb, ub) = super::super::units::collect_units_from_source("src/beta.rs", beta_src);
        let (fg, ug) =
            super::super::units::collect_units_from_source("src/gamma.rs", gamma_calls_beta);
        let (fs, us) =
            super::super::units::collect_units_from_source("src/same_mod.rs", same_mod_src);
        let (fp, up) = super::super::units::collect_units_from_source("src/pad.rs", pad);

        let idf = IdfStats::build(&[
            fa.tokens.as_slice(),
            fb.tokens.as_slice(),
            fg.tokens.as_slice(),
            fs.tokens.as_slice(),
            fp.tokens.as_slice(),
        ]);

        // 1. alpha::helper calls external::helper(), which is NOT beta::helper().
        //    They MUST still cluster as duplicates.
        let ext_pair = vec![ua[0].clone(), ub[0].clone(), up[0].clone()];
        let ext_clusters = detect_clusters(&ext_pair, &idf, 8, 0.82, 2, |p| p.to_string());
        assert_eq!(
            ext_clusters.len(),
            1,
            "calling external::helper() must not suppress near-duplicate peer src/beta.rs::helper"
        );

        // 2. gamma::helper calls beta::helper(), matching src/beta.rs's module scope -> excluded.
        let qual_pair = vec![ug[0].clone(), ub[0].clone(), up[0].clone()];
        let qual_clusters = detect_clusters(&qual_pair, &idf, 8, 0.82, 2, |p| p.to_string());
        assert!(
            qual_clusters.is_empty(),
            "matching qualified call beta::helper() must still exclude caller-callee: {qual_clusters:?}"
        );

        // 3. Same-module unqualified caller-callee -> excluded.
        let same_pair = vec![us[0].clone(), us[1].clone(), up[0].clone()];
        let same_clusters = detect_clusters(&same_pair, &idf, 8, 0.82, 2, |p| p.to_string());
        assert!(
            same_clusters.is_empty(),
            "same-module direct caller-callee must still be excluded: {same_clusters:?}"
        );
    }
}
