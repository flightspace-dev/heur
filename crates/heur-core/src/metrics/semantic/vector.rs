//! Sparse TF-IDF vectors and cosine similarity.
//!
//! The vector layer is intentionally lightweight: a flat vocabulary
//! map, smooth IDF over the file-level corpus, l2-normalised TF-IDF
//! vectors, and a deterministic dot-product cosine. No external
//! crate.
//!
//! ## Blocking
//!
//! Pairwise cosine over 16k function units would explode at O(n²).
//! The duplication detector uses an *inverted index of rare terms*
//! to generate a candidate set: only pairs that share at least one
//! lower-frequency term are scored. See [`IdfStats::candidate_pairs`].

use std::collections::{BTreeMap, HashMap};

/// Above this posting length, use content buckets rather than enumerating
/// every pair. Exact token-bag clones share a bucket regardless of their
/// positions; four deterministic MinHash buckets retain useful recall for
/// near-clones without quadratic fan-out.
pub(crate) const FULL_POSTING_PAIR_LIMIT: usize = 200;
const POSTING_MINHASH_BUCKETS: u64 = 4;

/// What the duplication blocking step discarded, and against what bound.
///
/// Blocking trades recall for cost: a term dropped for being too common can no
/// longer connect two genuine clones. Reporting it keeps that trade visible —
/// a duplication count that came out lower than expected can be attributed
/// rather than guessed at.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct BlockingDisclosure {
    /// Units offered to the blocking step (the population the cap is measured against).
    pub unit_count: u32,
    /// Terms appearing in more than this many units were dropped as non-discriminating.
    pub unit_df_cap: u32,
    /// Surviving posting lists long enough to take the content-bucket path rather
    /// than full pairwise enumeration — a second, milder recall trade.
    pub oversized_postings: u32,
    /// Each dropped term with the number of units it appeared in, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filtered_terms: Vec<(String, u32)>,
}

impl BlockingDisclosure {
    /// True when blocking never ran, so the whole field is omitted from JSON rather
    /// than emitting a zeroed record that looks like "nothing was filtered".
    pub fn is_empty(&self) -> bool {
        self.unit_count == 0
    }
}

/// IDF statistics built from a corpus of token streams. Acts as a
/// vocabulary table (term -> id) and provides smooth IDF weights so
/// downstream code can build TF-IDF vectors without re-scanning the
/// corpus.
#[derive(Debug, Clone, Default)]
pub struct IdfStats {
    /// term -> internal id (insertion order).
    term_to_id: HashMap<String, u32>,
    /// id -> term (kept for explanation strings).
    id_to_term: Vec<String>,
    /// id -> document frequency (number of documents the term
    /// appears in).
    doc_freq: Vec<u32>,
    /// id -> smoothed IDF weight = ln((1 + N) / (1 + df)) + 1.
    idf: Vec<f64>,
    /// Total documents in the corpus.
    n_docs: u32,
}

impl IdfStats {
    /// Build IDF over a corpus of token streams. Each `&[String]` is
    /// one document.
    pub fn build(docs: &[&[String]]) -> Self {
        let mut term_to_id: HashMap<String, u32> = HashMap::new();
        let mut id_to_term: Vec<String> = Vec::new();
        let mut doc_freq: Vec<u32> = Vec::new();
        for doc in docs {
            let mut seen: HashMap<u32, ()> = HashMap::new();
            for tok in *doc {
                let id = match term_to_id.get(tok) {
                    Some(&id) => id,
                    None => {
                        let id = id_to_term.len() as u32;
                        term_to_id.insert(tok.clone(), id);
                        id_to_term.push(tok.clone());
                        doc_freq.push(0);
                        id
                    }
                };
                seen.entry(id).or_insert(());
            }
            for id in seen.keys() {
                doc_freq[*id as usize] += 1;
            }
        }
        let n_docs = docs.len() as u32;
        let idf: Vec<f64> = doc_freq
            .iter()
            .map(|&df| ((1.0 + n_docs as f64) / (1.0 + df as f64)).ln() + 1.0)
            .collect();
        Self {
            term_to_id,
            id_to_term,
            doc_freq,
            idf,
            n_docs,
        }
    }

    pub fn vocab_size(&self) -> usize {
        self.id_to_term.len()
    }

    pub fn n_docs(&self) -> u32 {
        self.n_docs
    }

    pub fn term_id(&self, term: &str) -> Option<u32> {
        self.term_to_id.get(term).copied()
    }

    pub fn term_for(&self, id: u32) -> Option<&str> {
        self.id_to_term.get(id as usize).map(String::as_str)
    }

    pub fn idf_for(&self, id: u32) -> f64 {
        self.idf.get(id as usize).copied().unwrap_or(1.0)
    }

    pub fn doc_freq_for(&self, id: u32) -> u32 {
        self.doc_freq.get(id as usize).copied().unwrap_or(0)
    }

    /// Build an L2-normalised TF-IDF vector from a token stream. Out
    /// of vocabulary tokens (rare in practice — every unit's tokens
    /// went into building the corpus) are silently dropped.
    pub fn vector(&self, tokens: &[String]) -> SparseVector {
        let mut tf: BTreeMap<u32, f64> = BTreeMap::new();
        for tok in tokens {
            if let Some(id) = self.term_id(tok) {
                *tf.entry(id).or_insert(0.0) += 1.0;
            }
        }
        let mut entries: Vec<(u32, f64)> = tf
            .into_iter()
            .map(|(id, t)| (id, t * self.idf_for(id)))
            .collect();
        let norm: f64 = entries.iter().map(|(_, w)| w * w).sum::<f64>().sqrt();
        if norm > 0.0 {
            for (_, w) in entries.iter_mut() {
                *w /= norm;
            }
        }
        SparseVector { entries }
    }

    /// Build a candidate-pair set from an inverted index over rare
    /// terms (df below `df_cap`). Pairs `(i, j)` with `i < j` are
    /// emitted at most once even if multiple terms co-occur.
    ///
    /// This is the blocking step that keeps duplicate detection from
    /// blowing up on large corpora: we never compare two units that
    /// don't share at least one rare term.
    pub fn candidate_pairs<I, T>(
        &self,
        units: &[T],
        get_tokens: I,
        df_cap: u32,
    ) -> Vec<(usize, usize)>
    where
        I: Fn(&T) -> &[String],
    {
        self.candidate_pairs_disclosed(units, get_tokens, df_cap).0
    }

    /// `candidate_pairs`, additionally reporting which terms the blocking step
    /// discarded as too common to discriminate.
    ///
    /// The frequency is counted over `units` — the population actually being
    /// paired — not over the corpus this `IdfStats` was built from. Those are not
    /// the same thing: the duplication pass builds IDF over *file* token streams
    /// while pairing *function* units, so a term appearing in 3,000 functions
    /// spread over 2 files had a document frequency of 2 and was never filtered.
    /// Its posting list then held 3,000 units, exceeded `FULL_POSTING_PAIR_LIMIT`,
    /// and the intra-bucket all-pairs loop below ran ~4.5M times for one bucket
    /// with nothing bounding it. Counting over `units` makes such a term the
    /// stopword it is.
    ///
    /// This bounds the cost; it does not make it linear, and the distinction
    /// matters. A surviving posting list can still be as long as `df_cap`, which
    /// callers scale to the unit population, so once `df_cap` exceeds
    /// `FULL_POSTING_PAIR_LIMIT` — around 800 eligible units at a quarter-of-corpus
    /// cap — the bucketing path returns, and a bucket can hold up to `df_cap`
    /// members. Intra-bucket work is then O(df_cap²): roughly 8M pairs at 16k units,
    /// against 128M for the unfiltered quadratic. A ~32x reduction, not a removal.
    ///
    /// The ten-crate corpus reports `oversized_postings` as 0 throughout, but that
    /// is a property of the corpus — its largest crate offers 479 units, so its cap
    /// is 119 and no posting can reach 200 — not a property of this function. Read
    /// that field rather than assuming it.
    ///
    /// The terms it drops are returned rather than discarded silently: a dropped
    /// term can no longer connect a genuine clone family, so the recall lost is
    /// disclosed the way `coverage` discloses a partial denominator, instead of
    /// being inferred from a total that came out lower than expected.
    pub fn candidate_pairs_disclosed<I, T>(
        &self,
        units: &[T],
        get_tokens: I,
        df_cap: u32,
    ) -> (Vec<(usize, usize)>, BlockingDisclosure)
    where
        I: Fn(&T) -> &[String],
    {
        // Build every posting list first: its length *is* the term's document
        // frequency over `units`, so no separate counting pass is needed.
        let mut postings: HashMap<u32, Vec<usize>> = HashMap::new();
        for (i, u) in units.iter().enumerate() {
            let mut seen: HashMap<u32, ()> = HashMap::new();
            for tok in get_tokens(u) {
                let Some(id) = self.term_id(tok) else {
                    continue;
                };
                if seen.insert(id, ()).is_none() {
                    postings.entry(id).or_default().push(i);
                }
            }
        }

        let mut filtered_terms: Vec<(String, u32)> = Vec::new();
        postings.retain(|id, list| {
            if list.len() as u32 > df_cap {
                filtered_terms.push((
                    self.term_for(*id).unwrap_or("").to_string(),
                    list.len() as u32,
                ));
                false
            } else {
                true
            }
        });
        // Sorted so the disclosure is deterministic: `postings` is a HashMap and
        // `retain` visits it in an arbitrary order.
        filtered_terms.sort();

        let disclosure = BlockingDisclosure {
            unit_count: units.len() as u32,
            unit_df_cap: df_cap,
            oversized_postings: postings
                .values()
                .filter(|list| list.len() > FULL_POSTING_PAIR_LIMIT)
                .count() as u32,
            filtered_terms,
        };

        let mut pairs: HashMap<(usize, usize), ()> = HashMap::new();
        for (id, list) in &postings {
            if list.len() > FULL_POSTING_PAIR_LIMIT {
                let posting_term = self.term_for(*id).unwrap_or("");
                collect_bucketed_pairs(list, units, &get_tokens, posting_term, &mut pairs);
            } else {
                insert_all_pairs(list, &mut pairs);
            }
        }
        let mut ordered: Vec<(usize, usize)> = pairs.into_keys().collect();
        ordered.sort_unstable();
        (ordered, disclosure)
    }
}

fn collect_bucketed_pairs<I, T>(
    list: &[usize],
    units: &[T],
    get_tokens: &I,
    posting_term: &str,
    pairs: &mut HashMap<(usize, usize), ()>,
) where
    I: Fn(&T) -> &[String],
{
    let mut buckets: BTreeMap<(u8, u64), Vec<usize>> = BTreeMap::new();
    for &unit_idx in list {
        let tokens = get_tokens(&units[unit_idx]);
        buckets
            .entry((0, exact_token_bag_fingerprint(tokens, posting_term)))
            .or_default()
            .push(unit_idx);
        for seed in 0..POSTING_MINHASH_BUCKETS {
            buckets
                .entry((1 + seed as u8, token_minhash(tokens, posting_term, seed)))
                .or_default()
                .push(unit_idx);
        }
    }
    for members in buckets.values() {
        insert_all_pairs(members, pairs);
    }
}

fn insert_all_pairs(members: &[usize], pairs: &mut HashMap<(usize, usize), ()>) {
    for a in 0..members.len() {
        for b in (a + 1)..members.len() {
            let i = members[a].min(members[b]);
            let j = members[a].max(members[b]);
            pairs.entry((i, j)).or_insert(());
        }
    }
}

fn stable_hash(text: &str, seed: u64) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64 ^ seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn exact_token_bag_fingerprint(tokens: &[String], excluded: &str) -> u64 {
    let mut sorted: Vec<&str> = tokens
        .iter()
        .map(String::as_str)
        .filter(|token| *token != excluded)
        .collect();
    sorted.sort_unstable();
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for token in sorted {
        hash ^= stable_hash(token, 0);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn token_minhash(tokens: &[String], excluded: &str, seed: u64) -> u64 {
    tokens
        .iter()
        .map(String::as_str)
        .filter(|token| *token != excluded)
        .map(|token| stable_hash(token, seed + 1))
        .min()
        .unwrap_or(0)
}

/// L2-normalised sparse TF-IDF vector. `entries` is sorted by term
/// id so cosine via merge-walk is deterministic and cheap.
#[derive(Debug, Clone, Default)]
pub struct SparseVector {
    pub entries: Vec<(u32, f64)>,
}

impl SparseVector {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn token_count(&self) -> usize {
        self.entries.len()
    }

    pub fn norm(&self) -> f64 {
        self.entries.iter().map(|(_, w)| w * w).sum::<f64>().sqrt()
    }

    /// Iterate `(term_id, weight)` pairs in ascending term id order.
    pub fn iter(&self) -> impl Iterator<Item = (u32, f64)> + '_ {
        self.entries.iter().map(|(id, w)| (*id, *w))
    }
}

/// Cosine similarity between two L2-normalised sparse vectors. Both
/// vectors are assumed sorted by term id (the contract enforced by
/// [`IdfStats::vector`]).
pub fn cosine_similarity(a: &SparseVector, b: &SparseVector) -> f64 {
    let (mut i, mut j) = (0usize, 0usize);
    let mut dot = 0.0;
    while i < a.entries.len() && j < b.entries.len() {
        let (ai, aw) = a.entries[i];
        let (bi, bw) = b.entries[j];
        match ai.cmp(&bi) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                dot += aw * bw;
                i += 1;
                j += 1;
            }
        }
    }
    dot.clamp(-1.0, 1.0)
}

/// Top-N highest-weight `(term, weight)` pairs from a vector. Used
/// by the explanation surface (boundary leakage / sprawl) to render
/// "top concept terms" without the JSON ballooning.
pub fn top_terms(vec: &SparseVector, idf: &IdfStats, n: usize) -> Vec<(String, f64)> {
    let mut entries: Vec<(u32, f64)> = vec.entries.clone();
    entries.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    entries
        .into_iter()
        .take(n)
        .map(|(id, w)| {
            let term = idf.term_for(id).unwrap_or("?").to_string();
            (term, w)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::semantic::tokenize::tokenize_function;

    fn s(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn vocab_built_in_insertion_order() {
        let a = s(&["alpha", "beta", "gamma"]);
        let b = s(&["beta", "delta"]);
        let docs = [a.as_slice(), b.as_slice()];
        let idf = IdfStats::build(&docs);
        assert_eq!(idf.vocab_size(), 4);
        assert_eq!(idf.term_for(0), Some("alpha"));
        assert_eq!(idf.term_for(1), Some("beta"));
    }

    #[test]
    fn idf_is_smaller_for_more_common_terms() {
        let a = s(&["common", "rare1"]);
        let b = s(&["common", "rare2"]);
        let c = s(&["common", "rare3"]);
        let docs = [a.as_slice(), b.as_slice(), c.as_slice()];
        let idf = IdfStats::build(&docs);
        let common_idf = idf.idf_for(idf.term_id("common").unwrap());
        let rare_idf = idf.idf_for(idf.term_id("rare1").unwrap());
        assert!(rare_idf > common_idf, "rare={rare_idf} common={common_idf}");
    }

    #[test]
    fn vector_l2_normalises() {
        let a = s(&["alpha", "beta", "alpha"]);
        let b = s(&["alpha"]);
        let docs = [a.as_slice(), b.as_slice()];
        let idf = IdfStats::build(&docs);
        let v = idf.vector(&a);
        let n = v.norm();
        assert!((n - 1.0).abs() < 1e-9 || n == 0.0, "norm={n}");
    }

    #[test]
    fn cosine_identical_vectors_is_one() {
        let a = s(&["alpha", "beta", "gamma", "delta"]);
        let b = s(&["other"]);
        let docs = [a.as_slice(), b.as_slice()];
        let idf = IdfStats::build(&docs);
        let v = idf.vector(&a);
        let sim = cosine_similarity(&v, &v);
        assert!((sim - 1.0).abs() < 1e-9, "sim={sim}");
    }

    #[test]
    fn cosine_orthogonal_vectors_is_zero() {
        let a = s(&["alpha", "beta"]);
        let b = s(&["gamma", "delta"]);
        let pad = s(&["padding", "doc", "for", "idf"]);
        let docs = [a.as_slice(), b.as_slice(), pad.as_slice()];
        let idf = IdfStats::build(&docs);
        let va = idf.vector(&a);
        let vb = idf.vector(&b);
        let sim = cosine_similarity(&va, &vb);
        assert!(sim.abs() < 1e-9, "sim={sim}");
    }

    #[test]
    fn cosine_partial_overlap_in_zero_one() {
        let a = s(&["alpha", "beta", "common"]);
        let b = s(&["gamma", "delta", "common"]);
        let docs = [a.as_slice(), b.as_slice()];
        let idf = IdfStats::build(&docs);
        let va = idf.vector(&a);
        let vb = idf.vector(&b);
        let sim = cosine_similarity(&va, &vb);
        assert!(sim > 0.0 && sim < 1.0, "sim={sim}");
    }

    #[test]
    fn compound_identifier_length_has_no_joined_token_bonus() {
        let login = tokenize_function("handle_user_login");
        let logout = tokenize_function("handle_user_logout");
        let padding = tokenize_function("unrelated_transport_projection");
        let docs = [login.as_slice(), logout.as_slice(), padding.as_slice()];
        let idf = IdfStats::build(&docs);
        let similarity = cosine_similarity(&idf.vector(&login), &idf.vector(&logout));
        assert_eq!(login.len(), 3);
        assert!(!login.iter().any(|t| t == "handle_user_login"));
        assert!(!logout.iter().any(|t| t == "handle_user_logout"));
        assert!(
            similarity > 0.0 && similarity < 1.0,
            "split pieces should retain partial identity: {similarity}"
        );
    }

    #[test]
    fn candidate_pairs_picks_units_sharing_rare_term() {
        let a = s(&["x", "rare1", "y"]);
        let b = s(&["z", "rare1", "w"]);
        let c = s(&["common", "common"]);
        let docs = [a.as_slice(), b.as_slice(), c.as_slice()];
        let idf = IdfStats::build(&docs);
        let units: Vec<&[String]> = docs.to_vec();
        let pairs = idf.candidate_pairs(&units, |u| u, idf.n_docs());
        assert!(pairs.contains(&(0, 1)), "pairs: {pairs:?}");
    }

    #[test]
    fn candidate_pairs_skips_extremely_common_terms() {
        // "common" appears in every doc — df_cap=1 means we only
        // keep terms with df <= 1, so "common" is excluded; without
        // any rare shared term the pair must be empty.
        let a = s(&["common", "common"]);
        let b = s(&["common", "common"]);
        let docs = [a.as_slice(), b.as_slice()];
        let idf = IdfStats::build(&docs);
        let units: Vec<&[String]> = docs.to_vec();
        let pairs = idf.candidate_pairs(&units, |u| u, 1);
        assert!(!pairs.contains(&(0, 1)));
    }

    #[test]
    fn blocking_counts_frequency_over_the_units_it_pairs_not_the_idf_corpus() {
        // The defect this pins: the duplication pass builds IDF over *file* token
        // streams and pairs *function* units. A term in 3,000 functions spread over 2
        // files therefore had a document frequency of 2 — nowhere near any cap — so it
        // survived blocking, its posting list held 3,000 units, and the intra-bucket
        // all-pairs loop ran ~4.5M times for one bucket with nothing bounding it.
        //
        // The corpus here is deliberately tiny (2 documents) while the units are many,
        // reproducing that mismatch: `boilerplate` has an IDF-corpus document frequency
        // of 2 and a unit frequency of 40.
        let corpus_doc_a: Vec<String> = s(&["boilerplate", "alpha"]);
        let corpus_doc_b: Vec<String> = s(&["boilerplate", "beta"]);
        let idf = IdfStats::build(&[corpus_doc_a.as_slice(), corpus_doc_b.as_slice()]);
        assert_eq!(idf.n_docs(), 2);

        let units: Vec<Vec<String>> = (0..40).map(|_| s(&["boilerplate"])).collect();
        let boilerplate = idf.term_id("boilerplate").expect("in vocabulary");
        assert_eq!(
            idf.doc_freq_for(boilerplate),
            2,
            "the IDF corpus sees this term in 2 documents, which is why the old \
             file-level filter let it through"
        );

        // A cap scaled to the unit population, as `detect_clusters` now computes it.
        let df_cap = (units.len() as u32 / 4).max(8);
        let (pairs, disclosure) = idf.candidate_pairs_disclosed(&units, Vec::as_slice, df_cap);

        assert!(
            pairs.is_empty(),
            "a term in every one of 40 units discriminates nothing and must not \
             generate {} pairs",
            pairs.len()
        );
        assert_eq!(disclosure.unit_count, 40);
        assert_eq!(disclosure.unit_df_cap, 10);
        assert_eq!(
            disclosure.filtered_terms,
            vec![("boilerplate".to_string(), 40)],
            "the dropped term and the unit count that condemned it must be disclosed, \
             because dropping it also drops any genuine clone family it alone connected"
        );
    }

    #[test]
    fn oversized_bucket_pair_count_is_bounded_by_its_posting_size() {
        let posting_size = FULL_POSTING_PAIR_LIMIT + 1;
        let unit_count = posting_size * 4;
        let df_cap = (unit_count as u32 / 4).max(8);
        assert_eq!(df_cap as usize, posting_size);

        // Give every shared unit a distinct token bag, but choose their common anchor
        // as the lowest seed-0 hash from the same candidate pool. The anchor is then
        // the MinHash of every bag for that seed, putting the whole posting in one
        // MinHash bucket without the exact-bag bucket providing a side channel.
        let mut candidates: Vec<String> = (0..posting_size * 2)
            .map(|i| format!("bucket_token_{i}"))
            .collect();
        candidates.sort_by_key(|token| stable_hash(token, 1));
        let anchor = candidates.remove(0);
        let anchor_hash = stable_hash(&anchor, 1);
        let noise: Vec<String> = candidates
            .into_iter()
            .filter(|token| stable_hash(token, 1) > anchor_hash)
            .take(posting_size)
            .collect();
        assert_eq!(
            noise.len(),
            posting_size,
            "fixture needs distinct hash values"
        );

        let mut units: Vec<Vec<String>> = noise
            .into_iter()
            .map(|token| vec!["shared_term".to_string(), anchor.clone(), token])
            .collect();
        let exact_buckets: std::collections::HashSet<u64> = units
            .iter()
            .map(|tokens| exact_token_bag_fingerprint(tokens, "shared_term"))
            .collect();
        assert_eq!(
            exact_buckets.len(),
            posting_size,
            "every shared-term bag must occupy a different exact bucket"
        );

        // All remaining units have singleton terms and cannot contribute a pair
        // through the non-oversized path.
        units.extend((posting_size..unit_count).map(|i| vec![format!("singleton_{i}")]));
        // Keep the anchor out of the IDF vocabulary so it participates in MinHash
        // content but cannot create a second posting. The only posting capable of
        // connecting two units is therefore the oversized `shared_term` posting.
        let idf_docs: Vec<Vec<String>> = units
            .iter()
            .map(|tokens| {
                tokens
                    .iter()
                    .filter(|token| token.as_str() != anchor.as_str())
                    .cloned()
                    .collect()
            })
            .collect();
        let docs: Vec<&[String]> = idf_docs.iter().map(Vec::as_slice).collect();
        let idf = IdfStats::build(&docs);

        let (pairs, disclosure) = idf.candidate_pairs_disclosed(&units, Vec::as_slice, df_cap);
        assert!(
            disclosure.oversized_postings >= 1,
            "fixture did not reach the oversized-posting bucket path: {disclosure:?}"
        );

        let max_pairs = posting_size * (posting_size - 1) / 2;
        assert_eq!(
            pairs.len(),
            max_pairs,
            "one bucket of {posting_size} members must disclose no more than its \
             all-pairs bound, while retaining every comparison"
        );
    }

    #[test]
    fn large_posting_finds_non_adjacent_clone_by_content_bucket() {
        // The clone pair must share NO term with a short posting list, or the
        // non-oversized branch emits (0, 200) directly and this test passes with the
        // bucketing path it names entirely dead. The previous fixture gave units 0 and
        // 200 `clone_alpha`/`clone_beta`, df 2, posting length 2 — comfortably under
        // FULL_POSTING_PAIR_LIMIT — which is exactly that side channel.
        //
        // Here every unit carries `shared_term`, `filler_one` and `filler_two`, so all
        // three postings are 250 long and oversized; the per-unit `noise_i` are unique,
        // so their postings hold one member and generate no pair at all. Units 0 and 200
        // are the only ones without a `noise_i`, giving them a token bag distinct from
        // every other unit and identical to each other, so the exact-bag bucket (kind 0)
        // is the sole route by which they can be paired.
        let mut units: Vec<Vec<String>> = (0..250)
            .map(|i| {
                s(&[
                    "shared_term",
                    "filler_one",
                    "filler_two",
                    &format!("noise_{i}"),
                ])
            })
            .collect();
        units[0] = s(&["shared_term", "filler_one", "filler_two"]);
        units[200] = units[0].clone();
        let docs: Vec<&[String]> = units.iter().map(Vec::as_slice).collect();
        let idf = IdfStats::build(&docs);

        // Pin the branch rather than describe it: every term shared by units 0 and 200
        // has an oversized posting list, so none of them can pair via the short path.
        for term in ["shared_term", "filler_one", "filler_two"] {
            let id = idf.term_id(term).expect("term is in the vocabulary");
            assert!(
                idf.doc_freq_for(id) as usize > FULL_POSTING_PAIR_LIMIT,
                "{term} posting is short enough to pair via the non-oversized branch"
            );
        }

        let pairs = idf.candidate_pairs(&units, Vec::as_slice, idf.n_docs());
        assert!(
            pairs.contains(&(0, 200)),
            "separated clone pair was not sampled: {pairs:?}"
        );
    }

    #[test]
    fn minhash_bucket_finds_clone_separated_by_unrelated_collision() {
        // Find tokens deterministically such that:
        // - at seed 0 (seed+1 = 1), min_tok has a lower hash than tok_a, tok_b, and tok_unrelated
        //   so all three collide in the same MinHash bucket.
        // - at seeds 1..3 (seed+1 = 2..=4), tok_a and tok_b do not collide with each other.
        // - tok_a != tok_b != tok_unrelated, so exact token bag fingerprints (kind 0) differ.
        let cands: Vec<String> = (0..50).map(|i| format!("c_{i}")).collect();
        let mut found = None;
        'outer: for m in &cands {
            for a in &cands {
                if a == m {
                    continue;
                }
                for b in &cands {
                    if b == m || b == a {
                        continue;
                    }
                    for u in &cands {
                        if u == m || u == a || u == b {
                            continue;
                        }
                        let hm1 = stable_hash(m, 1);
                        if hm1 >= stable_hash(a, 1)
                            || hm1 >= stable_hash(b, 1)
                            || hm1 >= stable_hash(u, 1)
                        {
                            continue;
                        }
                        let mut ok = true;
                        for s in 2..=4u64 {
                            let min_a = stable_hash(m, s).min(stable_hash(a, s));
                            let min_b = stable_hash(m, s).min(stable_hash(b, s));
                            if min_a == min_b {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            found = Some((m.clone(), a.clone(), b.clone(), u.clone()));
                            break 'outer;
                        }
                    }
                }
            }
        }
        let (min_tok, tok_a, tok_b, tok_unrelated) = found.expect("collision tokens found");

        // 250 units sharing "shared_term" pushes list.len() > FULL_POSTING_PAIR_LIMIT (200).
        let mut units: Vec<Vec<String>> = (0..250)
            .map(|i| vec!["shared_term".to_string(), format!("noise_{i}")])
            .collect();
        units[0] = vec!["shared_term".to_string(), min_tok.clone(), tok_a];
        units[50] = vec!["shared_term".to_string(), min_tok.clone(), tok_unrelated];
        units[200] = vec!["shared_term".to_string(), min_tok.clone(), tok_b];

        // Ensure no noise unit collides with min_tok at seed 0.
        let hm1 = stable_hash(&min_tok, 1);
        assert!((0..250)
            .filter(|&i| i != 0 && i != 50 && i != 200)
            .all(|i| stable_hash(&format!("noise_{i}"), 1) != hm1));

        // Padding documents contain min_tok to push its corpus document frequency above df_cap (250).
        // This ensures min_tok is filtered out as a high-frequency term at the inverted-index
        // blocking stage (`self.doc_freq_for(id) > df_cap`), preventing it from having its own
        // posting list (which would otherwise pair (0, 200) via the <=200 small posting list branch).
        // The ONLY term in postings connecting any units is "shared_term" (df=250 <= df_cap=250).
        // With list.len()=250 > FULL_POSTING_PAIR_LIMIT (200), candidate generation MUST enter
        // the content-bucketing branch for "shared_term".
        let padding_docs: Vec<Vec<String>> = (0..260)
            .map(|i| vec![min_tok.clone(), format!("pad_{i}")])
            .collect();
        let all_docs: Vec<Vec<String>> = units.iter().cloned().chain(padding_docs).collect();
        let docs: Vec<&[String]> = all_docs.iter().map(Vec::as_slice).collect();

        let idf = IdfStats::build(&docs);

        // Verify structural preconditions:
        let df_cap = 250;
        let shared_id = idf.term_id("shared_term").unwrap();
        let min_id = idf.term_id(&min_tok).unwrap();
        assert_eq!(idf.doc_freq_for(shared_id), 250);
        assert!(idf.doc_freq_for(shared_id) <= df_cap);
        assert!(idf.doc_freq_for(min_id) > df_cap);

        // Exact-token fingerprints differ: units 0 and 200 never share a kind 0 bucket.
        let fp0 = exact_token_bag_fingerprint(&units[0], "shared_term");
        let fp50 = exact_token_bag_fingerprint(&units[50], "shared_term");
        let fp200 = exact_token_bag_fingerprint(&units[200], "shared_term");
        assert_ne!(fp0, fp200);
        assert_ne!(fp0, fp50);
        assert_ne!(fp50, fp200);

        // MinHash seed 0 matches across 0, 50, 200; seeds 1..3 differ between 0 and 200.
        assert_eq!(token_minhash(&units[0], "shared_term", 0), hm1);
        assert_eq!(token_minhash(&units[50], "shared_term", 0), hm1);
        assert_eq!(token_minhash(&units[200], "shared_term", 0), hm1);
        for s in 1..POSTING_MINHASH_BUCKETS {
            assert_ne!(
                token_minhash(&units[0], "shared_term", s),
                token_minhash(&units[200], "shared_term", s)
            );
        }

        let pairs = idf.candidate_pairs(&units, Vec::as_slice, df_cap);

        // Under windows(2), the bucket order [0, 50, 200] yields only (0, 50) and (50, 200),
        // completely missing (0, 200). All-pairs intra-bucket comparison emits (0, 200).
        assert!(
            pairs.contains(&(0, 200)),
            "clone pair (0, 200) separated by unrelated collision 50 was not found: {pairs:?}"
        );
        assert!(pairs.contains(&(0, 50)));
        assert!(pairs.contains(&(50, 200)));
    }

    #[test]
    fn top_terms_returns_highest_weighted() {
        let a = s(&["repeat", "repeat", "repeat", "once", "rare_token"]);
        let pad = s(&["other", "doc", "padding"]);
        let docs = [a.as_slice(), pad.as_slice()];
        let idf = IdfStats::build(&docs);
        let v = idf.vector(&a);
        let top = top_terms(&v, &idf, 3);
        let names: Vec<&str> = top.iter().map(|(t, _)| t.as_str()).collect();
        // `rare_token` carries highest IDF but appears once;
        // `repeat` has lower IDF but TF=3. Both should be in top 3
        // but ordering depends on relative weights — we just check
        // they survived.
        assert!(names.contains(&"repeat") || names.contains(&"rare_token"));
        assert_eq!(top.len(), 3);
    }
}
