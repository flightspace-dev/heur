//! Concept sprawl — score files that carry unusually broad concept
//! vocabularies relative to the rest of the workspace.
//!
//! Inputs per F694 v1:
//!
//! - File-level token streams.
//! - Token entropy (Shannon entropy over the file's token frequency
//!   distribution).
//! - Distinct high-IDF concept count: how many *rare* terms the
//!   file contains. Rare-in-corpus terms approximate "domain
//!   concepts" — ubiquitous helper vocabulary doesn't move the
//!   needle.
//! - Function count: long files with many functions are normalised
//!   slightly so a registry file isn't penalised purely for size.
//!
//! The output combines a within-corpus percentile with an absolute
//! breadth floor, then reports a score in `[0, 100]`. The absolute
//! component prevents the broadest file in a uniformly tidy corpus
//! from looking equivalent to a genuinely sprawling file.

use super::units::FileUnit;
use super::vector::{top_terms, IdfStats};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Minimum tokens for a file to qualify for sprawl scoring. Below
/// this the entropy / concept-count signals are too noisy.
pub const SPRAWL_MIN_TOKENS: usize = 80;

/// IDF threshold above which a term counts as a distinct concept
/// for the high-IDF concept count component. The cutoff is relative
/// to the corpus: terms appearing in fewer than ~1/3 of files clear
/// the bar.
pub const CONCEPT_IDF_FLOOR: f64 = 1.5;

/// Asserted (not empirically calibrated) absolute onset for concept
/// breadth. Below both this count and [`SPRAWL_ENTROPY_FLOOR`], a file
/// receives no sprawl score regardless of its corpus rank.
pub const SPRAWL_DISTINCT_CONCEPT_FLOOR: f64 = 12.0;
/// Asserted absolute onset for vocabulary entropy (natural-log units).
pub const SPRAWL_ENTROPY_FLOOR: f64 = 3.0;
/// Asserted saturation points for the absolute breadth component.
pub const SPRAWL_DISTINCT_CONCEPT_SATURATION: f64 = 40.0;
pub const SPRAWL_ENTROPY_SATURATION: f64 = 4.5;

/// Per-file sprawl entry surfaced in the JSON envelope.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SprawlEntry {
    pub path: String,
    /// Percentile-normalised sprawl score, `[0, 100]`. Files below
    /// the eligibility threshold (`SPRAWL_MIN_TOKENS`) are excluded.
    pub score: f64,
    pub entropy: f64,
    pub distinct_concepts: u32,
    pub function_count: u32,
    /// Up to ~6 highest-weight concept terms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_concepts: Vec<String>,
}

/// Compute concept-sprawl entries for the supplied file units.
/// Returns entries sorted descending by score with stable tiebreaks
/// on `path`.
pub fn compute_sprawl(file_units: &[FileUnit], idf: &IdfStats) -> Vec<SprawlEntry> {
    if file_units.is_empty() {
        return Vec::new();
    }
    let concept_docs: Vec<&[String]> = file_units
        .iter()
        .map(|f| f.concept_identifiers.as_slice())
        .collect();
    let concept_idf = IdfStats::build(&concept_docs);
    let rows = collect_raw_sprawl(file_units, &concept_idf);
    if rows.is_empty() {
        return Vec::new();
    }
    let max_distinct = rows
        .iter()
        .map(|r| r.distinct_concepts)
        .max()
        .unwrap_or(1)
        .max(1) as f64;
    let max_entropy = rows
        .iter()
        .map(|r| r.entropy)
        .fold(0.0_f64, f64::max)
        .max(0.001);
    let raw_scores: Vec<f64> = rows
        .iter()
        .map(|r| {
            0.6 * (r.distinct_concepts as f64 / max_distinct) + 0.4 * (r.entropy / max_entropy)
        })
        .collect();
    let percentiles = percentile_ranks(&raw_scores);
    let mut entries: Vec<SprawlEntry> = rows
        .iter()
        .zip(percentiles.iter())
        .map(|(r, &pct)| build_sprawl_entry(r, pct, idf))
        .collect();
    entries.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });
    entries
}

fn collect_raw_sprawl(file_units: &[FileUnit], concept_idf: &IdfStats) -> Vec<RawSprawl> {
    let mut rows = Vec::with_capacity(file_units.len());
    for f in file_units {
        if f.tokens.len() < SPRAWL_MIN_TOKENS {
            continue;
        }
        let entropy = shannon_entropy(&f.tokens);
        let distinct_concepts = f
            .concept_identifiers
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter_map(|concept| concept_idf.term_id(concept))
            .filter(|&id| concept_idf.idf_for(id) >= CONCEPT_IDF_FLOOR)
            .count() as u32;
        rows.push(RawSprawl {
            path: f.path.clone(),
            entropy,
            distinct_concepts,
            function_count: f.function_count,
            tokens: f.tokens.clone(),
        });
    }
    rows
}

fn shannon_entropy(tokens: &[String]) -> f64 {
    if tokens.is_empty() {
        return 0.0;
    }
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for tok in tokens {
        *counts.entry(tok.as_str()).or_insert(0) += 1;
    }
    let total = tokens.len() as f64;
    counts
        .values()
        .map(|c| {
            let p = *c as f64 / total;
            if p > 0.0 {
                -p * p.ln()
            } else {
                0.0
            }
        })
        .sum()
}

fn build_sprawl_entry(r: &RawSprawl, pct: f64, idf: &IdfStats) -> SprawlEntry {
    let concept_abs = absolute_component(
        r.distinct_concepts as f64,
        SPRAWL_DISTINCT_CONCEPT_FLOOR,
        SPRAWL_DISTINCT_CONCEPT_SATURATION,
    );
    let entropy_abs =
        absolute_component(r.entropy, SPRAWL_ENTROPY_FLOOR, SPRAWL_ENTROPY_SATURATION);
    let absolute_breadth = 0.6 * concept_abs + 0.4 * entropy_abs;
    let v = idf.vector(&r.tokens);
    let top_concepts = top_terms(&v, idf, 12)
        .into_iter()
        .filter(|(t, _)| {
            idf.term_id(t)
                .is_some_and(|id| idf.idf_for(id) >= CONCEPT_IDF_FLOOR)
        })
        .map(|(t, _)| t)
        .take(6)
        .collect();
    SprawlEntry {
        path: r.path.clone(),
        score: pct * absolute_breadth,
        entropy: r.entropy,
        distinct_concepts: r.distinct_concepts,
        function_count: r.function_count,
        top_concepts,
    }
}

fn absolute_component(value: f64, floor: f64, saturation: f64) -> f64 {
    ((value - floor) / (saturation - floor)).clamp(0.0, 1.0)
}

#[derive(Debug, Clone)]
struct RawSprawl {
    path: String,
    entropy: f64,
    distinct_concepts: u32,
    function_count: u32,
    tokens: Vec<String>,
}

/// Reuses the same percentile semantics as `metrics::triage::percentile`
/// (avg-rank scaled to `[0, 100]`) but keeps a local copy so the
/// semantic layer doesn't depend on triage internals.
fn percentile_ranks(values: &[f64]) -> Vec<f64> {
    let n = values.len();
    if n == 0 {
        return Vec::new();
    }
    let mut indexed: Vec<(f64, usize)> = values.iter().copied().zip(0..n).collect();
    indexed.sort_by(|a, b| {
        a.0.partial_cmp(&b.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
    });
    let mut ranks = vec![0.0; n];
    let mut i = 0;
    while i < n {
        let mut j = i + 1;
        while j < n && (indexed[j].0 - indexed[i].0).abs() < 1e-12 {
            j += 1;
        }
        let avg = (i + 1 + j) as f64 / 2.0;
        for k in i..j {
            ranks[indexed[k].1] = avg;
        }
        i = j;
    }
    ranks
        .into_iter()
        .map(|r| ((r - 1.0) / ((n.max(2) - 1) as f64)) * 100.0)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::semantic::tokenize::{tokenize_file, tokenize_file_segments};

    fn file(path: &str, body: &str) -> FileUnit {
        let toks = tokenize_file(body);
        FileUnit {
            path: path.into(),
            line_count: body.lines().count() as u32,
            function_count: 0,
            tokens: toks,
            concept_identifiers: crate::metrics::semantic::tokenize::tokenize_concept_identifiers(
                body,
            ),
            term_segments: tokenize_file_segments(body),
        }
    }

    #[test]
    fn high_concept_breadth_scores_higher_than_narrow_file() {
        // Build a corpus where one file mentions many distinct
        // domain concepts and the other repeats one concept enough
        // times to exceed `SPRAWL_MIN_TOKENS` while staying narrow.
        let broad_body = (0..3)
            .map(|_| {
                "authority changeset workstream sqlite mirror projection markdown comms conversation \
                 roster signal pane render keystroke scroll selection model schema validation \
                 baseline metrics weight risk hotspot density audit transition rehome semantic vocabulary \
                 concept sprawl boundary leakage triage leverage review duplicate cluster cosine vector"
            })
            .collect::<Vec<_>>()
            .join(" ");
        let broad = file("broad.rs", &broad_body);
        let narrow_body = "authority ".repeat(120);
        let narrow = file("narrow.rs", &narrow_body);
        // Padding files for IDF spread (kept short so they fall
        // below SPRAWL_MIN_TOKENS — they only exist to give IDF a
        // realistic shape, not to score).
        let pad1 = file("p1.rs", "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma tau upsilon phi chi psi omega");
        let pad2 = file("p2.rs", "north south east west forward backward inward outward upward downward gentle harsh quiet loud bright dim warm cool");
        let units = [broad, narrow, pad1, pad2];
        let token_streams: Vec<&[String]> = units.iter().map(|u| u.tokens.as_slice()).collect();
        let idf = IdfStats::build(&token_streams);
        let entries = compute_sprawl(&units, &idf);
        let by_path: BTreeMap<&str, &SprawlEntry> =
            entries.iter().map(|e| (e.path.as_str(), e)).collect();
        let broad_entry = by_path.get("broad.rs").expect("broad eligible");
        let narrow_entry = by_path.get("narrow.rs").expect("narrow eligible");
        assert!(
            broad_entry.distinct_concepts > narrow_entry.distinct_concepts,
            "broad concepts={} narrow concepts={}",
            broad_entry.distinct_concepts,
            narrow_entry.distinct_concepts
        );
        assert!(
            broad_entry.score > narrow_entry.score,
            "broad={} narrow={}",
            broad_entry.score,
            narrow_entry.score
        );
    }

    #[test]
    fn small_files_are_excluded() {
        let small = file("small.rs", "tiny body with under threshold tokens only.");
        let other = file(
            "other.rs",
            &"alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron \
             pi rho sigma tau upsilon phi chi psi omega zero one two three four five six seven \
             eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen \
             nineteen twenty thirty forty fifty sixty seventy eighty ninety hundred thousand \
             million billion trillion countable counterpart counterproof counterforce countervail \
             countersign counterspy countersink countersink"
                .to_string(),
        );
        let units = [small, other];
        let token_streams: Vec<&[String]> = units.iter().map(|u| u.tokens.as_slice()).collect();
        let idf = IdfStats::build(&token_streams);
        let entries = compute_sprawl(&units, &idf);
        for e in &entries {
            assert_ne!(e.path, "small.rs", "small file should be excluded");
        }
    }

    #[test]
    fn tidy_corpus_does_not_manufacture_sprawl_from_rank() {
        let units: Vec<FileUnit> = (0..5)
            .map(|i| file(&format!("tidy_{i}.rs"), &format!("domain_{i} ").repeat(120)))
            .collect();
        let streams: Vec<&[String]> = units.iter().map(|u| u.tokens.as_slice()).collect();
        let idf = IdfStats::build(&streams);
        let entries = compute_sprawl(&units, &idf);
        assert_eq!(entries.len(), 5);
        assert!(
            entries.iter().all(|entry| entry.score == 0.0),
            "{entries:?}"
        );
    }

    #[test]
    fn numbered_compound_identifiers_remain_distinct_concepts() {
        let body = (0..90)
            .map(|i| format!("concept_{i}_operation "))
            .collect::<String>()
            .repeat(2);
        let subject = file("subject.rs", &body);
        let padding = file("padding.rs", &"unrelated_padding_identifier ".repeat(90));
        let padding_two = file("padding_two.rs", &"second_padding_identifier ".repeat(90));
        let units = [subject, padding, padding_two];
        let streams: Vec<&[String]> = units.iter().map(|u| u.tokens.as_slice()).collect();
        let idf = IdfStats::build(&streams);
        let entries = compute_sprawl(&units, &idf);
        let subject = entries.iter().find(|e| e.path == "subject.rs").unwrap();
        assert_eq!(subject.distinct_concepts, 90);
    }
}
