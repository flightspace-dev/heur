//! Precision gates and vector construction helpers for semantic duplication.

use super::{
    MAX_LENGTH_RATIO, MIN_AST_STRUCTURAL_OVERLAP, MIN_TOKEN_SHINGLE_OVERLAP,
    MIN_TOKEN_SHINGLE_OVERLAP_SYNTHETIC, SELF_FIELD_TOKEN_WEIGHT,
};
use crate::metrics::semantic::units::{CallKind, FunctionUnit};
use crate::metrics::semantic::vector::{IdfStats, SparseVector};
use std::collections::BTreeMap;

pub(super) fn passes_duplication_gates(left: &FunctionUnit, right: &FunctionUnit) -> bool {
    let len_a = left.token_count();
    let len_b = right.token_count();
    let short = len_a.min(len_b);
    let long = len_a.max(len_b);
    if short == 0 || long > short.saturating_mul(MAX_LENGTH_RATIO) {
        return false;
    }
    if is_direct_caller_callee(left, right) {
        return false;
    }
    passes_structural_overlap(left, right)
}

fn is_direct_caller_callee(left: &FunctionUnit, right: &FunctionUnit) -> bool {
    unit_calls_target(left, right) || unit_calls_target(right, left)
}

fn unit_calls_target(caller: &FunctionUnit, callee: &FunctionUnit) -> bool {
    let callee_mods = module_segments_for(callee);
    for target in &caller.call_targets {
        if target.name != callee.name {
            continue;
        }
        match &target.kind {
            CallKind::Unqualified => {
                if caller.name != callee.name && callee.enclosing_type.is_none() {
                    return true;
                }
            }
            CallKind::QualifiedPath(prefix) => {
                if qualified_path_matches_callee(prefix, caller, callee, &callee_mods) {
                    return true;
                }
            }
            CallKind::SelfMethod => {
                if caller.name != callee.name
                    && caller.enclosing_type.is_some()
                    && caller.enclosing_type == callee.enclosing_type
                {
                    return true;
                }
            }
            CallKind::ReceiverMethod(hint) => {
                if let (Some(recv), Some(callee_ty)) = (hint, &callee.enclosing_type) {
                    if normalize_ident(recv) == normalize_ident(callee_ty) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn qualified_path_matches_callee(
    prefix: &[String],
    caller: &FunctionUnit,
    callee: &FunctionUnit,
    callee_mods: &[String],
) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if prefix.len() == 1 && prefix[0] == "self" {
        return caller.path == callee.path
            && caller.enclosing_mods == callee.enclosing_mods
            && callee.enclosing_type.is_none();
    }
    if prefix.len() == 1 && prefix[0] == "Self" {
        return caller.name != callee.name
            && caller.enclosing_type.is_some()
            && caller.enclosing_type == callee.enclosing_type;
    }
    if prefix.len() == 1 && prefix[0] == "super" {
        if callee.enclosing_type.is_some() {
            return false;
        }
        let caller_mods = module_segments_for(caller);
        return caller_mods.len() == callee_mods.len() + 1 && caller_mods.starts_with(callee_mods);
    }
    let mut qual: &[String] = prefix;
    while matches!(
        qual.first().map(String::as_str),
        Some("crate" | "super" | "self")
    ) {
        qual = &qual[1..];
    }
    if qual.is_empty() {
        return false;
    }
    if let Some(callee_ty) = &callee.enclosing_type {
        let Some(last_qual) = qual.last() else {
            return false;
        };
        if last_qual != callee_ty {
            return false;
        }
        let mod_prefix = &qual[..qual.len() - 1];
        mod_prefix.is_empty() || callee_mods.ends_with(mod_prefix)
    } else {
        callee_mods.ends_with(qual)
    }
}

fn module_segments_for(unit: &FunctionUnit) -> Vec<String> {
    let norm = unit.path.replace('\\', "/");
    let raw_segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let mut mods: Vec<String> = Vec::new();
    for (idx, seg) in raw_segs.iter().enumerate() {
        let is_last = idx + 1 == raw_segs.len();
        if is_last {
            let stem = seg.strip_suffix(".rs").unwrap_or(seg);
            if !matches!(stem, "lib" | "main" | "mod") {
                mods.push(stem.to_string());
            }
        } else if *seg != "src" {
            mods.push((*seg).to_string());
        }
    }
    mods.extend(unit.enclosing_mods.iter().cloned());
    mods
}

fn normalize_ident(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn passes_structural_overlap(left: &FunctionUnit, right: &FunctionUnit) -> bool {
    let token_overlap = multiset_shingle_dice(&left.tokens, &right.tokens);
    if !left.ast_nodes.is_empty() && !right.ast_nodes.is_empty() {
        let ast_overlap = multiset_shingle_dice(&left.ast_nodes, &right.ast_nodes);
        ast_overlap >= MIN_AST_STRUCTURAL_OVERLAP && token_overlap >= MIN_TOKEN_SHINGLE_OVERLAP
    } else {
        token_overlap >= MIN_TOKEN_SHINGLE_OVERLAP_SYNTHETIC
    }
}

/// Multiset Dice similarity over consecutive 2-shingles (falling back to
/// unigrams for sequences shorter than 2).
fn multiset_shingle_dice(a: &[String], b: &[String]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    if a.len() < 2 || b.len() < 2 {
        let mut counts_a: BTreeMap<&str, usize> = BTreeMap::new();
        for tok in a {
            *counts_a.entry(tok.as_str()).or_default() += 1;
        }
        let mut inter = 0usize;
        for tok in b {
            if let Some(c) = counts_a.get_mut(tok.as_str()) {
                if *c > 0 {
                    *c -= 1;
                    inter += 1;
                }
            }
        }
        return (2.0 * inter as f64) / ((a.len() + b.len()) as f64);
    }
    let mut counts_a: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for w in a.windows(2) {
        *counts_a.entry((w[0].as_str(), w[1].as_str())).or_default() += 1;
    }
    let mut inter = 0usize;
    for w in b.windows(2) {
        if let Some(c) = counts_a.get_mut(&(w[0].as_str(), w[1].as_str())) {
            if *c > 0 {
                *c -= 1;
                inter += 1;
            }
        }
    }
    let total = (a.len() - 1) + (b.len() - 1);
    (2.0 * inter as f64) / (total as f64)
}

pub(super) fn vector_without_match_arms(
    unit: &FunctionUnit,
    idf: &IdfStats,
    enums: &[String],
) -> SparseVector {
    let mut excluded_counts = BTreeMap::<&str, usize>::new();
    for name in enums {
        for token in &unit.match_arm_tokens[name] {
            *excluded_counts.entry(token).or_default() += 1;
        }
    }
    let mut self_field_counts = BTreeMap::<&str, usize>::new();
    for token in &unit.self_field_tokens {
        *self_field_counts.entry(token.as_str()).or_default() += 1;
    }
    let mut tf: BTreeMap<u32, f64> = BTreeMap::new();
    for token in &unit.tokens {
        if let Some(count) = excluded_counts.get_mut(token.as_str()) {
            if *count > 0 {
                *count -= 1;
                continue;
            }
        }
        let weight = if let Some(count) = self_field_counts.get_mut(token.as_str()) {
            if *count > 0 {
                *count -= 1;
                SELF_FIELD_TOKEN_WEIGHT
            } else {
                1.0
            }
        } else {
            1.0
        };
        if let Some(id) = idf.term_id(token) {
            *tf.entry(id).or_insert(0.0) += weight;
        }
    }
    let mut entries: Vec<(u32, f64)> = tf
        .into_iter()
        .map(|(id, t)| (id, t * idf.idf_for(id)))
        .collect();
    let norm: f64 = entries.iter().map(|(_, w)| w * w).sum::<f64>().sqrt();
    if norm > 0.0 {
        for (_, w) in entries.iter_mut() {
            *w /= norm;
        }
    }
    SparseVector { entries }
}

pub(super) fn average_vector(vecs: &[&SparseVector]) -> SparseVector {
    let mut sum: BTreeMap<u32, f64> = BTreeMap::new();
    let n = vecs.len() as f64;
    if n == 0.0 {
        return SparseVector::default();
    }
    for v in vecs {
        for (id, w) in v.iter() {
            *sum.entry(id).or_insert(0.0) += w / n;
        }
    }
    let mut entries: Vec<(u32, f64)> = sum.into_iter().collect();
    let norm: f64 = entries.iter().map(|(_, w)| w * w).sum::<f64>().sqrt();
    if norm > 0.0 {
        for (_, w) in entries.iter_mut() {
            *w /= norm;
        }
    }
    SparseVector { entries }
}
