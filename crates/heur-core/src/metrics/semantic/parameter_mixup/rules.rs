//! Primitive type resolution and stem/role-pair heuristics for parameter mixup detection.

use super::ParameterMixupConfig;
use std::collections::BTreeSet;

pub(super) fn primitive_type(ty: &syn::Type) -> Option<String> {
    if let syn::Type::Reference(r) = ty {
        if r.mutability.is_none()
            && matches!(r.elem.as_ref(), syn::Type::Path(p) if type_path_name(p).as_deref() == Some("str"))
        {
            return Some("&str".into());
        }
        return None;
    }
    let syn::Type::Path(p) = ty else { return None };
    let ident = type_path_name(p)?;
    if matches!(
        ident.as_str(),
        "u8" | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "bool"
            | "char"
            | "String"
    ) {
        Some(ident)
    } else {
        None
    }
}

/// Resolve only builtin types and their canonical std/core/alloc spellings.
/// Type aliases remain out of scope because source syntax alone cannot resolve them.
fn type_path_name(path: &syn::TypePath) -> Option<String> {
    if path.qself.is_some()
        || path
            .path
            .segments
            .iter()
            .any(|s| !matches!(s.arguments, syn::PathArguments::None))
    {
        return None;
    }
    let parts: Vec<_> = path
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    match parts.as_slice() {
        [name] => Some(name.clone()),
        [root, primitive, name]
            if matches!(root.as_str(), "std" | "core") && primitive == "primitive" =>
        {
            Some(name.clone())
        }
        [root, string, name]
            if matches!(root.as_str(), "std" | "alloc")
                && string == "string"
                && name == "String" =>
        {
            Some(name.clone())
        }
        _ => None,
    }
}

const DIRECTION: &[&str] = &["from", "to", "src", "dst", "old", "new", "lhs", "rhs"];

fn identifier_tokens(name: &str) -> Vec<String> {
    crate::metrics::semantic::tokenize::split_identifier(name)
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

fn non_directional_tokens(name: &str) -> Vec<String> {
    identifier_tokens(name)
        .into_iter()
        .filter(|s| !DIRECTION.contains(&s.as_str()))
        .collect()
}

fn differ_only_by_direction(first: &str, second: &str) -> bool {
    let a = non_directional_tokens(first);
    let b = non_directional_tokens(second);
    !a.is_empty() && a == b && first.to_ascii_lowercase() != second.to_ascii_lowercase()
}

fn non_shared_parts_from_slices(a: &[String], b: &[String]) -> Option<(String, String)> {
    let common_prefix = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
    let max_suffix = a.len().min(b.len()) - common_prefix;
    let common_suffix = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .take(max_suffix)
        .count();

    let a_diff = &a[common_prefix..a.len() - common_suffix];
    let b_diff = &b[common_prefix..b.len() - common_suffix];

    if a_diff.len() == 1 && b_diff.len() == 1 {
        Some((a_diff[0].clone(), b_diff[0].clone()))
    } else {
        None
    }
}

fn has_complementary_role_pair(first: &str, second: &str, config: &ParameterMixupConfig) -> bool {
    let raw_a = identifier_tokens(first);
    let raw_b = identifier_tokens(second);
    if let Some((part_a, part_b)) = non_shared_parts_from_slices(&raw_a, &raw_b) {
        if config.is_role_pair(&part_a, &part_b) {
            return true;
        }
    }
    let non_dir_a = non_directional_tokens(first);
    let non_dir_b = non_directional_tokens(second);
    if let Some((part_a, part_b)) = non_shared_parts_from_slices(&non_dir_a, &non_dir_b) {
        if config.is_role_pair(&part_a, &part_b) {
            return true;
        }
    }
    false
}

pub(super) fn is_generic_noun_only(
    shared_stems: &[String],
    config: &ParameterMixupConfig,
    first: &str,
    second: &str,
) -> bool {
    if shared_stems.is_empty() {
        return false;
    }
    let all_generic = shared_stems
        .iter()
        .all(|stem| config.generic_nouns.contains(stem.as_str()));
    all_generic
        && !differ_only_by_direction(first, second)
        && !has_complementary_role_pair(first, second, config)
}

fn effective_suffix(name: &str) -> Option<String> {
    non_directional_tokens(name)
        .last()
        .cloned()
        .or_else(|| identifier_tokens(name).last().cloned())
}

pub(super) fn is_discriminator_and_identifier_pair(
    first: &str,
    second: &str,
    config: &ParameterMixupConfig,
) -> bool {
    let (Some(suffix_a), Some(suffix_b)) = (effective_suffix(first), effective_suffix(second))
    else {
        return false;
    };
    let a_is_disc = config.discriminator_suffixes.contains(&suffix_a);
    let b_is_disc = config.discriminator_suffixes.contains(&suffix_b);
    let a_is_ident = config.identity_suffixes.contains(&suffix_a);
    let b_is_ident = config.identity_suffixes.contains(&suffix_b);

    (a_is_disc && b_is_ident) || (b_is_disc && a_is_ident)
}

fn is_name_plus_meta_suffix_tokens(
    tokens_a: &[String],
    tokens_b: &[String],
    meta_suffixes: &BTreeSet<String>,
) -> bool {
    if !tokens_b.is_empty()
        && tokens_a.len() == tokens_b.len() + 1
        && tokens_a[..tokens_b.len()] == tokens_b[..]
        && meta_suffixes.contains(&tokens_a[tokens_b.len()])
    {
        return true;
    }
    if !tokens_a.is_empty()
        && tokens_b.len() == tokens_a.len() + 1
        && tokens_b[..tokens_a.len()] == tokens_a[..]
        && meta_suffixes.contains(&tokens_b[tokens_a.len()])
    {
        return true;
    }
    false
}

pub(super) fn is_schema_field_and_value_pair(
    first: &str,
    second: &str,
    config: &ParameterMixupConfig,
) -> bool {
    let raw_a = identifier_tokens(first);
    let raw_b = identifier_tokens(second);
    if is_name_plus_meta_suffix_tokens(&raw_a, &raw_b, &config.meta_suffixes) {
        return true;
    }
    let non_dir_a = non_directional_tokens(first);
    let non_dir_b = non_directional_tokens(second);
    is_name_plus_meta_suffix_tokens(&non_dir_a, &non_dir_b, &config.meta_suffixes)
}

pub(super) fn stems(name: &str, config: &ParameterMixupConfig) -> BTreeSet<String> {
    crate::metrics::semantic::tokenize::split_identifier(name)
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !DIRECTION.contains(&s.as_str()))
        .filter(|s| s.len() >= config.min_stem_length && !config.excluded_stems.contains(s))
        .collect()
}
