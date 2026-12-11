//! Disallowed-import pattern matching against extracted Rust paths and references.

use super::extract::SourceReference;
use globset::Glob;

fn contains_subslice<T: PartialEq>(haystack: &[T], needle: &[T]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn strip_relative_prefix<'a>(segs: &'a [&'a str]) -> &'a [&'a str] {
    match segs.first() {
        Some(&"crate" | &"super" | &"self") => &segs[1..],
        _ => segs,
    }
}

fn matches_wildcard_pattern(
    target_segs: &[&str],
    target_unqualified: &[&str],
    pat_segs: &[&str],
    pat_unqualified: &[&str],
    is_root_pattern: bool,
) -> bool {
    if pat_segs.first() == Some(&"*") && pat_segs.last() == Some(&"*") {
        let middle = &pat_segs[1..pat_segs.len() - 1];
        if !middle.is_empty()
            && (contains_subslice(target_segs, middle)
                || (!is_root_pattern && contains_subslice(target_unqualified, middle)))
        {
            return true;
        }
    }
    if pat_segs.first() == Some(&"*") && pat_segs.last() != Some(&"*") {
        let sub = &pat_segs[1..];
        if !sub.is_empty()
            && (contains_subslice(target_segs, sub)
                || (!is_root_pattern && contains_subslice(target_unqualified, sub)))
        {
            return true;
        }
    }
    if pat_segs.first() != Some(&"*") && pat_segs.last() == Some(&"*") {
        let prefix = &pat_segs[..pat_segs.len() - 1];
        if !prefix.is_empty() {
            if target_segs.starts_with(prefix) || target_segs == prefix {
                return true;
            }
            if !is_root_pattern {
                let pat_unqual_prefix = &pat_unqualified[..pat_unqualified.len().saturating_sub(1)];
                if !pat_unqual_prefix.is_empty()
                    && (target_unqualified.starts_with(pat_unqual_prefix)
                        || target_unqualified == pat_unqual_prefix)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Check if an imported path or qualified path matches a disallowed pattern.
pub fn matches_disallowed_import(target: &str, pattern: &str) -> bool {
    let target_clean = target.trim().trim_matches(';').trim();
    let pat_clean = pattern.trim();
    if target_clean.is_empty() || pat_clean.is_empty() {
        return false;
    }
    if target_clean == pat_clean {
        return true;
    }

    let is_root_pattern = pat_clean.starts_with("::");
    let target_norm = target_clean.strip_prefix("::").unwrap_or(target_clean);
    let pat_norm = pat_clean.strip_prefix("::").unwrap_or(pat_clean);
    let target_segs: Vec<&str> = target_norm
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let pat_segs: Vec<&str> = pat_norm
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if pat_segs.is_empty() || target_segs.is_empty() {
        return false;
    }

    let target_is_relative = matches!(target_segs.first(), Some(&"crate" | &"super" | &"self"));
    if is_root_pattern && target_is_relative {
        return false;
    }
    if target_norm == pat_norm {
        return true;
    }

    let target_unqualified = strip_relative_prefix(&target_segs);
    let pat_unqualified = strip_relative_prefix(&pat_segs);
    if matches_wildcard_pattern(
        &target_segs,
        target_unqualified,
        &pat_segs,
        pat_unqualified,
        is_root_pattern,
    ) {
        return true;
    }

    if !pat_segs.contains(&"*")
        && (target_segs == pat_segs
            || target_segs.starts_with(&pat_segs)
            || (!is_root_pattern
                && (target_unqualified == pat_unqualified
                    || target_unqualified.starts_with(pat_unqualified))))
    {
        return true;
    }

    if pat_clean.contains('*') {
        if let Ok(glob) = Glob::new(pat_clean) {
            let matcher = glob.compile_matcher();
            if matcher.is_match(target_clean) || matcher.is_match(target_norm) {
                return true;
            }
        }
    }
    false
}

/// Check if an extracted source reference matches a rule pattern.
pub fn matches_source_reference(r: &SourceReference, pattern: &str) -> bool {
    let pat_clean = pattern.trim();
    if pat_clean.starts_with("::") && r.is_local_module {
        return false;
    }
    matches_disallowed_import(&r.path, pattern)
}
