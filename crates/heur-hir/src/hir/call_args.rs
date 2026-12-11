//! Source comments adjacent to a resolved call argument.
use rustc_hir::Expr;
use rustc_lint::{LateContext, LintContext};

pub fn has_argument_comment<'tcx>(
    cx: &LateContext<'tcx>,
    call: &Expr<'tcx>,
    args: &[Expr<'tcx>],
    index: usize,
    name: &str,
) -> bool {
    let sm = cx.sess().source_map();
    let arg = &args[index];
    let start = index
        .checked_sub(1)
        .map_or(call.span.lo(), |i| args[i].span.hi());
    let end = args.get(index + 1).map_or(call.span.hi(), |a| a.span.lo());
    let prefix = sm
        .span_to_snippet(arg.span.with_lo(start).with_hi(arg.span.lo()))
        .unwrap_or_default();
    let mut suffix = sm
        .span_to_snippet(arg.span.with_lo(arg.span.hi()).with_hi(end))
        .unwrap_or_default();
    // The noise stripper preserves byte positions, including UTF-8 and newlines.
    // Commas inside comments/strings cannot become argument boundaries.
    let prefix_code = heur_core::metrics::triage::token_match::strip_rust_noise(&prefix);
    let prefix_start = prefix_code.rfind([',', '(']).map_or(0, |i| i + 1);
    let suffix_code = heur_core::metrics::triage::token_match::strip_rust_noise(&suffix);
    let suffix_end = suffix_code.find(',').unwrap_or(suffix.len());
    if comments_name_parameter(&prefix[prefix_start..], name)
        || comments_name_parameter(&suffix[..suffix_end], name)
    {
        return true;
    }
    if index + 1 == args.len() && !suffix.contains('\n') {
        // Include a trailing comment after the call and optional semicolon.
        let loc = sm.lookup_char_pos(end);
        if let Some(src) = &loc.file.src {
            let byte = (end - loc.file.start_pos).0 as usize;
            suffix.push_str(
                src.get(byte..)
                    .unwrap_or("")
                    .split('\n')
                    .next()
                    .unwrap_or(""),
            );
        }
    }
    // A trailing // can follow the comma, but belongs only to the argument
    // on its own line. A prefix // therefore cannot document the next argument.
    let line = suffix.split('\n').next().unwrap_or("");
    let tail = line.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | ';'));
    if let Some(comment) = tail.strip_prefix("//") {
        return names_parameter(comment, name);
    }
    false
}

fn comments_name_parameter(text: &str, name: &str) -> bool {
    let mut remaining = text;
    while let Some(start) = remaining.find('/') {
        remaining = &remaining[start..];
        let (comment, rest) = if let Some(tail) = remaining.strip_prefix("/*") {
            let Some(end) = tail.find("*/") else {
                return false;
            };
            (&tail[..end], &tail[end + 2..])
        } else if let Some(tail) = remaining.strip_prefix("//") {
            let end = tail.find('\n').unwrap_or(tail.len());
            remaining = &tail[end..];
            continue;
        } else {
            remaining = &remaining[1..];
            continue;
        };
        if names_parameter(comment, name) {
            return true;
        }
        remaining = rest;
    }
    false
}

fn names_parameter(comment: &str, name: &str) -> bool {
    comment
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|word| word == name)
}
