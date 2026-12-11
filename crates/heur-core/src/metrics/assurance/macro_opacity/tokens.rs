//! Token-stream helpers for matching invocations, `match` arms, `let` patterns, and closures.

use super::transcriber::{scan_tokens_for_hidden_exits, ScanDepth, TranscriberScan};
use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use std::collections::HashSet;

pub(super) fn punct_is(tt: Option<&TokenTree>, c: char) -> bool {
    matches!(tt, Some(TokenTree::Punct(p)) if p.as_char() == c)
}

pub(super) fn ident_is(tt: Option<&TokenTree>, s: &str) -> bool {
    matches!(tt, Some(TokenTree::Ident(id)) if id == s)
}

/// Whether `tts[k]` starts a `=>` (a joint `=` followed by `>`).
pub(super) fn fat_arrow_at(tts: &[TokenTree], k: usize) -> bool {
    matches!(tts.get(k), Some(TokenTree::Punct(p))
        if p.as_char() == '=' && p.spacing() == Spacing::Joint)
        && punct_is(tts.get(k + 1), '>')
}

/// If `tts[i]` is `match`, scans the scrutinee as an expression and the arms with
/// [`scan_match_arms`], and returns the index after the arms' brace group.
pub(super) fn scan_match(
    tts: &[TokenTree],
    i: usize,
    depth: ScanDepth,
    active_labels: &mut HashSet<String>,
    out: &mut TranscriberScan<'_>,
) -> Option<usize> {
    if !ident_is(tts.get(i), "match") {
        return None;
    }
    let body = (i + 1..tts.len())
        .find(|&k| matches!(&tts[k], TokenTree::Group(g) if g.delimiter() == Delimiter::Brace))?;
    let scrutinee: TokenStream = tts[i + 1..body].iter().cloned().collect();
    scan_tokens_for_hidden_exits(&scrutinee, depth, active_labels, out);
    if let TokenTree::Group(g) = &tts[body] {
        scan_match_arms(&g.stream(), depth, active_labels, out);
    }
    Some(body + 1)
}

fn scan_arm_repetition(
    tts: &[TokenTree],
    i: usize,
    depth: ScanDepth,
    active_labels: &mut HashSet<String>,
    out: &mut TranscriberScan<'_>,
) -> Option<usize> {
    if !punct_is(tts.get(i), '$') {
        return None;
    }
    let Some(TokenTree::Group(g)) = tts.get(i + 1) else {
        return None;
    };
    if g.delimiter() != Delimiter::Parenthesis {
        return None;
    }
    scan_match_arms(&g.stream(), depth, active_labels, out);
    let mut next = i + 2;
    for _ in 0..2 {
        if matches!(
            tts.get(next),
            Some(TokenTree::Punct(p)) if matches!(p.as_char(), ',' | ';' | '*' | '+' | '?')
        ) {
            next += 1;
        }
    }
    Some(next)
}

/// Scans the arms of a `match` body. Each arm is `pattern [if guard] => body`: the pattern is
/// skipped, the guard and body are scanned as expressions. A body is a brace group or runs to
/// the next `,` at this depth. A `$( … )` repetition of arms is scanned as arms; tokens with no
/// `=>` left are scanned as plain tokens.
pub(super) fn scan_match_arms(
    stream: &TokenStream,
    depth: ScanDepth,
    active_labels: &mut HashSet<String>,
    out: &mut TranscriberScan<'_>,
) {
    let tts: Vec<TokenTree> = stream.clone().into_iter().collect();
    let len = tts.len();
    let mut i = 0;
    while i < len {
        if let Some(next) = scan_arm_repetition(&tts, i, depth, active_labels, out) {
            i = next;
            continue;
        }
        let Some(arrow) = (i..len).find(|&k| fat_arrow_at(&tts, k)) else {
            let rest: TokenStream = tts[i..].iter().cloned().collect();
            scan_tokens_for_hidden_exits(&rest, depth, active_labels, out);
            return;
        };
        if let Some(guard) = (i..arrow).find(|&k| ident_is(tts.get(k), "if")) {
            let guard_stream: TokenStream = tts[guard + 1..arrow].iter().cloned().collect();
            scan_tokens_for_hidden_exits(&guard_stream, depth, active_labels, out);
        }
        let body = arrow + 2;
        match tts.get(body) {
            Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => {
                scan_tokens_for_hidden_exits(&g.stream(), depth, active_labels, out);
                i = body + 1;
                if punct_is(tts.get(i), ',') {
                    i += 1;
                }
            }
            _ => {
                let end = (body..len)
                    .find(|&k| punct_is(tts.get(k), ','))
                    .unwrap_or(len);
                let arm: TokenStream = tts[body.min(len)..end].iter().cloned().collect();
                scan_tokens_for_hidden_exits(&arm, depth, active_labels, out);
                i = end + 1;
            }
        }
    }
}

/// If `tts[i]` is `let`, the index of the `=` (or `;`) that ends its pattern: the pattern,
/// where a `|` separates alternatives, is skipped. `==`, `=>`, `<=`, `>=`, `!=` and `..=` are
/// not that `=`.
pub(super) fn let_pattern_end(tts: &[TokenTree], i: usize) -> Option<usize> {
    if !ident_is(tts.get(i), "let") {
        return None;
    }
    (i + 1..tts.len()).find(|&k| {
        if punct_is(tts.get(k), ';') {
            return true;
        }
        if !punct_is(tts.get(k), '=') {
            return false;
        }
        let compound_prev = matches!(&tts[k - 1], TokenTree::Punct(p)
            if p.spacing() == Spacing::Joint && matches!(p.as_char(), '=' | '!' | '<' | '>' | '.'));
        let compound_next = punct_is(tts.get(k + 1), '=') || punct_is(tts.get(k + 1), '>');
        !compound_prev && !compound_next
    })
}

/// Whether a macro treats its input as tokens or text (`stringify!`, `quote!`, …), so its
/// arguments hold no invocations, exits or try operators. `quoting` entries match a qualified
/// call by full path and a bare call by name; a `std::`/`core::`/`alloc::` prefix on a listed
/// bare name also matches.
pub(super) fn is_token_quoting(segs: &[String], quoting: &[String]) -> bool {
    let full = segs.join("::");
    if quoting.iter().any(|q| q == &full) {
        return true;
    }
    matches!(segs, [krate, name] if matches!(krate.as_str(), "std" | "core" | "alloc")
        && quoting.iter().any(|q| q == name))
}

/// If a closure starts at `tts[i]` (its opening `|`), scans its body as a closure scope and
/// returns the index after it.
///
/// A `|` opens a closure when it starts an expression: at the start of a group, after an
/// operator or separator punctuation other than `|` / `?`, or after `move`, `async`,
/// `return`, `break` or `in`. A braced body (optionally after `-> T`) is that group; an
/// unbraced body runs to the next `,` or `;` at the same depth, or the end of the group.
pub(super) fn scan_closure(
    tts: &[TokenTree],
    i: usize,
    depth: ScanDepth,
    active_labels: &mut HashSet<String>,
    out: &mut TranscriberScan<'_>,
) -> Option<usize> {
    let TokenTree::Punct(open) = &tts[i] else {
        return None;
    };
    if open.as_char() != '|' {
        return None;
    }
    let opens_expression = match i.checked_sub(1).map(|j| &tts[j]) {
        None => true,
        Some(TokenTree::Punct(prev)) => !matches!(prev.as_char(), '|' | '?' | '$'),
        Some(TokenTree::Ident(prev)) => matches!(
            prev.to_string().as_str(),
            "move" | "async" | "return" | "break" | "in"
        ),
        _ => false,
    };
    if !opens_expression {
        return None;
    }
    let params_end = if punct_is(tts.get(i + 1), '|') && open.spacing() == Spacing::Joint {
        i + 1
    } else {
        (i + 1..tts.len()).find(|&j| punct_is(tts.get(j), '|'))?
    };
    let body = params_end + 1;
    let inner_depth = depth.enter_closure();
    if punct_is(tts.get(body), '-') && punct_is(tts.get(body + 1), '>') {
        let k = (body + 2..tts.len()).find(
            |&k| matches!(&tts[k], TokenTree::Group(g) if g.delimiter() == Delimiter::Brace),
        )?;
        if let TokenTree::Group(g) = &tts[k] {
            scan_tokens_for_hidden_exits(&g.stream(), inner_depth, active_labels, out);
        }
        return Some(k + 1);
    }
    if let Some(TokenTree::Group(g)) = tts.get(body) {
        if g.delimiter() == Delimiter::Brace {
            scan_tokens_for_hidden_exits(&g.stream(), inner_depth, active_labels, out);
            return Some(body + 1);
        }
    }
    let end = (body..tts.len())
        .find(|&k| punct_is(tts.get(k), ',') || punct_is(tts.get(k), ';'))
        .unwrap_or(tts.len());
    let body_stream: TokenStream = tts[body..end].iter().cloned().collect();
    scan_tokens_for_hidden_exits(&body_stream, inner_depth, active_labels, out);
    Some(end)
}

pub(super) fn is_preceded_by_closure_params(prefix: &[TokenTree]) -> bool {
    let Some(TokenTree::Punct(last_punct)) = prefix.last() else {
        return false;
    };
    if last_punct.as_char() != '|' {
        return false;
    }
    for tt in prefix[..prefix.len() - 1].iter().rev().take(30) {
        match tt {
            TokenTree::Punct(p) if p.as_char() == '|' => return true,
            TokenTree::Punct(p) if p.as_char() == ';' => return false,
            TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => return false,
            _ => {}
        }
    }
    false
}

const KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "dyn", "else", "enum", "extern", "false",
    "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
    "return", "static", "struct", "trait", "true", "type", "unsafe", "use", "where", "while",
    "yield",
];

/// If `tts[i]` starts a macro invocation `path ! group`, returns its path segments, whether
/// the path has a leading `::`, and the index of the group. `$crate` is kept as a segment.
/// Metavariables (`$x`), keywords (`if !(…)`), and positions inside a longer path are not
/// invocation starts.
pub(super) fn invocation_at(tts: &[TokenTree], i: usize) -> Option<(Vec<String>, bool, usize)> {
    let ident_str = |tt: Option<&TokenTree>| match tt {
        Some(TokenTree::Ident(id)) => {
            let s = id.to_string();
            Some(s.strip_prefix("r#").map(str::to_string).unwrap_or(s))
        }
        _ => None,
    };
    let path_sep = |j: usize| {
        matches!(tts.get(j), Some(TokenTree::Punct(p)) if p.as_char() == ':' && p.spacing() == Spacing::Joint)
            && punct_is(tts.get(j + 1), ':')
    };
    if let Some(TokenTree::Punct(p)) = i.checked_sub(1).map(|j| &tts[j]) {
        let second_of_path_sep = p.as_char() == ':' && i >= 2 && path_sep(i - 2);
        if second_of_path_sep || matches!(p.as_char(), '$' | '.' | '\'') {
            return None;
        }
    }
    let mut segs = Vec::new();
    let mut leading_colon = false;
    let mut j = i;
    if path_sep(j) {
        let continues = match i.checked_sub(1).map(|k| &tts[k]) {
            Some(TokenTree::Ident(_)) => true,
            Some(TokenTree::Punct(p)) => p.as_char() == '>',
            _ => false,
        };
        if continues {
            return None;
        }
        leading_colon = true;
        j += 2;
    }
    if punct_is(tts.get(j), '$') && ident_str(tts.get(j + 1)).as_deref() == Some("crate") {
        if leading_colon {
            return None;
        }
        segs.push("$crate".to_string());
        j += 2;
    } else {
        segs.push(ident_str(tts.get(j))?);
        j += 1;
    }
    while path_sep(j) {
        segs.push(ident_str(tts.get(j + 2))?);
        j += 3;
    }
    let last = segs.last()?;
    if KEYWORDS.contains(&last.as_str())
        || (segs.len() == 1 && matches!(last.as_str(), "self" | "super" | "crate" | "Self"))
    {
        return None;
    }
    if !punct_is(tts.get(j), '!') || !matches!(tts.get(j + 1), Some(TokenTree::Group(_))) {
        return None;
    }
    Some((segs, leading_colon, j + 1))
}

/// Every macro invocation in `tokens` that is not itself inside another invocation's
/// arguments, as the `path ! group` token stream.
pub(super) fn nested_invocations(tokens: &TokenStream, out: &mut Vec<TokenStream>) {
    let tts: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut i = 0;
    while i < tts.len() {
        if let Some((_, _, group_idx)) = invocation_at(&tts, i) {
            out.push(tts[i..=group_idx].iter().cloned().collect());
            i = group_idx + 1;
            continue;
        }
        if let TokenTree::Group(g) = &tts[i] {
            nested_invocations(&g.stream(), out);
        }
        i += 1;
    }
}
