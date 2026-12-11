//! `macro_rules!` transcriber extraction and hidden-exit token scanning.

use super::tokens::{
    invocation_at, is_preceded_by_closure_params, is_token_quoting, let_pattern_end, punct_is,
    scan_closure, scan_match,
};
use crate::metrics::assurance::macro_resolution::{InnerCall, RuleScan};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ScanDepth {
    pub(super) loops: usize,
    pub(super) closures: usize,
}

impl ScanDepth {
    pub(super) fn enter_loop(self) -> Self {
        Self {
            loops: self.loops + 1,
            closures: self.closures,
        }
    }

    pub(super) fn enter_closure(self) -> Self {
        Self {
            loops: self.loops,
            closures: self.closures + 1,
        }
    }
}

/// One rule's scan result, plus the token-quoting macro list the scan consults.
pub(super) struct TranscriberScan<'q> {
    pub(super) rule: RuleScan,
    pub(super) quoting: &'q [String],
}

fn is_arrow_pair(tts: &[TokenTree], i: usize) -> bool {
    punct_is(tts.get(i), '=') && punct_is(tts.get(i + 1), '>')
}

/// Extracts transcriber token streams (the right-hand side of `=>`) from a `macro_rules!` body.
fn extract_transcribers(tokens: &TokenStream) -> Vec<TokenStream> {
    let tts: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut transcribers = Vec::new();
    let mut i = 0;
    while i < tts.len() {
        if is_arrow_pair(&tts, i) {
            if let Some(TokenTree::Group(group)) = tts.get(i + 2) {
                transcribers.push(group.stream());
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    transcribers
}

/// Scans each rule's transcriber of a `macro_rules!` body for the exits it injects and the
/// macro invocations it makes.
pub(crate) fn scan_transcribers(tokens: &TokenStream, quoting: &[String]) -> Vec<RuleScan> {
    extract_transcribers(tokens)
        .iter()
        .map(|tr| {
            let mut scan = TranscriberScan {
                rule: RuleScan::default(),
                quoting,
            };
            let mut active_labels = HashSet::new();
            scan_tokens_for_hidden_exits(tr, ScanDepth::default(), &mut active_labels, &mut scan);
            scan.rule
        })
        .collect()
}

/// Scans a macro invocation inside a transcriber: its exits are the callee's, resolved at
/// the call site. Exits of a callee invoked inside a transcriber closure stay in the closure.
/// A name on the token-quoting list keeps its argument tokens apart: they count only if the
/// name resolves to a local definition (decided at the call site, like any inner call).
fn scan_invocation_token(
    tts: &[TokenTree],
    i: usize,
    depth: ScanDepth,
    active_labels: &mut HashSet<String>,
    out: &mut TranscriberScan<'_>,
) -> Option<usize> {
    let (segs, leading_colon, group_idx) = invocation_at(tts, i)?;
    if is_token_quoting(&segs, out.quoting) {
        if depth.closures == 0 {
            let mut args = TranscriberScan {
                rule: RuleScan::default(),
                quoting: out.quoting,
            };
            if let TokenTree::Group(g) = &tts[group_idx] {
                scan_tokens_for_hidden_exits(&g.stream(), depth, active_labels, &mut args);
            }
            out.rule.calls.push(InnerCall {
                segs,
                leading_colon,
                in_loop: depth.loops > 0,
                quoted_args: Some(Box::new(args.rule)),
            });
        }
        return Some(group_idx + 1);
    }
    if depth.closures == 0 {
        out.rule.calls.push(InnerCall {
            segs,
            leading_colon,
            in_loop: depth.loops > 0,
            quoted_args: None,
        });
    }
    None
}

fn match_loop_start(tts: &[TokenTree], i: usize) -> Option<(Option<String>, usize)> {
    let is_loop_kw = |id: &proc_macro2::Ident| {
        let s = id.to_string();
        s == "loop" || s == "while" || s == "for"
    };
    if i + 3 < tts.len() {
        if let (
            TokenTree::Punct(p_tick),
            TokenTree::Ident(lbl_ident),
            TokenTree::Punct(p_colon),
            TokenTree::Ident(kw),
        ) = (&tts[i], &tts[i + 1], &tts[i + 2], &tts[i + 3])
        {
            if p_tick.as_char() == '\'' && p_colon.as_char() == ':' && is_loop_kw(kw) {
                return Some((Some(lbl_ident.to_string()), i + 3));
            }
        }
    }
    if let TokenTree::Ident(kw) = &tts[i] {
        if is_loop_kw(kw) {
            return Some((None, i));
        }
    }
    None
}

fn scan_loop_token(
    tts: &[TokenTree],
    i: usize,
    depth: ScanDepth,
    active_labels: &mut HashSet<String>,
    out: &mut TranscriberScan<'_>,
) -> Option<usize> {
    let (loop_label, kw_idx) = match_loop_start(tts, i)?;
    let b_idx = (kw_idx + 1..tts.len()).find(
        |&j| matches!(&tts[j], TokenTree::Group(grp) if grp.delimiter() == Delimiter::Brace),
    )?;

    if kw_idx + 1 < b_idx {
        let header_stream: TokenStream = tts[(kw_idx + 1)..b_idx].iter().cloned().collect();
        scan_tokens_for_hidden_exits(&header_stream, depth, active_labels, out);
    }

    let label_inserted = loop_label
        .as_ref()
        .is_some_and(|lbl| active_labels.insert(lbl.clone()));

    if let TokenTree::Group(grp) = &tts[b_idx] {
        scan_tokens_for_hidden_exits(&grp.stream(), depth.enter_loop(), active_labels, out);
    }

    if label_inserted {
        if let Some(lbl) = &loop_label {
            active_labels.remove(lbl);
        }
    }
    Some(b_idx + 1)
}

fn scan_exit_keyword_token(
    tts: &[TokenTree],
    i: usize,
    depth: ScanDepth,
    active_labels: &HashSet<String>,
    out: &mut TranscriberScan<'_>,
) -> Option<usize> {
    let TokenTree::Ident(ident) = &tts[i] else {
        return None;
    };
    let s = ident.to_string();
    if s == "return" {
        if depth.closures == 0 {
            out.rule.direct.escaping += 1;
        }
        return Some(i + 1);
    }
    if s != "break" && s != "continue" {
        return None;
    }
    let target_label = if i + 2 < tts.len() {
        match (&tts[i + 1], &tts[i + 2]) {
            (TokenTree::Punct(p_tick), TokenTree::Ident(lbl)) if p_tick.as_char() == '\'' => {
                Some(lbl.to_string())
            }
            _ => None,
        }
    } else {
        None
    };
    if let Some(lbl) = target_label {
        if !active_labels.contains(&lbl) && depth.closures == 0 {
            out.rule.direct.escaping += 1;
        }
        return Some(i + 3);
    }
    if depth.loops == 0 && depth.closures == 0 {
        out.rule.direct.loop_bound += 1;
    }
    Some(i + 1)
}

fn is_try_punct(tts: &[TokenTree], i: usize) -> bool {
    let is_repetition = i >= 2
        && punct_is(tts.get(i - 2), '$')
        && matches!(tts.get(i - 1), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis);
    let is_sized = matches!(tts.get(i + 1), Some(TokenTree::Ident(id)) if id == "Sized");
    !is_repetition && !is_sized
}

pub(super) fn scan_tokens_for_hidden_exits(
    stream: &TokenStream,
    depth: ScanDepth,
    active_labels: &mut HashSet<String>,
    out: &mut TranscriberScan<'_>,
) {
    let tts: Vec<TokenTree> = stream.clone().into_iter().collect();
    let len = tts.len();
    let mut i = 0;

    while i < len {
        if let Some(next) = scan_invocation_token(&tts, i, depth, active_labels, out) {
            i = next;
            continue;
        }
        if let Some(next) = scan_match(&tts, i, depth, active_labels, out) {
            i = next;
            continue;
        }
        if let Some(next) = let_pattern_end(&tts, i) {
            i = next;
            continue;
        }
        if let Some(next) = scan_closure(&tts, i, depth, active_labels, out) {
            i = next;
            continue;
        }
        if let Some(next) = scan_loop_token(&tts, i, depth, active_labels, out) {
            i = next;
            continue;
        }
        if let Some(next) = scan_exit_keyword_token(&tts, i, depth, active_labels, out) {
            i = next;
            continue;
        }
        if let TokenTree::Punct(punct) = &tts[i] {
            if punct.as_char() == '?' && is_try_punct(&tts, i) && depth.closures == 0 {
                out.rule.direct.escaping += 1;
            }
            i += 1;
            continue;
        }
        if let TokenTree::Group(group) = &tts[i] {
            let is_closure_body = group.delimiter() == Delimiter::Brace
                && i > 0
                && is_preceded_by_closure_params(&tts[..i]);
            let next_depth = if is_closure_body {
                depth.enter_closure()
            } else {
                depth
            };
            scan_tokens_for_hidden_exits(&group.stream(), next_depth, active_labels, out);
        }
        i += 1;
    }
}
