//! Source-level Rust comment extraction and contract-term matching.

use super::{CommentKind, CommentSpan};
use crate::metrics::rust_lex::{char_literal_end, raw_string_closes, raw_string_open};

/// Extract Rust comments outside regions masked by `filter`, preserving exact
/// 1-based line numbers.
pub fn extract_comments_with_filter(
    source: &str,
    filter: &crate::cfg::ProductionFilter,
) -> Vec<CommentSpan> {
    let filtered = filter.strip_masked_bytes(source);
    extract_comments(&filtered)
}

/// Extract Rust comments outside regions masked by `filter` using an already
/// parsed [`syn::File`] AST (zero re-parsing).
pub fn extract_comments_with_ast(
    source: &str,
    ast: &syn::File,
    filter: &crate::cfg::ProductionFilter,
) -> Vec<CommentSpan> {
    let filtered = filter.strip_masked_bytes_with_ast(source, ast);
    extract_comments(&filtered)
}

/// Extract Rust comments while skipping regular/raw string and character
/// literals. Nested block comments are returned as one outer comment span.
pub fn extract_comments(source: &str) -> Vec<CommentSpan> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut i = 0_usize;
    let mut line = 1_u32;

    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let (span, next_i) = scan_line_comment(source, bytes, i, line);
            out.push(span);
            i = next_i;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let (span, next_i) = scan_block_comment(source, bytes, i, &mut line);
            out.push(span);
            i = next_i;
            continue;
        }
        if let Some((content_start, hashes)) = raw_string_open(bytes, i) {
            i = skip_raw_string_lines(bytes, content_start, hashes, &mut line);
            continue;
        }
        if bytes[i] == b'"' {
            i = skip_cooked_string_lines(bytes, i, &mut line);
            continue;
        }
        if bytes[i] == b'\'' {
            if let Some(close) = char_literal_end(bytes, i) {
                i = close + 1;
                continue;
            }
        }
        if bytes[i] == b'\n' {
            line += 1;
        }
        i += 1;
    }
    out
}

fn scan_line_comment(source: &str, bytes: &[u8], i: usize, line: u32) -> (CommentSpan, usize) {
    let doc = matches!(bytes.get(i + 2), Some(b'!'))
        || (matches!(bytes.get(i + 2), Some(b'/')) && !matches!(bytes.get(i + 3), Some(b'/')));
    let content_start = (i + 2 + usize::from(doc)).min(bytes.len());
    let mut end = content_start;
    while end < bytes.len() && bytes[end] != b'\n' {
        end += 1;
    }
    let span = CommentSpan {
        kind: if doc {
            CommentKind::Doc
        } else {
            CommentKind::Line
        },
        text: source[content_start..end].to_string(),
        start_line: line,
        end_line: line,
    };
    (span, end)
}

fn scan_block_comment(
    source: &str,
    bytes: &[u8],
    i: usize,
    line: &mut u32,
) -> (CommentSpan, usize) {
    let start_line = *line;
    let doc = matches!(bytes.get(i + 2), Some(b'!'))
        || (matches!(bytes.get(i + 2), Some(b'*')) && !matches!(bytes.get(i + 3), Some(b'*')));
    let content_start = (i + 2 + usize::from(doc)).min(bytes.len());
    let mut depth = 1_u32;
    let mut j = i + 2;
    let mut content_end = bytes.len();
    while j < bytes.len() {
        if bytes[j] == b'\n' {
            *line += 1;
            j += 1;
        } else if bytes[j] == b'/' && bytes.get(j + 1) == Some(&b'*') {
            depth += 1;
            j += 2;
        } else if bytes[j] == b'*' && bytes.get(j + 1) == Some(&b'/') {
            depth -= 1;
            if depth == 0 {
                content_end = j;
                j += 2;
                break;
            }
            j += 2;
        } else {
            j += 1;
        }
    }
    let span = CommentSpan {
        kind: if doc {
            CommentKind::Doc
        } else {
            CommentKind::Block
        },
        text: source[content_start..content_end].to_string(),
        start_line,
        end_line: *line,
    };
    (span, j)
}

fn skip_raw_string_lines(
    bytes: &[u8],
    content_start: usize,
    hashes: usize,
    line: &mut u32,
) -> usize {
    let mut i = content_start;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            *line += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'"' && raw_string_closes(bytes, i, hashes) {
            return i + 1 + hashes;
        }
        i += 1;
    }
    i
}

fn skip_cooked_string_lines(bytes: &[u8], start: usize, line: &mut u32) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&b'\n') {
                *line += 1;
            }
            i = (i + 2).min(bytes.len());
        } else if bytes[i] == b'"' {
            return i + 1;
        } else {
            if bytes[i] == b'\n' {
                *line += 1;
            }
            i += 1;
        }
    }
    i
}

pub(super) fn count_term(text: &str, term: &str) -> usize {
    let text = text.to_ascii_lowercase();
    let term = term.to_ascii_lowercase();
    if term.is_empty() {
        return 0;
    }
    text.match_indices(&term)
        .filter(|(start, _)| {
            let end = *start + term.len();
            let left_ok = *start == 0 || !is_word_byte(text.as_bytes()[*start - 1]);
            let right_ok = end == text.len() || !is_word_byte(text.as_bytes()[end]);
            left_ok && right_ok
        })
        .count()
}

fn is_word_byte(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphanumeric()
}
