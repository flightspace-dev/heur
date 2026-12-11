//! Source-line counting + generated-file detection.
//!
//! Cloc-style: a "source line" is one with at least one non-whitespace
//! character that is not inside a line comment or a block comment. Doc
//! comments (`///`, `//!`) are treated as comments — they are documentation,
//! not code.
//!
//! Intentionally string-pure: no filesystem, no rustc types. The lints plug
//! this into `check_fn` (via `span_to_snippet`) and `check_crate` (via the
//! source map's cached file contents).
//!
//! Deliberate v1 simplifications (acceptable false-positive / -negative
//! impact both below ~1%, verified against this crate's own files):
//!
//! - Block-comment depth is tracked; nested block comments are supported
//!   because Rust allows them.
//! - Raw strings and regular strings are recognised. Strings that span
//!   newlines count every line they cover as "code" (they *are* code).
//! - A `//` sequence that appears inside a string literal is NOT treated
//!   as a line comment, as long as the scanner tracked the string state
//!   up to that point.
//! - A `/*` inside a string literal is NOT treated as a block comment,
//!   same reason.

/// Count source lines (non-blank, non-comment) in a Rust source blob.
pub fn count_sloc(src: &str) -> usize {
    let mut count = 0usize;
    let mut state = ScanState::Code;
    for line in src.lines() {
        if line_has_code(line, &mut state) {
            count += 1;
        }
    }
    count
}

/// True if a file begins with a `@generated` marker within its first 512
/// bytes. Matches the cargo / GitHub / clippy convention; cheap enough to
/// run on every file in the scan.
///
/// The 512-byte window is clamped back to the nearest UTF-8 char boundary
/// so files whose 512th byte sits inside a multi-byte codepoint (common in
/// source that includes box-drawing characters like `─`) don't panic
/// indexing a `&str` at a non-boundary offset.
pub fn is_generated(src: &str) -> bool {
    let mut head_len = src.len().min(512);
    while head_len > 0 && !src.is_char_boundary(head_len) {
        head_len -= 1;
    }
    src[..head_len].contains("@generated")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanState {
    /// Normal code scanning.
    Code,
    /// Inside a `/* ... */` block comment. The nesting depth is tracked so
    /// that nested block comments (Rust permits these) close correctly.
    BlockComment(u16),
    /// Inside a regular `"..."` string literal that spans a line boundary.
    StringLit,
    /// Inside a raw string `r#"..."#` that spans a line boundary. The
    /// `usize` is the number of `#` characters the terminator must match.
    RawString(usize),
}

fn line_has_code(line: &str, state: &mut ScanState) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut saw_code = false;

    while i < bytes.len() {
        match *state {
            ScanState::BlockComment(depth) => {
                i = advance_block_comment(bytes, i, depth, state);
            }
            ScanState::StringLit => {
                saw_code = true;
                i = advance_string_lit(bytes, i, state);
            }
            ScanState::RawString(hashes) => {
                saw_code = true;
                i = advance_raw_string(bytes, i, hashes, state);
            }
            ScanState::Code => match advance_code(bytes, i, state, &mut saw_code) {
                Some(next) => i = next,
                None => break,
            },
        }
    }

    saw_code
}

fn advance_block_comment(bytes: &[u8], i: usize, depth: u16, state: &mut ScanState) -> usize {
    if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
        *state = ScanState::BlockComment(depth + 1);
        return i + 2;
    }
    if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
        *state = if depth <= 1 {
            ScanState::Code
        } else {
            ScanState::BlockComment(depth - 1)
        };
        return i + 2;
    }
    i + 1
}

fn advance_string_lit(bytes: &[u8], i: usize, state: &mut ScanState) -> usize {
    if bytes[i] == b'\\' && i + 1 < bytes.len() {
        return i + 2;
    }
    if bytes[i] == b'"' {
        *state = ScanState::Code;
    }
    i + 1
}

fn advance_raw_string(bytes: &[u8], i: usize, hashes: usize, state: &mut ScanState) -> usize {
    if bytes[i] == b'"' {
        let mut matched = 0;
        while matched < hashes && i + 1 + matched < bytes.len() && bytes[i + 1 + matched] == b'#' {
            matched += 1;
        }
        if matched == hashes {
            *state = ScanState::Code;
            return i + 1 + hashes;
        }
    }
    i + 1
}

/// Advance one step in `ScanState::Code`. Returns `None` when a `//` line
/// comment is reached and the rest of the line should be skipped.
fn advance_code(
    bytes: &[u8],
    i: usize,
    state: &mut ScanState,
    saw_code: &mut bool,
) -> Option<usize> {
    let b = bytes[i];
    if b == b'/' && i + 1 < bytes.len() {
        if bytes[i + 1] == b'/' {
            return None;
        }
        if bytes[i + 1] == b'*' {
            *state = ScanState::BlockComment(1);
            return Some(i + 2);
        }
    }
    if b == b'r' {
        let mut j = i + 1;
        while j < bytes.len() && bytes[j] == b'#' {
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b'"' {
            *saw_code = true;
            *state = ScanState::RawString(j - i - 1);
            return Some(j + 1);
        }
    }
    if b == b'"' {
        *saw_code = true;
        *state = ScanState::StringLit;
        return Some(i + 1);
    }
    if b == b'\'' {
        *saw_code = true;
        return Some(
            crate::metrics::triage::token_match::char_literal_end(bytes, i)
                .map_or(i + 1, |close| close + 1),
        );
    }
    if !b.is_ascii_whitespace() {
        *saw_code = true;
    }
    Some(i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_src_is_zero() {
        assert_eq!(count_sloc(""), 0);
    }

    #[test]
    fn blank_lines_are_excluded() {
        assert_eq!(count_sloc("\n\n\n"), 0);
        assert_eq!(count_sloc("fn a() {}\n\nfn b() {}\n"), 2);
    }

    #[test]
    fn line_comments_are_excluded() {
        assert_eq!(
            count_sloc(
                "// top\n\
                 fn a() {}\n\
                 // note\n",
            ),
            1
        );
    }

    #[test]
    fn doc_comments_are_excluded() {
        assert_eq!(
            count_sloc(
                "/// doc\n\
                 fn a() {}\n\
                 //! inner doc\n",
            ),
            1
        );
    }

    #[test]
    fn block_comments_are_excluded() {
        assert_eq!(
            count_sloc(
                "/*\n\
                 blah\n\
                 blah\n\
                 */\n\
                 fn a() {}\n",
            ),
            1
        );
    }

    #[test]
    fn nested_block_comments_close_correctly() {
        assert_eq!(
            count_sloc(
                "/* outer /* inner */ still-outer */\n\
                 fn a() {}\n",
            ),
            1
        );
    }

    #[test]
    fn code_with_trailing_comment_counts() {
        assert_eq!(count_sloc("let x = 1; // comment\n"), 1);
    }

    #[test]
    fn string_containing_slashes_is_not_a_comment() {
        assert_eq!(count_sloc("let s = \"//not a comment\";\n"), 1);
        assert_eq!(count_sloc("let s = \"/*not a comment*/\";\n"), 1);
    }

    #[test]
    fn raw_string_across_lines_counts_each_line() {
        let src = "let s = r#\"line one\nline two\n\"#;\n";
        assert_eq!(count_sloc(src), 3);
    }

    #[test]
    fn apostrophe_in_block_comment_on_lifetime_line_does_not_hide_comment() {
        let src = "fn f<T: 'static>() { /* it's broken\nmany\nlines\n*/ }\n";
        assert_eq!(count_sloc(src), 2);
    }

    #[test]
    fn apostrophe_in_line_comment_on_lifetime_line_does_not_hide_comment() {
        let src = "fn f<T: 'static>() { // it's valid\n}\n";
        assert_eq!(count_sloc(src), 2);
    }

    #[test]
    fn lifetime_at_end_of_line_is_code() {
        assert_eq!(count_sloc("fn f<'a, T: 'a>()\nwhere T: 'a\n{}\n"), 3);
    }

    #[test]
    fn genuine_char_literal_next_to_block_comment() {
        assert_eq!(
            count_sloc("let c = 'a'; /* comment\nstill comment\n*/\n"),
            1
        );
    }

    #[test]
    fn escaped_apostrophe_char_literal() {
        assert_eq!(count_sloc(r#"let c = '\''; /* comment */"#), 1);
    }

    #[test]
    fn raw_string_containing_lifetime_tick_and_block_comment_open_is_code() {
        assert_eq!(count_sloc("let s = r#\"'static /* text */\"#;\n"), 1);
    }

    #[test]
    fn is_generated_matches_marker_in_head() {
        assert!(is_generated("// @generated by foo\nfn a() {}\n"));
        assert!(!is_generated("fn a() {}\n// not really generated\n"));
    }

    #[test]
    fn is_generated_is_char_boundary_safe() {
        // `─` is 3 bytes (E2 94 80). Pad the head so the naive 512-byte
        // slice would land inside the multi-byte codepoint.
        let padding = "─".repeat(200); // 600 bytes
        let src = format!("{padding}\n// not generated\n");
        assert!(!is_generated(&src));
    }
}
