//! Rust-aware token matching for doctrine counters (F699 Phase 5).
//!
//! Pre-F699 the invariant and ceremony counters were plain substring
//! search. That works for "presence/frequency of identifiable adapter
//! shapes" — the F691 design intent — but it suffers two predictable
//! failure modes on real codebases:
//!
//! 1. **Doc / comment noise.** A pattern like `apply_changeset` will
//!    match every `///` doc comment that *names* the function, even
//!    files that never call it.
//! 2. **String-literal noise.** Patterns embedded in error messages
//!    or SQL strings inflate the count without reflecting code that
//!    interacts with the named concept.
//!
//! This module makes Rust-aware matching the safe default while retaining
//! explicit substring mode for consumers that intentionally need it:
//!
//! - [`MatchMode::Substring`] — the historical behaviour. Counts every
//!   non-overlapping byte-level occurrence including in comments and
//!   string literals.
//! - [`MatchMode::Token`] — strip Rust comments / string literals /
//!   char literals from the body, then count occurrences whose left
//!   and right boundaries are not Rust identifier characters. The
//!   pattern itself can contain any character (e.g. `serde_json::json!`
//!   still matches because `:` and `!` are not identifier chars).
//! - [`MatchMode::Identifier`] — strip noise, then split the remaining
//!   code into identifier tokens (`[a-zA-Z_][a-zA-Z_0-9]*`) and count
//!   tokens that exactly equal the pattern. Strict mode for terms that
//!   *must* be identifiers (e.g. counting calls of `apply_changeset`
//!   without picking up `apply_changeset_internal`).
//!
//! The strip pass is a tiny state-machine — not a full Rust parser —
//! and is intentionally simple. It handles `//` line comments,
//! `/* ... */` block comments (with proper nesting), `"..."` string
//! literals, raw strings (`r"..."` and `r#"..."#` with arbitrary `#`
//! count), and `'x'` char literals (with escape sequences). That
//! covers >99% of Rust source; pathological cases (a `/*` inside a
//! macro_rules! invocation that should not start a block comment)
//! cost at most a few false positives in the ceremony lane, which is
//! advisory.
//!
//! The strip pass replaces every elided byte with a space so byte
//! offsets remain stable for callers that may want to map back to the
//! original text. Callers that only need counts can ignore that.

use serde::{Deserialize, Serialize};

/// How a doctrine pattern is matched against a file body.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// Plain substring search over the raw body.
    Substring,
    /// Strip Rust comments / strings / char literals, then count
    /// occurrences bounded by non-identifier characters.
    #[default]
    Token,
    /// Strip noise, tokenise into identifiers, count exact-match tokens.
    Identifier,
}

impl MatchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            MatchMode::Substring => "substring",
            MatchMode::Token => "token",
            MatchMode::Identifier => "identifier",
        }
    }
}

/// Count `pat` occurrences in `body` according to `mode`. Empty pattern
/// returns 0 across every mode, matching the historical contract.
pub fn count(body: &str, pat: &str, mode: MatchMode) -> usize {
    if pat.is_empty() {
        return 0;
    }
    match mode {
        MatchMode::Substring => count_substring(body, pat),
        MatchMode::Token => {
            let stripped = strip_rust_noise(body);
            count_token_bounded(&stripped, pat)
        }
        MatchMode::Identifier => {
            let stripped = strip_rust_noise(body);
            count_identifier_exact(&stripped, pat)
        }
    }
}

/// Same as [`count`], but assumes `stripped` has already been run
/// through [`strip_rust_noise`]. Lets callers (`InvariantCounter`,
/// `CeremonyCounter`) share one strip pass across many terms instead
/// of paying for it inside every per-term call. `Substring` mode is
/// supported and operates on the already-stripped body — the caller
/// chose substring-on-stripped knowingly.
pub fn count_on_stripped(stripped: &str, pat: &str, mode: MatchMode) -> usize {
    if pat.is_empty() {
        return 0;
    }
    match mode {
        MatchMode::Substring => count_substring(stripped, pat),
        MatchMode::Token => count_token_bounded(stripped, pat),
        MatchMode::Identifier => count_identifier_exact(stripped, pat),
    }
}

/// Non-overlapping byte-level substring count. Matches the historical
/// `count_occurrences` helper used by the substring path.
fn count_substring(body: &str, pat: &str) -> usize {
    let mut n = 0usize;
    let mut i = 0usize;
    let bytes = body.as_bytes();
    let pat_bytes = pat.as_bytes();
    while i + pat_bytes.len() <= bytes.len() {
        if &bytes[i..i + pat_bytes.len()] == pat_bytes {
            n += 1;
            i += pat_bytes.len();
        } else {
            i += 1;
        }
    }
    n
}

fn count_token_bounded(body: &str, pat: &str) -> usize {
    // Identifier-bounded counting: when the pattern *starts* with an
    // identifier byte, the byte preceding the match must be a
    // non-identifier byte (so suffixes don't match) — and similarly
    // for the right side. When the pattern's outer character is
    // already punctuation (e.g. `.map_err(` or `serde_json::json!`),
    // no extra boundary check is needed on that side because the
    // punctuation is itself the boundary.
    let bytes = body.as_bytes();
    let pat_bytes = pat.as_bytes();
    if pat_bytes.is_empty() {
        return 0;
    }
    let need_left_boundary = is_ident_byte(pat_bytes[0]);
    let need_right_boundary = is_ident_byte(*pat_bytes.last().expect("non-empty"));
    let mut n = 0usize;
    let mut i = 0usize;
    while i + pat_bytes.len() <= bytes.len() {
        if &bytes[i..i + pat_bytes.len()] == pat_bytes {
            let left_ok = !need_left_boundary || i == 0 || !is_ident_byte(bytes[i - 1]);
            let right_ok = {
                let after = i + pat_bytes.len();
                !need_right_boundary || after == bytes.len() || !is_ident_byte(bytes[after])
            };
            if left_ok && right_ok {
                n += 1;
                i += pat_bytes.len();
                continue;
            }
        }
        i += 1;
    }
    n
}

fn count_identifier_exact(body: &str, pat: &str) -> usize {
    // Iterate identifier tokens directly. Anything not matching
    // `[a-zA-Z_][a-zA-Z_0-9]*` is a separator. The pattern is
    // expected to be an identifier; if it contains non-identifier
    // bytes the count is always 0.
    if !pat.bytes().all(is_ident_byte) || pat.bytes().next().is_none_or(is_digit_byte) {
        return 0;
    }
    let bytes = body.as_bytes();
    let pat_bytes = pat.as_bytes();
    let mut n = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if is_ident_start_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            if &bytes[start..i] == pat_bytes {
                n += 1;
            }
        } else {
            i += 1;
        }
    }
    n
}

fn is_ident_byte(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphanumeric()
}

fn is_ident_start_byte(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphabetic()
}

fn is_digit_byte(b: u8) -> bool {
    b.is_ascii_digit()
}

pub(crate) use crate::metrics::rust_lex::char_literal_end;
pub use crate::metrics::rust_lex::strip_rust_noise;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substring_mode_matches_pre_phase5_behaviour() {
        let body = "apply_changeset apply_changeset_internal";
        // Two substring hits; the suffix-extended one still counts.
        assert_eq!(count(body, "apply_changeset", MatchMode::Substring), 2);
    }

    #[test]
    fn token_mode_excludes_identifier_extensions() {
        let body = "apply_changeset apply_changeset_internal";
        // Token mode bounds left/right by non-identifier chars; the
        // suffix `_internal` extends the right boundary, so only the
        // bare reference counts.
        assert_eq!(count(body, "apply_changeset", MatchMode::Token), 1);
    }

    #[test]
    fn token_mode_strips_doc_and_line_comments() {
        let body = "\
/// apply_changeset is the canonical authority entry
fn caller() { apply_changeset(); }
// also: apply_changeset, but in a comment
";
        assert_eq!(count(body, "apply_changeset", MatchMode::Token), 1);
    }

    #[test]
    fn token_mode_strips_string_literals() {
        let body = r#"
fn caller() {
    let msg = "apply_changeset failed";
    apply_changeset();
}
"#;
        assert_eq!(count(body, "apply_changeset", MatchMode::Token), 1);
    }

    #[test]
    fn token_mode_strips_block_comments_with_nesting() {
        let body = "\
/* outer apply_changeset /* inner apply_changeset */ tail */
fn caller() { apply_changeset(); }
";
        assert_eq!(count(body, "apply_changeset", MatchMode::Token), 1);
    }

    #[test]
    fn token_mode_strips_raw_strings() {
        let body = r###"
fn caller() {
    let raw = r#"apply_changeset in a raw string"#;
    let raw2 = r##"apply_changeset again"##;
    apply_changeset();
}
"###;
        assert_eq!(count(body, "apply_changeset", MatchMode::Token), 1);
    }

    #[test]
    fn token_mode_handles_punctuation_patterns() {
        let body = r#"
fn caller() {
    serde_json::json!({});
    let msg = "serde_json::json!"; // string literal — should not count
    json!({});
}
"#;
        // `serde_json::json!` is two punctuation-bounded tokens away
        // from any identifier on each side. The string literal is
        // stripped; the bare `json!({})` is a separate pattern.
        assert_eq!(count(body, "serde_json::json!", MatchMode::Token), 1);
    }

    #[test]
    fn identifier_mode_is_strict_token_equality() {
        let body = "apply_changeset apply_changeset_internal apply_changeset";
        // Two exact tokens; the `_internal` suffix is its own token
        // and never equals `apply_changeset`.
        assert_eq!(count(body, "apply_changeset", MatchMode::Identifier), 2);
    }

    #[test]
    fn identifier_mode_rejects_non_identifier_patterns() {
        // `serde_json::json!` is not a valid Rust identifier.
        assert_eq!(
            count("anything", "serde_json::json!", MatchMode::Identifier),
            0
        );
    }

    #[test]
    fn identifier_mode_strips_strings_and_comments() {
        let body = r###"
// apply_changeset doc
fn caller() {
    let s = "apply_changeset string";
    let r = r#"apply_changeset raw"#;
    apply_changeset();
}
"###;
        assert_eq!(count(body, "apply_changeset", MatchMode::Identifier), 1);
    }

    #[test]
    fn empty_pattern_returns_zero_in_every_mode() {
        for mode in [
            MatchMode::Substring,
            MatchMode::Token,
            MatchMode::Identifier,
        ] {
            assert_eq!(count("anything", "", mode), 0);
        }
    }

    #[test]
    fn strip_preserves_byte_length_and_newlines() {
        let body = "fn a() {\n    // comment line\n    \"string\";\n}\n";
        let stripped = strip_rust_noise(body);
        assert_eq!(stripped.len(), body.len());
        // Newline positions match.
        for (i, b) in body.bytes().enumerate() {
            if b == b'\n' {
                assert_eq!(stripped.as_bytes()[i], b'\n');
            }
        }
    }

    #[test]
    fn lifetime_apostrophe_does_not_consume_text() {
        // `'a` lifetime followed by code containing `apply_changeset`
        // — the strip pass must NOT treat the lifetime as a char
        // literal opener and gobble the rest of the file.
        let body = "fn f<'a>() { apply_changeset(); }";
        assert_eq!(count(body, "apply_changeset", MatchMode::Token), 1);
    }

    #[test]
    fn lifetime_does_not_pair_with_apostrophe_in_later_comment() {
        let body = "fn f<T: 'static>() { /* it's apply_changeset */ apply_changeset(); }";
        assert_eq!(count(body, "apply_changeset", MatchMode::Token), 1);
    }

    #[test]
    fn char_literal_with_escape_is_stripped() {
        let body = r#"fn caller() { let c = '\''; apply_changeset(); }"#;
        assert_eq!(count(body, "apply_changeset", MatchMode::Token), 1);
    }
}
