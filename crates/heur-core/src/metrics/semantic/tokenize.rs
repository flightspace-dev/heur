//! Deterministic, local Rust-aware tokenizer.
//!
//! The semantic layer scores units (functions and files) by lexical
//! similarity over identifier tokens. Tokenisation rules are kept
//! intentionally simple so the output is reproducible and so unit
//! tests can pin expected token streams without the noise of a full
//! Rust parser:
//!
//! 1. Strip line (`//`) and block (`/* … */`) comments.
//! 2. Strip string and char literals (their lexical content rarely
//!    contributes to *concept* similarity and they bloat vocabularies
//!    with formatting strings).
//! 3. Walk identifier-shaped runs (`[A-Za-z_][A-Za-z0-9_]*`) and split
//!    each on `_` and at CamelCase boundaries.
//! 4. Lowercase, drop tokens shorter than [`MIN_TOKEN_LEN`] and tokens
//!    that match the language stopword set.
//!
//! The output is a flat `Vec<String>` per unit. Repeats are kept;
//! frequency is the input to TF-IDF. Whole compound identifiers live in
//! the separate [`tokenize_concept_identifiers`] stream so an n-piece name
//! contributes n vector tokens, not n+1.

use crate::metrics::rust_lex::strip_lex_noise_collapsed as strip_lex_noise;
use std::collections::HashSet;

/// Tokens shorter than this contribute mostly noise (single letters,
/// `i`, `j`, `as`). Three preserves common domain abbreviations like
/// `tcp`, `tui`, `id_`.
pub const MIN_TOKEN_LEN: usize = 3;

/// Default minimum number of *meaningful* tokens for a function unit
/// to be eligible for duplicate-cluster comparison. Below this cutoff,
/// a near-empty function will look spuriously similar to many others.
pub const FUNCTION_MIN_TOKENS_DEFAULT: usize = 40;

/// Tokenise the body of a file. Strips comments and string/char
/// literals, splits identifiers, lowercases, drops short / stopword
/// tokens.
pub fn tokenize_file(source: &str) -> Vec<String> {
    let cleaned = strip_lex_noise(source);
    tokens_from_cleaned(&cleaned)
}

/// Tokenise a file while retaining coarse Rust item/statement
/// boundaries. This is intentionally separate from [`tokenize_file`]:
/// TF-IDF needs one flat bag, while configured compound terms must not
/// join identifiers that occur in unrelated statements or items.
pub(crate) fn tokenize_file_segments(source: &str) -> Vec<Vec<String>> {
    let cleaned = strip_lex_noise(source);
    cleaned
        .split([';', '{', '}'])
        .map(tokens_from_cleaned)
        .filter(|tokens| !tokens.is_empty())
        .collect()
}

/// Tokenise a function body (or any sub-slice of a file). Same rules
/// as [`tokenize_file`].
pub use tokenize_file as tokenize_function;

fn tokens_from_cleaned(cleaned: &str) -> Vec<String> {
    let mut out = Vec::new();
    let stops = stopwords();
    for ident in identifier_runs(cleaned) {
        let pieces = meaningful_identifier_pieces(&ident, &stops);
        out.extend(pieces);
    }
    out
}

/// Full, normalised identifier concepts, preserving compound identity.
/// Split tokens remain the similarity vocabulary; this parallel stream is
/// used where the metric explicitly promises to count concepts.
pub(crate) fn tokenize_concept_identifiers(source: &str) -> Vec<String> {
    let cleaned = strip_lex_noise(source);
    let stops = stopwords();
    identifier_runs(&cleaned)
        .into_iter()
        .filter(|ident| !meaningful_identifier_pieces(ident, &stops).is_empty())
        .map(|ident| normalize_identifier(&ident))
        .collect()
}

fn meaningful_identifier_pieces(ident: &str, stops: &HashSet<&'static str>) -> Vec<String> {
    split_identifier(ident)
        .into_iter()
        .map(|piece| piece.to_ascii_lowercase())
        .filter(|piece| piece.len() >= MIN_TOKEN_LEN && !stops.contains(piece.as_str()))
        .collect()
}

fn normalize_identifier(ident: &str) -> String {
    ident.to_ascii_lowercase()
}

/// Walk `s` and emit identifier-shaped runs. Numeric literals leak
/// through as identifier-shaped runs only when they start with a
/// letter or underscore — bare numbers are dropped.
fn identifier_runs(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() {
                let c = bytes[i];
                if c.is_ascii_alphanumeric() || c == b'_' {
                    i += 1;
                } else {
                    break;
                }
            }
            // SAFETY: we only matched ASCII bytes, so the slice is
            // valid UTF-8.
            let run = std::str::from_utf8(&bytes[start..i]).unwrap_or("");
            if !run.is_empty() {
                out.push(run.to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Split an identifier on `_` and at CamelCase boundaries.
/// `apply_changeset` -> ["apply", "changeset"].
/// `ApplyChangeset`  -> ["Apply", "Changeset"].
/// `XMLParser`       -> ["XML", "Parser"].
/// `id1`             -> ["id", "1"] (digit run treated as boundary).
pub(crate) fn identifier_tokens(ident: &str) -> Vec<String> {
    split_identifier(ident)
        .into_iter()
        .map(|part| part.to_lowercase())
        .collect()
}

pub(crate) fn split_identifier(ident: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = ident.chars().collect();
    if chars.is_empty() {
        return out;
    }
    let mut buf = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' {
            if !buf.is_empty() {
                out.push(std::mem::take(&mut buf));
            }
            continue;
        }
        if c.is_ascii_digit() {
            // Digit run starts a fresh token unless we're already
            // accumulating digits.
            if buf.chars().last().is_some_and(|ch| !ch.is_ascii_digit()) {
                out.push(std::mem::take(&mut buf));
            }
            buf.push(c);
            continue;
        }
        // Coming out of a digit run, start a new token.
        if buf.chars().last().is_some_and(|ch| ch.is_ascii_digit()) {
            out.push(std::mem::take(&mut buf));
        }
        if c.is_ascii_uppercase() {
            // Camel boundary: lowercase-then-uppercase.
            if let Some(last) = buf.chars().last() {
                if last.is_ascii_lowercase() {
                    out.push(std::mem::take(&mut buf));
                } else if last.is_ascii_uppercase()
                    && i + 1 < chars.len()
                    && chars[i + 1].is_ascii_lowercase()
                {
                    // Acronym → CamelHead boundary: `XMLParser` →
                    // emit `XML` before starting `Parser`.
                    out.push(std::mem::take(&mut buf));
                }
            }
        }
        buf.push(c);
    }
    if !buf.is_empty() {
        out.push(buf);
    }
    out
}

/// Split configured vocabulary with the same rules used for source
/// identifiers. Whitespace also separates words, so snake_case and
/// space-separated doctrine terms have the same token shape.
pub(crate) use tokenize_file as configured_term_tokens;

/// Count consecutive occurrences of a configured term in a source token
/// stream. A one-token term retains the former exact-token behaviour.
pub(crate) fn count_configured_term(tokens: &[String], term: &str) -> u32 {
    let needle = configured_term_tokens(term);
    if needle.is_empty() || needle.len() > tokens.len() {
        return 0;
    }
    tokens
        .windows(needle.len())
        .filter(|window| *window == needle.as_slice())
        .count() as u32
}

/// Stopword set: Rust syntax noise plus a tiny English list. Kept
/// small on purpose — TF-IDF will down-weight very common terms
/// across the corpus on its own; the stopword set only removes
/// vocabulary that distorts cosine similarity (keywords, generic
/// helper names).
fn stopwords() -> &'static HashSet<&'static str> {
    use std::sync::OnceLock;
    static STOPS: OnceLock<HashSet<&'static str>> = OnceLock::new();
    STOPS.get_or_init(|| {
        const RUST_KEYWORDS: &[&str] = &[
            "fn", "let", "mut", "ref", "pub", "use", "mod", "crate", "self", "super", "where",
            "for", "while", "loop", "match", "if", "else", "return", "break", "continue", "in",
            "as", "impl", "trait", "struct", "enum", "union", "type", "const", "static", "move",
            "async", "await", "dyn", "box", "true", "false", "extern", "macro", "unsafe",
        ];
        const COMMON_HELPERS: &[&str] = &[
            "new", "into", "from", "with", "and", "the", "for", "any", "all", "get", "set", "this",
            "that", "such", "than", "then", "out", "via", "vec", "str", "ref", "ok", "err",
        ];
        let mut s = HashSet::new();
        for w in RUST_KEYWORDS.iter().chain(COMMON_HELPERS.iter()) {
            s.insert(*w);
        }
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snake_case_splits() {
        assert_eq!(
            split_identifier("apply_changeset"),
            vec!["apply".to_string(), "changeset".to_string()]
        );
    }

    #[test]
    fn camel_case_splits() {
        assert_eq!(
            split_identifier("ApplyChangeset"),
            vec!["Apply".to_string(), "Changeset".to_string()]
        );
    }

    #[test]
    fn acronym_then_camel_splits() {
        assert_eq!(
            split_identifier("XMLParser"),
            vec!["XML".to_string(), "Parser".to_string()]
        );
    }

    #[test]
    fn digits_split_off() {
        assert_eq!(
            split_identifier("schema_v1"),
            vec!["schema".to_string(), "v".to_string(), "1".to_string()]
        );
    }

    #[test]
    fn comments_are_stripped() {
        let src = "fn foo() { /* block comment with hidden_token */ apply_changeset(); }\n// line comment with skipped_token\n";
        let toks = tokenize_file(src);
        // Token from inside comment must NOT appear.
        assert!(!toks.iter().any(|t| t == "hidden"));
        assert!(!toks.iter().any(|t| t == "skipped"));
        // But the real call survives.
        assert!(toks.iter().any(|t| t == "apply"));
        assert!(toks.iter().any(|t| t == "changeset"));
    }

    #[test]
    fn string_literals_are_stripped() {
        let src = r#"fn f() { let s = "hidden_word_in_string"; let t = "another_token"; apply_changeset(); }"#;
        let toks = tokenize_file(src);
        assert!(!toks.iter().any(|t| t == "hidden"));
        assert!(!toks.iter().any(|t| t == "another"));
        assert!(toks.iter().any(|t| t == "apply"));
    }

    #[test]
    fn raw_strings_are_stripped() {
        let src = r####"fn f() { let s = r#"raw_hidden"#; let t = r##"raw2_hidden"##; apply_changeset(); }"####;
        let toks = tokenize_file(src);
        assert!(!toks.iter().any(|t| t == "raw"));
        assert!(!toks.iter().any(|t| t == "hidden"));
        assert!(toks.iter().any(|t| t == "apply"));
    }

    #[test]
    fn keywords_dropped() {
        let toks = tokenize_file("pub fn apply() { let mut x = self.changeset; }");
        // Keywords gone, content kept.
        assert!(!toks.iter().any(|t| t == "fn"));
        assert!(!toks.iter().any(|t| t == "let"));
        assert!(!toks.iter().any(|t| t == "mut"));
        assert!(!toks.iter().any(|t| t == "self"));
        assert!(toks.iter().any(|t| t == "apply"));
        assert!(toks.iter().any(|t| t == "changeset"));
    }

    #[test]
    fn short_tokens_dropped() {
        let toks = tokenize_file("let a = b + c;");
        for t in toks {
            assert!(t.len() >= MIN_TOKEN_LEN, "kept short token {t}");
        }
    }

    #[test]
    fn multibyte_passes_through() {
        // Identifier characters are ASCII-only in valid Rust; the
        // tokenizer just needs to not crash on multi-byte chars in
        // string/comment positions.
        let src = "// comment with €Σ ✓\nfn handle_payment_流程() {}";
        let toks = tokenize_file(src);
        // Doesn't panic; ASCII identifiers split fine.
        assert!(toks.iter().any(|t| t == "handle"));
        assert!(toks.iter().any(|t| t == "payment"));
    }

    #[test]
    fn determinism_on_repeat_tokens() {
        let src = "apply_changeset(); apply_changeset(); apply_changeset();";
        let toks = tokenize_file(src);
        // Repeats are preserved (TF needs them).
        let apply_count = toks.iter().filter(|t| *t == "apply").count();
        let cs_count = toks.iter().filter(|t| *t == "changeset").count();
        assert_eq!(apply_count, 3);
        assert_eq!(cs_count, 3);
    }

    #[test]
    fn compound_identifiers_do_not_receive_an_extra_vector_token() {
        let tokens = tokenize_function("handle_user_login");
        assert_eq!(tokens, vec!["handle", "user", "login"]);
        assert_eq!(
            tokenize_concept_identifiers("handle_user_login"),
            vec!["handle_user_login"]
        );
    }

    #[test]
    fn lifetime_does_not_break_tokenizer() {
        let src = "fn f<'a>(x: &'a str) -> &'a Counter { unsafe_apply(x) }";
        let toks = tokenize_file(src);
        // No panic; we get the meaningful identifiers.
        assert!(toks.iter().any(|t| t == "counter"));
        assert!(toks.iter().any(|t| t == "apply"));
    }

    #[test]
    fn outer_attributes_derive_and_serde_are_stripped() {
        let src = r#"
        #[derive(Debug, Clone, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case", tag = "kind")]
        pub struct DomainEntity {
            pub entity_id: String,
        }
        "#;
        let toks = tokenize_file(src);
        // Attribute names and trait derives must NOT be tokenized
        assert!(!toks.iter().any(|t| t == "derive"));
        assert!(!toks.iter().any(|t| t == "debug"));
        assert!(!toks.iter().any(|t| t == "clone"));
        assert!(!toks.iter().any(|t| t == "serialize"));
        assert!(!toks.iter().any(|t| t == "deserialize"));
        assert!(!toks.iter().any(|t| t == "serde"));
        assert!(!toks.iter().any(|t| t == "rename"));
        assert!(!toks.iter().any(|t| t == "snake"));
        // Domain identifiers must survive
        assert!(toks.iter().any(|t| t == "domain"));
        assert!(toks.iter().any(|t| t == "entity"));
    }

    #[test]
    fn inner_attributes_and_bracket_nesting_are_stripped() {
        let src = r#"
        #![allow(clippy::all, clippy::pedantic)]
        #[custom_attr[nested_val]]
        pub fn process_order() {}
        "#;
        let toks = tokenize_file(src);
        assert!(!toks.iter().any(|t| t == "allow"));
        assert!(!toks.iter().any(|t| t == "clippy"));
        assert!(!toks.iter().any(|t| t == "pedantic"));
        assert!(!toks.iter().any(|t| t == "custom"));
        assert!(!toks.iter().any(|t| t == "nested"));
        assert!(toks.iter().any(|t| t == "process"));
        assert!(toks.iter().any(|t| t == "order"));
    }
}
