//! Shared byte-level Rust lexical noise skipping and stripping.
//!
//! Used by semantic tokenization, function-unit extraction, taxonomy chunking,
//! comment scanning, and triage token matching so all callers agree on comments,
//! cooked strings, raw strings, char literals, and attributes without duplicating
//! lexer state machines.

fn is_ident_byte(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphanumeric()
}

/// Skip a `// ...` line comment, returning the index of the terminating `\n`
/// (or `bytes.len()` at EOF).
pub(crate) fn skip_line_comment(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'/') || bytes.get(i + 1) != Some(&b'/') {
        return None;
    }
    let mut j = i + 2;
    while j < bytes.len() && bytes[j] != b'\n' {
        j += 1;
    }
    Some(j)
}

/// Skip a nested `/* ... */` block comment, returning the index just past the
/// matching `*/` (or `bytes.len()` if unclosed).
pub(crate) fn skip_block_comment(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'/') || bytes.get(i + 1) != Some(&b'*') {
        return None;
    }
    let mut depth = 1usize;
    let mut j = i + 2;
    while j < bytes.len() && depth > 0 {
        let next = bytes.get(j + 1).copied();
        if bytes[j] == b'/' && next == Some(b'*') {
            depth += 1;
            j += 2;
        } else if bytes[j] == b'*' && next == Some(b'/') {
            depth -= 1;
            j += 2;
        } else {
            j += 1;
        }
    }
    Some(j)
}

/// Skip a cooked string literal `"..."` honoring `\` escapes.
pub(crate) fn skip_cooked_string(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    let mut j = i + 1;
    while j < bytes.len() {
        if bytes[j] == b'\\' && j + 1 < bytes.len() {
            j += 2;
            continue;
        }
        if bytes[j] == b'"' {
            return Some(j + 1);
        }
        j += 1;
    }
    Some(j)
}

/// If `bytes[i..]` opens a raw string (`r"..."`, `r#"..."#`, `br"..."`, `cr"..."`)
/// at an identifier boundary, return `(content_start, hash_count)`.
pub(crate) fn raw_string_open(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let on_ident_boundary = i == 0 || !is_ident_byte(bytes[i - 1]);
    if !on_ident_boundary {
        return None;
    }
    let r = if bytes.get(i) == Some(&b'r') {
        i
    } else if matches!(bytes.get(i), Some(b'b' | b'c')) && bytes.get(i + 1) == Some(&b'r') {
        i + 1
    } else {
        return None;
    };
    let mut j = r + 1;
    let mut hashes = 0usize;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    (bytes.get(j) == Some(&b'"')).then_some((j + 1, hashes))
}

/// Check whether `bytes[quote..]` is followed by `hashes` consecutive `#` bytes.
pub(crate) fn raw_string_closes(bytes: &[u8], quote: usize, hashes: usize) -> bool {
    (0..hashes).all(|offset| bytes.get(quote + 1 + offset) == Some(&b'#'))
}

/// Skip a raw string literal (`r"..."`, `r#"..."#`, `br"..."`, `cr"..."`).
pub(crate) fn skip_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
    let (mut j, hashes) = raw_string_open(bytes, i)?;
    while j < bytes.len() {
        if bytes[j] == b'"' && raw_string_closes(bytes, j, hashes) {
            return Some(j + 1 + hashes);
        }
        j += 1;
    }
    Some(j)
}

/// Return the index of the closing `'` of a syntactically shaped Rust char
/// literal starting at `bytes[start] == b'\''`.
///
/// Parses one character or one escape rather than searching ahead for any
/// apostrophe so lifetimes like `'static` cannot pair with an apostrophe in a
/// later comment (`it's`).
pub(crate) fn char_literal_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    let next = start.checked_add(1)?;
    let first = *bytes.get(next)?;
    if matches!(first, b'\n' | b'\r' | b'\'') {
        return None;
    }
    let end = if first == b'\\' {
        char_escape_end(bytes, next + 1)?
    } else {
        let width = std::str::from_utf8(&bytes[next..])
            .ok()?
            .chars()
            .next()?
            .len_utf8();
        next + width
    };
    (bytes.get(end) == Some(&b'\'')).then_some(end)
}

fn char_escape_end(bytes: &[u8], pos: usize) -> Option<usize> {
    match *bytes.get(pos)? {
        b'x' => {
            let h1 = bytes.get(pos + 1)?;
            let h2 = bytes.get(pos + 2)?;
            (h1.is_ascii_hexdigit() && h2.is_ascii_hexdigit()).then_some(pos + 3)
        }
        b'u' => unicode_escape_end(bytes, pos + 1),
        b'\n' | b'\r' => None,
        _ => Some(pos + 1),
    }
}

fn unicode_escape_end(bytes: &[u8], pos: usize) -> Option<usize> {
    if bytes.get(pos) != Some(&b'{') {
        return None;
    }
    let mut cur = pos + 1;
    let digits_start = cur;
    while bytes
        .get(cur)
        .is_some_and(|b| b.is_ascii_hexdigit() || *b == b'_')
    {
        cur += 1;
    }
    if cur == digits_start || bytes.get(cur) != Some(&b'}') {
        return None;
    }
    Some(cur + 1)
}

/// If `bytes[i..]` opens a comment, string literal, raw string, or char
/// literal, return the index just past it. Otherwise `None`.
pub(crate) fn skip_lex_noise(bytes: &[u8], i: usize) -> Option<usize> {
    let b = *bytes.get(i)?;
    match b {
        b'/' => skip_line_comment(bytes, i).or_else(|| skip_block_comment(bytes, i)),
        b'"' => skip_cooked_string(bytes, i),
        b'r' | b'b' | b'c' => skip_raw_string(bytes, i),
        b'\'' => char_literal_end(bytes, i).map(|close| close + 1),
        _ => None,
    }
}

/// If `bytes[i..]` opens an outer or inner attribute (`#[...]` or `#![...]`),
/// return the index just past the matching `]`.
pub(crate) fn skip_attribute(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'#') {
        return None;
    }
    let mut j = i + 1;
    if bytes.get(j) == Some(&b'!') {
        j += 1;
    }
    while bytes.get(j).is_some_and(u8::is_ascii_whitespace) {
        j += 1;
    }
    if bytes.get(j) != Some(&b'[') {
        return None;
    }
    let mut depth = 1usize;
    let mut k = j + 1;
    while k < bytes.len() && depth > 0 {
        if let Some(next) = skip_lex_noise(bytes, k) {
            k = next;
            continue;
        }
        match bytes[k] {
            b'[' => depth += 1,
            b']' => depth -= 1,
            _ => {}
        }
        k += 1;
    }
    Some(k)
}

/// Strip attributes, comments, and string/char literals, replacing each elided
/// span with a single space so adjacent identifiers stay separated.
pub(crate) fn strip_lex_noise_collapsed(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut chunk_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let skipped = skip_attribute(bytes, i).or_else(|| skip_lex_noise(bytes, i));
        if let Some(next) = skipped {
            out.push_str(&src[chunk_start..i]);
            out.push(' ');
            i = next;
            chunk_start = next;
        } else {
            i += 1;
        }
    }
    out.push_str(&src[chunk_start..]);
    out
}

/// Strip Rust comments, string literals, and char literals from `body`,
/// replacing every elided non-newline byte with a space so absolute byte
/// offsets and line numbers stay stable.
pub fn strip_rust_noise(body: &str) -> String {
    let bytes = body.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(next) = skip_lex_noise(bytes, i) {
            for slot in &mut out[i..next] {
                if *slot != b'\n' {
                    *slot = b' ';
                }
            }
            i = next;
            continue;
        }
        i += 1;
    }
    // Safety: only ASCII bytes (`b' '`) overwrote complete tokens bounded by
    // ASCII delimiters; multi-byte UTF-8 sequences inside skipped tokens are
    // replaced wholesale by spaces.
    String::from_utf8(out).expect("strip preserves UTF-8 (only ASCII overwrites)")
}
