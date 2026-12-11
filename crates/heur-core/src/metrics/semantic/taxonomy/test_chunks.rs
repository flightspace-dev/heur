//! Inline `#[cfg(test)]` test-chunk range detection for taxonomy scoring and HIR context.

use crate::metrics::rust_lex::skip_lex_noise;

/// Test-chunk byte ranges for one file. Built once per source via
/// [`extract_test_chunk_ranges`].
#[derive(Debug, Clone, Default)]
pub struct TestChunkMap {
    /// Half-open byte ranges `[start, end)` covering test-only syntax nodes.
    pub byte_ranges: Vec<(usize, usize)>,
    /// Inclusive line ranges, populated alongside the byte ranges
    /// for line-anchored membership queries.
    pub line_ranges: Vec<(u32, u32)>,
}

impl TestChunkMap {
    pub fn covers_bytes(&self, start: usize, end: usize) -> bool {
        self.byte_ranges
            .iter()
            .any(|&(s, e)| start >= s && end <= e)
    }

    pub fn is_empty(&self) -> bool {
        self.byte_ranges.is_empty()
    }

    /// Whether the supplied (start_line, end_line) range falls
    /// entirely inside a test chunk. Used to classify
    /// [`crate::metrics::semantic::units::FunctionUnit`]s before they contribute to taxonomy
    /// scoring.
    pub fn covers_function(&self, start_line: u32, end_line: u32) -> bool {
        self.line_ranges
            .iter()
            .any(|&(s, e)| start_line >= s && end_line <= e)
    }
}

/// Detect syntax nodes in test context, including items, expressions, lets,
/// closures and match arms. Descendants inherit their ancestors' test context.
pub fn extract_test_chunk_ranges(src: &str) -> TestChunkMap {
    extract_test_chunk_ranges_with_filter(src, &crate::cfg::ProductionFilter::default())
}

pub fn extract_test_chunk_ranges_with_filter(
    src: &str,
    filter: &crate::cfg::ProductionFilter,
) -> TestChunkMap {
    if let Some(byte_ranges) = filter.try_masked_ranges(src) {
        let line_ranges = byte_ranges_to_line_ranges(src, &byte_ranges);
        return TestChunkMap {
            byte_ranges,
            line_ranges,
        };
    }
    extract_test_chunk_ranges_lexical(src)
}

/// Extract test-chunk byte and line ranges using an already-parsed
/// [`syn::File`] AST (zero re-parsing).
pub fn extract_test_chunk_ranges_with_ast(
    src: &str,
    ast: &syn::File,
    filter: &crate::cfg::ProductionFilter,
) -> TestChunkMap {
    let byte_ranges = filter.masked_ranges_with_ast(src, ast);
    let line_ranges = byte_ranges_to_line_ranges(src, &byte_ranges);
    TestChunkMap {
        byte_ranges,
        line_ranges,
    }
}

fn byte_ranges_to_line_ranges(src: &str, byte_ranges: &[(usize, usize)]) -> Vec<(u32, u32)> {
    byte_ranges
        .iter()
        .filter_map(|&(start, end)| {
            let mut first = byte_line(src.as_bytes(), start);
            let mut last = byte_line(src.as_bytes(), end.saturating_sub(1));
            let line_start = src[..start].rfind('\n').map_or(0, |i| i + 1);
            if !src[line_start..start].trim().is_empty() {
                first += 1;
            }
            let line_end = src[end..].find('\n').map_or(src.len(), |i| end + i);
            let suffix = src[end..line_end].trim();
            if !suffix.is_empty() && !suffix.starts_with("//") {
                last = last.saturating_sub(1);
            }
            (first <= last).then_some((first, last))
        })
        .collect()
}

fn extract_test_chunk_ranges_lexical(src: &str) -> TestChunkMap {
    let bytes = src.as_bytes();
    let mut out = TestChunkMap::default();
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(skip_to) = skip_lex_noise(bytes, i) {
            i = skip_to;
            continue;
        }
        if bytes[i] == b'#' && bytes.get(i + 1) == Some(&b'[') {
            let Some(attr_end) = find_attribute_close(bytes, i) else {
                break;
            };
            if attribute_is_cfg_test(&bytes[i..=attr_end]) {
                if let Some(item_end) = find_test_item_end(bytes, attr_end + 1) {
                    out.byte_ranges.push((i, item_end + 1));
                    out.line_ranges
                        .push((byte_line(bytes, i), byte_line(bytes, item_end)));
                    i = item_end + 1;
                    continue;
                }
            }
            i = attr_end + 1;
            continue;
        }
        i += 1;
    }
    out
}

fn attribute_is_cfg_test(attr: &[u8]) -> bool {
    let mut i = 0usize;
    skip_cfg_noise(attr, &mut i);
    if !bytes_match(attr, i, b"#[") {
        return false;
    }
    i += 2;
    skip_cfg_noise(attr, &mut i);
    if !at_word(attr, i, b"cfg") {
        return false;
    }
    i += 3;
    skip_cfg_noise(attr, &mut i);
    if attr.get(i) != Some(&b'(') {
        return false;
    }
    i += 1;
    let Some(requires_test) = parse_cfg_predicate(attr, &mut i) else {
        return false;
    };
    skip_cfg_noise(attr, &mut i);
    if attr.get(i) != Some(&b')') {
        return false;
    }
    i += 1;
    skip_cfg_noise(attr, &mut i);
    requires_test && attr.get(i) == Some(&b']')
}

fn parse_cfg_predicate(bytes: &[u8], i: &mut usize) -> Option<bool> {
    use crate::cfg::{predicate_requires_test, PredicateForm};

    skip_cfg_noise(bytes, i);
    let start = *i;
    while *i < bytes.len() && (bytes[*i].is_ascii_alphanumeric() || bytes[*i] == b'_') {
        *i += 1;
    }
    if *i == start {
        return None;
    }
    let name = &bytes[start..*i];
    skip_cfg_noise(bytes, i);

    if bytes.get(*i) == Some(&b'=') {
        *i += 1;
        skip_cfg_noise(bytes, i);
        while *i < bytes.len() && !matches!(bytes[*i], b',' | b')') {
            if let Some(skip_to) = skip_lex_noise(bytes, *i) {
                *i = skip_to;
            } else {
                *i += 1;
            }
        }
        return Some(predicate_requires_test(
            std::str::from_utf8(name).ok()?,
            PredicateForm::NameValue,
            false,
        ));
    }

    if bytes.get(*i) != Some(&b'(') {
        return Some(predicate_requires_test(
            std::str::from_utf8(name).ok()?,
            PredicateForm::Word,
            false,
        ));
    }

    *i += 1;
    let mut child_requires_test = false;
    loop {
        skip_cfg_noise(bytes, i);
        if bytes.get(*i) == Some(&b')') {
            *i += 1;
            break;
        }
        child_requires_test |= parse_cfg_predicate(bytes, i)?;
        skip_cfg_noise(bytes, i);
        match bytes.get(*i) {
            Some(b',') => *i += 1,
            Some(b')') => {
                *i += 1;
                break;
            }
            _ => return None,
        }
    }
    Some(predicate_requires_test(
        std::str::from_utf8(name).ok()?,
        PredicateForm::List,
        child_requires_test,
    ))
}

fn skip_cfg_noise(bytes: &[u8], i: &mut usize) {
    loop {
        while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
            *i += 1;
        }
        let Some(skip_to) = skip_lex_noise(bytes, *i) else {
            break;
        };
        *i = skip_to;
    }
}

/// Walk past whitespace, doc comments, and additional `#[...]`
/// attributes and locate the end of the item governed by a `#[cfg(test)]`.
fn find_test_item_end(bytes: &[u8], mut from: usize) -> Option<usize> {
    'scan: while from < bytes.len() {
        if let Some(skip_to) = skip_lex_noise(bytes, from) {
            from = skip_to;
            continue;
        }
        let b = bytes[from];
        if b.is_ascii_whitespace() {
            from += 1;
            continue;
        }
        if b == b'#' && bytes.get(from + 1) == Some(&b'[') {
            from = find_attribute_close(bytes, from)? + 1;
            continue;
        }
        if at_word(bytes, from, b"pub") {
            from = skip_visibility_prefix(bytes, from)?;
            continue;
        }
        for qualifier in [b"async".as_slice(), b"unsafe", b"const", b"default"] {
            if at_word(bytes, from, qualifier) {
                from += qualifier.len();
                continue 'scan;
            }
        }
        if at_word(bytes, from, b"extern") {
            from = skip_extern_prefix(bytes, from)?;
            if bytes.get(from) == Some(&b'{') {
                return find_brace_close(bytes, from);
            }
            continue;
        }
        for item_keyword in [
            b"fn".as_slice(),
            b"impl",
            b"mod",
            b"trait",
            b"enum",
            b"struct",
            b"union",
        ] {
            if at_word(bytes, from, item_keyword) {
                let item_open = scan_top_level_item_delimiter(
                    bytes,
                    from + item_keyword.len(),
                    ItemScanTarget::BodyOpen,
                )?;
                return find_brace_close(bytes, item_open);
            }
        }
        if at_word(bytes, from, b"static") {
            return scan_top_level_item_delimiter(
                bytes,
                from + b"static".len(),
                ItemScanTarget::Semicolon,
            );
        }
        return None;
    }
    None
}

fn skip_visibility_prefix(bytes: &[u8], mut from: usize) -> Option<usize> {
    from += 3;
    while from < bytes.len() && bytes[from].is_ascii_whitespace() {
        from += 1;
    }
    if bytes.get(from) == Some(&b'(') {
        from = find_delimiter_close(bytes, from, b'(', b')')? + 1;
    }
    Some(from)
}

fn skip_extern_prefix(bytes: &[u8], mut from: usize) -> Option<usize> {
    from += b"extern".len();
    while from < bytes.len() && bytes[from].is_ascii_whitespace() {
        from += 1;
    }
    if bytes.get(from) == Some(&b'"') {
        from = skip_lex_noise(bytes, from)?;
    }
    while from < bytes.len() && bytes[from].is_ascii_whitespace() {
        from += 1;
    }
    Some(from)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ItemScanTarget {
    Semicolon,
    BodyOpen,
}

/// Shared balanced-delimiter scan for locating either the terminating `;` of a
/// static item or the top-level opening `{` of a braced item header.
fn scan_top_level_item_delimiter(
    bytes: &[u8],
    mut i: usize,
    target: ItemScanTarget,
) -> Option<usize> {
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut angle_depth = 0usize;
    let mut brace_depth = 0usize;
    while i < bytes.len() {
        if let Some(skip_to) = skip_lex_noise(bytes, i) {
            i = skip_to;
            continue;
        }
        let at_top = paren_depth == 0 && bracket_depth == 0 && brace_depth == 0;
        match bytes[i] {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'<' if target == ItemScanTarget::BodyOpen && at_top => angle_depth += 1,
            b'>' if target == ItemScanTarget::BodyOpen && at_top => {
                angle_depth = angle_depth.saturating_sub(1);
            }
            b'{' if target == ItemScanTarget::BodyOpen && at_top => {
                if angle_depth == 0 || !is_braced_const_generic(bytes, i)? {
                    return Some(i);
                }
                brace_depth += 1;
            }
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b';' if at_top => {
                return (target == ItemScanTarget::Semicolon).then_some(i);
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_braced_const_generic(bytes: &[u8], brace_open: usize) -> Option<bool> {
    let close = find_brace_close(bytes, brace_open)?;
    let mut after = close + 1;
    skip_cfg_noise(bytes, &mut after);
    Some(matches!(bytes.get(after), Some(b',') | Some(b'>')))
}

fn find_attribute_close(bytes: &[u8], attr_start: usize) -> Option<usize> {
    find_delimiter_close(bytes, attr_start + 1, b'[', b']')
}

fn find_delimiter_close(bytes: &[u8], open_at: usize, open: u8, close: u8) -> Option<usize> {
    let mut depth = 1usize;
    let mut i = open_at + 1;
    while i < bytes.len() {
        if let Some(skip_to) = skip_lex_noise(bytes, i) {
            i = skip_to;
            continue;
        }
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn find_brace_close(bytes: &[u8], brace_open: usize) -> Option<usize> {
    find_delimiter_close(bytes, brace_open, b'{', b'}')
}

fn at_word(bytes: &[u8], at: usize, kw: &[u8]) -> bool {
    if !bytes_match(bytes, at, kw) {
        return false;
    }
    if at > 0 && (bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_') {
        return false;
    }
    let after = at + kw.len();
    after == bytes.len() || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_')
}

fn bytes_match(bytes: &[u8], at: usize, kw: &[u8]) -> bool {
    at + kw.len() <= bytes.len() && &bytes[at..at + kw.len()] == kw
}

fn byte_line(bytes: &[u8], offset: usize) -> u32 {
    let upto = offset.min(bytes.len());
    let mut line: u32 = 1;
    for &b in &bytes[..upto] {
        if b == b'\n' {
            line += 1;
        }
    }
    line
}
