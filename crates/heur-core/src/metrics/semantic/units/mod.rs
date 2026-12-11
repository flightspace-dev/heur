//! Function and file unit extraction from raw `.rs` source.
//!
//! The semantic layer needs both granularities — file-level tokens
//! drive concept-sprawl and boundary-leakage scoring, function-level
//! tokens drive duplicate-cluster detection. We extract both from
//! disk in the orchestration layer rather than introducing a new
//! rustc pass: TF-IDF over identifier streams is robust to the
//! approximations a regex-free state machine introduces, and
//! avoiding rustc keeps the pure-logic test surface in line with the
//! rest of `metrics/`.
//!
//! Function detection is intentionally lightweight: we walk
//! comment-stripped, literal-stripped source to find `fn <ident>`
//! tokens, then track `{` / `}` brace depth to find the matching
//! body. This handles free fns, methods inside `impl` blocks, and
//! trait methods with default bodies.

mod ast_features;

use super::tokenize::{
    tokenize_concept_identifiers, tokenize_file, tokenize_file_segments, tokenize_function,
};
use crate::metrics::rust_lex::skip_lex_noise;
use ast_features::extract_body_ast_features;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::visit::Visit;

/// File-level unit: every meaningful identifier token on the file
/// (including from function bodies). Contributes to concept-sprawl
/// and boundary-leakage scoring.
#[derive(Debug, Clone)]
pub struct FileUnit {
    pub path: String,
    pub tokens: Vec<String>,
    /// Whole normalised identifiers used by concept-count metrics. Unlike
    /// `tokens`, this preserves compound identity and numeric suffixes.
    pub concept_identifiers: Vec<String>,
    /// Boundary-preserving view used only by configured compound-term
    /// matching. TF-IDF continues to consume `tokens`.
    pub term_segments: Vec<Vec<String>>,
    /// Total raw line count of the source file. Used for
    /// concept-density normalisation.
    pub line_count: u32,
    /// Number of detected function units inside the file. Used as a
    /// quality signal: files where detection failed entirely score
    /// only at the file level.
    pub function_count: u32,
}

/// Qualification/scope of a direct call site inside a function body.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum CallKind {
    /// Unqualified function call: `helper(...)`.
    Unqualified,
    /// Qualified path call with prefix segments before the final callee name:
    /// e.g. `self::helper()` -> `["self"]`, `crate::adapter::helper()` -> `["crate", "adapter"]`,
    /// `external::helper()` -> `["external"]`, `Self::helper()` -> `["Self"]`.
    QualifiedPath(Vec<String>),
    /// Method call directly on `self`: `self.helper(...)`.
    SelfMethod,
    /// Method call on another receiver (e.g. `svc.helper(...)`, `self.inner.helper(...)`),
    /// with an optional hint from the receiver's trailing identifier.
    ReceiverMethod(Option<String>),
}

/// Structured direct call target extracted from a function body.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CallTarget {
    pub name: String,
    pub kind: CallKind,
}

/// Function-level unit: identifier tokens from the function name and body.
/// Contributes to duplicate-cluster detection.
#[derive(Debug, Clone, Default)]
pub struct FunctionUnit {
    pub path: String,
    pub name: String,
    pub start_line: u32,
    pub end_line: u32,
    pub tokens: Vec<String>,
    /// Qualified match-arm paths, grouped by their enum-path prefix. Only
    /// syntactic path patterns are recorded; bindings and name guesses are not.
    /// Repeated tokens retain occurrence counts so duplication can subtract just
    /// the pattern vocabulary, preserving identifiers used by executable logic.
    pub match_arm_tokens: BTreeMap<String, Vec<String>>,
    /// Preorder AST node-kind sequence extracted from the function body.
    /// Used by duplication gating to reject coincidental vocabulary matches
    /// with unrelated control-flow / expression structure.
    pub ast_nodes: Vec<String>,
    /// Identifier token pieces arising from `self.<field>` receiver/field
    /// accesses, preserving occurrence counts so duplication can down-weight
    /// shared struct-field receiver prefixes without mutating `tokens`.
    pub self_field_tokens: Vec<String>,
    /// Bare names of functions/methods directly called from this body.
    pub direct_callees: BTreeSet<String>,
    /// Qualified function/method names directly called from this body
    /// (e.g. `other::helper()` or `svc.helper()`).
    pub qualified_callees: BTreeSet<String>,
    /// Qualification-preserving direct call sites extracted from this body.
    pub call_targets: BTreeSet<CallTarget>,
    /// Inline `mod` nesting enclosing this function inside its source file.
    pub enclosing_mods: Vec<String>,
    /// Enclosing `impl <Type>` name when this function is an associated fn/method.
    pub enclosing_type: Option<String>,
}

impl FunctionUnit {
    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }
}

/// Collect production units across a list of source paths using the default
/// [`crate::cfg::ProductionFilter`] (excluding `tests/**`, `benches/**`,
/// `examples/**`, and inline `#[cfg(test)]` / `#[test]` items).
pub fn collect_units<I, P>(paths: I) -> (Vec<FileUnit>, Vec<FunctionUnit>)
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    collect_units_with_filter(paths, &crate::cfg::ProductionFilter::default())
}

/// Collect production units across a list of source paths honoring `filter`
/// (including configured `dev_only_features`).
pub fn collect_units_with_filter<I, P>(
    paths: I,
    filter: &crate::cfg::ProductionFilter,
) -> (Vec<FileUnit>, Vec<FunctionUnit>)
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    collect_units_in_root_with_filter(paths, Path::new("."), filter)
}

/// Root-aware variant of [`collect_units_with_filter`].
pub fn collect_units_in_root_with_filter<I, P>(
    paths: I,
    source_root: &Path,
    filter: &crate::cfg::ProductionFilter,
) -> (Vec<FileUnit>, Vec<FunctionUnit>)
where
    I: IntoIterator<Item = P>,
    P: AsRef<str>,
{
    let collected: Vec<String> = paths.into_iter().map(|p| p.as_ref().to_string()).collect();
    let test_context =
        crate::cfg::TestContextIndex::for_paths_with_filter(&collected, source_root, filter);
    let mut files = Vec::new();
    let mut funcs = Vec::new();
    for path in collected {
        if !filter.is_production_path_in_root(source_root, &path) || test_context.is_test(&path) {
            continue;
        }
        let full_path = if Path::new(&path).is_absolute() {
            std::path::PathBuf::from(&path)
        } else {
            source_root.join(&path)
        };
        let src = match std::fs::read_to_string(&full_path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let (file_unit, fn_units) = collect_units_from_source_with_filter(&path, &src, filter);
        files.push(file_unit);
        funcs.extend(fn_units);
    }
    (files, funcs)
}

/// Pure-logic variant for tests: extract production units from in-memory source
/// at a given path label, excluding inline `#[cfg(test)]` / `#[test]` units.
pub fn collect_units_from_source(path: &str, src: &str) -> (FileUnit, Vec<FunctionUnit>) {
    collect_units_from_source_with_filter(path, src, &crate::cfg::ProductionFilter::default())
}

/// Extract production units from in-memory source, excluding inline
/// `#[cfg(test)]`, `#[test]`, and `dev_only_features` units masked by `filter`.
pub fn collect_units_from_source_with_filter(
    path: &str,
    src: &str,
    filter: &crate::cfg::ProductionFilter,
) -> (FileUnit, Vec<FunctionUnit>) {
    let prod_src = filter.strip_masked_bytes(src);
    collect_units_from_source_unfiltered(path, &prod_src)
}

/// Extract production units while also returning the number of function units
/// excluded by `filter`.
pub(crate) fn collect_units_from_source_with_filter_and_skipped(
    path: &str,
    src: &str,
    filter: &crate::cfg::ProductionFilter,
) -> (FileUnit, Vec<FunctionUnit>, u32) {
    let ranges = filter.masked_ranges(src);
    if ranges.is_empty() {
        let (fu, funs) = collect_units_from_source_unfiltered(path, src);
        return (fu, funs, 0);
    }
    let total_fns = extract_functions(path, src).len();
    let prod_src = filter.strip_masked_bytes(src);
    let (fu, funs) = collect_units_from_source_unfiltered(path, &prod_src);
    let skipped = total_fns.saturating_sub(funs.len()) as u32;
    (fu, funs, skipped)
}

/// Extract production units from cached source + already-parsed AST without
/// re-parsing, also returning the number of function units excluded by `filter`.
pub(crate) fn collect_units_from_cached_with_filter_and_skipped(
    path: &str,
    src: &str,
    ast: &syn::File,
    include_tests: bool,
    filter: &crate::cfg::ProductionFilter,
) -> (FileUnit, Vec<FunctionUnit>, u32) {
    let fn_scopes = extract_function_scopes_from_ast(ast);
    if include_tests {
        let (fu, funs) = collect_units_from_source_with_scopes(path, src, &fn_scopes);
        return (fu, funs, 0);
    }
    let ranges = filter.masked_ranges_with_ast(src, ast);
    if ranges.is_empty() {
        let (fu, funs) = collect_units_from_source_with_scopes(path, src, &fn_scopes);
        return (fu, funs, 0);
    }
    let total_fns = extract_functions_with_scopes(path, src, &fn_scopes).len();
    let prod_src = filter.strip_masked_bytes_with_ast(src, ast);
    let (fu, funs) = collect_units_from_source_with_scopes(path, &prod_src, &fn_scopes);
    let skipped = total_fns.saturating_sub(funs.len()) as u32;
    (fu, funs, skipped)
}

/// Extract all units from `src` without stripping inline test/dev-feature
/// regions (used only when `--semantic-include-tests` is explicitly enabled).
pub(crate) fn collect_units_from_source_unfiltered(
    path: &str,
    src: &str,
) -> (FileUnit, Vec<FunctionUnit>) {
    let fn_scopes = extract_function_scopes(src);
    collect_units_from_source_with_scopes(path, src, &fn_scopes)
}

fn collect_units_from_source_with_scopes(
    path: &str,
    src: &str,
    fn_scopes: &BTreeMap<(u32, String), (Vec<String>, Option<String>)>,
) -> (FileUnit, Vec<FunctionUnit>) {
    let line_count = src.lines().count() as u32;
    let file_tokens = tokenize_file(src);
    let concept_identifiers = tokenize_concept_identifiers(src);
    let term_segments = tokenize_file_segments(src);
    let fn_units = extract_functions_with_scopes(path, src, fn_scopes);
    let file_unit = FileUnit {
        path: path.to_string(),
        tokens: file_tokens,
        concept_identifiers,
        term_segments,
        line_count,
        function_count: fn_units.len() as u32,
    };
    (file_unit, fn_units)
}

fn extract_functions(path: &str, src: &str) -> Vec<FunctionUnit> {
    let fn_scopes = extract_function_scopes(src);
    extract_functions_with_scopes(path, src, &fn_scopes)
}

fn extract_functions_with_scopes(
    path: &str,
    src: &str,
    fn_scopes: &BTreeMap<(u32, String), (Vec<String>, Option<String>)>,
) -> Vec<FunctionUnit> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(skip_to) = skip_lex_noise(bytes, i) {
            i = skip_to;
            continue;
        }
        if let Some((unit, next_i)) = try_parse_function_at(path, bytes, i, fn_scopes) {
            out.push(unit);
            i = next_i;
            continue;
        }
        i += 1;
    }
    out
}

fn try_parse_function_at(
    path: &str,
    bytes: &[u8],
    i: usize,
    fn_scopes: &BTreeMap<(u32, String), (Vec<String>, Option<String>)>,
) -> Option<(FunctionUnit, usize)> {
    if !at_keyword(bytes, i, b"fn") {
        return None;
    }
    let after = i + 2;
    if after >= bytes.len() || !bytes[after].is_ascii_whitespace() {
        return None;
    }
    let name_start = skip_whitespace(bytes, after);
    let (name, name_end) = read_identifier(bytes, name_start)?;
    let brace_open = find_body_open(bytes, name_end)?;
    let brace_close = find_body_close(bytes, brace_open)?;
    let start_line = byte_line(bytes, i);
    let end_line = byte_line(bytes, brace_close);
    let body = std::str::from_utf8(&bytes[brace_open..=brace_close]).unwrap_or("");
    let mut tokens = tokenize_function(body);
    tokens.extend(tokenize_function(&name));
    let ast = extract_body_ast_features(body);
    let (enclosing_mods, enclosing_type) = fn_scopes
        .get(&(start_line, name.clone()))
        .cloned()
        .unwrap_or_default();
    let unit = FunctionUnit {
        path: path.to_string(),
        name,
        start_line,
        end_line,
        tokens,
        match_arm_tokens: ast.match_arm_tokens,
        ast_nodes: ast.ast_nodes,
        self_field_tokens: ast.self_field_tokens,
        direct_callees: ast.direct_callees,
        qualified_callees: ast.qualified_callees,
        call_targets: ast.call_targets,
        enclosing_mods,
        enclosing_type,
    };
    Some((unit, brace_close + 1))
}

fn extract_function_scopes(src: &str) -> BTreeMap<(u32, String), (Vec<String>, Option<String>)> {
    if let Ok(file) = crate::source::parse_source_snippet(src) {
        extract_function_scopes_from_ast(&file)
    } else {
        BTreeMap::new()
    }
}

fn extract_function_scopes_from_ast(
    file: &syn::File,
) -> BTreeMap<(u32, String), (Vec<String>, Option<String>)> {
    struct ScopeVisitor {
        mods: Vec<String>,
        ty_stack: Vec<Option<String>>,
        scopes: BTreeMap<(u32, String), (Vec<String>, Option<String>)>,
    }

    impl ScopeVisitor {
        fn record(&mut self, sig: &syn::Signature) {
            let line = sig.fn_token.span.start().line as u32;
            let name = sig.ident.to_string();
            let ty = self.ty_stack.last().cloned().flatten();
            self.scopes.insert((line, name), (self.mods.clone(), ty));
        }
    }

    impl<'ast> Visit<'ast> for ScopeVisitor {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            self.mods.push(node.ident.to_string());
            syn::visit::visit_item_mod(self, node);
            self.mods.pop();
        }

        fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
            let ty_name = extract_impl_type_name(&node.self_ty);
            self.ty_stack.push(ty_name);
            syn::visit::visit_item_impl(self, node);
            self.ty_stack.pop();
        }

        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            self.record(&node.sig);
            syn::visit::visit_item_fn(self, node);
        }

        fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
            self.record(&node.sig);
            syn::visit::visit_impl_item_fn(self, node);
        }

        fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
            self.record(&node.sig);
            syn::visit::visit_trait_item_fn(self, node);
        }
    }

    let mut visitor = ScopeVisitor {
        mods: Vec::new(),
        ty_stack: Vec::new(),
        scopes: BTreeMap::new(),
    };
    visitor.visit_file(file);
    visitor.scopes
}

fn extract_impl_type_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        syn::Type::Reference(r) => extract_impl_type_name(&r.elem),
        syn::Type::Paren(p) => extract_impl_type_name(&p.elem),
        syn::Type::Group(g) => extract_impl_type_name(&g.elem),
        _ => None,
    }
}

fn at_keyword(bytes: &[u8], i: usize, kw: &[u8]) -> bool {
    if i + kw.len() > bytes.len() {
        return false;
    }
    if &bytes[i..i + kw.len()] != kw {
        return false;
    }
    // Word boundary on the left.
    if i > 0 {
        let prev = bytes[i - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            return false;
        }
    }
    // Word boundary on the right.
    if i + kw.len() < bytes.len() {
        let next = bytes[i + kw.len()];
        if next.is_ascii_alphanumeric() || next == b'_' {
            return false;
        }
    }
    true
}

fn skip_whitespace(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn read_identifier(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if start >= bytes.len() {
        return None;
    }
    let first = bytes[start];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let mut j = start;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    let name = std::str::from_utf8(&bytes[start..j]).ok()?.to_string();
    if name.is_empty() {
        return None;
    }
    Some((name, j))
}

/// Walk past generics, params, where-clause, and return type to
/// find the function body's `{`. Stops on `;` (trait method without
/// a body) or end of file.
fn find_body_open(bytes: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    let mut paren_depth: i32 = 0;
    let mut angle_depth: i32 = 0;
    while i < bytes.len() {
        if let Some(skip_to) = skip_lex_noise(bytes, i) {
            i = skip_to;
            continue;
        }
        let b = bytes[i];
        match b {
            b'(' => paren_depth += 1,
            b')' => paren_depth -= 1,
            b'<' => angle_depth += 1,
            b'>' => angle_depth -= 1,
            b'{' if paren_depth == 0 && angle_depth <= 0 => return Some(i),
            b';' if paren_depth == 0 && angle_depth <= 0 => return None,
            _ => {}
        }
        i += 1;
    }
    None
}

/// Given the offset of an opening `{`, find the matching `}` while
/// honouring comments, strings, and nested braces.
fn find_body_close(bytes: &[u8], brace_open: usize) -> Option<usize> {
    let mut i = brace_open + 1;
    let mut depth: i32 = 1;
    while i < bytes.len() {
        if let Some(skip_to) = skip_lex_noise(bytes, i) {
            i = skip_to;
            continue;
        }
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_paths_come_from_patterns_including_nested_or_tuple_and_struct_patterns() {
        let src = r#"
fn inspect(value: Event) {
    // Event::CommentOnly => imaginary()
    let text = "Event::StringOnly => imaginary()";
    match value {
        Event::Ready | Event::Waiting => Event::Constructed,
        Event::Payload(inner::State::Empty) => action(),
        Event::Record { code: inner::State::Full, .. } => action(),
        binding => action(),
    }
    let other = Event::Outside;
    if let Event::Ignored = other { action(); }
}
"#;
        let (_, funcs) = collect_units_from_source("a.rs", src);
        let patterns = &funcs[0].match_arm_tokens;
        assert_eq!(patterns.len(), 2);
        assert_eq!(
            patterns["Event"],
            tokenize_function("Event::Ready Event::Waiting Event::Payload Event::Record")
        );
        assert_eq!(
            patterns["inner::State"],
            tokenize_function("inner::State::Empty inner::State::Full")
        );
    }

    #[test]
    fn invalid_ast_retains_lexical_units_without_guessing_variants() {
        let (_, funcs) = collect_units_from_source("a.rs", "fn draft() { match x { E::A => } }");
        assert_eq!(funcs.len(), 1);
        assert!(funcs[0].match_arm_tokens.is_empty());
        assert!(!funcs[0].tokens.is_empty());
    }

    #[test]
    fn extracts_simple_free_fn() {
        let src = "fn apply_changeset(x: u32) -> Result<()> {\n    do_thing(x);\n    Ok(())\n}\n";
        let (file, funcs) = collect_units_from_source("a.rs", src);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].name, "apply_changeset");
        assert_eq!(funcs[0].start_line, 1);
        assert!(funcs[0].end_line >= 4);
        assert!(file.tokens.iter().any(|t| t == "apply"));
        assert_eq!(file.function_count, 1);
    }

    #[test]
    fn extracts_methods_in_impl_block() {
        let src = r#"
impl Foo {
    fn alpha(&self) -> u32 { self.a }
    fn beta(&mut self, x: u32) { self.a = x; }
    fn gamma() {}
}
"#;
        let (_, funcs) = collect_units_from_source("a.rs", src);
        let names: Vec<&str> = funcs.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"alpha"), "got {:?}", names);
        assert!(names.contains(&"beta"));
        assert!(names.contains(&"gamma"));
    }

    #[test]
    fn skips_trait_method_without_body() {
        let src = r#"
trait T {
    fn no_body(&self);
    fn with_default(&self) { default_call(); }
}
"#;
        let (_, funcs) = collect_units_from_source("a.rs", src);
        let names: Vec<&str> = funcs.iter().map(|f| f.name.as_str()).collect();
        assert!(!names.contains(&"no_body"), "got {:?}", names);
        assert!(names.contains(&"with_default"));
    }

    #[test]
    fn handles_generics_and_where_clauses() {
        let src = r#"
fn run<T: Clone, U>(x: T, y: U) -> Result<T> where U: Send {
    apply(x, y)
}
"#;
        let (_, funcs) = collect_units_from_source("a.rs", src);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].name, "run");
        assert!(funcs[0].tokens.iter().any(|t| t == "apply"));
    }

    #[test]
    fn function_name_contributes_split_vector_tokens_only() {
        let (_, funcs) = collect_units_from_source("a.rs", "fn handle_user_login() {}");
        assert_eq!(funcs[0].tokens, vec!["handle", "user", "login"]);
        assert!(!funcs[0].tokens.iter().any(|t| t == "handle_user_login"));
    }

    #[test]
    fn ignores_fn_in_string_literal() {
        let src = r#"
fn real() { call(); }
const S: &str = "fn fake() { fake_token(); }";
"#;
        let (_, funcs) = collect_units_from_source("a.rs", src);
        let names: Vec<&str> = funcs.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"real"));
        assert!(!names.contains(&"fake"), "got {:?}", names);
    }

    #[test]
    fn ignores_fn_in_comment() {
        let src = r#"
fn real() { call(); }
// fn commented() { dead_token(); }
/* fn block_commented() { also_dead(); } */
"#;
        let (_, funcs) = collect_units_from_source("a.rs", src);
        let names: Vec<&str> = funcs.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"real"));
        assert!(!names.contains(&"commented"), "got {:?}", names);
        assert!(!names.contains(&"block_commented"));
    }

    #[test]
    fn nested_braces_inside_body_close_correctly() {
        // The point of this test is that the body parser doesn't
        // close the `outer` body too early on the inner `}`, which
        // would split `after` into two halves or miss it entirely.
        let src = r#"
fn outer_thing() {
    if condition { let value = { perform_inner_action(); }; }
    handle_branch_payload(another_value);
    record_persistent_state(buffer);
}
fn after_thing() { trailing_tail_call(); }
"#;
        let (_, funcs) = collect_units_from_source("a.rs", src);
        let names: Vec<&str> = funcs.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(funcs.len(), 2, "got {:?}", names);
        assert!(names.contains(&"outer_thing"));
        assert!(names.contains(&"after_thing"));
        let outer = funcs.iter().find(|f| f.name == "outer_thing").unwrap();
        // Body tokens come from the inner branches, proving brace
        // tracking didn't close early.
        assert!(outer.tokens.iter().any(|t| t == "perform"));
        assert!(outer.tokens.iter().any(|t| t == "handle"));
        assert!(outer.tokens.iter().any(|t| t == "record"));
    }

    #[test]
    fn empty_body_yields_a_unit_with_few_tokens() {
        let src = "fn empty() {}\n";
        let (_, funcs) = collect_units_from_source("a.rs", src);
        assert_eq!(funcs.len(), 1);
        assert!(funcs[0].token_count() <= 1);
    }

    #[test]
    fn line_numbers_are_one_based_and_track_newlines() {
        let src = "\n\nfn at_three() {\n    work();\n}\n";
        let (_, funcs) = collect_units_from_source("a.rs", src);
        assert_eq!(funcs.len(), 1);
        assert_eq!(funcs[0].start_line, 3);
        assert_eq!(funcs[0].end_line, 5);
    }
}
