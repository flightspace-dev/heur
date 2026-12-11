use super::eval::MaskScope;
use super::ProductionFilter;

pub(crate) fn compute_line_starts(source: &str) -> Vec<usize> {
    let mut line_starts = vec![0usize];
    for (idx, b) in source.bytes().enumerate() {
        if b == b'\n' {
            line_starts.push(idx + 1);
        }
    }
    line_starts
}

pub(crate) fn line_column_to_byte(
    source: &str,
    line_starts: &[usize],
    lc: proc_macro2::LineColumn,
) -> usize {
    if lc.line == 0 || lc.line > line_starts.len() {
        return source.len();
    }
    let line_start = line_starts[lc.line - 1];
    let line_end = line_starts.get(lc.line).copied().unwrap_or(source.len());
    if lc.column == 0 {
        return line_start;
    }
    source[line_start..line_end]
        .char_indices()
        .nth(lc.column)
        .map(|(rel, _)| line_start + rel)
        .unwrap_or(line_end)
}

fn is_line_bytes_masked(
    bytes: &[u8],
    line_start: usize,
    raw_end: usize,
    byte_ranges: &[(usize, usize)],
) -> bool {
    let line_end = if raw_end > line_start && bytes[raw_end - 1] == b'\r' {
        raw_end - 1
    } else {
        raw_end
    };

    let mut trim_start = line_start;
    while trim_start < line_end && bytes[trim_start].is_ascii_whitespace() {
        trim_start += 1;
    }
    let mut trim_end = line_end;
    while trim_end > trim_start && bytes[trim_end - 1].is_ascii_whitespace() {
        trim_end -= 1;
    }

    if trim_start == trim_end {
        // Blank/whitespace-only line: masked only when strictly enclosed inside
        // a multi-line masked span.
        return byte_in_ranges(byte_ranges, line_start);
    }

    let mut pos = trim_start;
    while pos < trim_end {
        if let Some(&(_, end)) = byte_ranges.iter().find(|&&(s, e)| pos >= s && pos < e) {
            pos = end.min(trim_end);
        } else if bytes[pos].is_ascii_whitespace() {
            pos += 1;
        } else if bytes[pos..trim_end].starts_with(b"//") {
            return true;
        } else {
            return false;
        }
    }
    true
}

fn collect_line_ranges(line_masked: &[bool]) -> Vec<(usize, usize)> {
    let mut line_ranges = Vec::new();
    let mut run_start: Option<usize> = None;
    for (idx, &masked) in line_masked.iter().enumerate() {
        let line_1based = idx + 1;
        match (run_start, masked) {
            (None, true) => run_start = Some(line_1based),
            (Some(start), false) => {
                line_ranges.push((start, line_1based - 1));
                run_start = None;
            }
            _ => {}
        }
    }
    if let Some(start) = run_start {
        line_ranges.push((start, line_masked.len()));
    }
    line_ranges
}

/// Precomputed mask for a single source file.
#[derive(Debug, Clone, Default)]
pub struct SourceMask {
    byte_ranges: Vec<(usize, usize)>,
    line_starts: Vec<usize>,
    line_masked: Vec<bool>,
    line_ranges: Vec<(usize, usize)>,
    source_len: usize,
}

impl SourceMask {
    pub fn from_source_and_ranges(source: &str, byte_ranges: Vec<(usize, usize)>) -> Self {
        let byte_ranges = merge_ranges(byte_ranges);
        let bytes = source.as_bytes();
        let line_starts = compute_line_starts(source);
        let line_count = line_starts.len();
        let mut line_masked = vec![false; line_count];

        if !byte_ranges.is_empty() {
            for idx in 0..line_count {
                let line_start = line_starts[idx];
                let raw_end = if idx + 1 < line_count {
                    line_starts[idx + 1].saturating_sub(1)
                } else {
                    bytes.len()
                };
                line_masked[idx] = is_line_bytes_masked(bytes, line_start, raw_end, &byte_ranges);
            }
        }

        let line_ranges = collect_line_ranges(&line_masked);

        Self {
            byte_ranges,
            line_starts,
            line_masked,
            line_ranges,
            source_len: source.len(),
        }
    }

    /// Half-open merged byte ranges `[start, end)` of masked syntax nodes.
    pub fn byte_ranges(&self) -> &[(usize, usize)] {
        &self.byte_ranges
    }

    /// Inclusive 1-based masked line ranges `(start_line, end_line)`.
    pub fn line_ranges(&self) -> &[(usize, usize)] {
        &self.line_ranges
    }

    /// `true` when no masked ranges were found in the file.
    pub fn is_empty(&self) -> bool {
        self.byte_ranges.is_empty()
    }

    /// `true` when byte `offset` lies inside a masked range.
    pub fn is_byte_masked(&self, offset: usize) -> bool {
        byte_in_ranges(&self.byte_ranges, offset)
    }

    /// `true` when half-open byte span `[start, end)` lies entirely inside a
    /// masked range.
    pub fn is_span_masked(&self, start: usize, end: usize) -> bool {
        range_is_masked(&self.byte_ranges, start, end)
    }

    /// `true` when 1-based `line_1based` is fully masked.
    pub fn is_line_masked(&self, line_1based: usize) -> bool {
        if line_1based == 0 {
            return false;
        }
        self.line_masked
            .get(line_1based - 1)
            .copied()
            .unwrap_or(false)
    }

    /// `true` when the 1-based `(line_1based, col_1based)` location is masked.
    /// Handles both full-line masked blocks and sub-line masked expressions.
    pub fn is_location_masked(&self, line_1based: usize, col_1based: usize) -> bool {
        if self.is_line_masked(line_1based) {
            return true;
        }
        if line_1based == 0 || line_1based > self.line_starts.len() || col_1based == 0 {
            return false;
        }
        let start = self.line_starts[line_1based - 1];
        let offset = start.saturating_add(col_1based - 1);
        offset < self.source_len && self.is_byte_masked(offset)
    }

    /// Exact UTF-8 column variant of [`Self::is_location_masked`] when the
    /// original `source` text is available.
    pub fn is_location_masked_in_source(
        &self,
        source: &str,
        line_1based: usize,
        col_1based: usize,
    ) -> bool {
        if self.is_line_masked(line_1based) {
            return true;
        }
        if line_1based == 0 || line_1based > self.line_starts.len() || col_1based == 0 {
            return false;
        }
        let line_start = self.line_starts[line_1based - 1];
        let line_end = self
            .line_starts
            .get(line_1based)
            .copied()
            .unwrap_or(source.len());
        let Some(line_slice) = source.get(line_start..line_end) else {
            return false;
        };
        if let Some((rel, _)) = line_slice.char_indices().nth(col_1based - 1) {
            self.is_byte_masked(line_start + rel)
        } else {
            false
        }
    }

    /// `true` when every line in the inclusive 1-based range
    /// `[start_line_1based, end_line_1based]` is masked.
    pub fn covers_line_range(&self, start_line_1based: usize, end_line_1based: usize) -> bool {
        if start_line_1based == 0 || start_line_1based > end_line_1based {
            return false;
        }
        self.line_ranges
            .iter()
            .any(|&(s, e)| start_line_1based >= s && end_line_1based <= e)
    }
}

pub(super) fn merge_ranges(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    ranges.retain(|(s, e)| s < e);
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

pub(crate) fn byte_in_ranges(ranges: &[(usize, usize)], offset: usize) -> bool {
    ranges.iter().any(|&(s, e)| offset >= s && offset < e)
}

pub(crate) fn range_is_masked(ranges: &[(usize, usize)], start: usize, end: usize) -> bool {
    if start >= end {
        byte_in_ranges(ranges, start)
    } else {
        ranges.iter().any(|&(s, e)| start >= s && end <= e)
    }
}

pub(super) fn strip_ranges_preserving_newlines(source: &str, ranges: &[(usize, usize)]) -> String {
    if ranges.is_empty() {
        return source.to_string();
    }
    let mut bytes = source.as_bytes().to_vec();
    for &(start, end) in ranges {
        let start = start.min(bytes.len());
        let end = end.min(bytes.len());
        if start >= end || !source.is_char_boundary(start) || !source.is_char_boundary(end) {
            continue;
        }
        for b in &mut bytes[start..end] {
            if *b != b'\n' && *b != b'\r' {
                *b = b' ';
            }
        }
    }
    String::from_utf8(bytes).expect("char-boundary space replacement preserves UTF-8")
}

pub(super) fn masked_spans_for_file(
    filter: &ProductionFilter,
    file: &syn::File,
    scope: MaskScope,
) -> Vec<proc_macro2::Span> {
    use syn::visit::Visit;
    let mut visitor = MaskedRanges {
        filter,
        scope,
        spans: Vec::new(),
    };
    visitor.visit_file(file);
    visitor.spans
}

struct MaskedRanges<'a> {
    filter: &'a ProductionFilter,
    scope: MaskScope,
    spans: Vec<proc_macro2::Span>,
}

// Visit each attribute-bearing syntax node at its own span. In particular a
// field or parameter attribute must never accidentally classify its whole item.
macro_rules! masked_nodes {
    ($($visit:ident: $node:ident),* $(,)?) => {
        $(fn $visit(&mut self, node: &'ast syn::$node) {
            use syn::spanned::Spanned;
            let masked = match self.scope {
                MaskScope::TestAndDevFeatures => self.filter.is_dev_only_attrs(&node.attrs),
                MaskScope::DevFeaturesOnly => self.filter.is_dev_feature_only_attrs(&node.attrs),
            };
            if masked {
                self.spans.push(node.span());
                return;
            }
            syn::visit::$visit(self, node);
        })*
    };
}

impl<'ast> syn::visit::Visit<'ast> for MaskedRanges<'_> {
    // Do not interpret nested metadata (notably cfg_attr) as node attributes.
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    masked_nodes! {
        visit_file: File,
        visit_item_const: ItemConst,
        visit_item_enum: ItemEnum,
        visit_item_extern_crate: ItemExternCrate,
        visit_item_fn: ItemFn,
        visit_item_foreign_mod: ItemForeignMod,
        visit_item_impl: ItemImpl,
        visit_item_macro: ItemMacro,
        visit_item_mod: ItemMod,
        visit_item_static: ItemStatic,
        visit_item_struct: ItemStruct,
        visit_item_trait: ItemTrait,
        visit_item_trait_alias: ItemTraitAlias,
        visit_item_type: ItemType,
        visit_item_union: ItemUnion,
        visit_item_use: ItemUse,
        visit_foreign_item_fn: ForeignItemFn,
        visit_foreign_item_static: ForeignItemStatic,
        visit_foreign_item_type: ForeignItemType,
        visit_foreign_item_macro: ForeignItemMacro,
        visit_trait_item_const: TraitItemConst,
        visit_trait_item_fn: TraitItemFn,
        visit_trait_item_type: TraitItemType,
        visit_trait_item_macro: TraitItemMacro,
        visit_impl_item_const: ImplItemConst,
        visit_impl_item_fn: ImplItemFn,
        visit_impl_item_type: ImplItemType,
        visit_impl_item_macro: ImplItemMacro,
        visit_receiver: Receiver,
        visit_variadic: Variadic,
        visit_expr_array: ExprArray,
        visit_expr_assign: ExprAssign,
        visit_expr_async: ExprAsync,
        visit_expr_await: ExprAwait,
        visit_expr_binary: ExprBinary,
        visit_expr_block: ExprBlock,
        visit_expr_break: ExprBreak,
        visit_expr_call: ExprCall,
        visit_expr_cast: ExprCast,
        visit_expr_closure: ExprClosure,
        visit_expr_const: ExprConst,
        visit_expr_continue: ExprContinue,
        visit_expr_field: ExprField,
        visit_expr_for_loop: ExprForLoop,
        visit_expr_group: ExprGroup,
        visit_expr_if: ExprIf,
        visit_expr_index: ExprIndex,
        visit_expr_infer: ExprInfer,
        visit_expr_let: ExprLet,
        visit_expr_lit: ExprLit,
        visit_expr_loop: ExprLoop,
        visit_expr_macro: ExprMacro,
        visit_expr_match: ExprMatch,
        visit_expr_method_call: ExprMethodCall,
        visit_expr_paren: ExprParen,
        visit_expr_path: ExprPath,
        visit_expr_range: ExprRange,
        visit_expr_raw_addr: ExprRawAddr,
        visit_expr_reference: ExprReference,
        visit_expr_repeat: ExprRepeat,
        visit_expr_return: ExprReturn,
        visit_expr_struct: ExprStruct,
        visit_expr_try: ExprTry,
        visit_expr_try_block: ExprTryBlock,
        visit_expr_tuple: ExprTuple,
        visit_expr_unary: ExprUnary,
        visit_expr_unsafe: ExprUnsafe,
        visit_expr_while: ExprWhile,
        visit_expr_yield: ExprYield,
        visit_field_value: FieldValue,
        visit_arm: Arm,
        visit_local: Local,
        visit_stmt_macro: StmtMacro,
        visit_pat_ident: PatIdent,
        visit_pat_or: PatOr,
        visit_pat_paren: PatParen,
        visit_pat_reference: PatReference,
        visit_pat_rest: PatRest,
        visit_pat_slice: PatSlice,
        visit_pat_struct: PatStruct,
        visit_pat_tuple: PatTuple,
        visit_pat_tuple_struct: PatTupleStruct,
        visit_pat_type: PatType,
        visit_pat_wild: PatWild,
        visit_field_pat: FieldPat,
        visit_lifetime_param: LifetimeParam,
        visit_type_param: TypeParam,
        visit_const_param: ConstParam,
        visit_variant: Variant,
        visit_field: Field,
        visit_bare_fn_arg: BareFnArg,
        visit_bare_variadic: BareVariadic,
    }
}
