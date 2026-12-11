//! Unified production-boundary filtering (`cfg::ProductionFilter`) and
//! declaration-propagating test/dev-only context index (`TestContextIndex`).
//!
//! All analyzers (assurance, file LOC, metrics, triage, semantic, and HIR
//! passes) route through [`ProductionFilter`] so they enforce the exact same
//! production boundary:
//! - Target-level filtering: excludes `test`, `bench`, and `example` target
//!   kinds and Cargo target paths (`tests/**`, `benches/**`, `examples/**`).
//! - Inline AST byte-range and line-range masking: excludes items, modules,
//!   impls, functions, statements, expressions, match arms, and patterns gated
//!   by `#[cfg(test)]`, `#[test]` / `#[tokio::test]` / `#[rstest]` / etc.,
//!   configured `dev_only_features` (`#[cfg(feature = "<dev>")]`), and any
//!   compound boolean `cfg(...)` predicate (`all`, `any`, `not`) that is
//!   unsatisfiable in a production build (while soundly preserving
//!   `#[cfg(not(test))]` and `#[cfg(any(test, unix))]`).
//! - Out-of-line module propagation via [`TestContextIndex`]: files reached
//!   exclusively through test- or dev-feature-gated `mod` declarations inherit
//!   exclusion without relying on filenames.

mod context;
mod eval;
mod mask;
mod paths;
#[cfg(test)]
mod tests;

pub use context::{is_test_module_name, TestContextIndex};
pub use eval::{
    attribute_requires_test, is_test_attribute, predicate_requires_test, PredicateForm,
};
pub use mask::SourceMask;
pub(crate) use mask::{byte_in_ranges, compute_line_starts, line_column_to_byte, range_is_masked};
pub use paths::{is_production_source_path, is_production_source_path_in_root};

use eval::{MaskScope, ProdEval};
use mask::{merge_ranges, strip_ranges_preserving_newlines};
use std::collections::BTreeSet;
use std::path::Path;

/// Unified production-boundary filter shared across all analyzers (HE1095).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProductionFilter {
    dev_only_features: BTreeSet<String>,
}

impl ProductionFilter {
    /// Construct a filter with the given set of development-only Cargo features.
    pub fn new<I, S>(dev_only_features: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let features = dev_only_features
            .into_iter()
            .map(|s| s.into().trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            dev_only_features: features,
        }
    }

    /// Construct a filter from an [`crate::metrics::assurance::AssuranceConfig`].
    pub fn from_assurance_config(config: &crate::metrics::assurance::AssuranceConfig) -> Self {
        Self::new(config.dev_only_features.iter().cloned())
    }

    /// The configured development-only feature names.
    pub fn dev_only_features(&self) -> &BTreeSet<String> {
        &self.dev_only_features
    }

    /// Returns `true` when `kind` is a production Cargo target kind (excludes
    /// `test`, `bench`, and `example`).
    pub fn is_production_target_kind(kind: &str) -> bool {
        !matches!(kind, "test" | "bench" | "example")
    }

    /// Returns `true` when `path` is a production source path rather than a
    /// Cargo `tests/**`, `benches/**`, or `examples/**` target path.
    ///
    /// Production modules nested under `src/` (e.g. `src/tests/mod.rs`) remain
    /// production paths, as do bare unit-test filename labels like `test.rs`.
    pub fn is_production_path(&self, path: &str) -> bool {
        is_production_source_path(path)
    }

    /// Root-aware variant of [`Self::is_production_path`]. When `path` lies
    /// beneath `root`, strips `root` before classifying the workspace-relative
    /// path so host ancestor directories named `tests`, `benches`, or
    /// `examples` never exclude production files inside the workspace.
    pub fn is_production_path_in_root(&self, root: &Path, path: impl AsRef<Path>) -> bool {
        is_production_source_path_in_root(root, path.as_ref())
    }

    /// Returns `true` when a single `syn::Attribute` gates its item out of
    /// production (`#[cfg(...)]` unsatisfiable in production, or a test
    /// attribute like `#[test]`, `#[tokio::test]`, `#[rstest]`).
    pub fn is_dev_only_attr(&self, attr: &syn::Attribute) -> bool {
        self.cfg_attr_is_dev_only(attr) || is_test_attribute(attr)
    }

    /// Returns `true` when any attribute in `attrs` excludes the syntax node
    /// from production builds.
    pub fn is_dev_only_attrs(&self, attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|a| self.is_dev_only_attr(a))
    }

    /// Returns `true` when an inline or out-of-line `mod` item is test- or
    /// dev-only (either by attributes or the conventional `mod test` /
    /// `mod tests` fallback).
    pub fn is_dev_only_mod(&self, item: &syn::ItemMod) -> bool {
        matches!(item.ident.to_string().as_str(), "test" | "tests")
            || self.is_dev_only_attrs(&item.attrs)
    }

    /// Returns `true` when any attribute in `attrs` gates the node behind
    /// configured `dev_only_features` (ignoring bare `#[cfg(test)]` / `#[test]`
    /// so `global_state` can preserve HE1081's inline `#[cfg(test)]` thread-local
    /// resolution while still excluding dev-only features).
    pub fn is_dev_feature_only_attrs(&self, attrs: &[syn::Attribute]) -> bool {
        if self.dev_only_features.is_empty() {
            return false;
        }
        attrs.iter().any(|attr| {
            attr.path().is_ident("cfg")
                && attr.parse_args::<syn::Meta>().is_ok_and(|meta| {
                    eval::eval_meta(&self.dev_only_features, &meta, MaskScope::DevFeaturesOnly)
                        == ProdEval::AlwaysFalse
                })
        })
    }

    /// Returns `true` when a `#[cfg(...)]` attribute cannot be satisfied in a
    /// production build. `#[cfg_attr(...)]` never gates its subject itself.
    pub fn cfg_attr_is_dev_only(&self, attr: &syn::Attribute) -> bool {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Meta>()
                .is_ok_and(|meta| self.is_dev_only_meta(&meta))
    }

    /// Returns `true` when a parsed `cfg(...)` predicate [`syn::Meta`] cannot be
    /// satisfied in a production build (e.g. `test`, `all(test, unix)`, or a
    /// configured `dev_only_features` gate).
    pub fn is_dev_only_meta(&self, meta: &syn::Meta) -> bool {
        eval::eval_meta(&self.dev_only_features, meta, MaskScope::TestAndDevFeatures)
            == ProdEval::AlwaysFalse
    }

    /// Compute sorted, merged half-open byte ranges `[start, end)` covering
    /// test-only and dev-only-feature syntax nodes in `source`. Returns `None`
    /// if `source` fails to parse with `syn`.
    pub fn try_masked_ranges(&self, source: &str) -> Option<Vec<(usize, usize)>> {
        let file = crate::source::parse_source_snippet(source).ok()?;
        Some(self.masked_ranges_with_ast(source, &file))
    }

    /// Compute sorted, merged half-open byte ranges `[start, end)` covering
    /// test-only and dev-only-feature syntax nodes using an already-parsed
    /// [`syn::File`] AST (zero re-parsing).
    pub fn masked_ranges_with_ast(&self, source: &str, file: &syn::File) -> Vec<(usize, usize)> {
        if self.is_dev_only_attrs(&file.attrs) {
            return if source.is_empty() {
                Vec::new()
            } else {
                vec![(0, source.len())]
            };
        }
        let spans = mask::masked_spans_for_file(self, file, MaskScope::TestAndDevFeatures);
        if spans.is_empty() {
            return Vec::new();
        }
        let line_starts = compute_line_starts(source);
        let mut ranges: Vec<(usize, usize)> = spans
            .into_iter()
            .filter_map(|span| {
                let start = line_column_to_byte(source, &line_starts, span.start());
                let end = line_column_to_byte(source, &line_starts, span.end());
                (start < end).then_some((start, end))
            })
            .collect();
        ranges.retain(|(s, e)| s < e);
        merge_ranges(ranges)
    }

    /// Compute sorted, merged half-open byte ranges `[start, end)` covering
    /// test-only and dev-only-feature syntax nodes. Returns an empty `Vec` if
    /// `source` fails to parse.
    pub fn masked_ranges(&self, source: &str) -> Vec<(usize, usize)> {
        self.try_masked_ranges(source).unwrap_or_default()
    }

    /// Compute sorted, merged half-open `proc_macro2` byte ranges for an
    /// already-parsed [`syn::File`]. These ranges are in the same coordinate
    /// space as `node.span().byte_range()` on nodes from the same `syn::File`.
    pub fn masked_ranges_for_file(&self, file: &syn::File) -> Vec<(usize, usize)> {
        let ranges = mask::masked_spans_for_file(self, file, MaskScope::TestAndDevFeatures)
            .into_iter()
            .map(|span| {
                let r = span.byte_range();
                (r.start, r.end)
            })
            .collect();
        merge_ranges(ranges)
    }

    /// Compute sorted, merged half-open `proc_macro2` byte ranges for an
    /// already-parsed [`syn::File`] covering only nodes gated by configured
    /// `dev_only_features`.
    pub fn dev_feature_masked_ranges_for_file(&self, file: &syn::File) -> Vec<(usize, usize)> {
        if self.dev_only_features.is_empty() {
            return Vec::new();
        }
        let ranges = mask::masked_spans_for_file(self, file, MaskScope::DevFeaturesOnly)
            .into_iter()
            .map(|span| {
                let r = span.byte_range();
                (r.start, r.end)
            })
            .collect();
        merge_ranges(ranges)
    }

    /// Precompute a reusable [`SourceMask`] for `source`.
    pub fn mask_source(&self, source: &str) -> SourceMask {
        let byte_ranges = self.masked_ranges(source);
        SourceMask::from_source_and_ranges(source, byte_ranges)
    }

    /// Precompute a reusable [`SourceMask`] using an already-parsed [`syn::File`].
    pub fn mask_source_with_ast(&self, source: &str, file: &syn::File) -> SourceMask {
        let byte_ranges = self.masked_ranges_with_ast(source, file);
        SourceMask::from_source_and_ranges(source, byte_ranges)
    }

    /// Returns `true` when byte `offset` in `source` falls inside a masked
    /// test-only or dev-only-feature range.
    pub fn is_byte_masked(&self, source: &str, offset: usize) -> bool {
        let ranges = self.masked_ranges(source);
        byte_in_ranges(&ranges, offset)
    }

    /// Returns `true` when 1-based `line_1based` in `source` consists entirely
    /// of masked test-only or dev-only-feature syntax (plus optional
    /// whitespace or trailing `//` comment).
    pub fn is_line_masked(&self, source: &str, line_1based: usize) -> bool {
        self.mask_source(source).is_line_masked(line_1based)
    }

    /// Replace every non-newline byte inside masked ranges with an ASCII space
    /// `' '`, preserving exact line numbers and byte offsets for downstream
    /// lexical/line-based analyzers.
    pub fn strip_masked_bytes(&self, source: &str) -> String {
        let ranges = self.masked_ranges(source);
        strip_ranges_preserving_newlines(source, &ranges)
    }

    /// Replace masked bytes using an already-parsed [`syn::File`] AST.
    pub fn strip_masked_bytes_with_ast(&self, source: &str, file: &syn::File) -> String {
        let ranges = self.masked_ranges_with_ast(source, file);
        strip_ranges_preserving_newlines(source, &ranges)
    }

    /// Count production SLOC in `source`, excluding inline `#[cfg(test)]`,
    /// `#[test]` / `#[tokio::test]` / `#[rstest]`, and configured
    /// `dev_only_features` code.
    pub fn production_sloc(&self, source: &str) -> usize {
        let stripped = self.strip_masked_bytes(source);
        crate::sloc::count_sloc(&stripped)
    }

    /// Count production SLOC using an already-parsed [`syn::File`] AST
    /// (zero re-parsing).
    pub fn production_sloc_with_ast(&self, source: &str, file: &syn::File) -> usize {
        let stripped = self.strip_masked_bytes_with_ast(source, file);
        crate::sloc::count_sloc(&stripped)
    }
}

/// Evaluate whether `#[cfg(...)]` attributes on a syntax item are satisfiable
/// given the package's resolved active Cargo features.
///
/// When `active_features` is `None` (standalone / non-Cargo mode), returns
/// `true`. When `Some(active)`, evaluates `feature = "..."` predicates (and
/// `all`/`any`/`not` combinations thereof) conservatively: unknown atoms
/// (such as `unix`, `windows`, `debug_assertions`) stay `Unknown` and do not
/// exclude the item.
pub fn is_cfg_active_for_features(
    attrs: &[syn::Attribute],
    active_features: Option<&BTreeSet<String>>,
) -> bool {
    let Some(active) = active_features else {
        return true;
    };
    attrs.iter().all(|attr| {
        if !attr.path().is_ident("cfg") {
            return true;
        }
        match attr.parse_args::<syn::Meta>() {
            Ok(meta) => eval_cfg_feature_meta(&meta, active) != Some(false),
            Err(_) => true,
        }
    })
}

fn eval_cfg_feature_meta(meta: &syn::Meta, active: &BTreeSet<String>) -> Option<bool> {
    use syn::punctuated::Punctuated;
    use syn::Token;
    match meta {
        syn::Meta::Path(path) => {
            if path.is_ident("test") {
                Some(false)
            } else {
                None
            }
        }
        syn::Meta::NameValue(nv) => {
            if nv.path.is_ident("feature") {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = &nv.value
                {
                    return Some(active.contains(&s.value()));
                }
            }
            None
        }
        syn::Meta::List(list) => {
            let nested = list
                .parse_args_with(Punctuated::<syn::Meta, Token![,]>::parse_terminated)
                .ok()?;
            if list.path.is_ident("not") {
                let first = nested.first()?;
                return eval_cfg_feature_meta(first, active).map(|b| !b);
            }
            if list.path.is_ident("all") {
                let mut all_true = true;
                for item in &nested {
                    match eval_cfg_feature_meta(item, active) {
                        Some(false) => return Some(false),
                        Some(true) => {}
                        None => all_true = false,
                    }
                }
                return if all_true { Some(true) } else { None };
            }
            if list.path.is_ident("any") {
                let mut all_false = true;
                for item in &nested {
                    match eval_cfg_feature_meta(item, active) {
                        Some(true) => return Some(true),
                        Some(false) => {}
                        None => all_false = false,
                    }
                }
                return if all_false { Some(false) } else { None };
            }
            None
        }
    }
}

/// Exact source ranges of test-only nodes under default filter (no dev-only
/// features). Containment gives ancestor semantics for items, statements,
/// expressions (including closures), lets and match arms.
#[cfg(test)]
pub(crate) fn test_context_ranges(src: &str) -> Option<Vec<(usize, usize)>> {
    ProductionFilter::default().try_masked_ranges(src)
}
