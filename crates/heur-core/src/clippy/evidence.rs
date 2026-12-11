//! Bounded Clippy evidence encoding (`<= 4 KB`) and enclosing-owner AST
//! resolution for Two-Plane Clippy JSON ingestion.

use crate::cfg::{ProductionFilter, SourceMask};
use crate::source::WorkspaceSourceCache;
use crate::wire::{EnclosingOwner, ImplKind, VisibilityKind};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use syn::spanned::Spanned;
use syn::visit::Visit;

/// Maximum serialized JSON byte size permitted for a finding's `evidence` field (`4 KB`).
pub const MAX_EVIDENCE_BYTES: usize = 4096;

pub(super) struct FileAnalysisContext {
    pub(super) source: Arc<str>,
    pub(super) mask: SourceMask,
    pub(super) owners: Vec<OwnerSpan>,
}

#[derive(Debug, Clone)]
pub(super) struct OwnerSpan {
    owner: EnclosingOwner,
    start_line: usize,
    start_col: usize,
    end_line: usize,
    end_col: usize,
    priority: u8,
}

pub(super) fn load_file_context<'a>(
    rel_path: &str,
    workspace_root: &Path,
    filter: &ProductionFilter,
    cache: Option<&WorkspaceSourceCache>,
    file_ctx_cache: &'a mut HashMap<String, Option<FileAnalysisContext>>,
) -> Option<&'a FileAnalysisContext> {
    file_ctx_cache
        .entry(rel_path.to_owned())
        .or_insert_with(|| build_file_context(rel_path, workspace_root, filter, cache))
        .as_ref()
}

fn build_file_context(
    rel_path: &str,
    workspace_root: &Path,
    filter: &ProductionFilter,
    cache: Option<&WorkspaceSourceCache>,
) -> Option<FileAnalysisContext> {
    let module_prefix = derive_file_module_prefix(rel_path);
    if let Some(cached) = cache.and_then(|c| c.get(rel_path)) {
        let ast = cached.parsed()?;
        let source = cached.source();
        let mask = filter.mask_source_with_ast(&source, &ast);
        let owners = collect_owner_spans(&ast, &module_prefix);
        return Some(FileAnalysisContext {
            source,
            mask,
            owners,
        });
    }
    let full_path = workspace_root.join(rel_path);
    let raw = std::fs::read_to_string(&full_path).ok()?;
    let source: Arc<str> = Arc::from(raw);
    let ast = crate::source::parse_source_snippet(&source).ok()?;
    let mask = filter.mask_source_with_ast(&source, &ast);
    let owners = collect_owner_spans(&ast, &module_prefix);
    Some(FileAnalysisContext {
        source,
        mask,
        owners,
    })
}

pub(super) struct EvidenceInput<'a> {
    pub(super) level: Option<&'a str>,
    pub(super) rendered: Option<&'a str>,
    pub(super) message: &'a str,
    pub(super) span_label: Option<&'a str>,
    pub(super) span_text: &'a [String],
    pub(super) notes: &'a [String],
}

/// Build a bounded Clippy evidence JSON value strictly guaranteed to serialize
/// to at most [`MAX_EVIDENCE_BYTES`] (`4096`) UTF-8 bytes.
pub(super) fn build_bounded_clippy_evidence(input: &EvidenceInput<'_>) -> serde_json::Value {
    let mut value = build_unbounded_evidence_map(input);
    if fits_evidence_cap(&value) {
        return value;
    }

    for key in ["notes", "span_text", "span_label"] {
        if let Some(obj) = value.as_object_mut() {
            obj.remove(key);
            obj.insert("truncated".to_owned(), serde_json::Value::Bool(true));
        }
        if fits_evidence_cap(&value) {
            return value;
        }
    }

    for field in ["rendered", "message"] {
        let original = value
            .as_object()
            .and_then(|o| o.get(field))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        if let Some(text) = original {
            truncate_json_string_field(&mut value, field, &text);
            if fits_evidence_cap(&value) {
                return value;
            }
        }
    }

    serde_json::json!({
        "source": "clippy",
        "truncated": true,
    })
}

fn build_unbounded_evidence_map(input: &EvidenceInput<'_>) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "source".to_owned(),
        serde_json::Value::String("clippy".to_owned()),
    );
    if let Some(level) = input.level.filter(|l| !l.is_empty()) {
        map.insert(
            "level".to_owned(),
            serde_json::Value::String(level.to_owned()),
        );
    }
    if let Some(rendered) = input.rendered.filter(|r| !r.is_empty()) {
        map.insert(
            "rendered".to_owned(),
            serde_json::Value::String(rendered.to_owned()),
        );
    } else if !input.message.is_empty() {
        map.insert(
            "message".to_owned(),
            serde_json::Value::String(input.message.to_owned()),
        );
    }
    if let Some(label) = input.span_label.filter(|l| !l.is_empty()) {
        map.insert(
            "span_label".to_owned(),
            serde_json::Value::String(label.to_owned()),
        );
    }
    if !input.span_text.is_empty() {
        map.insert(
            "span_text".to_owned(),
            serde_json::Value::Array(
                input
                    .span_text
                    .iter()
                    .map(|s| serde_json::Value::String(s.clone()))
                    .collect(),
            ),
        );
    }
    if !input.notes.is_empty() {
        map.insert(
            "notes".to_owned(),
            serde_json::Value::Array(
                input
                    .notes
                    .iter()
                    .map(|s| serde_json::Value::String(s.clone()))
                    .collect(),
            ),
        );
    }
    serde_json::Value::Object(map)
}

fn fits_evidence_cap(value: &serde_json::Value) -> bool {
    serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= MAX_EVIDENCE_BYTES)
}

fn truncate_json_string_field(value: &mut serde_json::Value, field: &str, text: &str) {
    let suffix = "... [truncated]";
    let char_offsets: Vec<usize> = text
        .char_indices()
        .map(|(idx, _)| idx)
        .chain(std::iter::once(text.len()))
        .collect();

    let mut lo = 0usize;
    let mut hi = char_offsets.len().saturating_sub(1);
    let mut best = 0usize;

    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let byte_end = char_offsets[mid];
        let candidate = format!("{}{suffix}", &text[..byte_end]);
        if let Some(obj) = value.as_object_mut() {
            obj.insert(field.to_owned(), serde_json::Value::String(candidate));
            obj.insert("truncated".to_owned(), serde_json::Value::Bool(true));
        }
        if fits_evidence_cap(value) {
            best = byte_end;
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }

    let final_str = format!("{}{suffix}", &text[..best]);
    if let Some(obj) = value.as_object_mut() {
        obj.insert(field.to_owned(), serde_json::Value::String(final_str));
        obj.insert("truncated".to_owned(), serde_json::Value::Bool(true));
    }
}

pub(super) fn derive_file_module_prefix(rel_path: &str) -> Vec<String> {
    let normalized = crate::path_identity::normalize(rel_path);
    let after_src = normalized
        .rsplit_once("/src/")
        .map(|(_, rest)| rest)
        .or_else(|| normalized.strip_prefix("src/"))
        .unwrap_or(&normalized);
    let trimmed = after_src
        .strip_suffix("/mod.rs")
        .or_else(|| after_src.strip_suffix(".rs"))
        .unwrap_or(after_src);
    let mut segs: Vec<String> = trimmed
        .split('/')
        .filter(|s| !s.is_empty() && *s != "lib" && *s != "main")
        .map(str::to_owned)
        .collect();
    if segs.is_empty() {
        segs.push("crate".to_owned());
    }
    segs
}

fn syn_visibility(vis: &syn::Visibility) -> VisibilityKind {
    match vis {
        syn::Visibility::Public(_) => VisibilityKind::Public,
        syn::Visibility::Restricted(_) => VisibilityKind::PubCrate,
        syn::Visibility::Inherited => VisibilityKind::Private,
    }
}

struct OwnerCollector {
    prefix: Vec<String>,
    impl_ctx: Option<(String, ImplKind)>,
    spans: Vec<OwnerSpan>,
}

impl OwnerCollector {
    fn qualified(&self, leaf: &str) -> String {
        let mut parts = self.prefix.clone();
        if let Some((ref ty, _)) = self.impl_ctx {
            parts.push(ty.clone());
        }
        parts.push(leaf.to_owned());
        parts.join("::")
    }

    fn push(&mut self, owner: EnclosingOwner, span: proc_macro2::Span, priority: u8) {
        self.spans.push(OwnerSpan {
            owner,
            start_line: span.start().line,
            start_col: span.start().column + 1,
            end_line: span.end().line,
            end_col: span.end().column + 1,
            priority,
        });
    }
}

impl<'ast> Visit<'ast> for OwnerCollector {
    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        self.prefix.push(i.ident.to_string());
        syn::visit::visit_item_mod(self, i);
        self.prefix.pop();
    }

    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        let owner = EnclosingOwner::Fn {
            path: self.qualified(&i.sig.ident.to_string()),
            visibility: syn_visibility(&i.vis),
        };
        self.push(owner, i.span(), 0);
        syn::visit::visit_item_fn(self, i);
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        let ty_name = quote::ToTokens::to_token_stream(&i.self_ty)
            .to_string()
            .replace(' ', "");
        let impl_kind = match &i.trait_ {
            Some((_, path, _)) => {
                let trait_name = path
                    .segments
                    .last()
                    .map(|s| s.ident.to_string())
                    .unwrap_or_else(|| "Trait".to_owned());
                if trait_name == "Drop" {
                    ImplKind::Drop
                } else {
                    ImplKind::Trait(trait_name)
                }
            }
            None => ImplKind::Inherent,
        };
        let impl_label = match &impl_kind {
            ImplKind::Trait(t) => format!("impl<{t}>::{ty_name}"),
            ImplKind::Drop => format!("impl<Drop>::{ty_name}"),
            ImplKind::Inherent => ty_name.clone(),
        };
        let item_owner = EnclosingOwner::Item {
            path: self.qualified(&impl_label),
            item_kind: "impl".to_owned(),
        };
        self.push(item_owner, i.span(), 1);

        let prev = self.impl_ctx.replace((ty_name, impl_kind));
        syn::visit::visit_item_impl(self, i);
        self.impl_ctx = prev;
    }

    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        let impl_kind = self
            .impl_ctx
            .as_ref()
            .map(|(_, k)| k.clone())
            .unwrap_or(ImplKind::Inherent);
        let owner = EnclosingOwner::Method {
            path: self.qualified(&i.sig.ident.to_string()),
            visibility: syn_visibility(&i.vis),
            impl_kind,
        };
        self.push(owner, i.span(), 0);
        syn::visit::visit_impl_item_fn(self, i);
    }

    fn visit_trait_item_fn(&mut self, i: &'ast syn::TraitItemFn) {
        let owner = EnclosingOwner::Fn {
            path: self.qualified(&i.sig.ident.to_string()),
            visibility: VisibilityKind::Unknown,
        };
        self.push(owner, i.span(), 0);
        syn::visit::visit_trait_item_fn(self, i);
    }

    fn visit_item_struct(&mut self, i: &'ast syn::ItemStruct) {
        let owner = EnclosingOwner::Item {
            path: self.qualified(&i.ident.to_string()),
            item_kind: "struct".to_owned(),
        };
        self.push(owner, i.span(), 1);
        syn::visit::visit_item_struct(self, i);
    }

    fn visit_item_enum(&mut self, i: &'ast syn::ItemEnum) {
        let owner = EnclosingOwner::Item {
            path: self.qualified(&i.ident.to_string()),
            item_kind: "enum".to_owned(),
        };
        self.push(owner, i.span(), 1);
        syn::visit::visit_item_enum(self, i);
    }
}

fn collect_owner_spans(file: &syn::File, module_prefix: &[String]) -> Vec<OwnerSpan> {
    let mut collector = OwnerCollector {
        prefix: module_prefix.to_vec(),
        impl_ctx: None,
        spans: Vec::new(),
    };
    collector.visit_file(file);
    collector.spans
}

pub(super) fn find_enclosing_owner(
    spans: &[OwnerSpan],
    target_line: usize,
    target_col: usize,
) -> Option<EnclosingOwner> {
    let by_col = spans
        .iter()
        .filter(|s| {
            (s.start_line, s.start_col) <= (target_line, target_col)
                && (target_line, target_col) <= (s.end_line, s.end_col)
        })
        .min_by_key(|s| {
            (
                s.priority,
                s.end_line.saturating_sub(s.start_line),
                s.end_col.saturating_sub(s.start_col),
            )
        });
    if let Some(found) = by_col {
        return Some(found.owner.clone());
    }
    spans
        .iter()
        .filter(|s| s.start_line <= target_line && target_line <= s.end_line)
        .min_by_key(|s| (s.priority, s.end_line.saturating_sub(s.start_line)))
        .map(|s| s.owner.clone())
}
