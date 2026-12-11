//! Source attributes that register code outside main. Source inspection retains
//! cfg_attr and proc-macro attributes consumed before HIR lowering.
use std::collections::HashMap;
use syn::spanned::Spanned;
use syn::visit::Visit;

#[derive(Clone)]
struct Hook {
    name: String,
    start: usize,
    end: usize,
    kind: String,
}
#[derive(Default)]
pub struct StartupAttributes {
    files: HashMap<String, Vec<Hook>>,
}

impl StartupAttributes {
    pub fn hook_for(
        &mut self,
        cx: &rustc_lint::LateContext<'_>,
        item: &rustc_hir::Item<'_>,
    ) -> Option<String> {
        let span = item.span.source_callsite();
        let loc = cx.tcx.sess.source_map().lookup_char_pos(span.lo());
        let src = loc.file.src.as_ref()?;
        let key = format!("{:?}:{}", loc.file.name, src.len());
        let hooks = self.files.entry(key).or_insert_with(|| {
            let Ok(file) = syn::parse_file(src) else {
                return Vec::new();
            };
            let mut index = Index(Vec::new());
            index.visit_file(&file);
            index.0
        });
        let name = cx.tcx.item_name(item.owner_id.to_def_id());
        hooks
            .iter()
            .find(|h| h.name == name.as_str() && (h.start..=h.end).contains(&loc.line))
            .map(|h| h.kind.clone())
    }
}

struct Index(Vec<Hook>);
impl Index {
    fn add(
        &mut self,
        name: &syn::Ident,
        span: proc_macro2::Span,
        attrs: &[syn::Attribute],
        item_kind: StartupItemKind,
    ) {
        for attr in attrs {
            if let Some(kind) = hook_meta(&attr.meta, item_kind) {
                self.0.push(Hook {
                    name: name.to_string(),
                    start: span.start().line,
                    end: span.end().line,
                    kind,
                });
                return;
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StartupItemKind {
    Fn,
    Static,
}

impl<'ast> Visit<'ast> for Index {
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.add(
            &item.sig.ident,
            item.span(),
            &item.attrs,
            StartupItemKind::Fn,
        );
        syn::visit::visit_item_fn(self, item);
    }
    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        self.add(
            &item.ident,
            item.span(),
            &item.attrs,
            StartupItemKind::Static,
        );
        syn::visit::visit_item_static(self, item);
    }
}

fn link_section_hook(meta: &syn::Meta) -> Option<String> {
    let syn::Meta::NameValue(value) = meta else {
        return None;
    };
    let syn::Expr::Lit(expr_lit) = &value.value else {
        return None;
    };
    let syn::Lit::Str(lit) = &expr_lit.lit else {
        return None;
    };
    let section = lit.value();
    initializer_section(&section).then_some(section)
}

fn hook_meta(meta: &syn::Meta, item_kind: StartupItemKind) -> Option<String> {
    let name = meta.path().segments.last()?.ident.to_string();
    if matches!(name.as_str(), "ctor" | "dtor") {
        return Some(name);
    }
    if item_kind == StartupItemKind::Static && name == "link_section" {
        return link_section_hook(meta);
    }
    if name == "cfg_attr" {
        let syn::Meta::List(list) = meta else {
            return None;
        };
        let items = list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .ok()?;
        return items
            .iter()
            .skip(1)
            .find_map(|inner| hook_meta(inner, item_kind));
    }
    // `unsafe(link_section = ...)` in edition 2024.
    if name == "unsafe" {
        let syn::Meta::List(list) = meta else {
            return None;
        };
        return list
            .parse_args::<syn::Meta>()
            .ok()
            .and_then(|m| hook_meta(&m, item_kind));
    }
    None
}
fn initializer_section(section: &str) -> bool {
    section == ".init_array"
        || section.starts_with(".init_array.")
        || section == ".ctors"
        || section.starts_with(".ctors.")
        || section == "__DATA,__mod_init_func"
        || section.starts_with(".CRT$XC")
}
