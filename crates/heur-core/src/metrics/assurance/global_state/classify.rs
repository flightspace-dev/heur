//! Type-name classification and `lazy_static!`/`thread_local!` token parsing for GMSF.

use super::GlobalStateKind;
use crate::metrics::assurance::AssuranceConfig;
use proc_macro2::TokenStream;

fn classify_path_type(
    type_path: &syn::TypePath,
    config: &AssuranceConfig,
) -> Option<GlobalStateKind> {
    if type_path.qself.is_some() {
        return None;
    }
    let seg = type_path.path.segments.last()?;
    let seg_name = seg.ident.to_string();

    if seg_name == "Mutex"
        || seg_name == "RwLock"
        || config.custom_lock_types.iter().any(|c| c == &seg_name)
    {
        return Some(GlobalStateKind::Lock);
    }
    if seg_name == "Cell"
        || seg_name == "RefCell"
        || seg_name == "UnsafeCell"
        || seg_name == "OnceCell"
        || config.custom_cell_types.iter().any(|c| c == &seg_name)
    {
        return Some(GlobalStateKind::Cell);
    }
    if seg_name.starts_with("Atomic") || config.custom_atomic_types.iter().any(|c| c == &seg_name) {
        return Some(GlobalStateKind::Atomic);
    }

    let syn::PathArguments::AngleBracketed(ref ab) = seg.arguments else {
        return None;
    };
    ab.args.iter().find_map(|arg| match arg {
        syn::GenericArgument::Type(inner_ty) => classify_type(inner_ty, config),
        _ => None,
    })
}

/// Recursively inspect a type or its generic arguments to determine if it is interior-mutable.
pub fn classify_type(ty: &syn::Type, config: &AssuranceConfig) -> Option<GlobalStateKind> {
    match ty {
        syn::Type::Path(type_path) => classify_path_type(type_path, config),
        syn::Type::Reference(type_ref) => classify_type(&type_ref.elem, config),
        syn::Type::Paren(type_paren) => classify_type(&type_paren.elem, config),
        syn::Type::Group(type_group) => classify_type(&type_group.elem, config),
        syn::Type::Tuple(type_tuple) => type_tuple
            .elems
            .iter()
            .find_map(|elem| classify_type(elem, config)),
        _ => None,
    }
}

pub(super) struct ParsedMacroStatic {
    pub(super) vis: syn::Visibility,
    pub(super) ident: syn::Ident,
    pub(super) ty: syn::Type,
    pub(super) line: usize,
}

fn parse_macro_static_items(
    input: syn::parse::ParseStream,
    expect_ref: bool,
) -> syn::Result<Vec<ParsedMacroStatic>> {
    let mut items = Vec::new();
    while !input.is_empty() {
        let _attrs = input.call(syn::Attribute::parse_outer)?;
        let vis: syn::Visibility = input.parse()?;
        let static_tok: syn::Token![static] = input.parse()?;
        if expect_ref {
            let _ref_tok: syn::Token![ref] = input.parse()?;
        }
        let ident: syn::Ident = input.parse()?;
        let _colon: syn::Token![:] = input.parse()?;
        let ty: syn::Type = input.parse()?;
        let _eq: syn::Token![=] = input.parse()?;
        let _expr: syn::Expr = input.parse()?;
        let _semi = input.parse::<syn::Token![;]>();
        items.push(ParsedMacroStatic {
            vis,
            ident,
            ty,
            line: static_tok.span.start().line,
        });
    }
    Ok(items)
}

pub(super) fn parse_lazy_static_tokens(tokens: &TokenStream) -> Vec<ParsedMacroStatic> {
    syn::parse::Parser::parse2(
        |input: syn::parse::ParseStream| parse_macro_static_items(input, true),
        tokens.clone(),
    )
    .unwrap_or_default()
}

pub(super) fn parse_thread_local_tokens(tokens: &TokenStream) -> Vec<ParsedMacroStatic> {
    syn::parse::Parser::parse2(
        |input: syn::parse::ParseStream| parse_macro_static_items(input, false),
        tokens.clone(),
    )
    .unwrap_or_default()
}
