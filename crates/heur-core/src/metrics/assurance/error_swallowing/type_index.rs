//! File and workspace type/method index for pure-`syn` `.ok()` disambiguation.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use syn::visit::Visit;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct ReturnTypeInfo {
    pub(super) is_non_result: bool,
    pub(super) concrete_type: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct OkMethodIndex {
    /// Type aliases or `use ... as Alias` bindings whose target is a Result-like type.
    pub(super) result_type_aliases: HashSet<String>,
    /// Types that define `fn ok(...)` returning a non-Result type.
    pub(super) types_with_non_result_ok: HashSet<String>,
    /// Types that define `fn ok(...)` returning a Result-like type.
    pub(super) types_with_result_ok: HashSet<String>,
    /// Inherent/trait impl methods `(TypeName, method_name) -> ReturnTypeInfo`.
    pub(super) method_returns: HashMap<(String, String), ReturnTypeInfo>,
    /// Module-qualified free functions `(module_name, fn_name) -> ReturnTypeInfo`.
    pub(super) qualified_fn_returns: HashMap<(String, String), ReturnTypeInfo>,
    /// Free functions `fn_name -> ReturnTypeInfo`.
    pub(super) fn_returns: HashMap<String, ReturnTypeInfo>,
    /// Imported symbol bindings `local_ident -> (source_module, original_ident)`.
    pub(super) imported_symbol_sources: HashMap<String, (String, String)>,
}

fn file_module_name(path: &Path) -> Option<String> {
    let stem = path.file_stem()?.to_str()?;
    if matches!(stem, "mod" | "lib" | "main") {
        path.parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else if !stem.is_empty() {
        Some(stem.to_string())
    } else {
        None
    }
}

impl OkMethodIndex {
    pub(super) fn from_file(path: &Path, file: &syn::File) -> Self {
        Self::from_files(std::iter::once((path, file)))
    }

    pub(super) fn from_files<'a>(
        files: impl IntoIterator<Item = (&'a Path, &'a syn::File)>,
    ) -> Self {
        let files_vec: Vec<(&'a Path, &'a syn::File)> = files.into_iter().collect();
        let mut index = Self::default();
        for _ in 0..2 {
            for (_, file) in &files_vec {
                let mut alias_collector = ResultAliasCollector { index: &mut index };
                alias_collector.visit_file(file);
            }
        }
        for (path, file) in &files_vec {
            let mut mod_stack = Vec::new();
            if let Some(mod_name) = file_module_name(path) {
                mod_stack.push(mod_name);
            }
            let mut builder = OkIndexBuilder {
                index: &mut index,
                mod_stack,
            };
            builder.visit_file(file);
        }
        index
    }

    pub(super) fn is_result_type_name(&self, name: &str) -> bool {
        name == "Result" || name.ends_with("Result") || self.result_type_aliases.contains(name)
    }

    fn classify_return_type(
        &self,
        output: &syn::ReturnType,
        enclosing_self: Option<&str>,
    ) -> ReturnTypeInfo {
        match output {
            syn::ReturnType::Default => ReturnTypeInfo {
                is_non_result: true,
                concrete_type: Some("()".to_string()),
            },
            syn::ReturnType::Type(_, ty) => {
                let (is_non_result, concrete_type) =
                    classify_syn_type_with_index(ty, enclosing_self, self, None);
                ReturnTypeInfo {
                    is_non_result,
                    concrete_type,
                }
            }
        }
    }
}

struct ResultAliasCollector<'a> {
    index: &'a mut OkMethodIndex,
}

fn collect_use_tree(tree: &syn::UseTree, prefix: &mut Vec<String>, index: &mut OkMethodIndex) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_use_tree(&p.tree, prefix, index);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let orig = n.ident.to_string();
            if let Some(mod_name) = prefix.last() {
                index
                    .imported_symbol_sources
                    .insert(orig.clone(), (mod_name.clone(), orig));
            }
        }
        syn::UseTree::Rename(r) => {
            let orig = r.ident.to_string();
            let local = r.rename.to_string();
            if index.is_result_type_name(&orig) {
                index.result_type_aliases.insert(local.clone());
            }
            if let Some(mod_name) = prefix.last() {
                index
                    .imported_symbol_sources
                    .insert(local, (mod_name.clone(), orig));
            }
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_tree(item, prefix, index);
            }
        }
        syn::UseTree::Glob(_) => {}
    }
}

impl<'ast, 'a> Visit<'ast> for ResultAliasCollector<'a> {
    fn visit_item_type(&mut self, i: &'ast syn::ItemType) {
        if let Some(target_name) = extract_type_name(&i.ty, None) {
            if self.index.is_result_type_name(&target_name) {
                self.index.result_type_aliases.insert(i.ident.to_string());
            }
        }
        syn::visit::visit_item_type(self, i);
    }

    fn visit_item_use(&mut self, i: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        collect_use_tree(&i.tree, &mut prefix, self.index);
        syn::visit::visit_item_use(self, i);
    }
}

struct OkIndexBuilder<'a> {
    index: &'a mut OkMethodIndex,
    mod_stack: Vec<String>,
}

impl<'a> OkIndexBuilder<'a> {
    fn record_impl_method(&mut self, self_ty: &str, m: &syn::ImplItemFn) {
        let m_name = m.sig.ident.to_string();
        let ret_info = self
            .index
            .classify_return_type(&m.sig.output, Some(self_ty));
        if m_name == "ok" {
            if ret_info.is_non_result {
                self.index
                    .types_with_non_result_ok
                    .insert(self_ty.to_string());
            } else {
                self.index.types_with_result_ok.insert(self_ty.to_string());
            }
        }
        self.index
            .method_returns
            .entry((self_ty.to_string(), m_name))
            .and_modify(|existing| {
                if !ret_info.is_non_result {
                    *existing = ret_info.clone();
                }
            })
            .or_insert(ret_info);
    }
}

impl<'ast, 'a> Visit<'ast> for OkIndexBuilder<'a> {
    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        self.mod_stack.push(i.ident.to_string());
        syn::visit::visit_item_mod(self, i);
        self.mod_stack.pop();
    }

    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        if let Some(self_ty) = extract_type_name(&i.self_ty, None) {
            for item in &i.items {
                if let syn::ImplItem::Fn(m) = item {
                    self.record_impl_method(&self_ty, m);
                }
            }
        }
        syn::visit::visit_item_impl(self, i);
    }

    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        let fn_name = i.sig.ident.to_string();
        let ret_info = self.index.classify_return_type(&i.sig.output, None);
        if let Some(mod_name) = self.mod_stack.last() {
            self.index
                .qualified_fn_returns
                .entry((mod_name.clone(), fn_name.clone()))
                .and_modify(|existing| {
                    if *existing != ret_info {
                        *existing = ReturnTypeInfo::default();
                    }
                })
                .or_insert_with(|| ret_info.clone());
        }
        self.index
            .fn_returns
            .entry(fn_name)
            .and_modify(|existing| {
                if *existing != ret_info {
                    *existing = ReturnTypeInfo::default();
                }
            })
            .or_insert(ret_info);
        syn::visit::visit_item_fn(self, i);
    }
}

fn unwrap_wrapper_type_arg(
    last: &syn::PathSegment,
    enclosing_self: Option<&str>,
) -> Option<String> {
    let syn::PathArguments::AngleBracketed(ab) = &last.arguments else {
        return None;
    };
    ab.args.iter().find_map(|arg| match arg {
        syn::GenericArgument::Type(inner_ty) => extract_type_name(inner_ty, enclosing_self),
        _ => None,
    })
}

pub(super) fn extract_type_name(ty: &syn::Type, enclosing_self: Option<&str>) -> Option<String> {
    match ty {
        syn::Type::Path(tp) => {
            let last = tp.path.segments.last()?;
            let ident = last.ident.to_string();
            if ident == "Self" {
                return enclosing_self.map(str::to_string);
            }
            if matches!(ident.as_str(), "Box" | "Arc" | "Rc" | "Pin" | "Cow") {
                if let Some(inner) = unwrap_wrapper_type_arg(last, enclosing_self) {
                    return Some(inner);
                }
            }
            Some(ident)
        }
        syn::Type::Reference(tr) => extract_type_name(&tr.elem, enclosing_self),
        syn::Type::Paren(tp) => extract_type_name(&tp.elem, enclosing_self),
        syn::Type::Group(tg) => extract_type_name(&tg.elem, enclosing_self),
        syn::Type::Tuple(tt) if tt.elems.is_empty() => Some("()".to_string()),
        _ => None,
    }
}

pub(super) fn classify_syn_type_with_index(
    ty: &syn::Type,
    enclosing_self: Option<&str>,
    local_index: &OkMethodIndex,
    workspace_index: Option<&OkMethodIndex>,
) -> (bool, Option<String>) {
    if let Some(name) = extract_type_name(ty, enclosing_self) {
        let is_result = local_index.is_result_type_name(&name)
            || workspace_index.is_some_and(|ws| ws.is_result_type_name(&name));
        return (!is_result, Some(name));
    }
    match ty {
        syn::Type::Tuple(_) | syn::Type::Array(_) | syn::Type::Slice(_) | syn::Type::Never(_) => {
            (true, None)
        }
        syn::Type::Reference(tr) => {
            classify_syn_type_with_index(&tr.elem, enclosing_self, local_index, workspace_index)
        }
        syn::Type::Paren(tp) => {
            classify_syn_type_with_index(&tp.elem, enclosing_self, local_index, workspace_index)
        }
        syn::Type::Group(tg) => {
            classify_syn_type_with_index(&tg.elem, enclosing_self, local_index, workspace_index)
        }
        _ => (false, None),
    }
}

pub(super) fn extract_pat_ident(pat: &syn::Pat) -> Option<String> {
    match pat {
        syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
        syn::Pat::Reference(pr) => extract_pat_ident(&pr.pat),
        syn::Pat::Type(pt) => extract_pat_ident(&pt.pat),
        syn::Pat::Paren(pp) => extract_pat_ident(&pp.pat),
        _ => None,
    }
}

pub(super) fn is_builtin_non_result_type(name: &str) -> bool {
    matches!(
        name,
        "()" | "bool"
            | "char"
            | "str"
            | "String"
            | "Vec"
            | "HashMap"
            | "BTreeMap"
            | "HashSet"
            | "BTreeSet"
            | "VecDeque"
            | "Path"
            | "PathBuf"
            | "OsStr"
            | "OsString"
            | "Duration"
            | "Instant"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
    )
}
