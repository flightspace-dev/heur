//! Local type inference and `.ok()` disambiguation for `ErrorSwallowingVisitor`.

use super::analysis::ErrorSwallowingVisitor;
use super::type_index::{classify_syn_type_with_index, is_builtin_non_result_type, ReturnTypeInfo};

#[derive(Debug, Clone)]
pub(super) struct LocalTypeInfo {
    pub(super) type_name: Option<String>,
    pub(super) is_non_result: bool,
}

impl<'a> ErrorSwallowingVisitor<'a> {
    pub(super) fn current_self_type(&self) -> Option<&str> {
        self.impl_self_stack.last().map(String::as_str)
    }

    pub(super) fn is_result_type_name(&self, name: &str) -> bool {
        self.local_index.is_result_type_name(name)
            || self
                .workspace_index
                .is_some_and(|ws| ws.is_result_type_name(name))
    }

    pub(super) fn has_non_result_ok(&self, type_name: &str) -> bool {
        if self.local_index.types_with_result_ok.contains(type_name) {
            return false;
        }
        if self
            .local_index
            .types_with_non_result_ok
            .contains(type_name)
        {
            return true;
        }
        if let Some(ws) = self.workspace_index {
            return !ws.types_with_result_ok.contains(type_name)
                && ws.types_with_non_result_ok.contains(type_name);
        }
        false
    }

    pub(super) fn has_result_ok(&self, type_name: &str) -> bool {
        self.local_index.types_with_result_ok.contains(type_name)
            || self
                .workspace_index
                .is_some_and(|ws| ws.types_with_result_ok.contains(type_name))
    }

    fn lookup_method_return(&self, receiver_ty: &str, method: &str) -> Option<&ReturnTypeInfo> {
        let key = (receiver_ty.to_string(), method.to_string());
        self.local_index.method_returns.get(&key).or_else(|| {
            self.workspace_index
                .and_then(|ws| ws.method_returns.get(&key))
        })
    }

    fn lookup_qualified_fn_return(&self, module: &str, ident: &str) -> Option<&ReturnTypeInfo> {
        let key = (module.to_string(), ident.to_string());
        self.local_index.qualified_fn_returns.get(&key).or_else(|| {
            self.workspace_index
                .and_then(|ws| ws.qualified_fn_returns.get(&key))
        })
    }

    fn lookup_fn_return(&self, fn_name: &str) -> Option<&ReturnTypeInfo> {
        if let Some(info) = self.local_index.fn_returns.get(fn_name) {
            return Some(info);
        }
        if let Some((mod_name, orig_name)) = self.local_index.imported_symbol_sources.get(fn_name) {
            if let Some(info) = self.lookup_qualified_fn_return(mod_name, orig_name) {
                return Some(info);
            }
        }
        self.workspace_index
            .and_then(|ws| ws.fn_returns.get(fn_name))
    }

    pub(super) fn classify_syn_type(&self, ty: &syn::Type) -> (bool, Option<String>) {
        classify_syn_type_with_index(
            ty,
            self.current_self_type(),
            self.local_index,
            self.workspace_index,
        )
    }

    fn non_result_ok_type_info(&self, raw_name: String) -> Option<LocalTypeInfo> {
        let ty_name = if raw_name == "Self" {
            self.current_self_type().map(str::to_string)?
        } else {
            raw_name
        };
        (self.has_non_result_ok(&ty_name)
            && !self.has_result_ok(&ty_name)
            && !self.is_result_type_name(&ty_name))
        .then_some(LocalTypeInfo {
            type_name: Some(ty_name),
            is_non_result: true,
        })
    }

    fn infer_path_type(&self, ep: &syn::ExprPath) -> Option<LocalTypeInfo> {
        if ep.qself.is_some() {
            return None;
        }
        if ep.path.segments.len() == 1 {
            let ident = ep.path.segments[0].ident.to_string();
            if let Some(info) = self
                .fn_stack
                .last()
                .and_then(|ctx| ctx.local_types.get(&ident))
            {
                return Some(info.clone());
            }
            if ident == "self" {
                let self_ty = self.current_self_type()?;
                return Some(LocalTypeInfo {
                    is_non_result: !self.is_result_type_name(self_ty),
                    type_name: Some(self_ty.to_string()),
                });
            }
        }
        let raw_name = ep.path.segments.last()?.ident.to_string();
        self.non_result_ok_type_info(raw_name)
    }

    fn infer_qualified_call_type(&self, penultimate: &str, last: &str) -> Option<LocalTypeInfo> {
        let resolved_ty = if penultimate == "Self" {
            self.current_self_type().map(str::to_string)
        } else if penultimate
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase())
        {
            Some(penultimate.to_string())
        } else {
            None
        };
        if let Some(ty_name) = resolved_ty {
            if let Some(ret_info) = self.lookup_method_return(&ty_name, last) {
                return Some(LocalTypeInfo {
                    type_name: ret_info.concrete_type.clone().or(Some(ty_name)),
                    is_non_result: ret_info.is_non_result,
                });
            }
            if !self.is_result_type_name(&ty_name)
                && (self.has_non_result_ok(&ty_name)
                    || matches!(
                        last,
                        "new"
                            | "default"
                            | "with_capacity"
                            | "init"
                            | "build"
                            | "from"
                            | "open_in_memory"
                    ))
            {
                return Some(LocalTypeInfo {
                    type_name: Some(ty_name),
                    is_non_result: true,
                });
            }
        }
        self.lookup_qualified_fn_return(penultimate, last)
            .map(|ret_info| LocalTypeInfo {
                type_name: ret_info.concrete_type.clone(),
                is_non_result: ret_info.is_non_result,
            })
    }

    fn infer_call_type(&self, ec: &syn::ExprCall) -> Option<LocalTypeInfo> {
        let syn::Expr::Path(ep) = &*ec.func else {
            return None;
        };
        let segs = &ep.path.segments;
        if segs.len() >= 2 {
            let penultimate = segs[segs.len() - 2].ident.to_string();
            let last = segs[segs.len() - 1].ident.to_string();
            if let Some(info) = self.infer_qualified_call_type(&penultimate, &last) {
                return Some(info);
            }
            if penultimate
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase())
            {
                return None;
            }
        }
        let fn_name = segs.last()?.ident.to_string();
        if let Some(ret_info) = self.lookup_fn_return(&fn_name) {
            return Some(LocalTypeInfo {
                type_name: ret_info.concrete_type.clone(),
                is_non_result: ret_info.is_non_result,
            });
        }
        self.non_result_ok_type_info(fn_name)
    }

    fn infer_method_call_type(&self, mc: &syn::ExprMethodCall) -> Option<LocalTypeInfo> {
        let method_name = mc.method.to_string();
        let recv_info = self.infer_expr_type(&mc.receiver)?;
        if method_name == "clone" && mc.args.is_empty() {
            return Some(recv_info);
        }
        let recv_ty = recv_info.type_name.as_deref()?;
        if let Some(ret_info) = self.lookup_method_return(recv_ty, &method_name) {
            return Some(LocalTypeInfo {
                type_name: ret_info.concrete_type.clone(),
                is_non_result: ret_info.is_non_result,
            });
        }
        if method_name == "ok" && self.has_non_result_ok(recv_ty) {
            return Some(LocalTypeInfo {
                type_name: None,
                is_non_result: true,
            });
        }
        None
    }

    pub(super) fn infer_expr_type(&self, expr: &syn::Expr) -> Option<LocalTypeInfo> {
        match expr {
            syn::Expr::Paren(p) => self.infer_expr_type(&p.expr),
            syn::Expr::Group(g) => self.infer_expr_type(&g.expr),
            syn::Expr::Reference(r) => self.infer_expr_type(&r.expr),
            syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => {
                self.infer_expr_type(&u.expr)
            }
            syn::Expr::Await(aw) => self.infer_expr_type(&aw.base),
            syn::Expr::Lit(_)
            | syn::Expr::Tuple(_)
            | syn::Expr::Array(_)
            | syn::Expr::Repeat(_)
            | syn::Expr::Closure(_)
            | syn::Expr::Range(_) => Some(LocalTypeInfo {
                type_name: None,
                is_non_result: true,
            }),
            syn::Expr::Struct(es) => {
                let raw_name = es.path.segments.last()?.ident.to_string();
                let ty_name = if raw_name == "Self" {
                    self.current_self_type()?.to_string()
                } else {
                    raw_name
                };
                Some(LocalTypeInfo {
                    is_non_result: !self.is_result_type_name(&ty_name),
                    type_name: Some(ty_name),
                })
            }
            syn::Expr::Path(ep) => self.infer_path_type(ep),
            syn::Expr::Call(ec) => self.infer_call_type(ec),
            syn::Expr::MethodCall(mc) => self.infer_method_call_type(mc),
            _ => None,
        }
    }

    /// Returns `true` if `mc` is a call to `std::result::Result::ok(self) -> Option<T>`.
    pub(super) fn is_result_ok_call(&self, mc: &syn::ExprMethodCall) -> bool {
        if mc.method != "ok" || !mc.args.is_empty() || mc.turbofish.is_some() {
            return false;
        }
        if let Some(recv_info) = self.infer_expr_type(&mc.receiver) {
            if let Some(ref ty_name) = recv_info.type_name {
                if self.has_non_result_ok(ty_name)
                    || (recv_info.is_non_result && is_builtin_non_result_type(ty_name))
                {
                    return false;
                }
            } else if recv_info.is_non_result {
                return false;
            }
        }
        true
    }

    pub(super) fn expr_ends_in_result_ok(&self, expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::MethodCall(mc) => self.is_result_ok_call(mc),
            syn::Expr::Await(aw) => self.expr_ends_in_result_ok(&aw.base),
            syn::Expr::Reference(r) => self.expr_ends_in_result_ok(&r.expr),
            syn::Expr::Paren(p) => self.expr_ends_in_result_ok(&p.expr),
            syn::Expr::Group(g) => self.expr_ends_in_result_ok(&g.expr),
            _ => false,
        }
    }
}
