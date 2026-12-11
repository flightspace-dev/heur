//! Function-body AST feature extraction (node sequence, match-arm enum tokens,
//! `self.<field>` tokens, and direct/qualified call targets).

use super::{CallKind, CallTarget};
use crate::metrics::semantic::tokenize::tokenize_function;
use quote::ToTokens;
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::Visit;

#[derive(Default)]
pub(super) struct BodyAstFeatures {
    pub(super) match_arm_tokens: BTreeMap<String, Vec<String>>,
    pub(super) ast_nodes: Vec<String>,
    pub(super) self_field_tokens: Vec<String>,
    pub(super) direct_callees: BTreeSet<String>,
    pub(super) qualified_callees: BTreeSet<String>,
    pub(super) call_targets: BTreeSet<CallTarget>,
}

pub(super) fn extract_body_ast_features(body: &str) -> BodyAstFeatures {
    let mut visitor = FeatureVisitor::default();
    if let Ok(block) = syn::parse_str::<syn::Block>(body) {
        visitor.visit_block(&block);
    }
    visitor.0
}

fn is_direct_self(mut expr: &syn::Expr) -> bool {
    loop {
        match expr {
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Group(g) => expr = &g.expr,
            syn::Expr::Reference(r) => expr = &r.expr,
            syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => expr = &u.expr,
            syn::Expr::Path(p) => return p.path.is_ident("self"),
            _ => return false,
        }
    }
}

fn receiver_ident_hint(mut expr: &syn::Expr) -> Option<String> {
    loop {
        match expr {
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Group(g) => expr = &g.expr,
            syn::Expr::Reference(r) => expr = &r.expr,
            syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => expr = &u.expr,
            syn::Expr::Path(p) => return p.path.segments.last().map(|s| s.ident.to_string()),
            syn::Expr::Field(f) => {
                return match &f.member {
                    syn::Member::Named(id) => Some(id.to_string()),
                    syn::Member::Unnamed(_) => None,
                };
            }
            _ => return None,
        }
    }
}

fn expr_root_is_self(mut expr: &syn::Expr) -> bool {
    loop {
        match expr {
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Group(g) => expr = &g.expr,
            syn::Expr::Reference(r) => expr = &r.expr,
            syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => expr = &u.expr,
            syn::Expr::Field(f) => expr = &f.base,
            syn::Expr::Path(p) => return p.path.is_ident("self"),
            _ => return false,
        }
    }
}

struct MatchArmPatterns<'a>(&'a mut BTreeMap<String, Vec<String>>);

impl<'ast> Visit<'ast> for MatchArmPatterns<'_> {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if path.segments.len() >= 2 {
            let prefix = path
                .segments
                .iter()
                .take(path.segments.len() - 1)
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            self.0
                .entry(prefix)
                .or_default()
                .extend(tokenize_function(&path.to_token_stream().to_string()));
        }
    }
}

#[derive(Default)]
struct FeatureVisitor(BodyAstFeatures);

impl<'ast> Visit<'ast> for FeatureVisitor {
    fn visit_local(&mut self, node: &'ast syn::Local) {
        self.0.ast_nodes.push("let".into());
        syn::visit::visit_local(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.0.ast_nodes.push("if".into());
        if node.else_branch.is_some() {
            self.0.ast_nodes.push("else".into());
        }
        syn::visit::visit_expr_if(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.0.ast_nodes.push("match".into());
        for arm in &node.arms {
            MatchArmPatterns(&mut self.0.match_arm_tokens).visit_pat(&arm.pat);
        }
        syn::visit::visit_expr_match(self, node);
    }

    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        self.0.ast_nodes.push("arm".into());
        syn::visit::visit_arm(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.0.ast_nodes.push("for".into());
        syn::visit::visit_expr_for_loop(self, node);
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.0.ast_nodes.push("while".into());
        syn::visit::visit_expr_while(self, node);
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        self.0.ast_nodes.push("loop".into());
        syn::visit::visit_expr_loop(self, node);
    }

    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        self.0.ast_nodes.push("return".into());
        syn::visit::visit_expr_return(self, node);
    }

    fn visit_expr_break(&mut self, node: &'ast syn::ExprBreak) {
        self.0.ast_nodes.push("break".into());
        syn::visit::visit_expr_break(self, node);
    }

    fn visit_expr_continue(&mut self, node: &'ast syn::ExprContinue) {
        self.0.ast_nodes.push("continue".into());
        syn::visit::visit_expr_continue(self, node);
    }

    fn visit_expr_try(&mut self, node: &'ast syn::ExprTry) {
        self.0.ast_nodes.push("try".into());
        syn::visit::visit_expr_try(self, node);
    }

    fn visit_expr_await(&mut self, node: &'ast syn::ExprAwait) {
        self.0.ast_nodes.push("await".into());
        syn::visit::visit_expr_await(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        self.0.ast_nodes.push("closure".into());
        syn::visit::visit_expr_closure(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        self.0.ast_nodes.push("call".into());
        if let syn::Expr::Path(p) = &*node.func {
            let segs: Vec<String> = p
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if let Some(callee) = segs.last().cloned() {
                self.0.direct_callees.insert(callee.clone());
                if segs.len() >= 2 {
                    self.0.qualified_callees.insert(callee.clone());
                    self.0.call_targets.insert(CallTarget {
                        name: callee,
                        kind: CallKind::QualifiedPath(segs[..segs.len() - 1].to_vec()),
                    });
                } else {
                    self.0.call_targets.insert(CallTarget {
                        name: callee,
                        kind: CallKind::Unqualified,
                    });
                }
            }
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.0.ast_nodes.push("mcall".into());
        let method = node.method.to_string();
        self.0.direct_callees.insert(method.clone());
        if !expr_root_is_self(&node.receiver) {
            self.0.qualified_callees.insert(method.clone());
        }
        let kind = if is_direct_self(&node.receiver) {
            CallKind::SelfMethod
        } else {
            CallKind::ReceiverMethod(receiver_ident_hint(&node.receiver))
        };
        self.0
            .call_targets
            .insert(CallTarget { name: method, kind });
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        self.0.ast_nodes.push("struct".into());
        syn::visit::visit_expr_struct(self, node);
    }

    fn visit_expr_tuple(&mut self, node: &'ast syn::ExprTuple) {
        self.0.ast_nodes.push("tuple".into());
        syn::visit::visit_expr_tuple(self, node);
    }

    fn visit_expr_array(&mut self, node: &'ast syn::ExprArray) {
        self.0.ast_nodes.push("array".into());
        syn::visit::visit_expr_array(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        self.0.ast_nodes.push("bin".into());
        syn::visit::visit_expr_binary(self, node);
    }

    fn visit_expr_unary(&mut self, node: &'ast syn::ExprUnary) {
        self.0.ast_nodes.push("un".into());
        syn::visit::visit_expr_unary(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.0.ast_nodes.push("assign".into());
        syn::visit::visit_expr_assign(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        self.0.ast_nodes.push("field".into());
        if expr_root_is_self(&node.base) {
            if let syn::Member::Named(ident) = &node.member {
                self.0
                    .self_field_tokens
                    .extend(tokenize_function(&ident.to_string()));
            }
        }
        syn::visit::visit_expr_field(self, node);
    }

    fn visit_expr_index(&mut self, node: &'ast syn::ExprIndex) {
        self.0.ast_nodes.push("index".into());
        syn::visit::visit_expr_index(self, node);
    }

    fn visit_expr_cast(&mut self, node: &'ast syn::ExprCast) {
        self.0.ast_nodes.push("cast".into());
        syn::visit::visit_expr_cast(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        self.0.ast_nodes.push("macro".into());
        syn::visit::visit_expr_macro(self, node);
    }

    fn visit_expr_async(&mut self, node: &'ast syn::ExprAsync) {
        self.0.ast_nodes.push("async".into());
        syn::visit::visit_expr_async(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.0.ast_nodes.push("unsafe".into());
        syn::visit::visit_expr_unsafe(self, node);
    }
}
