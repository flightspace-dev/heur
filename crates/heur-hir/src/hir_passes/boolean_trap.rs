//! Observational HIR boolean-trap pass (`BooleanTrapCollect`).

use heur_core::wire::BooleanTrap;
use rustc_hir::{self as hir, def_id::DefId};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintContext, LintStore};
use rustc_middle::ty;
use std::collections::HashSet;

declare_lint! {
    pub BOOLEAN_TRAP_COLLECT,
    Warn,
    "internal marker for literal boolean call observations"
}
pub struct BooleanTrapCollect;
impl_lint_pass!(BooleanTrapCollect => [BOOLEAN_TRAP_COLLECT]);

impl<'tcx> LateLintPass<'tcx> for BooleanTrapCollect {
    fn check_expr(&mut self, cx: &LateContext<'tcx>, expr: &'tcx hir::Expr<'tcx>) {
        if crate::hir::is_from_macro_expansion(expr.span)
            || crate::hir::is_test_context(cx.tcx, expr.hir_id.owner.def_id.to_def_id())
        {
            return;
        }
        let Some((callee, arguments, offset)) = resolve_call_target(cx, expr) else {
            return;
        };
        if !matches!(
            cx.tcx.def_kind(callee),
            hir::def::DefKind::Fn | hir::def::DefKind::AssocFn
        ) || !is_workspace_callee(cx, callee)
            || is_locally_nested_fn(cx.tcx, callee)
        {
            return;
        }
        let names = cx.tcx.fn_arg_idents(callee);
        let has_self = names
            .first()
            .and_then(|n| *n)
            .is_some_and(|n| n.name.as_str() == "self");
        let count = cx
            .tcx
            .fn_sig(callee)
            .instantiate_identity()
            .skip_binder()
            .inputs()
            .len();
        let non_self_params = count.saturating_sub(usize::from(has_self));
        if non_self_params < 2 || is_trivial_wrapper_facade(cx, expr, non_self_params) {
            return;
        }
        record_bool_literal_args(cx, expr, callee, arguments, offset, names, has_self);
    }
}

fn resolve_call_target<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &'tcx hir::Expr<'tcx>,
) -> Option<(DefId, &'tcx [hir::Expr<'tcx>], usize)> {
    match expr.kind {
        hir::ExprKind::Call(callee, args) => {
            let ty::FnDef(id, _) = cx.typeck_results().expr_ty(callee).kind() else {
                return None;
            };
            Some((*id, args, 0))
        }
        hir::ExprKind::MethodCall(_, _, args, _) => {
            let id = cx.typeck_results().type_dependent_def_id(expr.hir_id)?;
            Some((id, args, 1))
        }
        _ => None,
    }
}

fn record_bool_literal_args<'tcx>(
    cx: &LateContext<'tcx>,
    expr: &'tcx hir::Expr<'tcx>,
    callee: DefId,
    arguments: &'tcx [hir::Expr<'tcx>],
    offset: usize,
    names: &[Option<rustc_span::Ident>],
    has_self: bool,
) {
    for (i, arg) in arguments.iter().enumerate() {
        if crate::hir::is_from_macro_expansion(arg.span) {
            continue;
        }
        let hir::ExprKind::Lit(lit) = arg.kind else {
            continue;
        };
        let rustc_ast::LitKind::Bool(value) = lit.node else {
            continue;
        };
        let parameter = names
            .get(i + offset)
            .and_then(|name| name.as_ref())
            .map(|name| name.name.as_str().to_string())
            .unwrap_or_else(|| {
                format!(
                    "argument_{}",
                    (i + offset).saturating_sub(usize::from(has_self)) + 1
                )
            });
        if crate::hir::call_args::has_argument_comment(cx, expr, arguments, i, &parameter) {
            continue;
        }
        let loc = cx.sess().source_map().lookup_char_pos(arg.span.lo());
        let rustc_span::FileName::Real(file) = &loc.file.name else {
            continue;
        };
        let Some(path) = file.local_path() else {
            continue;
        };
        crate::collector::record_boolean_trap(BooleanTrap {
            path: path.to_string_lossy().into_owned(),
            line: loc.line as u32,
            column: loc.col.0 as u32 + 1,
            callee: cx.tcx.def_path_str(callee),
            parameter,
            argument_index: (i + offset).saturating_sub(usize::from(has_self)),
            value,
        });
    }
}

fn is_workspace_callee(cx: &LateContext<'_>, id: DefId) -> bool {
    id.is_local()
        || crate::hir_config::workspace_crates()
            .iter()
            .any(|name| name == cx.tcx.crate_name(id.krate).as_str())
}

fn is_locally_nested_fn(tcx: ty::TyCtxt<'_>, callee: DefId) -> bool {
    let mut current = tcx.opt_parent(callee);
    while let Some(parent) = current {
        if matches!(
            tcx.def_kind(parent),
            hir::def::DefKind::Fn
                | hir::def::DefKind::AssocFn
                | hir::def::DefKind::Closure
                | hir::def::DefKind::Const
                | hir::def::DefKind::AssocConst
                | hir::def::DefKind::AnonConst
                | hir::def::DefKind::Static { .. }
        ) {
            return true;
        }
        current = tcx.opt_parent(parent);
    }
    false
}

fn is_trivial_wrapper_facade<'tcx>(
    cx: &LateContext<'tcx>,
    call_expr: &'tcx hir::Expr<'tcx>,
    callee_non_self_params: usize,
) -> bool {
    let tcx = cx.tcx;
    let owner_def_id = call_expr.hir_id.owner.def_id;
    let body_id = match tcx.hir_node_by_def_id(owner_def_id) {
        hir::Node::Item(item) => match item.kind {
            hir::ItemKind::Fn { body, .. } => body,
            _ => return false,
        },
        hir::Node::ImplItem(ii) => match ii.kind {
            hir::ImplItemKind::Fn(_, body) => body,
            _ => return false,
        },
        hir::Node::TraitItem(ti) => match ti.kind {
            hir::TraitItemKind::Fn(_, hir::TraitFn::Provided(body)) => body,
            _ => return false,
        },
        _ => return false,
    };
    let body = tcx.hir_body(body_id);
    let Some(sole_expr) = unwrap_single_statement_body(body.value) else {
        return false;
    };
    if sole_expr.hir_id != call_expr.hir_id {
        return false;
    }

    let mut param_ids: HashSet<hir::HirId> = HashSet::new();
    let mut owner_has_self = false;
    for (idx, param) in body.params.iter().enumerate() {
        collect_pat_bindings(param.pat, &mut param_ids);
        if idx == 0 {
            if let hir::PatKind::Binding(_, _, ident, _) = param.pat.kind {
                if ident.name.as_str() == "self" {
                    owner_has_self = true;
                }
            }
        }
    }
    let owner_non_self_params = body
        .params
        .len()
        .saturating_sub(usize::from(owner_has_self));
    if owner_non_self_params >= callee_non_self_params {
        return false;
    }

    match call_expr.kind {
        hir::ExprKind::Call(_, args) => args
            .iter()
            .all(|arg| is_bool_literal(arg) || is_forwarded_param(arg, &param_ids)),
        hir::ExprKind::MethodCall(_, receiver, args, _) => {
            is_forwarded_param(receiver, &param_ids)
                && args
                    .iter()
                    .all(|arg| is_bool_literal(arg) || is_forwarded_param(arg, &param_ids))
        }
        _ => false,
    }
}

fn unwrap_single_statement_body<'tcx>(
    mut expr: &'tcx hir::Expr<'tcx>,
) -> Option<&'tcx hir::Expr<'tcx>> {
    loop {
        match expr.kind {
            hir::ExprKind::Block(block, _) => {
                if block.stmts.is_empty() {
                    expr = block.expr?;
                } else if block.stmts.len() == 1 && block.expr.is_none() {
                    match block.stmts[0].kind {
                        hir::StmtKind::Expr(e) | hir::StmtKind::Semi(e) => expr = e,
                        _ => return None,
                    }
                } else {
                    return None;
                }
            }
            hir::ExprKind::Ret(Some(e)) | hir::ExprKind::DropTemps(e) => expr = e,
            hir::ExprKind::Match(scrutinee, _, hir::MatchSource::TryDesugar(_)) => {
                if let hir::ExprKind::Call(_, [inner]) = scrutinee.kind {
                    expr = inner;
                } else {
                    return None;
                }
            }
            hir::ExprKind::Call(..) | hir::ExprKind::MethodCall(..) => return Some(expr),
            _ => return None,
        }
    }
}

fn collect_pat_bindings<'tcx>(pat: &'tcx hir::Pat<'tcx>, out: &mut HashSet<hir::HirId>) {
    match pat.kind {
        hir::PatKind::Binding(_, binding_id, _, subpat) => {
            out.insert(binding_id);
            if let Some(sub) = subpat {
                collect_pat_bindings(sub, out);
            }
        }
        hir::PatKind::Tuple(pats, _) => {
            for p in pats {
                collect_pat_bindings(p, out);
            }
        }
        hir::PatKind::Ref(inner, _, _) => collect_pat_bindings(inner, out),
        hir::PatKind::Struct(_, fields, _) => {
            for f in fields {
                collect_pat_bindings(f.pat, out);
            }
        }
        hir::PatKind::TupleStruct(_, pats, _) => {
            for p in pats {
                collect_pat_bindings(p, out);
            }
        }
        _ => {}
    }
}

fn is_bool_literal(expr: &hir::Expr<'_>) -> bool {
    matches!(
        expr.kind,
        hir::ExprKind::Lit(lit) if matches!(lit.node, rustc_ast::LitKind::Bool(_))
    )
}

fn is_forwarded_param(expr: &hir::Expr<'_>, param_ids: &HashSet<hir::HirId>) -> bool {
    match expr.kind {
        hir::ExprKind::Path(hir::QPath::Resolved(_, path)) => {
            matches!(path.res, hir::def::Res::Local(id) if param_ids.contains(&id))
        }
        hir::ExprKind::AddrOf(_, _, inner)
        | hir::ExprKind::Unary(hir::UnOp::Deref, inner)
        | hir::ExprKind::DropTemps(inner) => is_forwarded_param(inner, param_ids),
        hir::ExprKind::MethodCall(seg, receiver, args, _)
            if args.is_empty()
                && matches!(
                    seg.ident.name.as_str(),
                    "as_ref"
                        | "as_mut"
                        | "as_deref"
                        | "as_str"
                        | "as_path"
                        | "into"
                        | "clone"
                        | "to_owned"
                ) =>
        {
            is_forwarded_param(receiver, param_ids)
        }
        _ => false,
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[BOOLEAN_TRAP_COLLECT]);
    store.register_late_lint_pass(Box::new(|_| Box::new(BooleanTrapCollect)));
}
