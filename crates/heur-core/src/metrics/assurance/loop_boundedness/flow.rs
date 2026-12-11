use super::env::ShadowStack;
use super::key_escape::block_has_break_to_label;

#[derive(Debug, Clone, Copy)]
pub(super) enum Fallthrough {
    Diverges,
    Reaches { progressed: bool },
}

#[derive(Debug, Clone, Copy)]
pub(super) struct FlowOutcome {
    pub(super) fallthrough: Fallthrough,
    pub(super) unprogressed_continue: bool,
    pub(super) saw_progress: bool,
}

impl FlowOutcome {
    fn normal(progressed: bool, saw_progress: bool) -> Self {
        Self {
            fallthrough: Fallthrough::Reaches { progressed },
            unprogressed_continue: false,
            saw_progress,
        }
    }

    fn diverge(unprogressed_continue: bool, saw_progress: bool) -> Self {
        Self {
            fallthrough: Fallthrough::Diverges,
            unprogressed_continue,
            saw_progress,
        }
    }

    pub(super) fn can_fallthrough(&self) -> bool {
        matches!(self.fallthrough, Fallthrough::Reaches { .. })
    }

    pub(super) fn progressed_on_fallthrough(&self) -> bool {
        match self.fallthrough {
            Fallthrough::Reaches { progressed } => progressed,
            Fallthrough::Diverges => true,
        }
    }

    fn join(a: Self, b: Self) -> Self {
        let fallthrough = match (a.fallthrough, b.fallthrough) {
            (Fallthrough::Reaches { progressed: p1 }, Fallthrough::Reaches { progressed: p2 }) => {
                Fallthrough::Reaches {
                    progressed: p1 && p2,
                }
            }
            (Fallthrough::Reaches { progressed }, Fallthrough::Diverges)
            | (Fallthrough::Diverges, Fallthrough::Reaches { progressed }) => {
                Fallthrough::Reaches { progressed }
            }
            (Fallthrough::Diverges, Fallthrough::Diverges) => Fallthrough::Diverges,
        };
        Self {
            fallthrough,
            unprogressed_continue: a.unprogressed_continue || b.unprogressed_continue,
            saw_progress: a.saw_progress || b.saw_progress,
        }
    }
}

#[derive(Clone, Copy)]
struct FlowCtx<'a> {
    loop_depth: usize,
    target_label: Option<&'a str>,
    is_progress: &'a dyn Fn(&syn::Expr, &ShadowStack) -> bool,
}

impl<'a> FlowCtx<'a> {
    fn nested_loop(self) -> Self {
        Self {
            loop_depth: self.loop_depth + 1,
            ..self
        }
    }
}

struct FlowSeqAcc {
    fallthrough: Fallthrough,
    bad_cont: bool,
    saw_progress: bool,
}

impl FlowSeqAcc {
    fn new(initial_prog: bool) -> Self {
        Self {
            fallthrough: Fallthrough::Reaches {
                progressed: initial_prog,
            },
            bad_cont: false,
            saw_progress: false,
        }
    }

    fn can_continue(&self) -> Option<bool> {
        match self.fallthrough {
            Fallthrough::Reaches { progressed } => Some(progressed),
            Fallthrough::Diverges => None,
        }
    }

    fn step(&mut self, out: FlowOutcome) {
        self.bad_cont |= out.unprogressed_continue;
        self.saw_progress |= out.saw_progress;
        self.fallthrough = out.fallthrough;
    }

    fn finish(self) -> FlowOutcome {
        FlowOutcome {
            fallthrough: self.fallthrough,
            unprogressed_continue: self.bad_cont,
            saw_progress: self.saw_progress,
        }
    }
}

fn is_diverging_macro_path(path: &syn::Path) -> bool {
    path.segments.last().is_some_and(|s| {
        matches!(
            s.ident.to_string().as_str(),
            "panic" | "unreachable" | "todo" | "unimplemented" | "bail" | "exit"
        )
    })
}

fn label_matches(label: Option<&syn::Lifetime>, target_label: Option<&str>) -> bool {
    match (label, target_label) {
        (Some(l), Some(t)) => l.ident == t,
        _ => false,
    }
}

pub(super) fn eval_flow_block(
    block: &syn::Block,
    target_label: Option<&str>,
    shadows: &mut ShadowStack,
    is_progress: &dyn Fn(&syn::Expr, &ShadowStack) -> bool,
) -> FlowOutcome {
    let ctx = FlowCtx {
        loop_depth: 0,
        target_label,
        is_progress,
    };
    eval_flow_block_inner(block, false, ctx, shadows)
}

fn eval_flow_block_inner(
    block: &syn::Block,
    initial_prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    shadows.push_scope();
    let mut acc = FlowSeqAcc::new(initial_prog);
    for stmt in &block.stmts {
        let Some(prog) = acc.can_continue() else {
            break;
        };
        acc.step(eval_flow_stmt(stmt, prog, ctx, shadows));
    }
    shadows.pop_scope();
    acc.finish()
}

fn eval_flow_stmt(
    stmt: &syn::Stmt,
    prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    match stmt {
        syn::Stmt::Local(local) => {
            let out = eval_flow_local_init(local.init.as_ref(), prog, ctx, shadows);
            shadows.shadow_pat(&local.pat);
            out
        }
        syn::Stmt::Expr(expr, _) => eval_flow_expr(expr, prog, ctx, shadows),
        syn::Stmt::Macro(m) => {
            if is_diverging_macro_path(&m.mac.path) {
                FlowOutcome::diverge(false, false)
            } else {
                FlowOutcome::normal(prog, false)
            }
        }
        syn::Stmt::Item(_) => FlowOutcome::normal(prog, false),
    }
}

fn eval_flow_local_init(
    init: Option<&syn::LocalInit>,
    prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    let Some(init) = init else {
        return FlowOutcome::normal(prog, false);
    };
    let mut out = eval_flow_expr(&init.expr, prog, ctx, shadows);
    if let Some((_, diverge)) = &init.diverge {
        if out.can_fallthrough() {
            let div_out = eval_flow_expr(diverge, out.progressed_on_fallthrough(), ctx, shadows);
            out.unprogressed_continue |= div_out.unprogressed_continue;
            out.saw_progress |= div_out.saw_progress;
        }
    }
    out
}

fn eval_flow_seq<'a>(
    exprs: impl IntoIterator<Item = &'a syn::Expr>,
    initial_prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    let mut acc = FlowSeqAcc::new(initial_prog);
    for e in exprs {
        let Some(prog) = acc.can_continue() else {
            break;
        };
        acc.step(eval_flow_expr(e, prog, ctx, shadows));
    }
    acc.finish()
}

fn eval_flow_expr(
    expr: &syn::Expr,
    prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    let self_progress = (ctx.is_progress)(expr, shadows);
    let mut out = match expr {
        syn::Expr::Paren(p) => eval_flow_expr(&p.expr, prog, ctx, shadows),
        syn::Expr::Group(g) => eval_flow_expr(&g.expr, prog, ctx, shadows),
        syn::Expr::Block(b) => eval_flow_block_expr(b, prog, ctx, shadows),
        syn::Expr::Unsafe(u) => eval_flow_block_inner(&u.block, prog, ctx, shadows),
        syn::Expr::Continue(c) => {
            let targets_this_loop = (ctx.loop_depth == 0 && c.label.is_none())
                || label_matches(c.label.as_ref(), ctx.target_label);
            FlowOutcome::diverge(targets_this_loop && !prog, false)
        }
        syn::Expr::Break(b) => eval_flow_diverge_val(b.expr.as_deref(), prog, ctx, shadows),
        syn::Expr::Return(r) => eval_flow_diverge_val(r.expr.as_deref(), prog, ctx, shadows),
        syn::Expr::Macro(m) => {
            if is_diverging_macro_path(&m.mac.path) {
                FlowOutcome::diverge(false, false)
            } else {
                FlowOutcome::normal(prog, false)
            }
        }
        syn::Expr::If(e) => eval_flow_if(e, prog, ctx, shadows),
        syn::Expr::Match(m) => eval_flow_match(m, prog, ctx, shadows),
        syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) => {
            eval_flow_short_circuit(bin, prog, ctx, shadows)
        }
        syn::Expr::ForLoop(_) | syn::Expr::While(_) | syn::Expr::Loop(_) => {
            eval_flow_loop_expr(expr, prog, ctx, shadows)
        }
        // Closures and async blocks do not run immediately on construction.
        syn::Expr::Closure(_) | syn::Expr::Async(_) => FlowOutcome::normal(prog, false),
        _ => eval_flow_compound(expr, prog, ctx, shadows),
    };

    if self_progress {
        out.saw_progress = true;
        if let Fallthrough::Reaches { progressed } = &mut out.fallthrough {
            *progressed = true;
        }
    }
    out
}

fn eval_flow_diverge_val(
    val: Option<&syn::Expr>,
    prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    let sub = match val {
        Some(v) => eval_flow_expr(v, prog, ctx, shadows),
        None => FlowOutcome::normal(prog, false),
    };
    FlowOutcome::diverge(sub.unprogressed_continue, sub.saw_progress)
}

fn eval_flow_block_expr(
    b: &syn::ExprBlock,
    prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    let inner = eval_flow_block_inner(&b.block, prog, ctx, shadows);
    let Some(lbl) = &b.label else {
        return inner;
    };
    let lbl_name = lbl.name.ident.to_string();
    if block_has_break_to_label(&b.block, &lbl_name) {
        FlowOutcome::join(inner, FlowOutcome::normal(prog, inner.saw_progress))
    } else {
        inner
    }
}

fn eval_flow_if(
    e: &syn::ExprIf,
    prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    shadows.push_scope();
    let cond_out = eval_flow_expr(&e.cond, prog, ctx, shadows);
    if !cond_out.can_fallthrough() {
        shadows.pop_scope();
        return cond_out;
    }
    let then_out = eval_flow_block_inner(
        &e.then_branch,
        cond_out.progressed_on_fallthrough(),
        ctx,
        shadows,
    );
    shadows.pop_scope();
    let else_out = match &e.else_branch {
        Some((_, else_expr)) => eval_flow_expr(
            else_expr,
            cond_out.progressed_on_fallthrough(),
            ctx,
            shadows,
        ),
        None => FlowOutcome::normal(cond_out.progressed_on_fallthrough(), false),
    };
    let mut joined = FlowOutcome::join(then_out, else_out);
    joined.unprogressed_continue |= cond_out.unprogressed_continue;
    joined.saw_progress |= cond_out.saw_progress;
    joined
}

fn eval_flow_match(
    m: &syn::ExprMatch,
    prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    let scrut_out = eval_flow_expr(&m.expr, prog, ctx, shadows);
    if !scrut_out.can_fallthrough() {
        return scrut_out;
    }
    if m.arms.is_empty() {
        return FlowOutcome::diverge(scrut_out.unprogressed_continue, scrut_out.saw_progress);
    }
    let mut acc: Option<FlowOutcome> = None;
    let base_prog = scrut_out.progressed_on_fallthrough();
    for arm in &m.arms {
        let arm_out = eval_flow_match_arm(arm, base_prog, ctx, shadows);
        acc = Some(match acc {
            None => arm_out,
            Some(prev) => FlowOutcome::join(prev, arm_out),
        });
    }
    let mut res = acc.unwrap_or_else(|| FlowOutcome::diverge(false, false));
    res.unprogressed_continue |= scrut_out.unprogressed_continue;
    res.saw_progress |= scrut_out.saw_progress;
    res
}

fn eval_flow_match_arm(
    arm: &syn::Arm,
    base_prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    shadows.push_scope();
    shadows.shadow_pat(&arm.pat);
    let mut arm_prog = base_prog;
    let mut arm_bad_cont = false;
    let mut arm_saw = false;
    if let Some((_, guard)) = &arm.guard {
        let g_out = eval_flow_expr(guard, arm_prog, ctx, shadows);
        arm_bad_cont |= g_out.unprogressed_continue;
        arm_saw |= g_out.saw_progress;
        if g_out.can_fallthrough() {
            arm_prog = g_out.progressed_on_fallthrough();
        }
    }
    let mut body_out = eval_flow_expr(&arm.body, arm_prog, ctx, shadows);
    shadows.pop_scope();
    body_out.unprogressed_continue |= arm_bad_cont;
    body_out.saw_progress |= arm_saw;
    body_out
}

fn eval_flow_short_circuit(
    bin: &syn::ExprBinary,
    prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    let left_out = eval_flow_expr(&bin.left, prog, ctx, shadows);
    if !left_out.can_fallthrough() {
        return left_out;
    }
    let right_out = eval_flow_expr(
        &bin.right,
        left_out.progressed_on_fallthrough(),
        ctx,
        shadows,
    );
    // Short-circuit RHS is not guaranteed to run on fallthrough.
    FlowOutcome {
        fallthrough: left_out.fallthrough,
        unprogressed_continue: left_out.unprogressed_continue || right_out.unprogressed_continue,
        saw_progress: left_out.saw_progress || right_out.saw_progress,
    }
}

fn eval_flow_loop_expr(
    expr: &syn::Expr,
    prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    let inner_ctx = ctx.nested_loop();
    match expr {
        syn::Expr::ForLoop(fl) => {
            let iter_out = eval_flow_expr(&fl.expr, prog, ctx, shadows);
            if !iter_out.can_fallthrough() {
                return iter_out;
            }
            shadows.push_scope();
            shadows.shadow_pat(&fl.pat);
            let body_out = eval_flow_block_inner(
                &fl.body,
                iter_out.progressed_on_fallthrough(),
                inner_ctx,
                shadows,
            );
            shadows.pop_scope();
            FlowOutcome {
                fallthrough: iter_out.fallthrough,
                unprogressed_continue: iter_out.unprogressed_continue
                    || body_out.unprogressed_continue,
                saw_progress: iter_out.saw_progress || body_out.saw_progress,
            }
        }
        syn::Expr::While(wl) => {
            shadows.push_scope();
            let cond_out = eval_flow_expr(&wl.cond, prog, ctx, shadows);
            if !cond_out.can_fallthrough() {
                shadows.pop_scope();
                return cond_out;
            }
            let body_out = eval_flow_block_inner(
                &wl.body,
                cond_out.progressed_on_fallthrough(),
                inner_ctx,
                shadows,
            );
            shadows.pop_scope();
            FlowOutcome {
                fallthrough: cond_out.fallthrough,
                unprogressed_continue: cond_out.unprogressed_continue
                    || body_out.unprogressed_continue,
                saw_progress: cond_out.saw_progress || body_out.saw_progress,
            }
        }
        syn::Expr::Loop(lp) => {
            let body_out = eval_flow_block_inner(&lp.body, prog, inner_ctx, shadows);
            FlowOutcome {
                fallthrough: Fallthrough::Reaches { progressed: prog },
                unprogressed_continue: body_out.unprogressed_continue,
                saw_progress: body_out.saw_progress,
            }
        }
        _ => FlowOutcome::normal(prog, false),
    }
}

fn eval_flow_compound(
    expr: &syn::Expr,
    prog: bool,
    ctx: FlowCtx<'_>,
    shadows: &mut ShadowStack,
) -> FlowOutcome {
    match expr {
        syn::Expr::Binary(bin) => eval_flow_seq([&*bin.left, &*bin.right], prog, ctx, shadows),
        syn::Expr::Assign(a) => eval_flow_seq([&*a.left, &*a.right], prog, ctx, shadows),
        syn::Expr::Let(l) => {
            let out = eval_flow_expr(&l.expr, prog, ctx, shadows);
            shadows.shadow_pat(&l.pat);
            out
        }
        syn::Expr::Try(t) => eval_flow_expr(&t.expr, prog, ctx, shadows),
        syn::Expr::Unary(u) => eval_flow_expr(&u.expr, prog, ctx, shadows),
        syn::Expr::Reference(r) => eval_flow_expr(&r.expr, prog, ctx, shadows),
        syn::Expr::Cast(c) => eval_flow_expr(&c.expr, prog, ctx, shadows),
        syn::Expr::Field(f) => eval_flow_expr(&f.base, prog, ctx, shadows),
        syn::Expr::Index(idx) => eval_flow_seq([&*idx.expr, &*idx.index], prog, ctx, shadows),
        syn::Expr::Call(c) => eval_flow_seq(
            std::iter::once(&*c.func).chain(c.args.iter()),
            prog,
            ctx,
            shadows,
        ),
        syn::Expr::MethodCall(mc) => eval_flow_seq(
            std::iter::once(&*mc.receiver).chain(mc.args.iter()),
            prog,
            ctx,
            shadows,
        ),
        syn::Expr::Tuple(t) => eval_flow_seq(t.elems.iter(), prog, ctx, shadows),
        syn::Expr::Array(a) => eval_flow_seq(a.elems.iter(), prog, ctx, shadows),
        syn::Expr::Repeat(r) => eval_flow_seq([&*r.expr, &*r.len], prog, ctx, shadows),
        syn::Expr::Struct(s) => eval_flow_seq(
            s.fields.iter().map(|f| &f.expr).chain(s.rest.as_deref()),
            prog,
            ctx,
            shadows,
        ),
        syn::Expr::Range(r) => eval_flow_seq(
            r.start.as_deref().into_iter().chain(r.end.as_deref()),
            prog,
            ctx,
            shadows,
        ),
        _ => FlowOutcome::normal(prog, false),
    }
}
