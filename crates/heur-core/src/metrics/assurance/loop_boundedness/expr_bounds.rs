use syn::visit::Visit;

use super::env::receiver_key;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StepDirection {
    Increasing,
    Decreasing,
    Either,
}

pub(super) fn unwrap_parens(mut expr: &syn::Expr) -> &syn::Expr {
    loop {
        match expr {
            syn::Expr::Paren(p) => expr = &p.expr,
            syn::Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

pub(super) fn split_conjuncts(expr: &syn::Expr) -> Vec<&syn::Expr> {
    let mut out = Vec::new();
    fn collect<'a>(expr: &'a syn::Expr, out: &mut Vec<&'a syn::Expr>) {
        let e = unwrap_parens(expr);
        if let syn::Expr::Binary(bin) = e {
            if matches!(bin.op, syn::BinOp::And(_)) {
                collect(&bin.left, out);
                collect(&bin.right, out);
                return;
            }
        }
        out.push(e);
    }
    collect(expr, &mut out);
    out
}

pub(super) fn split_disjuncts(expr: &syn::Expr) -> Vec<&syn::Expr> {
    let mut out = Vec::new();
    fn collect<'a>(expr: &'a syn::Expr, out: &mut Vec<&'a syn::Expr>) {
        let e = unwrap_parens(expr);
        if let syn::Expr::Binary(bin) = e {
            if matches!(bin.op, syn::BinOp::Or(_)) {
                collect(&bin.left, out);
                collect(&bin.right, out);
                return;
            }
        }
        out.push(e);
    }
    collect(expr, &mut out);
    out
}

pub(super) fn expr_contains_await(expr: &syn::Expr) -> bool {
    struct AwaitFinder(bool);
    impl<'ast> Visit<'ast> for AwaitFinder {
        fn visit_expr_await(&mut self, _i: &'ast syn::ExprAwait) {
            self.0 = true;
        }
    }
    let mut f = AwaitFinder(false);
    f.visit_expr(expr);
    f.0
}

pub(super) fn is_stream_or_channel(expr: &syn::Expr) -> bool {
    match unwrap_parens(expr) {
        syn::Expr::Let(expr_let) => is_stream_or_channel(&expr_let.expr),
        syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) => {
            is_stream_or_channel(&bin.left) || is_stream_or_channel(&bin.right)
        }
        syn::Expr::Try(t) => is_stream_or_channel(&t.expr),
        syn::Expr::MethodCall(mc) => {
            let name = mc.method.to_string();
            if matches!(name.as_str(), "recv" | "try_recv" | "poll_next" | "poll") {
                return true;
            }
            is_stream_or_channel(&mc.receiver)
        }
        syn::Expr::Await(expr_await) => {
            if let syn::Expr::MethodCall(mc) = unwrap_parens(&expr_await.base) {
                if matches!(
                    mc.method.to_string().as_str(),
                    "next" | "recv" | "try_next" | "poll_next"
                ) {
                    return true;
                }
            }
            is_stream_or_channel(&expr_await.base)
        }
        _ => false,
    }
}

fn is_clock_expr(expr: &syn::Expr) -> bool {
    match unwrap_parens(expr) {
        syn::Expr::MethodCall(mc) => mc.method == "elapsed",
        syn::Expr::Call(call) => {
            let syn::Expr::Path(p) = unwrap_parens(&call.func) else {
                return false;
            };
            let segs: Vec<String> = p
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if segs.len() < 2 {
                return false;
            }
            let last = segs[segs.len() - 1].as_str();
            let prev = segs[segs.len() - 2].as_str();
            last == "now" && matches!(prev, "Instant" | "SystemTime" | "Clock" | "Monotonic")
        }
        _ => false,
    }
}

/// True for a `while` condition conjunct that bounds execution by a deadline/timeout:
/// `Instant::now() < deadline`, `start.elapsed() <= timeout`, `deadline > Instant::now()`,
/// or `let Some(_) = deadline.checked_duration_since(Instant::now())`.
pub(super) fn is_while_deadline_bound(expr: &syn::Expr) -> bool {
    match unwrap_parens(expr) {
        syn::Expr::Binary(bin) => match bin.op {
            syn::BinOp::Lt(_) | syn::BinOp::Le(_) => is_clock_expr(&bin.left),
            syn::BinOp::Gt(_) | syn::BinOp::Ge(_) => is_clock_expr(&bin.right),
            _ => false,
        },
        syn::Expr::Let(expr_let) => {
            if let syn::Expr::MethodCall(mc) = unwrap_parens(&expr_let.expr) {
                if mc.method == "checked_duration_since" && mc.args.iter().any(is_clock_expr) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

/// True for a bare `loop` break guard indicating deadline expiry:
/// `start.elapsed() >= timeout`, `Instant::now() >= deadline`, `deadline <= Instant::now()`.
pub(super) fn is_break_deadline_expiry(expr: &syn::Expr) -> bool {
    split_disjuncts(expr)
        .into_iter()
        .any(|disj| match unwrap_parens(disj) {
            syn::Expr::Binary(bin) => match bin.op {
                syn::BinOp::Ge(_) | syn::BinOp::Gt(_) => is_clock_expr(&bin.left),
                syn::BinOp::Le(_) | syn::BinOp::Lt(_) => is_clock_expr(&bin.right),
                _ => false,
            },
            syn::Expr::MethodCall(mc) => {
                mc.method == "is_none"
                    && matches!(
                        unwrap_parens(&mc.receiver),
                        syn::Expr::MethodCall(inner)
                            if inner.method == "checked_duration_since"
                                && inner.args.iter().any(is_clock_expr)
                    )
            }
            _ => false,
        })
}

/// Extract an induction variable identifier from an expression like `i` or `i + 1`.
fn extract_index_var(expr: &syn::Expr) -> Option<String> {
    match unwrap_parens(expr) {
        syn::Expr::Path(p) => p.path.get_ident().map(|id| id.to_string()),
        syn::Expr::Binary(bin) if matches!(bin.op, syn::BinOp::Add(_) | syn::BinOp::Sub(_)) => {
            if let syn::Expr::Path(p) = unwrap_parens(&bin.left) {
                if let Some(id) = p.path.get_ident() {
                    return Some(id.to_string());
                }
            }
            None
        }
        _ => None,
    }
}

pub(super) struct CounterBound<'a> {
    pub(super) ident: String,
    pub(super) dir: StepDirection,
    pub(super) bound_expr: &'a syn::Expr,
}

fn push_bound<'a>(
    out: &mut Vec<CounterBound<'a>>,
    candidate: &'a syn::Expr,
    dir: StepDirection,
    bound_expr: &'a syn::Expr,
) {
    if let Some(ident) = extract_index_var(candidate) {
        out.push(CounterBound {
            ident,
            dir,
            bound_expr,
        });
    }
}

pub(super) fn extract_counter_bounds(expr: &syn::Expr) -> Vec<CounterBound<'_>> {
    let syn::Expr::Binary(bin) = unwrap_parens(expr) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match bin.op {
        syn::BinOp::Lt(_) | syn::BinOp::Le(_) => {
            push_bound(&mut out, &bin.left, StepDirection::Increasing, &bin.right);
            push_bound(&mut out, &bin.right, StepDirection::Decreasing, &bin.left);
        }
        syn::BinOp::Gt(_) | syn::BinOp::Ge(_) => {
            push_bound(&mut out, &bin.left, StepDirection::Decreasing, &bin.right);
            push_bound(&mut out, &bin.right, StepDirection::Increasing, &bin.left);
        }
        syn::BinOp::Ne(_) => {
            push_bound(&mut out, &bin.left, StepDirection::Either, &bin.right);
            push_bound(&mut out, &bin.right, StepDirection::Either, &bin.left);
        }
        _ => {}
    }
    out
}

pub(super) fn extract_counter_ident(expr: &syn::Expr) -> Option<String> {
    extract_counter_bounds(expr)
        .into_iter()
        .next()
        .map(|b| b.ident)
}

pub(super) fn is_zero_literal(expr: &syn::Expr) -> bool {
    match unwrap_parens(expr) {
        syn::Expr::Lit(lit) => match &lit.lit {
            syn::Lit::Int(int) => int.base10_parse::<u128>().ok() == Some(0),
            _ => false,
        },
        _ => false,
    }
}

pub(super) fn is_unit_or_zero_literal(expr: &syn::Expr) -> bool {
    match unwrap_parens(expr) {
        syn::Expr::Lit(lit) => match &lit.lit {
            syn::Lit::Int(int) => matches!(int.base10_parse::<u128>().ok(), Some(0 | 1)),
            _ => false,
        },
        _ => false,
    }
}

pub(super) fn is_positive_step_rhs(expr: &syn::Expr) -> bool {
    match unwrap_parens(expr) {
        syn::Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => false,
        other => !is_zero_literal(other),
    }
}

pub(super) fn expr_steps_ident_in_method(
    expr: &syn::Expr,
    ident: &str,
    dir: StepDirection,
) -> bool {
    match unwrap_parens(expr) {
        syn::Expr::Try(t) => expr_steps_ident_in_method(&t.expr, ident, dir),
        syn::Expr::MethodCall(mc) => method_call_steps_ident(mc, ident, dir),
        syn::Expr::Binary(bin) => binary_expr_steps_ident(bin, ident, dir),
        _ => false,
    }
}

fn method_call_steps_ident(mc: &syn::ExprMethodCall, ident: &str, dir: StepDirection) -> bool {
    let name = mc.method.to_string();
    // Unwrap option/result adapters like `.unwrap_or(...)`, `.unwrap()`, `.expect(...)`
    if matches!(
        name.as_str(),
        "unwrap" | "expect" | "unwrap_or" | "unwrap_or_else" | "unwrap_or_default"
    ) {
        return expr_steps_ident_in_method(&mc.receiver, ident, dir);
    }
    let recv_is_ident = matches!(
        unwrap_parens(&mc.receiver),
        syn::Expr::Path(p) if p.path.is_ident(ident)
    );
    if !recv_is_ident || !mc.args.first().is_some_and(is_positive_step_rhs) {
        return false;
    }
    match dir {
        StepDirection::Increasing => matches!(
            name.as_str(),
            "checked_add" | "saturating_add" | "wrapping_add"
        ),
        StepDirection::Decreasing => matches!(
            name.as_str(),
            "checked_sub" | "saturating_sub" | "wrapping_sub"
        ),
        StepDirection::Either => matches!(
            name.as_str(),
            "checked_add"
                | "saturating_add"
                | "wrapping_add"
                | "checked_sub"
                | "saturating_sub"
                | "wrapping_sub"
        ),
    }
}

pub(super) enum StepOpKind {
    Add,
    Sub,
    Mul,
    Div,
    Shl,
    Shr,
}

pub(super) fn step_op_matches_rhs(dir: StepDirection, op: StepOpKind, rhs: &syn::Expr) -> bool {
    match (dir, op) {
        (StepDirection::Increasing | StepDirection::Either, StepOpKind::Add | StepOpKind::Shl)
        | (StepDirection::Decreasing | StepDirection::Either, StepOpKind::Sub | StepOpKind::Shr) => {
            is_positive_step_rhs(rhs)
        }
        (StepDirection::Increasing | StepDirection::Either, StepOpKind::Mul)
        | (StepDirection::Decreasing | StepDirection::Either, StepOpKind::Div) => {
            !is_unit_or_zero_literal(rhs)
        }
        _ => false,
    }
}

fn binary_expr_steps_ident(bin: &syn::ExprBinary, ident: &str, dir: StepDirection) -> bool {
    let left_is_ident = matches!(
        unwrap_parens(&bin.left),
        syn::Expr::Path(p) if p.path.is_ident(ident)
    );
    if !left_is_ident {
        return false;
    }
    let kind = match bin.op {
        syn::BinOp::Add(_) => StepOpKind::Add,
        syn::BinOp::Sub(_) => StepOpKind::Sub,
        syn::BinOp::Mul(_) => StepOpKind::Mul,
        syn::BinOp::Div(_) => StepOpKind::Div,
        syn::BinOp::Shl(_) => StepOpKind::Shl,
        syn::BinOp::Shr(_) => StepOpKind::Shr,
        _ => return false,
    };
    step_op_matches_rhs(dir, kind, &bin.right)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BoundArgPass {
    ByValueAllowed,
    MustFlag,
}

pub(super) struct BoundKey {
    pub(super) key: String,
    pub(super) arg_pass: BoundArgPass,
}

struct BoundKeyCollector<'a> {
    counter_ident: &'a str,
    keys: Vec<BoundKey>,
}

impl BoundKeyCollector<'_> {
    fn push_key(&mut self, key: String, arg_pass: BoundArgPass) {
        if key == self.counter_ident {
            return;
        }
        if let Some(existing) = self.keys.iter_mut().find(|k| k.key == key) {
            if arg_pass == BoundArgPass::MustFlag {
                existing.arg_pass = BoundArgPass::MustFlag;
            }
        } else {
            self.keys.push(BoundKey { key, arg_pass });
        }
    }
}

impl<'ast> Visit<'ast> for BoundKeyCollector<'_> {
    fn visit_expr(&mut self, i: &'ast syn::Expr) {
        match unwrap_parens(i) {
            syn::Expr::Path(_) => {
                if let Some(key) = receiver_key(i) {
                    self.push_key(key, BoundArgPass::ByValueAllowed);
                }
                return;
            }
            syn::Expr::Field(_)
            | syn::Expr::Unary(syn::ExprUnary {
                op: syn::UnOp::Deref(_),
                ..
            }) => {
                if let Some(key) = receiver_key(i) {
                    self.push_key(key, BoundArgPass::MustFlag);
                }
                return;
            }
            syn::Expr::MethodCall(mc) => {
                if let Some(key) = receiver_key(&mc.receiver) {
                    self.push_key(key, BoundArgPass::MustFlag);
                } else {
                    self.visit_expr(&mc.receiver);
                }
                for arg in &mc.args {
                    self.visit_expr(arg);
                }
                return;
            }
            _ => {}
        }
        syn::visit::visit_expr(self, i);
    }
}

pub(super) fn extract_bound_target_keys(expr: &syn::Expr, counter_ident: &str) -> Vec<BoundKey> {
    let mut collector = BoundKeyCollector {
        counter_ident,
        keys: Vec::new(),
    };
    collector.visit_expr(expr);
    collector.keys
}
