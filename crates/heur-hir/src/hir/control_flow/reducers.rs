//! Pure structural reducers over the compiler-independent [`StructuralExpr`]
//! mirror of HIR control flow.

use super::{StructuralBlock, StructuralExpr, StructuralStmt};

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct StructuralCounts {
    pub(super) assertions: usize,
    pub(super) question_marks: usize,
    pub(super) unwrap_expect: usize,
}

pub(super) fn nesting_depth(block: &StructuralBlock) -> usize {
    nesting_depth_roots(block.expression_children())
}

pub(super) fn nesting_depth_roots<'a>(roots: impl Iterator<Item = &'a StructuralExpr>) -> usize {
    let mut max_depth = 0;
    for root in roots {
        nesting_visit_expr(root, 0, &mut max_depth);
    }
    max_depth
}

fn else_if_continuation(expr: &StructuralExpr) -> Option<&StructuralExpr> {
    match expr {
        StructuralExpr::If {
            source_level: true, ..
        } => Some(expr),
        StructuralExpr::Block(block) => {
            let only_expr = match (block.statements.as_slice(), block.tail.as_deref()) {
                ([], Some(tail)) => Some(tail),
                ([StructuralStmt::Expr(expr)], None) => Some(expr),
                _ => None,
            };
            only_expr.filter(|expr| {
                matches!(
                    expr,
                    StructuralExpr::If {
                        source_level: true,
                        ..
                    }
                )
            })
        }
        _ => None,
    }
}

fn nesting_visit_expr(expr: &StructuralExpr, depth: usize, max: &mut usize) {
    *max = (*max).max(depth);
    match expr {
        StructuralExpr::If {
            then_expr,
            else_expr,
            source_level,
            ..
        } => {
            let child_depth = depth + usize::from(*source_level);
            nesting_visit_expr(then_expr, child_depth, max);
            if let Some(else_expr) = else_expr {
                // An `else if` is a direct `if` in current HIR; a block
                // containing only that `if` is equivalent here.
                // Both continue this decision at the same depth.
                let next_if = (*source_level)
                    .then(|| else_if_continuation(else_expr))
                    .flatten();
                if let Some(next_if) = next_if {
                    nesting_visit_expr(next_if, depth, max);
                } else {
                    nesting_visit_expr(else_expr, child_depth, max);
                }
            }
        }
        StructuralExpr::Match {
            arms, source_level, ..
        } => {
            let child_depth = depth + usize::from(*source_level);
            for arm in arms {
                nesting_visit_expr(&arm.body, child_depth, max);
            }
        }
        StructuralExpr::Loop(body, source_level) => {
            nesting_visit_block(body, depth + usize::from(*source_level), max);
        }
        // A source block groups expressions; it is not another control
        // decision. Counting it made `if { if { ... } }` advance twice
        // per written `if` and rendered the emitted depth claim false.
        StructuralExpr::Block(body) => nesting_visit_block(body, depth, max),
        _ => {}
    }
}

fn nesting_visit_block(block: &StructuralBlock, depth: usize, max: &mut usize) {
    for expr in block.expression_children() {
        nesting_visit_expr(expr, depth, max);
    }
}

pub(super) fn explicit_returns(block: &StructuralBlock) -> usize {
    let mut count = 0;
    returns_visit_block(block, &mut count);
    count
}

fn returns_visit_expr(expr: &StructuralExpr, count: &mut usize) {
    if matches!(expr, StructuralExpr::Return(Some(_))) {
        *count += 1;
    }
    match expr {
        StructuralExpr::If {
            condition,
            then_expr,
            else_expr,
            ..
        } => {
            returns_visit_expr(condition, count);
            returns_visit_expr(then_expr, count);
            if let Some(else_expr) = else_expr {
                returns_visit_expr(else_expr, count);
            }
        }
        StructuralExpr::Match {
            scrutinee, arms, ..
        } => {
            returns_visit_expr(scrutinee, count);
            for arm in arms {
                returns_visit_expr(&arm.body, count);
            }
        }
        StructuralExpr::Loop(body, _) | StructuralExpr::Block(body) => {
            returns_visit_block(body, count);
        }
        StructuralExpr::Call {
            callee: func, args, ..
        }
        | StructuralExpr::MethodCall {
            receiver: func,
            args,
            ..
        } => {
            returns_visit_expr(func, count);
            for arg in args {
                returns_visit_expr(arg, count);
            }
        }
        _ => {}
    }
}

fn returns_visit_block(block: &StructuralBlock, count: &mut usize) {
    for expr in block.expression_children() {
        returns_visit_expr(expr, count);
    }
}

pub(super) fn statement_count(expr: &StructuralExpr) -> usize {
    match expr {
        StructuralExpr::Block(block) | StructuralExpr::Loop(block, _) => {
            statement_count_block(block)
        }
        StructuralExpr::If {
            condition,
            then_expr,
            else_expr,
            ..
        } => {
            statement_count(condition)
                + statement_count(then_expr)
                + else_expr.as_deref().map(statement_count).unwrap_or(0)
        }
        StructuralExpr::Match {
            scrutinee, arms, ..
        } => {
            statement_count(scrutinee)
                + arms
                    .iter()
                    .map(|arm| statement_count(&arm.body))
                    .sum::<usize>()
        }
        _ => 0,
    }
}

fn statement_count_block(block: &StructuralBlock) -> usize {
    block.statements.len()
        + block
            .statements
            .iter()
            .filter_map(|stmt| match stmt {
                StructuralStmt::Expr(expr) | StructuralStmt::LetInit(expr) => {
                    Some(statement_count(expr))
                }
                StructuralStmt::Other => None,
            })
            .sum::<usize>()
        + block.tail.as_deref().map(statement_count).unwrap_or(0)
}

pub(super) fn structural_counts(expr: &StructuralExpr) -> StructuralCounts {
    let mut counts = StructuralCounts::default();
    counts_visit_expr(expr, &mut counts);
    counts
}

fn counts_visit_block(block: &StructuralBlock, counts: &mut StructuralCounts) {
    for expr in block.expression_children() {
        counts_visit_expr(expr, counts);
    }
}

fn counts_visit_expr(expr: &StructuralExpr, counts: &mut StructuralCounts) {
    match expr {
        StructuralExpr::Call {
            assertion,
            callee,
            args,
        } => {
            counts.assertions += usize::from(*assertion);
            counts_visit_expr(callee, counts);
            for arg in args {
                counts_visit_expr(arg, counts);
            }
        }
        StructuralExpr::MethodCall {
            unwrap_or_expect,
            receiver,
            args,
        } => {
            counts.unwrap_expect += usize::from(*unwrap_or_expect);
            counts_visit_expr(receiver, counts);
            for arg in args {
                counts_visit_expr(arg, counts);
            }
        }
        StructuralExpr::Block(block) | StructuralExpr::Loop(block, _) => {
            counts_visit_block(block, counts);
        }
        StructuralExpr::If {
            condition,
            then_expr,
            else_expr,
            ..
        } => {
            counts_visit_expr(condition, counts);
            counts_visit_expr(then_expr, counts);
            if let Some(else_expr) = else_expr {
                counts_visit_expr(else_expr, counts);
            }
        }
        StructuralExpr::Match {
            scrutinee,
            arms,
            try_desugar,
            ..
        } => {
            counts.question_marks += usize::from(*try_desugar);
            counts_visit_expr(scrutinee, counts);
            for arm in arms {
                if let Some(guard) = &arm.guard {
                    counts_visit_expr(guard, counts);
                }
                counts_visit_expr(&arm.body, counts);
            }
        }
        StructuralExpr::Return(Some(value)) => counts_visit_expr(value, counts),
        StructuralExpr::Binary { lhs, rhs, .. } => {
            counts_visit_expr(lhs, counts);
            counts_visit_expr(rhs, counts);
        }
        StructuralExpr::Return(None) | StructuralExpr::Leaf => {}
    }
}

pub(super) fn cyclomatic_complexity(root: &StructuralExpr) -> usize {
    let mut n = 1usize;
    cyclomatic_visit_expr(root, &mut n);
    n
}

fn cyclomatic_visit_expr(expr: &StructuralExpr, count: &mut usize) {
    match expr {
        StructuralExpr::If {
            condition,
            then_expr,
            else_expr,
            ..
        } => {
            *count += 1;
            cyclomatic_visit_expr(condition, count);
            cyclomatic_visit_expr(then_expr, count);
            if let Some(e) = else_expr {
                cyclomatic_visit_expr(e, count);
            }
        }
        StructuralExpr::Match {
            scrutinee,
            arms,
            try_desugar,
            ..
        } => {
            // `?` propagation is not a programmer-visible branch, so
            // exclude it to keep CC aligned with syntactic decisions.
            if !try_desugar && !arms.is_empty() {
                *count += arms.len().saturating_sub(1);
            }
            cyclomatic_visit_expr(scrutinee, count);
            for arm in arms {
                if let Some(guard) = &arm.guard {
                    cyclomatic_visit_expr(guard, count);
                }
                cyclomatic_visit_expr(&arm.body, count);
            }
        }
        StructuralExpr::Loop(b, _) => {
            *count += 1;
            cyclomatic_visit_block(b, count);
        }
        StructuralExpr::Binary {
            short_circuit,
            lhs,
            rhs,
            ..
        } => {
            if *short_circuit {
                *count += 1;
            }
            cyclomatic_visit_expr(lhs, count);
            cyclomatic_visit_expr(rhs, count);
        }
        StructuralExpr::Block(b) => cyclomatic_visit_block(b, count),
        StructuralExpr::Call { callee, args, .. } => {
            cyclomatic_visit_expr(callee, count);
            for a in args {
                cyclomatic_visit_expr(a, count);
            }
        }
        StructuralExpr::MethodCall { receiver, args, .. } => {
            cyclomatic_visit_expr(receiver, count);
            for a in args {
                cyclomatic_visit_expr(a, count);
            }
        }
        StructuralExpr::Return(Some(e)) => cyclomatic_visit_expr(e, count),
        _ => {}
    }
}

fn cyclomatic_visit_block(block: &StructuralBlock, count: &mut usize) {
    for expr in block.expression_children() {
        cyclomatic_visit_expr(expr, count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hir::control_flow::StructuralArm;

    fn block(expressions: Vec<StructuralExpr>) -> StructuralBlock {
        StructuralBlock {
            statements: expressions.into_iter().map(StructuralStmt::Expr).collect(),
            tail: None,
        }
    }

    fn call(assertion: bool, args: Vec<StructuralExpr>) -> StructuralExpr {
        StructuralExpr::Call {
            assertion,
            callee: Box::new(StructuralExpr::Leaf),
            args,
        }
    }

    fn method(unwrap_or_expect: bool, receiver: StructuralExpr) -> StructuralExpr {
        StructuralExpr::MethodCall {
            unwrap_or_expect,
            receiver: Box::new(receiver),
            args: vec![],
        }
    }

    fn source_if(then_expr: StructuralExpr) -> StructuralExpr {
        StructuralExpr::If {
            condition: Box::new(StructuralExpr::Leaf),
            then_expr: Box::new(then_expr),
            else_expr: None,
            source_level: true,
        }
    }

    #[test]
    fn nesting_depth_counts_control_construct_boundaries() {
        let tree = block(vec![source_if(StructuralExpr::Loop(
            block(vec![StructuralExpr::Match {
                scrutinee: Box::new(StructuralExpr::Leaf),
                arms: vec![StructuralArm {
                    guard: None,
                    body: source_if(StructuralExpr::Leaf),
                }],
                try_desugar: false,
                source_level: true,
            }]),
            true,
        ))]);
        assert_eq!(nesting_depth(&tree), 4);
    }

    #[test]
    fn source_blocks_do_not_double_nesting_depth() {
        fn nested_ifs(remaining: usize) -> StructuralExpr {
            if remaining == 0 {
                StructuralExpr::Leaf
            } else {
                source_if(StructuralExpr::Block(block(vec![nested_ifs(
                    remaining - 1,
                )])))
            }
        }

        let tree = block(vec![nested_ifs(6)]);
        assert_eq!(nesting_depth(&tree), 6);
    }

    #[test]
    fn else_if_chain_shares_one_depth_but_else_siblings_do_not() {
        let next_if = source_if(StructuralExpr::Leaf);
        let chain = StructuralExpr::If {
            condition: Box::new(StructuralExpr::Leaf),
            then_expr: Box::new(StructuralExpr::Leaf),
            else_expr: Some(Box::new(StructuralExpr::Block(StructuralBlock {
                statements: vec![],
                tail: Some(Box::new(next_if)),
            }))),
            source_level: true,
        };
        assert_eq!(nesting_depth_roots(std::iter::once(&chain)), 1);
        assert_eq!(nesting_depth(&block(vec![chain])), 1);

        let semicolon_only = StructuralExpr::If {
            condition: Box::new(StructuralExpr::Leaf),
            then_expr: Box::new(StructuralExpr::Leaf),
            else_expr: Some(Box::new(StructuralExpr::Block(StructuralBlock {
                statements: vec![StructuralStmt::Expr(source_if(StructuralExpr::Leaf))],
                tail: None,
            }))),
            source_level: true,
        };
        assert_eq!(nesting_depth(&block(vec![semicolon_only])), 1);

        let nested_else = StructuralExpr::If {
            condition: Box::new(StructuralExpr::Leaf),
            then_expr: Box::new(StructuralExpr::Leaf),
            else_expr: Some(Box::new(StructuralExpr::Block(StructuralBlock {
                statements: vec![StructuralStmt::Other],
                tail: Some(Box::new(source_if(StructuralExpr::Leaf))),
            }))),
            source_level: true,
        };
        assert_eq!(nesting_depth(&block(vec![nested_else])), 2);
    }

    #[test]
    fn lowered_loop_wrappers_do_not_add_source_levels() {
        let while_tree = block(vec![StructuralExpr::Loop(
            block(vec![StructuralExpr::If {
                condition: Box::new(StructuralExpr::Leaf),
                then_expr: Box::new(StructuralExpr::Block(block(vec![]))),
                else_expr: Some(Box::new(StructuralExpr::Leaf)),
                source_level: false,
            }]),
            true,
        )]);
        assert_eq!(nesting_depth(&while_tree), 1);

        let lowered_for = StructuralExpr::Match {
            scrutinee: Box::new(StructuralExpr::Leaf),
            arms: vec![StructuralArm {
                guard: None,
                body: StructuralExpr::Loop(
                    block(vec![StructuralExpr::Match {
                        scrutinee: Box::new(StructuralExpr::Leaf),
                        arms: vec![StructuralArm {
                            guard: None,
                            body: source_if(source_if(source_if(StructuralExpr::Leaf))),
                        }],
                        try_desugar: false,
                        source_level: false,
                    }]),
                    true,
                ),
            }],
            try_desugar: false,
            source_level: false,
        };
        assert_eq!(nesting_depth(&block(vec![lowered_for])), 4);
    }

    #[test]
    fn generated_await_try_and_format_wrappers_do_not_add_source_levels() {
        let generated_match = |body| StructuralExpr::Match {
            scrutinee: Box::new(StructuralExpr::Leaf),
            arms: vec![StructuralArm { guard: None, body }],
            try_desugar: false,
            source_level: false,
        };
        let await_tree = generated_match(StructuralExpr::Loop(
            block(vec![generated_match(source_if(StructuralExpr::Leaf))]),
            false,
        ));
        assert_eq!(nesting_depth(&block(vec![await_tree])), 1);
        assert_eq!(
            nesting_depth(&block(vec![generated_match(source_if(
                StructuralExpr::Leaf
            ))])),
            1
        );
        assert_eq!(
            nesting_depth(&block(vec![StructuralExpr::Loop(
                block(vec![source_if(StructuralExpr::Leaf)]),
                true
            )])),
            2
        );
    }

    #[test]
    fn a_body_whose_only_depth_came_from_a_macro_is_depth_zero() {
        let macro_call_site = StructuralExpr::Call {
            assertion: false,
            callee: Box::new(StructuralExpr::Leaf),
            args: Vec::new(),
        };
        let tree = block(vec![macro_call_site]);
        assert_eq!(
            nesting_depth(&tree),
            0,
            "a macro invocation is one source expression, not a control-flow tree"
        );
    }

    #[test]
    fn burden_and_error_contract_counters_distinguish_sites() {
        let question_mark = StructuralExpr::Match {
            scrutinee: Box::new(method(true, StructuralExpr::Leaf)),
            arms: vec![StructuralArm {
                guard: None,
                body: call(true, vec![method(true, StructuralExpr::Leaf)]),
            }],
            try_desugar: true,
            source_level: true,
        };
        let root = StructuralExpr::Block(block(vec![question_mark]));
        assert_eq!(
            structural_counts(&root),
            StructuralCounts {
                assertions: 1,
                question_marks: 1,
                unwrap_expect: 2,
            }
        );
    }

    #[test]
    fn statement_return_and_cyclomatic_counts_pin_shape() {
        let conditional = StructuralExpr::If {
            condition: Box::new(StructuralExpr::Binary {
                short_circuit: true,
                counter_bound: false,
                lhs: Box::new(StructuralExpr::Leaf),
                rhs: Box::new(StructuralExpr::Leaf),
            }),
            then_expr: Box::new(StructuralExpr::Return(Some(Box::new(StructuralExpr::Leaf)))),
            else_expr: Some(Box::new(StructuralExpr::Match {
                scrutinee: Box::new(StructuralExpr::Leaf),
                arms: vec![
                    StructuralArm {
                        guard: None,
                        body: StructuralExpr::Leaf,
                    },
                    StructuralArm {
                        guard: None,
                        body: StructuralExpr::Leaf,
                    },
                ],
                try_desugar: false,
                source_level: true,
            })),
            source_level: true,
        };
        let body = StructuralExpr::Block(StructuralBlock {
            statements: vec![
                StructuralStmt::Other,
                StructuralStmt::LetInit(StructuralExpr::Leaf),
                StructuralStmt::Expr(conditional),
            ],
            tail: None,
        });
        assert_eq!(statement_count(&body), 3);
        let StructuralExpr::Block(block) = &body else {
            unreachable!()
        };
        assert_eq!(explicit_returns(block), 1);
        assert_eq!(cyclomatic_complexity(&body), 4);
    }

    #[test]
    fn let_initializers_are_traversed_by_all_structural_reducers() {
        let error_paths = StructuralExpr::Match {
            scrutinee: Box::new(StructuralExpr::Leaf),
            arms: vec![StructuralArm {
                guard: None,
                body: call(true, vec![method(true, StructuralExpr::Leaf)]),
            }],
            try_desugar: true,
            source_level: true,
        };
        let initializer = source_if(StructuralExpr::Return(Some(Box::new(error_paths))));
        let tree = StructuralBlock {
            statements: vec![StructuralStmt::LetInit(initializer)],
            tail: None,
        };
        let root = StructuralExpr::Block(tree);

        assert_eq!(
            structural_counts(&root),
            StructuralCounts {
                assertions: 1,
                question_marks: 1,
                unwrap_expect: 1,
            }
        );
        let StructuralExpr::Block(block) = &root else {
            unreachable!()
        };
        assert_eq!(nesting_depth(block), 1);
        assert_eq!(explicit_returns(block), 1);
    }

    #[test]
    fn structural_counts_traverse_binary_operands() {
        let root = StructuralExpr::Binary {
            short_circuit: false,
            counter_bound: false,
            lhs: Box::new(method(true, StructuralExpr::Leaf)),
            rhs: Box::new(call(true, vec![])),
        };

        assert_eq!(
            structural_counts(&root),
            StructuralCounts {
                assertions: 1,
                question_marks: 0,
                unwrap_expect: 1,
            }
        );
    }

    #[test]
    fn structural_counts_traverse_match_guards() {
        let root = StructuralExpr::Match {
            scrutinee: Box::new(StructuralExpr::Leaf),
            arms: vec![StructuralArm {
                guard: Some(method(true, StructuralExpr::Leaf)),
                body: StructuralExpr::Leaf,
            }],
            try_desugar: false,
            source_level: true,
        };

        assert_eq!(structural_counts(&root).unwrap_expect, 1);
    }
}
