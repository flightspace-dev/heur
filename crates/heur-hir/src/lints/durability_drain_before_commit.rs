//! F697 — flag `drain(..)` / `pop_front()` followed by a fallible IO /
//! serialize call within the same fn body in audit / log / journal /
//! cache / transaction modules. The shape we want to surface is:
//!
//! ```text
//! let entries: Vec<_> = self.live.drain(..).collect();
//! self.cache.write(&entries)?;       // entries are gone if write fails
//! ```
//!
//! When the destructive move precedes a fallible commit and there is no
//! visible requeue / retry on error, drained entries can be lost on
//! crash or write failure.
//!
//! Axis: `correctness`. Risk category: `durability`.
//!
//! Detection is deliberately conservative: we only fire inside fn bodies
//! whose owner module path contains a durability-relevant segment
//! (`audit`, `journal`, `log`, `cache`, `transaction`, `rollback`,
//! `compensation`, `wal`, `replay`). The detector emits at most one
//! finding per body — repeat sites compress to one batch entry.
//!
//! Limitation: destructive and commit operations are recognised from method
//! segment names. Aliases or helper functions that perform the drain or the
//! commit hide the sequence, so this heuristic cannot prove durability.

use crate::collector;
use crate::hir::{
    enclosing_owner, is_in_drop_scope, is_in_loop_scope, is_in_unsafe_scope, is_test_context,
};
use heur_core::wire::finding::{risk_category, Axis, FindingDraft, LocalContext, Severity};
use rustc_hir::{self as hir, intravisit, intravisit::Visitor};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_span::Span;
use std::sync::OnceLock;

declare_lint! {
    pub DURABILITY_DRAIN_BEFORE_COMMIT,
    Warn,
    "destructive `drain` / `pop_front` before a fallible commit can lose entries on error"
}

pub struct DurabilityDrainBeforeCommit;
impl_lint_pass!(DurabilityDrainBeforeCommit => [DURABILITY_DRAIN_BEFORE_COMMIT]);

pub const LINT_NAME: &str = "durability_drain_before_commit";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const AXIS: Axis = Axis::Correctness;
pub const DEFAULT_CONFIDENCE: f64 = 0.65;
pub const CONTRACT: super::LintContract = super::LintContract {
    lint: LINT_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

/// Default module-path hint set. F699 Phase 6 — these hints are
/// project-shaped (durability vocabulary varies across codebases:
/// some teams use `journal`, others `wal`, others `outbox`); consumers
/// may override the list via `.heur/policy.toml` (`trigger_lists.durability_hints`),
/// which `heur` passes through `hir_config.json`.
/// An empty list (`[]`) in `.heur/policy.toml` uses the 11 built-in defaults
/// (`heur_core::lint_contracts::DEFAULT_DURABILITY_HINTS`); a non-empty list
/// replaces them, so include the defaults when extending.
fn durability_module_hints() -> &'static [String] {
    static HINTS: OnceLock<Vec<String>> = OnceLock::new();
    HINTS.get_or_init(|| {
        if let Some(hints) = crate::hir_config::durability_hints() {
            return hints;
        }
        heur_core::lint_contracts::DEFAULT_DURABILITY_HINTS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    })
}

const DRAIN_METHOD_NAMES: &[&str] = &["drain", "pop_front", "pop", "split_off", "take"];

const COMMIT_METHOD_NAMES: &[&str] = &[
    "write",
    "write_all",
    "flush",
    "send",
    "send_blocking",
    "publish",
    "commit",
    "persist",
    "save",
    "store",
    "to_writer",
    "to_writer_pretty",
    "serialize",
    "open",
    "create",
];

#[derive(Clone)]
struct CallSite {
    span: Span,
    hir_id: hir::HirId,
    branches: Vec<(hir::HirId, hir::HirId)>,
}

struct DrainCommitScan {
    drain_sites: Vec<CallSite>,
    commit_sites: Vec<CallSite>,
    branches: Vec<(hir::HirId, hir::HirId)>,
}

impl<'tcx> Visitor<'tcx> for DrainCommitScan {
    fn visit_expr(&mut self, ex: &'tcx hir::Expr<'tcx>) {
        if let hir::ExprKind::MethodCall(seg, _, _, _) = &ex.kind {
            let name = seg.ident.name.as_str();
            let site = CallSite {
                span: ex.span.source_callsite(),
                hir_id: ex.hir_id,
                branches: self.branches.clone(),
            };
            if DRAIN_METHOD_NAMES.contains(&name) {
                self.drain_sites.push(site);
            } else if COMMIT_METHOD_NAMES.contains(&name) {
                self.commit_sites.push(site);
            }
        }
        match &ex.kind {
            hir::ExprKind::Match(scrutinee, arms, _) => {
                self.visit_expr(scrutinee);
                for arm in *arms {
                    self.branches.push((ex.hir_id, arm.hir_id));
                    self.visit_arm(arm);
                    self.branches.pop();
                }
            }
            hir::ExprKind::If(condition, then_expr, else_expr) => {
                self.visit_expr(condition);
                self.branches.push((ex.hir_id, then_expr.hir_id));
                self.visit_expr(then_expr);
                self.branches.pop();
                if let Some(else_expr) = else_expr {
                    self.branches.push((ex.hir_id, else_expr.hir_id));
                    self.visit_expr(else_expr);
                    self.branches.pop();
                }
            }
            _ => intravisit::walk_expr(self, ex),
        }
    }
}

fn sites_mutually_exclusive(left: &CallSite, right: &CallSite) -> bool {
    left.branches.iter().any(|(owner, branch)| {
        right
            .branches
            .iter()
            .any(|(other_owner, other_branch)| owner == other_owner && branch != other_branch)
    })
}

impl<'tcx> LateLintPass<'tcx> for DurabilityDrainBeforeCommit {
    fn check_fn(
        &mut self,
        cx: &LateContext<'tcx>,
        _: hir::intravisit::FnKind<'tcx>,
        _: &'tcx hir::FnDecl<'tcx>,
        body: &'tcx hir::Body<'tcx>,
        _: Span,
        def_id: hir::def_id::LocalDefId,
    ) {
        if is_test_context(cx.tcx, def_id.to_def_id()) {
            return;
        }
        let owner_path = cx.tcx.def_path_str(def_id.to_def_id());
        let hints = durability_module_hints();
        if hints.is_empty()
            || !owner_path
                .split("::")
                .any(|seg| hints.iter().any(|h| h == seg))
        {
            return;
        }

        let mut scan = DrainCommitScan {
            drain_sites: Vec::new(),
            commit_sites: Vec::new(),
            branches: Vec::new(),
        };
        scan.visit_expr(body.value);

        let Some(site) = scan.drain_sites.into_iter().find(|drain| {
            scan.commit_sites.iter().any(|commit| {
                drain.span.hi() <= commit.span.lo() && !sites_mutually_exclusive(drain, commit)
            })
        }) else {
            return;
        };

        let owner = enclosing_owner(cx, site.hir_id);
        let local_context = LocalContext {
            inside_unsafe: is_in_unsafe_scope(cx, site.hir_id),
            inside_loop: is_in_loop_scope(cx, site.hir_id),
            inside_drop: is_in_drop_scope(cx, site.hir_id),
            visibility: owner.visibility().into(),
            err_kind: None,
        };
        let draft = FindingDraft::new(
            LINT_NAME,
            DEFAULT_SEVERITY,
            AXIS,
            "destructive `drain` / `pop_front` before a fallible commit can lose entries on error",
        )
        .with_help(
            "buffer the moved entries and requeue on commit failure, or commit before draining",
        )
        .with_enclosing_owner(owner)
        .with_local_context(local_context)
        .with_batch_key("durability-drain-before-commit")
        .with_risk_category(risk_category::DURABILITY);
        collector::emit_production(cx, DURABILITY_DRAIN_BEFORE_COMMIT, site.span, draft);
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[DURABILITY_DRAIN_BEFORE_COMMIT]);
    store.register_late_lint_pass(Box::new(|_| Box::new(DurabilityDrainBeforeCommit)));
}
