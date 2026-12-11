//! Advisory signals for abstractions with no demonstrated second use.
//! Resolution is deliberately conservative: uncertain names and signatures are skipped.
//! Both lints default to `Allow`; rustc `-Wsingle_impl_trait` and
//! `-Wpass_through_function` enable their late-pass hooks.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::collector;
use crate::hir::{enclosing_owner, is_test_context};
use heur_core::wire::finding::{Axis, FindingDraft, Severity};
use rustc_attr_ir::LangItem;
use rustc_hir::{self as hir, def::Res, intravisit::Visitor};
use rustc_lint::{declare_lint, impl_lint_pass, LateContext, LateLintPass, LintStore};
use rustc_middle::ty::{self, Visibility};
use syn::visit::Visit as SynVisit;

pub const SINGLE_IMPL_NAME: &str = "single_impl_trait";
pub const PASS_THROUGH_NAME: &str = "pass_through_function";
pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
pub const AXIS: Axis = Axis::Complexity;
pub const DEFAULT_CONFIDENCE: f64 = 0.55;
pub const SINGLE_IMPL_CONTRACT: super::LintContract = super::LintContract {
    lint: SINGLE_IMPL_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};
pub const PASS_THROUGH_CONTRACT: super::LintContract = super::LintContract {
    lint: PASS_THROUGH_NAME,
    severity: DEFAULT_SEVERITY,
    axis: AXIS,
    default_confidence: DEFAULT_CONFIDENCE,
};

declare_lint! { pub SINGLE_IMPL_TRAIT, Allow, "crate-local trait has one implementation and no polymorphic use" }
declare_lint! { pub PASS_THROUGH_FUNCTION, Allow, "function forwards every parameter to a local function with no narrower visibility" }

#[derive(Default)]
pub struct AbstractionWithoutGenerality {
    traits: HashMap<hir::def_id::LocalDefId, (hir::HirId, rustc_span::Span)>,
    impl_counts: HashMap<hir::def_id::LocalDefId, usize>,
    foreign_impls: HashSet<hir::def_id::LocalDefId>,
    polymorphic: HashSet<hir::def_id::LocalDefId>,
}
impl_lint_pass!(AbstractionWithoutGenerality => [SINGLE_IMPL_TRAIT, PASS_THROUGH_FUNCTION]);

impl<'tcx> LateLintPass<'tcx> for AbstractionWithoutGenerality {
    fn check_item(&mut self, cx: &LateContext<'tcx>, item: &'tcx hir::Item<'tcx>) {
        match &item.kind {
            hir::ItemKind::Trait { .. } => {
                self.traits
                    .insert(item.owner_id.def_id, (item.hir_id(), item.span));
            }
            hir::ItemKind::Impl(impl_block) => {
                if let Some(header) = &impl_block.of_trait {
                    if let Some(local) = header
                        .trait_ref
                        .path
                        .res
                        .opt_def_id()
                        .and_then(|id| id.as_local())
                    {
                        *self.impl_counts.entry(local).or_default() += 1;
                        let self_ty = cx
                            .tcx
                            .type_of(item.owner_id.def_id)
                            .instantiate_identity()
                            .skip_norm_wip();
                        if !has_local_self_type(cx, self_ty) {
                            self.foreign_impls.insert(local);
                        }
                    }
                }
            }
            _ => {}
        }
        // PolyTraitRef occurs in generic bounds and trait objects. The
        // impl header uses TraitRef and is therefore not counted here.
        let mut uses = PolymorphicUses {
            ids: &mut self.polymorphic,
        };
        uses.visit_item(item);
    }

    fn check_ty(&mut self, _: &LateContext<'tcx>, ty: &'tcx hir::Ty<'tcx, hir::AmbigArg>) {
        if let hir::TyKind::TraitObject(bounds, ..) = ty.kind {
            for bound in bounds {
                if let Some(local) = bound
                    .trait_ref
                    .path
                    .res
                    .opt_def_id()
                    .and_then(|id| id.as_local())
                {
                    self.polymorphic.insert(local);
                }
            }
        }
    }

    fn check_fn(
        &mut self,
        cx: &LateContext<'tcx>,
        kind: hir::intravisit::FnKind<'tcx>,
        _: &'tcx hir::FnDecl<'tcx>,
        body: &'tcx hir::Body<'tcx>,
        span: rustc_span::Span,
        def_id: hir::def_id::LocalDefId,
    ) {
        if !is_pass_through_candidate(cx, kind, span, def_id) {
            return;
        }
        let Some((target, forwarded)) = extract_forwarded_call(cx, kind, body) else {
            return;
        };
        if !is_pass_through_target_match(cx, def_id, target, body, &forwarded) {
            return;
        }
        let draft = FindingDraft::new(
            PASS_THROUGH_NAME,
            DEFAULT_SEVERITY,
            AXIS,
            "function forwards every parameter to a local function with no narrower visibility",
        )
        .with_help("consider calling the target directly when the wrapper adds no contract")
        .with_enclosing_owner(enclosing_owner(cx, body.value.hir_id))
        .with_batch_key("pass-through-function");
        collector::emit_diagnostic_shape(cx, PASS_THROUGH_FUNCTION, span, draft);
    }

    fn check_crate_post(&mut self, cx: &LateContext<'tcx>) {
        let mut names = HashMap::<String, usize>::new();
        for id in self.traits.keys() {
            *names
                .entry(cx.tcx.item_name(id.to_def_id()).to_string())
                .or_default() += 1;
        }
        // `cfg(test)` impls are removed before production HIR exists. Read
        // loaded crate source, and suppress only explicitly local paths to a
        // uniquely named trait. An unresolved path never creates a finding.
        let mut test_impls = HashSet::new();
        let source_map = cx.tcx.sess.source_map();
        let crate_file_starts: BTreeSet<_> = cx
            .tcx
            .hir_crate_items(())
            .owners()
            .map(|owner| {
                source_map
                    .lookup_source_file(cx.tcx.def_span(owner.to_def_id()).lo())
                    .start_pos
            })
            .collect();
        for file in source_map.files().iter() {
            if !crate_file_starts.contains(&file.start_pos) {
                continue;
            }
            let Some(src) = file.src.as_ref() else {
                continue;
            };
            if let Ok(parsed) = syn::parse_file(src) {
                let mut visitor = TestImpls {
                    names: &names,
                    found: &mut test_impls,
                    in_test: crate::hir::items::file_is_in_test_context(cx.tcx, &file.name),
                    imports: HashMap::new(),
                    local_traits: local_trait_names(&parsed.items, &names),
                };
                visitor.visit_file(&parsed);
            }
        }
        let is_lib = is_library_crate(cx);
        for (id, (hir_id, span)) in &self.traits {
            if self.impl_counts.get(id) != Some(&1)
                || self.polymorphic.contains(id)
                || self.foreign_impls.contains(id)
                || (is_lib && cx.tcx.effective_visibilities(()).is_exported(*id))
                || test_impls.contains(cx.tcx.item_name(id.to_def_id()).as_str())
                || is_test_context(cx.tcx, id.to_def_id())
            {
                continue;
            }
            let draft = FindingDraft::new(
                SINGLE_IMPL_NAME,
                DEFAULT_SEVERITY,
                AXIS,
                "trait has one implementation and no polymorphic use",
            )
            .with_help("consider using the concrete type if the trait has no extension role")
            .with_enclosing_owner(enclosing_owner(cx, *hir_id))
            .with_batch_key("single-impl-trait");
            collector::emit_diagnostic_shape(cx, SINGLE_IMPL_TRAIT, *span, draft);
        }
    }
}

fn is_pass_through_candidate<'tcx>(
    cx: &LateContext<'tcx>,
    kind: hir::intravisit::FnKind<'tcx>,
    span: rustc_span::Span,
    def_id: hir::def_id::LocalDefId,
) -> bool {
    let deprecated = cx.tcx.lookup_deprecation(def_id.to_def_id()).is_some();
    if matches!(kind, hir::intravisit::FnKind::Closure)
        || span.from_expansion()
        || is_test_context(cx.tcx, def_id.to_def_id())
        || deprecated
    {
        return false;
    }
    !(matches!(cx.tcx.hir_node_by_def_id(def_id), hir::Node::ImplItem(_))
        && cx
            .tcx
            .associated_item(def_id.to_def_id())
            .trait_item_def_id()
            .is_some())
}

fn extract_forwarded_call<'tcx>(
    cx: &LateContext<'tcx>,
    kind: hir::intravisit::FnKind<'tcx>,
    body: &'tcx hir::Body<'tcx>,
) -> Option<(hir::def_id::DefId, Vec<&'tcx hir::Expr<'tcx>>)> {
    let hir::ExprKind::Block(block, _) = &body.value.kind else {
        return None;
    };
    if !block.stmts.is_empty() {
        return None;
    }
    let tail = block.expr?;
    match &tail.kind {
        hir::ExprKind::Call(callee, args) => {
            let hir::ExprKind::Path(qpath) = &callee.kind else {
                return None;
            };
            let target = cx.qpath_res(qpath, callee.hir_id).opt_def_id()?;
            Some((target, args.iter().collect()))
        }
        hir::ExprKind::MethodCall(_, receiver, args, _) => {
            if !matches!(kind, hir::intravisit::FnKind::Method(..)) {
                return None;
            }
            let target = cx.typeck_results().type_dependent_def_id(tail.hir_id)?;
            let mut forwarded = vec![*receiver];
            forwarded.extend(args.iter());
            Some((target, forwarded))
        }
        _ => None,
    }
}

fn fn_has_non_lifetime_generics(
    cx: &LateContext<'_>,
    def_id: hir::def_id::LocalDefId,
) -> Option<bool> {
    let generics = match cx.tcx.hir_node_by_def_id(def_id) {
        hir::Node::Item(item) => match &item.kind {
            hir::ItemKind::Fn { generics, .. } => generics,
            _ => return None,
        },
        hir::Node::ImplItem(item) => item.generics,
        _ => return None,
    };
    Some(
        generics
            .params
            .iter()
            .any(|p| !matches!(p.kind, hir::GenericParamKind::Lifetime { .. })),
    )
}

fn visibility_no_wider(
    cx: &LateContext<'_>,
    wrapper_def_id: hir::def_id::LocalDefId,
    target_def_id: hir::def_id::DefId,
) -> bool {
    let wrapper_visibility = cx.tcx.visibility(wrapper_def_id.to_def_id());
    let target_visibility = cx.tcx.visibility(target_def_id);
    match (wrapper_visibility, target_visibility) {
        (Visibility::Public, Visibility::Public)
        | (Visibility::Restricted(_), Visibility::Public) => true,
        (Visibility::Public, Visibility::Restricted(_)) => false,
        (Visibility::Restricted(wrapper_scope), Visibility::Restricted(target_scope)) => {
            let target_scope = target_scope.to_def_id();
            let mut scope = wrapper_scope.to_def_id();
            loop {
                if scope == target_scope {
                    return true;
                }
                let Some(parent) = cx.tcx.opt_parent(scope) else {
                    return false;
                };
                if parent == scope {
                    return false;
                }
                scope = parent;
            }
        }
    }
}

fn is_pass_through_target_match<'tcx>(
    cx: &LateContext<'tcx>,
    def_id: hir::def_id::LocalDefId,
    target: hir::def_id::DefId,
    body: &'tcx hir::Body<'tcx>,
    forwarded: &[&'tcx hir::Expr<'tcx>],
) -> bool {
    if forwarded.len() != body.params.len() {
        return false;
    }
    let Some(target_local) = target.as_local() else {
        return false;
    };
    if target_local == def_id {
        return false;
    }
    if fn_has_non_lifetime_generics(cx, target_local) != Some(false)
        || fn_has_non_lifetime_generics(cx, def_id) != Some(false)
    {
        return false;
    }
    if !visibility_no_wider(cx, def_id, target) {
        return false;
    }
    let wrapper_sig = cx.tcx.fn_sig(def_id.to_def_id()).instantiate_identity();
    let target_sig = cx.tcx.fn_sig(target).instantiate_identity();
    if cx.tcx.erase_and_anonymize_regions(wrapper_sig)
        != cx.tcx.erase_and_anonymize_regions(target_sig)
    {
        return false;
    }
    forwarded.iter().zip(body.params).all(|(arg, param)| {
        matches!(&arg.kind, hir::ExprKind::Path(path) if cx.qpath_res(path, arg.hir_id) == Res::Local(param.pat.hir_id))
    })
}

fn is_library_crate(cx: &LateContext<'_>) -> bool {
    use rustc_session::config::Input;
    use rustc_structures::CrateType;
    if cx.tcx.crate_types().iter().any(|k| {
        matches!(
            k,
            CrateType::Rlib | CrateType::Dylib | CrateType::StaticLib | CrateType::Cdylib
        )
    }) {
        return true;
    }
    if cx.tcx.sess.opts.test {
        if let Input::File(ref path) = cx.tcx.sess.io.input {
            if path.file_name().is_some_and(|n| n == "lib.rs") {
                return true;
            }
        }
    }
    false
}

fn has_local_self_type<'tcx>(cx: &LateContext<'tcx>, self_ty: ty::Ty<'tcx>) -> bool {
    let mut current = self_ty;
    loop {
        let ty::Adt(def, args) = current.peel_refs().kind() else {
            return false;
        };
        if def.did().is_local() {
            return true;
        }
        let standard_wrapper = cx.tcx.is_lang_item(def.did(), LangItem::OwnedBox)
            || cx.tcx.is_lang_item(def.did(), LangItem::Pin)
            || cx
                .tcx
                .get_diagnostic_name(def.did())
                .is_some_and(|name| matches!(name.as_str(), "Arc" | "Rc"));
        if !standard_wrapper {
            return false;
        }
        current = args.type_at(0);
    }
}

struct TestImpls<'a> {
    names: &'a HashMap<String, usize>,
    found: &'a mut HashSet<String>,
    in_test: bool,
    imports: HashMap<String, String>,
    local_traits: HashSet<String>,
}

impl<'ast> SynVisit<'ast> for TestImpls<'_> {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let previous = self.in_test;
        let previous_imports = self.imports.clone();
        let previous_traits = self.local_traits.clone();
        self.in_test |= item
            .attrs
            .iter()
            .any(heur_core::cfg::attribute_requires_test);
        if let Some((_, items)) = &item.content {
            self.local_traits = local_trait_names(items, self.names);
            self.collect_mod_imports(items, &previous_traits);
        }
        syn::visit::visit_item_mod(self, item);
        self.in_test = previous;
        self.imports = previous_imports;
        self.local_traits = previous_traits;
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if self.in_test
            || item
                .attrs
                .iter()
                .any(heur_core::cfg::attribute_requires_test)
        {
            if let Some((_, path, _)) = &item.trait_ {
                let segments: Vec<_> = path.segments.iter().map(|s| s.ident.to_string()).collect();
                let local_name = if segments.len() >= 2
                    && matches!(segments[0].as_str(), "crate" | "super" | "self")
                {
                    segments.last().cloned()
                } else if segments.len() == 1 {
                    self.imports.get(&segments[0]).cloned().or_else(|| {
                        self.local_traits
                            .contains(&segments[0])
                            .then(|| segments[0].clone())
                    })
                } else {
                    None
                };
                if let Some(name) = local_name.filter(|name| self.names.get(name) == Some(&1)) {
                    self.found.insert(name);
                }
            }
        }
        syn::visit::visit_item_impl(self, item);
    }
}

impl TestImpls<'_> {
    fn collect_mod_imports(&mut self, items: &[syn::Item], parent_traits: &HashSet<String>) {
        for nested in items {
            let syn::Item::Use(import) = nested else {
                continue;
            };
            let syn::UseTree::Path(prefix) = &import.tree else {
                continue;
            };
            if !matches!(
                prefix.ident.to_string().as_str(),
                "crate" | "super" | "self"
            ) {
                continue;
            }
            collect_imported_traits(&prefix.tree, self.names, &mut self.imports);
            if prefix.ident == "super" && matches!(&*prefix.tree, syn::UseTree::Glob(_)) {
                self.imports.extend(
                    parent_traits
                        .iter()
                        .map(|name| (name.clone(), name.clone())),
                );
            }
        }
    }
}

fn local_trait_names(items: &[syn::Item], names: &HashMap<String, usize>) -> HashSet<String> {
    items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Trait(item) if names.get(&item.ident.to_string()) == Some(&1) => {
                Some(item.ident.to_string())
            }
            _ => None,
        })
        .collect()
}

fn collect_imported_traits(
    tree: &syn::UseTree,
    names: &HashMap<String, usize>,
    imports: &mut HashMap<String, String>,
) {
    match tree {
        syn::UseTree::Path(path) => collect_imported_traits(&path.tree, names, imports),
        syn::UseTree::Name(name) if names.get(&name.ident.to_string()) == Some(&1) => {
            imports.insert(name.ident.to_string(), name.ident.to_string());
        }
        syn::UseTree::Rename(rename) if names.get(&rename.ident.to_string()) == Some(&1) => {
            imports.insert(rename.rename.to_string(), rename.ident.to_string());
        }
        syn::UseTree::Group(group) => {
            for item in &group.items {
                collect_imported_traits(item, names, imports);
            }
        }
        _ => {}
    }
}

struct PolymorphicUses<'a> {
    ids: &'a mut HashSet<hir::def_id::LocalDefId>,
}
impl<'ast> Visitor<'ast> for PolymorphicUses<'_> {
    fn visit_item(&mut self, item: &'ast hir::Item<'ast>) {
        if matches!(item.kind, hir::ItemKind::Mod(..)) {
            return;
        }
        hir::intravisit::walk_item(self, item);
    }
    fn visit_poly_trait_ref(&mut self, reference: &'ast hir::PolyTraitRef<'ast>) {
        if let Some(local) = reference
            .trait_ref
            .path
            .res
            .opt_def_id()
            .and_then(|id| id.as_local())
        {
            self.ids.insert(local);
        }
        hir::intravisit::walk_poly_trait_ref(self, reference);
    }
}

pub fn register(store: &mut LintStore) {
    store.register_lints(&[SINGLE_IMPL_TRAIT, PASS_THROUGH_FUNCTION]);
    store.register_late_lint_pass(Box::new(|_| {
        Box::new(AbstractionWithoutGenerality::default())
    }));
}
