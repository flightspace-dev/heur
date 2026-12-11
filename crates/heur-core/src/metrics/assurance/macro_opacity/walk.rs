//! Crate-tree walker and `syn::visit::Visit` driver for Macro Opacity (MOEM).

use super::{FileMacroMetrics, FnMacroMetrics, MacroCategory, MacroFinding};
use crate::metrics::assurance::macro_resolution::{
    self, Externs, FileCtx, FrameKind, MacroScope, PathTable, SourceSet, UseLeaf,
};
use crate::metrics::assurance::AssuranceConfig;
use std::path::Path;
use std::rc::Rc;
use syn::ext::IdentExt;
use syn::spanned::Spanned;
use syn::visit::Visit;

#[derive(Default)]
pub(super) struct FileAccum {
    pub(super) fn_metrics: Vec<FnMacroMetrics>,
    pub(super) findings: Vec<MacroFinding>,
}

pub(super) struct WalkState {
    pub(super) claimed: Vec<bool>,
    pub(super) accum: Vec<FileAccum>,
    pub(super) table: PathTable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WalkMode {
    Collect,
    Record,
}

pub(super) struct FnContext {
    pub(super) file: usize,
    pub(super) record: bool,
    pub(super) name: String,
    pub(super) line: usize,
    pub(super) findings: Vec<MacroFinding>,
}

pub(super) struct Classified {
    pub(super) category: MacroCategory,
    pub(super) token_count: usize,
    pub(super) hidden_exits: usize,
    pub(super) argument_exits: usize,
    pub(super) ambiguous: bool,
    pub(super) quoting: bool,
    pub(super) opacity_weight: f64,
    pub(super) detail: String,
}

pub(super) struct MacroOpacityVisitor<'a> {
    pub(super) set: &'a SourceSet,
    pub(super) mode: WalkMode,
    pub(super) files: Vec<(FileCtx, bool)>,
    pub(super) scope: MacroScope,
    pub(super) state: WalkState,
    pub(super) fn_stack: Vec<FnContext>,
    pub(super) test_depth: usize,
    pub(super) config: &'a AssuranceConfig,
    pub(super) filter: &'a crate::cfg::ProductionFilter,
    pub(super) file_masks: &'a [Vec<(usize, usize)>],
}

fn discover_roots_and_externs(
    set: &SourceSet,
    order: &[usize],
    source_root: Option<&Path>,
) -> (Vec<usize>, Externs) {
    let n = set.files.len();
    let mut roots = Vec::new();
    let mut externs = Externs::new();

    if let Some(source_root) = source_root {
        for &i in order {
            let comps = &set.files[i].comps;
            let Some(pkg) = macro_resolution::cargo_package_dir(comps, source_root) else {
                continue;
            };
            roots.push(i);
            if comps.ends_with(&["src".to_string(), "lib.rs".to_string()]) {
                if let Some(name) = macro_resolution::lib_crate_name(source_root, &pkg) {
                    externs.insert(name, i);
                }
            }
        }
    }

    let mut reached = vec![false; n];
    for &r in &roots {
        for f in macro_resolution::crate_files(set, r) {
            reached[f] = true;
        }
    }
    let unreached: Vec<usize> = order.iter().copied().filter(|&i| !reached[i]).collect();
    let mut declared_by_other = vec![false; n];
    for &u in &unreached {
        for c in macro_resolution::crate_files(set, u).into_iter().skip(1) {
            if c != u {
                declared_by_other[c] = true;
            }
        }
    }
    roots.extend(unreached.iter().copied().filter(|&u| !declared_by_other[u]));
    (roots, externs)
}

/// Walks every crate in `set` and returns one `FileMacroMetrics` per file, in set order.
pub(super) fn analyze_source_set(
    set: &SourceSet,
    source_root: Option<&Path>,
    config: &AssuranceConfig,
) -> Vec<FileMacroMetrics> {
    let n = set.files.len();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by(|&a, &b| set.files[a].comps.cmp(&set.files[b].comps));
    let (roots, externs) = discover_roots_and_externs(set, &order, source_root);

    let filter = config.production_filter();
    let file_masks: Vec<Vec<(usize, usize)>> = set
        .files
        .iter()
        .map(|f| filter.masked_ranges_for_file(&f.ast))
        .collect();
    let externs = Rc::new(externs);
    let mut state = WalkState {
        claimed: vec![false; n],
        accum: (0..n).map(|_| FileAccum::default()).collect(),
        table: PathTable::default(),
    };

    let run = |root: usize, mode: WalkMode, st: WalkState| {
        walk_crate(set, root, config, &filter, &file_masks, &externs, mode, st)
    };
    for &r in &roots {
        state = run(r, WalkMode::Collect, state);
    }
    for &r in &roots {
        state = run(r, WalkMode::Record, state);
    }
    for &u in &order {
        if !state.claimed[u] {
            state = run(u, WalkMode::Collect, state);
            state = run(u, WalkMode::Record, state);
        }
    }

    state
        .accum
        .into_iter()
        .zip(&set.files)
        .map(|(acc, f)| file_metrics(&f.path, acc))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn walk_crate(
    set: &SourceSet,
    root: usize,
    config: &AssuranceConfig,
    filter: &crate::cfg::ProductionFilter,
    file_masks: &[Vec<(usize, usize)>],
    externs: &Rc<Externs>,
    mode: WalkMode,
    mut state: WalkState,
) -> WalkState {
    let root_file = &set.files[root].ast;
    let mut scope = MacroScope::new(root, Rc::clone(externs));
    scope.push(
        FrameKind::Module,
        macro_resolution::collect_imports(macro_resolution::module_uses(&root_file.items)),
    );
    let record = mode == WalkMode::Record && !state.claimed[root];
    if mode == WalkMode::Record {
        state.claimed[root] = true;
    }

    let mut walker = MacroOpacityVisitor {
        set,
        mode,
        files: vec![(FileCtx::root(set, root), record)],
        scope,
        state,
        fn_stack: Vec::new(),
        test_depth: 0,
        config,
        filter,
        file_masks,
    };
    walker.visit_file(root_file);
    walker.state
}

fn file_metrics(path: &str, acc: FileAccum) -> FileMacroMetrics {
    let FileAccum {
        fn_metrics,
        findings,
    } = acc;
    let total_functions = fn_metrics.len();
    let total_macros = findings.len();
    let standard_macros = findings
        .iter()
        .filter(|f| f.category == MacroCategory::StandardLibrary)
        .count();
    let custom_macros = total_macros.saturating_sub(standard_macros);
    let hidden_exit_macros = findings.iter().filter(|f| f.hidden_exits > 0).count();
    let hidden_exits: usize = findings.iter().map(|f| f.hidden_exits).sum();
    let argument_exits: usize = findings.iter().map(|f| f.argument_exits).sum();
    let ambiguous_macros = findings.iter().filter(|f| f.ambiguous).count();

    let (mean_moem, max_moem) = if total_functions == 0 {
        (0.0, 0.0)
    } else {
        let sum: f64 = fn_metrics.iter().map(|f| f.moem).sum();
        let max: f64 = fn_metrics.iter().map(|f| f.moem).fold(0.0, f64::max);
        (sum / total_functions as f64, max)
    };

    FileMacroMetrics {
        path: path.to_string(),
        total_functions,
        total_macros,
        standard_macros,
        custom_macros,
        hidden_exit_macros,
        hidden_exits,
        argument_exits,
        ambiguous_macros,
        mean_moem,
        max_moem,
        functions: fn_metrics,
        findings,
    }
}

impl<'a> MacroOpacityVisitor<'a> {
    pub(super) fn is_in_test(&self) -> bool {
        self.test_depth > 0
    }

    pub(super) fn is_span_masked(&self, span: proc_macro2::Span) -> bool {
        let (file, _) = self.current_file();
        let range = span.byte_range();
        self.file_masks
            .get(file)
            .is_some_and(|m| crate::cfg::range_is_masked(m, range.start, range.end))
    }

    pub(super) fn current_file(&self) -> (usize, bool) {
        self.files
            .last()
            .map(|(ctx, record)| (ctx.idx, *record))
            .unwrap_or((0, false))
    }

    pub(super) fn file_path(&self, idx: usize) -> String {
        self.set.files[idx].path.clone()
    }

    fn enter_fn(&mut self, name: String, line: usize) {
        let (file, record) = self.current_file();
        self.fn_stack.push(FnContext {
            file,
            record,
            name,
            line,
            findings: Vec::new(),
        });
    }

    fn exit_fn(&mut self) {
        let Some(ctx) = self.fn_stack.pop() else {
            return;
        };
        if !ctx.record {
            return;
        }
        let total_macros = ctx.findings.len();
        let standard_macros = ctx
            .findings
            .iter()
            .filter(|f| f.category == MacroCategory::StandardLibrary)
            .count();
        let custom_macros = total_macros.saturating_sub(standard_macros);
        let hidden_exit_macros = ctx.findings.iter().filter(|f| f.hidden_exits > 0).count();
        let hidden_exits: usize = ctx.findings.iter().map(|f| f.hidden_exits).sum();
        let argument_exits: usize = ctx.findings.iter().map(|f| f.argument_exits).sum();
        let ambiguous_macros = ctx.findings.iter().filter(|f| f.ambiguous).count();
        let sum_weights: f64 = ctx.findings.iter().map(|f| f.opacity_weight).sum();
        let moem = sum_weights / (1.0 + total_macros as f64);

        let fn_metric = FnMacroMetrics {
            path: self.file_path(ctx.file),
            name: ctx.name,
            line: ctx.line,
            total_macros,
            standard_macros,
            custom_macros,
            hidden_exit_macros,
            hidden_exits,
            argument_exits,
            ambiguous_macros,
            moem,
        };
        let acc = &mut self.state.accum[ctx.file];
        acc.fn_metrics.push(fn_metric);
        acc.findings.extend(ctx.findings);
    }

    fn walk_module_items(&mut self, items: &'a [syn::Item]) {
        for item in items {
            self.visit_item(item);
        }
    }

    fn enter_file(&mut self, child: FileCtx) {
        let record = self.mode == WalkMode::Record && !self.state.claimed[child.idx];
        if self.mode == WalkMode::Record {
            self.state.claimed[child.idx] = true;
        }
        self.files.push((child, record));
    }

    fn record_use_leaf(&mut self, krate: usize, module: &[String], leaf: UseLeaf, public: bool) {
        let local = !leaf.leading_colon && leaf.prefix.iter().all(|s| s == "self");
        if local {
            let (defs, _) = self.scope.textual_candidates(&leaf.name);
            if !defs.is_empty() {
                for def in defs {
                    self.state
                        .table
                        .add_def(krate, module, &leaf.alias, def, public);
                }
                return;
            }
            if leaf.prefix.is_empty() {
                return;
            }
        }
        self.state.table.add_alias(krate, module, leaf, public);
    }

    fn with_fn_scope(
        &mut self,
        attrs: &[syn::Attribute],
        sig: Option<&syn::Signature>,
        walk: impl FnOnce(&mut Self),
    ) {
        let is_test = self.filter.is_dev_only_attrs(attrs);
        if is_test {
            self.test_depth += 1;
        }
        if !self.is_in_test() {
            if let Some(sig) = sig {
                let name = sig.ident.to_string();
                let line = sig.ident.span().start().line;
                self.enter_fn(name, line);
                walk(self);
                self.exit_fn();
            } else {
                walk(self);
            }
        } else {
            walk(self);
        }
        if is_test {
            self.test_depth -= 1;
        }
    }
}

impl<'a> Visit<'a> for MacroOpacityVisitor<'a> {
    fn visit_file(&mut self, i: &'a syn::File) {
        if self.filter.is_dev_only_attrs(&i.attrs) {
            return;
        }
        syn::visit::visit_file(self, i);
    }

    fn visit_item_mod(&mut self, i: &'a syn::ItemMod) {
        let is_test = self.filter.is_dev_only_mod(i);
        if is_test {
            self.test_depth += 1;
        }
        let macro_use = macro_resolution::has_macro_use(&i.attrs);
        self.scope.module_path.push(i.ident.unraw().to_string());

        match &i.content {
            Some((_, items)) => {
                let imports =
                    macro_resolution::collect_imports(macro_resolution::module_uses(items));
                self.scope.push(FrameKind::Module, imports);
                if let Some((ctx, _)) = self.files.last_mut() {
                    ctx.enter_inline(i);
                }
                self.walk_module_items(items);
                if let Some((ctx, _)) = self.files.last_mut() {
                    ctx.exit_inline();
                }
                self.scope.pop(macro_use);
            }
            None => {
                let child = self
                    .files
                    .last()
                    .and_then(|(ctx, _)| ctx.resolve_child(self.set, i))
                    .filter(|child| !self.files.iter().any(|(f, _)| f.idx == child.idx));
                if let Some(child) = child {
                    let set = self.set;
                    let file = &set.files[child.idx].ast;
                    let imports = macro_resolution::collect_imports(macro_resolution::module_uses(
                        &file.items,
                    ));
                    self.scope.push(FrameKind::Module, imports);
                    self.enter_file(child);
                    self.walk_module_items(&file.items);
                    self.files.pop();
                    self.scope.pop(macro_use);
                }
            }
        }

        self.scope.module_path.pop();
        if is_test {
            self.test_depth -= 1;
        }
    }

    fn visit_block(&mut self, b: &'a syn::Block) {
        let imports = macro_resolution::collect_imports(macro_resolution::block_uses(&b.stmts));
        self.scope.push(FrameKind::Block, imports);
        syn::visit::visit_block(self, b);
        self.scope.pop(false);
    }

    fn visit_item_macro(&mut self, i: &'a syn::ItemMacro) {
        let (file, _) = self.current_file();
        if let Some(def) = macro_resolution::macro_rules_def(
            i,
            file,
            self.scope.crate_root,
            &self.config.token_quoting_macros,
        ) {
            let def = Rc::new(def);
            if self.mode == WalkMode::Collect && macro_resolution::has_macro_export(&i.attrs) {
                let name = def.name.clone();
                self.state
                    .table
                    .add_def(self.scope.crate_root, &[], &name, Rc::clone(&def), true);
            }
            self.scope.define(def);
        }
        syn::visit::visit_item_macro(self, i);
    }

    fn visit_item_use(&mut self, u: &'a syn::ItemUse) {
        if self.mode == WalkMode::Collect && self.scope.in_module_frame() {
            let public = matches!(u.vis, syn::Visibility::Public(_));
            let krate = self.scope.crate_root;
            let module = self.scope.module_path.clone();
            let (leaves, _) = macro_resolution::use_tree_parts(u);
            for leaf in leaves {
                self.record_use_leaf(krate, &module, leaf, public);
            }
        }
        syn::visit::visit_item_use(self, u);
    }

    fn visit_item_impl(&mut self, i: &'a syn::ItemImpl) {
        let is_test = self.filter.is_dev_only_attrs(&i.attrs);
        if is_test {
            self.test_depth += 1;
        }
        syn::visit::visit_item_impl(self, i);
        if is_test {
            self.test_depth -= 1;
        }
    }

    fn visit_item_fn(&mut self, i: &'a syn::ItemFn) {
        self.with_fn_scope(&i.attrs, Some(&i.sig), |v| syn::visit::visit_item_fn(v, i));
    }

    fn visit_impl_item_fn(&mut self, i: &'a syn::ImplItemFn) {
        self.with_fn_scope(&i.attrs, Some(&i.sig), |v| {
            syn::visit::visit_impl_item_fn(v, i)
        });
    }

    fn visit_trait_item_fn(&mut self, i: &'a syn::TraitItemFn) {
        self.with_fn_scope(&i.attrs, i.default.as_ref().map(|_| &i.sig), |v| {
            syn::visit::visit_trait_item_fn(v, i)
        });
    }

    fn visit_expr_macro(&mut self, i: &'a syn::ExprMacro) {
        if !self.is_in_test() && !self.is_span_masked(i.span()) {
            self.record_macro(&i.mac);
        }
        syn::visit::visit_expr_macro(self, i);
    }

    fn visit_stmt_macro(&mut self, i: &'a syn::StmtMacro) {
        if !self.is_in_test() && !self.is_span_masked(i.span()) {
            self.record_macro(&i.mac);
        }
        syn::visit::visit_stmt_macro(self, i);
    }
}
