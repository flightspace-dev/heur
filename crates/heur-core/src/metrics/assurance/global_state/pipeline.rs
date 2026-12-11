//! Entrypoints, target/orphan pipeline, and metric accumulation for GMSF.

use super::analyzer::{AstAnalyzer, StaticDecl};
use super::modules::{
    follow_modules_from_root, follow_modules_from_root_cached, relative_source_path,
    resolve_crate_and_module, ModuleAssignment,
};
use super::resolve::{resolve_references, FanInMap, ResolutionSummary};
use super::workspace::{discover_targets, find_packages, TargetDef};
use super::{
    CrateKey, CrateStateMetrics, FanIn, GlobalStateFinding, GlobalStateKind, GlobalStateMetrics,
    GlobalStateVisibility, ModuleImports,
};
use crate::metrics::assurance::AssuranceConfig;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use syn::visit::Visit;

#[derive(Default)]
struct MetricsAccumulator {
    metrics: GlobalStateMetrics,
}

impl MetricsAccumulator {
    fn record_resolution(&mut self, summary: ResolutionSummary) -> FanInMap {
        self.metrics.unresolved += summary.unresolved;
        self.metrics.candidates += summary.candidates;
        self.metrics.resolved += summary.resolved;
        self.metrics
            .unresolved_samples
            .extend(summary.unresolved_samples);
        summary.fan_in
    }

    fn record_statics(&mut self, statics: &[StaticDecl], fan_in_map: &FanInMap) {
        for s in statics {
            let (fn_set, mod_set) = fan_in_map
                .get(&s.qualified_id)
                .cloned()
                .unwrap_or_else(|| (BTreeSet::new(), BTreeSet::new()));
            self.tally_global(s.kind, s.visibility);
            let crate_m = self
                .metrics
                .per_crate
                .entry(s.crate_name.clone())
                .or_default();
            Self::tally_crate(crate_m, s.kind, s.visibility);

            self.metrics.findings.push(GlobalStateFinding {
                path: s.path.clone(),
                line: s.line,
                name: s.name.clone(),
                crate_name: s.crate_name.clone(),
                visibility: s.visibility,
                kind: s.kind,
                scope: s.scope,
                severity: s.severity,
                fan_in_functions: FanIn::new(fn_set.into_iter().collect()),
                fan_in_modules: FanIn::new(mod_set.into_iter().collect()),
                unresolved: 0,
            });
        }
    }

    fn tally_global(&mut self, kind: GlobalStateKind, vis: GlobalStateVisibility) {
        match kind {
            GlobalStateKind::StaticMut => self.metrics.static_mut_count += 1,
            GlobalStateKind::Lock => self.metrics.lock_count += 1,
            GlobalStateKind::Cell => self.metrics.cell_count += 1,
            GlobalStateKind::Atomic => self.metrics.atomic_count += 1,
            GlobalStateKind::ThreadLocal => self.metrics.thread_local_count += 1,
        }
        *self.metrics.by_kind.entry(kind.to_string()).or_insert(0) += 1;
        match vis {
            GlobalStateVisibility::Pub => self.metrics.pub_count += 1,
            GlobalStateVisibility::PubCrate => self.metrics.pub_crate_count += 1,
            GlobalStateVisibility::PubSuper => self.metrics.pub_super_count += 1,
            GlobalStateVisibility::Private => self.metrics.private_count += 1,
        }
        *self
            .metrics
            .by_visibility
            .entry(vis.to_string())
            .or_insert(0) += 1;
    }

    fn tally_crate(
        crate_m: &mut CrateStateMetrics,
        kind: GlobalStateKind,
        vis: GlobalStateVisibility,
    ) {
        match kind {
            GlobalStateKind::StaticMut => crate_m.static_mut_count += 1,
            GlobalStateKind::Lock => crate_m.lock_count += 1,
            GlobalStateKind::Cell => crate_m.cell_count += 1,
            GlobalStateKind::Atomic => crate_m.atomic_count += 1,
            GlobalStateKind::ThreadLocal => crate_m.thread_local_count += 1,
        }
        *crate_m.by_kind.entry(kind.to_string()).or_insert(0) += 1;
        match vis {
            GlobalStateVisibility::Pub => crate_m.pub_count += 1,
            GlobalStateVisibility::PubCrate => crate_m.pub_crate_count += 1,
            GlobalStateVisibility::PubSuper => crate_m.pub_super_count += 1,
            GlobalStateVisibility::Private => crate_m.private_count += 1,
        }
        *crate_m.by_visibility.entry(vis.to_string()).or_insert(0) += 1;
        crate_m.total_findings += 1;
    }

    fn finish(
        mut self,
        orphaned_files: Vec<String>,
        excluded_files: Vec<String>,
        nonmember_files: Vec<String>,
    ) -> GlobalStateMetrics {
        self.metrics.total_findings = self.metrics.findings.len();
        self.metrics.orphaned_files = orphaned_files;
        self.metrics.excluded_files = excluded_files;
        self.metrics.nonmember_files = nonmember_files;
        debug_assert_eq!(
            self.metrics.candidates,
            self.metrics.resolved + self.metrics.unresolved,
            "Global conservation invariant violated: candidates ({}) != resolved ({}) + unresolved ({})",
            self.metrics.candidates,
            self.metrics.resolved,
            self.metrics.unresolved
        );
        self.metrics
    }
}

/// Analyze Rust source code text and return global mutable state footprint using default configuration.
pub fn analyze_source(path: &str, content: &str) -> Result<GlobalStateMetrics, syn::Error> {
    let default_config = AssuranceConfig::default();
    analyze_source_with_config(path, content, &default_config)
}

/// Analyze Rust source code text and return global mutable state footprint using explicit configuration.
pub fn analyze_source_with_config(
    path: &str,
    content: &str,
    config: &AssuranceConfig,
) -> Result<GlobalStateMetrics, syn::Error> {
    let file = crate::source::parse_source_snippet(content)?;
    let path = crate::path_identity::normalize(path);
    let (crate_name, root_mod) = resolve_crate_and_module(&path);
    let mut analyzer = AstAnalyzer::with_filter(
        &path,
        crate_name,
        &root_mod,
        config,
        Some(config.production_filter()),
    );
    analyzer.visit_file(&file);

    let summary = resolve_references(
        &analyzer.statics,
        &analyzer.module_imports,
        &analyzer.module_value_items,
        &analyzer.references,
        &analyzer.known_modules,
    );

    let mut acc = MetricsAccumulator::default();
    let fan_in = acc.record_resolution(summary);
    acc.record_statics(&analyzer.statics, &fan_in);
    Ok(acc.finish(Vec::new(), Vec::new(), Vec::new()))
}

/// Analyze a list of source files relative to `source_root` and aggregate results using default or workspace configuration.
pub fn analyze_paths(paths: &[String], source_root: &Path) -> GlobalStateMetrics {
    let config = AssuranceConfig::default();
    analyze_paths_with_config(paths, source_root, &config)
}

/// Analyze a list of source files relative to `source_root` and aggregate results using explicit configuration.
pub fn analyze_paths_with_config(
    paths: &[String],
    source_root: &Path,
    config: &AssuranceConfig,
) -> GlobalStateMetrics {
    analyze_paths_inner(paths, source_root, config, true)
}

#[cfg(test)]
pub(super) fn analyze_paths_all_targets(
    paths: &[String],
    source_root: &Path,
) -> GlobalStateMetrics {
    let config = AssuranceConfig::default();
    analyze_paths_inner(paths, source_root, &config, false)
}

fn fallback_targets_from_paths(
    paths: &[String],
    source_root: &Path,
    filter: &crate::cfg::ProductionFilter,
    apply_production_filter: bool,
) -> Vec<TargetDef> {
    let mut crate_roots: HashMap<String, (CrateKey, PathBuf)> = HashMap::new();
    for p_str in paths {
        let (crate_key_str, mod_path) = resolve_crate_and_module(p_str);
        if mod_path != "crate" {
            continue;
        }
        let full = if Path::new(p_str).is_absolute() {
            PathBuf::from(p_str)
        } else {
            source_root.join(p_str)
        };
        let inner = crate_key_str.trim_start_matches('(').trim_end_matches(')');
        let parts: Vec<&str> = inner.split(", ").collect();
        if parts.len() == 3 {
            let key = CrateKey {
                package_dir: parts[0].to_string(),
                target_kind: parts[1].to_string(),
                target_name: parts[2].to_string(),
            };
            crate_roots.insert(crate_key_str, (key, full));
        }
    }
    crate_roots
        .into_values()
        .filter(|(key, root_file)| {
            !apply_production_filter
                || (crate::cfg::ProductionFilter::is_production_target_kind(&key.target_kind)
                    && filter.is_production_path_in_root(source_root, root_file))
        })
        .map(|(crate_key, root_file)| TargetDef {
            crate_key,
            root_file,
        })
        .collect()
}

fn analyze_target_crate(
    target: &TargetDef,
    assignments: &[ModuleAssignment],
    config: &AssuranceConfig,
    filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
    apply_production_filter: bool,
    acc: &mut MetricsAccumulator,
) {
    let crate_key_str = target.crate_key.to_string();
    let mut target_statics = Vec::new();
    let mut target_module_imports: HashMap<String, ModuleImports> = HashMap::new();
    let mut target_value_items: HashMap<String, HashSet<String>> = HashMap::new();
    let mut target_references = Vec::new();
    let mut target_known_modules: HashSet<String> =
        assignments.iter().map(|a| a.mod_path.clone()).collect();

    for a in assignments {
        if test_context.is_test(&a.rel_path) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&a.file_path) else {
            continue;
        };
        let Ok(file) = crate::source::parse_source_snippet(&content) else {
            continue;
        };
        let mut analyzer = AstAnalyzer::with_filter(
            &a.rel_path,
            crate_key_str.clone(),
            &a.mod_path,
            config,
            apply_production_filter.then(|| filter.clone()),
        );
        analyzer.known_modules.extend(target_known_modules.clone());
        analyzer.visit_file(&file);
        target_known_modules.extend(analyzer.known_modules);

        target_statics.extend(analyzer.statics);
        for (k, v) in analyzer.module_imports {
            let entry = target_module_imports.entry(k).or_default();
            entry.aliases.extend(v.aliases);
            entry.globs.extend(v.globs);
        }
        for (k, v) in analyzer.module_value_items {
            target_value_items.entry(k).or_default().extend(v);
        }
        target_references.extend(analyzer.references);
    }

    let summary = resolve_references(
        &target_statics,
        &target_module_imports,
        &target_value_items,
        &target_references,
        &target_known_modules,
    );
    let fan_in = acc.record_resolution(summary);
    acc.record_statics(&target_statics, &fan_in);
}

fn analyze_orphan_file(
    orph: &str,
    source_root: &Path,
    config: &AssuranceConfig,
    filter: &crate::cfg::ProductionFilter,
    test_context: &crate::cfg::TestContextIndex,
    apply_production_filter: bool,
    acc: &mut MetricsAccumulator,
) {
    if (apply_production_filter && !filter.is_production_path_in_root(source_root, orph))
        || test_context.is_test(orph)
    {
        return;
    }
    let full_path = if Path::new(orph).is_absolute() {
        PathBuf::from(orph)
    } else {
        source_root.join(orph)
    };
    let Ok(content) = std::fs::read_to_string(&full_path) else {
        return;
    };
    let Ok(file) = crate::source::parse_source_snippet(&content) else {
        return;
    };
    let (crate_key_str, mod_path) = resolve_crate_and_module(orph);
    let mut analyzer = AstAnalyzer::with_filter(
        orph,
        crate_key_str,
        &mod_path,
        config,
        apply_production_filter.then(|| filter.clone()),
    );
    analyzer.visit_file(&file);
    if analyzer.statics.is_empty() {
        return;
    }
    let summary = resolve_references(
        &analyzer.statics,
        &analyzer.module_imports,
        &analyzer.module_value_items,
        &analyzer.references,
        &analyzer.known_modules,
    );
    let fan_in = acc.record_resolution(summary);
    acc.record_statics(&analyzer.statics, &fan_in);
}

fn analyze_paths_inner(
    paths: &[String],
    source_root: &Path,
    config: &AssuranceConfig,
    apply_production_filter: bool,
) -> GlobalStateMetrics {
    let filter = config.production_filter();
    let discovery = find_packages(source_root);
    let mut targets = discover_targets(&discovery.packages);
    if apply_production_filter {
        targets.retain(|t| {
            crate::cfg::ProductionFilter::is_production_target_kind(&t.crate_key.target_kind)
                && filter.is_production_path_in_root(source_root, &t.root_file)
        });
    }

    let (excluded_files, paths): (Vec<String>, Vec<String>) = paths
        .iter()
        .map(|p| {
            let portable = crate::path_identity::normalize(p);
            relative_source_path(&source_root.join(portable), source_root)
        })
        .partition(|p| discovery.is_excluded(p));
    let (nonmember_files, paths): (Vec<String>, Vec<String>) =
        paths.into_iter().partition(|p| discovery.is_nonmember(p));

    if targets.is_empty() {
        targets =
            fallback_targets_from_paths(&paths, source_root, &filter, apply_production_filter);
    }

    let mut assigned_files = HashSet::new();
    let mut targets_with_files = Vec::new();
    for target in targets {
        let assignments = follow_modules_from_root(&target.root_file, source_root);
        for a in &assignments {
            assigned_files.insert(a.rel_path.clone());
        }
        targets_with_files.push((target, assignments));
    }

    let module_paths: Vec<String> = targets_with_files
        .iter()
        .flat_map(|(_, assignments)| assignments.iter().map(|a| a.rel_path.clone()))
        .chain(paths.iter().cloned())
        .collect();
    let test_context =
        crate::cfg::TestContextIndex::for_paths_with_filter(&module_paths, source_root, &filter);

    let orphaned_files: Vec<String> = paths
        .iter()
        .filter(|p_str| {
            (!apply_production_filter || filter.is_production_path_in_root(source_root, p_str))
                && !assigned_files.contains(*p_str)
        })
        .cloned()
        .collect();

    let mut acc = MetricsAccumulator::default();
    for (target, assignments) in &targets_with_files {
        analyze_target_crate(
            target,
            assignments,
            config,
            &filter,
            &test_context,
            apply_production_filter,
            &mut acc,
        );
    }
    for orph in &orphaned_files {
        analyze_orphan_file(
            orph,
            source_root,
            config,
            &filter,
            &test_context,
            apply_production_filter,
            &mut acc,
        );
    }

    acc.finish(orphaned_files, excluded_files, nonmember_files)
}

/// Analyze cached workspace files without redundant disk reads or `syn::parse_file` calls.
pub fn analyze_cache_with_config(
    cache: &crate::source::WorkspaceSourceCache,
    paths: Option<&[String]>,
    config: &AssuranceConfig,
    test_context: &crate::cfg::TestContextIndex,
) -> GlobalStateMetrics {
    let source_root = cache.workspace_root();
    let filter = config.production_filter();
    let discovery = find_packages(source_root);
    let mut targets = discover_targets(&discovery.packages);
    targets.retain(|t| {
        crate::cfg::ProductionFilter::is_production_target_kind(&t.crate_key.target_kind)
            && filter.is_production_path_in_root(source_root, &t.root_file)
    });

    let raw_paths: Vec<String> = match paths {
        Some(list) => list.to_vec(),
        None => cache
            .files()
            .iter()
            .map(|f| f.relative_path.clone())
            .collect(),
    };
    let (excluded_files, paths): (Vec<String>, Vec<String>) = raw_paths
        .iter()
        .map(|p| {
            let portable = crate::path_identity::normalize(p);
            relative_source_path(&source_root.join(portable), source_root)
        })
        .partition(|p| discovery.is_excluded(p));
    let (nonmember_files, paths): (Vec<String>, Vec<String>) =
        paths.into_iter().partition(|p| discovery.is_nonmember(p));

    if targets.is_empty() {
        targets = fallback_targets_from_paths(&paths, source_root, &filter, true);
    }

    let mut assigned_files = HashSet::new();
    let mut targets_with_files = Vec::new();
    for target in targets {
        let assignments = follow_modules_from_root_cached(&target.root_file, source_root, cache);
        for a in &assignments {
            assigned_files.insert(a.rel_path.clone());
        }
        targets_with_files.push((target, assignments));
    }

    let orphaned_files: Vec<String> = paths
        .iter()
        .filter(|p_str| {
            filter.is_production_path_in_root(source_root, p_str)
                && !assigned_files.contains(*p_str)
        })
        .cloned()
        .collect();

    let mut acc = MetricsAccumulator::default();
    for (target, assignments) in &targets_with_files {
        let crate_key_str = target.crate_key.to_string();
        let mut target_statics = Vec::new();
        let mut target_module_imports: HashMap<String, ModuleImports> = HashMap::new();
        let mut target_value_items: HashMap<String, HashSet<String>> = HashMap::new();
        let mut target_references = Vec::new();
        let mut target_known_modules: HashSet<String> =
            assignments.iter().map(|a| a.mod_path.clone()).collect();

        for a in assignments {
            if test_context.is_test(&a.rel_path) {
                continue;
            }
            let Some(file) = cache.parsed(&a.rel_path) else {
                continue;
            };
            let mut analyzer = AstAnalyzer::with_filter(
                &a.rel_path,
                crate_key_str.clone(),
                &a.mod_path,
                config,
                Some(filter.clone()),
            );
            analyzer.known_modules.extend(target_known_modules.clone());
            analyzer.visit_file(&file);
            target_known_modules.extend(analyzer.known_modules);

            target_statics.extend(analyzer.statics);
            for (k, v) in analyzer.module_imports {
                let entry = target_module_imports.entry(k).or_default();
                entry.aliases.extend(v.aliases);
                entry.globs.extend(v.globs);
            }
            for (k, v) in analyzer.module_value_items {
                target_value_items.entry(k).or_default().extend(v);
            }
            target_references.extend(analyzer.references);
        }

        let summary = resolve_references(
            &target_statics,
            &target_module_imports,
            &target_value_items,
            &target_references,
            &target_known_modules,
        );
        let fan_in = acc.record_resolution(summary);
        acc.record_statics(&target_statics, &fan_in);
    }

    for orph in &orphaned_files {
        if !filter.is_production_path_in_root(source_root, orph) || test_context.is_test(orph) {
            continue;
        }
        let Some(file) = cache.parsed(orph) else {
            continue;
        };
        let (crate_key_str, mod_path) = resolve_crate_and_module(orph);
        let mut analyzer =
            AstAnalyzer::with_filter(orph, crate_key_str, &mod_path, config, Some(filter.clone()));
        analyzer.visit_file(&file);
        if analyzer.statics.is_empty() {
            continue;
        }
        let summary = resolve_references(
            &analyzer.statics,
            &analyzer.module_imports,
            &analyzer.module_value_items,
            &analyzer.references,
            &analyzer.known_modules,
        );
        let fan_in = acc.record_resolution(summary);
        acc.record_statics(&analyzer.statics, &fan_in);
    }

    acc.finish(orphaned_files, excluded_files, nonmember_files)
}
