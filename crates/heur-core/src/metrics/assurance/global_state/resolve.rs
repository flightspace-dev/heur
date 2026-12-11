//! Value-namespace and import-graph reference resolution engine for GMSF.

use super::analyzer::{RawReference, StaticDecl};
use super::modules::normalize_use_target;
use super::{GlobalStateScope, ModuleImports, UnresolvedReference};
use std::collections::{BTreeSet, HashMap, HashSet};

pub(super) type FanInMap = HashMap<String, (BTreeSet<String>, BTreeSet<String>)>;

pub(super) struct ResolutionSummary {
    pub(super) fan_in: FanInMap,
    pub(super) resolved: usize,
    pub(super) unresolved: usize,
    pub(super) candidates: usize,
    pub(super) unresolved_samples: Vec<UnresolvedReference>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolutionOutcome {
    Resolved(String),
    Shadowed,
    LeavesAnalyzed(String),
    Cycle,
    AmbiguousGlob,
    NotFound,
}

impl ResolutionOutcome {
    fn unresolved_reason(&self) -> &'static str {
        match self {
            Self::LeavesAnalyzed(_) => "outside-analyzed-crate",
            Self::Cycle => "import-cycle",
            Self::AmbiguousGlob => "ambiguous-glob",
            Self::NotFound => "not-found",
            Self::Resolved(_) | Self::Shadowed => unreachable!("resolved reference has no reason"),
        }
    }
}

/// State of one reference's resolution: the (module, name) hops on the
/// current path, for cycle detection, and every value name the chain passed
/// through, which decides whether the reference is a candidate at all.
#[derive(Default)]
struct ResolveWalk {
    visited: HashSet<(String, String)>,
    chain: BTreeSet<String>,
}

struct ResolveCtx<'a> {
    statics_by_mod_and_name: &'a HashMap<(String, String), &'a StaticDecl>,
    module_imports: &'a HashMap<String, ModuleImports>,
    module_value_items: &'a HashMap<String, HashSet<String>>,
    known_modules: &'a HashSet<String>,
}

/// Resolve `name` in the value namespace of `current_mod`: the module's own
/// items first (a tracked static, or any other value item, which shadows
/// every import), then its explicit imports, then its glob imports.
fn resolve_in_module(
    current_mod: &str,
    name: &str,
    walk: &mut ResolveWalk,
    ctx: &ResolveCtx<'_>,
) -> ResolutionOutcome {
    walk.chain.insert(name.to_string());
    if let Some(s) = ctx
        .statics_by_mod_and_name
        .get(&(current_mod.to_string(), name.to_string()))
    {
        return ResolutionOutcome::Resolved(s.qualified_id.clone());
    }
    if ctx
        .module_value_items
        .get(current_mod)
        .is_some_and(|items| items.contains(name))
    {
        return ResolutionOutcome::Shadowed;
    }

    let Some(imp) = ctx.module_imports.get(current_mod) else {
        return ResolutionOutcome::NotFound;
    };
    if let Some(entry) = imp.aliases.get(name) {
        let norm = normalize_use_target(current_mod, &entry.target_path, ctx.known_modules);
        let (target_mod, target_name) = match norm.rsplit_once("::") {
            Some((m, n)) => (m.to_string(), n.to_string()),
            None => ("crate".to_string(), norm.clone()),
        };
        walk.chain.insert(target_name.clone());
        let visit_key = (target_mod.clone(), target_name.clone());
        if !walk.visited.insert(visit_key.clone()) {
            return ResolutionOutcome::Cycle;
        }
        let res = if ctx.known_modules.contains(&target_mod) {
            resolve_in_module(&target_mod, &target_name, walk, ctx)
        } else {
            ResolutionOutcome::LeavesAnalyzed(norm)
        };
        walk.visited.remove(&visit_key);
        return res;
    }

    let mut failure = ResolutionOutcome::NotFound;
    for glob in &imp.globs {
        let norm_glob = normalize_use_target(current_mod, glob, ctx.known_modules);
        let visit_key = (norm_glob.clone(), name.to_string());
        if walk.visited.contains(&visit_key) {
            failure = ResolutionOutcome::Cycle;
            continue;
        }
        if ctx.known_modules.contains(&norm_glob) {
            walk.visited.insert(visit_key.clone());
            let res = resolve_in_module(&norm_glob, name, walk, ctx);
            walk.visited.remove(&visit_key);
            if matches!(
                res,
                ResolutionOutcome::Resolved(_) | ResolutionOutcome::Shadowed
            ) {
                return res;
            }
            if !matches!(res, ResolutionOutcome::NotFound) {
                failure = res;
            }
        } else {
            failure = ResolutionOutcome::LeavesAnalyzed(norm_glob);
        }
    }
    failure
}

fn resolve_module_in_scope(
    current_mod: &str,
    name: &str,
    walk: &mut ResolveWalk,
    ctx: &ResolveCtx<'_>,
) -> Result<String, ResolutionOutcome> {
    let child = format!("{current_mod}::{name}");
    if ctx.known_modules.contains(&child) {
        return Ok(child);
    }
    let key = (current_mod.to_string(), name.to_string());
    if !walk.visited.insert(key.clone()) {
        return Err(ResolutionOutcome::Cycle);
    }
    let result = (|| {
        let Some(imports) = ctx.module_imports.get(current_mod) else {
            return Err(ResolutionOutcome::NotFound);
        };
        if let Some(entry) = imports.aliases.get(name) {
            let norm = normalize_use_target(current_mod, &entry.target_path, ctx.known_modules);
            let segments = norm.split("::").map(String::from).collect::<Vec<_>>();
            return resolve_module_path(current_mod, &segments, walk, ctx).map_err(|reason| {
                if matches!(reason, ResolutionOutcome::NotFound) {
                    ResolutionOutcome::LeavesAnalyzed(norm)
                } else {
                    reason
                }
            });
        }
        let mut found = None;
        let mut failure = ResolutionOutcome::NotFound;
        for glob in &imports.globs {
            let source = normalize_use_target(current_mod, glob, ctx.known_modules);
            if !ctx.known_modules.contains(&source) {
                failure = ResolutionOutcome::LeavesAnalyzed(source);
                continue;
            }
            match resolve_module_in_scope(&source, name, walk, ctx) {
                Ok(module) => {
                    if found.as_ref().is_some_and(|previous| previous != &module) {
                        return Err(ResolutionOutcome::AmbiguousGlob);
                    }
                    found = Some(module);
                }
                Err(ResolutionOutcome::NotFound) => {}
                Err(reason) => failure = reason,
            }
        }
        found.ok_or(failure)
    })();
    walk.visited.remove(&key);
    result
}

fn resolve_module_path(
    calling_mod: &str,
    segments: &[String],
    walk: &mut ResolveWalk,
    ctx: &ResolveCtx<'_>,
) -> Result<String, ResolutionOutcome> {
    let mut next = 1;
    let mut module = match segments[0].as_str() {
        "crate" => "crate".to_string(),
        "self" => calling_mod.to_string(),
        "super" => {
            while segments.get(next).is_some_and(|s| s == "super") {
                next += 1;
            }
            normalize_use_target(calling_mod, &segments[..next].join("::"), ctx.known_modules)
        }
        name => match resolve_module_in_scope(calling_mod, name, walk, ctx) {
            Err(ResolutionOutcome::NotFound) if calling_mod != "crate" => {
                resolve_module_in_scope("crate", name, walk, ctx)?
            }
            result => result?,
        },
    };
    for name in &segments[next..] {
        module = resolve_module_in_scope(&module, name, walk, ctx)?;
    }
    Ok(module)
}

fn resolve_multi_seg_path(
    calling_mod: &str,
    segs: &[String],
    walk: &mut ResolveWalk,
    ctx: &ResolveCtx<'_>,
) -> ResolutionOutcome {
    let Some((terminal, module_segs)) = segs.split_last() else {
        return ResolutionOutcome::NotFound;
    };
    match resolve_module_path(calling_mod, module_segs, walk, ctx) {
        Ok(module) => resolve_in_module(&module, terminal, walk, ctx),
        Err(ResolutionOutcome::NotFound)
            if !matches!(segs[0].as_str(), "crate" | "self" | "super") =>
        {
            ResolutionOutcome::LeavesAnalyzed(segs.join("::"))
        }
        Err(reason) => reason,
    }
}

fn process_reference(
    r: &RawReference,
    static_by_qid: &HashMap<String, &StaticDecl>,
    statics_by_name: &HashMap<String, Vec<&StaticDecl>>,
    ctx: &ResolveCtx<'_>,
    summary: &mut ResolutionSummary,
) {
    let segs = &r.path_segments;
    let Some(terminal) = segs.last() else {
        return;
    };

    // A reference is a candidate iff some name on its resolution chain
    // (the final segment, every alias or re-export hop and each hop's
    // target name) is the name of a tracked static. An import with an
    // unrelated name (`use serde::Serialize`) is not a candidate.
    // Resolved references are candidates by construction; shadowed ones
    // are not references at all.
    let mut walk = ResolveWalk::default();
    walk.chain.insert(terminal.clone());
    if let Some(alias) = &r.import_alias {
        walk.chain.insert(alias.clone());
    }
    let outcome = match r
        .pre_resolved
        .as_ref()
        .filter(|q| static_by_qid.contains_key(*q))
    {
        Some(qid) => ResolutionOutcome::Resolved(qid.clone()),
        None if segs.len() == 1 => resolve_in_module(&r.calling_mod, &segs[0], &mut walk, ctx),
        None => resolve_multi_seg_path(&r.calling_mod, segs, &mut walk, ctx),
    };
    match outcome {
        ResolutionOutcome::Resolved(qid) => {
            let entry = summary
                .fan_in
                .entry(qid)
                .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
            entry.0.insert(r.calling_fn.clone());
            entry.1.insert(r.calling_mod.clone());
            summary.resolved += 1;
            summary.candidates += 1;
        }
        ResolutionOutcome::Shadowed => {}
        ResolutionOutcome::LeavesAnalyzed(_)
        | ResolutionOutcome::Cycle
        | ResolutionOutcome::AmbiguousGlob
        | ResolutionOutcome::NotFound => {
            if walk.chain.iter().any(|n| statics_by_name.contains_key(n)) {
                summary.candidates += 1;
                summary.unresolved += 1;
                summary.unresolved_samples.push(UnresolvedReference {
                    path: r.file_path.clone(),
                    line: r.line,
                    reference: segs.join("::"),
                    reason: outcome.unresolved_reason().to_string(),
                });
            }
        }
    }
}

pub(super) fn resolve_references(
    statics: &[StaticDecl],
    module_imports: &HashMap<String, ModuleImports>,
    module_value_items: &HashMap<String, HashSet<String>>,
    references: &[RawReference],
    known_modules: &HashSet<String>,
) -> ResolutionSummary {
    let mut static_by_qid: HashMap<String, &StaticDecl> = HashMap::new();
    let mut statics_by_name: HashMap<String, Vec<&StaticDecl>> = HashMap::new();
    let mut statics_by_mod_and_name: HashMap<(String, String), &StaticDecl> = HashMap::new();

    for s in statics {
        static_by_qid.insert(s.qualified_id.clone(), s);
        statics_by_name.entry(s.name.clone()).or_default().push(s);
        if s.scope != GlobalStateScope::FnLocal {
            statics_by_mod_and_name.insert((s.module.clone(), s.name.clone()), s);
        }
    }
    let ctx = ResolveCtx {
        statics_by_mod_and_name: &statics_by_mod_and_name,
        module_imports,
        module_value_items,
        known_modules,
    };

    let mut summary = ResolutionSummary {
        fan_in: HashMap::new(),
        resolved: 0,
        unresolved: 0,
        candidates: 0,
        unresolved_samples: Vec::new(),
    };
    for r in references {
        process_reference(r, &static_by_qid, &statics_by_name, &ctx, &mut summary);
    }

    debug_assert_eq!(
        summary.candidates,
        summary.resolved + summary.unresolved,
        "Conservation invariant violated: candidates ({}) != resolved ({}) + unresolved ({})",
        summary.candidates,
        summary.resolved,
        summary.unresolved
    );
    summary
}
