//! Path table and scope stack for `macro_rules!` resolution.

use super::imports::{module_candidates, Imports, UseLeaf};
use super::{Externs, MacroDef, MacroResolution, Origin};
use std::collections::HashMap;
use std::rc::Rc;

const MAX_ALIAS_DEPTH: usize = 8;

#[derive(Debug, Clone)]
enum TableEntry {
    Def {
        def: Rc<MacroDef>,
        public: bool,
    },
    Alias {
        leaf: UseLeaf,
        krate: usize,
        module: Vec<String>,
        public: bool,
    },
}

struct PathTarget<'a> {
    krate: usize,
    module: &'a [String],
    name: &'a str,
    from: usize,
}

struct PathLookupCtx<'a> {
    externs: &'a Externs,
    out: &'a mut Vec<Rc<MacroDef>>,
}

/// What each module of each crate makes path-addressable, keyed by `(crate, module path)`.
#[derive(Debug, Default)]
pub struct PathTable {
    slots: HashMap<(usize, Vec<String>), HashMap<String, Vec<TableEntry>>>,
}

impl PathTable {
    fn slot(&mut self, krate: usize, module: &[String], name: &str) -> &mut Vec<TableEntry> {
        self.slots
            .entry((krate, module.to_vec()))
            .or_default()
            .entry(name.to_string())
            .or_default()
    }

    /// `name` at `module` of `krate` is `def` (`#[macro_export]`, or `use m;` of a textual `m`).
    pub fn add_def(
        &mut self,
        krate: usize,
        module: &[String],
        name: &str,
        def: Rc<MacroDef>,
        public: bool,
    ) {
        let slot = self.slot(krate, module, name);
        if !slot
            .iter()
            .any(|e| matches!(e, TableEntry::Def { def: d, .. } if d.id == def.id))
        {
            slot.push(TableEntry::Def { def, public });
        }
    }

    /// `leaf.alias` at `module` of `krate` is whatever `leaf`'s path names there.
    pub fn add_alias(&mut self, krate: usize, module: &[String], leaf: UseLeaf, public: bool) {
        let alias = leaf.alias.clone();
        self.slot(krate, module, &alias).push(TableEntry::Alias {
            leaf,
            krate,
            module: module.to_vec(),
            public,
        });
    }

    /// The definitions `target.name` at `target.module` of `target.krate` names,
    /// as seen from crate `target.from`.
    fn lookup(&self, target: PathTarget<'_>, depth: usize, ctx: &mut PathLookupCtx<'_>) {
        if depth > MAX_ALIAS_DEPTH {
            return;
        }
        let Some(entries) = self
            .slots
            .get(&(target.krate, target.module.to_vec()))
            .and_then(|m| m.get(target.name))
        else {
            return;
        };
        for entry in entries {
            match entry {
                TableEntry::Def { def, public } => {
                    if *public || target.krate == target.from {
                        ctx.out.push(Rc::clone(def));
                    }
                }
                TableEntry::Alias {
                    leaf,
                    krate: alias_crate,
                    module: alias_module,
                    public,
                } => {
                    if !(*public || target.krate == target.from) {
                        continue;
                    }
                    for (c, m) in module_candidates(
                        &leaf.prefix,
                        leaf.leading_colon,
                        alias_module,
                        *alias_crate,
                        None,
                        ctx.externs,
                    ) {
                        let before = ctx.out.len();
                        let next = PathTarget {
                            krate: c,
                            module: &m,
                            name: &leaf.name,
                            from: *alias_crate,
                        };
                        self.lookup(next, depth + 1, ctx);
                        if ctx.out.len() > before {
                            break;
                        }
                    }
                }
            }
        }
    }
}

/// Collapses a candidate set into a resolution: one definition, cfg alternatives, or ambiguity.
fn from_defs(mut defs: Vec<Rc<MacroDef>>, origin: Origin) -> MacroResolution {
    let mut seen = Vec::new();
    defs.retain(|d| {
        if seen.contains(&d.id) {
            false
        } else {
            seen.push(d.id);
            true
        }
    });
    let ungated = defs.iter().filter(|d| !d.cfg_gated).count();
    if ungated > 1 {
        return MacroResolution::Ambiguous;
    }
    let cfg_dependent = defs.len() > 1 || ungated == 0;
    let fallback = (ungated == 0).then(|| Box::new(MacroResolution::External));
    MacroResolution::Local {
        defs,
        origin,
        cfg_dependent,
        fallback,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Module,
    Block,
}

#[derive(Debug)]
struct Frame {
    kind: FrameKind,
    defs: Vec<Rc<MacroDef>>,
    imports: Imports,
    module_path: Vec<String>,
}

/// The textual and path scope in force at the walker's current position in one crate.
#[derive(Debug)]
pub struct MacroScope {
    frames: Vec<Frame>,
    /// Module names from the crate root to the current module.
    pub module_path: Vec<String>,
    /// The crate being walked (its root file index).
    pub crate_root: usize,
    externs: Rc<Externs>,
}

impl MacroScope {
    pub fn new(crate_root: usize, externs: Rc<Externs>) -> Self {
        Self {
            frames: Vec::new(),
            module_path: Vec::new(),
            crate_root,
            externs,
        }
    }

    pub fn push(&mut self, kind: FrameKind, imports: Imports) {
        self.frames.push(Frame {
            kind,
            defs: Vec::new(),
            imports,
            module_path: self.module_path.clone(),
        });
    }

    /// Leaves a module or block. With `macro_use`, its definitions stay visible in the parent.
    pub fn pop(&mut self, macro_use: bool) {
        let Some(frame) = self.frames.pop() else {
            return;
        };
        if macro_use {
            if let Some(parent) = self.frames.last_mut() {
                parent.defs.extend(frame.defs);
            }
        }
    }

    /// Makes `def` visible from here to the end of the current module or block.
    pub fn define(&mut self, def: Rc<MacroDef>) {
        if let Some(frame) = self.frames.last_mut() {
            frame.defs.push(def);
        }
    }

    /// Whether the innermost frame is a module (not a block).
    pub fn in_module_frame(&self) -> bool {
        self.frames
            .last()
            .is_some_and(|f| f.kind == FrameKind::Module)
    }

    /// The textual definitions `name` may denote here: the innermost one, plus every earlier
    /// visible one while the candidates so far are all `#[cfg]`-gated. The flag is true when
    /// every candidate is gated, so a build may see none of them.
    pub fn textual_candidates(&self, name: &str) -> (Vec<Rc<MacroDef>>, bool) {
        let mut out = Vec::new();
        for def in self
            .frames
            .iter()
            .rev()
            .flat_map(|f| f.defs.iter().rev())
            .filter(|d| d.name == name)
        {
            out.push(Rc::clone(def));
            if !def.cfg_gated {
                return (out, false);
            }
        }
        let all_gated = !out.is_empty();
        (out, all_gated)
    }

    /// Resolves an invocation path at the current position.
    ///
    /// Bare `m!`: textual scope, else a `use` import (named, then glob) of a path-scoped `m`,
    /// else external. A path: each `(crate, module)` the prefix can name, looked up in the
    /// path table. `dollar_crate` is what `$crate` means (the defining crate of the
    /// transcriber the path appears in).
    ///
    /// Not modelled: `#[macro_use] extern crate`, macros that expand to `macro_rules!`,
    /// glob re-exports (`pub use inner::*`) as path targets, `cfg` evaluation (gated
    /// alternatives are all kept), a `[lib] path` other than `src/lib.rs`, and whether a
    /// package named in a path is actually a dependency of the calling crate.
    pub fn resolve(
        &self,
        segs: &[String],
        leading_colon: bool,
        dollar_crate: Option<usize>,
        table: &PathTable,
    ) -> MacroResolution {
        let Some((name, prefix)) = segs.split_last() else {
            return MacroResolution::External;
        };
        if prefix.is_empty() && !leading_colon {
            let (defs, all_gated) = self.textual_candidates(name);
            if !defs.is_empty() {
                let fallback = all_gated.then(|| Box::new(self.resolve_imported(name, table)));
                return MacroResolution::Local {
                    cfg_dependent: defs.len() > 1 || all_gated,
                    defs,
                    origin: Origin::Textual,
                    fallback,
                };
            }
            return self.resolve_imported(name, table);
        }
        let from = if prefix.first().map(String::as_str) == Some("$crate") {
            dollar_crate.unwrap_or(self.crate_root)
        } else {
            self.crate_root
        };
        for (c, m) in self.path_candidates(prefix, leading_colon, dollar_crate) {
            let mut out = Vec::new();
            let target = PathTarget {
                krate: c,
                module: &m,
                name,
                from,
            };
            let mut ctx = PathLookupCtx {
                externs: &self.externs,
                out: &mut out,
            };
            table.lookup(target, 0, &mut ctx);
            if !out.is_empty() {
                return from_defs(out, Origin::Path);
            }
        }
        MacroResolution::External
    }

    /// Candidates for a path prefix; a first segment that a `use` imports (a module or an
    /// extern crate alias) is expanded through that import first.
    fn path_candidates(
        &self,
        prefix: &[String],
        leading_colon: bool,
        dollar_crate: Option<usize>,
    ) -> Vec<(usize, Vec<String>)> {
        let mut out = Vec::new();
        if !leading_colon {
            if let Some(first) = prefix.first() {
                for frame in self.frames.iter().rev() {
                    if let Some(leaf) = frame.imports.named.get(first) {
                        let mut expanded = leaf.prefix.clone();
                        expanded.push(leaf.name.clone());
                        expanded.extend(prefix[1..].iter().cloned());
                        out.extend(module_candidates(
                            &expanded,
                            leaf.leading_colon,
                            &frame.module_path,
                            self.crate_root,
                            dollar_crate,
                            &self.externs,
                        ));
                        break;
                    }
                    if frame.kind == FrameKind::Module {
                        break;
                    }
                }
            }
        }
        out.extend(module_candidates(
            prefix,
            leading_colon,
            &self.module_path,
            self.crate_root,
            dollar_crate,
            &self.externs,
        ));
        out
    }

    /// `use` imports are path-scoped: blocks see their module's imports, child modules do not.
    fn resolve_imported(&self, name: &str, table: &PathTable) -> MacroResolution {
        for frame in self.frames.iter().rev() {
            if let Some(leaf) = frame.imports.named.get(name) {
                if let Some(r) = self.lookup_first(
                    &leaf.prefix,
                    leaf.leading_colon,
                    &frame.module_path,
                    &leaf.name,
                    table,
                ) {
                    return r;
                }
            }
            for glob in &frame.imports.globs {
                if let Some(r) = self.lookup_first(
                    &glob.prefix,
                    glob.leading_colon,
                    &frame.module_path,
                    name,
                    table,
                ) {
                    return r;
                }
            }
            if frame.kind == FrameKind::Module {
                break;
            }
        }
        MacroResolution::External
    }

    fn lookup_first(
        &self,
        prefix: &[String],
        leading_colon: bool,
        module_path: &[String],
        name: &str,
        table: &PathTable,
    ) -> Option<MacroResolution> {
        for (c, m) in module_candidates(
            prefix,
            leading_colon,
            module_path,
            self.crate_root,
            None,
            &self.externs,
        ) {
            let mut out = Vec::new();
            let target = PathTarget {
                krate: c,
                module: &m,
                name,
                from: self.crate_root,
            };
            let mut ctx = PathLookupCtx {
                externs: &self.externs,
                out: &mut out,
            };
            table.lookup(target, 0, &mut ctx);
            if !out.is_empty() {
                return Some(from_defs(out, Origin::Path));
            }
        }
        None
    }
}
