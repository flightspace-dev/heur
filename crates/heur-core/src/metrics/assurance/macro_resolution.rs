//! `macro_rules!` name resolution for the MOEM metric (HE1038).
//!
//! A simplified but sound model of how rustc resolves a macro invocation to a
//! `macro_rules!` definition, working on source text only (no rustc):
//!
//! * **Module tree.** Each crate root among the analysed files is walked in source order.
//!   Inline modules are walked in place; `mod x;` is followed to `x.rs` or `x/mod.rs`
//!   relative to the declaring file (honouring `#[path = "…"]`). A file reached from no
//!   root is analysed as its own root.
//! * **Textual scope.** A `macro_rules! m` is visible from the point after its definition
//!   to the end of its enclosing module or block. A child module inherits the textual scope
//!   in force at its declaration; its own definitions are dropped at its end unless the
//!   `mod` item carries `#[macro_use]`. A later definition shadows an earlier one, except
//!   that `#[cfg]`-gated alternatives are all kept as candidates.
//! * **Path scope.** A [`PathTable`] records what each module makes path-addressable: every
//!   `#[macro_export]` macro at its crate root, and every `use` item of a module (a `use m;`
//!   of a textual macro re-exports that definition; any other `use` is an alias resolved on
//!   lookup). A bare `m!` reaches a path-scoped macro only through a `use` import; a path
//!   `a::b::m!` is resolved module by module (`crate`, `self`, `super`, `$crate`, child
//!   modules, and the library crates of the analysed Cargo packages by name).
//! * **Transcribers.** Macro invocations inside a transcriber resolve with mixed-site
//!   hygiene: `$crate` names the defining crate, every other name is looked up at the call
//!   site of the outermost invocation (the Rust Reference, "Macros By Example: Hygiene").
//!
//! What is not modelled is listed on [`MacroScope::resolve`].

mod imports;
mod scope;

pub use imports::{
    block_uses, collect_imports, module_candidates, module_uses, use_tree_parts, Imports, UseGlob,
    UseLeaf,
};
pub use scope::{FrameKind, MacroScope, PathTable};

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use syn::ext::IdentExt;

/// Stable identity of a definition: the file and position of its name. Stable across walks,
/// so a cycle through the same definition is recognised whichever walk created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DefId {
    pub file: usize,
    pub line: usize,
    pub column: usize,
}

/// Exits a transcriber injects into its caller, split by what stops them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Exits {
    /// `return`, `?`, and labelled `break`/`continue` to a label the transcriber does not
    /// define: they leave the caller's function (or the caller's labelled loop).
    pub escaping: usize,
    /// Unlabelled `break`/`continue` outside any transcriber loop: they leave the caller's
    /// innermost loop, so a loop around the invocation contains them.
    pub loop_bound: usize,
}

/// A macro invocation (`path ! group`) inside a transcriber, outside any closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnerCall {
    pub segs: Vec<String>,
    pub leading_colon: bool,
    /// Inside a loop the transcriber itself opens.
    pub in_loop: bool,
    /// For a name on the token-quoting list: what its argument tokens contribute if they
    /// are code, i.e. if the name resolves to a local `macro_rules!` rather than the quoting
    /// macro. `None` for other names, whose arguments are scanned into the enclosing rule.
    pub quoted_args: Option<Box<RuleScan>>,
}

/// What one `macro_rules!` rule's transcriber contributes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleScan {
    pub direct: Exits,
    pub calls: Vec<InnerCall>,
}

/// A `macro_rules!` definition, with each rule's direct exits and inner invocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroDef {
    pub id: DefId,
    pub name: String,
    /// The crate whose walk created the definition: what `$crate` means inside it.
    pub crate_root: usize,
    /// Carries a `#[cfg]` attribute, so it may be absent from a given build.
    pub cfg_gated: bool,
    pub rules: Vec<RuleScan>,
}

/// Where a local resolution came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Textual scope at the call site.
    Textual,
    /// A path, a `use` import, or `#[macro_export]`.
    Path,
}

/// The outcome of resolving one macro invocation path.
#[derive(Debug, Clone)]
pub enum MacroResolution {
    /// One or more local definitions. More than one only when all but at most one are
    /// `#[cfg]`-gated alternatives, in which case `cfg_dependent` is set. When every candidate
    /// is cfg-gated, `fallback` is what the name resolves to in a build with none of them.
    Local {
        defs: Vec<Rc<MacroDef>>,
        origin: Origin,
        cfg_dependent: bool,
        fallback: Option<Box<MacroResolution>>,
    },
    /// Two or more ungated definitions reachable at once.
    Ambiguous,
    /// Not a local definition: classify by the standard list, the catalogue, or as unknown.
    External,
}

/// One parsed file of the analysed set.
pub struct SourceFile {
    /// The path as the caller supplied it (reported on findings).
    pub path: String,
    /// Lexically normalised path components (`.` dropped, `..` folded).
    pub comps: Vec<String>,
    pub ast: std::sync::Arc<syn::File>,
}

/// The parsed files under analysis, indexed by normalised path.
pub struct SourceSet {
    pub files: Vec<SourceFile>,
    by_key: HashMap<String, usize>,
}

impl SourceSet {
    /// Builds the set. A path supplied twice (after normalisation) keeps its first copy.
    pub fn new(parsed: Vec<(String, syn::File)>) -> Self {
        Self::from_arcs(
            parsed
                .into_iter()
                .map(|(p, ast)| (p, std::sync::Arc::new(ast)))
                .collect(),
        )
    }

    /// Builds the set directly from cached `Arc<syn::File>` ASTs without cloning.
    pub fn from_arcs(parsed: Vec<(String, std::sync::Arc<syn::File>)>) -> Self {
        let mut files = Vec::new();
        let mut by_key = HashMap::new();
        for (path, ast) in parsed {
            let comps = normalize(Path::new(&path));
            let key = comps.join("/");
            if by_key.contains_key(&key) {
                continue;
            }
            by_key.insert(key, files.len());
            files.push(SourceFile { path, comps, ast });
        }
        Self { files, by_key }
    }

    fn lookup(&self, comps: &[String]) -> Option<usize> {
        self.by_key.get(&comps.join("/")).copied()
    }
}

/// Lexically normalises a path into components. A leading root is kept as `"/"`.
fn normalize(path: &Path) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in path.components() {
        match c {
            Component::Prefix(p) => out.push(p.as_os_str().to_string_lossy().into_owned()),
            Component::RootDir => out.push("/".to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                if out.last().is_some_and(|l| l != ".." && l != "/") {
                    out.pop();
                } else {
                    out.push("..".to_string());
                }
            }
            Component::Normal(s) => out.push(s.to_string_lossy().into_owned()),
        }
    }
    out
}

fn join_normalized(base: &[String], rel: &str) -> Vec<String> {
    let mut joined: PathBuf = base.iter().collect();
    joined.push(rel);
    normalize(&joined)
}

const TARGET_DIRS: &[&str] = &["examples", "tests", "benches"];

/// Whether `comps` names a Cargo crate root: `src/lib.rs`, `src/main.rs`, `src/bin/*.rs`,
/// `src/bin/*/main.rs`, or `*.rs` / `*/main.rs` under `examples/`, `tests/`, `benches/`, of a
/// package directory that holds a `Cargo.toml` under `source_root`.
pub fn is_cargo_crate_root(comps: &[String], source_root: &Path) -> bool {
    cargo_package_dir(comps, source_root).is_some()
}

/// The package directory (components under `source_root`) of a Cargo crate root, or `None`
/// when `comps` is not a crate-root shape of a package that holds a `Cargo.toml`.
pub fn cargo_package_dir(comps: &[String], source_root: &Path) -> Option<Vec<String>> {
    let n = comps.len();
    let at = |i: usize| comps.get(i).map(String::as_str);
    let is_rs = |s: Option<&str>| s.is_some_and(|s| s.ends_with(".rs"));
    let last = at(n.wrapping_sub(1));

    let shape_len =
        if n >= 2 && at(n - 2) == Some("src") && matches!(last, Some("lib.rs" | "main.rs")) {
            Some(2)
        } else if n >= 3 && at(n - 3) == Some("src") && at(n - 2) == Some("bin") && is_rs(last) {
            Some(3)
        } else if n >= 4
            && at(n - 4) == Some("src")
            && at(n - 3) == Some("bin")
            && last == Some("main.rs")
        {
            Some(4)
        } else if n >= 2 && at(n - 2).is_some_and(|d| TARGET_DIRS.contains(&d)) && is_rs(last) {
            Some(2)
        } else if n >= 3
            && at(n - 3).is_some_and(|d| TARGET_DIRS.contains(&d))
            && last == Some("main.rs")
        {
            Some(3)
        } else {
            None
        };
    let shape_len = shape_len?;
    let pkg = &comps[..n - shape_len];
    let dir: PathBuf = pkg.iter().collect();
    source_root
        .join(dir)
        .join("Cargo.toml")
        .is_file()
        .then(|| pkg.to_vec())
}

/// Where the walker is inside one file, for resolving `mod x;` declarations.
#[derive(Debug, Clone)]
pub struct FileCtx {
    pub idx: usize,
    dir: Vec<String>,
    /// Crate roots, `mod.rs` files and `#[path]`-loaded files own their directory.
    mod_rs: bool,
    stem: String,
    /// Directory components of the inline modules entered since the file start.
    inline: Vec<String>,
}

impl FileCtx {
    /// Context for a file analysed as a crate root.
    pub fn root(set: &SourceSet, idx: usize) -> Self {
        Self::for_file(set, idx, true)
    }

    fn for_file(set: &SourceSet, idx: usize, mod_rs: bool) -> Self {
        let comps = &set.files[idx].comps;
        let (dir, file) = comps.split_at(comps.len().saturating_sub(1));
        let stem = file
            .first()
            .map(|f| f.strip_suffix(".rs").unwrap_or(f).to_string())
            .unwrap_or_default();
        Self {
            idx,
            dir: dir.to_vec(),
            mod_rs,
            stem,
            inline: Vec::new(),
        }
    }

    fn child_base(&self) -> Vec<String> {
        let mut base = self.dir.clone();
        if !self.mod_rs {
            base.push(self.stem.clone());
        }
        base.extend(self.inline.iter().cloned());
        base
    }

    /// Resolves an out-of-line `mod x;` to an analysed file, if one matches.
    pub fn resolve_child(&self, set: &SourceSet, item: &syn::ItemMod) -> Option<FileCtx> {
        if let Some(p) = path_attr(&item.attrs) {
            let base = if self.inline.is_empty() {
                self.dir.clone()
            } else {
                self.child_base()
            };
            let idx = set.lookup(&join_normalized(&base, &p))?;
            return Some(Self::for_file(set, idx, true));
        }
        let name = item.ident.unraw().to_string();
        let base = self.child_base();
        if let Some(idx) = set.lookup(&join_normalized(&base, &format!("{name}.rs"))) {
            return Some(Self::for_file(set, idx, false));
        }
        let idx = set.lookup(&join_normalized(&base, &format!("{name}/mod.rs")))?;
        Some(Self::for_file(set, idx, true))
    }

    /// Enters an inline `mod x { … }`, whose nested `mod y;` resolve under `x/`.
    pub fn enter_inline(&mut self, item: &syn::ItemMod) {
        let component = path_attr(&item.attrs).unwrap_or_else(|| item.ident.unraw().to_string());
        self.inline.push(component);
    }

    pub fn exit_inline(&mut self) {
        self.inline.pop();
    }
}

fn path_attr(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|a| {
        if !a.path().is_ident("path") {
            return None;
        }
        match &a.meta {
            syn::Meta::NameValue(nv) => match &nv.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) => Some(s.value()),
                _ => None,
            },
            _ => None,
        }
    })
}

pub fn has_macro_use(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| a.path().is_ident("macro_use"))
}

/// Every file of the crate rooted at `root`, root first, in module-declaration order.
pub fn crate_files(set: &SourceSet, root: usize) -> Vec<usize> {
    let mut out = vec![root];
    let mut ctx = FileCtx::root(set, root);
    discover(set, &mut ctx, &set.files[root].ast.items, &mut out);
    out
}

fn discover(set: &SourceSet, ctx: &mut FileCtx, items: &[syn::Item], out: &mut Vec<usize>) {
    for item in items {
        let syn::Item::Mod(m) = item else { continue };
        match &m.content {
            Some((_, inner)) => {
                ctx.enter_inline(m);
                discover(set, ctx, inner, out);
                ctx.exit_inline();
            }
            None => {
                if let Some(mut child) = ctx.resolve_child(set, m) {
                    if !out.contains(&child.idx) {
                        let idx = child.idx;
                        out.push(idx);
                        discover(set, &mut child, &set.files[idx].ast.items, out);
                    }
                }
            }
        }
    }
}

pub fn has_macro_export(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| a.path().is_ident("macro_export"))
}

fn has_cfg(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| a.path().is_ident("cfg"))
}

/// The definition a `macro_rules! name { … }` item introduces, or `None` for other item macros.
pub fn macro_rules_def(
    item: &syn::ItemMacro,
    file: usize,
    crate_root: usize,
    token_quoting_macros: &[String],
) -> Option<MacroDef> {
    let ident = item.ident.as_ref()?;
    if !item.mac.path.is_ident("macro_rules") {
        return None;
    }
    let start = ident.span().start();
    Some(MacroDef {
        id: DefId {
            file,
            line: start.line,
            column: start.column,
        },
        name: ident.unraw().to_string(),
        crate_root,
        cfg_gated: has_cfg(&item.attrs),
        rules: super::macro_opacity::scan_transcribers(&item.mac.tokens, token_quoting_macros),
    })
}

/// Extern crate name → the library crate root (file index) it names.
pub type Externs = HashMap<String, usize>;

fn parse_manifest_table(candidate: &Path) -> Result<toml::Table, String> {
    let text = match std::fs::read_to_string(candidate) {
        Ok(text) => text,
        Err(err) => {
            eprintln!(
                "heur: failed to parse manifest {}: {err}",
                candidate.display()
            );
            return Err(format!(
                "heur: failed to parse manifest {}: {err}",
                candidate.display()
            ));
        }
    };
    match text.parse::<toml::Table>() {
        Ok(table) => Ok(table),
        Err(err) => {
            eprintln!(
                "heur: failed to parse manifest {}: {err}",
                candidate.display()
            );
            Err(format!(
                "heur: failed to parse manifest {}: {err}",
                candidate.display()
            ))
        }
    }
}

/// The library crate name of the package at `pkg`: `[lib] name`, else `[package] name`, with
/// `-` normalised to `_`.
pub fn lib_crate_name(source_root: &Path, pkg: &[String]) -> Option<String> {
    let dir: PathBuf = pkg.iter().collect();
    let candidate = source_root.join(dir).join("Cargo.toml");
    if !candidate.is_file() {
        return None;
    }
    let Ok(table) = parse_manifest_table(&candidate) else {
        return None;
    };
    let name_in = |section: &str| {
        table
            .get(section)
            .and_then(|s| s.get("name"))
            .and_then(|n| n.as_str())
            .map(str::to_string)
    };
    name_in("lib")
        .or_else(|| name_in("package"))
        .map(|n| n.replace('-', "_"))
}

#[cfg(test)]
mod tests;
