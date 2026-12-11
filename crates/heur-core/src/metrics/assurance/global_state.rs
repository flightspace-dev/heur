//! Global Mutable State Footprint (GMSF) metric [NASA/JPL P10 Rule 6].
//!
//! Evaluates module-level items for mutable global state and computes
//! reference fan-in (distinct calling functions and referencing modules)
//! by resolving expression paths through lexical value-namespace scopes and
//! the crate's import graph. Crates come from Cargo targets of the packages
//! a workspace admits (`members`, `exclude`, implicit path-dependency members).
//!
//! Rule 6 bans shared mutable global state:
//! - `static mut` (kind `static_mut`, severity `deny`)
//! - `static` with interior-mutable types: `Mutex`/`RwLock` (kind `lock`),
//!   `Cell`/`RefCell`/`UnsafeCell`/`OnceCell` (kind `cell`), `Atomic*` (kind `atomic`)
//! - `lazy_static! { static ref X: T = ... }` with interior-mutable types
//! - `thread_local! { static X: RefCell<...> / Cell<...> = ... }` (kind `thread_local`)
//!
//! Immutable statics and `const` items are never findings.

mod analyzer;
mod analyzer_visit;
mod classify;
mod modules;
mod pipeline;
mod resolve;
mod workspace;

pub use classify::classify_type;
pub use modules::resolve_crate_and_module;
pub use pipeline::{
    analyze_cache_with_config, analyze_paths, analyze_paths_with_config, analyze_source,
    analyze_source_with_config,
};

use crate::report::finding::Severity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Key identifying a crate within a package and target kind: (package dir, target kind, target name).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CrateKey {
    pub package_dir: String,
    pub target_kind: String,
    pub target_name: String,
}

impl std::fmt::Display for CrateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "({}, {}, {})",
            self.package_dir, self.target_kind, self.target_name
        )
    }
}

/// Classification of global mutable state kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobalStateKind {
    StaticMut,
    Lock,
    Cell,
    Atomic,
    ThreadLocal,
}

impl std::fmt::Display for GlobalStateKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaticMut => write!(f, "static_mut"),
            Self::Lock => write!(f, "lock"),
            Self::Cell => write!(f, "cell"),
            Self::Atomic => write!(f, "atomic"),
            Self::ThreadLocal => write!(f, "thread_local"),
        }
    }
}

/// Item visibility of a global state declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum GlobalStateVisibility {
    #[serde(rename = "pub")]
    Pub,
    #[serde(rename = "pub(crate)")]
    PubCrate,
    #[serde(rename = "pub(super)")]
    PubSuper,
    #[serde(rename = "private")]
    Private,
}

impl std::fmt::Display for GlobalStateVisibility {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pub => write!(f, "pub"),
            Self::PubCrate => write!(f, "pub(crate)"),
            Self::PubSuper => write!(f, "pub(super)"),
            Self::Private => write!(f, "private"),
        }
    }
}

impl GlobalStateVisibility {
    pub fn from_syn(vis: &syn::Visibility) -> Self {
        match vis {
            syn::Visibility::Public(_) => Self::Pub,
            syn::Visibility::Restricted(r) => {
                let p = r
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::");
                if p == "crate" {
                    Self::PubCrate
                } else if p == "super" {
                    Self::PubSuper
                } else {
                    Self::Private
                }
            }
            syn::Visibility::Inherited => Self::Private,
        }
    }
}

/// Fan-in bundle containing both the unique count and the sorted names.
#[derive(Debug, Clone, Default, Serialize, Deserialize, Eq)]
pub struct FanIn {
    pub count: usize,
    pub names: Vec<String>,
}

impl PartialEq for FanIn {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count && self.names == other.names
    }
}

impl PartialEq<usize> for FanIn {
    fn eq(&self, other: &usize) -> bool {
        self.count == *other
    }
}

impl PartialEq<FanIn> for usize {
    fn eq(&self, other: &FanIn) -> bool {
        *self == other.count
    }
}

impl From<Vec<String>> for FanIn {
    fn from(mut names: Vec<String>) -> Self {
        names.sort();
        names.dedup();
        Self {
            count: names.len(),
            names,
        }
    }
}

impl FanIn {
    pub fn new(mut names: Vec<String>) -> Self {
        names.sort();
        names.dedup();
        Self {
            count: names.len(),
            names,
        }
    }
}

/// Scope of a global state declaration (module-level vs function-local).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobalStateScope {
    Module,
    FnLocal,
}

impl std::fmt::Display for GlobalStateScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Module => write!(f, "module"),
            Self::FnLocal => write!(f, "fn_local"),
        }
    }
}

/// A single global mutable state finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GlobalStateFinding {
    pub path: String,
    pub line: usize,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub crate_name: String,
    pub visibility: GlobalStateVisibility,
    pub kind: GlobalStateKind,
    pub scope: GlobalStateScope,
    pub severity: Severity,
    pub fan_in_functions: FanIn,
    pub fan_in_modules: FanIn,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unresolved: usize,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

/// Aggregated metrics for a single crate root.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrateStateMetrics {
    pub total_findings: usize,
    pub static_mut_count: usize,
    pub lock_count: usize,
    pub cell_count: usize,
    pub atomic_count: usize,
    pub thread_local_count: usize,
    pub pub_count: usize,
    pub pub_crate_count: usize,
    pub pub_super_count: usize,
    pub private_count: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_kind: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_visibility: BTreeMap<String, usize>,
}

/// Sample unresolved reference site.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnresolvedReference {
    pub path: String,
    pub line: usize,
    pub reference: String,
    /// `not-found`, `outside-analyzed-crate`, `import-cycle`, or `ambiguous-glob`.
    /// Empty only when reading a legacy report that omitted the reason.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// Aggregated Global Mutable State Footprint (GMSF) metrics envelope.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GlobalStateMetrics {
    pub total_findings: usize,
    pub static_mut_count: usize,
    pub lock_count: usize,
    pub cell_count: usize,
    pub atomic_count: usize,
    pub thread_local_count: usize,
    pub pub_count: usize,
    pub pub_crate_count: usize,
    pub pub_super_count: usize,
    pub private_count: usize,
    pub unresolved: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub candidates: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub resolved: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_kind: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_visibility: BTreeMap<String, usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub per_crate: BTreeMap<String, CrateStateMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<GlobalStateFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved_samples: Vec<UnresolvedReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphaned_files: Vec<String>,
    /// Input files skipped because a Cargo `[workspace] exclude` entry covers them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_files: Vec<String>,
    /// Input files whose innermost enclosing package is not a member of its workspace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nonmember_files: Vec<String>,
}

impl GlobalStateMetrics {
    pub fn is_empty(&self) -> bool {
        self.total_findings == 0 && self.unresolved == 0 && self.findings.is_empty()
    }

    pub fn assert_conservation_invariant(&self) {
        assert_eq!(
            self.candidates,
            self.resolved + self.unresolved,
            "Conservation invariant violated: candidates ({}) != resolved ({}) + unresolved ({})",
            self.candidates,
            self.resolved,
            self.unresolved
        );
    }
}

#[derive(Debug, Clone)]
pub struct ImportEntry {
    pub target_path: String,
    pub is_alias: bool,
    pub is_pub: bool,
}

#[derive(Debug, Default, Clone)]
pub struct ModuleImports {
    pub aliases: HashMap<String, ImportEntry>,
    pub globs: Vec<String>,
}

#[cfg(test)]
mod tests;
