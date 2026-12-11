//! Call Graph Recursion & Cycle Detection (CGRCR) metric.
//!
//! Operates strictly on HIR `DefId`-resolved function nodes (`HirFnNode`) and directed call edges
//! (`HirCallEdge`) emitted by the `T2` `heur-hir` compiler pass, detecting direct self-recursion
//! and mutual recursion cycles using Tarjan's Strongly Connected Components (SCC) algorithm
//! (NASA/JPL Power of 10 Rule 1: "Avoid complex flow constructs, such as goto and recursion. A
//! code base must have an acyclic call graph so that worst-case stack depth can be statically
//! bounded"). When `T2` HIR call-graph data is absent, recursion metrics remain unavailable
//! rather than silently approximating with syntactic AST calls.
//!
//! Formula:
//! - Direct guarded self-recursion: weight 1.0
//! - Direct unguarded self-recursion: weight 3.0
//! - Mutual recursion cycle C: weight |C|^2
//! CGRCR(f) = w_self + w_mutual

mod graph;

pub use graph::from_hir_graph;

use serde::{Deserialize, Serialize};

/// A function node captured from rustc HIR with its canonical `DefId` key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HirFnNode {
    pub def_key: String,
    pub name: String,
    pub path: String,
    pub line: usize,
}

/// A directed call edge captured from rustc HIR (`DefId -> DefId`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HirCallEdge {
    pub caller_key: String,
    pub callee_key: String,
    pub line: usize,
    pub is_guarded: bool,
}

/// Classification of recursion kind for a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecursionKind {
    /// Direct self-recursion: function calls itself.
    SelfRecursive,
    /// Mutual recursion cycle: function is part of a cycle of size >= 2.
    MutualRecursive,
    /// Both self-recursive and involved in a mutual recursion cycle.
    Both,
}

impl std::fmt::Display for RecursionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SelfRecursive => write!(f, "self_recursive"),
            Self::MutualRecursive => write!(f, "mutual_recursive"),
            Self::Both => write!(f, "both"),
        }
    }
}

/// A mutual recursion cycle discovered in the call graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MutualCycleFinding {
    pub path: String,
    pub cycle_size: usize,
    pub members: Vec<String>,
    pub score: f64,
}

/// Metrics for an individual function analyzed for recursion.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FnRecursionMetrics {
    pub path: String,
    pub name: String,
    pub line: usize,
    pub kind: Option<RecursionKind>,
    pub is_guarded: bool,
    pub self_calls: usize,
    pub cycle_size: usize,
    pub cycle_members: Vec<String>,
    pub cgrcr: f64,
}

/// Per-file call graph recursion metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FileRecursionMetrics {
    pub path: String,
    pub total_functions: usize,
    pub total_call_edges: usize,
    pub self_recursive_count: usize,
    pub mutual_recursion_cycles: usize,
    pub mean_cgrcr: f64,
    pub max_cgrcr: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<FnRecursionMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cycles: Vec<MutualCycleFinding>,
}

/// Workspace-wide Call Graph Recursion & Cycle Detection (CGRCR) metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RecursionMetrics {
    pub total_functions: usize,
    pub total_call_edges: usize,
    pub self_recursive_count: usize,
    pub mutual_recursion_cycles: usize,
    pub mean_cgrcr: f64,
    pub max_cgrcr: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_file: Vec<FileRecursionMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspots: Vec<FnRecursionMetrics>,
}

impl RecursionMetrics {
    pub fn is_empty(&self) -> bool {
        self.total_functions == 0 && self.per_file.is_empty()
    }
}

#[cfg(test)]
mod tests;
