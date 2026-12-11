//! Tarjan SCC cycle detection and graph metric aggregation for CGRCR.

use super::{
    FileRecursionMetrics, FnRecursionMetrics, HirCallEdge, HirFnNode, MutualCycleFinding,
    RecursionKind, RecursionMetrics,
};
use std::collections::{BTreeMap, HashMap, HashSet};

pub(super) struct CycleInfo {
    pub(super) cycle_size: usize,
    pub(super) members: Vec<String>,
    pub(super) score: f64,
    pub(super) scc_id: usize,
}

pub(super) struct GraphEdgeSummary {
    pub(super) adj: Vec<Vec<usize>>,
    pub(super) self_calls_count: Vec<usize>,
    pub(super) any_unguarded_self: Vec<bool>,
    pub(super) out_edge_counts: Vec<usize>,
    pub(super) resolved_edges: Vec<(usize, usize, bool)>,
}

pub(super) struct GuardStatus {
    pub(super) unguarded_self: bool,
    pub(super) unguarded_cycle: bool,
}

pub(super) fn build_fn_metric(
    path: String,
    name: String,
    line: usize,
    self_calls: usize,
    guards: GuardStatus,
    cycle_info: Option<&CycleInfo>,
) -> FnRecursionMetrics {
    let is_self = self_calls > 0;
    let is_mutual = cycle_info.is_some();

    let kind = match (is_self, is_mutual) {
        (true, true) => Some(RecursionKind::Both),
        (true, false) => Some(RecursionKind::SelfRecursive),
        (false, true) => Some(RecursionKind::MutualRecursive),
        (false, false) => None,
    };
    let is_guarded = match (is_self, is_mutual) {
        (true, true) => !guards.unguarded_self && !guards.unguarded_cycle,
        (true, false) => !guards.unguarded_self,
        (false, true) => !guards.unguarded_cycle,
        (false, false) => true,
    };
    let w_self = if is_self {
        if is_guarded {
            1.0
        } else {
            3.0
        }
    } else {
        0.0
    };
    let (cycle_size, cycle_members, w_mutual) = match cycle_info {
        Some(info) => (info.cycle_size, info.members.clone(), info.score),
        None => (0, Vec::new(), 0.0),
    };

    FnRecursionMetrics {
        path,
        name,
        line,
        kind,
        is_guarded,
        self_calls,
        cycle_size,
        cycle_members,
        cgrcr: w_self + w_mutual,
    }
}

pub(super) fn mark_unguarded_cycle_edges(
    n: usize,
    edges: &[(usize, usize, bool)],
    node_in_cycle: &HashMap<usize, CycleInfo>,
) -> Vec<bool> {
    let mut unguarded = vec![false; n];
    for &(caller_idx, callee_idx, is_guarded) in edges {
        if caller_idx == callee_idx || is_guarded {
            continue;
        }
        if let (Some(c_scc), Some(t_scc)) = (
            node_in_cycle.get(&caller_idx),
            node_in_cycle.get(&callee_idx),
        ) {
            if c_scc.scc_id == t_scc.scc_id {
                unguarded[caller_idx] = true;
            }
        }
    }
    unguarded
}

fn dedup_hir_nodes(nodes: &[HirFnNode]) -> Vec<HirFnNode> {
    let mut unique_nodes: Vec<HirFnNode> = Vec::new();
    let mut seen_keys: HashSet<&str> = HashSet::new();
    let mut sorted_nodes: Vec<&HirFnNode> = nodes.iter().collect();
    sorted_nodes.sort();
    for node in sorted_nodes {
        if seen_keys.insert(node.def_key.as_str()) {
            unique_nodes.push(node.clone());
        }
    }
    unique_nodes
}

fn build_hir_edges(unique_nodes: &[HirFnNode], edges: &[HirCallEdge]) -> GraphEdgeSummary {
    let n = unique_nodes.len();
    let key_to_idx: HashMap<&str, usize> = unique_nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| (node.def_key.as_str(), idx))
        .collect();

    let mut summary = GraphEdgeSummary {
        adj: vec![Vec::new(); n],
        self_calls_count: vec![0; n],
        any_unguarded_self: vec![false; n],
        out_edge_counts: vec![0; n],
        resolved_edges: Vec::new(),
    };

    let mut sorted_edges: Vec<&HirCallEdge> = edges.iter().collect();
    sorted_edges.sort();
    sorted_edges.dedup();
    for edge in sorted_edges {
        let (Some(&caller_idx), Some(&callee_idx)) = (
            key_to_idx.get(edge.caller_key.as_str()),
            key_to_idx.get(edge.callee_key.as_str()),
        ) else {
            continue;
        };
        summary.out_edge_counts[caller_idx] += 1;
        summary
            .resolved_edges
            .push((caller_idx, callee_idx, edge.is_guarded));
        if caller_idx == callee_idx {
            summary.self_calls_count[caller_idx] += 1;
            if !edge.is_guarded {
                summary.any_unguarded_self[caller_idx] = true;
            }
        }
        if !summary.adj[caller_idx].contains(&callee_idx) {
            summary.adj[caller_idx].push(callee_idx);
        }
    }
    summary
}

fn collect_hir_cycles(
    unique_nodes: &[HirFnNode],
    sccs: &[Vec<usize>],
) -> (
    HashMap<usize, CycleInfo>,
    BTreeMap<String, Vec<MutualCycleFinding>>,
) {
    let mut node_in_cycle = HashMap::new();
    let mut cycles_by_file: BTreeMap<String, Vec<MutualCycleFinding>> = BTreeMap::new();

    for (scc_id, scc) in sccs.iter().enumerate() {
        if scc.len() < 2 {
            continue;
        }
        let cycle_size = scc.len();
        let score = (cycle_size as f64).powi(2);
        let mut sorted_scc = scc.clone();
        sorted_scc.sort_by(|&a, &b| {
            unique_nodes[a]
                .path
                .cmp(&unique_nodes[b].path)
                .then_with(|| unique_nodes[a].line.cmp(&unique_nodes[b].line))
                .then_with(|| unique_nodes[a].name.cmp(&unique_nodes[b].name))
        });
        let members: Vec<String> = sorted_scc
            .iter()
            .map(|&idx| unique_nodes[idx].name.clone())
            .collect();
        let anchor_path = unique_nodes[sorted_scc[0]].path.clone();

        for &idx in &sorted_scc {
            node_in_cycle.insert(
                idx,
                CycleInfo {
                    cycle_size,
                    members: members.clone(),
                    score,
                    scc_id,
                },
            );
        }
        let entry = cycles_by_file.entry(anchor_path.clone()).or_default();
        if !entry
            .iter()
            .any(|c| c.cycle_size == cycle_size && c.members == members)
        {
            entry.push(MutualCycleFinding {
                path: anchor_path,
                cycle_size,
                members,
                score,
            });
        }
    }
    (node_in_cycle, cycles_by_file)
}

fn insert_dedup_fn_metric(
    file_entry: &mut BTreeMap<(usize, String), (FnRecursionMetrics, usize)>,
    slot_key: (usize, String),
    metric: FnRecursionMetrics,
    edges_for_node: usize,
) {
    match file_entry.get_mut(&slot_key) {
        Some((existing, existing_edges)) => {
            let replace = metric.cgrcr > existing.cgrcr
                || (metric.cgrcr == existing.cgrcr && !metric.is_guarded && existing.is_guarded)
                || (metric.cgrcr == existing.cgrcr
                    && metric.is_guarded == existing.is_guarded
                    && edges_for_node > *existing_edges);
            if replace {
                *existing = metric;
                *existing_edges = edges_for_node;
            }
        }
        None => {
            file_entry.insert(slot_key, (metric, edges_for_node));
        }
    }
}

fn build_hir_per_file(
    per_file_fns: BTreeMap<String, BTreeMap<(usize, String), (FnRecursionMetrics, usize)>>,
    mut cycles_by_file: BTreeMap<String, Vec<MutualCycleFinding>>,
) -> (Vec<FileRecursionMetrics>, Vec<FnRecursionMetrics>) {
    let mut per_file = Vec::with_capacity(per_file_fns.len());
    let mut all_functions = Vec::new();
    for (path, fn_map) in per_file_fns {
        let mut functions = Vec::with_capacity(fn_map.len());
        let mut total_call_edges = 0usize;
        for (_, (metric, edge_count)) in fn_map {
            total_call_edges += edge_count;
            functions.push(metric);
        }
        let total_functions = functions.len();
        let self_recursive_count = functions.iter().filter(|f| f.self_calls > 0).count();
        let cycles = cycles_by_file.remove(&path).unwrap_or_default();
        let mutual_recursion_cycles = cycles.len();
        let sum: f64 = functions.iter().map(|f| f.cgrcr).sum();
        let max_cgrcr: f64 = functions.iter().map(|f| f.cgrcr).fold(0.0, f64::max);
        let mean_cgrcr = if total_functions == 0 {
            0.0
        } else {
            sum / total_functions as f64
        };
        all_functions.extend(functions.clone());
        per_file.push(FileRecursionMetrics {
            path,
            total_functions,
            total_call_edges,
            self_recursive_count,
            mutual_recursion_cycles,
            mean_cgrcr,
            max_cgrcr,
            functions,
            cycles,
        });
    }
    (per_file, all_functions)
}

/// Build workspace-wide [`RecursionMetrics`] directly from HIR `DefId`-resolved
/// nodes and edges before running Tarjan's SCC.
pub fn from_hir_graph(nodes: &[HirFnNode], edges: &[HirCallEdge]) -> RecursionMetrics {
    if nodes.is_empty() {
        return RecursionMetrics::default();
    }
    let unique_nodes = dedup_hir_nodes(nodes);
    let n = unique_nodes.len();
    let summary = build_hir_edges(&unique_nodes, edges);
    let sccs = tarjan_scc(n, &summary.adj);
    let (node_in_cycle, cycles_by_file) = collect_hir_cycles(&unique_nodes, &sccs);
    let unguarded_cycle = mark_unguarded_cycle_edges(n, &summary.resolved_edges, &node_in_cycle);

    let mut per_file_fns: BTreeMap<String, BTreeMap<(usize, String), (FnRecursionMetrics, usize)>> =
        BTreeMap::new();
    for (idx, node) in unique_nodes.iter().enumerate() {
        let metric = build_fn_metric(
            node.path.clone(),
            node.name.clone(),
            node.line,
            summary.self_calls_count[idx],
            GuardStatus {
                unguarded_self: summary.any_unguarded_self[idx],
                unguarded_cycle: unguarded_cycle[idx],
            },
            node_in_cycle.get(&idx),
        );
        let file_entry = per_file_fns.entry(node.path.clone()).or_default();
        insert_dedup_fn_metric(
            file_entry,
            (node.line, node.name.clone()),
            metric,
            summary.out_edge_counts[idx],
        );
    }

    let (per_file, all_functions) = build_hir_per_file(per_file_fns, cycles_by_file);
    aggregate_file_metrics(per_file, all_functions)
}

pub(super) fn aggregate_file_metrics(
    mut per_file: Vec<FileRecursionMetrics>,
    all_functions: Vec<FnRecursionMetrics>,
) -> RecursionMetrics {
    per_file.sort_by(|a, b| {
        b.max_cgrcr
            .partial_cmp(&a.max_cgrcr)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.mean_cgrcr
                    .partial_cmp(&a.mean_cgrcr)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.path.cmp(&b.path))
    });

    let total_functions: usize = per_file.iter().map(|f| f.total_functions).sum();
    let total_call_edges: usize = per_file.iter().map(|f| f.total_call_edges).sum();
    let self_recursive_count: usize = per_file.iter().map(|f| f.self_recursive_count).sum();
    let mutual_recursion_cycles: usize = per_file.iter().map(|f| f.mutual_recursion_cycles).sum();

    let (mean_cgrcr, max_cgrcr) = if total_functions == 0 {
        (0.0, 0.0)
    } else {
        let sum: f64 = all_functions.iter().map(|f| f.cgrcr).sum();
        let max: f64 = all_functions.iter().map(|f| f.cgrcr).fold(0.0, f64::max);
        (sum / total_functions as f64, max)
    };

    let mut hotspots: Vec<FnRecursionMetrics> = all_functions
        .into_iter()
        .filter(|f| f.cgrcr > 0.0)
        .collect();
    hotspots.sort_by(|a, b| {
        b.cgrcr
            .partial_cmp(&a.cgrcr)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.cycle_size.cmp(&a.cycle_size))
            .then_with(|| b.self_calls.cmp(&a.self_calls))
            .then_with(|| a.name.cmp(&b.name))
    });
    hotspots.truncate(10);

    RecursionMetrics {
        total_functions,
        total_call_edges,
        self_recursive_count,
        mutual_recursion_cycles,
        mean_cgrcr,
        max_cgrcr,
        per_file,
        hotspots,
    }
}

/// Tarjan's Strongly Connected Components (SCC) algorithm.
pub(super) fn tarjan_scc(n: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    struct State<'a> {
        adj: &'a [Vec<usize>],
        index: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        sccs: Vec<Vec<usize>>,
    }

    impl<'a> State<'a> {
        fn strongconnect(&mut self, v: usize) {
            let v_index = self.index;
            self.indices[v] = Some(v_index);
            self.lowlink[v] = v_index;
            self.index += 1;
            self.stack.push(v);
            self.on_stack[v] = true;

            for &w in &self.adj[v] {
                match self.indices[w] {
                    None => {
                        self.strongconnect(w);
                        self.lowlink[v] = self.lowlink[v].min(self.lowlink[w]);
                    }
                    Some(w_index) if self.on_stack[w] => {
                        self.lowlink[v] = self.lowlink[v].min(w_index);
                    }
                    Some(_) => {}
                }
            }

            if self.lowlink[v] == v_index {
                let mut scc = Vec::new();
                while let Some(w) = self.stack.pop() {
                    self.on_stack[w] = false;
                    scc.push(w);
                    if w == v {
                        break;
                    }
                }
                self.sccs.push(scc);
            }
        }
    }

    let mut state = State {
        adj,
        index: 0,
        indices: vec![None; n],
        lowlink: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        sccs: Vec::new(),
    };

    for v in 0..n {
        if state.indices[v].is_none() {
            state.strongconnect(v);
        }
    }

    state.sccs
}
