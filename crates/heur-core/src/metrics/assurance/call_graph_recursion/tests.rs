use super::*;

fn node(def_key: &str, name: &str, path: &str, line: usize) -> HirFnNode {
    HirFnNode {
        def_key: def_key.into(),
        name: name.into(),
        path: path.into(),
        line,
    }
}

fn edge(caller_key: &str, callee_key: &str, line: usize, is_guarded: bool) -> HirCallEdge {
    HirCallEdge {
        caller_key: caller_key.into(),
        callee_key: callee_key.into(),
        line,
        is_guarded,
    }
}

#[test]
fn empty_hir_graph_returns_empty_metrics() {
    let metrics = from_hir_graph(&[], &[]);
    assert!(metrics.is_empty());
    assert_eq!(metrics.total_functions, 0);
    assert_eq!(metrics.total_call_edges, 0);
    assert_eq!(metrics.self_recursive_count, 0);
    assert_eq!(metrics.mutual_recursion_cycles, 0);
    assert_eq!(metrics.mean_cgrcr, 0.0);
    assert_eq!(metrics.max_cgrcr, 0.0);
}

#[test]
fn direct_self_recursion_guarded_scores_one() {
    let nodes = vec![node("demo::fib", "fib", "src/lib.rs", 2)];
    let edges = vec![
        edge("demo::fib", "demo::fib", 6, true),
        edge("demo::fib", "demo::fib", 7, true),
    ];
    let metrics = from_hir_graph(&nodes, &edges);
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.self_recursive_count, 1);
    assert_eq!(metrics.mutual_recursion_cycles, 0);

    let f = &metrics.per_file[0].functions[0];
    assert_eq!(f.name, "fib");
    assert_eq!(f.kind, Some(RecursionKind::SelfRecursive));
    assert!(f.is_guarded);
    assert_eq!(f.self_calls, 2);
    assert_eq!(f.cgrcr, 1.0);
}

#[test]
fn direct_self_recursion_unguarded_scores_three() {
    let nodes = vec![node("demo::infinite", "infinite", "src/lib.rs", 2)];
    let edges = vec![edge("demo::infinite", "demo::infinite", 3, false)];
    let metrics = from_hir_graph(&nodes, &edges);
    assert_eq!(metrics.total_functions, 1);
    assert_eq!(metrics.self_recursive_count, 1);

    let f = &metrics.per_file[0].functions[0];
    assert_eq!(f.name, "infinite");
    assert_eq!(f.kind, Some(RecursionKind::SelfRecursive));
    assert!(!f.is_guarded);
    assert_eq!(f.cgrcr, 3.0);
}

#[test]
fn mutual_recursion_cycle_scores_size_squared_and_tracks_guard_status() {
    let nodes = vec![
        node("demo::ping", "ping", "src/lib.rs", 2),
        node("demo::pong", "pong", "src/lib.rs", 10),
    ];
    let edges = vec![
        edge("demo::ping", "demo::pong", 4, true),
        edge("demo::pong", "demo::ping", 12, false),
    ];
    let metrics = from_hir_graph(&nodes, &edges);
    assert_eq!(metrics.total_functions, 2);
    assert_eq!(metrics.mutual_recursion_cycles, 1);
    let file = &metrics.per_file[0];
    assert_eq!(file.cycles.len(), 1);
    assert_eq!(file.cycles[0].cycle_size, 2);
    assert_eq!(file.cycles[0].score, 4.0); // 2^2

    let ping = file.functions.iter().find(|f| f.name == "ping").unwrap();
    assert_eq!(ping.kind, Some(RecursionKind::MutualRecursive));
    assert_eq!(ping.cycle_size, 2);
    assert!(ping.is_guarded);
    assert_eq!(ping.cgrcr, 4.0);

    let pong = file.functions.iter().find(|f| f.name == "pong").unwrap();
    assert_eq!(pong.kind, Some(RecursionKind::MutualRecursive));
    assert_eq!(pong.cycle_size, 2);
    assert!(!pong.is_guarded);
    assert_eq!(pong.cgrcr, 4.0);
}

#[test]
fn both_self_and_mutual_recursion_combines_weights() {
    let nodes = vec![
        node("demo::a", "a", "src/lib.rs", 1),
        node("demo::b", "b", "src/lib.rs", 10),
    ];
    let edges = vec![
        edge("demo::a", "demo::a", 3, false),
        edge("demo::a", "demo::b", 4, true),
        edge("demo::b", "demo::a", 12, true),
    ];
    let metrics = from_hir_graph(&nodes, &edges);
    let a = metrics.per_file[0]
        .functions
        .iter()
        .find(|f| f.name == "a")
        .unwrap();
    assert_eq!(a.kind, Some(RecursionKind::Both));
    assert!(!a.is_guarded);
    assert_eq!(a.self_calls, 1);
    assert_eq!(a.cycle_size, 2);
    assert_eq!(a.cgrcr, 7.0); // 3.0 unguarded self + 4.0 mutual cycle
}

#[test]
fn clean_acyclic_dag_has_zero_cgrcr() {
    let nodes = vec![
        node("demo::a", "a", "src/lib.rs", 1),
        node("demo::b", "b", "src/lib.rs", 5),
        node("demo::c", "c", "src/lib.rs", 9),
    ];
    let edges = vec![
        edge("demo::a", "demo::b", 2, false),
        edge("demo::b", "demo::c", 6, false),
    ];
    let metrics = from_hir_graph(&nodes, &edges);
    assert_eq!(metrics.total_functions, 3);
    assert_eq!(metrics.total_call_edges, 2);
    assert_eq!(metrics.self_recursive_count, 0);
    assert_eq!(metrics.mutual_recursion_cycles, 0);
    assert_eq!(metrics.mean_cgrcr, 0.0);
    assert_eq!(metrics.max_cgrcr, 0.0);

    for f in &metrics.per_file[0].functions {
        assert_eq!(f.kind, None);
        assert_eq!(f.cgrcr, 0.0);
    }
}

#[test]
fn from_hir_graph_uses_canonical_def_keys_for_tarjan_scc() {
    let nodes = vec![
        node("demo::a::run", "a::run", "src/lib.rs", 1),
        node("demo::b::run", "b::run", "src/lib.rs", 10),
        node("demo::ping", "ping", "src/lib.rs", 20),
        node("demo::pong", "pong", "src/lib.rs", 30),
    ];
    let edges = vec![
        edge("demo::a::run", "demo::b::run", 2, false),
        edge("demo::ping", "demo::pong", 22, true),
        edge("demo::pong", "demo::ping", 32, true),
    ];
    let m = from_hir_graph(&nodes, &edges);
    assert_eq!(m.self_recursive_count, 0);
    assert_eq!(m.mutual_recursion_cycles, 1);
    let file = &m.per_file[0];
    let a = file.functions.iter().find(|f| f.name == "a::run").unwrap();
    assert_eq!(a.kind, None);
    let ping = file.functions.iter().find(|f| f.name == "ping").unwrap();
    assert_eq!(ping.kind, Some(RecursionKind::MutualRecursive));
    assert!(ping.is_guarded);
}

#[test]
fn from_hir_graph_separates_same_named_targets_and_dedups_repeated_target_units() {
    let nodes = vec![
        node(
            "demo[0000000000000001]::aaaaaaaaaaaaaaaa",
            "run",
            "src/lib.rs",
            1,
        ),
        node(
            "demo[0000000000000003]::aaaaaaaaaaaaaaaa",
            "run",
            "src/lib.rs",
            1,
        ),
        node(
            "demo[0000000000000002]::bbbbbbbbbbbbbbbb",
            "run",
            "src/main.rs",
            1,
        ),
    ];
    let edges = vec![edge(
        "demo[0000000000000002]::bbbbbbbbbbbbbbbb",
        "demo[0000000000000001]::aaaaaaaaaaaaaaaa",
        2,
        false,
    )];
    let m = from_hir_graph(&nodes, &edges);
    assert_eq!(m.self_recursive_count, 0);
    assert_eq!(m.mutual_recursion_cycles, 0);
    assert_eq!(m.max_cgrcr, 0.0);
    assert_eq!(m.total_functions, 2);
    assert_eq!(m.total_call_edges, 1);
}
