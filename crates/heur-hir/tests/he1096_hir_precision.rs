//! End-to-end rustc HIR integration tests for `[[HE1096]]`:
//! 1. HIR `DefId` call-graph resolution & dominating depth/cycle guards
//! 2. `error_swallowing` HIR `typeck_results`, tail-`.ok()`, and configurable markers
//! 3. `fn_loc_warn` deduplication for `async fn` coroutines and inner closures

use std::path::{Path, PathBuf};
use std::process::Command;

fn heur_bin() -> PathBuf {
    if let Ok(explicit) = std::env::var("HEUR_BIN") {
        if !explicit.is_empty() {
            return PathBuf::from(explicit);
        }
    }
    let sibling = Path::new(env!("CARGO_BIN_EXE_heur-hir"))
        .parent()
        .expect("heur-hir parent dir")
        .join(if cfg!(windows) { "heur.exe" } else { "heur" });
    assert!(
        sibling.is_file(),
        "sibling `heur` binary missing at {}; run `cargo +stable build -p heur --bin heur` first",
        sibling.display()
    );
    sibling
}

fn scratch(label: &str) -> tempfile::TempDir {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/he1096-tests");
    std::fs::create_dir_all(&dir).unwrap();
    tempfile::Builder::new()
        .prefix(&format!("{label}-"))
        .tempdir_in(dir)
        .unwrap()
}

/// Run `heur scan --no-report-file --format json` wrapping a direct rustc
/// compilation of `src/lib.rs` via `$RUSTC_WORKSPACE_WRAPPER`. This exercises
/// the full compiler HIR passes, collector flush, aggregation, and assurance
/// pipeline without Cargo network or registry overhead.
fn run_heur_scan(
    root: &Path,
    src_lib: &str,
    domain_toml: Option<&str>,
    policy_toml: Option<&str>,
) -> serde_json::Value {
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("out")).unwrap();
    std::fs::write(root.join("src/lib.rs"), src_lib).unwrap();
    if domain_toml.is_some() || policy_toml.is_some() {
        std::fs::create_dir_all(root.join(".heur")).unwrap();
    }
    if let Some(toml) = domain_toml {
        std::fs::write(root.join(".heur/domain.toml"), toml).unwrap();
    }
    if let Some(toml) = policy_toml {
        std::fs::write(root.join(".heur/policy.toml"), toml).unwrap();
    }

    let mut cmd = Command::new(heur_bin());
    cmd.current_dir(root)
        .args([
            "scan",
            "--no-report-file",
            "--format",
            "json",
            "--",
            "sh",
            "-c",
            r#""$RUSTC_WORKSPACE_WRAPPER" rustc --edition=2021 --crate-type=lib --crate-name=he1096_probe --out-dir=out src/lib.rs"#,
        ])
        .env("HEUR_HIR_BIN", env!("CARGO_BIN_EXE_heur-hir"))
        .env("CARGO_NET_OFFLINE", "true");

    let output = cmd.output().expect("execute heur scan");
    assert!(
        output.status.success(),
        "heur scan failed (exit {:?}):\nstderr:\n{}\nstdout:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout),
    );
    serde_json::from_slice(&output.stdout).expect("parse ObservationLedger JSON")
}

/// Regression for [[HE1096]] part 1 (HIR `DefId` call graph + dominating guards):
/// - Local closure `let run = |tx| ...; run(tx)` does NOT form a fake cycle with `other_mod::run`.
/// - `Wrapper::foo` calling `self.inner.foo()` (both inherent and trait impls) and `foo` calling
///   `other_mod::foo()` do NOT trigger false `self_recursive`.
/// - Real direct self-recursion (`unguarded_self`) and real mutual recursion (`ping <-> pong`)
///   STILL fire.
/// - Depth-guarded and visited-set-guarded walkers inside loops are recognized as bounded
///   (`is_guarded == true`, `cgrcr == 1.0`), while unguarded loop recursion remains unguarded
///   (`is_guarded == false`, `cgrcr == 3.0`).
///
/// Mutation proof:
/// - Disabling `CallGraphCollect` / reverting to leaf-name guessing produces false self-recursion
///   on `foo`/`Wrapper::foo` and a fake mutual cycle between `caller` and `other_mod::run`.
/// - Removing `MatchSource::Normal | MatchSource::Postfix` filtering in `src/hir/call_graph.rs`
///   causes `walk_unguarded_for` to look guarded via `ForLoopDesugar`.
/// - Removing block-statement dominance tracking causes `walk_visited_in_loop` and
///   `walk_depth_in_loop` to report `is_guarded == false`.
#[test]
fn hir_call_graph_precision_and_dominating_guards() {
    let root = scratch("callgraph");
    let src = r#"
#![allow(dead_code)]
use std::collections::HashSet;

pub mod other_mod {
    pub fn run(x: i32) -> i32 {
        super::caller(x)
    }

    pub fn foo() -> i32 {
        7
    }
}

pub fn caller(seed: i32) -> i32 {
    let run = |tx: i32| tx + 1;
    run(seed)
}

pub struct Inner;
impl Inner {
    pub fn foo(&self) -> i32 {
        1
    }
}

pub struct Wrapper {
    inner: Inner,
}

impl Wrapper {
    pub fn foo(&self) -> i32 {
        self.inner.foo()
    }
}

pub trait Delegate {
    fn step(&self) -> i32;
}

impl Delegate for Inner {
    fn step(&self) -> i32 {
        1
    }
}

impl Delegate for Wrapper {
    fn step(&self) -> i32 {
        self.inner.step()
    }
}

pub fn foo() -> i32 {
    other_mod::foo()
}

pub fn unguarded_self(n: u32) -> u32 {
    unguarded_self(n.wrapping_add(1))
}

pub fn ping(n: u32) -> u32 {
    if n == 0 {
        return 0;
    }
    pong(n - 1)
}

pub fn pong(n: u32) -> u32 {
    if n == 0 {
        return 0;
    }
    ping(n - 1)
}

pub fn walk_visited_in_loop(node: usize, visited: &mut HashSet<usize>, edges: &[usize]) {
    for &child in edges {
        if !visited.insert(child) {
            continue;
        }
        walk_visited_in_loop(child, visited, edges);
    }
}

pub fn walk_depth_in_loop(depth: usize, edges: &[usize]) {
    for &_child in edges {
        if depth >= 32 {
            break;
        }
        walk_depth_in_loop(depth + 1, edges);
    }
}

pub fn walk_unguarded_for(edges: &[usize]) {
    for &_child in edges {
        walk_unguarded_for(edges);
    }
}
"#;

    let report = run_heur_scan(root.path(), src, None, None);
    let recursion = &report["metrics_snapshot"]["assurance"]["recursion"];
    assert_eq!(
        recursion["mutual_recursion_cycles"].as_u64(),
        Some(1),
        "expected exactly 1 real mutual cycle (ping <-> pong), got: {recursion}"
    );

    let fns = recursion["per_file"][0]["functions"]
        .as_array()
        .expect("functions array");
    let find = |needle: &str| {
        fns.iter()
            .find(|f| f["name"].as_str() == Some(needle))
            .unwrap_or_else(|| panic!("missing fn `{needle}` in {fns:?}"))
    };

    // No false cycles or self-recursion on local closure / delegation / sibling module calls.
    for clean in [
        "caller",
        "other_mod::run",
        "Wrapper::foo",
        "<Wrapper as Delegate>::step",
        "foo",
    ] {
        let f = find(clean);
        assert!(
            f["kind"].is_null(),
            "expected no recursion for `{clean}`: {f}"
        );
        assert_eq!(f["self_calls"].as_u64(), Some(0), "{clean}");
    }

    // Real direct unguarded recursion still fires.
    let unguarded = find("unguarded_self");
    assert_eq!(unguarded["kind"].as_str(), Some("self_recursive"));
    assert_eq!(unguarded["is_guarded"].as_bool(), Some(false));
    assert_eq!(unguarded["cgrcr"].as_f64(), Some(3.0));

    // Real mutual recursion still fires.
    for mutual in ["ping", "pong"] {
        let f = find(mutual);
        assert_eq!(f["kind"].as_str(), Some("mutual_recursive"), "{mutual}");
        assert_eq!(f["cycle_size"].as_u64(), Some(2), "{mutual}");
        assert_eq!(f["is_guarded"].as_bool(), Some(true), "{mutual}");
    }

    // Dominating in-loop depth / visited-set guards are recognized as bounded.
    for bounded in ["walk_visited_in_loop", "walk_depth_in_loop"] {
        let f = find(bounded);
        assert_eq!(f["kind"].as_str(), Some("self_recursive"), "{bounded}");
        assert_eq!(f["is_guarded"].as_bool(), Some(true), "{bounded}");
        assert_eq!(f["cgrcr"].as_f64(), Some(1.0), "{bounded}");
    }

    // Unguarded `for` loop recursion stays unguarded (ForLoopDesugar must not mask it).
    let unguarded_for = find("walk_unguarded_for");
    assert_eq!(unguarded_for["kind"].as_str(), Some("self_recursive"));
    assert_eq!(unguarded_for["is_guarded"].as_bool(), Some(false));
    assert_eq!(unguarded_for["cgrcr"].as_f64(), Some(3.0));
}

/// Regression for [[HE1096]] part 2 + [[HE1112]] single-engine split:
/// - Syntactic T1 `error_swallowing`:
///   - Tail-expression `returns_result().ok()` returning `Option` is NOT flagged, while
///     statement `returns_result().ok();` IS flagged.
///   - Configured `justification_comment_markers` suppress marked `.ok();` discards while
///     unmarked sites still fire.
///   - `let _ = ...;` statements are NOT syntactically guessed in T1 ESPEI.
/// - Standalone T2 `error_swallowing_wildcard_discards`:
///   - `let _ = ...;` on non-`Result` types (`bool`, `Option`, `u64`, `Vec`, `()`, and external
///     std functions like `std::mem::take` and `Vec::pop`) are NOT reported.
///   - `let _ = returns_result();` IS reported with `is_result == true` at the exact source line.
#[test]
fn hir_error_swallowing_typeck_tail_ok_and_markers() {
    let root = scratch("error-swallowing");
    let src = r#"
#![allow(dead_code)]

fn returns_bool() -> bool { true }
fn returns_option() -> Option<i32> { Some(1) }
fn returns_u64() -> u64 { 99 }
fn returns_vec() -> Vec<u8> { Vec::new() }
fn returns_unit() {}
fn returns_result() -> Result<i32, &'static str> { Ok(1) }

pub fn tail_ok_return() -> Option<i32> {
    returns_result().ok()
}

pub fn statement_ok_discard() {
    returns_result().ok();
}

pub fn non_result_let_discards(mut buf: Vec<u8>) {
    let _ = returns_bool();
    let _ = returns_option();
    let _ = returns_u64();
    let _ = returns_vec();
    let _ = returns_unit();
    let _ = std::mem::take(&mut buf);
    let _ = buf.pop();
}

pub fn result_let_discard() {
    let _ = returns_result();
}

pub fn marked_discard() {
    returns_result().ok(); // discarded-error-ok: best effort
    // discarded-error-ok:
    returns_result().ok();
}
"#;

    let report = run_heur_scan(
        root.path(),
        src,
        None,
        Some("schema_version = 2\n[tiers]\nfast = [\"T0\", \"T1\"]\nfull = [\"T0\", \"T1\", \"T2\"]\n[gate]\nfail_on_new_denies = true\nfail_on_new_hazards = true\nfail_on_new_anti_gaming = true\nfail_on_expired_exemptions = true\nsuppression_gate = \"hazard_only\"\ncoverage_floor = 80.0\n[exclusions]\njustification_comment_markers = [\"discarded-error-ok:\"]\n"),
    );
    let es = &report["metrics_snapshot"]["assurance"]["error_swallowing"];
    let fns = es["per_file"][0]["functions"]
        .as_array()
        .expect("functions array");
    let find = |needle: &str| {
        fns.iter()
            .find(|f| f["name"].as_str() == Some(needle))
            .unwrap_or_else(|| panic!("missing fn `{needle}` in {fns:?}"))
    };

    // T1 syntactic ESPEI: handles `.ok();` & markers cleanly without guessing on `let _ =`.
    assert_eq!(find("tail_ok_return")["swallowed"].as_u64(), Some(0));
    assert_eq!(find("statement_ok_discard")["swallowed"].as_u64(), Some(1));
    assert_eq!(
        find("non_result_let_discards")["swallowed"].as_u64(),
        Some(0)
    );
    assert_eq!(find("result_let_discard")["swallowed"].as_u64(), Some(0));
    assert_eq!(find("marked_discard")["swallowed"].as_u64(), Some(0));
    assert_eq!(find("marked_discard")["acknowledged"].as_u64(), Some(2));

    // T2 compiler-proven `HirWildcardDiscard`: reports ONLY `let _ = <Result>`.
    let discards = report["metrics_snapshot"]["assurance"]["error_swallowing_wildcard_discards"]
        .as_array()
        .expect("error_swallowing_wildcard_discards array");
    let expected_line = src
        .lines()
        .enumerate()
        .find_map(|(idx, line)| {
            line.contains("let _ = returns_result();")
                .then_some((idx + 1) as u64)
        })
        .expect("result_let_discard line");
    assert_eq!(
        discards.len(),
        1,
        "expected exactly 1 compiler-proven Result wildcard discard (zero non-Result FPs), got: {discards:?}"
    );
    assert_eq!(discards[0]["is_result"].as_bool(), Some(true));
    assert_eq!(discards[0]["line"].as_u64(), Some(expected_line));
}

/// Regression for [[HE1096]] part 3 (async & closure `fn_loc_warn` dedup):
/// - An `async fn` over the SLOC threshold emits exactly ONE `fn_loc_warn` finding (not two).
/// - An `async fn` method over the SLOC threshold emits exactly ONE `fn_loc_warn` finding.
/// - A parent function containing a substantial inner closure (itself over threshold) and an
///   inner `async { ... }` block (itself over threshold) emits exactly ONE `fn_loc_warn` finding
///   (no duplicate overlapping findings).
/// - A short `async fn` under threshold emits zero findings.
///
/// Mutation proof:
/// - Removing the `is_desugared_async_fn_body` guard causes `long_async_fn` and
///   `Service::long_async_method` to emit 2 findings each (outer item + desugared coroutine).
/// - Removing the `has_enclosing_fn` guard causes `parent_with_large_closure` and
///   `parent_with_large_async_block` to emit 2 overlapping findings each.
#[test]
fn hir_fn_loc_warn_deduplicates_async_coroutines_and_inner_closures() {
    let root = scratch("fn-loc-dedup");
    let src = r#"
#![allow(dead_code)]

pub async fn long_async_fn(x: i32) -> i32 {
    let a = x + 1;
    let b = a + 1;
    let c = b + 1;
    let d = c + 1;
    let e = d + 1;
    let f = e + 1;
    let g = f + 1;
    let h = g + 1;
    let i = h + 1;
    let j = i + 1;
    j
}

pub struct Service;
impl Service {
    pub async fn long_async_method(&self, x: i32) -> i32 {
        let a = x + 1;
        let b = a + 1;
        let c = b + 1;
        let d = c + 1;
        let e = d + 1;
        let f = e + 1;
        let g = f + 1;
        let h = g + 1;
        let i = h + 1;
        let j = i + 1;
        j
    }
}

pub fn parent_with_large_closure(x: i32) -> i32 {
    let compute = |v: i32| {
        let a = v + 1;
        let b = a + 1;
        let c = b + 1;
        let d = c + 1;
        let e = d + 1;
        let f = e + 1;
        let g = f + 1;
        let h = g + 1;
        let i = h + 1;
        let j = i + 1;
        j
    };
    compute(x)
}

pub async fn parent_with_large_async_block(x: i32) -> i32 {
    let fut = async move {
        let a = x + 1;
        let b = a + 1;
        let c = b + 1;
        let d = c + 1;
        let e = d + 1;
        let f = e + 1;
        let g = f + 1;
        let h = g + 1;
        let i = h + 1;
        let j = i + 1;
        j
    };
    fut.await
}

pub async fn short_async_fn(x: i32) -> i32 {
    x + 1
}
"#;

    let report = run_heur_scan(
        root.path(),
        src,
        Some("schema_version = 2\n[diagnostic_shape]\nfn_loc = 8\n"),
        None,
    );
    // Atomic Diagnostic Shape cutover: `fn_loc_warn` must NEVER appear in `findings`.
    let findings = report["findings"].as_array().expect("findings array");
    assert!(
        findings
            .iter()
            .all(|f| f["finding"]["lint"].as_str() != Some("fn_loc_warn")),
        "fn_loc_warn must never appear in ledger.findings: {findings:#?}"
    );
    let fn_loc_items = report["diagnostic_shape"]["fn_loc_items"]
        .as_array()
        .expect("diagnostic_shape.fn_loc_items array");

    assert_eq!(
        fn_loc_items.len(),
        4,
        "expected exactly 4 fn_loc_warn diagnostic_shape items (1 per over-threshold fn), got {}:\n{:#?}",
        fn_loc_items.len(),
        fn_loc_items
    );

    let owners: Vec<&str> = fn_loc_items
        .iter()
        .map(|item| item["owner"].as_str().unwrap_or("<missing>"))
        .collect();
    for expected in [
        "long_async_fn",
        "Service::long_async_method",
        "parent_with_large_closure",
        "parent_with_large_async_block",
    ] {
        assert_eq!(
            owners.iter().filter(|&&o| o == expected).count(),
            1,
            "expected exactly 1 finding for `{expected}`, got owners: {owners:?}"
        );
    }
    assert!(
        !owners.contains(&"short_async_fn"),
        "short_async_fn must not trigger fn_loc_warn"
    );
}

/// Regression for [[HE1096]] (`HE1096-1` P1 ICE):
/// - Anonymous const bodies (`[0; std::mem::size_of::<u8>()]`, array type lengths,
///   const generic args, and anon const blocks with `let _ = ...`),
/// - Inline `const { std::mem::size_of::<u16>() }` blocks, and
/// - Nested `fn` / `const` / `impl` items inside a function body
/// must compile cleanly through `heur` without triggering a `typeck_results` owner ICE.
///
/// Mutation proof:
/// - Removing the `visit_anon_const` / `visit_nested_body` owner-boundary guard in
///   `src/hir/call_graph.rs` panics with a rustc ICE in `TypeckResults::expr_ty` when
///   visiting `[0; std::mem::size_of::<u8>()]`.
#[test]
fn hir_nested_const_and_item_bodies_do_not_ice() {
    let root = scratch("nested-bodies-no-ice");
    let src = r#"
#![allow(dead_code)]

struct Fixed<const N: usize>([u8; N]);

const fn const_size() -> usize {
    std::mem::size_of::<u8>()
}

fn helper() -> usize {
    1
}

fn returns_result() -> Result<usize, ()> {
    Ok(1)
}

pub fn with_anon_and_inline_consts() -> usize {
    let _arr = [0u8; std::mem::size_of::<u8>()];
    let _arr_with_let = [0u8; {
        let _ = const_size();
        2
    }];
    let _typed: [u8; std::mem::size_of::<u32>()] = [0; 4];
    let _fixed = Fixed::<{ std::mem::size_of::<u16>() }>([0; 2]);
    let inline = const {
        let _ = const_size();
        std::mem::size_of::<u16>()
    };
    const LOCAL_CONST: usize = std::mem::size_of::<u64>();

    fn nested_helper(n: usize) -> usize {
        if n == 0 {
            return helper();
        }
        nested_helper(n - 1)
    }

    struct LocalType;
    impl LocalType {
        fn local_method(&self) -> usize {
            helper()
        }
    }

    let _ = returns_result();
    inline + LOCAL_CONST + nested_helper(1) + LocalType.local_method()
}
"#;

    let report = run_heur_scan(root.path(), src, None, None);
    let recursion = &report["metrics_snapshot"]["assurance"]["recursion"];
    let fns = recursion["per_file"][0]["functions"]
        .as_array()
        .expect("functions array");
    let find = |needle: &str| {
        fns.iter()
            .find(|f| f["name"].as_str() == Some(needle))
            .unwrap_or_else(|| panic!("missing fn `{needle}` in {fns:?}"))
    };

    let outer = find("with_anon_and_inline_consts");
    assert!(
        outer["kind"].is_null(),
        "outer fn must not self-recurse: {outer}"
    );

    let nested = find("with_anon_and_inline_consts::nested_helper");
    assert_eq!(nested["kind"].as_str(), Some("self_recursive"));
    assert_eq!(nested["is_guarded"].as_bool(), Some(true));
    assert_eq!(nested["cgrcr"].as_f64(), Some(1.0));
}

/// Regression for [[HE1096]] (`HE1096-2` P2 crate/target identity collision):
/// - When a package has both a library target and a binary target named `demo`,
///   `bin::run()` calling `demo::run()` must NOT collide with `lib::run()` or
///   falsely report `lib::run` as unguarded self-recursion (`cgrcr = 3.0`).
/// - Cross-crate edges (`bin::run -> lib::run`) must still resolve via the
///   defining crate's `StableCrateId` + `DefPathHash`.
///
/// Mutation proof:
/// - Keying nodes/edges only by `{crate_name}::{def_path_str}` collapses `lib::run`
///   and `bin::run` onto `"demo::run"`, turning `bin::run() -> demo::run()` into a
///   false unguarded self-loop (`self_recursive_count == 1`, `cgrcr == 3.0`).
#[test]
fn hir_same_named_lib_and_bin_targets_do_not_collide() {
    let root = scratch("same-name-lib-bin");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::create_dir_all(root.path().join("out")).unwrap();
    std::fs::write(
        root.path().join("src/lib.rs"),
        "pub fn run() -> i32 {\n    1\n}\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join("src/main.rs"),
        "fn run() -> i32 {\n    demo::run()\n}\n\nfn main() {\n    let _ = run();\n}\n",
    )
    .unwrap();

    let mut cmd = Command::new(heur_bin());
    cmd.current_dir(root.path())
        .args([
            "scan",
            "--allow-uninitialized",
            "--no-report-file",
            "--format",
            "json",
            "--",
            "sh",
            "-c",
            concat!(
                r#""$RUSTC_WORKSPACE_WRAPPER" rustc --edition=2021 --crate-type=lib --crate-name=demo --out-dir=out src/lib.rs && "#,
                r#""$RUSTC_WORKSPACE_WRAPPER" rustc --edition=2021 --crate-type=bin --crate-name=demo --extern demo=out/libdemo.rlib --out-dir=out src/main.rs"#,
            ),
        ])
        .env("HEUR_HIR_BIN", env!("CARGO_BIN_EXE_heur-hir"))
        .env("CARGO_NET_OFFLINE", "true");

    let output = cmd.output().expect("execute heur scan for lib + bin");
    assert!(
        output.status.success(),
        "heur scan failed (exit {:?}):\nstderr:\n{}\nstdout:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout),
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse ObservationLedger JSON");

    let recursion = &report["metrics_snapshot"]["assurance"]["recursion"];
    assert_eq!(
        recursion["self_recursive_count"].as_u64(),
        Some(0),
        "lib::run and bin::run must not collide into self-recursion: {recursion}"
    );
    assert_eq!(
        recursion["mutual_recursion_cycles"].as_u64(),
        Some(0),
        "unexpected mutual cycle: {recursion}"
    );
    assert_eq!(recursion["max_cgrcr"].as_f64(), Some(0.0));

    let per_file = recursion["per_file"].as_array().expect("per_file array");
    let lib_file = per_file
        .iter()
        .find(|f| f["path"].as_str() == Some("src/lib.rs"))
        .unwrap_or_else(|| panic!("missing src/lib.rs in {per_file:?}"));
    let bin_file = per_file
        .iter()
        .find(|f| f["path"].as_str() == Some("src/main.rs"))
        .unwrap_or_else(|| panic!("missing src/main.rs in {per_file:?}"));

    let lib_run = lib_file["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"].as_str() == Some("run"))
        .expect("missing lib::run");
    assert!(
        lib_run["kind"].is_null(),
        "lib::run falsely recursive: {lib_run}"
    );
    assert_eq!(lib_run["self_calls"].as_u64(), Some(0));
    assert_eq!(lib_run["cgrcr"].as_f64(), Some(0.0));

    let bin_run = bin_file["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"].as_str() == Some("run"))
        .expect("missing bin::run");
    assert!(
        bin_run["kind"].is_null(),
        "bin::run falsely recursive: {bin_run}"
    );
    assert_eq!(bin_run["self_calls"].as_u64(), Some(0));
    assert_eq!(bin_run["cgrcr"].as_f64(), Some(0.0));

    // Proves both `main -> bin::run` and cross-crate `bin::run -> lib::run` resolved.
    assert_eq!(
        bin_file["total_call_edges"].as_u64(),
        Some(2),
        "expected cross-crate bin::run -> lib::run and main -> bin::run edges: {bin_file}"
    );
}
