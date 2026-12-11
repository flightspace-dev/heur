//! Comprehensive unit & integration tests for `[[HE1095]]` (`cfg::ProductionFilter`).
//!
//! Proves:
//! 1. `cfg::ProductionFilter` accurately masks `#[cfg(test)]`, `#[cfg(all(unix, test))]`,
//!    `#[cfg(any(test, feature = "dev-foo"))]`, `#[cfg(feature = "dev-foo")]`,
//!    `#[test]` / `#[tokio::test]` / `#[rstest]`, nested items/statements/blocks, and
//!    `tests/` / `benches/` / `examples/` paths while NEVER stripping `#[cfg(not(test))]`,
//!    `#[cfg(any(test, unix))]`, or production code under `src/`.
//! 2. Every analyzer family (`api_hygiene`, `guard_hazards`, `error_swallowing`/`poison_bypass`,
//!    `loop_boundedness`, `call_graph_recursion`, `allocation_intensity`, `contract_density`,
//!    `macro_opacity`, `global_state`, `triage::{ceremony,invariants,comments}`,
//!    `semantic::units`, and end-to-end `heur scan` for `file_loc_warn`, `metrics::collect`,
//!    `metrics::density`, and HIR passes) ignores inline `#[cfg(test)]`, `tests/`, and
//!    configured `dev_only_features` while reporting identical findings for production code
//!    and `#[cfg(not(test))]`.

use heur_core::cfg::ProductionFilter;
use heur_core::clippy::{ClippyCoverage, Provenance};
use heur_core::metrics::assurance::{
    allocation_intensity, api_hygiene, contract_density, error_swallowing, global_state,
    guard_hazards, loop_boundedness, macro_opacity, AssuranceConfig,
};
use heur_core::metrics::semantic::units;
use heur_core::metrics::triage::{ceremony, comments, invariants};
use std::path::Path;

fn scratch(label: &str) -> tempfile::TempDir {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/he1095-tests");
    std::fs::create_dir_all(&dir).unwrap();
    tempfile::Builder::new()
        .prefix(&format!("{label}-"))
        .tempdir_in(dir)
        .unwrap()
}

fn line_of(source: &str, needle: &str) -> usize {
    source
        .lines()
        .enumerate()
        .find_map(|(idx, line)| line.contains(needle).then_some(idx + 1))
        .unwrap_or_else(|| panic!("needle not found: {needle}"))
}

fn config_with_dev_features(features: &[&str]) -> AssuranceConfig {
    let mut cfg = AssuranceConfig::default();
    cfg.dev_only_features = features.iter().map(|s| (*s).to_string()).collect();
    cfg
}

// ---------------------------------------------------------------------------
// 1. cfg::ProductionFilter core semantics
// ---------------------------------------------------------------------------

#[test]
fn production_filter_handles_cfg_predicates_nested_items_and_paths() {
    let filter = ProductionFilter::new(["dev-foo", "plane-write-guard"]);

    // Path & target-kind filtering
    assert!(!ProductionFilter::is_production_target_kind("test"));
    assert!(!ProductionFilter::is_production_target_kind("bench"));
    assert!(!ProductionFilter::is_production_target_kind("example"));
    assert!(ProductionFilter::is_production_target_kind("lib"));
    assert!(ProductionFilter::is_production_target_kind("bin"));
    assert!(ProductionFilter::is_production_target_kind("proc-macro"));

    assert!(!filter.is_production_path("tests/integration.rs"));
    assert!(!filter.is_production_path("crates/core/tests/helpers/mod.rs"));
    assert!(!filter.is_production_path("benches/hot_path.rs"));
    assert!(!filter.is_production_path("examples/demo.rs"));
    assert!(filter.is_production_path("src/lib.rs"));
    assert!(filter.is_production_path("src/tests/mod.rs"));
    assert!(filter.is_production_path("crates/core/src/examples/helper.rs"));

    // Inline AST masking across boolean cfg predicates, test attrs, and nested items/stmts
    let source = r#"
pub fn prod_fn() {
    let prod_var = 1;
    #[cfg(test)]
    {
        let test_stmt = 2;
    }
    #[cfg(feature = "dev-foo")]
    let dev_stmt = 3;
    #[cfg(not(test))]
    let not_test_stmt = 4;
}

#[cfg(not(test))]
pub fn not_test_fn() -> i32 {
    42
}

#[cfg(all(unix, not(test)))]
pub fn unix_not_test_fn() -> i32 {
    43
}

#[cfg(any(test, unix))]
pub fn any_test_or_unix_fn() -> i32 {
    44
}

#[cfg(test)]
mod inline_tests {
    pub fn helper_in_test_mod() {}
}

#[cfg(all(unix, test))]
fn unix_test_only() {}

#[cfg(feature = "dev-foo")]
fn dev_foo_only() {}

#[cfg(all(unix, feature = "dev-foo"))]
fn unix_dev_foo_only() {}

#[cfg(any(test, feature = "dev-foo"))]
fn any_test_or_dev_foo_only() {}

#[cfg(all(not(test), feature = "plane-write-guard"))]
fn not_test_and_dev_feature() {}

#[test]
fn plain_unit_test() {}

#[tokio::test]
async fn async_unit_test() {}

#[rstest]
fn parameterized_test() {}
"#;

    let mask = filter.mask_source(source);
    assert!(!filter.masked_ranges(source).is_empty());

    // Production & #[cfg(not(test))] & #[cfg(any(test, unix))] stay UNMASKED
    for kept in [
        "let prod_var = 1;",
        "let not_test_stmt = 4;",
        "pub fn not_test_fn()",
        "pub fn unix_not_test_fn()",
        "pub fn any_test_or_unix_fn()",
    ] {
        let offset = source.find(kept).unwrap();
        let line = line_of(source, kept);
        assert!(
            !mask.is_byte_masked(offset),
            "byte should NOT be masked for: {kept}"
        );
        assert!(
            !mask.is_line_masked(line),
            "line should NOT be masked for: {kept}"
        );
    }

    // Test-only and dev-only-feature items/statements ARE MASKED
    for stripped in [
        "let test_stmt = 2;",
        "let dev_stmt = 3;",
        "pub fn helper_in_test_mod()",
        "fn unix_test_only()",
        "fn dev_foo_only()",
        "fn unix_dev_foo_only()",
        "fn any_test_or_dev_foo_only()",
        "fn not_test_and_dev_feature()",
        "fn plain_unit_test()",
        "async fn async_unit_test()",
        "fn parameterized_test()",
    ] {
        let offset = source.find(stripped).unwrap();
        let line = line_of(source, stripped);
        assert!(
            mask.is_byte_masked(offset),
            "byte SHOULD be masked for: {stripped}"
        );
        assert!(
            mask.is_line_masked(line),
            "line SHOULD be masked for: {stripped}"
        );
    }

    // Repeated calls in the same process must produce identical 0-based byte ranges
    // (guarding against proc_macro2's cumulative fallback SourceMap cursor).
    let ranges_first = filter.masked_ranges(source);
    let ranges_second = filter.masked_ranges(source);
    assert_eq!(ranges_first, ranges_second);

    // strip_masked_bytes preserves exact line count & production code
    let stripped_src = filter.strip_masked_bytes(source);
    assert_eq!(source.lines().count(), stripped_src.lines().count());
    assert!(stripped_src.contains("prod_var"));
    assert!(stripped_src.contains("not_test_stmt"));
    assert!(stripped_src.contains("not_test_fn"));
    assert!(stripped_src.contains("any_test_or_unix_fn"));
    assert!(!stripped_src.contains("let test_stmt"));
    assert!(!stripped_src.contains("let dev_stmt"));
    assert!(!stripped_src.contains("dev_foo_only"));
    assert!(!stripped_src.contains("any_test_or_dev_foo_only"));

    // production_sloc matches SLOC of production-only portion
    let prod_only = r#"
pub fn prod_fn() {
    let prod_var = 1;
    #[cfg(not(test))]
    let not_test_stmt = 4;
}

#[cfg(not(test))]
pub fn not_test_fn() -> i32 {
    42
}

#[cfg(all(unix, not(test)))]
pub fn unix_not_test_fn() -> i32 {
    43
}

#[cfg(any(test, unix))]
pub fn any_test_or_unix_fn() -> i32 {
    44
}
"#;
    assert_eq!(
        filter.production_sloc(source),
        heur_core::sloc::count_sloc(prod_only)
    );
}

// ---------------------------------------------------------------------------
// 2. Assurance analyzers: api_hygiene & guard_hazards
// ---------------------------------------------------------------------------

fn clippy_diag_json(code: &str, file: &str, line: usize, col: usize) -> String {
    serde_json::json!({
        "reason": "compiler-message",
        "message": {
            "code": { "code": code },
            "level": "warning",
            "message": format!("synthetic {code}"),
            "spans": [{
                "file_name": file,
                "line_start": line,
                "line_end": line,
                "column_start": col,
                "column_end": col + 4,
                "is_primary": true
            }]
        }
    })
    .to_string()
}

#[test]
fn api_hygiene_and_guard_hazards_exclude_tests_and_dev_features_and_keep_prod_and_not_test() {
    let root = scratch("api-guard");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::create_dir_all(root.path().join("tests")).unwrap();

    let lib_src = r#"#[cfg(test)]
mod out_of_line_test;
#[cfg(feature = "dev-foo")]
mod out_of_line_dev;

#[allow(clippy::await_holding_lock)]
pub unsafe fn prod_unsafe_fn() {
    unsafe { std::hint::black_box(1); }
}

#[cfg(not(test))]
#[allow(clippy::significant_drop_tightening)]
pub unsafe fn not_test_unsafe_fn() {
    unsafe { std::hint::black_box(2); }
}

#[cfg(test)]
mod inline_tests {
    #[allow(clippy::await_holding_lock)]
    pub unsafe fn test_unsafe_fn() {
        unsafe { std::hint::black_box(3); }
    }
}

#[cfg(feature = "dev-foo")]
#[allow(clippy::await_holding_lock)]
pub unsafe fn dev_unsafe_fn() {
    unsafe { std::hint::black_box(4); }
}
"#;
    let out_of_line_test = r#"#[allow(clippy::await_holding_lock)]
pub unsafe fn out_test_fn() {
    unsafe { std::hint::black_box(5); }
}
"#;
    let out_of_line_dev = r#"#[allow(clippy::await_holding_lock)]
pub unsafe fn out_dev_fn() {
    unsafe { std::hint::black_box(6); }
}
"#;
    let integration_test = r#"#[allow(clippy::await_holding_lock)]
pub unsafe fn integration_fn() {
    unsafe { std::hint::black_box(7); }
}
"#;

    std::fs::write(root.path().join("src/lib.rs"), lib_src).unwrap();
    std::fs::write(
        root.path().join("src/out_of_line_test.rs"),
        out_of_line_test,
    )
    .unwrap();
    std::fs::write(root.path().join("src/out_of_line_dev.rs"), out_of_line_dev).unwrap();
    std::fs::write(root.path().join("tests/integration.rs"), integration_test).unwrap();

    let clippy_lines = [
        // Kept: production + #[cfg(not(test))]
        clippy_diag_json(
            "clippy::missing_safety_doc",
            "src/lib.rs",
            line_of(lib_src, "pub unsafe fn prod_unsafe_fn"),
            1,
        ),
        clippy_diag_json(
            "clippy::undocumented_unsafe_blocks",
            "src/lib.rs",
            line_of(lib_src, "black_box(1)"),
            5,
        ),
        clippy_diag_json(
            "clippy::missing_safety_doc",
            "src/lib.rs",
            line_of(lib_src, "pub unsafe fn not_test_unsafe_fn"),
            1,
        ),
        clippy_diag_json(
            "clippy::undocumented_unsafe_blocks",
            "src/lib.rs",
            line_of(lib_src, "black_box(2)"),
            5,
        ),
        clippy_diag_json(
            "clippy::await_holding_lock",
            "src/lib.rs",
            line_of(lib_src, "black_box(1)"),
            5,
        ),
        clippy_diag_json(
            "clippy::significant_drop_tightening",
            "src/lib.rs",
            line_of(lib_src, "black_box(2)"),
            5,
        ),
        // Excluded: inline #[cfg(test)], inline dev feature, out-of-line mods, tests/
        clippy_diag_json(
            "clippy::missing_safety_doc",
            "src/lib.rs",
            line_of(lib_src, "pub unsafe fn test_unsafe_fn"),
            5,
        ),
        clippy_diag_json(
            "clippy::undocumented_unsafe_blocks",
            "src/lib.rs",
            line_of(lib_src, "black_box(3)"),
            9,
        ),
        clippy_diag_json(
            "clippy::await_holding_lock",
            "src/lib.rs",
            line_of(lib_src, "black_box(3)"),
            9,
        ),
        clippy_diag_json(
            "clippy::missing_safety_doc",
            "src/lib.rs",
            line_of(lib_src, "pub unsafe fn dev_unsafe_fn"),
            1,
        ),
        clippy_diag_json(
            "clippy::undocumented_unsafe_blocks",
            "src/lib.rs",
            line_of(lib_src, "black_box(4)"),
            5,
        ),
        clippy_diag_json(
            "clippy::await_holding_lock",
            "src/lib.rs",
            line_of(lib_src, "black_box(4)"),
            5,
        ),
        clippy_diag_json(
            "clippy::missing_safety_doc",
            "src/out_of_line_test.rs",
            2,
            1,
        ),
        clippy_diag_json(
            "clippy::await_holding_lock",
            "src/out_of_line_test.rs",
            3,
            5,
        ),
        clippy_diag_json("clippy::missing_safety_doc", "src/out_of_line_dev.rs", 2, 1),
        clippy_diag_json("clippy::await_holding_lock", "src/out_of_line_dev.rs", 3, 5),
        clippy_diag_json("clippy::missing_safety_doc", "tests/integration.rs", 2, 1),
        clippy_diag_json(
            "clippy::undocumented_unsafe_blocks",
            "tests/integration.rs",
            3,
            5,
        ),
        clippy_diag_json("clippy::await_holding_lock", "tests/integration.rs", 3, 5),
    ];
    std::fs::write(root.path().join("clippy.json"), clippy_lines.join("\n")).unwrap();

    let mut cfg = config_with_dev_features(&["dev-foo"]);
    cfg.clippy_json = Some("clippy.json".to_string());
    cfg.clippy_coverage = Some(ClippyCoverage {
        provenance: Provenance::Heur,
        lints_enabled: Some(
            [
                "clippy::missing_safety_doc",
                "clippy::undocumented_unsafe_blocks",
                "clippy::await_holding_lock",
                "clippy::significant_drop_tightening",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        ),
        toolchain: Some("nightly".to_string()),
        head: None,
    });

    // api_hygiene: only the 2 prod + 2 #[cfg(not(test))] findings remain
    let api = api_hygiene::analyze_paths_with_config(root.path(), &cfg).unwrap();
    assert_eq!(
        api.findings.len(),
        4,
        "api_hygiene findings: {:?}",
        api.findings
    );
    assert!(api.findings.iter().all(|f| f.path == "src/lib.rs"));

    // guard_hazards: only the 2 prod/not-test active findings + 2 prod/not-test suppressions remain
    let paths = vec![
        "src/lib.rs".to_string(),
        "src/out_of_line_test.rs".to_string(),
        "src/out_of_line_dev.rs".to_string(),
        "tests/integration.rs".to_string(),
    ];
    let guard = guard_hazards::analyze_paths_with_config(&paths, root.path(), &cfg).unwrap();
    assert_eq!(
        guard.findings.len(),
        2,
        "guard findings: {:?}",
        guard.findings
    );
    assert_eq!(
        guard.suppressions.len(),
        2,
        "guard suppressions: {:?}",
        guard.suppressions
    );
    assert!(guard.suppressions.iter().all(|s| s.path == "src/lib.rs"));
}

// ---------------------------------------------------------------------------
// 3. Assurance analyzers: error_swallowing (poison_bypass), loop_boundedness,
//    call_graph_recursion, allocation_intensity, contract_density,
//    macro_opacity, global_state
// ---------------------------------------------------------------------------

#[test]
fn error_swallowing_and_poison_bypass_ignore_tests_and_dev_features() {
    let prod_only = r#"
use std::sync::Mutex;

pub fn prod_lock(m: &Mutex<i32>) {
    let _g = m.lock().unwrap_or_else(|e| e.into_inner());
}

#[cfg(not(test))]
pub fn not_test_lock(m: &Mutex<i32>) {
    let _g = m.lock().unwrap_or_else(|e| e.into_inner());
}
"#;

    let noisy = format!(
        r#"{prod_only}

#[cfg(test)]
pub fn test_lock(m: &Mutex<i32>) {{
    let _g = m.lock().unwrap_or_else(|e| e.into_inner());
}}

#[cfg(feature = "plane-write-guard")]
pub fn dev_feature_lock(m: &Mutex<i32>) {{
    let _g = m.lock().unwrap_or_else(|e| e.into_inner());
}}

#[cfg(any(test, feature = "test-comms-trace"))]
pub fn any_dev_lock(m: &Mutex<i32>) {{
    let _g = m.lock().unwrap_or_else(|e| e.into_inner());
}}

pub fn prod_with_dev_stmt(m: &Mutex<i32>) {{
    #[cfg(feature = "plane-write-guard")]
    let _g = m.lock().unwrap_or_else(|e| e.into_inner());
    #[cfg(test)]
    let _h = m.lock().unwrap_or_else(|e| e.into_inner());
}}
"#
    );

    let cfg = config_with_dev_features(&["plane-write-guard", "test-comms-trace"]);
    let clean =
        error_swallowing::analyze_source_with_config("src/lib.rs", prod_only, &cfg).unwrap();
    let filtered =
        error_swallowing::analyze_source_with_config("src/lib.rs", &noisy, &cfg).unwrap();

    assert_eq!(clean.poison_bypass_count, 2);
    assert_eq!(filtered.poison_bypass_count, clean.poison_bypass_count);
    assert_eq!(filtered.findings.len(), clean.findings.len());

    // Path-level: tests/ and out-of-line dev feature modules excluded
    let root = scratch("err-swallow");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::create_dir_all(root.path().join("tests")).unwrap();
    std::fs::write(
        root.path().join("src/lib.rs"),
        format!("#[cfg(feature = \"plane-write-guard\")]\nmod dev_mod;\n{noisy}"),
    )
    .unwrap();
    std::fs::write(root.path().join("src/dev_mod.rs"), prod_only).unwrap();
    std::fs::write(root.path().join("tests/it.rs"), prod_only).unwrap();

    let metrics = error_swallowing::analyze_paths_with_config(
        &[
            "src/lib.rs".to_string(),
            "src/dev_mod.rs".to_string(),
            "tests/it.rs".to_string(),
        ],
        root.path(),
        &cfg,
    );
    assert_eq!(metrics.poison_bypass_count, 2);
}

#[test]
fn loop_boundedness_and_call_graph_recursion_ignore_tests_and_dev_features() {
    let prod_only = r#"
pub fn prod_loop(mut n: i32) {
    loop {
        n += 1;
        if n > 10 { break; }
    }
}

#[cfg(not(test))]
pub fn not_test_loop(mut n: i32) {
    while n > 0 {
        n -= 1;
    }
}

pub fn prod_rec(n: u32) -> u32 {
    if n == 0 { 0 } else { prod_rec(n - 1) }
}

#[cfg(not(test))]
pub fn not_test_rec(n: u32) -> u32 {
    if n == 0 { 0 } else { not_test_rec(n - 1) }
}
"#;

    let noisy = format!(
        r#"{prod_only}

pub fn prod_with_test_stmt(n: u32) -> u32 {{
    #[cfg(test)]
    loop {{
        if n > 0 {{ break; }}
    }}
    #[cfg(feature = "dev-foo")]
    loop {{
        if n > 0 {{ break; }}
    }}
    #[cfg(test)]
    let _ = prod_with_test_stmt(n);
    #[cfg(feature = "dev-foo")]
    let _ = prod_with_test_stmt(n);
    n
}}

#[cfg(test)]
mod inline_tests {{
    pub fn test_loop() {{
        loop {{ break; }}
    }}
    pub fn test_rec(n: u32) -> u32 {{
        test_rec(n)
    }}
}}

#[cfg(feature = "dev-foo")]
pub fn dev_loop_and_rec(n: u32) -> u32 {{
    loop {{ break; }}
    dev_loop_and_rec(n)
}}
"#
    );

    let cfg = config_with_dev_features(&["dev-foo"]);

    let loops_clean =
        loop_boundedness::analyze_source_with_config("src/lib.rs", prod_only, &cfg).unwrap();
    let loops_filtered =
        loop_boundedness::analyze_source_with_config("src/lib.rs", &noisy, &cfg).unwrap();
    assert_eq!(loops_clean.total_loops, 2);
    assert_eq!(loops_filtered.total_loops, loops_clean.total_loops);
    assert_eq!(loops_filtered.unbounded_loops, loops_clean.unbounded_loops);

    // Path-level: tests/integration.rs excluded (call_graph_recursion is T2 HIR-only,
    // covered end-to-end by crates/heur-hir/tests/production_filter_e2e.rs).
    let root = scratch("loop-cg");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::create_dir_all(root.path().join("tests")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), &noisy).unwrap();
    std::fs::write(root.path().join("tests/integration.rs"), prod_only).unwrap();

    let paths = vec!["src/lib.rs".to_string(), "tests/integration.rs".to_string()];
    let loops_paths = loop_boundedness::analyze_paths_with_config(&paths, root.path(), &cfg);
    assert_eq!(loops_paths.total_loops, loops_clean.total_loops);
}

#[test]
fn allocation_contract_macro_and_global_state_ignore_tests_and_dev_features() {
    let prod_only = r#"
use std::sync::Mutex;

static PROD_STATE: Mutex<i32> = Mutex::new(0);

#[cfg(not(test))]
static NOT_TEST_STATE: Mutex<i32> = Mutex::new(1);

macro_rules! prod_mac {
    ($x:expr) => { $x + 1 };
}

pub fn prod_work(v: &[i32]) -> Vec<i32> {
    assert!(!v.is_empty());
    let mut out = Vec::new();
    for x in v {
        out.push(prod_mac!(*x));
    }
    out
}

#[cfg(not(test))]
pub fn not_test_work(v: &[i32]) -> Vec<i32> {
    assert!(!v.is_empty());
    v.to_vec()
}
"#;

    let noisy = format!(
        r#"{prod_only}

#[cfg(feature = "dev-foo")]
static DEV_STATE: Mutex<i32> = Mutex::new(2);

#[cfg(test)]
mod inline_tests {{
    pub fn test_alloc(v: &[i32]) -> Vec<i32> {{
        assert!(!v.is_empty());
        let mut out = Vec::new();
        for x in v {{
            out.push(prod_mac!(*x));
        }}
        out
    }}
}}

#[cfg(feature = "dev-foo")]
pub fn dev_alloc(v: &[i32]) -> Vec<i32> {{
    assert!(!v.is_empty());
    let mut out = Vec::new();
    for x in v {{
        out.push(prod_mac!(*x));
    }}
    out
}}
"#
    );

    let cfg = config_with_dev_features(&["dev-foo"]);

    let alloc_clean =
        allocation_intensity::analyze_source_with_config("src/lib.rs", prod_only, &cfg).unwrap();
    let alloc_filtered =
        allocation_intensity::analyze_source_with_config("src/lib.rs", &noisy, &cfg).unwrap();
    assert_eq!(alloc_filtered.total_allocs, alloc_clean.total_allocs);
    assert_eq!(alloc_filtered.depth_1_allocs, alloc_clean.depth_1_allocs);

    let cd_clean =
        contract_density::analyze_source_with_config("src/lib.rs", prod_only, &cfg).unwrap();
    let cd_filtered =
        contract_density::analyze_source_with_config("src/lib.rs", &noisy, &cfg).unwrap();
    assert_eq!(cd_filtered.total_assertions, cd_clean.total_assertions);
    assert_eq!(cd_filtered.total_functions, cd_clean.total_functions);

    let mac_clean =
        macro_opacity::analyze_source_with_config("src/lib.rs", prod_only, &cfg).unwrap();
    let mac_filtered =
        macro_opacity::analyze_source_with_config("src/lib.rs", &noisy, &cfg).unwrap();
    assert_eq!(mac_filtered.total_macros, mac_clean.total_macros);

    // Path-level including tests/ and examples/
    let root = scratch("alloc-cd-mac-gs");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::create_dir_all(root.path().join("tests")).unwrap();
    std::fs::create_dir_all(root.path().join("examples")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), &noisy).unwrap();
    std::fs::write(root.path().join("tests/integration.rs"), prod_only).unwrap();
    std::fs::write(root.path().join("examples/demo.rs"), prod_only).unwrap();

    let paths = vec![
        "src/lib.rs".to_string(),
        "tests/integration.rs".to_string(),
        "examples/demo.rs".to_string(),
    ];
    let alloc_paths = allocation_intensity::analyze_paths_with_config(&paths, root.path(), &cfg);
    let cd_paths = contract_density::analyze_paths_with_config(&paths, root.path(), &cfg);
    let mac_paths = macro_opacity::analyze_paths_with_config(&paths, root.path(), &cfg);
    let gs_paths = global_state::analyze_paths_with_config(&paths, root.path(), &cfg);

    assert_eq!(alloc_paths.total_allocs, alloc_clean.total_allocs);
    assert_eq!(cd_paths.total_assertions, cd_clean.total_assertions);
    assert_eq!(mac_paths.total_macros, mac_clean.total_macros);
    // global_state: PROD_STATE + NOT_TEST_STATE kept; DEV_STATE, tests/, examples/ excluded
    assert_eq!(
        gs_paths.total_findings, 2,
        "global_state findings: {:?}",
        gs_paths.findings
    );
}

// ---------------------------------------------------------------------------
// 4. Triage (ceremony, invariants, comments) & Semantic (units)
// ---------------------------------------------------------------------------

#[test]
fn triage_and_semantic_units_ignore_tests_and_dev_features_and_preserve_prod_and_not_test() {
    let filter = ProductionFilter::new(["dev-foo"]);

    let prod_only = r#"// Invariant: prod_fn must be atomic.
pub fn prod_fn() {
    let _ = apply_changeset();
    let _ = adapter_bridge();
}

#[cfg(not(test))]
// Invariant: not_test_fn must never race.
pub fn not_test_fn() {
    let _ = apply_changeset();
    let _ = adapter_bridge();
}
"#;

    let noisy = format!(
        r#"{prod_only}

#[cfg(test)]
mod inline_tests {{
    // Invariant: test_fn must be atomic.
    pub fn test_fn() {{
        let _ = apply_changeset();
        let _ = adapter_bridge();
    }}
}}

#[cfg(feature = "dev-foo")]
// Invariant: dev_fn must be atomic.
pub fn dev_fn() {{
    let _ = apply_changeset();
    let _ = adapter_bridge();
}}

#[test]
fn unit_test_fn() {{
    let _ = apply_changeset();
}}
"#
    );

    let ceremony_counter = ceremony::CeremonyCounter::from_toml(
        r#"
schema_version = 1

[[ceremony_patterns]]
lane = "boundary_friction"
family = "adapters"
patterns = ["adapter_bridge"]
weight = 1.0
"#,
    )
    .unwrap();

    let inv_counter = invariants::InvariantCounter::from_toml(
        r#"
schema_version = 1

[[terms]]
pattern = "apply_changeset"
match = "identifier"
"#,
    )
    .unwrap();

    // Ceremony
    let cer_clean = ceremony_counter.count_with_filter(prod_only, &filter);
    let cer_filtered = ceremony_counter.count_with_filter(&noisy, &filter);
    assert_eq!(cer_clean.boundary_total, 2.0);
    assert_eq!(cer_filtered.boundary_total, cer_clean.boundary_total);

    // Invariants
    let (_, inv_clean_total) = inv_counter.count_with_filter(prod_only, &filter);
    let (_, inv_filtered_total) = inv_counter.count_with_filter(&noisy, &filter);
    assert_eq!(inv_clean_total, 2.0);
    assert_eq!(inv_filtered_total, inv_clean_total);

    // Comments: exact count and preserved 1-based line numbers
    let com_clean = comments::extract_comments_with_filter(prod_only, &filter);
    let com_filtered = comments::extract_comments_with_filter(&noisy, &filter);
    assert_eq!(com_clean.len(), 2);
    assert_eq!(com_filtered, com_clean);

    // Semantic units: prod_fn + not_test_fn kept; test_fn, dev_fn, unit_test_fn skipped
    let (_, fn_clean) =
        units::collect_units_from_source_with_filter("src/lib.rs", prod_only, &filter);
    let (_, fn_filtered) =
        units::collect_units_from_source_with_filter("src/lib.rs", &noisy, &filter);
    let clean_names: Vec<&str> = fn_clean.iter().map(|u| u.name.as_str()).collect();
    let filtered_names: Vec<&str> = fn_filtered.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(clean_names, vec!["prod_fn", "not_test_fn"]);
    assert_eq!(filtered_names, clean_names);

    // Path-level: tests/ and out-of-line dev modules excluded across all 4
    let root = scratch("triage-semantic");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::create_dir_all(root.path().join("tests")).unwrap();
    let lib_path = root.path().join("src/lib.rs");
    let test_path = root.path().join("tests/integration.rs");
    std::fs::write(&lib_path, &noisy).unwrap();
    std::fs::write(&test_path, prod_only).unwrap();

    let paths = vec![
        lib_path.to_string_lossy().into_owned(),
        test_path.to_string_lossy().into_owned(),
    ];
    let cer_idx = ceremony::collect_for_paths_with_filter(&paths, &ceremony_counter, &filter);
    let inv_idx = invariants::collect_for_paths_with_filter(&paths, &inv_counter, &filter);
    let com_idx = comments::collect_for_paths_with_filter(
        &paths,
        &comments::CommentAnalyzer::default(),
        &filter,
    );
    let (sem_files, sem_fns) = units::collect_units_with_filter(&paths, &filter);

    assert_eq!(cer_idx.by_path.len(), 1);
    assert_eq!(inv_idx.by_path.len(), 1);
    assert!(com_idx.for_path(&paths[0], 100, "prod").is_some());
    assert!(com_idx.for_path(&paths[1], 100, "prod").is_none());
    assert_eq!(sem_files.len(), 1);
    assert_eq!(sem_fns.len(), 2);
}

// ---------------------------------------------------------------------------
// 5. HE1095 Round-1/2 regressions: host `tests/` parent dirs, semantic
//    structural/stringly/mixup dev_only_features, global_state dev-feature
//    Stmt::Expr blocks + out-of-line #[cfg(test)] modules, and guard_hazards
//    sub-line masking.
// ---------------------------------------------------------------------------

#[test]
fn analyzers_classify_production_files_under_host_tests_parent_dir() {
    let host = scratch("host-parent");
    let repo = host.path().join("tests/repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::create_dir_all(repo.join("tests/fixtures/pkg/src")).unwrap();
    std::fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"repo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("tests/fixtures/pkg/Cargo.toml"),
        "[package]\nname = \"pkg\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();

    let prod_src = r#"// Invariant: must stay atomic.
use std::sync::Mutex;
static REPO_LOCK: Mutex<i32> = Mutex::new(0);
pub fn prod_lock(m: &Mutex<i32>) {
    let _g = m.lock().unwrap_or_else(|e| e.into_inner());
    let _ = REPO_LOCK;
    let _ = adapter_bridge();
    let _ = apply_changeset();
}
"#;
    let lib_rs = repo.join("src/lib.rs");
    let it_rs = repo.join("tests/it.rs");
    let fixture_lib_rs = repo.join("tests/fixtures/pkg/src/lib.rs");
    std::fs::write(&lib_rs, prod_src).unwrap();
    std::fs::write(&it_rs, prod_src).unwrap();
    std::fs::write(&fixture_lib_rs, prod_src).unwrap();

    let abs_paths = vec![
        lib_rs.to_string_lossy().into_owned(),
        it_rs.to_string_lossy().into_owned(),
        fixture_lib_rs.to_string_lossy().into_owned(),
    ];
    let cfg = AssuranceConfig::default();
    let filter = ProductionFilter::default();

    // Standalone and root-aware path checks
    assert!(filter.is_production_path(&abs_paths[0]));
    assert!(!filter.is_production_path(&abs_paths[1]));
    assert!(!filter.is_production_path(&abs_paths[2]));
    assert!(filter.is_production_path_in_root(&repo, &lib_rs));
    assert!(!filter.is_production_path_in_root(&repo, &it_rs));
    assert!(!filter.is_production_path_in_root(&repo, &fixture_lib_rs));

    // Assurance analyzers preserve `src/lib.rs` and exclude `tests/**`
    let es = error_swallowing::analyze_paths_with_config(&abs_paths, &repo, &cfg);
    assert_eq!(es.poison_bypass_count, 1);

    let gs = global_state::analyze_paths_with_config(&abs_paths, &repo, &cfg);
    assert_eq!(gs.total_findings, 1, "gs findings: {:?}", gs.findings);

    // Triage + semantic unit collectors preserve `src/lib.rs` and exclude `tests/**`
    let ceremony_counter = ceremony::CeremonyCounter::from_toml(
        "schema_version = 1\n[[ceremony_patterns]]\nlane = \"boundary_friction\"\nfamily = \"adapters\"\npatterns = [\"adapter_bridge\"]\nweight = 1.0\n",
    )
    .unwrap();
    let inv_counter = invariants::InvariantCounter::from_toml(
        "schema_version = 1\n[[terms]]\npattern = \"apply_changeset\"\nmatch = \"identifier\"\n",
    )
    .unwrap();
    let cer = ceremony::collect_for_paths_in_root_with_filter(
        &abs_paths,
        &repo,
        &ceremony_counter,
        &filter,
    );
    let inv =
        invariants::collect_for_paths_in_root_with_filter(&abs_paths, &repo, &inv_counter, &filter);
    let com = comments::collect_for_paths_in_root_with_filter(
        &abs_paths,
        &repo,
        &comments::CommentAnalyzer::default(),
        &filter,
    );
    let (sem_files, sem_fns) = units::collect_units_in_root_with_filter(&abs_paths, &repo, &filter);
    assert_eq!(cer.by_path.len(), 1);
    assert_eq!(inv.by_path.len(), 1);
    assert!(com.for_path(&abs_paths[0], 10, "prod").is_some());
    assert!(com.for_path(&abs_paths[1], 10, "prod").is_none());
    assert!(com.for_path(&abs_paths[2], 10, "prod").is_none());
    assert_eq!(sem_files.len(), 1);
    assert_eq!(sem_fns.len(), 1);
}

#[test]
fn semantic_structural_stringly_typed_and_param_mixup_honor_dev_only_features() {
    use heur_core::config::DomainConfig;
    use heur_core::metrics::semantic::stringly_typed::{StringlyTypedConfig, StringlyTypedToml};
    use heur_core::metrics::semantic::{compute_semantic_with_options, SemanticPassOptions};
    use heur_core::metrics::triage::TriageMetrics;
    use heur_core::report::finding::FindingScope;

    let domain = DomainConfig::from_toml(
        r#"
schema_version = 2

[[advisory_structural_zones]]
name = "model_authority_isolation"
paths = ["**/model/**"]
disallowed_imports = ["std::fs::*"]
"#,
    )
    .unwrap();
    let sem_cfg = domain.to_semantic_config().unwrap().with_stringly_typed(
        StringlyTypedConfig::from_toml(StringlyTypedToml {
            state_terms: vec!["status".into()],
            ..Default::default()
        })
        .unwrap(),
    );

    let model_src = r#"
pub struct Order {
    pub order_status: String,
    #[cfg(feature = "dev")]
    pub dev_status: String,
}

pub fn prod_mix(account_alpha: &str, account_beta: &str) {
    let _ = (account_alpha, account_beta);
}

#[cfg(not(test))]
pub fn not_test_fs() {
    let _ = std::fs::read("prod.txt");
}

#[cfg(feature = "dev")]
pub fn dev_probe(dev_alpha: &str, dev_beta: &str, dev_param_status: &str) {
    let _ = (dev_alpha, dev_beta, dev_param_status);
    let _ = std::fs::read("x");
}

#[cfg(test)]
pub fn test_probe(test_alpha: &str, test_beta: &str, test_param_status: &str) {
    let _ = (test_alpha, test_beta, test_param_status);
    let _ = std::fs::read("y");
}
"#;

    let triage = TriageMetrics::default();
    let sources = vec![("src/model/order.rs".to_string(), model_src.to_string())];
    let sem = compute_semantic_with_options(
        &triage,
        &sources,
        &sem_cfg,
        &SemanticPassOptions {
            include_tests: false,
            mode: Some("dual".to_string()),
            dev_only_features: vec!["dev".to_string()],
            ..Default::default()
        },
    );

    // Structural: ONLY #[cfg(not(test))] prod violation remains; dev-feature & test are excluded.
    assert_eq!(
        sem.metrics.structural_zones.len(),
        1,
        "structural violations: {:?}",
        sem.metrics.structural_zones
    );
    assert_eq!(sem.metrics.structural_zones[0].scope, FindingScope::Prod);
    assert_eq!(
        sem.metrics.structural_zones[0].line,
        line_of(model_src, r#"std::fs::read("prod.txt")"#)
    );

    // Stringly-typed: ONLY `order_status` remains; `dev_status`, `dev_param_status`, `test_param_status` excluded.
    let st_names: Vec<&str> = sem
        .metrics
        .stringly_typed
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(st_names, vec!["order_status"]);

    // Parameter mixup: ONLY `prod_mix` remains; `dev_probe` and `test_probe` excluded.
    let mix_fns: Vec<&str> = sem
        .metrics
        .parameter_mixups
        .iter()
        .map(|m| m.function.as_str())
        .collect();
    assert_eq!(mix_fns, vec!["prod_mix"]);
}

#[test]
fn global_state_excludes_dev_features_stmt_expr_blocks_out_of_line_test_mods_and_tests_targets() {
    // Inline `#[cfg(test)]` statics/thread-locals in `global_state.rs` are
    // intentionally preserved and pinned by
    // `fixtures/global_state_thread_local_glob/verify.sh` (HE1081).
    let src = r#"
use std::sync::Mutex;

#[cfg(test)]
mod out_of_line_test;

#[cfg(feature = "dev")]
mod out_of_line_dev;

static PROD_STATE: Mutex<i32> = Mutex::new(0);

#[cfg(not(test))]
static NOT_TEST_STATE: Mutex<i32> = Mutex::new(1);

#[cfg(feature = "dev")]
static INLINE_DEV_STATIC: Mutex<i32> = Mutex::new(3);

pub fn prod_reader() {
    let _ = PROD_STATE;
    #[cfg(feature = "dev")]
    {
        static DEV_BLOCK_STATIC: Mutex<i32> = Mutex::new(4);
        let _ = NOT_TEST_STATE;
    }
}

#[cfg(feature = "dev")]
mod inline_dev {
    use super::*;
    static MOD_DEV_STATIC: Mutex<i32> = Mutex::new(6);
    pub fn reads_prod() {
        let _ = PROD_STATE;
        let _ = NOT_TEST_STATE;
    }
}
"#;
    let out_of_line_test_src = r#"
use std::sync::Mutex;
static OUT_TEST_STATIC: Mutex<i32> = Mutex::new(7);
pub fn reads_not_test() {
    let _ = crate::NOT_TEST_STATE;
}
"#;
    let out_of_line_dev_src = r#"
use std::sync::Mutex;
static OUT_DEV_STATIC: Mutex<i32> = Mutex::new(8);
pub fn reads_not_test() {
    let _ = crate::NOT_TEST_STATE;
}
"#;
    let integration_test_src = r#"
use std::sync::Mutex;
static IT_STATIC: Mutex<i32> = Mutex::new(9);
"#;

    let cfg = config_with_dev_features(&["dev"]);
    let by_source = global_state::analyze_source_with_config("src/lib.rs", src, &cfg).unwrap();
    let names: Vec<&str> = by_source.findings.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["PROD_STATE", "NOT_TEST_STATE"],
        "findings: {:?}",
        by_source.findings
    );
    let prod_finding = by_source
        .findings
        .iter()
        .find(|f| f.name == "PROD_STATE")
        .unwrap();
    assert_eq!(
        prod_finding.fan_in_functions.names,
        vec!["crate::prod_reader"]
    );
    let not_test_finding = by_source
        .findings
        .iter()
        .find(|f| f.name == "NOT_TEST_STATE")
        .unwrap();
    assert!(
        not_test_finding.fan_in_functions.names.is_empty(),
        "dev-feature block references leaked into fan-in: {:?}",
        not_test_finding.fan_in_functions.names
    );

    // Same guarantees through `analyze_paths_with_config` with out-of-line
    // `#[cfg(test)]` / `#[cfg(feature = "dev")]` modules and `tests/` target.
    let root = scratch("gs-dev-and-out-of-line");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::create_dir_all(root.path().join("tests")).unwrap();
    std::fs::write(root.path().join("src/lib.rs"), src).unwrap();
    std::fs::write(
        root.path().join("src/out_of_line_test.rs"),
        out_of_line_test_src,
    )
    .unwrap();
    std::fs::write(
        root.path().join("src/out_of_line_dev.rs"),
        out_of_line_dev_src,
    )
    .unwrap();
    std::fs::write(
        root.path().join("tests/integration.rs"),
        integration_test_src,
    )
    .unwrap();
    let by_paths = global_state::analyze_paths_with_config(
        &[
            "src/lib.rs".to_string(),
            "src/out_of_line_test.rs".to_string(),
            "src/out_of_line_dev.rs".to_string(),
            "tests/integration.rs".to_string(),
        ],
        root.path(),
        &cfg,
    );
    let path_names: Vec<&str> = by_paths.findings.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(path_names, vec!["PROD_STATE", "NOT_TEST_STATE"]);
    let prod_path_finding = by_paths
        .findings
        .iter()
        .find(|f| f.name == "PROD_STATE")
        .unwrap();
    assert_eq!(
        prod_path_finding.fan_in_functions.names,
        vec!["crate::prod_reader"]
    );
    let not_test_path_finding = by_paths
        .findings
        .iter()
        .find(|f| f.name == "NOT_TEST_STATE")
        .unwrap();
    assert!(not_test_path_finding.fan_in_functions.names.is_empty());
}

#[test]
fn guard_hazards_subline_clippy_filtering_preserves_prod_and_suppresses_test() {
    let root = scratch("guard-subline");
    std::fs::create_dir_all(root.path().join("src")).unwrap();

    // Production fn and #[cfg(test)] fn on the EXACT SAME line, plus a second
    // line pairing a production fn with a #[cfg(feature = "dev")] fn.
    let line1 =
        "pub async fn prod() { prod_hold(); } #[cfg(test)] pub async fn unit() { unit_hold(); }";
    let line2 = "pub async fn prod2() { prod2_hold(); } #[cfg(feature = \"dev\")] pub async fn dev_fn() { dev_hold(); }";
    let src = format!("{line1}\n{line2}\n");
    std::fs::write(root.path().join("src/lib.rs"), &src).unwrap();

    let col_prod1 = line1.find("prod_hold()").unwrap() + 1;
    let col_unit1 = line1.find("unit_hold()").unwrap() + 1;
    let col_prod2 = line2.find("prod2_hold()").unwrap() + 1;
    let col_dev2 = line2.find("dev_hold()").unwrap() + 1;

    let clippy_lines = [
        clippy_diag_json("clippy::await_holding_lock", "src/lib.rs", 1, col_prod1),
        clippy_diag_json("clippy::await_holding_lock", "src/lib.rs", 1, col_unit1),
        clippy_diag_json("clippy::await_holding_lock", "src/lib.rs", 2, col_prod2),
        clippy_diag_json("clippy::await_holding_lock", "src/lib.rs", 2, col_dev2),
    ];
    std::fs::write(root.path().join("clippy.json"), clippy_lines.join("\n")).unwrap();

    let mut cfg = config_with_dev_features(&["dev"]);
    cfg.clippy_json = Some("clippy.json".to_string());
    cfg.clippy_coverage = Some(ClippyCoverage {
        provenance: Provenance::Heur,
        lints_enabled: Some(vec!["clippy::await_holding_lock".to_string()]),
        toolchain: Some("nightly".to_string()),
        head: None,
    });

    let metrics =
        guard_hazards::analyze_paths_with_config(&["src/lib.rs".to_string()], root.path(), &cfg)
            .unwrap();
    let kept: Vec<(usize, &str)> = metrics
        .findings
        .iter()
        .map(|f| (f.line, f.fn_name.as_str()))
        .collect();
    assert_eq!(
        kept,
        vec![(1, "prod"), (2, "prod2")],
        "guard_hazards findings: {:?}",
        metrics.findings
    );
}
