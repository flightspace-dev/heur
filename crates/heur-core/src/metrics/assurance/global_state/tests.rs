use super::modules::relative_source_path;
use super::pipeline::analyze_paths_all_targets;
use super::workspace::find_packages;
use super::*;
use crate::metrics::assurance::AssuranceConfig;
use crate::report::finding::Severity;
use std::path::Path;

#[test]
fn thread_local_pub_super_const_definitions_are_indexed() {
    let metrics = analyze_source(
        "src/tui/app.rs",
        include_str!("../../../../../../fixtures/global_state_thread_local_glob/src/tui/app.rs"),
    )
    .unwrap();
    assert_eq!(counts(&metrics), (2, 2, 0));
    assert_eq!(metrics.total_findings, 2);
    for finding in &metrics.findings {
        assert_eq!(finding.kind, GlobalStateKind::ThreadLocal);
        assert_eq!(finding.visibility, GlobalStateVisibility::PubSuper);
        assert_eq!(finding.scope, GlobalStateScope::Module);
        assert_eq!(finding.fan_in_functions.names, ["crate::tui::app::reload"]);
    }
}

#[test]
fn parent_glob_resolves_sibling_thread_locals_in_macro_paths() {
    let source = format!(
        "mod tui {{ mod app {{ {} }} #[cfg(test)] mod watcher_tests {{ {} }} }}",
        include_str!("../../../../../../fixtures/global_state_thread_local_glob/src/tui/app.rs"),
        include_str!(
            "../../../../../../fixtures/global_state_thread_local_glob/tests/support/watcher.rs"
        ),
    );
    let metrics = analyze_source("src/lib.rs", &source).unwrap();
    assert_eq!(counts(&metrics), (6, 6, 0));
    assert_eq!(metrics.total_findings, 2);
    for finding in &metrics.findings {
        assert_eq!(
            finding.fan_in_functions.names,
            [
                "crate::tui::app::reload",
                "crate::tui::watcher_tests::watcher"
            ]
        );
    }
}

#[test]
fn module_glob_lookup_follows_reexports_and_prefers_direct_modules() {
    let source = r#"
mod provider {
pub mod app { pub static REG: std::sync::Mutex<()> = std::sync::Mutex::new(()); }
}
mod exports { pub use crate::provider::app as backend; }
mod middle { pub use crate::exports::*; }
mod consumer {
use crate::middle::*;
fn through_reexport() {
    let _ = backend::REG;
    assert!(self::backend::REG.is_poisoned());
    let _ = crate::middle::backend::REG;
}
}
mod parent {
use crate::provider::*;
mod child {
    use super::*;
    mod app { pub static REG: std::sync::Mutex<()> = std::sync::Mutex::new(()); }
    fn direct_wins() { assert!(app::REG.is_poisoned()); }
}
}
"#;
    let metrics = analyze_source("src/lib.rs", source).unwrap();
    assert_eq!(counts(&metrics), (4, 4, 0));
    assert_eq!(
        metrics.findings[0].fan_in_functions.names,
        ["crate::consumer::through_reexport"]
    );
    assert_eq!(
        metrics.findings[1].fan_in_functions.names,
        ["crate::parent::child::direct_wins"]
    );
}

#[test]
fn module_glob_failures_have_reasons_without_inventing_fan_in() {
    let source = r#"
mod left { pub mod app { pub static REG: std::sync::Mutex<()> = std::sync::Mutex::new(()); } }
mod right { pub mod app { pub static REG: std::sync::Mutex<()> = std::sync::Mutex::new(()); } }
mod app { pub static REG: std::sync::Mutex<()> = std::sync::Mutex::new(()); }
mod ambiguous {
use crate::left::*;
use crate::right::*;
fn caller() { let _ = app::REG; }
}
mod cycle_a { pub use crate::cycle_b::app; }
mod cycle_b { pub use crate::cycle_a::app; }
mod cyclic {
use crate::cycle_a::*;
fn caller() { let _ = app::REG; }
}
mod external {
use external_crate::app;
fn caller() { let _ = app::REG; }
}
"#;
    let metrics = analyze_source("src/lib.rs", source).unwrap();
    assert_eq!(counts(&metrics), (3, 0, 3));
    assert!(metrics
        .findings
        .iter()
        .all(|f| f.fan_in_functions.count == 0));
    let reasons = metrics
        .unresolved_samples
        .iter()
        .map(|s| s.reason.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        reasons,
        ["ambiguous-glob", "import-cycle", "outside-analyzed-crate"]
    );
}

#[test]
fn all_unresolved_sites_have_reasons_and_legacy_samples_deserialize() {
    let source = format!(
        "static REG: std::sync::Mutex<()> = std::sync::Mutex::new(());\nfn caller() {{ {} }}",
        "let _ = crate::missing::REG;".repeat(25),
    );
    let metrics = analyze_source("src/lib.rs", &source).unwrap();
    assert_eq!(counts(&metrics), (25, 0, 25));
    assert_eq!(metrics.unresolved_samples.len(), metrics.unresolved);
    assert!(metrics
        .unresolved_samples
        .iter()
        .all(|s| s.reason == "not-found"));
    let json = serde_json::to_string(&metrics.unresolved_samples[0]).unwrap();
    assert_eq!(
        serde_json::from_str::<UnresolvedReference>(&json).unwrap(),
        metrics.unresolved_samples[0]
    );
    let legacy: UnresolvedReference =
        serde_json::from_str(r#"{"path":"src/lib.rs","line":1,"reference":"REG"}"#).unwrap();
    assert!(legacy.reason.is_empty());
}

#[test]
fn unresolved_sites_are_not_truncated_across_targets_and_orphans() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "Cargo.toml", &package_toml("unresolved_sites"));
    let source = format!(
        "static REG: std::sync::Mutex<()> = std::sync::Mutex::new(());\nfn main() {{ {} }}",
        "let _ = crate::missing::REG;".repeat(25),
    );
    let paths = ["src/lib.rs", "src/main.rs", "loose.rs"].map(String::from);
    for path in &paths {
        write(root, path, &source);
    }
    let metrics = analyze_paths(&paths, root);
    assert_eq!(counts(&metrics), (75, 0, 75));
    assert_eq!(metrics.unresolved_samples.len(), metrics.unresolved);
    assert_eq!(metrics.orphaned_files, ["loose.rs"]);
    assert!(metrics
        .unresolved_samples
        .iter()
        .all(|s| s.reason == "not-found"));
}

#[test]
fn source_path_identity_is_lexical_and_relative_to_normalized_root() {
    // These paths need not exist. Normalizing before stripping the root
    // also handles a source root that itself contains parent segments.
    assert_eq!(
        relative_source_path(
            Path::new("/workspace/src/a/../../tests/support/helper.rs"),
            Path::new("/workspace/unused/.."),
        ),
        "tests/support/helper.rs"
    );
    assert_eq!(
        relative_source_path(
            Path::new("project/src/a/../../tests/support/helper.rs"),
            Path::new("project/./"),
        ),
        "tests/support/helper.rs"
    );
    assert_eq!(
        relative_source_path(Path::new("../shared.rs"), Path::new(".")),
        "../shared.rs"
    );
}

#[test]
fn path_attribute_helper_is_not_reanalyzed_as_an_orphan() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "Cargo.toml",
        include_str!("../../../../../../fixtures/global_state_path_dotdot/Cargo.toml"),
    );
    write(root, "src/lib.rs", "pub mod a;");
    write(
        root,
        "src/a/mod.rs",
        include_str!("../../../../../../fixtures/global_state_path_dotdot/src/a/mod.rs"),
    );
    write(
        root,
        "tests/support/helper.rs",
        include_str!("../../../../../../fixtures/global_state_path_dotdot/tests/support/helper.rs"),
    );

    // Exercise both scan-relative aliases and an absolute input spelling.
    for helper in [
        "./src/a/../../tests/support/helper.rs".to_string(),
        root.join("tests/support/helper.rs")
            .to_string_lossy()
            .into(),
    ] {
        let paths = vec![
            "src/lib.rs".to_string(),
            r"src\a\mod.rs".to_string(),
            helper,
        ];
        let metrics = analyze_paths(&paths, &root.join("src/.."));
        assert_eq!(counts(&metrics), (3, 3, 0));
        assert!(metrics.unresolved_samples.is_empty());
        assert!(metrics.orphaned_files.is_empty());
        assert_eq!(metrics.total_findings, 2);
        let helper = metrics
            .findings
            .iter()
            .find(|f| f.name == "HELPER_CALLS")
            .unwrap();
        assert_eq!(helper.path, "tests/support/helper.rs");
        assert_eq!(helper.fan_in_functions, 1);
        let parent = metrics.findings.iter().find(|f| f.name == "CALLS").unwrap();
        assert_eq!(parent.fan_in_functions, 2);
    }
}

#[test]
fn test_nested_generic_lock_fan_in() {
    let src = r#"
mod a {
use std::sync::{Mutex, OnceLock};
pub static REG: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();

pub fn worker_a() {
    let _ = REG;
}
}

mod b {
use crate::a::REG;

pub fn worker_b() {
    let _ = REG;
}
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.name, "REG");
    assert_eq!(f.kind, GlobalStateKind::Lock);
    assert_eq!(f.fan_in_modules, 2);
    assert_eq!(f.fan_in_functions, 2);
}

#[test]
fn test_atomic_kind() {
    let src = r#"
use std::sync::atomic::AtomicUsize;
static N: AtomicUsize = AtomicUsize::new(0);
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.name, "N");
    assert_eq!(f.kind, GlobalStateKind::Atomic);
}

#[test]
fn test_immutable_and_const_no_finding() {
    let src = r#"
const C: u32 = 42;
static S: &str = "hello";
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 0);
    assert!(metrics.findings.is_empty());
}

#[test]
fn test_once_lock_immutable_no_finding() {
    let src = r#"
use std::sync::OnceLock;
static O: OnceLock<String> = OnceLock::new();
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 0);
    assert!(metrics.findings.is_empty());
}

#[test]
fn test_thread_local_cell() {
    let src = r#"
use std::cell::RefCell;
thread_local! {
static T: RefCell<u32> = RefCell::new(0);
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.name, "T");
    assert_eq!(f.kind, GlobalStateKind::ThreadLocal);
}

#[test]
fn test_lazy_static_lock() {
    let src = r#"
use std::sync::Mutex;
lazy_static! {
static ref L: Mutex<u8> = Mutex::new(0);
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.name, "L");
    assert_eq!(f.kind, GlobalStateKind::Lock);
}

#[test]
fn test_static_mut_deny() {
    let src = r#"
static mut M: u32 = 0;
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.name, "M");
    assert_eq!(f.kind, GlobalStateKind::StaticMut);
    assert_eq!(f.severity, Severity::Deny);
}

#[test]
fn test_use_alias_fan_in() {
    let src = r#"
mod a {
use std::sync::{Mutex, OnceLock};
pub static REG: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
}

mod b {
use crate::a::REG as R;

pub fn worker() {
    let _ = R;
}
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.name, "REG");
    assert_eq!(f.fan_in_modules, 1);
    assert_eq!(f.fan_in_functions, 1);
}

#[test]
fn test_unresolved_reference_increments_count() {
    let src = r#"
mod a {
use std::sync::{Mutex, OnceLock};
pub static REG: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
}

mod b {
pub fn worker() {
    let _ = crate::unresolved_reexport_chain::REG;
}
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 1);
    assert_eq!(metrics.unresolved, 1);
}

#[test]
fn test_custom_config_tier_c() {
    let config = AssuranceConfig {
        custom_lock_types: vec!["SpinLock".to_string()],
        custom_cell_types: vec!["VolatileCell".to_string()],
        custom_atomic_types: vec!["AtomicEpoch".to_string()],
        ..AssuranceConfig::default()
    };
    let src = r#"
static S1: SpinLock<u32> = SpinLock::new(0);
static S2: VolatileCell<u32> = VolatileCell::new(0);
static S3: AtomicEpoch = AtomicEpoch::new(0);
"#;
    let metrics = analyze_source_with_config("src/lib.rs", src, &config).unwrap();
    assert_eq!(metrics.total_findings, 3);
    assert_eq!(metrics.lock_count, 1);
    assert_eq!(metrics.cell_count, 1);
    assert_eq!(metrics.atomic_count, 1);
}

#[test]
fn test_visibility_variants() {
    let src = r#"
use std::sync::Mutex;
pub static V_PUB: Mutex<u32> = Mutex::new(0);
pub(crate) static V_CRATE: Mutex<u32> = Mutex::new(0);
pub(super) static V_SUPER: Mutex<u32> = Mutex::new(0);
static V_PRIV: Mutex<u32> = Mutex::new(0);
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 4);
    assert_eq!(metrics.pub_count, 1);
    assert_eq!(metrics.pub_crate_count, 1);
    assert_eq!(metrics.pub_super_count, 1);
    assert_eq!(metrics.private_count, 1);
}

#[test]
fn test_shadowing_parameter_let_and_closure() {
    let src = r#"
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);

fn with_param(REG: usize) {
let _ = REG;
}

fn with_let() {
let REG = 42;
let _ = REG;
}

fn with_closure() {
let f = |REG: usize| {
    let _ = REG;
};
f(1);
}

fn real_caller() {
let _ = REG;
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.name, "REG");
    assert_eq!(f.fan_in_functions.count, 1);
    assert_eq!(f.fan_in_functions.names, vec!["crate::real_caller"]);
}

#[test]
fn test_self_import_alias() {
    let src = r#"
mod inner {
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
}

mod consumer {
use self::inner::REG as ALIAS;

pub mod inner {
    use std::sync::Mutex;
    pub static REG: Mutex<usize> = Mutex::new(0);
}

pub fn use_alias() {
    let _ = ALIAS;
}
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 2);
    let consumer_reg = metrics
        .findings
        .iter()
        .find(|f| f.line == 12)
        .expect("consumer::inner::REG finding");
    assert_eq!(consumer_reg.fan_in_functions.count, 1);
    assert_eq!(
        consumer_reg.fan_in_functions.names,
        vec!["crate::consumer::use_alias"]
    );

    let root_reg = metrics
        .findings
        .iter()
        .find(|f| f.line == 4)
        .expect("root inner::REG finding");
    assert_eq!(root_reg.fan_in_functions.count, 0);
}

#[test]
fn test_two_crates_separate_namespaces() {
    let src_a = r#"
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
pub fn worker_a() {
let _ = crate::REG;
}
"#;
    let src_b = r#"
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
pub fn worker_b() {
let _ = crate::REG;
}
"#;
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("crate_a/src/lib.rs");
    let path_b = dir.path().join("crate_b/src/lib.rs");
    std::fs::create_dir_all(path_a.parent().unwrap()).unwrap();
    std::fs::create_dir_all(path_b.parent().unwrap()).unwrap();
    std::fs::write(&path_a, src_a).unwrap();
    std::fs::write(&path_b, src_b).unwrap();

    let paths = vec![
        "crate_a/src/lib.rs".to_string(),
        "crate_b/src/lib.rs".to_string(),
    ];
    let metrics = analyze_paths(&paths, dir.path());
    assert_eq!(metrics.total_findings, 2);

    let fa = metrics
        .findings
        .iter()
        .find(|f| f.path.contains("crate_a"))
        .unwrap();
    assert_eq!(fa.fan_in_functions.count, 1);
    assert_eq!(fa.fan_in_functions.names, vec!["crate::worker_a"]);

    let fb = metrics
        .findings
        .iter()
        .find(|f| f.path.contains("crate_b"))
        .unwrap();
    assert_eq!(fb.fan_in_functions.count, 1);
    assert_eq!(fb.fan_in_functions.names, vec!["crate::worker_b"]);
}

#[test]
fn test_per_crate_totals() {
    let src_a = r#"
use std::sync::Mutex;
pub static LOCK_A: Mutex<usize> = Mutex::new(0);
"#;
    let src_b = r#"
use std::sync::atomic::AtomicBool;
pub(crate) static FLAG_B: AtomicBool = AtomicBool::new(false);
static CELL_B: std::cell::Cell<u32> = std::cell::Cell::new(0);
"#;
    let dir = tempfile::tempdir().unwrap();
    let path_a = dir.path().join("crate_a/src/lib.rs");
    let path_b = dir.path().join("crate_b/src/lib.rs");
    std::fs::create_dir_all(path_a.parent().unwrap()).unwrap();
    std::fs::create_dir_all(path_b.parent().unwrap()).unwrap();
    std::fs::write(&path_a, src_a).unwrap();
    std::fs::write(&path_b, src_b).unwrap();

    let paths = vec![
        "crate_a/src/lib.rs".to_string(),
        "crate_b/src/lib.rs".to_string(),
    ];
    let metrics = analyze_paths(&paths, dir.path());
    assert_eq!(metrics.total_findings, 3);
    assert_eq!(metrics.lock_count, 1);
    assert_eq!(metrics.atomic_count, 1);
    assert_eq!(metrics.cell_count, 1);

    assert_eq!(metrics.per_crate.len(), 2);
    let ca = metrics.per_crate.get("(crate_a, lib, crate_a)").unwrap();
    assert_eq!(ca.total_findings, 1);
    assert_eq!(ca.lock_count, 1);
    assert_eq!(ca.pub_count, 1);

    let cb = metrics.per_crate.get("(crate_b, lib, crate_b)").unwrap();
    assert_eq!(cb.total_findings, 2);
    assert_eq!(cb.atomic_count, 1);
    assert_eq!(cb.cell_count, 1);
    assert_eq!(cb.pub_crate_count, 1);
    assert_eq!(cb.private_count, 1);
}

#[test]
fn test_fn_local_static_mutex() {
    let src = r#"
use std::sync::Mutex;

pub fn get_counter() -> usize {
static COUNTER: Mutex<usize> = Mutex::new(0);
let mut guard = COUNTER.lock().unwrap();
*guard += 1;
*guard
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.name, "COUNTER");
    assert_eq!(f.kind, GlobalStateKind::Lock);
    assert_eq!(f.scope, GlobalStateScope::FnLocal);
    assert_eq!(f.visibility, GlobalStateVisibility::Private);
    assert_eq!(f.fan_in_functions.count, 1);
    assert_eq!(f.fan_in_functions.names, vec!["crate::get_counter"]);
}

#[test]
fn test_conservation_invariant_reexports_and_cycles() {
    let src = r#"
pub mod a {
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
}

pub mod b {
pub use crate::a::REG as HOP1;
}

pub mod c {
pub use crate::b::HOP1 as HOP2;
}

pub mod d {
use crate::c::HOP2 as ALIAS;
pub fn caller_3hop() {
    let _ = ALIAS;
}
}

pub mod glob_provider {
use std::sync::Mutex;
pub static GLOB_REG: Mutex<usize> = Mutex::new(0);
}

pub mod glob_middle {
pub use crate::glob_provider::*;
}

pub mod glob_consumer {
use crate::glob_middle::*;
pub fn caller_glob() {
    let _ = GLOB_REG;
}
}

pub mod cycle_a {
pub use crate::cycle_b::REG as CYCLE_ALIAS_A;
}

pub mod cycle_b {
pub use crate::cycle_a::CYCLE_ALIAS_A as REG;
}

pub mod cycle_user {
use crate::cycle_a::CYCLE_ALIAS_A;
pub fn caller_cycle() {
    let _ = CYCLE_ALIAS_A;
}
}

pub mod external_user {
use external_crate::REG as EXT_ALIAS;
pub fn caller_external() {
    let _ = EXT_ALIAS;
}
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 2);

    // REG finding: verified fan-in from 3-hop caller
    let reg = metrics.findings.iter().find(|f| f.name == "REG").unwrap();
    assert_eq!(reg.fan_in_functions.count, 1);
    assert_eq!(reg.fan_in_functions.names, vec!["crate::d::caller_3hop"]);

    // GLOB_REG finding: verified fan-in from glob caller
    let glob_reg = metrics
        .findings
        .iter()
        .find(|f| f.name == "GLOB_REG")
        .unwrap();
    assert_eq!(glob_reg.fan_in_functions.count, 1);
    assert_eq!(
        glob_reg.fan_in_functions.names,
        vec!["crate::glob_consumer::caller_glob"]
    );

    // Unresolved references: cycle + external alias. Both chains pass
    // through the tracked name `REG`, which makes them candidates.
    assert_eq!(metrics.unresolved, 2);

    // Conservation invariant: candidates == resolved + unresolved
    metrics.assert_conservation_invariant();
    assert_eq!(metrics.candidates, 4);
    assert_eq!(metrics.resolved, 2);
    assert_eq!(metrics.unresolved, 2);
    assert_eq!(metrics.candidates, metrics.resolved + metrics.unresolved);
}

#[test]
fn test_examples_alpha_and_beta_separate_crates() {
    let dir = tempfile::tempdir().unwrap();
    let cargo_toml = r#"
[package]
name = "my_pkg"
version = "0.1.0"
edition = "2021"
"#;
    std::fs::write(dir.path().join("Cargo.toml"), cargo_toml).unwrap();
    let ex_dir = dir.path().join("examples");
    std::fs::create_dir_all(&ex_dir).unwrap();

    let src_alpha = r#"
use std::sync::Mutex;
pub static ALPHA_LOCK: Mutex<usize> = Mutex::new(1);
fn main() { let _ = ALPHA_LOCK; }
"#;
    let src_beta = r#"
use std::sync::Mutex;
pub static BETA_LOCK: Mutex<usize> = Mutex::new(2);
fn main() { let _ = BETA_LOCK; }
"#;
    std::fs::write(ex_dir.join("alpha.rs"), src_alpha).unwrap();
    std::fs::write(ex_dir.join("beta.rs"), src_beta).unwrap();

    let paths = vec![
        "examples/alpha.rs".to_string(),
        "examples/beta.rs".to_string(),
    ];
    let metrics = analyze_paths_all_targets(&paths, dir.path());
    assert_eq!(metrics.total_findings, 2);

    assert!(
        metrics.per_crate.contains_key("(., example, alpha)"),
        "expected (., example, alpha) crate, got {:?}",
        metrics.per_crate.keys()
    );
    assert!(
        metrics.per_crate.contains_key("(., example, beta)"),
        "expected (., example, beta) crate, got {:?}",
        metrics.per_crate.keys()
    );

    let c_alpha = metrics.per_crate.get("(., example, alpha)").unwrap();
    assert_eq!(c_alpha.total_findings, 1);
    let c_beta = metrics.per_crate.get("(., example, beta)").unwrap();
    assert_eq!(c_beta.total_findings, 1);
}

#[test]
fn test_member_bin_separate_from_member_lib() {
    let dir = tempfile::tempdir().unwrap();
    let cargo_toml = r#"
[workspace]
members = ["member"]
"#;
    std::fs::write(dir.path().join("Cargo.toml"), cargo_toml).unwrap();

    let member_dir = dir.path().join("member");
    let member_toml = r#"
[package]
name = "member"
version = "0.1.0"
edition = "2021"
"#;
    std::fs::create_dir_all(member_dir.join("src/bin")).unwrap();
    std::fs::write(member_dir.join("Cargo.toml"), member_toml).unwrap();

    let src_lib = r#"
use std::sync::Mutex;
pub static LIB_LOCK: Mutex<usize> = Mutex::new(10);
"#;
    let src_bin = r#"
use std::sync::Mutex;
pub static BIN_LOCK: Mutex<usize> = Mutex::new(20);
fn main() { let _ = BIN_LOCK; }
"#;
    std::fs::write(member_dir.join("src/lib.rs"), src_lib).unwrap();
    std::fs::write(member_dir.join("src/bin/alpha.rs"), src_bin).unwrap();

    let paths = vec![
        "member/src/lib.rs".to_string(),
        "member/src/bin/alpha.rs".to_string(),
    ];
    let metrics = analyze_paths(&paths, dir.path());
    assert_eq!(metrics.total_findings, 2);

    assert!(
        metrics.per_crate.contains_key("(member, lib, member)"),
        "expected (member, lib, member) in {:?}",
        metrics.per_crate.keys()
    );
    assert!(
        metrics.per_crate.contains_key("(member, bin, alpha)"),
        "expected (member, bin, alpha) in {:?}",
        metrics.per_crate.keys()
    );
}

#[test]
fn test_bin_helper_is_module_not_root() {
    let dir = tempfile::tempdir().unwrap();
    let cargo_toml = r#"
[package]
name = "pkg"
version = "0.1.0"
edition = "2021"
"#;
    std::fs::write(dir.path().join("Cargo.toml"), cargo_toml).unwrap();
    let bin_dir = dir.path().join("src/bin/alpha");
    std::fs::create_dir_all(&bin_dir).unwrap();

    let main_src = r#"
mod helper;
fn main() {
let _ = helper::HELPER_LOCK;
}
"#;
    let helper_src = r#"
use std::sync::Mutex;
pub static HELPER_LOCK: Mutex<usize> = Mutex::new(42);
"#;
    std::fs::write(bin_dir.join("main.rs"), main_src).unwrap();
    std::fs::write(bin_dir.join("helper.rs"), helper_src).unwrap();

    let paths = vec![
        "src/bin/alpha/main.rs".to_string(),
        "src/bin/alpha/helper.rs".to_string(),
    ];
    let metrics = analyze_paths(&paths, dir.path());
    assert_eq!(metrics.total_findings, 1);

    // Must NOT create a separate root crate for helper.rs
    assert_eq!(metrics.per_crate.len(), 1);
    assert!(
        metrics.per_crate.contains_key("(., bin, alpha)"),
        "expected (., bin, alpha), got {:?}",
        metrics.per_crate.keys()
    );

    let finding = &metrics.findings[0];
    assert_eq!(finding.name, "HELPER_LOCK");
    assert_eq!(finding.crate_name, "(., bin, alpha)");
    assert_eq!(finding.fan_in_functions.count, 1);
    assert_eq!(finding.fan_in_functions.names, vec!["crate::main"]);
}

#[test]
fn test_shared_module_under_two_test_crates() {
    let dir = tempfile::tempdir().unwrap();
    let cargo_toml = r#"
[package]
name = "pkg"
version = "0.1.0"
edition = "2021"
"#;
    std::fs::write(dir.path().join("Cargo.toml"), cargo_toml).unwrap();
    let tests_dir = dir.path().join("tests");
    std::fs::create_dir_all(tests_dir.join("common")).unwrap();

    let common_src = r#"
use std::sync::Mutex;
pub static SHARED_REG: Mutex<usize> = Mutex::new(100);
"#;
    let t1_src = r#"
mod common;
#[test]
fn test_one() {
let _ = common::SHARED_REG;
}
"#;
    let t2_src = r#"
mod common;
#[test]
fn test_two() {
let _ = common::SHARED_REG;
}
"#;
    std::fs::write(tests_dir.join("common/mod.rs"), common_src).unwrap();
    std::fs::write(tests_dir.join("t1.rs"), t1_src).unwrap();
    std::fs::write(tests_dir.join("t2.rs"), t2_src).unwrap();

    let paths = vec![
        "tests/t1.rs".to_string(),
        "tests/t2.rs".to_string(),
        "tests/common/mod.rs".to_string(),
    ];
    let metrics = analyze_paths_all_targets(&paths, dir.path());

    // common/mod.rs appears under both test crates
    assert!(
        metrics.per_crate.contains_key("(., test, t1)"),
        "expected (., test, t1) in {:?}",
        metrics.per_crate.keys()
    );
    assert!(
        metrics.per_crate.contains_key("(., test, t2)"),
        "expected (., test, t2) in {:?}",
        metrics.per_crate.keys()
    );

    let c1 = metrics.per_crate.get("(., test, t1)").unwrap();
    assert_eq!(c1.total_findings, 1);
    let c2 = metrics.per_crate.get("(., test, t2)").unwrap();
    assert_eq!(c2.total_findings, 1);

    // In t1, SHARED_REG fan-in is test_one; in t2, SHARED_REG fan-in is test_two
    let f1 = metrics
        .findings
        .iter()
        .find(|f| f.crate_name == "(., test, t1)")
        .unwrap();
    assert_eq!(f1.fan_in_functions.names, vec!["crate::test_one"]);
    let f2 = metrics
        .findings
        .iter()
        .find(|f| f.crate_name == "(., test, t2)")
        .unwrap();
    assert_eq!(f2.fan_in_functions.names, vec!["crate::test_two"]);
}

// -- Value-namespace shadowing ------------------------------------------

/// Fan-in function names of the finding declared at `line`.
fn fan_in_at(metrics: &GlobalStateMetrics, line: usize) -> Vec<String> {
    metrics
        .findings
        .iter()
        .find(|f| f.line == line)
        .map(|f| f.fan_in_functions.names.clone())
        .unwrap_or_default()
}

fn counts(metrics: &GlobalStateMetrics) -> (usize, usize, usize) {
    (metrics.candidates, metrics.resolved, metrics.unresolved)
}

#[test]
fn test_block_fn_shadows_static() {
    let src = r#"
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
fn touch() {
REG();
fn REG() {}
}
fn real_caller() {
let _ = REG.lock();
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(fan_in_at(&metrics, 3), vec!["crate::real_caller"]);
    assert_eq!(counts(&metrics), (1, 1, 0));
}

#[test]
fn test_block_unit_struct_shadows_static() {
    let src = r#"
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
fn touch() {
struct REG;
let _ = REG;
}
fn real_caller() {
let _ = REG.lock();
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(fan_in_at(&metrics, 3), vec!["crate::real_caller"]);
    assert_eq!(counts(&metrics), (1, 1, 0));
}

#[test]
fn test_block_tuple_struct_constructor_shadows_static() {
    let src = r#"
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
fn touch() {
struct REG(u8);
let _ = REG(1);
}
fn real_caller() {
let _ = REG.lock();
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(fan_in_at(&metrics, 3), vec!["crate::real_caller"]);
    assert_eq!(counts(&metrics), (1, 1, 0));
}

#[test]
fn test_block_const_shadows_static() {
    let src = r#"
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
fn touch() {
const REG: u8 = 1;
let _ = REG;
}
fn real_caller() {
let _ = REG.lock();
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(fan_in_at(&metrics, 3), vec!["crate::real_caller"]);
    assert_eq!(counts(&metrics), (1, 1, 0));
}

#[test]
fn test_block_use_rebinds_to_other_static() {
    let src = r#"
pub mod a {
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
}
pub mod other {
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
}
pub mod m {
use crate::a::REG;
pub fn touch() {
    use super::other::REG;
    let _ = REG.lock();
}
pub fn real_caller() {
    let _ = REG.lock();
}
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    // The block `use` credits `other::REG` from `touch`, and does not leak
    // into the module: `real_caller` still reaches `a::REG`.
    assert_eq!(fan_in_at(&metrics, 8), vec!["crate::m::touch"]);
    assert_eq!(fan_in_at(&metrics, 4), vec!["crate::m::real_caller"]);
    assert_eq!(counts(&metrics), (2, 2, 0));
}

#[test]
fn test_module_items_shadow_glob_imports_and_fallback() {
    let src = r#"
pub mod a {
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
}
pub mod b {
use crate::a::*;
fn REG() {}
pub fn touch() { REG(); }
}
pub mod c {
pub struct REG;
pub fn touch() { let _ = REG; }
}
pub mod d {
const REG: u8 = 0;
pub fn touch() { let _ = REG; }
}
pub mod e {
use crate::a::*;
pub fn real_caller() { let _ = REG.lock(); }
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(fan_in_at(&metrics, 4), vec!["crate::e::real_caller"]);
    // The shadowed uses in b, c and d are not candidates at all.
    assert_eq!(counts(&metrics), (1, 1, 0));
}

#[test]
fn test_nested_fn_does_not_see_outer_locals() {
    let src = r#"
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
fn outer() {
let REG = 1;
let _ = REG;
fn inner() {
    let _ = REG.lock();
}
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(fan_in_at(&metrics, 3), vec!["crate::inner"]);
    assert_eq!(counts(&metrics), (1, 1, 0));
}

#[test]
fn test_use_self_binds_module_name() {
    let src = r#"
pub mod deep {
pub mod store {
    use std::sync::Mutex;
    pub static LOCK: Mutex<u8> = Mutex::new(0);
}
}
pub mod user {
use crate::deep::store::{self};
pub struct S;
impl S {
    pub fn touch(&self) {
        let _ = self;
        let _ = store::LOCK.lock();
    }
}
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    // `store` is bound by the `{self}` import; only it reaches the module.
    assert_eq!(fan_in_at(&metrics, 5), vec!["crate::user::touch"]);
    assert_eq!(counts(&metrics), (1, 1, 0));
}

#[test]
fn test_block_use_alias_named_like_static_is_candidate() {
    let src = r#"
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
fn touch() {
use external_crate::OTHER as REG;
let _ = REG;
}
fn unrelated() {
use external_crate::EXT;
let _ = EXT;
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(fan_in_at(&metrics, 3), Vec::<String>::new());
    // The block alias `REG` is a hop named like the tracked static;
    // `EXT` passes through no such name.
    assert_eq!(counts(&metrics), (1, 0, 1));
}

#[test]
fn test_unrelated_external_import_is_not_candidate() {
    let src = r#"
use std::sync::Mutex;
use serde::Serialize;
pub static REG: Mutex<usize> = Mutex::new(0);
fn touch() {
let _ = Serialize;
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(counts(&metrics), (0, 0, 0));
}

#[test]
fn test_external_alias_of_tracked_name_is_unresolved_candidate() {
    let src = r#"
pub mod a {
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
}
pub mod b {
use ext::REG as R;
pub fn touch() {
    let _ = R;
}
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(fan_in_at(&metrics, 4), Vec::<String>::new());
    assert_eq!(counts(&metrics), (1, 0, 1));
}

#[test]
fn test_reexport_alias_chain_resolves() {
    let src = r#"
pub mod a {
use std::sync::Mutex;
pub static REG: Mutex<usize> = Mutex::new(0);
}
pub mod b {
pub use crate::a::REG as EXPORTED;
}
pub mod c {
use crate::b::EXPORTED as ALIAS;
pub fn touch() {
    let _ = ALIAS;
}
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(fan_in_at(&metrics, 4), vec!["crate::c::touch"]);
    assert_eq!(counts(&metrics), (1, 1, 0));
}

#[test]
fn test_fn_local_thread_local_statement_macro() {
    let src = r#"
use std::cell::RefCell;
pub fn bump() -> usize {
thread_local! {
    static COUNTER: RefCell<usize> = RefCell::new(0);
}
COUNTER.with(|c| *c.borrow())
}
"#;
    let metrics = analyze_source("src/lib.rs", src).unwrap();
    assert_eq!(metrics.total_findings, 1);
    let f = &metrics.findings[0];
    assert_eq!(f.kind, GlobalStateKind::ThreadLocal);
    assert_eq!(f.scope, GlobalStateScope::FnLocal);
    assert_eq!(f.fan_in_functions.names, vec!["crate::bump"]);
    assert_eq!(counts(&metrics), (1, 1, 0));
}

// -- Cargo workspace membership -----------------------------------------

fn write(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn package_toml(name: &str) -> String {
    format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
}

fn package_dirs(root: &Path) -> Vec<String> {
    find_packages(root)
        .packages
        .into_iter()
        .map(|p| p.dir_rel)
        .collect()
}

const LOCK_SRC: &str = "use std::sync::Mutex;\npub static LOCK: Mutex<u8> = Mutex::new(0);\n";

#[test]
fn test_workspace_exclude_skips_packages_and_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/excluded\"]\n",
    );
    write(root, "crates/member/Cargo.toml", &package_toml("member"));
    write(root, "crates/member/src/lib.rs", LOCK_SRC);
    write(
        root,
        "crates/excluded/Cargo.toml",
        &package_toml("excluded"),
    );
    write(root, "crates/excluded/src/lib.rs", LOCK_SRC);

    let paths = vec![
        "crates/member/src/lib.rs".to_string(),
        "crates/excluded/src/lib.rs".to_string(),
    ];
    let metrics = analyze_paths(&paths, root);
    let crates: Vec<&String> = metrics.per_crate.keys().collect();
    assert_eq!(crates, vec!["(crates/member, lib, member)"]);
    assert_eq!(metrics.total_findings, 1);
    assert_eq!(metrics.excluded_files, vec!["crates/excluded/src/lib.rs"]);
    assert!(
        metrics.orphaned_files.is_empty(),
        "{:?}",
        metrics.orphaned_files
    );
}

#[test]
fn test_workspace_members_glob_admits_only_members() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "Cargo.toml",
        &format!(
            "{}[workspace]\nmembers = [\"crates/*\"]\n",
            package_toml("root")
        ),
    );
    write(root, "crates/a/Cargo.toml", &package_toml("a"));
    write(root, "crates/b/Cargo.toml", &package_toml("b"));
    // `*` does not cross a path separator.
    write(root, "crates/a/nested/Cargo.toml", &package_toml("nested"));
    write(root, "tools/c/Cargo.toml", &package_toml("c"));

    assert_eq!(package_dirs(root), vec![".", "crates/a", "crates/b"]);
}

#[test]
fn test_nested_standalone_workspace_is_separate() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "Cargo.toml", "[workspace]\nmembers = [\"member\"]\n");
    write(root, "member/Cargo.toml", &package_toml("member"));
    write(
        root,
        "standalone/Cargo.toml",
        &format!(
            "{}[workspace]\nmembers = [\"inner\"]\n",
            package_toml("standalone")
        ),
    );
    write(root, "standalone/inner/Cargo.toml", &package_toml("inner"));
    write(root, "standalone/stray/Cargo.toml", &package_toml("stray"));

    assert_eq!(
        package_dirs(root),
        vec!["member", "standalone", "standalone/inner"]
    );
}

#[test]
fn test_workspace_path_dependency_is_implicit_member() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(root, "Cargo.toml", "[workspace]\nmembers = [\"app\"]\n");
    write(
        root,
        "app/Cargo.toml",
        &format!(
            "{}[dependencies]\nhelper = {{ path = \"../helper\" }}\n",
            package_toml("app")
        ),
    );
    write(root, "helper/Cargo.toml", &package_toml("helper"));
    write(root, "unused/Cargo.toml", &package_toml("unused"));

    assert_eq!(package_dirs(root), vec!["app", "helper"]);
}

#[test]
fn test_nonmember_package_files_are_not_analysed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/excluded\"]\n",
    );
    write(
        root,
        "crates/app/Cargo.toml",
        &format!(
            "{}[dependencies]\nhelper = {{ path = \"../../libs/helper\" }}\n",
            package_toml("app")
        ),
    );
    write(root, "crates/app/src/lib.rs", LOCK_SRC);
    // In a member package but reached by no target root: a true orphan.
    write(root, "crates/app/src/unused.rs", "pub fn unused() {}\n");
    // `crates/*` does not reach this package: a non-member.
    write(
        root,
        "crates/app/nested/Cargo.toml",
        &package_toml("nested"),
    );
    write(root, "crates/app/nested/src/lib.rs", LOCK_SRC);
    write(
        root,
        "crates/excluded/Cargo.toml",
        &package_toml("excluded"),
    );
    write(root, "crates/excluded/src/lib.rs", LOCK_SRC);
    // Implicit member through the path dependency.
    write(root, "libs/helper/Cargo.toml", &package_toml("helper"));
    write(root, "libs/helper/src/lib.rs", LOCK_SRC);
    // Listed nowhere: a non-member.
    write(root, "tools/stray/Cargo.toml", &package_toml("stray"));
    write(root, "tools/stray/src/lib.rs", LOCK_SRC);
    // A nested standalone workspace analysed on its own terms.
    write(
        root,
        "standalone/Cargo.toml",
        &format!(
            "{}[workspace]\nmembers = [\"inner\"]\n",
            package_toml("standalone")
        ),
    );
    write(root, "standalone/src/lib.rs", LOCK_SRC);
    write(root, "standalone/inner/Cargo.toml", &package_toml("inner"));
    write(root, "standalone/inner/src/lib.rs", LOCK_SRC);

    let paths: Vec<String> = [
        "crates/app/src/lib.rs",
        "crates/app/src/unused.rs",
        "crates/app/nested/src/lib.rs",
        "crates/excluded/src/lib.rs",
        "libs/helper/src/lib.rs",
        "tools/stray/src/lib.rs",
        "standalone/src/lib.rs",
        "standalone/inner/src/lib.rs",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let metrics = analyze_paths(&paths, root);

    let crates: Vec<&String> = metrics.per_crate.keys().collect();
    assert_eq!(
        crates,
        vec![
            "(crates/app, lib, app)",
            "(libs/helper, lib, helper)",
            "(standalone, lib, standalone)",
            "(standalone/inner, lib, inner)",
        ]
    );
    assert_eq!(metrics.total_findings, 4);
    assert_eq!(metrics.excluded_files, vec!["crates/excluded/src/lib.rs"]);
    assert_eq!(
        metrics.nonmember_files,
        vec!["crates/app/nested/src/lib.rs", "tools/stray/src/lib.rs"]
    );
    assert_eq!(metrics.orphaned_files, vec!["crates/app/src/unused.rs"]);
}
