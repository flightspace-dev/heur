//! Integration regression tests for `[[HE1097]]` `boolean_traps` narrowing.
//!
//! Runs the real `heur` rustc driver binary on temporary Rust sources so HIR
//! parent-chain inspection (`is_locally_nested_fn`) and wrapper-body inspection
//! (`is_trivial_wrapper_facade`) are exercised end-to-end against nightly rustc.
#![feature(rustc_private)]

use heur_core::wire::{BooleanTrap, InvocationReport};
use std::path::Path;
use std::process::Command;

fn run_boolean_trap_pass(source: &str) -> Vec<BooleanTrap> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/he1097-booltrap-tests");
    std::fs::create_dir_all(&base).unwrap();
    let dir = tempfile::tempdir_in(base).unwrap();
    let src_path = dir.path().join("probe.rs");
    let run_dir = dir.path().join("run");
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(run_dir.join("invocations")).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(&src_path, source).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_heur-hir"))
        .args([
            "--crate-name=bool_trap_probe",
            "--crate-type=lib",
            "--edition=2021",
            "--emit=metadata",
            "--out-dir",
        ])
        .arg(&out_dir)
        .arg(&src_path)
        .env("HEURISTIC_RUN_DIR", &run_dir)
        .output()
        .expect("failed to execute heur binary");

    assert!(
        output.status.success(),
        "heur driver failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let mut traps = Vec::new();
    let mut json_count = 0usize;
    for entry in std::fs::read_dir(run_dir.join("invocations")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let data = std::fs::read_to_string(&path).unwrap();
        let inv: InvocationReport = serde_json::from_str(&data).unwrap();
        traps.extend(inv.boolean_traps);
        json_count += 1;
    }
    assert_eq!(json_count, 1, "expected one invocation report JSON");
    traps.sort();
    traps.dedup();
    traps
}

/// Regression test (`[[HE1097]]`): calls to locally nested `fn` helpers declared
/// inside function/method bodies must be skipped (not part of module/API surface),
/// whereas calls to module-level public API functions with literal booleans MUST
/// still fire (including when called from inside a nested function).
/// Fails if `is_locally_nested_fn` is removed.
#[test]
fn skips_locally_nested_fns_but_flags_public_api_calls() {
    let src = r#"
#![allow(dead_code, unused_variables)]

pub fn public_api(value: u32, strict: bool) {}

pub fn outer_with_nested_helpers(x: u32) {
    fn local_helper(v: u32, recurse: bool) {}
    local_helper(x, true);
    local_helper(x, false);

    struct Local;
    impl Local {
        fn local_method(&self, v: u32, force: bool) {}
    }
    let l = Local;
    l.local_method(x, true);

    fn nested_calling_public(v: u32) {
        let _ = v;
        public_api(v, true);
    }
    nested_calling_public(x);
}
"#;
    let traps = run_boolean_trap_pass(src);
    assert_eq!(
        traps.len(),
        1,
        "only the call to module-level `public_api` should fire, got: {traps:#?}"
    );
    assert_eq!(traps[0].callee, "public_api");
    assert_eq!(traps[0].parameter, "strict");
    assert!(traps[0].value);
}

/// Regression test (`[[HE1097]]`): trivial 1-statement named wrapper facades whose
/// sole job is forwarding their parameters to a boolean-parameter target with
/// explicit literal booleans must be exempted, while genuine multi-bool callers,
/// multi-statement functions, non-forwarding callers, and non-narrowing wrappers
/// MUST still fire. Fails if `is_trivial_wrapper_facade` is removed.
#[test]
fn exempts_trivial_wrapper_facades_but_flags_genuine_boolean_traps() {
    let src = r#"
#![allow(dead_code, unused_variables)]
use std::path::Path;

pub fn open_impl(path: &Path, read_only: bool) -> Result<u32, ()> {
    let _ = (path, read_only);
    Ok(0)
}

pub fn set_global_flags(strict: bool, verbose: bool) {}

pub struct Store;
impl Store {
    fn open_impl(&self, path: &Path, read_only: bool) -> Result<u32, ()> {
        let _ = (path, read_only);
        Ok(0)
    }

    fn set_flags(&mut self, strict: bool, verbose: bool) {}

    // Exempt: 1-statement named method wrapper facade forwarding `self` and `p`.
    pub fn open_read_only(&self, p: &Path) -> Result<u32, ()> {
        self.open_impl(p, true)
    }

    // Exempt: 1-statement named method wrapper facade forwarding `self` with bool literals.
    pub fn enable_defaults(&mut self) {
        self.set_flags(true, false);
    }
}

// Exempt: 1-statement named free-fn wrapper facade forwarding `p`.
pub fn open_read_only(p: &Path) -> Result<u32, ()> {
    open_impl(p, true)
}

// Exempt: 1-statement named free-fn wrapper facade with explicit `return`.
pub fn open_read_write(p: &Path) -> Result<u32, ()> {
    return open_impl(p, false);
}

// Exempt: 1-statement named facade with zero non-bool args (all args are literal bools).
pub fn enable_global_defaults() {
    set_global_flags(true, false);
}

// MUST FIRE: multi-statement caller (not a trivial 1-statement wrapper).
pub fn load_config(p: &Path) -> Result<u32, ()> {
    let _check = p.as_os_str();
    open_impl(p, true)
}

// MUST FIRE: multi-bool API call in a normal multi-statement function (2 traps: strict + verbose).
pub fn apply_profile() {
    let _step = 1;
    set_global_flags(true, false);
}

// MUST FIRE: passes a hardcoded non-parameter expression alongside literal bool.
pub fn open_hardcoded_path() -> Result<u32, ()> {
    open_impl(Path::new("/tmp/x"), true)
}

// MUST FIRE: wrapper does not narrow arity (takes an unused bool of its own).
pub fn bad_wrapper(p: &Path, _unused: bool) -> Result<u32, ()> {
    open_impl(p, true)
}
"#;
    let traps = run_boolean_trap_pass(src);
    let summary: Vec<(&str, &str, bool)> = traps
        .iter()
        .map(|t| (t.callee.as_str(), t.parameter.as_str(), t.value))
        .collect();

    // Expected:
    // 1. load_config -> open_impl(p, true)
    // 2-3. apply_profile -> set_global_flags(true, false)  (strict=true, verbose=false)
    // 4. open_hardcoded_path -> open_impl(Path::new(...), true)
    // 5. bad_wrapper -> open_impl(p, true)
    assert_eq!(
        summary,
        vec![
            ("open_impl", "read_only", true),
            ("set_global_flags", "strict", true),
            ("set_global_flags", "verbose", false),
            ("open_impl", "read_only", true),
            ("open_impl", "read_only", true),
        ],
        "unexpected boolean traps: {traps:#?}"
    );
}
