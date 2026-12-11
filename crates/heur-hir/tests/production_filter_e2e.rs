//! End-to-end `heur` + `heur-hir` production-filter integration test (`[[HE1095]]`).

use heur_core::cfg::ProductionFilter;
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
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/he1095-e2e-tests");
    std::fs::create_dir_all(&dir).unwrap();
    tempfile::Builder::new()
        .prefix(&format!("{label}-"))
        .tempdir_in(dir)
        .unwrap()
}

#[test]
fn end_to_end_heur_scan_applies_production_filter_to_file_loc_metrics_density_and_assurance() {
    let root = scratch("e2e-scan");
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::create_dir_all(root.path().join("out")).unwrap();
    std::fs::create_dir_all(root.path().join(".heur")).unwrap();

    std::fs::write(
        root.path().join(".heur/policy.toml"),
        "schema_version = 2\n[tiers]\nfast = [\"T0\", \"T1\"]\nfull = [\"T0\", \"T1\", \"T2\"]\n[gate]\nfail_on_new_denies = true\nfail_on_new_hazards = true\nfail_on_new_anti_gaming = true\nfail_on_expired_exemptions = true\nsuppression_gate = \"hazard_only\"\ncoverage_floor = 80.0\n[exclusions]\ndev_only_features = [\"dev-probe\"]\n",
    )
    .unwrap();
    std::fs::write(
        root.path().join(".heur/domain.toml"),
        "schema_version = 2\n[diagnostic_shape]\nfile_loc = 24\n",
    )
    .unwrap();

    let src_lib = r#"#![allow(dead_code)]
use std::sync::Mutex;

pub fn prod_entry(m: &Mutex<i32>, mut n: i32) -> i32 {
    let _g = m.lock().unwrap_or_else(|e| e.into_inner());
    while n > 0 {
        n -= 1;
    }
    unsafe { std::hint::black_box(n) }
}

#[cfg(not(test))]
pub fn not_test_rec(n: u32) -> u32 {
    if n == 0 { 0 } else { not_test_rec(n - 1) }
}

#[cfg(feature = "dev-probe")]
#[allow(clippy::unwrap_used)]
pub fn dev_probe_bloat(m: &Mutex<i32>, n: u32) -> u32 {
    let a = 1;
    let b = 2;
    let c = 3;
    let d = 4;
    let e = 5;
    let f = 6;
    let g = 7;
    let h = 8;
    let i = 9;
    let j = 10;
    let _k = a + b + c + d + e + f + g + h + i + j;
    let _g = m.lock().unwrap_or_else(|err| err.into_inner());
    let _u = unsafe { std::hint::black_box(n) };
    loop {
        if n > 0 { break; }
    }
    if n == 0 { 0 } else { dev_probe_bloat(m, n - 1) }
}

#[cfg(test)]
mod inline_test_bloat {
    use std::sync::Mutex;
    #[allow(clippy::unwrap_used)]
    pub fn test_bloat(m: &Mutex<i32>, n: u32) -> u32 {
        let a = 1;
        let b = 2;
        let c = 3;
        let d = 4;
        let e = 5;
        let f = 6;
        let g = 7;
        let h = 8;
        let i = 9;
        let j = 10;
        let _k = a + b + c + d + e + f + g + h + i + j;
        let _g = m.lock().unwrap_or_else(|err| err.into_inner());
        let _u = unsafe { std::hint::black_box(n) };
        loop {
            if n > 0 { break; }
        }
        if n == 0 { 0 } else { test_bloat(m, n - 1) }
    }
}
"#;
    std::fs::write(root.path().join("src/lib.rs"), src_lib).unwrap();

    let output = Command::new(heur_bin())
        .current_dir(root.path())
        .args([
            "scan",
            "--no-report-file",
            "--format",
            "json",
            "--",
            "sh",
            "-c",
            r#""$RUSTC_WORKSPACE_WRAPPER" rustc --edition=2021 --crate-type=lib --crate-name=he1095_probe --cfg 'feature="dev-probe"' --out-dir=out src/lib.rs"#,
        ])
        .env("HEUR_HIR_BIN", env!("CARGO_BIN_EXE_heur-hir"))
        .env("CARGO_NET_OFFLINE", "true")
        .output()
        .expect("execute heur scan");

    assert!(
        output.status.success(),
        "heur scan failed (exit {:?}):\nstderr:\n{}\nstdout:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout),
    );

    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse ObservationLedger JSON");

    assert!(
        heur_core::sloc::count_sloc(src_lib) > 45,
        "sanity check: raw SLOC must exceed threshold"
    );
    let findings = report["findings"].as_array().unwrap();
    let file_loc_findings: Vec<_> = findings
        .iter()
        .filter(|f| f["finding"]["lint"] == "file_loc_warn")
        .collect();
    assert!(
        file_loc_findings.is_empty(),
        "file_loc_warn must never enter ledger.findings: {file_loc_findings:?}"
    );
    assert_eq!(
        report["diagnostic_shape"]["file_loc_hotspots"].as_u64(),
        Some(0),
        "inline #[cfg(test)] and dev_only_features inflated file_loc_warn: {}",
        report["diagnostic_shape"]
    );

    let filter = ProductionFilter::new(["dev-probe"]);
    let expected_sloc = filter.production_sloc(src_lib) as u64;
    assert!(
        expected_sloc < 24,
        "expected production SLOC < 24, got {expected_sloc}"
    );
    assert_eq!(
        report["metrics_snapshot"]["sloc_scanned"].as_u64(),
        Some(expected_sloc)
    );

    let density = &report["metrics_snapshot"]["density"]["workspace"];
    assert_eq!(
        density["allow_count"].as_u64(),
        Some(1),
        "density: {density}"
    );
    assert_eq!(
        density["unsafe_block_count"].as_u64(),
        Some(1),
        "density: {density}"
    );

    let assurance = &report["metrics_snapshot"]["assurance"];
    assert_eq!(
        assurance["error_swallowing"]["poison_bypass_count"].as_u64(),
        Some(1),
        "assurance error_swallowing: {}",
        assurance["error_swallowing"]
    );
    assert_eq!(
        assurance["loop_boundedness"]["total_loops"].as_u64(),
        Some(1),
        "assurance loop_boundedness: {}",
        assurance["loop_boundedness"]
    );
    assert_eq!(
        assurance["recursion"]["self_recursive_count"].as_u64(),
        Some(1),
        "assurance recursion: {}",
        assurance["recursion"]
    );
}
