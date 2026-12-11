use super::{with_buffer, InvocationBuffer};
use heur_core::wire::{chrono_like_now, InvocationMeta, InvocationReport, SCHEMA_VERSION};
use std::io;
use std::path::{Path, PathBuf};

/// Flush the collected findings for the current rustc invocation into an
/// invocation artifact under `HEURISTIC_RUN_DIR`.
///
/// Called from the driver `Callbacks::after_analysis` hook. If the env var
/// is not set (e.g. direct-driver invocation without orchestration), the
/// collector clears its buffer and returns `Ok(())`. If `HEURISTIC_RUN_DIR`
/// IS set, any filesystem or serialization error is returned so the wrapper
/// fails non-zero rather than silently dropping findings.
pub fn flush_invocation(rustc_args: &[String], frontend_threads: usize) -> io::Result<()> {
    let Some(run_dir) = std::env::var_os("HEURISTIC_RUN_DIR").map(PathBuf::from) else {
        with_buffer(InvocationBuffer::clear_all);
        return Ok(());
    };
    let snapshot = with_buffer(std::mem::take);
    let report = build_invocation_report(snapshot, rustc_args, frontend_threads);
    write_invocation_artifact(&run_dir, &report)
}

fn build_invocation_report(
    mut snapshot: InvocationBuffer,
    rustc_args: &[String],
    frontend_threads: usize,
) -> InvocationReport {
    let mut invocation = build_invocation_meta(rustc_args);
    invocation.frontend_threads = Some(frontend_threads);

    if let Some(crate_name) = invocation.crate_name.as_ref() {
        for f in snapshot.findings.iter_mut() {
            if f.crate_name.is_none() {
                f.crate_name = Some(crate_name.clone());
            }
        }
    }
    heur_core::wire::dedup_findings_by_source_pos(&mut snapshot.findings);

    InvocationReport {
        schema_version: SCHEMA_VERSION,
        tool: "heuristic-rs".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        lint_set_version: heur_core::catalog::LINT_SET_VERSION.to_string(),
        generated_at: chrono_like_now(),
        invocation,
        findings: snapshot.findings,
        diagnostic_shapes: snapshot.diagnostic_shapes,
        file_sloc: snapshot.file_sloc,
        analyzed_files: snapshot.analyzed_files,
        boolean_traps: snapshot.boolean_traps,
        densities: snapshot.densities,
        hir_call_graph_nodes: snapshot.hir_call_graph_nodes,
        hir_call_graph_edges: snapshot.hir_call_graph_edges,
        hir_wildcard_discards: snapshot.hir_wildcard_discards,
        ext: Default::default(),
    }
}

pub(super) fn write_invocation_artifact(
    run_dir: &Path,
    report: &InvocationReport,
) -> io::Result<()> {
    let invocations_dir = run_dir.join("invocations");
    std::fs::create_dir_all(&invocations_dir)?;

    let file_stem = artifact_stem(report);
    let final_path = invocations_dir.join(format!("{file_stem}.json"));
    let tmp_path = invocations_dir.join(format!(".{file_stem}.tmp"));
    let json = serde_json::to_vec_pretty(report)
        .map_err(|e| io::Error::other(format!("serialising invocation report failed: {e}")))?;
    std::fs::write(&tmp_path, &json)?;
    std::fs::rename(&tmp_path, &final_path)?;
    Ok(())
}

pub(super) fn artifact_stem(report: &InvocationReport) -> String {
    let crate_part = report.invocation.crate_name.as_deref().unwrap_or("noname");
    let fp_part = report
        .invocation
        .rustc_args_fingerprint
        .as_deref()
        .unwrap_or("nofp");
    let run_part = report.invocation.run_id.as_deref().unwrap_or("norun");
    format!(
        "{run_part}-{crate_part}-{fp_part}-{pid}",
        pid = report.invocation.pid
    )
}

fn build_invocation_meta(rustc_args: &[String]) -> InvocationMeta {
    let crate_name = flag_value(rustc_args, "--crate-name");
    let target_triple = flag_value(rustc_args, "--target");
    let crate_types = flag_values(rustc_args, "--crate-type");
    let fingerprint = Some(fingerprint_args(rustc_args));
    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let source_root = last_rust_source_file(rustc_args);
    let toolchain = std::env::var("RUSTUP_TOOLCHAIN").ok().or_else(|| {
        let v = crate::rustc_version_verbose();
        v.lines()
            .next()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
    });
    InvocationMeta {
        frontend_threads: None,
        run_id: crate::hir_config::run_id(),
        pid: std::process::id(),
        crate_name,
        target_triple,
        crate_types,
        rustc_args_fingerprint: fingerprint,
        toolchain,
        cwd,
        source_root,
    }
}

pub(super) fn flag_values(args: &[String], flag: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        let value = if a == flag {
            iter.next().cloned()
        } else {
            a.strip_prefix(&format!("{flag}=")).map(str::to_string)
        };
        if let Some(value) = value {
            values.extend(
                value
                    .split(',')
                    .filter(|part| !part.is_empty())
                    .map(str::to_string),
            );
        }
    }
    values.sort();
    values.dedup();
    values
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(a) = iter.next() {
        if a == flag {
            return iter.next().cloned();
        }
        if let Some(rest) = a.strip_prefix(&format!("{flag}=")) {
            return Some(rest.to_string());
        }
    }
    None
}

pub(super) fn last_rust_source_file(args: &[String]) -> Option<String> {
    args.iter()
        .rfind(|a| a.ends_with(".rs") && !a.starts_with('-'))
        .cloned()
}

pub(super) fn fingerprint_args(args: &[String]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for a in args {
        for b in a.bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}
