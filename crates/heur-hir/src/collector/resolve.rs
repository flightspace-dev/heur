use super::flush::{flag_values, last_rust_source_file};
use super::with_buffer;
use heur_core::wire::finding::{
    EnclosingOwner, Finding, FindingDraft, FindingScope, LintName, SpanRange, VisibilityKindOption,
};
use heur_core::wire::SCHEMA_VERSION;
use rustc_hir::def_id::LOCAL_CRATE;
use rustc_lint::LateContext;
use rustc_span::Span;
use rustc_structures::CrateType;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static TARGET_KIND: OnceLock<String> = OnceLock::new();

pub(super) fn resolve_finding_scope(is_test: bool, target_kind: &str) -> FindingScope {
    let is_test =
        is_test || !heur_core::cfg::ProductionFilter::is_production_target_kind(target_kind);
    FindingScope::from_test_context(is_test)
}

struct ResolvedSpan {
    path: String,
    start: (u32, u32),
    end: (u32, u32),
    snippet: Option<String>,
}

fn resolve_span<'tcx>(cx: &LateContext<'tcx>, span: Span) -> ResolvedSpan {
    let source_map = cx.tcx.sess.source_map();
    let file = source_map.lookup_source_file(span.lo());
    let raw_path = match &file.name {
        rustc_span::FileName::Real(real) => real
            .local_path()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("{real:?}")),
        other => format!("{other:?}"),
    };
    let lo = source_map.lookup_char_pos(span.lo());
    let hi = source_map.lookup_char_pos(span.hi());
    ResolvedSpan {
        path: heur_core::path_identity::normalize(&raw_path),
        start: (lo.line as u32, lo.col_display as u32),
        end: (hi.line as u32, hi.col_display as u32),
        snippet: source_map.span_to_snippet(span).ok(),
    }
}

fn allocate_ordinal(lint_name: &str, owner_key: &str, loc: &ResolvedSpan) -> Option<usize> {
    with_buffer(|b| {
        if !b.seen_owner_sites.insert((
            lint_name.to_string(),
            owner_key.to_string(),
            loc.path.clone(),
            loc.start,
            loc.end,
        )) {
            return None;
        }
        let slot = b
            .ordinals
            .entry((lint_name.to_string(), owner_key.to_string()))
            .or_insert(0);
        let n = *slot;
        *slot += 1;
        Some(n)
    })
}

pub(super) fn resolve<'tcx>(
    cx: &LateContext<'tcx>,
    span: Span,
    draft: FindingDraft,
    is_test: bool,
) -> Option<Finding> {
    let loc = resolve_span(cx, span);
    let crate_name = cx.tcx.crate_name(LOCAL_CRATE).to_string();
    let target_kind = current_target_kind(cx);
    let scope = resolve_finding_scope(is_test, &target_kind);

    let owner_key = draft
        .enclosing_owner
        .as_ref()
        .map(EnclosingOwner::path_str)
        .unwrap_or("<none>");
    let lint_name = draft.lint.0.clone();
    let ordinal = allocate_ordinal(&lint_name, owner_key, &loc)?;
    let id = heur_core::wire::compute_finding_id(&draft, &crate_name, &target_kind, ordinal);
    let reconciliation_keys = heur_core::wire::reconciliation_keys(
        &draft,
        &crate_name,
        &target_kind,
        &loc.path,
        loc.start.0,
    );
    let mut local_context = draft.local_context.clone();
    if matches!(local_context.visibility, VisibilityKindOption::Unknown) {
        if let Some(owner) = draft.enclosing_owner.as_ref() {
            local_context.visibility = owner.visibility().into();
        }
    }

    Some(Finding {
        scope,
        schema_version: SCHEMA_VERSION,
        id,
        reconciliation_keys,
        crate_name: Some(crate_name),
        target_kind: Some(target_kind),
        lint: LintName::new(lint_name),
        severity: draft.severity,
        axis: draft.axis,
        path: loc.path,
        line: loc.start.0,
        col: loc.start.1,
        span: SpanRange {
            start: loc.start,
            end: loc.end,
        },
        snippet: loc.snippet,
        message: draft.message,
        enclosing_owner: draft.enclosing_owner,
        local_context,
        remediation: draft.remediation,
        baseline_status: Default::default(),
        first_seen: None,
        batch_key: draft.batch_key,
        excess: draft.excess,
        confidence: draft.confidence,
        false_positive_shape: draft.false_positive_shape,
        risk_category: draft.risk_category,
        evidence: if draft.metadata.is_null() {
            None
        } else {
            Some(draft.metadata)
        },
    })
}

/// Cache the logical Cargo target kind before rustc starts analysis. Cargo's
/// test harness compiles a library as an executable, so the effective rustc
/// crate type is not always the source target's kind.
pub fn initialize_target_kind(rustc_args: &[String]) {
    TARGET_KIND.get_or_init(|| {
        let cargo_bin = std::env::var_os("CARGO_BIN_NAME").is_some();
        let cargo_manifest = std::env::var_os("CARGO_MANIFEST_PATH").map(PathBuf::from);
        target_kind_from_args(rustc_args, cargo_bin, cargo_manifest.as_deref())
    });
}

pub(crate) fn current_target_kind<'tcx>(cx: &LateContext<'tcx>) -> String {
    TARGET_KIND
        .get()
        .cloned()
        .unwrap_or_else(|| target_kind_from_crate_types(cx.tcx.crate_types()))
}

fn target_kind_from_crate_types(crate_types: &[CrateType]) -> String {
    let mut kinds: Vec<&str> = crate_types
        .iter()
        .map(|kind| match kind {
            CrateType::Executable => "bin",
            CrateType::Dylib => "dylib",
            CrateType::Rlib => "lib",
            CrateType::StaticLib => "staticlib",
            CrateType::Cdylib => "cdylib",
            CrateType::ProcMacro => "proc-macro",
            CrateType::Sdylib => "sdylib",
        })
        .collect();
    kinds.sort_unstable();
    kinds.dedup();
    if kinds.is_empty() {
        "bin".to_string()
    } else {
        kinds.join("+")
    }
}

pub(super) fn target_kind_from_args(
    rustc_args: &[String],
    cargo_bin: bool,
    cargo_manifest: Option<&Path>,
) -> String {
    let source = last_rust_source_file(rustc_args);

    if let (Some(source), Some(manifest)) = (source.as_deref(), cargo_manifest) {
        if let Some(kind) = target_kind_from_manifest(source, manifest) {
            return kind.to_string();
        }
    }

    let mut crate_types: Vec<String> = flag_values(rustc_args, "--crate-type")
        .into_iter()
        .map(|kind| {
            if kind == "rlib" {
                "lib".to_string()
            } else {
                kind
            }
        })
        .collect();
    crate_types.sort();
    crate_types.dedup();
    if !crate_types.is_empty() {
        return crate_types.join("+");
    }

    if rustc_args.iter().any(|arg| arg == "--test") {
        return target_kind_for_test_mode(cargo_bin, source.as_deref());
    }

    "bin".to_string()
}

fn target_kind_for_test_mode(cargo_bin: bool, source: Option<&str>) -> String {
    if cargo_bin {
        return "bin".to_string();
    }
    if let Some(source) = source {
        let source = source.replace('\\', "/");
        let file_name = source.rsplit('/').next().unwrap_or(&source);
        if file_name == "lib.rs" {
            return "lib".to_string();
        }
        if source.split('/').any(|part| part == "benches") {
            return "bench".to_string();
        }
        if source.split('/').any(|part| part == "examples") {
            return "example".to_string();
        }
        if source.split('/').any(|part| part == "tests") {
            return "test".to_string();
        }
        if file_name == "main.rs" {
            return "bin".to_string();
        }
    }
    "test".to_string()
}

fn target_kind_from_manifest(source: &str, manifest_path: &Path) -> Option<&'static str> {
    let manifest_dir = manifest_path.parent()?;
    let cwd = std::env::current_dir().ok()?;
    let source = absolute_lexical_path(Path::new(source), &cwd);
    let manifest_dir = absolute_lexical_path(manifest_dir, &cwd);
    let relative = source.strip_prefix(&manifest_dir).ok()?;

    let mut components = relative.components();
    match components.next()?.as_os_str().to_str()? {
        "examples" => return Some("example"),
        "benches" => return Some("bench"),
        "tests" => return Some("test"),
        _ => {}
    }

    if relative == Path::new("src/lib.rs") {
        return Some("lib");
    }
    if relative == Path::new("src/main.rs") || relative.starts_with("src/bin") {
        return Some("bin");
    }

    let text = match std::fs::read_to_string(manifest_path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!(
                "heur: failed to parse manifest {}: {err}",
                manifest_path.display()
            );
            return None;
        }
    };
    let manifest: toml::Value = match toml::from_str(&text) {
        Ok(manifest) => manifest,
        Err(err) => {
            eprintln!(
                "heur: failed to parse manifest {}: {err}",
                manifest_path.display()
            );
            return None;
        }
    };
    if manifest
        .get("lib")
        .and_then(|target| target.get("path"))
        .and_then(toml::Value::as_str)
        .is_some_and(|path| relative == Path::new(path))
    {
        return Some("lib");
    }

    for (table, kind) in [
        ("bin", "bin"),
        ("example", "example"),
        ("test", "test"),
        ("bench", "bench"),
    ] {
        let matches = manifest
            .get(table)
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|target| target.get("path"))
            .filter_map(toml::Value::as_str)
            .any(|path| relative == Path::new(path));
        if matches {
            return Some(kind);
        }
    }
    None
}

fn absolute_lexical_path(path: &Path, cwd: &Path) -> PathBuf {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    heur_core::path_identity::lexical_normalize(&path)
}
