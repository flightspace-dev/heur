//! Pure-data lint contracts, default thresholds, strict-mode promotion/demotion,
//! and catalog metadata shared between stable `heur-core` and nightly `heur-hir`.
//!
//! Zero `rustc_private` dependencies.

use crate::wire::finding::{Axis, Severity};
use crate::wire::RunReport;

/// Default maximum source-nesting depth for `deep_nesting`.
pub const NESTING_THRESHOLD: usize = 4;

/// Default maximum function SLOC for `fn_loc_warn`.
pub const FN_LOC_DEFAULT_THRESHOLD: usize = 80;

/// Default maximum file SLOC for `file_loc_warn`.
pub const FILE_LOC_DEFAULT_THRESHOLD: usize = 500;

/// Built-in default module-path segment hints for `durability_drain_before_commit`.
///
/// When `.heur/policy.toml` sets `trigger_lists.durability_hints = []`, these 11
/// hints are active; a non-empty list replaces them, so `PolicySnapshot` expands
/// empty lists into this canonical effective set before `PolicyDiff`.
pub const DEFAULT_DURABILITY_HINTS: &[&str] = &[
    "audit",
    "journal",
    "log",
    "cache",
    "transaction",
    "rollback",
    "compensation",
    "wal",
    "replay",
    "checkpoint",
    "outbox",
];

/// Finding fields shared by a lint emitter, scoring, and the rule catalog.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LintContract {
    pub lint: &'static str,
    pub severity: Severity,
    pub axis: Axis,
    pub default_confidence: f64,
}

pub mod abstraction_without_generality {
    use super::{Axis, LintContract, Severity};

    pub const SINGLE_IMPL_NAME: &str = "single_impl_trait";
    pub const PASS_THROUGH_NAME: &str = "pass_through_function";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Complexity;
    pub const DEFAULT_CONFIDENCE: f64 = 0.55;
    pub const SINGLE_IMPL_CONTRACT: LintContract = LintContract {
        lint: SINGLE_IMPL_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
    pub const PASS_THROUGH_CONTRACT: LintContract = LintContract {
        lint: PASS_THROUGH_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod blocking_call_in_async {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "blocking_call_in_async";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Correctness;
    pub const DEFAULT_CONFIDENCE: f64 = 0.9;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod cancellation_unsafe_select {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "cancellation_unsafe_select";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Correctness;
    pub const DEFAULT_CONFIDENCE: f64 = 0.85;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod code_before_main {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "code_before_main";
    pub const DEFAULT_SEVERITY: Severity = Severity::Info;
    pub const AXIS: Axis = Axis::Correctness;
    pub const DEFAULT_CONFIDENCE: f64 = 0.6;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod deep_nesting {
    use super::{Axis, LintContract, Severity};

    pub const NESTING_THRESHOLD: usize = super::NESTING_THRESHOLD;
    pub const LINT_NAME: &str = "deep_nesting";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Complexity;
    pub const DEFAULT_CONFIDENCE: f64 = 0.65;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod deref_polymorphism {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "deref_polymorphism";
    pub const DEFAULT_SEVERITY: Severity = Severity::Info;
    pub const AXIS: Axis = Axis::Interface;
    pub const DEFAULT_CONFIDENCE: f64 = 0.6;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod detached_infinite_task {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "detached_infinite_task";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Correctness;
    pub const DEFAULT_CONFIDENCE: f64 = 0.70;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod durability_drain_before_commit {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "durability_drain_before_commit";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Correctness;
    pub const DEFAULT_CONFIDENCE: f64 = 0.65;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod dynamic_library_handle_escape {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "dynamic_library_handle_escape";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Safety;
    pub const DEFAULT_CONFIDENCE: f64 = 0.75;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod file_loc_warn {
    use super::{Axis, LintContract, Severity};

    pub const FILE_LOC_DEFAULT_THRESHOLD: usize = super::FILE_LOC_DEFAULT_THRESHOLD;
    pub const LINT_NAME: &str = "file_loc_warn";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Complexity;
    pub const DEFAULT_CONFIDENCE: f64 = 0.35;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod fn_loc_warn {
    use super::{Axis, LintContract, Severity};

    pub const FN_LOC_DEFAULT_THRESHOLD: usize = super::FN_LOC_DEFAULT_THRESHOLD;
    pub const LINT_NAME: &str = "fn_loc_warn";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Complexity;
    pub const DEFAULT_CONFIDENCE: f64 = 0.40;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod io_in_constructor {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "io_in_constructor";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Interface;
    pub const DEFAULT_CONFIDENCE: f64 = 0.8;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod panic_in_drop {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "panic_in_drop";
    pub const DEFAULT_SEVERITY: Severity = Severity::Deny;
    pub const AXIS: Axis = Axis::Wcet;
    pub const DEFAULT_CONFIDENCE: f64 = 1.00;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod path_to_str_unwrap {
    use super::{Axis, LintContract, Severity};

    pub const AXIS: Axis = Axis::Correctness;
    pub const LINT_NAME: &str = "path_to_str_unwrap";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const DEFAULT_CONFIDENCE: f64 = 0.85;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod public_error_api {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "public_error_api";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Interface;
    pub const DEFAULT_CONFIDENCE: f64 = 0.9;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod sync_block_on_runtime {
    use super::{Axis, LintContract, Severity};

    pub const AXIS: Axis = Axis::Correctness;
    pub const LINT_NAME: &str = "sync_block_on_runtime";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const DEFAULT_CONFIDENCE: f64 = 0.80;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod unbounded_channel {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "unbounded_channel";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Correctness;
    pub const DEFAULT_CONFIDENCE: f64 = 0.95;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod unsafe_impl_send_sync {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "unsafe_impl_send_sync";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Safety;
    pub const DEFAULT_CONFIDENCE: f64 = 0.70;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

pub mod unwrap_in_result {
    use super::{Axis, LintContract, Severity};

    pub const LINT_NAME: &str = "unwrap_in_result_fn";
    pub const DEFAULT_SEVERITY: Severity = Severity::Warn;
    pub const AXIS: Axis = Axis::Correctness;
    pub const DEFAULT_CONFIDENCE: f64 = 0.90;
    pub const CONTRACT: LintContract = LintContract {
        lint: LINT_NAME,
        severity: DEFAULT_SEVERITY,
        axis: AXIS,
        default_confidence: DEFAULT_CONFIDENCE,
    };
}

/// One contract per finding-producing lint. Catalog audits walk this table,
/// so adding a catalog row without an emitted contract is a test failure.
pub const BUILT_IN_LINT_CONTRACTS: &[LintContract] = &[
    cancellation_unsafe_select::CONTRACT,
    blocking_call_in_async::CONTRACT,
    panic_in_drop::CONTRACT,
    unwrap_in_result::CONTRACT,
    path_to_str_unwrap::CONTRACT,
    sync_block_on_runtime::CONTRACT,
    detached_infinite_task::CONTRACT,
    unsafe_impl_send_sync::CONTRACT,
    dynamic_library_handle_escape::CONTRACT,
    durability_drain_before_commit::CONTRACT,
    deep_nesting::CONTRACT,
    fn_loc_warn::CONTRACT,
    file_loc_warn::CONTRACT,
    code_before_main::CONTRACT,
    deref_polymorphism::CONTRACT,
    public_error_api::CONTRACT,
    io_in_constructor::CONTRACT,
    unbounded_channel::CONTRACT,
    abstraction_without_generality::SINGLE_IMPL_CONTRACT,
    abstraction_without_generality::PASS_THROUGH_CONTRACT,
];

/// Lints whose findings get promoted from `Severity::Warn` back to
/// `Severity::Deny` when `heur scan --strict` / `heur gate --strict` is active.
pub const STRICT_LINT_NAMES: &[&str] = &["panic_in_drop"];

/// Promote findings from [`STRICT_LINT_NAMES`] to `Severity::Deny` in-place.
pub fn apply_strict_promotion_to_findings(findings: &mut [crate::wire::Finding]) -> usize {
    let mut promoted = 0usize;
    for f in findings {
        if STRICT_LINT_NAMES.contains(&f.lint.0.as_str()) && f.severity != Severity::Deny {
            f.severity = Severity::Deny;
            promoted += 1;
        }
    }
    promoted
}

/// Demote findings from [`STRICT_LINT_NAMES`] from `Severity::Deny` to
/// `Severity::Warn` in-place.
pub fn apply_default_demotion_to_findings(findings: &mut [crate::wire::Finding]) -> usize {
    let mut demoted = 0usize;
    for f in findings {
        if STRICT_LINT_NAMES.contains(&f.lint.0.as_str()) && f.severity == Severity::Deny {
            f.severity = Severity::Warn;
            demoted += 1;
        }
    }
    demoted
}

/// Promote findings from [`STRICT_LINT_NAMES`] to `Severity::Deny` in-place
/// and rebuild the metrics rollups so weighted totals reflect promoted weights.
pub fn apply_strict_promotion(report: &mut RunReport) -> usize {
    let promoted = apply_strict_promotion_to_findings(&mut report.findings);
    if promoted > 0 {
        rebuild_metrics_after_promotion(report);
    }
    promoted
}

/// Demote findings from [`STRICT_LINT_NAMES`] from `Severity::Deny` to
/// `Severity::Warn` in-place and rebuild the metrics rollups.
pub fn apply_default_demotion(report: &mut RunReport) -> usize {
    let demoted = apply_default_demotion_to_findings(&mut report.findings);
    if demoted > 0 {
        rebuild_metrics_after_promotion(report);
    }
    demoted
}

fn rebuild_metrics_after_promotion(report: &mut RunReport) {
    use crate::metrics::{Metrics, SlocIndex};
    use std::collections::BTreeMap;
    let mut sloc = SlocIndex::new();
    for entry in &report.metrics.per_file {
        sloc.insert(entry.path.clone(), entry.sloc);
    }
    let mut file_crate_map: BTreeMap<String, String> = BTreeMap::new();
    for entry in &report.metrics.per_file {
        if let Some(crate_name) = report
            .findings
            .iter()
            .find(|f| f.path == entry.path)
            .and_then(|f| f.crate_name.clone())
        {
            file_crate_map
                .entry(entry.path.clone())
                .or_insert(crate_name);
        }
    }
    let preserved_shape = std::mem::take(&mut report.metrics.shape);
    let preserved_density = std::mem::take(&mut report.metrics.density);
    let preserved_churn = std::mem::take(&mut report.metrics.hotspots_by_churn);
    let preserved_triage = std::mem::take(&mut report.metrics.triage);
    let preserved_semantic = std::mem::take(&mut report.metrics.semantic);

    report.metrics = Metrics::from_findings(&report.findings, &sloc, &file_crate_map);
    report.metrics.shape = preserved_shape;
    report.metrics.density = preserved_density;
    report.metrics.hotspots_by_churn = preserved_churn;
    report.metrics.triage = preserved_triage;
    report.metrics.semantic = preserved_semantic;

    report.summary = crate::wire::Summary::from_findings(&report.findings);
}
