//! Unified `DetectorCatalog` (`[[HE1109]]` Part II §2 & Phase 3 Item 14).
//!
//! Single source of truth for every `T0`, `T1`, `T2`, and `ClippyIngest`
//! detector and metric family in `heuristic-rs`. Replaces the HIR-only
//! `RuleCatalog` and enforces:
//! - Two-Plane Split (`Invariant(Hazard | AntiGaming)` vs ungated `DiagnosticShape`)
//! - Evidence-Grade Non-Downgrade partial order (`CompilerProven > ExternalIngested > SyntacticApprox`,
//!   with `Statistical` incomparable with finding grades)
//! - Empirical corpus lifecycle (`Wip { expires_on }`, `Advisory`, `GateEligible`, `Retired`)
//! - Fail-closed validation of `[clippy_ingest].lints` rejecting `DiagnosticShape` lints
//! - Plain-English metric labels for Layer B human review lenses

pub mod clippy_entries;
pub mod entries;
pub mod legacy_v1;
pub mod types;

#[cfg(test)]
mod tests;

pub use clippy_entries::{CLIPPY_DIAGNOSTIC_SHAPE_SPECS, CLIPPY_HAZARD_SPECS};
pub use entries::{NON_CLIPPY_SPECS, SEMANTIC_WIP_EXPIRES_ON};
pub use legacy_v1::{RiskCategory, RuleCatalog, RuleMetadata, RULE_CATALOG_SCHEMA_VERSION};
pub use types::{
    ClippyIngestLintError, DetectorPlane, DetectorSpec, Engine, EvidenceGrade, ExecutionTier,
    InvariantAxis, InvariantKind, LifecycleStage, PortabilityTier, Tier, LINT_SET_VERSION,
    WIP_TTL_ENV_VAR,
};

use serde::Serialize;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

static ALL_SPECS: LazyLock<Box<[DetectorSpec]>> = LazyLock::new(|| {
    let mut specs = Vec::with_capacity(
        NON_CLIPPY_SPECS.len() + CLIPPY_HAZARD_SPECS.len() + CLIPPY_DIAGNOSTIC_SHAPE_SPECS.len(),
    );
    specs.extend_from_slice(NON_CLIPPY_SPECS);
    specs.extend_from_slice(CLIPPY_HAZARD_SPECS);
    specs.extend_from_slice(CLIPPY_DIAGNOSTIC_SHAPE_SPECS);
    specs.into_boxed_slice()
});

static GLOBAL_CATALOG: LazyLock<DetectorCatalog> = LazyLock::new(|| DetectorCatalog {
    lint_set_version: LINT_SET_VERSION,
    specs: &ALL_SPECS,
});

/// Unified registry of all built-in `T0`, `T1`, `T2`, and `ClippyIngest`
/// detectors and metric families.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct DetectorCatalog {
    pub lint_set_version: &'static str,
    pub specs: &'static [DetectorSpec],
}

impl DetectorCatalog {
    /// Returns the immutable process-wide built-in detector catalog.
    pub fn global() -> &'static Self {
        &GLOBAL_CATALOG
    }

    /// Independent detector-set version (`LINT_SET_VERSION = "0.1.0-v2"`).
    pub const fn lint_set_version(&self) -> &'static str {
        self.lint_set_version
    }

    /// All registered detector and metric family specs in deterministic order.
    pub const fn all(&self) -> &'static [DetectorSpec] {
        self.specs
    }

    /// Number of registered catalog entries.
    pub const fn len(&self) -> usize {
        self.specs.len()
    }

    /// `true` iff the catalog has zero registered entries.
    pub const fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    /// Look up a detector by canonical `id` (e.g. `"hir::panic_in_drop"`,
    /// `"clippy::unwrap_used"`, `"t1::file_loc_warn"`) or emitted `lint_name`
    /// (e.g. `"panic_in_drop"`, `"file_loc_warn"`).
    pub fn get(&self, id_or_lint: &str) -> Option<&'static DetectorSpec> {
        self.get_exact(id_or_lint)
            .or_else(|| self.get_by_lint_name(id_or_lint))
    }

    /// Look up a detector strictly by canonical catalog `id`.
    pub fn get_exact(&self, id: &str) -> Option<&'static DetectorSpec> {
        self.specs.iter().find(|spec| spec.id == id)
    }

    /// Look up a detector strictly by emitted `lint_name`.
    pub fn get_by_lint_name(&self, lint_name: &str) -> Option<&'static DetectorSpec> {
        self.specs
            .iter()
            .find(|spec| spec.lint_name == Some(lint_name))
    }

    /// All detectors assigned to the given [`ExecutionTier`].
    pub fn by_tier(&self, tier: ExecutionTier) -> Vec<&'static DetectorSpec> {
        self.specs.iter().filter(|spec| spec.tier == tier).collect()
    }

    /// All detectors executing during the given base workflow [`Tier`].
    pub fn by_base_tier(&self, tier: Tier) -> Vec<&'static DetectorSpec> {
        self.specs
            .iter()
            .filter(|spec| spec.tier.base_tier() == tier)
            .collect()
    }

    /// All detectors backed by the given canonical [`Engine`].
    pub fn by_engine(&self, engine: Engine) -> Vec<&'static DetectorSpec> {
        self.specs
            .iter()
            .filter(|spec| spec.engine == engine)
            .collect()
    }

    /// All detectors assigned to the given [`DetectorPlane`].
    pub fn by_plane(&self, plane: DetectorPlane) -> Vec<&'static DetectorSpec> {
        self.specs
            .iter()
            .filter(|spec| spec.plane == plane)
            .collect()
    }

    /// All detectors whose `emits_findings` flag is `true`.
    pub fn finding_emitters(&self) -> Vec<&'static DetectorSpec> {
        self.specs
            .iter()
            .filter(|spec| spec.emits_findings)
            .collect()
    }

    /// All detectors eligible for gating (`Invariant` plane + `GateEligible` stage).
    pub fn gate_eligible(&self) -> Vec<&'static DetectorSpec> {
        self.specs
            .iter()
            .filter(|spec| spec.is_gate_eligible())
            .collect()
    }

    /// All `Wip` experimental detectors.
    pub fn wip_detectors(&self) -> Vec<&'static DetectorSpec> {
        self.specs
            .iter()
            .filter(|spec| spec.lifecycle.is_wip())
            .collect()
    }

    /// Canonical Clippy lint names partitioned into `Invariant(Hazard)`.
    pub fn clippy_hazard_lints(&self) -> Vec<&'static str> {
        self.specs
            .iter()
            .filter(|spec| spec.tier == ExecutionTier::ClippyIngest && spec.plane.is_hazard())
            .map(|spec| spec.id)
            .collect()
    }

    /// Canonical Clippy lint names partitioned into ungated `DiagnosticShape`.
    pub fn clippy_diagnostic_shape_lints(&self) -> Vec<&'static str> {
        self.specs
            .iter()
            .filter(|spec| {
                spec.tier == ExecutionTier::ClippyIngest && spec.plane.is_diagnostic_shape()
            })
            .map(|spec| spec.id)
            .collect()
    }

    /// `true` iff `id_or_lint` resolves to a detector on the `Invariant` plane
    /// at [`LifecycleStage::GateEligible`].
    pub fn is_gate_eligible(&self, id_or_lint: &str) -> bool {
        self.get(id_or_lint)
            .is_some_and(DetectorSpec::is_gate_eligible)
    }

    /// `true` iff `id_or_lint` resolves to a detector on the ungated
    /// [`DetectorPlane::DiagnosticShape`] plane.
    pub fn is_diagnostic_shape(&self, id_or_lint: &str) -> bool {
        self.get(id_or_lint)
            .is_some_and(|spec| spec.plane.is_diagnostic_shape())
    }

    /// `true` iff `id_or_lint` resolves to an experimental [`LifecycleStage::Wip`] detector.
    pub fn is_wip(&self, id_or_lint: &str) -> bool {
        self.get(id_or_lint)
            .is_some_and(|spec| spec.lifecycle.is_wip())
    }

    /// Fail-closed validator for additive `[clippy_ingest].lints` entries in `.heur/policy.toml`.
    ///
    /// Rejects empty/malformed lint identifiers, non-`clippy::` namespaces,
    /// Clippy lint groups (`clippy::all`, `clippy::pedantic`, etc.), `Wip`/`Retired`
    /// entries, any lint on the ungated [`DetectorPlane::DiagnosticShape`] plane
    /// (including `struct_excessive_bools`, `fn_params_excessive_bools`,
    /// `large_enum_variant`, `too_many_lines`, `cognitive_complexity`, and the rest
    /// of `DEFAULT_STYLE_LINTS`), and unknown/unrecognized lint names.
    ///
    /// Returns the normalized `"clippy::<name>"` identifier on success.
    pub fn validate_clippy_ingest_lint(
        &self,
        lint_name: &str,
    ) -> Result<String, ClippyIngestLintError> {
        let trimmed = lint_name.trim();
        if trimmed.is_empty() {
            return Err(ClippyIngestLintError::EmptyName);
        }

        if trimmed == "warnings" {
            return Err(ClippyIngestLintError::LintGroupForbidden {
                lint: trimmed.to_owned(),
            });
        }

        let canonical = if let Some((ns, rest)) = trimmed.split_once("::") {
            if ns != "clippy" {
                if self.is_diagnostic_shape(trimmed) {
                    return Err(ClippyIngestLintError::DiagnosticShapeForbidden {
                        lint: trimmed.to_owned(),
                    });
                }
                return Err(ClippyIngestLintError::NonClippyNamespace {
                    lint: trimmed.to_owned(),
                });
            }
            if !is_valid_lint_ident(rest) {
                return Err(ClippyIngestLintError::InvalidSyntax {
                    lint: trimmed.to_owned(),
                });
            }
            format!("clippy::{rest}")
        } else {
            if !is_valid_lint_ident(trimmed) {
                return Err(ClippyIngestLintError::InvalidSyntax {
                    lint: trimmed.to_owned(),
                });
            }
            if self.is_diagnostic_shape(trimmed) {
                return Err(ClippyIngestLintError::DiagnosticShapeForbidden {
                    lint: trimmed.to_owned(),
                });
            }
            format!("clippy::{trimmed}")
        };

        if CLIPPY_LINT_GROUPS.contains(&canonical.as_str()) {
            return Err(ClippyIngestLintError::LintGroupForbidden { lint: canonical });
        }

        if EXTRA_CLIPPY_SHAPE_LINTS.contains(&canonical.as_str()) {
            return Err(ClippyIngestLintError::DiagnosticShapeForbidden { lint: canonical });
        }

        if let Some(spec) = self.get_exact(&canonical) {
            if spec.plane.is_diagnostic_shape() {
                return Err(ClippyIngestLintError::DiagnosticShapeForbidden { lint: canonical });
            }
            if spec.lifecycle.is_wip() || spec.lifecycle.is_retired() {
                return Err(ClippyIngestLintError::InactiveLifecycle { lint: canonical });
            }
            return Ok(canonical);
        }

        if ALLOWED_ADDITIVE_CLIPPY_HAZARD_LINTS.contains(&canonical.as_str()) {
            return Ok(canonical);
        }

        Err(ClippyIngestLintError::UnknownLint { lint: canonical })
    }

    /// Return all `Wip` detectors whose `expires_on` date (`YYYY-MM-DD`) has
    /// been reached or passed as of `today_ymd` (`today_ymd >= expires_on`).
    pub fn check_wip_ttl(&self, today_ymd: &str) -> Vec<&'static DetectorSpec> {
        self.specs
            .iter()
            .filter(|spec| {
                spec.lifecycle
                    .expires_on()
                    .is_some_and(|expires_on| today_ymd >= expires_on)
            })
            .collect()
    }
}

/// Module-level convenience wrapper for [`DetectorCatalog::validate_clippy_ingest_lint`].
pub fn validate_clippy_ingest_lint(lint_name: &str) -> Result<String, ClippyIngestLintError> {
    DetectorCatalog::global().validate_clippy_ingest_lint(lint_name)
}

/// Module-level convenience wrapper for [`DetectorCatalog::check_wip_ttl`].
pub fn check_wip_ttl(today_ymd: &str) -> Vec<&'static DetectorSpec> {
    DetectorCatalog::global().check_wip_ttl(today_ymd)
}

/// Returns today's UTC date formatted as `YYYY-MM-DD`.
pub fn today_utc_ymd() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let (year, month, day) = crate::wire::days_to_ymd(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Validate strict ISO-8601 `YYYY-MM-DD` calendar dates (including leap years).
pub fn is_valid_iso_ymd(date: &str) -> bool {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let Ok(year) = date[0..4].parse::<i32>() else {
        return false;
    };
    let Ok(month) = date[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = date[8..10].parse::<u32>() else {
        return false;
    };
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= max_day
}

fn is_valid_lint_ident(ident: &str) -> bool {
    let mut chars = ident.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Clippy lint groups forbidden in `[clippy_ingest].lints` and classified as
/// `hazard` suppressions when allowed/expected in source (`[[HE1107]]` / `[[HE1109]]`).
pub const CLIPPY_LINT_GROUPS: &[&str] = &[
    "clippy::all",
    "clippy::cargo",
    "clippy::complexity",
    "clippy::correctness",
    "clippy::nursery",
    "clippy::pedantic",
    "clippy::perf",
    "clippy::restriction",
    "clippy::style",
    "clippy::suspicious",
];

/// Returns `true` iff `lint` is a blanket warning allow, Clippy lint group,
/// or explicit `[[HE1107]]` anti-gaming lint (`too_many_arguments`) that must
/// always be classified in the `hazard` suppression bucket.
pub fn is_hazard_covering_suppression_group(lint: &str) -> bool {
    matches!(
        lint,
        "warnings" | "clippy::too_many_arguments" | "too_many_arguments"
    ) || CLIPPY_LINT_GROUPS.contains(&lint)
}

/// Uncataloged Clippy shape, complexity, and style lints that must never enter the
/// gated Invariant Plane (`[[HE1107]]` / Two-Plane Split).
const EXTRA_CLIPPY_SHAPE_LINTS: &[&str] = &[
    "clippy::bool_to_int_with_if",
    "clippy::cast_precision_loss",
    "clippy::cognitive_complexity",
    "clippy::doc_markdown",
    "clippy::excessive_nesting",
    "clippy::if_not_else",
    "clippy::items_after_statements",
    "clippy::large_futures",
    "clippy::large_stack_arrays",
    "clippy::large_types_passed_by_value",
    "clippy::manual_let_else",
    "clippy::match_same_arms",
    "clippy::missing_errors_doc",
    "clippy::missing_panics_doc",
    "clippy::module_name_repetitions",
    "clippy::must_use_candidate",
    "clippy::needless_continue",
    "clippy::needless_pass_by_value",
    "clippy::option_if_let_else",
    "clippy::redundant_else",
    "clippy::return_self_not_must_use",
    "clippy::similar_names",
    "clippy::single_match_else",
    "clippy::struct_field_names",
    "clippy::too_long_first_doc_paragraph",
    "clippy::too_many_arguments",
    "clippy::too_many_lines",
    "clippy::trivially_copy_pass_by_ref",
    "clippy::type_complexity",
    "clippy::uninlined_format_args",
];

/// Curated allowlist of known individual non-shape Clippy hazard/correctness/safety/
/// suspicious/restriction lints accepted as additive `[clippy_ingest].lints` beyond
/// the 9 built-in `CLIPPY_HAZARD_SPECS`.
const ALLOWED_ADDITIVE_CLIPPY_HAZARD_LINTS: &[&str] = &[
    "clippy::almost_swapped",
    "clippy::arc_with_non_send_sync",
    "clippy::arithmetic_side_effects",
    "clippy::as_conversions",
    "clippy::as_ptr_cast_mut",
    "clippy::as_underscore",
    "clippy::bad_bit_mask",
    "clippy::borrow_as_ptr",
    "clippy::cast_lossless",
    "clippy::cast_possible_truncation",
    "clippy::cast_possible_wrap",
    "clippy::cast_ptr_alignment",
    "clippy::cast_sign_loss",
    "clippy::create_dir",
    "clippy::disallowed_macros",
    "clippy::disallowed_methods",
    "clippy::disallowed_script_idents",
    "clippy::disallowed_types",
    "clippy::drop_non_drop",
    "clippy::empty_loop",
    "clippy::eq_op",
    "clippy::erasing_op",
    "clippy::error_impl_error",
    "clippy::exit",
    "clippy::expect_used",
    "clippy::filetype_is_file",
    "clippy::float_cmp",
    "clippy::fn_to_numeric_cast_any",
    "clippy::forget_non_drop",
    "clippy::future_not_send",
    "clippy::get_unwrap",
    "clippy::if_let_mutex",
    "clippy::if_same_then_else",
    "clippy::ifs_same_cond",
    "clippy::indexing_slicing",
    "clippy::infinite_loop",
    "clippy::integer_division",
    "clippy::integer_division_remainder_used",
    "clippy::invalid_upcast_comparisons",
    "clippy::large_stack_frames",
    "clippy::let_underscore_future",
    "clippy::let_underscore_lock",
    "clippy::let_underscore_must_use",
    "clippy::lossy_float_literal",
    "clippy::manual_assert",
    "clippy::map_err_ignore",
    "clippy::mem_forget",
    "clippy::modulo_arithmetic",
    "clippy::multiple_unsafe_ops_per_block",
    "clippy::mut_from_ref",
    "clippy::mutex_atomic",
    "clippy::mutex_integer",
    "clippy::never_loop",
    "clippy::non_send_fields_in_send_ty",
    "clippy::not_unsafe_ptr_arg_deref",
    "clippy::overly_complex_bool_expr",
    "clippy::panic",
    "clippy::path_buf_push_overwrite",
    "clippy::permissions_set_readonly_false",
    "clippy::possible_missing_comma",
    "clippy::print_stderr",
    "clippy::print_stdout",
    "clippy::ptr_as_ptr",
    "clippy::rc_clone_in_vec_init",
    "clippy::readonly_write_lock",
    "clippy::ref_as_ptr",
    "clippy::result_large_err",
    "clippy::string_slice",
    "clippy::suspicious_arithmetic_impl",
    "clippy::suspicious_assignment_formatting",
    "clippy::suspicious_command_arg_space",
    "clippy::suspicious_else_formatting",
    "clippy::suspicious_map",
    "clippy::suspicious_op_assign_impl",
    "clippy::suspicious_open_options",
    "clippy::suspicious_to_owned",
    "clippy::suspicious_unary_op_formatting",
    "clippy::suspicious_xor_used_as_pow",
    "clippy::transmute_ptr_to_ptr",
    "clippy::transmute_undefined_repr",
    "clippy::unchecked_duration_subtraction",
    "clippy::unchecked_time_subtraction",
    "clippy::undropped_manually_drops",
    "clippy::uninit_assumed_init",
    "clippy::uninit_vec",
    "clippy::unnecessary_safety_comment",
    "clippy::unnecessary_safety_doc",
    "clippy::unreachable",
    "clippy::unwrap_in_result",
    "clippy::zombie_processes",
];
