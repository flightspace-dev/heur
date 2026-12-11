//! Static catalog entries for `ClippyIngest` detectors (`[[HE1109]]` Part II §2).
//!
//! Strictly partitions ingested Clippy lints along the Two-Plane Split:
//! - **`Invariant(Hazard)` (`GateEligible`, `emits_findings = true`):**
//!   The 4 `guard_hazards` lints plus the 5 safety/correctness `api_hygiene` lints
//!   (`fallible_impl_from`, `undocumented_unsafe_blocks`, `missing_safety_doc`,
//!   `panic_in_result_fn`, `unwrap_used`).
//! - **`DiagnosticShape` (`Advisory`, `emits_findings = false`):**
//!   Style and proxy-shape lints (`struct_excessive_bools`,
//!   `fn_params_excessive_bools`, `large_enum_variant`, and the remaining
//!   `DEFAULT_STYLE_LINTS`). Rejected fail-closed from `[clippy_ingest].lints`.

use super::types::{
    DetectorPlane, DetectorSpec, Engine, EvidenceGrade, ExecutionTier, InvariantKind,
    LifecycleStage, PortabilityTier,
};
use crate::wire::finding::{Axis, Severity};

const fn clippy_hazard_spec(
    lint: &'static str,
    plain_english_name: &'static str,
    axis: Axis,
    summary: &'static str,
) -> DetectorSpec {
    DetectorSpec {
        id: lint,
        lint_name: Some(lint),
        plain_english_name,
        tier: ExecutionTier::ClippyIngest,
        engine: Engine::ClippyIngest,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
        portability: PortabilityTier::Portable,
        evidence_grade: EvidenceGrade::ExternalIngested,
        lifecycle: LifecycleStage::GateEligible,
        axis: Some(axis),
        default_severity: Some(Severity::Warn),
        emits_findings: true,
        rule_revision: 1,
        default_confidence: Some(0.95),
        strict_candidate: false,
        hard_corroborator: false,
        summary,
    }
}

const fn clippy_diagnostic_shape_spec(
    lint: &'static str,
    plain_english_name: &'static str,
    axis: Axis,
    summary: &'static str,
) -> DetectorSpec {
    DetectorSpec {
        id: lint,
        lint_name: Some(lint),
        plain_english_name,
        tier: ExecutionTier::ClippyIngest,
        engine: Engine::ClippyIngest,
        plane: DetectorPlane::DiagnosticShape,
        portability: PortabilityTier::Portable,
        evidence_grade: EvidenceGrade::ExternalIngested,
        lifecycle: LifecycleStage::Advisory,
        axis: Some(axis),
        default_severity: Some(Severity::Info),
        emits_findings: false,
        rule_revision: 1,
        default_confidence: None,
        strict_candidate: false,
        hard_corroborator: false,
        summary,
    }
}

// ---------------------------------------------------------------------------
// Invariant(Hazard) Clippy lints — GateEligible, emits_findings = true (9)
// ---------------------------------------------------------------------------

pub const CLIPPY_HAZARD_SPECS: &[DetectorSpec] = &[
    // Guard hazards (4)
    clippy_hazard_spec(
        "clippy::await_holding_lock",
        "Mutex or RwLock guard held across await",
        Axis::Safety,
        "Holding a synchronous lock guard across an .await point risks deadlock and violates async executor assumptions.",
    ),
    clippy_hazard_spec(
        "clippy::await_holding_refcell_ref",
        "RefCell borrow held across await",
        Axis::Safety,
        "Holding a RefCell borrow guard across an .await point risks runtime borrow panics under concurrent polling.",
    ),
    clippy_hazard_spec(
        "clippy::significant_drop_tightening",
        "Lock or significant drop guard held longer than needed",
        Axis::Correctness,
        "Significant drop guards kept alive past their last use extend lock contention and deadlock windows.",
    ),
    clippy_hazard_spec(
        "clippy::significant_drop_in_scrutinee",
        "Temporary lock guard extended through match scrutinee",
        Axis::Correctness,
        "Temporary guards created in match scrutinees remain locked for the entire match expression.",
    ),
    // Safety / correctness subset of api_hygiene (5)
    clippy_hazard_spec(
        "clippy::fallible_impl_from",
        "Fallible panic inside infallible From impl",
        Axis::Correctness,
        "From implementations are expected to be infallible; panicking conversions should implement TryFrom instead.",
    ),
    clippy_hazard_spec(
        "clippy::undocumented_unsafe_blocks",
        "Unsafe block missing SAFETY comment",
        Axis::Safety,
        "Unsafe blocks must document the invariants upheld to justify soundness.",
    ),
    clippy_hazard_spec(
        "clippy::missing_safety_doc",
        "Unsafe function missing Safety documentation",
        Axis::Safety,
        "Public unsafe functions must document caller-upheld safety preconditions.",
    ),
    clippy_hazard_spec(
        "clippy::panic_in_result_fn",
        "Explicit panic inside Result-returning function",
        Axis::Correctness,
        "Functions returning Result should propagate errors rather than panicking.",
    ),
    clippy_hazard_spec(
        "clippy::unwrap_used",
        "Unchecked unwrap call",
        Axis::Correctness,
        "Direct .unwrap() calls panic on None/Err and should be handled or justified explicitly.",
    ),
];

// ---------------------------------------------------------------------------
// DiagnosticShape Clippy lints — Advisory, emits_findings = false (28)
// ---------------------------------------------------------------------------

pub const CLIPPY_DIAGNOSTIC_SHAPE_SPECS: &[DetectorSpec] = &[
    // Shape lints from api_hygiene::LINTS (2)
    clippy_diagnostic_shape_spec(
        "clippy::struct_excessive_bools",
        "Struct with excessive boolean fields",
        Axis::Interface,
        "Proxy-shape lint flagging structs with many boolean fields; ungated Diagnostic Shape advisory (FM-03).",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::large_enum_variant",
        "Large enum variant size skew",
        Axis::Complexity,
        "Proxy-shape lint flagging large stack footprint disparity between enum variants; ungated Diagnostic Shape advisory.",
    ),
    // Remaining 26 style/shape lints from api_hygiene::DEFAULT_STYLE_LINTS
    clippy_diagnostic_shape_spec(
        "clippy::borrowed_box",
        "Borrowed Box parameter",
        Axis::Interface,
        "Style advisory preferring &T over &Box<T> in signatures.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::clone_on_ref_ptr",
        "Implicit clone on reference-counted pointer",
        Axis::Complexity,
        "Style advisory preferring Arc::clone / Rc::clone to make ref-count increments explicit.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::collapsible_str_replace",
        "Collapsible string replace calls",
        Axis::Complexity,
        "Style advisory for chained str::replace calls that can be combined.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::dbg_macro",
        "Leftover dbg! macro",
        Axis::Complexity,
        "Style advisory flagging dbg! diagnostic macros left in source.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::derivable_impls",
        "Manually written derivable trait impl",
        Axis::Complexity,
        "Style advisory for manual trait implementations replaceable by #[derive(...)].",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::enum_glob_use",
        "Glob import of enum variants",
        Axis::Interface,
        "Style advisory discouraging glob imports of enum variants.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::fn_params_excessive_bools",
        "Function with excessive boolean parameters",
        Axis::Interface,
        "Proxy-shape lint flagging functions with many boolean parameters; ungated Diagnostic Shape advisory (FM-03).",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::format_push_string",
        "String push_str with format!",
        Axis::Complexity,
        "Style advisory preferring write! over push_str(&format!(...)).",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::implicit_clone",
        "Implicit clone via to_owned/to_string",
        Axis::Complexity,
        "Style advisory preferring explicit .clone() over implicit cloning conversions.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::inefficient_to_string",
        "Inefficient to_string on deref-coerced reference",
        Axis::Complexity,
        "Style advisory avoiding extra indirection when formatting references to String.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::len_without_is_empty",
        "Type defines len without is_empty",
        Axis::Interface,
        "API shape advisory expecting an is_empty companion method alongside len.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::match_wildcard_for_single_variants",
        "Wildcard match arm covering a single enum variant",
        Axis::Interface,
        "Style advisory preferring explicit variant matching over a catch-all arm.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::needless_for_each",
        "Iterator for_each replaceable by for loop",
        Axis::Complexity,
        "Style advisory preferring plain for loops over side-effecting for_each closures.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::new_without_default",
        "Zero-argument new without Default impl",
        Axis::Interface,
        "API shape advisory expecting Default alongside parameterless new().",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::ptr_arg",
        "Owned container reference in function parameter",
        Axis::Interface,
        "API shape advisory preferring slices or &str over &Vec<T> / &String.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::rc_buffer",
        "Reference-counted growable buffer",
        Axis::Interface,
        "Style advisory preferring Rc<[T]> / Arc<str> over Rc<Vec<T>> / Arc<String>.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::rc_mutex",
        "Non-atomic Rc wrapping Mutex",
        Axis::Interface,
        "Style advisory flagging single-threaded Rc<Mutex<T>> where RefCell suffices.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::redundant_clone",
        "Redundant clone of owned value",
        Axis::Complexity,
        "Style advisory flagging unnecessary .clone() calls before moving or dropping.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::ref_option",
        "Reference to Option in signature",
        Axis::Interface,
        "API shape advisory preferring Option<&T> over &Option<T>.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::should_implement_trait",
        "Method name shadows standard library trait",
        Axis::Interface,
        "API shape advisory when inherent methods mimic standard traits without implementing them.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::string_add",
        "String concatenation via + operator",
        Axis::Complexity,
        "Style advisory preferring push_str or format! over String + &str.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::todo",
        "Unfinished todo! placeholder",
        Axis::Complexity,
        "Advisory flagging todo!() placeholders in source.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::unimplemented",
        "Unfinished unimplemented! placeholder",
        Axis::Complexity,
        "Advisory flagging unimplemented!() placeholders in source.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::unnecessary_unwrap",
        "Unwrap following explicit is_some/is_ok check",
        Axis::Complexity,
        "Style advisory preferring if let / match over checked unwrap.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::wildcard_imports",
        "Wildcard module import",
        Axis::Interface,
        "Style advisory preferring explicit symbol imports over glob imports.",
    ),
    clippy_diagnostic_shape_spec(
        "clippy::wrong_self_convention",
        "Method receiver violates Rust naming convention",
        Axis::Interface,
        "API shape advisory checking as_/into_/to_/is_ receiver conventions.",
    ),
];
