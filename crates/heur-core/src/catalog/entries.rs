//! Static catalog entries for `T0`, `T1`, and `T2` detectors and metric families.
//!
//! Every built-in `LintContract` from [`crate::lint_contracts`] derives its
//! `lint_name`, `axis`, `default_severity`, and `default_confidence` directly
//! from the contract constants so catalog metadata cannot drift from emitters.

use super::types::{
    DetectorPlane, DetectorSpec, Engine, EvidenceGrade, ExecutionTier, InvariantKind,
    LifecycleStage, PortabilityTier,
};
use crate::lint_contracts::{
    abstraction_without_generality, blocking_call_in_async, cancellation_unsafe_select,
    code_before_main, deep_nesting, deref_polymorphism, detached_infinite_task,
    durability_drain_before_commit, dynamic_library_handle_escape, file_loc_warn, fn_loc_warn,
    io_in_constructor, panic_in_drop, path_to_str_unwrap, public_error_api, sync_block_on_runtime,
    unbounded_channel, unsafe_impl_send_sync, unwrap_in_result, LintContract,
};
use crate::wire::finding::{Axis, Severity};

/// Expiration date for `0.1.0` `Wip` semantic clustering detectors (90 days from 2026-12-09).
pub const SEMANTIC_WIP_EXPIRES_ON: &str = "2027-03-09";

#[derive(Clone, Copy)]
enum HirRole {
    Standard,
    StrictCandidate,
    HardCorroborator,
}

const fn hir_hazard_spec(
    id: &'static str,
    contract: &LintContract,
    plain_english_name: &'static str,
    portability: PortabilityTier,
    role: HirRole,
    summary: &'static str,
) -> DetectorSpec {
    DetectorSpec {
        id,
        lint_name: Some(contract.lint),
        plain_english_name,
        tier: ExecutionTier::T2,
        engine: Engine::RustcHir,
        plane: DetectorPlane::Invariant(InvariantKind::Hazard),
        portability,
        evidence_grade: EvidenceGrade::CompilerProven,
        lifecycle: LifecycleStage::GateEligible,
        axis: Some(contract.axis),
        default_severity: Some(contract.severity),
        emits_findings: true,
        rule_revision: 1,
        default_confidence: Some(contract.default_confidence),
        strict_candidate: matches!(role, HirRole::StrictCandidate),
        hard_corroborator: matches!(role, HirRole::HardCorroborator),
        summary,
    }
}

const fn t1_diagnostic_shape_lint_spec(
    id: &'static str,
    contract: &LintContract,
    plain_english_name: &'static str,
    summary: &'static str,
) -> DetectorSpec {
    DetectorSpec {
        id,
        lint_name: Some(contract.lint),
        plain_english_name,
        tier: ExecutionTier::T1,
        engine: Engine::SynAst,
        plane: DetectorPlane::DiagnosticShape,
        portability: PortabilityTier::Portable,
        evidence_grade: EvidenceGrade::SyntacticApprox,
        lifecycle: LifecycleStage::Advisory,
        axis: Some(contract.axis),
        default_severity: Some(contract.severity),
        emits_findings: false,
        rule_revision: 1,
        default_confidence: Some(contract.default_confidence),
        strict_candidate: false,
        hard_corroborator: false,
        summary,
    }
}

const fn t2_diagnostic_shape_lint_spec(
    id: &'static str,
    contract: &LintContract,
    plain_english_name: &'static str,
    portability: PortabilityTier,
    summary: &'static str,
) -> DetectorSpec {
    DetectorSpec {
        id,
        lint_name: Some(contract.lint),
        plain_english_name,
        tier: ExecutionTier::T2,
        engine: Engine::RustcHir,
        plane: DetectorPlane::DiagnosticShape,
        portability,
        evidence_grade: EvidenceGrade::CompilerProven,
        lifecycle: LifecycleStage::Advisory,
        axis: Some(contract.axis),
        default_severity: Some(contract.severity),
        emits_findings: false,
        rule_revision: 1,
        default_confidence: Some(contract.default_confidence),
        strict_candidate: false,
        hard_corroborator: false,
        summary,
    }
}

// ---------------------------------------------------------------------------
// T0 passes (diff scoping, config/policy validation, canonical suppressions)
// ---------------------------------------------------------------------------

pub const T0_SUPPRESSION_SITE: DetectorSpec = DetectorSpec {
    id: "t0::suppression_site",
    lint_name: Some("suppression_site"),
    plain_english_name: "Unbaselined suppression site",
    tier: ExecutionTier::T0,
    engine: Engine::SynAst,
    plane: DetectorPlane::Invariant(InvariantKind::AntiGaming),
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::GateEligible,
    axis: None,
    default_severity: Some(Severity::Warn),
    emits_findings: true,
    rule_revision: 1,
    default_confidence: Some(1.0),
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Canonical AST pass recording production #[allow]/#[expect], dev-only feature exclusions, and justification comment markers (excluding #[cfg(test)]).",
};

pub const T0_POLICY_VALIDATION: DetectorSpec = DetectorSpec {
    id: "t0::policy_validation",
    lint_name: None,
    plain_english_name: "Configuration and policy validation",
    tier: ExecutionTier::T0,
    engine: Engine::Policy,
    plane: DetectorPlane::Invariant(InvariantKind::AntiGaming),
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::GateEligible,
    axis: None,
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Fail-closed validation of .heur/domain.toml and .heur/policy.toml schemas, HEUR_* environment-variable ban, and monotonic PolicyDiff set-inclusion.",
};

pub const T0_DIFF_SCOPING: DetectorSpec = DetectorSpec {
    id: "t0::diff_scoping",
    lint_name: None,
    plain_english_name: "Git diff touched-file scoping",
    tier: ExecutionTier::T0,
    engine: Engine::Policy,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::Advisory,
    axis: None,
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary:
        "Git --since touched-file scoping metadata for fast pre-commit and agentic diff lenses.",
};

// ---------------------------------------------------------------------------
// T1 Diagnostic Shape lints (relocated from heur-hir)
// ---------------------------------------------------------------------------

pub const T1_FILE_LOC_WARN: DetectorSpec = t1_diagnostic_shape_lint_spec(
    "t1::file_loc_warn",
    &file_loc_warn::CONTRACT,
    "Oversized source file",
    "Source file SLOC exceeds display threshold; excludes include_str!-only files via Cargo target roots and mod walk. Strictly ungated Diagnostic Shape signal.",
);

pub const T1_FN_LOC_WARN: DetectorSpec = t1_diagnostic_shape_lint_spec(
    "t1::fn_loc_warn",
    &fn_loc_warn::CONTRACT,
    "Oversized function",
    "Function SLOC exceeds display threshold. Strictly ungated Diagnostic Shape signal for human review prioritization.",
);

pub const T1_DEEP_NESTING: DetectorSpec = t1_diagnostic_shape_lint_spec(
    "t1::deep_nesting",
    &deep_nesting::CONTRACT,
    "Deep control-flow nesting",
    "Source-level control-flow nesting depth exceeds display threshold (excluding .await/for/while desugaring). Strictly ungated Diagnostic Shape signal.",
);

// ---------------------------------------------------------------------------
// T1 Pure-Syntactic Telemetry
// ---------------------------------------------------------------------------

pub const T1_SLOC: DetectorSpec = DetectorSpec {
    id: "t1::sloc",
    lint_name: None,
    plain_english_name: "Source lines of code",
    tier: ExecutionTier::T1,
    engine: Engine::SynAst,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::Advisory,
    axis: None,
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary:
        "Per-file non-blank, non-comment source line counts computed over WorkspaceSourceCache.",
};

pub const T1_SHAPE: DetectorSpec = DetectorSpec {
    id: "t1::shape",
    lint_name: None,
    plain_english_name: "Function structural shape",
    tier: ExecutionTier::T1,
    engine: Engine::SynAst,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::Advisory,
    axis: None,
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary:
        "Syntactic function count, size distribution, parameter arity, and nesting shape metrics.",
};

pub const T1_UNSAFE_DENSITY: DetectorSpec = DetectorSpec {
    id: "t1::unsafe_density",
    lint_name: None,
    plain_english_name: "Unsafe block density",
    tier: ExecutionTier::T1,
    engine: Engine::SynAst,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::Advisory,
    axis: None,
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Per-file syntactic unsafe block and unsafe item density telemetry.",
};

// ---------------------------------------------------------------------------
// T1 Assurance Metrics (plain-English headers per [[HE1109]] Part I §1 & Part II §2)
// ---------------------------------------------------------------------------

pub const T1_LOOP_BOUNDEDNESS: DetectorSpec = DetectorSpec {
    id: "t1::loop_boundedness",
    lint_name: None,
    plain_english_name: "Unbounded loop risk",
    tier: ExecutionTier::T1,
    engine: Engine::SynAst,
    plane: DetectorPlane::Invariant(InvariantKind::Hazard),
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Wcet),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Syntactic classification of bounded vs. unbounded loops (formerly LBRIR); advisory telemetry pending corpus promotion.",
};

pub const T1_ERROR_SWALLOWING: DetectorSpec = DetectorSpec {
    id: "t1::error_swallowing",
    lint_name: None,
    plain_english_name: "Error-swallowing risk",
    tier: ExecutionTier::T1,
    engine: Engine::SynAst,
    plane: DetectorPlane::Invariant(InvariantKind::Hazard),
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Correctness),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Syntactic error-swallowing and fallback telemetry excluding type-dependent wildcard Result discards (formerly ESPEI); advisory pending corpus promotion.",
};

pub const T1_CONTRACT_DENSITY: DetectorSpec = DetectorSpec {
    id: "t1::contract_density",
    lint_name: None,
    plain_english_name: "Invariant contract density",
    tier: ExecutionTier::T1,
    engine: Engine::Statistical,
    plane: DetectorPlane::Invariant(InvariantKind::Hazard),
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::Statistical,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Correctness),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Defensive assertion and typed-invariant density per function (formerly IDCD); advisory statistical telemetry pending corpus promotion.",
};

pub const T1_ALLOCATION_INTENSITY: DetectorSpec = DetectorSpec {
    id: "t1::allocation_intensity",
    lint_name: None,
    plain_english_name: "Hot-path allocation intensity",
    tier: ExecutionTier::T1,
    engine: Engine::Statistical,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::Statistical,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Wcet),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Estimated heap allocation concentration inside loops and hot paths (formerly AIHER); ungated Diagnostic Shape advisory telemetry.",
};

pub const T1_MACRO_OPACITY: DetectorSpec = DetectorSpec {
    id: "t1::macro_opacity",
    lint_name: None,
    plain_english_name: "Macro opacity",
    tier: ExecutionTier::T1,
    engine: Engine::Statistical,
    plane: DetectorPlane::Invariant(InvariantKind::Hazard),
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::Statistical,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Complexity),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Macro invocation opacity and expansion complexity ratio (formerly MOEM); advisory statistical telemetry pending corpus promotion.",
};

pub const T1_GLOBAL_STATE: DetectorSpec = DetectorSpec {
    id: "t1::global_state",
    lint_name: None,
    plain_english_name: "Global mutable state footprint",
    tier: ExecutionTier::T1,
    engine: Engine::SynAst,
    plane: DetectorPlane::Invariant(InvariantKind::Hazard),
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Safety),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Inventory of global statics, interior-mutable singletons, and shared mutable state fan-in; advisory telemetry pending corpus promotion.",
};

// ---------------------------------------------------------------------------
// T1 Semantic Detectors (Advisory + 90-day Wip TTL)
// ---------------------------------------------------------------------------

pub const T1_DUPLICATION: DetectorSpec = DetectorSpec {
    id: "t1::duplication",
    lint_name: None,
    plain_english_name: "Semantic code duplication",
    tier: ExecutionTier::T1,
    engine: Engine::Statistical,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::Statistical,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Complexity),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Cross-function lexical duplication cluster telemetry; strictly ungated Diagnostic Shape advisory.",
};

pub const T1_STRINGLY_TYPED: DetectorSpec = DetectorSpec {
    id: "t1::stringly_typed",
    lint_name: None,
    plain_english_name: "Stringly-typed API surface",
    tier: ExecutionTier::T1,
    engine: Engine::SynAst,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Interface),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Detects raw string parameters where domain enums or newtypes may improve clarity; ungated Diagnostic Shape advisory.",
};

pub const T1_PARAMETER_MIXUP: DetectorSpec = DetectorSpec {
    id: "t1::parameter_mixup",
    lint_name: None,
    plain_english_name: "Adjacent same-type parameter mixup",
    tier: ExecutionTier::T1,
    engine: Engine::SynAst,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Interface),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Identifies functions accepting multiple adjacent parameters of identical primitive types; ungated Diagnostic Shape advisory.",
};

pub const T1_STRUCTURAL_ZONES: DetectorSpec = DetectorSpec {
    id: "t1::structural_zones",
    lint_name: None,
    plain_english_name: "Advisory structural zone boundaries",
    tier: ExecutionTier::T1,
    engine: Engine::SynAst,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Configured,
    evidence_grade: EvidenceGrade::SyntacticApprox,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Interface),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Syntactic import checks against .heur/domain.toml advisory_structural_zones; retires once HIR DefId FM-02 lands.",
};

pub const WIP_SEMANTIC_SPRAWL: DetectorSpec = DetectorSpec {
    id: "semantic/sprawl",
    lint_name: None,
    plain_english_name: "Experimental concept sprawl clustering",
    tier: ExecutionTier::T1,
    engine: Engine::Statistical,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::Statistical,
    lifecycle: LifecycleStage::Wip {
        expires_on: SEMANTIC_WIP_EXPIRES_ON,
    },
    axis: Some(Axis::Complexity),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Unvalidated experimental concept-sprawl clustering isolated under ledger.experimental; expires after 90-day TTL unless promoted.",
};

pub const WIP_SEMANTIC_VECTOR: DetectorSpec = DetectorSpec {
    id: "semantic/vector",
    lint_name: None,
    plain_english_name: "Experimental lexical TF-IDF similarity",
    tier: ExecutionTier::T1,
    engine: Engine::Statistical,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::Statistical,
    lifecycle: LifecycleStage::Wip {
        expires_on: SEMANTIC_WIP_EXPIRES_ON,
    },
    axis: Some(Axis::Complexity),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Unvalidated experimental TF-IDF cosine vector clustering isolated under ledger.experimental; expires after 90-day TTL unless promoted.",
};

pub const WIP_SEMANTIC_TAXONOMY: DetectorSpec = DetectorSpec {
    id: "semantic/taxonomy",
    lint_name: None,
    plain_english_name: "Experimental module role taxonomy",
    tier: ExecutionTier::T1,
    engine: Engine::Statistical,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Configured,
    evidence_grade: EvidenceGrade::Statistical,
    lifecycle: LifecycleStage::Wip {
        expires_on: SEMANTIC_WIP_EXPIRES_ON,
    },
    axis: Some(Axis::Complexity),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Unvalidated experimental module-role taxonomy isolated under ledger.experimental; expires after 90-day TTL unless promoted.",
};

// ---------------------------------------------------------------------------
// T2 / RustcHir — 15 surviving GateEligible Invariant(Hazard) HIR lints
// ---------------------------------------------------------------------------

pub const HIR_PANIC_IN_DROP: DetectorSpec = hir_hazard_spec(
    "hir::panic_in_drop",
    &panic_in_drop::CONTRACT,
    "Panic inside Drop implementation",
    PortabilityTier::Portable,
    HirRole::StrictCandidate,
    "Panicking from a Drop body during unwinding can abort the process; universal Rust semantic hazard.",
);

pub const HIR_UNSAFE_IMPL_SEND_SYNC: DetectorSpec = hir_hazard_spec(
    "hir::unsafe_impl_send_sync",
    &unsafe_impl_send_sync::CONTRACT,
    "Unsafe Send or Sync implementation",
    PortabilityTier::Contextual,
    HirRole::HardCorroborator,
    "`unsafe impl Send` / `Sync` asserts an unverifiable threading invariant; critical in FFI and concurrency code.",
);

pub const HIR_BLOCKING_CALL_IN_ASYNC: DetectorSpec = hir_hazard_spec(
    "hir::blocking_call_in_async",
    &blocking_call_in_async::CONTRACT,
    "Blocking call inside async context",
    PortabilityTier::Contextual,
    HirRole::Standard,
    "Synchronous I/O or blocking waits inside an async function can stall an async executor worker.",
);

pub const HIR_CANCELLATION_UNSAFE_SELECT: DetectorSpec = hir_hazard_spec(
    "hir::cancellation_unsafe_select",
    &cancellation_unsafe_select::CONTRACT,
    "Cancellation-unsafe async select branch",
    PortabilityTier::Contextual,
    HirRole::Standard,
    "Dropping a losing select! branch future on a non-cancel-safe I/O operation can discard partial progress.",
);

pub const HIR_DETACHED_INFINITE_TASK: DetectorSpec = hir_hazard_spec(
    "hir::detached_infinite_task",
    &detached_infinite_task::CONTRACT,
    "Detached infinite background task",
    PortabilityTier::Contextual,
    HirRole::HardCorroborator,
    "Spawning an infinite async loop while dropping its JoinHandle leaks shutdown and cancellation semantics.",
);

pub const HIR_DURABILITY_DRAIN_BEFORE_COMMIT: DetectorSpec = hir_hazard_spec(
    "hir::durability_drain_before_commit",
    &durability_drain_before_commit::CONTRACT,
    "Collection drained before durable commit",
    PortabilityTier::Contextual,
    HirRole::HardCorroborator,
    "Draining buffered entries before a durable write commits risks silent data loss on error or crash.",
);

pub const HIR_DYNAMIC_LIBRARY_HANDLE_ESCAPE: DetectorSpec = hir_hazard_spec(
    "hir::dynamic_library_handle_escape",
    &dynamic_library_handle_escape::CONTRACT,
    "Dynamic library symbol outliving handle",
    PortabilityTier::Contextual,
    HirRole::HardCorroborator,
    "Returning a dynamically loaded Symbol whose backing Library handle does not outlive it is unsound.",
);

pub const HIR_PATH_TO_STR_UNWRAP: DetectorSpec = hir_hazard_spec(
    "hir::path_to_str_unwrap",
    &path_to_str_unwrap::CONTRACT,
    "Unchecked UTF-8 path conversion",
    PortabilityTier::Portable,
    HirRole::HardCorroborator,
    "Filesystem paths are not guaranteed UTF-8; Path::to_str().unwrap() and OsStr equivalents panic on non-UTF-8 input.",
);

pub const HIR_SYNC_BLOCK_ON_RUNTIME: DetectorSpec = hir_hazard_spec(
    "hir::sync_block_on_runtime",
    &sync_block_on_runtime::CONTRACT,
    "Synchronous block_on inside async runtime",
    PortabilityTier::Contextual,
    HirRole::HardCorroborator,
    "Calling block_on or block_in_place from within an async runtime can deadlock or stall executor workers.",
);

pub const HIR_UNBOUNDED_CHANNEL: DetectorSpec = hir_hazard_spec(
    "hir::unbounded_channel",
    &unbounded_channel::CONTRACT,
    "Unbounded channel allocation",
    PortabilityTier::Configured,
    HirRole::Standard,
    "DefId-resolved unbounded channel constructor configured in .heur/policy.toml trigger_lists; risks unbounded memory growth.",
);

pub const HIR_UNWRAP_IN_RESULT_FN: DetectorSpec = hir_hazard_spec(
    "hir::unwrap_in_result_fn",
    &unwrap_in_result::CONTRACT,
    "Panic via unwrap/expect/unreachable in Result function",
    PortabilityTier::Portable,
    HirRole::Standard,
    "Unchecked unwrap(), expect(), or unreachable!() inside a Result-returning function without a dominating guard proof.",
);

pub const HIR_CODE_BEFORE_MAIN: DetectorSpec = hir_hazard_spec(
    "hir::code_before_main",
    &code_before_main::CONTRACT,
    "Pre-main initializer execution",
    PortabilityTier::Portable,
    HirRole::Standard,
    "Initializer sections and ctor/dtor attributes execute outside explicit main control flow.",
);

pub const HIR_IO_IN_CONSTRUCTOR: DetectorSpec = hir_hazard_spec(
    "hir::io_in_constructor",
    &io_in_constructor::CONTRACT,
    "Hidden I/O in constructor",
    PortabilityTier::Portable,
    HirRole::Standard,
    "Filesystem or network side effects inside a constructor hide failure modes and latency from callers.",
);

pub const HIR_DEREF_POLYMORPHISM: DetectorSpec = hir_hazard_spec(
    "hir::deref_polymorphism",
    &deref_polymorphism::CONTRACT,
    "Deref polymorphism anti-pattern",
    PortabilityTier::Contextual,
    HirRole::Standard,
    "Multi-field structs implementing Deref to emulate inheritance create surprising method resolution and API coupling.",
);

pub const HIR_PUBLIC_ERROR_API: DetectorSpec = hir_hazard_spec(
    "hir::public_error_api",
    &public_error_api::CONTRACT,
    "Opaque error type in public library API",
    PortabilityTier::Contextual,
    HirRole::Standard,
    "Public library functions returning erased or string errors instead of typed Error enums; application libraries may opt out in .heur/policy.toml.",
);

// ---------------------------------------------------------------------------
// T2 / RustcHir — DiagnosticShape lints (abstraction_without_generality)
// ---------------------------------------------------------------------------

pub const HIR_SINGLE_IMPL_TRAIT: DetectorSpec = t2_diagnostic_shape_lint_spec(
    "hir::single_impl_trait",
    &abstraction_without_generality::SINGLE_IMPL_CONTRACT,
    "Single-implementation trait indirection",
    PortabilityTier::Contextual,
    "Trait with a single implementation and no dyn or generic-bound usage; ungated Diagnostic Shape advisory.",
);

pub const HIR_PASS_THROUGH_FUNCTION: DetectorSpec = t2_diagnostic_shape_lint_spec(
    "hir::pass_through_function",
    &abstraction_without_generality::PASS_THROUGH_CONTRACT,
    "Pass-through wrapper function",
    PortabilityTier::Contextual,
    "Wrapper function with identical signature and ordered argument forwarding; ungated Diagnostic Shape advisory.",
);

// ---------------------------------------------------------------------------
// T2 / RustcHir — Type-dependent observational passes
// ---------------------------------------------------------------------------

pub const HIR_ERROR_SWALLOWING_WILDCARD_DISCARD: DetectorSpec = DetectorSpec {
    id: "hir::error_swallowing_wildcard_discard",
    lint_name: Some("error_swallowing_wildcard_discard"),
    plain_english_name: "Silent Result wildcard discard",
    tier: ExecutionTier::T2,
    engine: Engine::RustcHir,
    plane: DetectorPlane::Invariant(InvariantKind::Hazard),
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::CompilerProven,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Correctness),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Type-checked HIR pass detecting `let _ = <Result>` silent error discards; advisory pending corpus promotion.",
};

pub const HIR_CALL_GRAPH_RECURSION: DetectorSpec = DetectorSpec {
    id: "hir::call_graph_recursion",
    lint_name: Some("call_graph_recursion"),
    plain_english_name: "Call-graph recursion risk",
    tier: ExecutionTier::T2,
    engine: Engine::RustcHir,
    plane: DetectorPlane::Invariant(InvariantKind::Hazard),
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::CompilerProven,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Wcet),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "DefId-resolved HIR call graph with Tarjan SCC cycle detection (formerly CGRCR); advisory pending corpus promotion.",
};

pub const HIR_BOOLEAN_TRAP: DetectorSpec = DetectorSpec {
    id: "hir::boolean_trap",
    lint_name: Some("boolean_trap"),
    plain_english_name: "Adjacent boolean parameter trap",
    tier: ExecutionTier::T2,
    engine: Engine::RustcHir,
    plane: DetectorPlane::DiagnosticShape,
    portability: PortabilityTier::Portable,
    evidence_grade: EvidenceGrade::CompilerProven,
    lifecycle: LifecycleStage::Advisory,
    axis: Some(Axis::Interface),
    default_severity: None,
    emits_findings: false,
    rule_revision: 1,
    default_confidence: None,
    strict_candidate: false,
    hard_corroborator: false,
    summary: "Type-checked HIR detection of consecutive boolean parameters and literal boolean call sites; ungated Diagnostic Shape advisory.",
};

/// All non-Clippy detector and metric family specifications (`T0`, `T1`, and `T2`).
pub const NON_CLIPPY_SPECS: &[DetectorSpec] = &[
    // T0 passes (3)
    T0_SUPPRESSION_SITE,
    T0_POLICY_VALIDATION,
    T0_DIFF_SCOPING,
    // T1 Diagnostic Shape lints (3)
    T1_FILE_LOC_WARN,
    T1_FN_LOC_WARN,
    T1_DEEP_NESTING,
    // T1 Pure-Syntactic Telemetry (3)
    T1_SLOC,
    T1_SHAPE,
    T1_UNSAFE_DENSITY,
    // T1 Assurance Metrics (6)
    T1_LOOP_BOUNDEDNESS,
    T1_ERROR_SWALLOWING,
    T1_CONTRACT_DENSITY,
    T1_ALLOCATION_INTENSITY,
    T1_MACRO_OPACITY,
    T1_GLOBAL_STATE,
    // T1 Semantic Advisory (4)
    T1_DUPLICATION,
    T1_STRINGLY_TYPED,
    T1_PARAMETER_MIXUP,
    T1_STRUCTURAL_ZONES,
    // T1 Semantic Wip (3)
    WIP_SEMANTIC_SPRAWL,
    WIP_SEMANTIC_VECTOR,
    WIP_SEMANTIC_TAXONOMY,
    // T2 HIR Hazard Lints (15)
    HIR_PANIC_IN_DROP,
    HIR_UNSAFE_IMPL_SEND_SYNC,
    HIR_BLOCKING_CALL_IN_ASYNC,
    HIR_CANCELLATION_UNSAFE_SELECT,
    HIR_DETACHED_INFINITE_TASK,
    HIR_DURABILITY_DRAIN_BEFORE_COMMIT,
    HIR_DYNAMIC_LIBRARY_HANDLE_ESCAPE,
    HIR_PATH_TO_STR_UNWRAP,
    HIR_SYNC_BLOCK_ON_RUNTIME,
    HIR_UNBOUNDED_CHANNEL,
    HIR_UNWRAP_IN_RESULT_FN,
    HIR_CODE_BEFORE_MAIN,
    HIR_IO_IN_CONSTRUCTOR,
    HIR_DEREF_POLYMORPHISM,
    HIR_PUBLIC_ERROR_API,
    // T2 HIR Diagnostic Shape Lints (2)
    HIR_SINGLE_IMPL_TRAIT,
    HIR_PASS_THROUGH_FUNCTION,
    // T2 HIR Observational Passes (3)
    HIR_ERROR_SWALLOWING_WILDCARD_DISCARD,
    HIR_CALL_GRAPH_RECURSION,
    HIR_BOOLEAN_TRAP,
];
