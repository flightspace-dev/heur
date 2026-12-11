//! Error Swallowing & Silent Failure Escape Index (ESPEI) metric.
//!
//! Evaluates error handling patterns across analyzed functions (`ItemFn`, `ImplItemFn`, `TraitItemFn`)
//! for the presence of swallowed errors, panics, blind defaults, and handled errors (NASA/JPL Power of 10 Rule 7).
//!
//! Formula:
//! ESPEI(f) = (3 * N_swallowed + 2 * N_panic + poison_bypass_weight * N_poison_bypass) / (1 + N_handled + N_swallowed + N_panic + N_blind_default + N_acknowledged + N_poison_bypass)
//!
//! A statement-level `.ok();` discard or lock poison recovery is acknowledged
//! only when a trailing same-line `//` comment or the immediately preceding
//! contiguous `//` comment block gives a reason (or configured marker).
//! Statement attributes between the block and statement do not break adjacency;
//! blank lines do. Doc comments (`///`, `//!`) and block comments (`/* */`)
//! are not justifications. A reason has at least four words and a causal or
//! conditional cue (`because`, `since`, `if`, `when`, `may`, `might`, `can`,
//! `could`, `after`, `before`, or `due`). Bare labels such as `ignore`, `ok`,
//! and `intentional` do not qualify. The acknowledgement has weight zero but
//! remains in the denominator and JSON sites.
//!
//! `let _ = <Result>` wildcard discards are handled strictly by the `T2`
//! `heur-hir` pass (`HirWildcardDiscard`) rather than syntactically guessed here.

mod analysis;
mod inference;
mod patterns;
mod type_index;
mod visitor;

pub use analysis::{
    analyze_cache_with_config, analyze_paths, analyze_paths_with_config, analyze_source,
    analyze_source_with_config,
};

use serde::{Deserialize, Serialize};

/// Per-site HIR `typeck_results` observation for a `let _ = expr;` statement.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HirWildcardDiscard {
    pub path: String,
    pub line: usize,
    /// Zero-based UTF-8 character column of the `let` token (matches `proc_macro2::LineColumn::column`).
    pub col: usize,
    /// True when HIR typechecking proves the discarded initializer is a `Result<_, _>`
    /// (or a `Result::ok()` call discarding the `Err` variant).
    pub is_result: bool,
}

/// The classification of an error handling site or event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorHandlingKind {
    /// Silent error swallow: `let _ = call()`, `call().ok()`, `if let Ok(_) = expr` without else.
    Swallowed,
    /// Discarded `let _ =` call with an adjacent reason comment.
    Acknowledged,
    /// Panic site: direct `.unwrap()`, `.expect(...)`, or `panic!(...)`.
    Panic,
    /// Extracting a guard after lock poisoning without handling the failed invariant.
    PoisonBypass,
    /// Blind fallback: `.unwrap_or_default()`, `.unwrap_or(...)`.
    BlindDefault,
    /// Explicit error handling: `?` operator, `match Ok/Err`, `.map_err()`, `.and_then()`, `.unwrap_or_else()`.
    Handled,
}

impl std::fmt::Display for ErrorHandlingKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Swallowed => write!(f, "swallowed"),
            Self::Acknowledged => write!(f, "acknowledged"),
            Self::PoisonBypass => write!(f, "poison_bypass"),
            Self::Panic => write!(f, "panic"),
            Self::BlindDefault => write!(f, "blind_default"),
            Self::Handled => write!(f, "handled"),
        }
    }
}

/// A single observed error handling site in a function.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ErrorSiteFinding {
    pub path: String,
    pub line: usize,
    pub fn_name: String,
    pub kind: ErrorHandlingKind,
    pub detail: String,
}

/// Metrics for an individual function analyzed for error handling.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FnErrorMetrics {
    pub path: String,
    pub name: String,
    pub line: usize,
    #[serde(default)]
    pub acknowledged: usize,
    pub swallowed: usize,
    pub panic: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub poison_bypass: usize,
    pub blind_default: usize,
    pub handled: usize,
    pub total_sites: usize,
    pub espei: f64,
}

/// Per-file error swallowing & silent failure metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FileErrorSwallowingMetrics {
    pub path: String,
    pub total_functions: usize,
    pub total_error_sites: usize,
    #[serde(default)]
    pub acknowledged_count: usize,
    pub swallowed_count: usize,
    pub panic_count: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub poison_bypass_count: usize,
    pub blind_default_count: usize,
    pub handled_count: usize,
    pub mean_espei: f64,
    pub max_espei: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<FnErrorMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<ErrorSiteFinding>,
}

/// Workspace-wide Error Swallowing & Silent Failure Escape Index (ESPEI) metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ErrorSwallowingMetrics {
    pub total_functions: usize,
    pub total_error_sites: usize,
    #[serde(default)]
    pub acknowledged_count: usize,
    pub swallowed_count: usize,
    pub panic_count: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub poison_bypass_count: usize,
    /// Effective numerator weight, recorded when poisoned recovery is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poison_bypass_weight: Option<f64>,
    pub blind_default_count: usize,
    pub handled_count: usize,
    pub mean_espei: f64,
    pub max_espei: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub per_file: Vec<FileErrorSwallowingMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspots: Vec<FnErrorMetrics>,
}

impl ErrorSwallowingMetrics {
    pub fn is_empty(&self) -> bool {
        self.total_functions == 0 && self.per_file.is_empty()
    }
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Shared panic-site vocabulary for source and HIR analyses.
pub fn is_panic_method(name: &str) -> bool {
    matches!(name, "unwrap" | "expect")
}

#[cfg(test)]
mod tests;
