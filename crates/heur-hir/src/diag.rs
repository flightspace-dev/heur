//! Rustc-diagnostic emission adapter for the lints.
//!
//! Current rustc lint APIs (`LintContext::opt_span_lint`,
//! `TyCtxt::emit_node_span_lint`) accept types that implement
//! [`rustc_errors::Diagnostic`], not closures. This module provides a minimal
//! struct adapter — [`LintDiag`] — so each lint can describe its primary
//! message plus an optional `help` as data and hand it off to the context.
//!
//! The structured reporting layer (see task F684) will collect
//! `FindingDraft`s through a `FindingSink`, then derive `LintDiag` instances
//! from them. Until that lands, the lints construct `LintDiag` directly.

use rustc_errors::{Diag, DiagCtxtHandle, Diagnostic, Level};

/// Minimal lint-diagnostic payload: a primary message and an optional help
/// line.
pub struct LintDiag {
    pub primary: String,
    pub help: Option<String>,
}

impl LintDiag {
    pub fn new(primary: impl Into<String>) -> Self {
        Self {
            primary: primary.into(),
            help: None,
        }
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }
}

impl<'a> Diagnostic<'a> for LintDiag {
    fn into_diag(self, dcx: DiagCtxtHandle<'a>, level: Level) -> Diag<'a> {
        let mut diag = Diag::new(dcx, level, self.primary);
        if let Some(help) = self.help {
            diag.help(help);
        }
        diag
    }
}
