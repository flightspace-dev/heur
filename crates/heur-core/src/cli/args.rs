use crate::catalog::Tier;
use crate::config::PolicyStage;
use crate::lenses::LensFormat;
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Semantic analysis mode: Dual, Lexical, or Structural.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticMode {
    #[default]
    Dual,
    Lexical,
    Structural,
}

impl std::str::FromStr for SemanticMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "dual" | "both" | "true" | "" => Ok(Self::Dual),
            "lexical" | "lex" => Ok(Self::Lexical),
            "structural" | "struct" | "ast" => Ok(Self::Structural),
            other => Err(format!(
                "unknown semantic mode {other:?}, expected 'dual', 'lexical', or 'structural'"
            )),
        }
    }
}

impl std::fmt::Display for SemanticMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dual => write!(f, "dual"),
            Self::Lexical => write!(f, "lexical"),
            Self::Structural => write!(f, "structural"),
        }
    }
}

/// Bundled CLI knobs that drive the optional semantic advisory pass.
#[derive(Debug, Clone, Default)]
pub struct SemanticOptions {
    pub enabled: bool,
    pub mode: SemanticMode,
    pub source_root: Option<PathBuf>,
    pub include_tests: bool,
    /// Raw value of `--semantic-scope`.
    pub scope: String,
}

/// Bundled CLI knobs for Clippy Two-Plane ingestion and managed Clippy runs.
#[derive(Debug, Clone, Default)]
pub(super) struct ClippyOptions {
    pub(super) run: bool,
    pub(super) json_paths: Vec<PathBuf>,
    pub(super) allow_unverified: bool,
}

#[derive(Parser, Debug)]
#[command(
    name = "heur",
    version,
    about = "heuristic-rs — stable Rust static analysis & tiered quality gate"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: SubCmd,
}

/// Destination for the exact report bytes emitted on stdout.
#[derive(clap::Args, Debug, Default, Clone)]
pub struct ReportFileOptions {
    /// Do not save a copy of the printed report.
    #[arg(long)]
    pub no_report_file: bool,
    /// Save reports here instead of `<workspace-root>/.heur/reports/`.
    #[arg(long, value_name = "DIR")]
    pub report_dir: Option<PathBuf>,
}

impl ReportFileOptions {
    pub(super) fn print(
        &self,
        text: String,
        run_id: &str,
        subcommand: &str,
        format: LensFormat,
        default_report_dir: &Path,
    ) {
        let bytes = format!("{text}\n");
        print!("{bytes}");
        if self.no_report_file {
            return;
        }
        let dir = self.report_dir.as_deref().unwrap_or(default_report_dir);
        let ext = match format {
            LensFormat::Pretty => "txt",
            LensFormat::Json | LensFormat::AgentJson => "json",
            LensFormat::Sarif => "sarif",
            LensFormat::FixPlan => "md",
        };
        let timestamp = crate::wire::chrono_like_now().replace(['-', ':'], "");
        let path = dir.join(format!("{timestamp}-{run_id}-{subcommand}.{ext}"));
        let result = (|| {
            use std::io::Write;
            std::fs::create_dir_all(dir)?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?;
            file.write_all(bytes.as_bytes())
        })();
        match result {
            Ok(()) => eprintln!("heur: report written to {}", path.display()),
            Err(error) => eprintln!(
                "heur: warning: could not write report {}: {error}",
                path.display()
            ),
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum SubCmd {
    /// Run zero-config read-only analysis (default: T0,T1) and emit a Layer B report.
    Scan {
        /// Output format: `pretty` | `json` | `agent-json` | `sarif` | `fix-plan`.
        #[arg(long, default_value = "pretty")]
        format: LensFormat,
        /// Emit full verbose Human Review Lens output (overrides default 35-line cap).
        #[arg(long)]
        verbose: bool,
        /// Workflow stage from `.heur/policy.toml` (`fast` | `full`).
        #[arg(long)]
        stage: Option<PolicyStage>,
        /// Explicit comma-separated tier set (`T0`, `T1`, `T2`); overrides `--stage`.
        #[arg(long = "tier", value_delimiter = ',')]
        tiers: Option<Vec<Tier>>,
        /// Compute touched files since this git reference (scopes T0; never narrows T1/T2).
        #[arg(long)]
        since: Option<String>,
        /// Collect bounded single-pass `--name-only` git churn inquiry signals (180d window, 5,000-commit cap, 5s timeout) to weight Diagnostic Shape hotspots. Requires tier T1 (emits a warning and is a no-op under `--tier T0`).
        #[arg(long)]
        with_churn: bool,
        /// Enable semantic advisory analysis (`dual` | `lexical` | `structural`).
        #[arg(long, num_args = 0..=1, default_missing_value = "dual")]
        semantic: Option<String>,
        /// Explicit corpus root for semantic analysis.
        #[arg(long)]
        semantic_source_root: Option<PathBuf>,
        /// Include test files in the semantic corpus.
        #[arg(long)]
        semantic_include_tests: bool,
        /// Corpus scope: `all-src` (default) or `findings-only`.
        #[arg(long, default_value = "all-src")]
        semantic_scope: String,
        /// Strict mode: enforce errors for higher-severity checks (`panic_in_drop`).
        #[arg(long)]
        strict: bool,
        /// Keep the per-run artifact directory after aggregation.
        #[arg(long)]
        keep_artifacts: bool,
        #[command(flatten)]
        report_file: ReportFileOptions,
        /// Run managed `cargo clippy` and ingest Two-Plane results.
        #[arg(long, conflicts_with = "clippy_json")]
        clippy: bool,
        /// Ingest external Clippy `--message-format=json` NDJSON file(s) (repeatable).
        #[arg(long = "clippy-json", value_name = "PATH")]
        clippy_json: Vec<PathBuf>,
        /// Allow external `--clippy-json` advisory telemetry without a `.lints` sidecar.
        #[arg(long)]
        allow_unverified_clippy: bool,
        /// Deprecated no-op: `heur scan` is zero-config read-only by default.
        #[arg(long)]
        allow_uninitialized: bool,
        /// Optional compiler command to wrap for T2 analysis (everything after `--`).
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Tiered fail-closed quality gate — compare against `.heur/baseline.json` v2
    /// and exit `0` (pass), `1` (fail), `2` (refused), or `3` (internal I/O error).
    Gate {
        /// Workflow stage from `.heur/policy.toml` (`fast` | `full`; default: `fast`).
        #[arg(long)]
        stage: Option<PolicyStage>,
        /// Explicit comma-separated tier set (`T0`, `T1`, `T2`).
        #[arg(long = "tier", value_delimiter = ',')]
        tiers: Option<Vec<Tier>>,
        /// Git reference; files changed since this ref are classified as touched.
        #[arg(long)]
        since: Option<String>,
        /// Explicit baseline path (defaults to `<workspace-root>/.heur/baseline.json`).
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Require strict verified hazard reduction without regressions.
        #[arg(long)]
        require_improvement: bool,
        /// Ingest external Clippy `--message-format=json` NDJSON file(s) (repeatable).
        #[arg(long = "clippy-json", value_name = "PATH")]
        clippy_json: Vec<PathBuf>,
        /// Strict mode: enforce errors for higher-severity checks (`panic_in_drop`).
        #[arg(long)]
        strict: bool,
        /// Emit full verbose Human Review Lens output (overrides default 35-line cap).
        #[arg(long)]
        verbose: bool,
        /// Keep per-run artifacts even on gate pass (failures/refusals always retain).
        #[arg(long)]
        keep_artifacts: bool,
        #[command(flatten)]
        report_file: ReportFileOptions,
        /// Output format: `pretty` | `json` | `agent-json` | `sarif` | `fix-plan`.
        #[arg(long, default_value = "pretty")]
        format: LensFormat,
        /// Collect bounded single-pass `--name-only` git churn inquiry signals to weight Diagnostic Shape hotspots. Strictly advisory (never gates pass/fail); requires tier T1 (warns and is a no-op under `--tier T0`).
        #[arg(long)]
        with_churn: bool,
        /// Optional compiler command to wrap for T2 analysis (everything after `--`).
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Fix-plan mode — emits a prioritized Markdown remediation checklist.
    FixPlan {
        /// Workflow stage from `.heur/policy.toml` (`fast` | `full`).
        #[arg(long)]
        stage: Option<PolicyStage>,
        /// Explicit comma-separated tier set (`T0`, `T1`, `T2`).
        #[arg(long = "tier", value_delimiter = ',')]
        tiers: Option<Vec<Tier>>,
        /// Git reference for touched-file scoping.
        #[arg(long)]
        since: Option<String>,
        /// Ingest external Clippy `--message-format=json` NDJSON file(s) (repeatable).
        #[arg(long = "clippy-json", value_name = "PATH")]
        clippy_json: Vec<PathBuf>,
        /// Strict mode: enforce errors for higher-severity checks (`panic_in_drop`).
        #[arg(long)]
        strict: bool,
        /// Keep per-run artifacts after aggregation.
        #[arg(long)]
        keep_artifacts: bool,
        #[command(flatten)]
        report_file: ReportFileOptions,
        /// Collect bounded single-pass `--name-only` git churn inquiry signals and append inline active-churn suffixes to existing invariant findings only. Requires tier T1 (warns and is a no-op under `--tier T0`).
        #[arg(long)]
        with_churn: bool,
        /// Deprecated no-op: `heur fix-plan` is zero-config read-only by default.
        #[arg(long)]
        allow_uninitialized: bool,
        /// Optional compiler command to wrap for T2 analysis (everything after `--`).
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Baseline v2 capture, EvidenceGrade-enforced merge, and inspection.
    Baseline {
        #[command(subcommand)]
        action: BaselineAction,
    },
    /// Initialize schema v2 `.heur/domain.toml` and `.heur/policy.toml`.
    Init {
        /// Target workspace root directory.
        #[arg(long, value_name = "PATH")]
        root: Option<PathBuf>,
        /// Overwrite existing `.heur/{domain,policy}.toml` files instead of preserving them.
        #[arg(long)]
        force: bool,
        /// Print a copy-pasteable `[workspace.lints.clippy]` snippet for `Cargo.toml`.
        #[arg(long)]
        print_workspace_lints: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum BaselineAction {
    /// Capture the current Layer A observations as a schema v2 baseline.
    Capture {
        /// Explicit baseline output path (defaults to `<workspace-root>/.heur/baseline.json`).
        #[arg(long, alias = "output", value_name = "PATH")]
        baseline: Option<PathBuf>,
        /// Workflow stage from `.heur/policy.toml` (`fast` | `full`).
        #[arg(long)]
        stage: Option<PolicyStage>,
        /// Explicit comma-separated tier set (`T0`, `T1`, `T2`).
        #[arg(long = "tier", value_delimiter = ',')]
        tiers: Option<Vec<Tier>>,
        /// Ingest external Clippy `--message-format=json` NDJSON file(s) (repeatable).
        #[arg(long = "clippy-json", value_name = "PATH")]
        clippy_json: Vec<PathBuf>,
        /// Allow overwriting existing baseline entries captured at a stronger EvidenceGrade.
        #[arg(long)]
        replace_tiers: bool,
        /// Strict mode: enforce errors for higher-severity checks (`panic_in_drop`).
        #[arg(long)]
        strict: bool,
        /// Keep per-run artifacts after aggregation.
        #[arg(long)]
        keep_artifacts: bool,
        /// Explicitly allow capturing a baseline without `.heur/{domain,policy}.toml`.
        #[arg(long)]
        allow_uninitialized: bool,
        /// Optional compiler command to wrap for T2 analysis (everything after `--`).
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Merge an existing `ObservationLedger` v2 JSON file into `.heur/baseline.json`
    /// under the `EvidenceGrade` non-downgrade firewall.
    Merge {
        /// Path to the `ObservationLedger` JSON to merge from.
        report: PathBuf,
        /// Explicit baseline path (defaults to `<workspace-root>/.heur/baseline.json`).
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Keep findings that no longer appear in the ledger.
        #[arg(long)]
        keep_resolved: bool,
    },
    /// Inspect an existing schema v2 `.heur/baseline.json`.
    Show {
        /// Explicit baseline path (defaults to `<workspace-root>/.heur/baseline.json`).
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Output format: `pretty` | `json`.
        #[arg(long, default_value = "pretty")]
        format: String,
    },
}
