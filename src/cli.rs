//! Command-line interface definitions for `sig-ci`.

use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use std::path::PathBuf;

fn default_rules_path() -> PathBuf {
    PathBuf::from("rules")
}

fn default_true() -> bool {
    true
}

fn default_min_recall() -> f64 {
    100.0
}

fn default_iterations() -> usize {
    10
}

fn default_ui_host() -> String {
    "127.0.0.1".to_string()
}

fn default_ui_port() -> u16 {
    8080
}

/// Fast, deterministic Detection-as-Code and false-positive regression harness.
#[derive(Debug, Parser)]
#[command(name = "sig-ci", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Parse and lint Sigma YAML and YARA rules for schema, ATT&CK tags, and syntax.
    Validate(ValidateArgs),

    /// Replay normalized Linux telemetry and artifacts against detection rules.
    Replay(ReplayArgs),

    /// Compare baseline (noisy) vs. tuned rules across attack and benign telemetry.
    Diff(DiffArgs),

    /// Enforce recall and false-positive regression gates for CI/CD pipelines.
    Gate(GateArgs),

    /// Measure rule compilation time, streaming throughput, and evaluation latency.
    Bench(BenchArgs),

    /// Launch the accessible local Web UI workbench while keeping all CLI workflows intact.
    Ui(UiArgs),
}

#[derive(Debug, Clone, Default, Args, Deserialize)]
pub struct ValidateArgs {
    /// Path to a rule file or directory of rules.
    #[arg(short, long, default_value = "rules")]
    #[serde(default = "default_rules_path")]
    pub rules: PathBuf,

    /// Enforce strict MITRE ATT&CK tag presence on all Sigma rules.
    #[arg(long, default_value_t = true)]
    #[serde(default = "default_true")]
    pub require_attack_tags: bool,
}

#[derive(Debug, Clone, Default, Args, Deserialize)]
pub struct ReplayArgs {
    /// Path to Sigma/YARA rule file or directory.
    #[arg(short, long, default_value = "rules")]
    #[serde(default = "default_rules_path")]
    pub rules: PathBuf,

    /// Path to JSONL event telemetry stream.
    #[arg(short, long)]
    #[serde(default)]
    pub events: Option<PathBuf>,

    /// Path to artifact directory for YARA scanning.
    #[arg(short, long)]
    #[serde(default)]
    pub artifacts: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Args, Deserialize)]
pub struct DiffArgs {
    /// Path to baseline (un-tuned) rules directory or file.
    #[arg(long)]
    pub baseline: PathBuf,

    /// Path to tuned rules directory or file.
    #[arg(long)]
    pub tuned: PathBuf,

    /// Path to attack telemetry JSONL.
    #[arg(long)]
    pub attack: PathBuf,

    /// Path to benign baseline telemetry JSONL.
    #[arg(long)]
    pub benign: PathBuf,

    /// Optional Markdown summary output path.
    #[arg(long)]
    #[serde(default)]
    pub markdown_out: Option<PathBuf>,

    /// Optional JSON report output path for programmatic CI consumption.
    #[arg(long)]
    #[serde(default)]
    pub json_out: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Args, Deserialize)]
pub struct GateArgs {
    /// Path to Sigma/YARA rules directory or file.
    #[arg(short, long, default_value = "rules")]
    #[serde(default = "default_rules_path")]
    pub rules: PathBuf,

    /// Path to attack telemetry JSONL.
    #[arg(long)]
    pub attack: PathBuf,

    /// Path to benign baseline telemetry JSONL.
    #[arg(long)]
    pub benign: PathBuf,

    /// Optional artifact directory for YARA attack recall checks.
    #[arg(long)]
    #[serde(default)]
    pub artifacts: Option<PathBuf>,

    /// Optional benign artifact directory for YARA false-positive checks.
    #[arg(long)]
    #[serde(default)]
    pub benign_artifacts: Option<PathBuf>,

    /// Minimum required attack recall percentage (0.0 - 100.0).
    #[arg(long, default_value_t = 100.0)]
    #[serde(default = "default_min_recall")]
    pub min_recall: f64,

    /// Maximum allowed benign false-positive percentage (0.0 - 100.0).
    #[arg(long, default_value_t = 0.0)]
    #[serde(default)]
    pub max_fp: f64,

    /// Optional Markdown summary output path for CI job summaries.
    #[arg(long)]
    #[serde(default)]
    pub markdown_out: Option<PathBuf>,

    /// Optional JSON report output path for programmatic CI consumption.
    #[arg(long)]
    #[serde(default)]
    pub json_out: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Args, Deserialize)]
pub struct BenchArgs {
    /// Path to rules directory or file.
    #[arg(short, long, default_value = "rules")]
    #[serde(default = "default_rules_path")]
    pub rules: PathBuf,

    /// Path to JSONL dataset used for throughput and latency replay.
    #[arg(short, long)]
    pub dataset: PathBuf,

    /// Optional artifact directory for YARA scanning benchmark.
    #[arg(short, long)]
    #[serde(default)]
    pub artifacts: Option<PathBuf>,

    /// Number of replay iterations to run for steady-state measurement.
    #[arg(short, long, default_value_t = 10)]
    #[serde(default = "default_iterations")]
    pub iterations: usize,

    /// Optional Markdown summary output path.
    #[arg(long)]
    #[serde(default)]
    pub markdown_out: Option<PathBuf>,

    /// Optional JSON report output path for programmatic CI consumption.
    #[arg(long)]
    #[serde(default)]
    pub json_out: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, Args, Deserialize)]
pub struct UiArgs {
    /// Host address to bind the local Web UI server.
    #[arg(long, default_value = "127.0.0.1")]
    #[serde(default = "default_ui_host")]
    pub host: String,

    /// Port to bind the local Web UI server.
    #[arg(short, long, default_value_t = 8080)]
    #[serde(default = "default_ui_port")]
    pub port: u16,

    /// Do not automatically open the Web UI in the default browser.
    #[arg(long, default_value_t = false)]
    #[serde(default)]
    pub no_open: bool,
}
