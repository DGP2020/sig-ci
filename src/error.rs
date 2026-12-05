//! Domain-specific error definitions for `sig-ci`.

use std::path::PathBuf;
use thiserror::Error;

/// Top-level error type for detection engine and harness operations.
#[derive(Debug, Error)]
pub enum SigCiError {
    #[error("failed to read file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid Sigma rule in {path}: {reason}")]
    SigmaParse { path: PathBuf, reason: String },

    #[error("invalid Sigma condition syntax: {0}")]
    ConditionSyntax(String),

    #[error("invalid regex pattern `{pattern}`: {source}")]
    RegexCompile {
        pattern: String,
        #[source]
        source: regex::Error,
    },

    #[error("invalid CIDR block `{0}`")]
    InvalidCidr(String),

    #[error("failed to compile YARA rule in {path}: {reason}")]
    YaraCompile { path: PathBuf, reason: String },

    #[error("failed to parse telemetry event at line {line}: {reason}")]
    TelemetryParse { line: usize, reason: String },

    #[error("regression gate failed: {0}")]
    GateFailed(String),
}
