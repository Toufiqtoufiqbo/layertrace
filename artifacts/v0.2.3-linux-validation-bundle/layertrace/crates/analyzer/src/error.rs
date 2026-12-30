use std::path::PathBuf;

use thiserror::Error;

/// Errors that abort a case operation. Non-fatal analysis problems are
/// recorded as diagnostics inside the report instead.
#[derive(Debug, Error)]
pub enum AnalyzerError {
    #[error("input path is not readable: {path}: {source}")]
    InputUnreadable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("input is larger than the configured limit: {path} ({size} > {limit} bytes)")]
    InputTooLarge {
        path: PathBuf,
        size: u64,
        limit: u64,
    },

    #[error("unsupported input type (expected a regular file or a directory): {0}")]
    UnsupportedInput(String),

    #[error("invalid case id '{0}': use 1-64 characters from [A-Za-z0-9._-] and not '.' or '..'")]
    InvalidCaseId(String),

    #[error("case '{0}' already exists")]
    CaseAlreadyExists(String),

    #[error("case '{0}' was not found")]
    CaseNotFound(String),

    #[error("case '{case_id}' is incomplete or corrupt: {detail}")]
    CaseCorrupt { case_id: String, detail: String },

    #[error("case '{case_id}' has no report: {detail}")]
    AnalysisTimedOut { case_id: String, detail: String },

    #[error("case '{case_id}' was aborted by a resource limit: {detail}")]
    AnalysisAborted { case_id: String, detail: String },

    #[error("analysis failed: {0}")]
    AnalysisFailed(String),

    #[error("case storage error: {0}")]
    Io(#[from] std::io::Error),

    #[error("report error: {0}")]
    Report(#[from] layertrace_reporting::ReportError),

    #[error("artifact store error: {0}")]
    Store(#[from] layertrace_layer_engine::ArtifactStoreError),

    #[error("evidence error: {0}")]
    Evidence(#[from] layertrace_evidence::EvidenceError),
}

pub type AnalyzerResult<T> = Result<T, AnalyzerError>;
