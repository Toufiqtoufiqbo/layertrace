//! Structured errors for graph construction and export.

use thiserror::Error;

/// Errors raised while building or importing an investigation graph.
#[derive(Debug, Error)]
pub enum GraphError {
    /// A configured resource limit would be exceeded.
    #[error("graph limit exceeded: {what} ({actual} > {limit})")]
    LimitExceeded {
        what: String,
        actual: u64,
        limit: u64,
    },

    /// The source investigation contains inconsistent or dangling records.
    #[error("invalid graph source: {0}")]
    InvalidSource(String),

    /// Two records claim the same identifier with different content.
    #[error("conflicting duplicate {what} '{id}'")]
    ConflictingDuplicate { what: &'static str, id: String },

    /// JSON (de)serialization failed.
    #[error("graph JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Convenience result alias.
pub type GraphResult<T> = Result<T, GraphError>;
