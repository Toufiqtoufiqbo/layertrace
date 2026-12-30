//! Structured errors for the similarity engine.

use thiserror::Error;

/// Errors raised by fingerprinting, comparison, corpus search and reporting.
#[derive(Debug, Error)]
pub enum SimilarityError {
    /// The input has no recognized PE/ELF/Mach-O header.
    #[error("unsupported input '{path}': {reason}")]
    UnsupportedFormat { path: String, reason: String },

    /// The input magic matched a supported format but its header could not be
    /// parsed safely. The parser diagnostics are summarized, never echoed raw.
    #[error("malformed {format} input '{path}': {details}")]
    MalformedBinary {
        path: String,
        format: String,
        details: String,
    },

    /// A file could not be read.
    #[error("I/O error reading '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// A single file exceeds the configured size limit.
    #[error("input '{path}' is {size} bytes, over the {limit} byte limit")]
    InputTooLarge {
        path: String,
        size: u64,
        limit: u64,
    },

    /// A configured resource limit would be exceeded.
    #[error("similarity limit exceeded: {what} ({actual} > {limit})")]
    LimitExceeded {
        what: String,
        actual: u64,
        limit: u64,
    },

    /// The accounted per-operation memory budget would be exceeded.
    #[error(
        "similarity memory budget exceeded while accounting '{what}': used {used_bytes} + requested {requested_bytes} = {projected_bytes} > limit {limit_bytes}"
    )]
    MemoryBudgetExceeded {
        what: String,
        used_bytes: u64,
        requested_bytes: u64,
        projected_bytes: u64,
        limit_bytes: u64,
    },

    /// A snapshot/cache file failed integrity, schema, version or semantic
    /// validation. Snapshot files are untrusted input and are never partially
    /// trusted or repaired automatically.
    #[error("invalid similarity snapshot: {0}")]
    InvalidSnapshot(String),

    /// A valid snapshot no longer describes the current corpus (or its root).
    #[error("stale similarity snapshot: {0}")]
    StaleSnapshot(String),

    /// A valid snapshot exceeded its configured age bound and was rejected
    /// (and, when safe, removed from the engine-owned snapshot path).
    #[error("similarity snapshot expired: {0}")]
    SnapshotExpired(String),

    /// The corpus wall-clock deadline expired.
    #[error("similarity operation timed out after {elapsed_ms} ms (limit {limit_ms} ms)")]
    Timeout { elapsed_ms: u64, limit_ms: u64 },

    /// A pagination cursor is malformed, tampered with, or bound to another query.
    #[error("invalid similarity cursor: {0}")]
    InvalidCursor(String),

    /// A pagination cursor was issued for a different corpus snapshot.
    #[error("stale similarity cursor: {0}")]
    StaleCursor(String),

    /// A serialized result document is malformed or inconsistent.
    #[error("invalid similarity result: {0}")]
    InvalidResult(String),

    /// Graph construction or validation failed.
    #[error("similarity graph error: {0}")]
    Graph(#[from] layertrace_investigation_graph::GraphError),

    /// JSON (de)serialization failed.
    #[error("similarity JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl SimilarityError {
    /// Stable machine-readable error code used by CLI output and tests.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedFormat { .. } => "UNSUPPORTED_FORMAT",
            Self::MalformedBinary { .. } => "MALFORMED_BINARY",
            Self::Io { .. } => "IO_ERROR",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::LimitExceeded { .. } => "LIMIT_EXCEEDED",
            Self::MemoryBudgetExceeded { .. } => "MEMORY_BUDGET_EXCEEDED",
            Self::InvalidSnapshot(_) => "INVALID_SNAPSHOT",
            Self::StaleSnapshot(_) => "STALE_SNAPSHOT",
            Self::SnapshotExpired(_) => "SNAPSHOT_EXPIRED",
            Self::Timeout { .. } => "TIMEOUT",
            Self::InvalidCursor(_) => "INVALID_CURSOR",
            Self::StaleCursor(_) => "STALE_CURSOR",
            Self::InvalidResult(_) => "INVALID_RESULT",
            Self::Graph(_) => "GRAPH_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }
}
