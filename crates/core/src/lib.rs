//! Shared primitives used by every LayerTrace crate.
//!
//! This crate intentionally contains no analysis logic: only hashing helpers,
//! resource limits, diagnostics, common enums and version information.

pub mod diagnostic;
pub mod error;
pub mod hash;
pub mod limits;
pub mod time;
pub mod types;
pub mod version;

pub use diagnostic::{Diagnostic, DiagnosticSeverity};
pub use error::{CoreError, CoreResult};
pub use hash::{SHA256_HEX_LEN, from_hex, is_sha256_hex, sha256_digest, sha256_hex, to_hex};
pub use limits::AnalysisLimits;
pub use time::{UtcTimestamp, unix_now};
pub use types::{Confidence, ToolInfo};
pub use version::{REPORT_SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION, tool_info};
