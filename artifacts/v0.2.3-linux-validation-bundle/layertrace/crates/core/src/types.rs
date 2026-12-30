use serde::{Deserialize, Serialize};

/// How strongly a finding is supported by the analysis.
///
/// - `Confirmed`: directly observed or measured (a signature matched, a hash
///   was recomputed, an entry was actually extracted).
/// - `Probable`: an inference supported by several concrete indicators (for
///   example a packing heuristic based on entropy and section names).
/// - `Unverified`: a lead that was not confirmed (an embedded signature found
///   in the middle of unrelated data, a string-based indicator).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Confidence {
    Confirmed,
    Probable,
    Unverified,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "CONFIRMED",
            Self::Probable => "PROBABLE",
            Self::Unverified => "UNVERIFIED",
        }
    }
}

/// Identity of the analyzing tool, embedded in reports and evidence records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
}
