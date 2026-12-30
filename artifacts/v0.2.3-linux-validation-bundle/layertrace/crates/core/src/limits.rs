use serde::{Deserialize, Serialize};

/// Resource limits applied to every analysis.
///
/// LayerTrace never performs unbounded extraction or decoding. These limits are
/// recorded in every report so a result can be reproduced and its truncation
/// understood. Values are additionally clamped by [`AnalysisLimits::sanitized`]
/// so a hostile configuration cannot disable the safety envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AnalysisLimits {
    /// Maximum size of an input file. Larger files are skipped with a diagnostic.
    pub max_input_file_size: u64,
    /// Maximum size of one extracted or decoded artifact.
    pub max_single_artifact: u64,
    /// Maximum total bytes stored for one case. Also caps the case-wide
    /// extraction work: duplicate content is stored once but still consumes
    /// work, so a deduplicated archive cannot bypass the budget.
    pub max_total_extracted: u64,
    /// Maximum entries inspected per archive.
    pub max_archive_entries: u64,
    /// Maximum nesting depth. The root artifact has depth 0.
    pub max_depth: u32,
    /// Maximum declared compression ratio for a single archive entry.
    pub max_compression_ratio: u64,
    /// Maximum number of files processed from one directory scan.
    pub max_files_per_scan: u64,
    /// Maximum embedded-signature candidates examined per artifact.
    pub max_embedded_candidates: u64,
    /// Maximum strings stored per artifact (counts remain exact).
    pub max_strings_per_artifact: u64,
    /// Maximum characters stored for a single string.
    pub max_string_length: u64,
    /// Maximum evidence records per case.
    pub max_evidence_records: u64,
    /// Maximum layer nodes per case (global recursion guard).
    pub max_layers_total: u64,
    /// Maximum bytes of artifact data held live at once (simultaneous parent
    /// and child buffers, decode buffers). Runtime-only: it is deliberately not
    /// serialized into `limits`, so V0.1.0/V0.1.1 report seals keep verifying.
    /// The analyzer records the applied budget and its peak in the report.
    #[serde(skip)]
    pub memory_budget_bytes: u64,
}

impl Default for AnalysisLimits {
    fn default() -> Self {
        Self {
            max_input_file_size: 256 * 1024 * 1024,
            max_single_artifact: 32 * 1024 * 1024,
            max_total_extracted: 256 * 1024 * 1024,
            max_archive_entries: 4096,
            max_depth: 6,
            max_compression_ratio: 200,
            max_files_per_scan: 2048,
            max_embedded_candidates: 16,
            max_strings_per_artifact: 2000,
            max_string_length: 512,
            max_evidence_records: 100_000,
            max_layers_total: 50_000,
            memory_budget_bytes: 512 * 1024 * 1024,
        }
    }
}

impl AnalysisLimits {
    /// Hard ceiling for nesting depth, independent of configuration.
    pub const HARD_MAX_DEPTH: u32 = 64;
    /// Hard ceiling for a single input file (4 GiB).
    pub const HARD_MAX_FILE_SIZE: u64 = 4 * 1024 * 1024 * 1024;

    /// Clamp every field into the safe envelope.
    ///
    /// This is the last line of defence: even a malformed config file or CLI
    /// override cannot request unlimited extraction.
    pub fn sanitized(mut self) -> Self {
        self.max_depth = self.max_depth.min(Self::HARD_MAX_DEPTH);
        self.max_input_file_size = self.max_input_file_size.clamp(1, Self::HARD_MAX_FILE_SIZE);
        self.max_single_artifact = self.max_single_artifact.clamp(1, self.max_input_file_size);
        self.max_total_extracted = self.max_total_extracted.max(1);
        self.max_archive_entries = self.max_archive_entries.max(1);
        self.max_compression_ratio = self.max_compression_ratio.max(1);
        self.max_files_per_scan = self.max_files_per_scan.max(1);
        self.max_embedded_candidates = self.max_embedded_candidates.min(1024);
        self.max_strings_per_artifact = self.max_strings_per_artifact.min(1_000_000);
        self.max_string_length = self.max_string_length.clamp(16, 16_384);
        self.max_evidence_records = self.max_evidence_records.max(1);
        self.max_layers_total = self.max_layers_total.clamp(1, 1_000_000);
        self.memory_budget_bytes = self.memory_budget_bytes.max(1);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane_and_ordered() {
        let limits = AnalysisLimits::default();
        assert!(limits.max_single_artifact <= limits.max_input_file_size);
        assert!(limits.max_total_extracted >= limits.max_single_artifact);
        assert!(limits.max_depth >= 1);
        assert_eq!(limits.clone().sanitized(), limits);
    }

    #[test]
    fn sanitize_clamps_hostile_values() {
        let hostile = AnalysisLimits {
            max_depth: u32::MAX,
            max_input_file_size: u64::MAX,
            max_single_artifact: u64::MAX,
            max_string_length: 0,
            ..AnalysisLimits::default()
        }
        .sanitized();
        assert_eq!(hostile.max_depth, AnalysisLimits::HARD_MAX_DEPTH);
        assert_eq!(
            hostile.max_input_file_size,
            AnalysisLimits::HARD_MAX_FILE_SIZE
        );
        assert!(hostile.max_single_artifact <= hostile.max_input_file_size);
        assert!(hostile.max_string_length >= 16);
    }

    #[test]
    fn deserializes_with_missing_fields() {
        let limits: AnalysisLimits = serde_json::from_str(r#"{"max_depth": 2}"#).unwrap();
        assert_eq!(limits.max_depth, 2);
        assert_eq!(
            limits.max_total_extracted,
            AnalysisLimits::default().max_total_extracted
        );
    }
}
