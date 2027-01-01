//! Explicit, sanitized resource limits for fingerprinting, comparison and
//! corpus search.
//!
//! Every operation clamps the configured limits into a hard envelope so a
//! hostile configuration or CLI value cannot request unbounded work.

use serde::{Deserialize, Serialize};

/// Resource envelope for all similarity operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SimilarityLimits {
    /// Maximum bytes read for one file.
    pub max_file_size: u64,
    /// Maximum cumulative bytes read in one corpus operation.
    pub max_total_bytes: u64,
    /// Maximum number of regular files indexed in one corpus.
    pub max_files: usize,
    /// Maximum section bytes fed to content-defined chunking per file.
    pub max_content_bytes_per_file: u64,
    /// Maximum retained content chunk fingerprints per file.
    pub max_content_chunks: usize,
    /// Maximum section records retained per file.
    pub max_sections: usize,
    /// Maximum imported/exported symbol names retained per file.
    pub max_symbols: usize,
    /// Maximum bytes retained for one normalized feature string.
    pub max_string_bytes: usize,
    /// Maximum shared/different features listed per list.
    pub max_explanation_features: usize,
    /// Maximum ranked results reported by corpus search.
    pub max_results: usize,
    /// Maximum candidate pairs evaluated by corpus search.
    pub max_candidate_pairs: usize,
    /// Wall-clock deadline for a corpus operation in milliseconds.
    pub timeout_ms: u64,
    /// Maximum directory recursion depth for corpus search.
    pub walk_depth: u32,
}

impl Default for SimilarityLimits {
    fn default() -> Self {
        Self {
            max_file_size: 64 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_files: 512,
            // V0.3.2: stream/chunk all valid section bytes up to the file-size
            // envelope instead of stopping at 1 MiB. The content pipeline is
            // incremental and bounded by max_content_chunks; files above the
            // envelope are explicitly reported as PARTIAL coverage.
            max_content_bytes_per_file: 64 * 1024 * 1024,
            // Default raised to the hard cap so the complete deduplicated
            // chunk set is retained for medium files; larger files remain
            // deterministic bottom-k SAMPLED and say so.
            max_content_chunks: 4096,
            max_sections: 256,
            max_symbols: 2048,
            max_string_bytes: 256,
            max_explanation_features: 32,
            max_results: 50,
            max_candidate_pairs: 50_000,
            timeout_ms: 60_000,
            walk_depth: 8,
        }
    }
}

impl SimilarityLimits {
    pub const HARD_MAX_FILE_SIZE: u64 = 256 * 1024 * 1024;
    pub const HARD_MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
    pub const HARD_MAX_FILES: usize = 4096;
    pub const HARD_MAX_CONTENT_BYTES_PER_FILE: u64 = 256 * 1024 * 1024;
    pub const HARD_MAX_CONTENT_CHUNKS: usize = 4096;
    pub const HARD_MAX_SECTIONS: usize = 1024;
    pub const HARD_MAX_SYMBOLS: usize = 16_384;
    pub const HARD_MAX_STRING_BYTES: usize = 1024;
    pub const HARD_MAX_EXPLANATION_FEATURES: usize = 256;
    pub const HARD_MAX_RESULTS: usize = 1000;
    pub const HARD_MAX_CANDIDATE_PAIRS: usize = 500_000;
    pub const HARD_MAX_TIMEOUT_MS: u64 = 600_000;
    pub const HARD_MAX_WALK_DEPTH: u32 = 32;

    /// Clamp every field into the documented hard envelope.
    pub fn sanitized(mut self) -> Self {
        self.max_file_size = self.max_file_size.clamp(1, Self::HARD_MAX_FILE_SIZE);
        self.max_total_bytes = self
            .max_total_bytes
            .clamp(self.max_file_size, Self::HARD_MAX_TOTAL_BYTES);
        self.max_files = self.max_files.clamp(1, Self::HARD_MAX_FILES);
        self.max_content_bytes_per_file = self
            .max_content_bytes_per_file
            .clamp(1, Self::HARD_MAX_CONTENT_BYTES_PER_FILE)
            .min(self.max_file_size);
        self.max_content_chunks = self
            .max_content_chunks
            .clamp(1, Self::HARD_MAX_CONTENT_CHUNKS);
        self.max_sections = self.max_sections.clamp(1, Self::HARD_MAX_SECTIONS);
        self.max_symbols = self.max_symbols.clamp(1, Self::HARD_MAX_SYMBOLS);
        self.max_string_bytes = self.max_string_bytes.clamp(16, Self::HARD_MAX_STRING_BYTES);
        self.max_explanation_features = self
            .max_explanation_features
            .clamp(1, Self::HARD_MAX_EXPLANATION_FEATURES);
        self.max_results = self.max_results.clamp(1, Self::HARD_MAX_RESULTS);
        self.max_candidate_pairs = self
            .max_candidate_pairs
            .clamp(1, Self::HARD_MAX_CANDIDATE_PAIRS);
        self.timeout_ms = self.timeout_ms.clamp(1, Self::HARD_MAX_TIMEOUT_MS);
        self.walk_depth = self.walk_depth.clamp(1, Self::HARD_MAX_WALK_DEPTH);
        self
    }

    /// Small limits for fuzzing and adversarial tests.
    pub fn fuzz_small() -> Self {
        Self {
            max_file_size: 128 * 1024,
            max_total_bytes: 256 * 1024,
            max_files: 8,
            max_content_bytes_per_file: 32 * 1024,
            max_content_chunks: 64,
            max_sections: 32,
            max_symbols: 128,
            max_string_bytes: 64,
            max_explanation_features: 8,
            max_results: 8,
            max_candidate_pairs: 32,
            timeout_ms: 5_000,
            walk_depth: 4,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_inside_the_hard_envelope() {
        let limits = SimilarityLimits::default();
        assert_eq!(limits.clone().sanitized(), limits);
    }

    #[test]
    fn hostile_values_are_clamped() {
        let limits = SimilarityLimits {
            max_file_size: u64::MAX,
            max_total_bytes: u64::MAX,
            max_files: usize::MAX,
            max_content_bytes_per_file: u64::MAX,
            max_content_chunks: usize::MAX,
            max_sections: usize::MAX,
            max_symbols: usize::MAX,
            max_string_bytes: usize::MAX,
            max_explanation_features: usize::MAX,
            max_results: usize::MAX,
            max_candidate_pairs: usize::MAX,
            timeout_ms: u64::MAX,
            walk_depth: u32::MAX,
        }
        .sanitized();
        assert_eq!(limits.max_file_size, SimilarityLimits::HARD_MAX_FILE_SIZE);
        assert_eq!(
            limits.max_total_bytes,
            SimilarityLimits::HARD_MAX_TOTAL_BYTES
        );
        assert_eq!(limits.max_files, SimilarityLimits::HARD_MAX_FILES);
        assert_eq!(
            limits.max_content_bytes_per_file,
            SimilarityLimits::HARD_MAX_CONTENT_BYTES_PER_FILE
        );
        assert_eq!(
            limits.max_content_chunks,
            SimilarityLimits::HARD_MAX_CONTENT_CHUNKS
        );
        assert_eq!(limits.max_sections, SimilarityLimits::HARD_MAX_SECTIONS);
        assert_eq!(limits.max_symbols, SimilarityLimits::HARD_MAX_SYMBOLS);
        assert_eq!(
            limits.max_string_bytes,
            SimilarityLimits::HARD_MAX_STRING_BYTES
        );
        assert_eq!(
            limits.max_explanation_features,
            SimilarityLimits::HARD_MAX_EXPLANATION_FEATURES
        );
        assert_eq!(limits.max_results, SimilarityLimits::HARD_MAX_RESULTS);
        assert_eq!(
            limits.max_candidate_pairs,
            SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS
        );
        assert_eq!(limits.timeout_ms, SimilarityLimits::HARD_MAX_TIMEOUT_MS);
        assert_eq!(limits.walk_depth, SimilarityLimits::HARD_MAX_WALK_DEPTH);
    }

    #[test]
    fn total_bytes_is_at_least_one_file() {
        let limits = SimilarityLimits {
            max_file_size: 1024,
            max_total_bytes: 10,
            ..SimilarityLimits::default()
        }
        .sanitized();
        assert_eq!(limits.max_total_bytes, 1024);
    }

    #[test]
    fn deserializes_with_missing_fields() {
        let limits: SimilarityLimits = serde_json::from_str(r#"{"max_files": 4}"#).unwrap();
        assert_eq!(limits.max_files, 4);
        assert_eq!(
            limits.max_file_size,
            SimilarityLimits::default().max_file_size
        );
    }
}
