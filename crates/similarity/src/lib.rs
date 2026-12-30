//! LayerTrace Binary Similarity Intelligence Engine.
//!
//! This crate extracts an exact byte-identity fingerprint (SHA-256 + size)
//! and a separate, explainable structural fingerprint from PE, ELF and Mach-O
//! files using the existing bounded parsers. Pairwise comparison reports
//! component scores, shared/different features, unavailable features and
//! versions. Corpus search uses bounded candidate filtering and deterministic
//! ranking. Results can be attached to the existing Investigation Graph via
//! `layertrace_investigation_graph::GraphBuilder::build_with_similarity_facts`
//! without changing graph schema, node types or relationship types.

pub mod compare;
pub mod corpus;
pub mod error;
pub mod fingerprint;
pub mod graph;
pub mod limits;
pub mod memory;
pub mod normalize;
pub mod similarity;
pub mod snapshot;
pub mod synthetic;

pub use compare::{
    ArtifactIdentity, COMPARISON_SCHEMA_VERSION, ComparisonContentCoverage, ComparisonStatus,
    ExactIdentityResult, PairwiseComparison, availability_signature, compare_files,
    compare_fingerprints, compare_validated_fingerprints, format_score, validate_comparison,
};
pub use corpus::{
    CANDIDATE_FILTER_VERSION, CANDIDATE_FILTER_VERSION_V2, CANDIDATE_FILTER_VERSION_V3,
    COMPLETE_ENUMERATION_VERSION, CORPUS_SCHEMA_VERSION, CURSOR_VERSION,
    CandidateSelectionOutcome, CorpusCursor, CorpusEntry, CorpusMatch, CorpusSearchEnvelope,
    CorpusSearchOptions, CorpusSearchResult, CorpusSkippedEntry,
    DEFAULT_CANDIDATE_WORK_BUDGET, PairReference, SEARCH_ACCOUNTING_SCHEMA_VERSION, SearchMode,
    SearchPagination, decode_cursor_token, encode_cursor, search_corpus, search_corpus_page,
    select_candidate_pairs, select_candidate_pairs_v2, select_candidate_pairs_v3,
    select_candidate_pairs_v4, select_candidate_pairs_v4_with_work_budget,
    validate_corpus_result,
};
pub use error::SimilarityError;
pub use fingerprint::{
    ByteRange, CONTENT_COVERAGE_MODEL_VERSION, CONTENT_SAMPLING_POLICY, ContentCoverage,
    ExactIdentity, FINGERPRINT_SCHEMA_VERSION, FINGERPRINT_VERSION, Fingerprint, FingerprintInput,
    LEGACY_FINGERPRINT_VERSION, MAX_UNEXAMINED_RANGES_RETAINED, NormalizedFingerprint,
    NormalizedMetadata, NormalizedSection, NormalizationRecord, ParserStatus, RawExport,
    RawFingerprint, RawFileMetadata, RawSection, SUPPORTED_FINGERPRINT_VERSIONS,
    fingerprint_bytes, fingerprint_file, is_supported_fingerprint_version, read_bounded_bytes,
    validate_fingerprint,
};
pub use graph::{build_comparison_graph, build_corpus_graph};
pub use limits::SimilarityLimits;
pub use memory::{
    DEFAULT_CORPUS_MEMORY_BUDGET_BYTES, HARD_MAX_CORPUS_MEMORY_BUDGET_BYTES,
    MEMORY_ACCOUNTING_MODEL_VERSION, MemoryBudget,
};
pub use normalize::NORMALIZATION_VERSION;
pub use similarity::{
    COMPONENT_NAMES, COMPONENT_WEIGHTS_MICROS, ComponentScore, SIMILARITY_ALGORITHM_VERSION,
};
pub use snapshot::{
    DEFAULT_SNAPSHOT_MAX_AGE_MS, DEFAULT_SNAPSHOT_MAX_BYTES, HARD_MAX_SNAPSHOT_BYTES,
    HARD_MAX_SNAPSHOT_MAX_AGE_MS, SNAPSHOT_FILE_SCHEMA_VERSION, SNAPSHOT_HEADER_BYTES,
    SNAPSHOT_PAYLOAD_SCHEMA_VERSION, SnapshotOptions, validate_snapshot_file_bytes,
    validate_snapshot_payload_bytes,
};

use layertrace_investigation_graph::{GraphLimits, InvestigationGraph};
use serde::Serialize;

/// A parsed and validated result document accepted by `similarity report`.
#[derive(Debug, Clone, PartialEq)]
pub enum ResultDocument {
    Comparison(PairwiseComparison),
    Corpus(CorpusSearchResult),
}

impl ResultDocument {
    pub fn schema_version(&self) -> &'static str {
        match self {
            Self::Comparison(_) => COMPARISON_SCHEMA_VERSION,
            Self::Corpus(_) => CORPUS_SCHEMA_VERSION,
        }
    }
}

/// Serialize any similarity result as deterministic pretty JSON.
pub fn to_json_pretty<T: Serialize>(value: &T) -> Result<String, SimilarityError> {
    Ok(serde_json::to_string_pretty(value)?)
}

/// Parse and validate a saved comparison or corpus result document.
pub fn parse_result_document(text: &str) -> Result<ResultDocument, SimilarityError> {
    let value: serde_json::Value = serde_json::from_str(text)?;
    let schema = value
        .get("schema_version")
        .and_then(|entry| entry.as_str())
        .ok_or_else(|| {
            SimilarityError::InvalidResult(
                "result document has no string schema_version".to_string(),
            )
        })?;
    match schema {
        COMPARISON_SCHEMA_VERSION => {
            let comparison: PairwiseComparison = serde_json::from_value(value)?;
            validate_comparison(&comparison)?;
            Ok(ResultDocument::Comparison(comparison))
        }
        CORPUS_SCHEMA_VERSION => {
            let corpus: CorpusSearchResult = serde_json::from_value(value)?;
            validate_corpus_result(&corpus)?;
            Ok(ResultDocument::Corpus(corpus))
        }
        other => Err(SimilarityError::InvalidResult(format!(
            "unsupported result schema_version '{other}'"
        ))),
    }
}

/// Build the deterministic Evidence Graph for a parsed result document.
pub fn build_result_graph(
    document: &ResultDocument,
    limits: &GraphLimits,
) -> Result<InvestigationGraph, SimilarityError> {
    match document {
        ResultDocument::Comparison(comparison) => build_comparison_graph(comparison, limits),
        ResultDocument::Corpus(corpus) => build_corpus_graph(corpus, limits),
    }
}
