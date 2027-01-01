//! Integrity-verified reusable corpus index snapshots (V0.3.3).
//!
//! A snapshot stores only derived fingerprints, candidate tokens, structural
//! profiles and corpus observations. It never stores original executable bytes
//! and the engine never executes or imports anything from a snapshot.
//!
//! Snapshot files are treated as untrusted input:
//! - fixed 256-byte header carries schema, creation time, payload length and
//!   payload SHA-256;
//! - file size and declared payload length are validated before payload
//!   allocation;
//! - the payload digest is verified before JSON deserialization;
//! - every cached fingerprint is structurally validated, token/profile/
//!   incomplete-surface metadata is re-derived and checked, and all version,
//!   normalization, algorithm, candidate-filter and index-limit bindings must
//!   match the current engine;
//! - stored relative paths are validated as relative labels and are never used
//!   to open files (corpus files are only enumerated from the requested root);
//! - writes go to a fresh temporary file in the snapshot directory and are
//!   atomically renamed only after the previous file was validated as an
//!   engine snapshot when replacement is explicitly allowed.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use layertrace_core::sha256_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::corpus::{
    CANDIDATE_FILTER_PROFILE_VERSION, CANDIDATE_FILTER_VERSION, CorpusEntry, CorpusSkippedEntry,
    SEARCH_ACCOUNTING_SCHEMA_VERSION,
};
use crate::error::SimilarityError;
use crate::fingerprint::{
    CONTENT_COVERAGE_MODEL_VERSION, CONTENT_SAMPLING_POLICY, FINGERPRINT_SCHEMA_VERSION,
    FINGERPRINT_VERSION, Fingerprint, validate_fingerprint,
};
use crate::limits::SimilarityLimits;
use crate::memory::{MemoryBudget, serialized_size_bytes, token_set_estimate_bytes};
use crate::normalize::{NORMALIZATION_VERSION, domain_digest};
use crate::similarity::{SIMILARITY_ALGORITHM_VERSION, feature_tokens};

pub const SNAPSHOT_FILE_SCHEMA_VERSION: &str = "layertrace.similarity.snapshot-file.v1";
pub const SNAPSHOT_PAYLOAD_SCHEMA_VERSION: &str = "layertrace.similarity.snapshot-payload.v1";
pub const SNAPSHOT_QUERY_IDENTITY_CONTRACT: &str = "layertrace.similarity.cursor.query.v1";
pub const SNAPSHOT_HEADER_BYTES: usize = 256;
pub const DEFAULT_SNAPSHOT_MAX_BYTES: u64 = 128 * 1024 * 1024;
pub const HARD_MAX_SNAPSHOT_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_SNAPSHOT_MAX_AGE_MS: u64 = 24 * 60 * 60 * 1000;
pub const HARD_MAX_SNAPSHOT_MAX_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1000;

const MAX_SNAPSHOT_PATH_BYTES: usize = 4096;
const MAX_SKIPPED_SAMPLE: usize = 32;
const SNAPSHOT_TEMP_PREFIX: &str = ".layertrace-snapshot-v1-";
const SNAPSHOT_TEMP_MARKER: &str = ".tmp-";
const VERIFY_BLOCK_BYTES: usize = 64 * 1024;
const SERIALIZE_BUFFER_BYTES: u64 = 64 * 1024;
const CLOCK_SKEW_TOLERANCE_MS: u64 = 5 * 60 * 1000;
const MAX_WALK_SKIPPED_SAMPLE: usize = 32;

/// Options for the reusable snapshot/cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotOptions {
    pub directory: PathBuf,
    pub max_age_ms: u64,
    pub max_bytes: u64,
    /// Explicitly allow replacing a previously validated engine snapshot
    /// (including rebuilding it after `StaleSnapshot`). Corrupt/incompatible
    /// snapshots are still rejected and never overwritten.
    pub refresh: bool,
}

impl SnapshotOptions {
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            max_age_ms: DEFAULT_SNAPSHOT_MAX_AGE_MS,
            max_bytes: DEFAULT_SNAPSHOT_MAX_BYTES,
            refresh: false,
        }
    }

    pub fn sanitized(mut self) -> Self {
        self.max_age_ms = self.max_age_ms.clamp(1, HARD_MAX_SNAPSHOT_MAX_AGE_MS);
        self.max_bytes = self.max_bytes.clamp(1, HARD_MAX_SNAPSHOT_BYTES);
        self
    }
}

/// One walked regular file record. `skip_reason == None` means the file is in
/// `indexed` at `indexed_index`; otherwise it was excluded by the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SnapshotFileRecord {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub skip_reason: Option<String>,
    pub indexed_index: Option<usize>,
}

/// Cached indexed file: entry identity + revalidated fingerprint + derived
/// candidate-filter metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct SnapshotIndexEntry {
    pub entry: CorpusEntry,
    pub fingerprint: Fingerprint,
    pub tokens_v2: BTreeSet<String>,
    pub profile_key: String,
    pub incomplete_surface: bool,
}

/// Snapshot payload persisted after the fixed header.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct SnapshotPayload {
    pub payload_schema_version: String,
    pub snapshot_id: String,
    pub corpus_key: String,
    pub created_unix_ms: u64,
    pub fingerprint_version: String,
    pub fingerprint_schema_version: String,
    pub normalization_version: String,
    pub algorithm_version: String,
    pub candidate_filter_version: String,
    pub candidate_filter_profile_version: String,
    pub content_coverage_model_version: String,
    pub content_sampling_policy: String,
    pub query_identity_contract: String,
    pub accounting_version: String,
    pub index_limits_sha256: String,
    pub files: Vec<SnapshotFileRecord>,
    pub indexed: Vec<SnapshotIndexEntry>,
    pub walk_skipped_count: usize,
    pub walk_skipped_sample: Vec<CorpusSkippedEntry>,
    pub skipped_count: usize,
    pub skipped_sample: Vec<CorpusSkippedEntry>,
}

#[derive(Serialize)]
struct SnapshotPayloadWrite<'a> {
    payload_schema_version: &'a str,
    snapshot_id: &'a str,
    corpus_key: &'a str,
    created_unix_ms: u64,
    fingerprint_version: &'a str,
    fingerprint_schema_version: &'a str,
    normalization_version: &'a str,
    algorithm_version: &'a str,
    candidate_filter_version: &'a str,
    candidate_filter_profile_version: &'a str,
    content_coverage_model_version: &'a str,
    content_sampling_policy: &'a str,
    query_identity_contract: &'a str,
    accounting_version: &'a str,
    index_limits_sha256: &'a str,
    files: &'a [SnapshotFileRecord],
    indexed: &'a [SnapshotIndexEntry],
    walk_skipped_count: usize,
    walk_skipped_sample: &'a [CorpusSkippedEntry],
    skipped_count: usize,
    skipped_sample: &'a [CorpusSkippedEntry],
}

pub(crate) struct SnapshotWriteData<'a> {
    pub snapshot_id: &'a str,
    pub corpus_key: &'a str,
    pub created_unix_ms: u64,
    pub limits: &'a SimilarityLimits,
    pub files: &'a [SnapshotFileRecord],
    pub indexed: &'a [SnapshotIndexEntry],
    pub walk_skipped_count: usize,
    pub walk_skipped_sample: &'a [CorpusSkippedEntry],
    pub skipped_count: usize,
    pub skipped_sample: &'a [CorpusSkippedEntry],
}

#[derive(Debug, Clone)]
pub(crate) struct LoadedSnapshot {
    pub payload: SnapshotPayload,
    /// Charged retained-index estimate held in the caller's budget.
    pub retained_charge: u64,
    pub file_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SnapshotHeader {
    pub created_unix_ms: u64,
    pub payload_len: u64,
    pub payload_sha256: String,
}

pub(crate) struct StreamHashOutcome {
    pub bytes_read: u64,
    pub sha256: String,
}

#[derive(Serialize)]
struct IndexLimitsBinding<'a> {
    model: &'static str,
    max_file_size: u64,
    max_total_bytes: u64,
    max_files: usize,
    max_content_bytes_per_file: u64,
    max_content_chunks: usize,
    max_sections: usize,
    max_symbols: usize,
    max_string_bytes: usize,
    max_explanation_features: usize,
    walk_depth: u32,
    fingerprint_version: &'a str,
    normalization_version: &'a str,
    algorithm_version: &'a str,
    candidate_filter_version: &'a str,
    candidate_filter_profile_version: &'a str,
}

/// Digest binding the snapshot to all index-affecting limits and versions.
/// Display/page size, pair batch cap and wall-clock timeout do not alter the
/// index and are deliberately excluded (but still bind cursor query identity).
pub(crate) fn index_limits_digest(limits: &SimilarityLimits) -> String {
    let binding = IndexLimitsBinding {
        model: "layertrace.similarity.snapshot-index-binding.v1",
        max_file_size: limits.max_file_size,
        max_total_bytes: limits.max_total_bytes,
        max_files: limits.max_files,
        max_content_bytes_per_file: limits.max_content_bytes_per_file,
        max_content_chunks: limits.max_content_chunks,
        max_sections: limits.max_sections,
        max_symbols: limits.max_symbols,
        max_string_bytes: limits.max_string_bytes,
        max_explanation_features: limits.max_explanation_features,
        walk_depth: limits.walk_depth,
        fingerprint_version: FINGERPRINT_VERSION,
        normalization_version: NORMALIZATION_VERSION,
        algorithm_version: SIMILARITY_ALGORITHM_VERSION,
        candidate_filter_version: CANDIDATE_FILTER_VERSION,
        candidate_filter_profile_version: CANDIDATE_FILTER_PROFILE_VERSION,
    };
    let json = serde_json::to_string(&binding).unwrap_or_default();
    domain_digest(
        "layertrace.similarity.snapshot.index-binding.v1",
        json.as_bytes(),
    )
}

/// Stable key for the canonical corpus root path.
pub(crate) fn corpus_key(root: &Path) -> Result<String, SimilarityError> {
    let canonical = fs::canonicalize(root).map_err(|source| SimilarityError::Io {
        path: root.display().to_string(),
        source,
    })?;
    let label = canonical.to_string_lossy();
    Ok(domain_digest(
        "layertrace.similarity.snapshot.corpus-key.v1",
        label.as_bytes(),
    ))
}

pub(crate) fn snapshot_file_name(corpus_key: &str) -> String {
    format!("layertrace-snapshot-v1-{corpus_key}.ltsnap")
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

fn check_deadline(started: Instant, timeout_ms: u64, stage: &str) -> Result<(), SimilarityError> {
    let elapsed = elapsed_ms(started);
    if elapsed >= timeout_ms {
        return Err(SimilarityError::Timeout {
            elapsed_ms: elapsed,
            limit_ms: timeout_ms,
        });
    }
    let _ = stage;
    Ok(())
}

fn invalid(message: impl Into<String>) -> SimilarityError {
    SimilarityError::InvalidSnapshot(message.into())
}

/// Parse and validate the fixed 256-byte snapshot header.
pub(crate) fn parse_snapshot_header(header: &[u8]) -> Result<SnapshotHeader, SimilarityError> {
    if header.len() != SNAPSHOT_HEADER_BYTES {
        return Err(invalid("snapshot header is not exactly 256 bytes"));
    }
    if header[SNAPSHOT_HEADER_BYTES - 1] != b'\n' {
        return Err(invalid("snapshot header terminator is missing"));
    }
    let body = &header[..SNAPSHOT_HEADER_BYTES - 1];
    let trimmed = match body.iter().rposition(|byte| *byte != b' ') {
        Some(end) => &body[..=end],
        None => &body[..0],
    };
    let text = std::str::from_utf8(trimmed)
        .map_err(|_| invalid("snapshot header is not valid ASCII/UTF-8"))?;
    if text.contains('\n') || text.contains('\r') {
        return Err(invalid("snapshot header contains an embedded line break"));
    }
    let mut parts = text.split('\t');
    let schema = parts.next().unwrap_or("");
    let created = parts.next().unwrap_or("");
    let length = parts.next().unwrap_or("");
    let digest = parts.next().unwrap_or("");
    if parts.next().is_some()
        || schema != SNAPSHOT_FILE_SCHEMA_VERSION
        || created.is_empty()
        || length.is_empty()
        || digest.len() != 64
    {
        return Err(invalid(
            "snapshot header does not match layertrace.similarity.snapshot-file.v1",
        ));
    }
    let parse_decimal = |value: &str| -> Result<u64, SimilarityError> {
        if !value.bytes().all(|byte| byte.is_ascii_digit())
            || (value.len() > 1 && value.starts_with('0'))
        {
            return Err(invalid("snapshot header integer is not canonical decimal"));
        }
        value
            .parse::<u64>()
            .map_err(|_| invalid("snapshot header integer is out of range"))
    };
    let created_unix_ms = parse_decimal(created)?;
    let payload_len = parse_decimal(length)?;
    if created_unix_ms == 0 || !is_lower_hex_sha256(digest) {
        return Err(invalid(
            "snapshot header timestamp or SHA-256 field is not canonical",
        ));
    }
    Ok(SnapshotHeader {
        created_unix_ms,
        payload_len,
        payload_sha256: digest.to_string(),
    })
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_relative_path(path: &str, what: &str) -> Result<(), SimilarityError> {
    if path.is_empty()
        || path.len() > MAX_SNAPSHOT_PATH_BYTES
        || path.starts_with('/')
        || path.contains('\\')
        || path.chars().any(|ch| ch.is_control())
    {
        return Err(invalid(format!("{what} contains an invalid path label")));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(invalid(format!(
                "{what} contains a traversal or empty path component"
            )));
        }
    }
    Ok(())
}

fn validate_skipped_entry(entry: &CorpusSkippedEntry, what: &str) -> Result<(), SimilarityError> {
    validate_relative_path(&entry.path, what)?;
    if entry.reason.is_empty()
        || entry.reason.len() > 64
        || entry.reason.chars().any(|ch| ch.is_control())
    {
        return Err(invalid(format!("{what} contains an invalid skip reason")));
    }
    Ok(())
}

fn derive_incomplete_surface(fingerprint: &Fingerprint) -> bool {
    let unavailable_feature_note = fingerprint.parser.notes.iter().any(|note| {
        note == "sections_truncated"
            || note == "imports_truncated"
            || note == "symbols_truncated"
            || note == "mach_o_import_functions_not_parsed"
            || note == "mach_o_exports_not_parsed"
    });
    let incomplete_content_coverage = fingerprint
        .normalized
        .content_coverage
        .as_ref()
        .is_some_and(|coverage| coverage.status == "SAMPLED" || coverage.status == "PARTIAL");
    unavailable_feature_note || incomplete_content_coverage
}

fn validate_cached_index_entry(
    record: &SnapshotFileRecord,
    item: &SnapshotIndexEntry,
    limits: Option<&SimilarityLimits>,
) -> Result<(), SimilarityError> {
    let entry = &item.entry;
    let fingerprint = &item.fingerprint;
    if entry.path != record.path
        || Some(entry.sha256.clone()) != record.sha256
        || entry.size_bytes != record.size_bytes
        || entry.format != fingerprint.parser.format
        || entry.sha256 != fingerprint.exact_identity.sha256
        || entry.size_bytes != fingerprint.exact_identity.size_bytes
        || entry.normalized_fingerprint_sha256 != fingerprint.normalized_fingerprint_sha256
    {
        return Err(invalid(
            "snapshot indexed entry identity disagrees with its file record/fingerprint",
        ));
    }
    // Cross-check identity/status fields that are not covered by the raw and
    // normalized fingerprint digests. Fingerprint answer paths are bounded
    // labels; derive the exact expected label from the validated limit.
    if fingerprint.input.sha256 != entry.sha256
        || fingerprint.input.size_bytes != entry.size_bytes
        || fingerprint.raw.file_metadata.file_size != entry.size_bytes
        || fingerprint.parser.status != "parsed"
        || fingerprint.raw.file_metadata.format != entry.format
        || fingerprint.normalized.metadata.format != entry.format
    {
        return Err(invalid(
            "snapshot cached fingerprint input/parser identity disagrees with its entry",
        ));
    }
    let label_is_consistent = if let Some(limits) = limits {
        let effective = limits.clone().sanitized();
        let label_budget = effective
            .max_string_bytes
            .saturating_mul(4)
            .clamp(256, 2048);
        let (expected_label, _) = crate::normalize::bound_string(&record.path, label_budget);
        fingerprint.input.path == expected_label
    } else {
        // Pure payload validation has no operation limits: accept the exact
        // relative label or a deterministic bounded truncation of it.
        let label = &fingerprint.input.path;
        !label.is_empty()
            && label.len() <= 2048
            && !label.chars().any(|ch| ch.is_control())
            && (label == &record.path
                || (record.path.len() > 256
                    && label.len() >= 256
                    && crate::normalize::bound_string(&record.path, label.len()).0 == *label))
    };
    if !label_is_consistent {
        return Err(invalid(
            "snapshot cached fingerprint input path label is inconsistent with its file record",
        ));
    }
    if fingerprint.fingerprint_version != FINGERPRINT_VERSION
        || fingerprint.schema_version != FINGERPRINT_SCHEMA_VERSION
    {
        return Err(invalid(
            "snapshot cached fingerprint version is not the current snapshot version",
        ));
    }
    validate_fingerprint(fingerprint)
        .map_err(|error| invalid(format!("snapshot cached fingerprint invalid: {error}")))?;
    // Re-derive candidate metadata from the validated fingerprint so a stale
    // or poisoned cache cannot silently alter the candidate basis.
    let tokens = feature_tokens(&fingerprint.normalized);
    let expected_tokens = tokens.candidate_tokens_v2();
    let expected_profile = tokens.candidate_profile_key();
    let expected_incomplete = derive_incomplete_surface(fingerprint);
    if expected_tokens != item.tokens_v2
        || expected_profile != item.profile_key
        || expected_incomplete != item.incomplete_surface
    {
        return Err(invalid(
            "snapshot candidate tokens/profile/incomplete-surface metadata is inconsistent",
        ));
    }
    if item.profile_key.len() != 64 || !is_lower_hex_sha256(&item.profile_key) {
        return Err(invalid(
            "snapshot candidate profile key is not canonical SHA-256",
        ));
    }
    Ok(())
}

fn validate_snapshot_payload_internal(
    payload: &SnapshotPayload,
    expected_corpus_key: Option<&str>,
    limits: Option<&SimilarityLimits>,
) -> Result<(), SimilarityError> {
    if payload.payload_schema_version != SNAPSHOT_PAYLOAD_SCHEMA_VERSION {
        return Err(invalid("snapshot payload schema version is not supported"));
    }
    if !is_lower_hex_sha256(&payload.snapshot_id)
        || !is_lower_hex_sha256(&payload.corpus_key)
        || !is_lower_hex_sha256(&payload.index_limits_sha256)
    {
        return Err(invalid(
            "snapshot identity/corpus/binding digest is not canonical SHA-256",
        ));
    }
    if payload.created_unix_ms == 0 {
        return Err(invalid("snapshot creation timestamp is missing"));
    }
    if payload.fingerprint_version != FINGERPRINT_VERSION
        || payload.fingerprint_schema_version != FINGERPRINT_SCHEMA_VERSION
        || payload.normalization_version != NORMALIZATION_VERSION
        || payload.algorithm_version != SIMILARITY_ALGORITHM_VERSION
        || payload.candidate_filter_version != CANDIDATE_FILTER_VERSION
        || payload.candidate_filter_profile_version != CANDIDATE_FILTER_PROFILE_VERSION
        || payload.content_coverage_model_version != CONTENT_COVERAGE_MODEL_VERSION
        || payload.content_sampling_policy != CONTENT_SAMPLING_POLICY
        || payload.query_identity_contract != SNAPSHOT_QUERY_IDENTITY_CONTRACT
        || payload.accounting_version != SEARCH_ACCOUNTING_SCHEMA_VERSION
    {
        return Err(invalid(
            "snapshot engine/fingerprint/normalization/filter/query binding version mismatch",
        ));
    }
    if let Some(expected) = expected_corpus_key {
        if payload.corpus_key != expected {
            return Err(invalid(
                "snapshot corpus-root binding does not match the requested corpus",
            ));
        }
    }
    if let Some(limits) = limits {
        let effective = limits.clone().sanitized();
        if payload.index_limits_sha256 != index_limits_digest(&effective) {
            return Err(invalid(
                "snapshot index-affecting limits binding does not match the current operation",
            ));
        }
        if payload.files.len() > effective.max_files
            || payload.indexed.len() > effective.max_files
            || payload.walk_skipped_count
                > effective.max_files.saturating_mul(16).saturating_add(256)
        {
            return Err(invalid(
                "snapshot file counts exceed the sanitized operation limits",
            ));
        }
    }
    if payload.walk_skipped_sample.len() > MAX_WALK_SKIPPED_SAMPLE
        || payload.skipped_sample.len() > MAX_SKIPPED_SAMPLE
        || payload.walk_skipped_count < payload.walk_skipped_sample.len()
    {
        return Err(invalid(
            "snapshot skipped sample exceeds its bound or accounting",
        ));
    }
    for skipped in payload
        .walk_skipped_sample
        .iter()
        .chain(payload.skipped_sample.iter())
    {
        validate_skipped_entry(skipped, "snapshot skipped entry")?;
    }

    let mut previous_path: Option<&str> = None;
    let mut expected_index = 0usize;
    let mut added_skipped = 0usize;
    let mut rebuilt_skipped_sample: Vec<CorpusSkippedEntry> = payload.walk_skipped_sample.clone();
    for record in &payload.files {
        validate_relative_path(&record.path, "snapshot file record")?;
        if let Some(previous) = previous_path {
            if previous > record.path.as_str() {
                return Err(invalid(
                    "snapshot file records are not sorted by relative path",
                ));
            }
        }
        previous_path = Some(record.path.as_str());
        match &record.skip_reason {
            None => {
                if record.indexed_index != Some(expected_index) {
                    return Err(invalid(
                        "snapshot indexed file index does not match sequential indexed order",
                    ));
                }
                let Some(indexed) = payload.indexed.get(expected_index) else {
                    return Err(invalid(
                        "snapshot indexed file references a missing indexed entry",
                    ));
                };
                let Some(sha) = record.sha256.as_deref() else {
                    return Err(invalid("snapshot indexed file record is missing SHA-256"));
                };
                if !is_lower_hex_sha256(sha) {
                    return Err(invalid(
                        "snapshot indexed file SHA-256 is not canonical lowercase hex",
                    ));
                }
                validate_cached_index_entry(record, indexed, limits)?;
                if let Some(limits) = limits {
                    let effective = limits.clone().sanitized();
                    if record.size_bytes > effective.max_file_size {
                        return Err(invalid(
                            "snapshot indexed file exceeds the configured per-file size limit",
                        ));
                    }
                }
                expected_index += 1;
            }
            Some(reason) => {
                if record.indexed_index.is_some() {
                    return Err(invalid(
                        "snapshot skipped file record must not reference an indexed entry",
                    ));
                }
                if !matches!(
                    reason.as_str(),
                    "FILE_TOO_LARGE" | "UNSUPPORTED_FORMAT" | "MALFORMED_BINARY"
                ) {
                    return Err(invalid(
                        "snapshot per-file skip reason is not a recognized engine reason",
                    ));
                }
                added_skipped = added_skipped.saturating_add(1);
                if rebuilt_skipped_sample.len() < MAX_SKIPPED_SAMPLE {
                    rebuilt_skipped_sample.push(CorpusSkippedEntry {
                        path: record.path.clone(),
                        reason: reason.clone(),
                    });
                }
                match reason.as_str() {
                    "FILE_TOO_LARGE" => {
                        if record.sha256.is_some() {
                            return Err(invalid(
                                "snapshot too-large skip record must not claim a content hash",
                            ));
                        }
                        if let Some(limits) = limits {
                            let effective = limits.clone().sanitized();
                            if record.size_bytes <= effective.max_file_size {
                                return Err(invalid(
                                    "snapshot too-large skip recorded a file within the size limit",
                                ));
                            }
                        }
                    }
                    _ => {
                        let Some(sha) = record.sha256.as_deref() else {
                            return Err(invalid(
                                "snapshot parser-skipped file record is missing SHA-256",
                            ));
                        };
                        if !is_lower_hex_sha256(sha) {
                            return Err(invalid(
                                "snapshot parser-skipped file SHA-256 is not canonical lowercase hex",
                            ));
                        }
                        if let Some(limits) = limits {
                            let effective = limits.clone().sanitized();
                            if record.size_bytes > effective.max_file_size {
                                return Err(invalid(
                                    "snapshot parser-skipped file exceeds the configured size limit",
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    if expected_index != payload.indexed.len() {
        return Err(invalid(
            "snapshot indexed file records do not cover every cached entry",
        ));
    }
    if payload.skipped_count != payload.walk_skipped_count.saturating_add(added_skipped)
        || payload.skipped_sample != rebuilt_skipped_sample
    {
        return Err(invalid(
            "snapshot skipped-count/sample accounting is inconsistent with file records",
        ));
    }
    if payload.snapshot_id != expected_snapshot_identity(payload) {
        return Err(invalid(
            "snapshot_id does not match the snapshot file/index records",
        ));
    }
    Ok(())
}

/// Recompute the V0.3.2 corpus snapshot identity from persisted records.
/// This must match `corpus::snapshot_identity` byte-for-byte.
fn expected_snapshot_identity(payload: &SnapshotPayload) -> String {
    let mut material = String::from("layertrace.similarity.snapshot.v2\n");
    for record in &payload.files {
        material.push_str(&format!("W|{}|{}\n", record.path, record.size_bytes));
    }
    for item in &payload.indexed {
        material.push_str(&format!(
            "E|{}|{}|{}|{}|{}|{}\n",
            item.entry.path,
            item.entry.sha256,
            item.entry.size_bytes,
            item.entry.format,
            item.fingerprint.raw_fingerprint_sha256,
            item.entry.normalized_fingerprint_sha256
        ));
    }
    material.push_str(&format!("SKIPPED_COUNT|{}\n", payload.skipped_count));
    for skipped in &payload.skipped_sample {
        material.push_str(&format!("S|{}|{}\n", skipped.path, skipped.reason));
    }
    domain_digest("layertrace.similarity.snapshot.v2", material.as_bytes())
}

/// Validate a deserialized snapshot payload (pure, in-memory; used by fuzzing
/// and by snapshot loading after header/payload integrity checks).
pub fn validate_snapshot_payload_bytes(
    bytes: &[u8],
    max_bytes: u64,
) -> Result<(), SimilarityError> {
    let bound = max_bytes.min(HARD_MAX_SNAPSHOT_BYTES);
    if bytes.len() as u64 > bound {
        return Err(SimilarityError::LimitExceeded {
            what: "snapshot_payload_bytes".to_string(),
            actual: bytes.len() as u64,
            limit: bound,
        });
    }
    let payload: SnapshotPayload =
        serde_json::from_slice(bytes).map_err(|_| invalid("snapshot payload JSON is malformed"))?;
    validate_snapshot_payload_internal(&payload, None, None)
}

/// Validate a complete in-memory snapshot file (fixed header + JSON payload).
/// This exercises the same header/size/hash/semantic checks as the file
/// loader without filesystem access (used by fuzz targets).
pub fn validate_snapshot_file_bytes(bytes: &[u8], max_bytes: u64) -> Result<(), SimilarityError> {
    let bound = max_bytes.min(HARD_MAX_SNAPSHOT_BYTES);
    if bytes.len() as u64 > bound {
        return Err(SimilarityError::LimitExceeded {
            what: "snapshot_max_bytes".to_string(),
            actual: bytes.len() as u64,
            limit: bound,
        });
    }
    if bytes.len() < SNAPSHOT_HEADER_BYTES {
        return Err(invalid("snapshot file is shorter than its fixed header"));
    }
    let header = parse_snapshot_header(&bytes[..SNAPSHOT_HEADER_BYTES])?;
    let payload_bytes = &bytes[SNAPSHOT_HEADER_BYTES..];
    if payload_bytes.len() as u64 != header.payload_len {
        return Err(invalid(
            "snapshot payload length disagrees with the declared header length",
        ));
    }
    let actual_digest = sha256_hex(payload_bytes);
    if actual_digest != header.payload_sha256 {
        return Err(invalid("snapshot payload SHA-256 disagrees with header"));
    }
    let payload: SnapshotPayload = serde_json::from_slice(payload_bytes)
        .map_err(|_| invalid("snapshot payload JSON is malformed"))?;
    if payload.created_unix_ms != header.created_unix_ms {
        return Err(invalid(
            "snapshot header and payload creation timestamps disagree",
        ));
    }
    validate_snapshot_payload_internal(&payload, None, None)
}

/// Accounted retained-size estimate for one cached indexed entry.
pub(crate) fn estimate_snapshot_index_entry_bytes(item: &SnapshotIndexEntry) -> u64 {
    let fingerprint = serialized_size_bytes(&item.fingerprint);
    let entry = serialized_size_bytes(&item.entry);
    let tokens = token_set_estimate_bytes(&item.tokens_v2);
    fingerprint
        .saturating_add(entry)
        .saturating_add(tokens)
        .saturating_add(item.profile_key.len() as u64)
        .saturating_add(512)
}

fn estimate_payload_retained_bytes(payload: &SnapshotPayload) -> u64 {
    let mut total = 1024u64;
    for file in &payload.files {
        total = total
            .saturating_add(serialized_size_bytes(file))
            .saturating_add(128);
    }
    for skipped in payload
        .walk_skipped_sample
        .iter()
        .chain(payload.skipped_sample.iter())
    {
        total = total
            .saturating_add(serialized_size_bytes(skipped))
            .saturating_add(96);
    }
    for indexed in &payload.indexed {
        total = total.saturating_add(estimate_snapshot_index_entry_bytes(indexed));
    }
    total
}

fn validate_snapshot_directory_not_inside_corpus(
    root: &Path,
    directory: &Path,
) -> Result<(), SimilarityError> {
    let root_canonical = fs::canonicalize(root).map_err(|source| SimilarityError::Io {
        path: root.display().to_string(),
        source,
    })?;
    let directory_canonical =
        fs::canonicalize(directory).map_err(|source| SimilarityError::Io {
            path: directory.display().to_string(),
            source,
        })?;
    if directory_canonical.starts_with(&root_canonical) {
        return Err(invalid(
            "snapshot directory must not be inside the corpus root (recursive cache feedback)",
        ));
    }
    Ok(())
}

/// Prepare the snapshot directory and derive the deterministic snapshot path
/// for `root`. Refuses a snapshot directory inside the corpus root.
pub(crate) fn prepare_snapshot_location(
    root: &Path,
    options: &SnapshotOptions,
) -> Result<(PathBuf, String, PathBuf), SimilarityError> {
    let options = options.clone().sanitized();
    let key = corpus_key(root)?;
    let directory = options.directory;
    let metadata = match fs::symlink_metadata(&directory) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(SimilarityError::Io {
                path: directory.display().to_string(),
                source,
            });
        }
    };
    let created_directory = metadata.is_none();
    if let Some(metadata) = metadata {
        if metadata.file_type().is_symlink() {
            return Err(invalid("snapshot directory must not be a symlink"));
        }
        if !metadata.is_dir() {
            return Err(invalid("snapshot path exists and is not a directory"));
        }
    } else {
        fs::create_dir_all(&directory).map_err(|source| SimilarityError::Io {
            path: directory.display().to_string(),
            source,
        })?;
    }
    if let Err(error) = validate_snapshot_directory_not_inside_corpus(root, &directory) {
        // Only remove the directory if it is empty and we just created it; a
        // pre-existing directory is left untouched.
        if created_directory {
            let _ = fs::remove_dir(&directory);
        }
        return Err(error);
    }
    let canonical_directory =
        fs::canonicalize(&directory).map_err(|source| SimilarityError::Io {
            path: directory.display().to_string(),
            source,
        })?;
    cleanup_orphaned_temp_files(&canonical_directory, options.max_age_ms);
    let target = canonical_directory.join(snapshot_file_name(&key));
    Ok((canonical_directory, key, target))
}

/// Remove only engine-owned temporary snapshot files older than the retention
/// bound. Foreign files and symlinks are never touched.
pub(crate) fn cleanup_orphaned_temp_files(directory: &Path, max_age_ms: u64) {
    let retention_ms = max_age_ms.max(60_000);
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    let now = now_unix_ms();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix(SNAPSHOT_TEMP_PREFIX) else {
            continue;
        };
        let Some((key, suffix)) = rest.split_once(SNAPSHOT_TEMP_MARKER) else {
            continue;
        };
        let valid_suffix = {
            let mut pieces = suffix.split('-');
            match (pieces.next(), pieces.next(), pieces.next()) {
                (Some(pid), Some(attempt), None) => {
                    !pid.is_empty()
                        && !attempt.is_empty()
                        && pid.bytes().all(|byte| byte.is_ascii_digit())
                        && attempt.bytes().all(|byte| byte.is_ascii_digit())
                }
                _ => false,
            }
        };
        if !is_lower_hex_sha256(key) || !valid_suffix {
            continue;
        }
        let Ok(metadata) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            continue;
        }
        let modified_ms = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(now);
        if now.saturating_sub(modified_ms) > retention_ms {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Stream a file through SHA-256 using a fixed 64 KiB buffer.
pub(crate) fn stream_file_sha256(
    path: &Path,
    started: Instant,
    timeout_ms: u64,
) -> Result<StreamHashOutcome, SimilarityError> {
    let mut file = File::open(path).map_err(|source| SimilarityError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; VERIFY_BLOCK_BYTES];
    let mut bytes_read = 0u64;
    loop {
        check_deadline(started, timeout_ms, "snapshot_verify")?;
        let read = file
            .read(&mut buffer)
            .map_err(|source| SimilarityError::Io {
                path: path.display().to_string(),
                source,
            })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        bytes_read = bytes_read.saturating_add(read as u64);
    }
    let digest = hasher.finalize();
    Ok(StreamHashOutcome {
        bytes_read,
        sha256: hex_bytes(&digest),
    })
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Read and validate an existing engine snapshot file. Returns `Ok(None)` when
/// the file does not exist. The payload is bounded and integrity-checked
/// before allocation/deserialization.
#[allow(clippy::too_many_arguments)]
pub(crate) fn read_snapshot_file(
    path: &Path,
    expected_corpus_key: &str,
    limits: &SimilarityLimits,
    options: &SnapshotOptions,
    budget: &mut MemoryBudget,
    started: Instant,
    timeout_ms: u64,
) -> Result<Option<LoadedSnapshot>, SimilarityError> {
    let options = options.clone().sanitized();
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(SimilarityError::Io {
                path: path.display().to_string(),
                source,
            });
        }
    };
    if metadata.file_type().is_symlink() {
        return Err(invalid("snapshot file must not be a symlink"));
    }
    if !metadata.is_file() {
        return Err(invalid("snapshot path is not a regular file"));
    }
    let file_bytes = metadata.len();
    if file_bytes > options.max_bytes {
        return Err(SimilarityError::LimitExceeded {
            what: "snapshot_max_bytes".to_string(),
            actual: file_bytes,
            limit: options.max_bytes,
        });
    }
    if file_bytes < SNAPSHOT_HEADER_BYTES as u64 {
        return Err(invalid("snapshot file is shorter than its fixed header"));
    }
    check_deadline(started, timeout_ms, "snapshot_header")?;
    let mut file = File::open(path).map_err(|source| SimilarityError::Io {
        path: path.display().to_string(),
        source,
    })?;
    // Re-check the opened handle so a path swapped after symlink_metadata
    // cannot redirect the read to a different file type or length.
    let opened_metadata = file.metadata().map_err(|source| SimilarityError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if !opened_metadata.is_file() || opened_metadata.len() != file_bytes {
        return Err(invalid("snapshot file changed while being opened"));
    }
    let mut header_bytes = [0u8; SNAPSHOT_HEADER_BYTES];
    file.read_exact(&mut header_bytes)
        .map_err(|_| invalid("snapshot header is truncated"))?;
    let header = parse_snapshot_header(&header_bytes)?;
    if header.payload_len != file_bytes - SNAPSHOT_HEADER_BYTES as u64 {
        return Err(invalid(
            "snapshot payload length disagrees with the actual file length",
        ));
    }
    if header.payload_len > options.max_bytes - SNAPSHOT_HEADER_BYTES as u64 {
        return Err(SimilarityError::LimitExceeded {
            what: "snapshot_max_bytes".to_string(),
            actual: file_bytes,
            limit: options.max_bytes,
        });
    }
    let payload_len = header.payload_len;
    if payload_len > usize::MAX as u64 {
        return Err(invalid(
            "snapshot payload length exceeds addressable memory",
        ));
    }
    // Account the raw payload buffer before allocation and reserve a
    // conservative parsed-representation estimate before deserialization. The
    // reserve is adjusted to the deterministic retained-size estimate once
    // the payload parses, and all accounting is released on every error path.
    budget.charge("snapshot_payload_bytes", payload_len)?;
    if let Err(error) = budget.charge("snapshot_parsed_estimate", payload_len) {
        budget.release(payload_len);
        return Err(error);
    }
    let parse_result: Result<SnapshotPayload, SimilarityError> = (|| {
        let mut payload = Vec::new();
        payload
            .try_reserve_exact(payload_len as usize)
            .map_err(|_| invalid("snapshot payload allocation failed under available memory"))?;
        payload.resize(payload_len as usize, 0u8);
        let mut offset = 0usize;
        while offset < payload.len() {
            check_deadline(started, timeout_ms, "snapshot_payload")?;
            let end = (offset + 64 * 1024).min(payload.len());
            file.read_exact(&mut payload[offset..end])
                .map_err(|_| invalid("snapshot payload is truncated or unreadable"))?;
            offset = end;
        }
        // Reject trailing bytes appended after the declared payload.
        let mut trailing = [0u8; 1];
        match file.read(&mut trailing) {
            Ok(0) => {}
            Ok(_) => {
                return Err(invalid(
                    "snapshot file has trailing bytes after its payload",
                ));
            }
            Err(_) => return Err(invalid("snapshot payload trailing-byte check failed")),
        }
        let actual_digest = sha256_hex(&payload);
        if actual_digest != header.payload_sha256 {
            return Err(invalid(
                "snapshot payload SHA-256 does not match the fixed header",
            ));
        }
        serde_json::from_slice(&payload)
            .map_err(|_| invalid("snapshot payload JSON is malformed or truncated"))
    })();
    // The raw payload buffer and parsed-representation estimate were both
    // reserved while parsing; drop one reservation now that parsing is done.
    budget.release(payload_len);
    // Keep the remaining reservation charged, then adjust it to the
    // deterministic retained-size estimate after parsing succeeds. Every exit
    // path releases the reservation exactly once.
    let mut charged = payload_len;
    let payload = match parse_result {
        Ok(payload) => payload,
        Err(error) => {
            budget.release(charged);
            return Err(error);
        }
    };
    let retained_charge = estimate_payload_retained_bytes(&payload);
    if retained_charge > charged {
        let extra = retained_charge - charged;
        if let Err(error) = budget.charge("snapshot_retained_index", extra) {
            budget.release(charged);
            return Err(error);
        }
        charged = retained_charge;
    } else {
        budget.release(charged - retained_charge);
        charged = retained_charge;
    }
    debug_assert_eq!(charged, retained_charge);
    let validated = (|| -> Result<LoadedSnapshot, SimilarityError> {
        validate_snapshot_payload_internal(&payload, Some(expected_corpus_key), Some(limits))?;
        if payload.created_unix_ms != header.created_unix_ms {
            return Err(invalid(
                "snapshot header and payload creation timestamps disagree",
            ));
        }
        let now = now_unix_ms();
        if payload.created_unix_ms > now.saturating_add(CLOCK_SKEW_TOLERANCE_MS) {
            return Err(invalid(
                "snapshot creation timestamp is implausibly far in the future",
            ));
        }
        let age_ms = now.saturating_sub(payload.created_unix_ms);
        if age_ms > options.max_age_ms {
            // We have already fully validated this as an engine-owned snapshot
            // file, so cleanup is safe. Best-effort removal; the explicit error
            // is returned regardless.
            let removal = match fs::remove_file(path) {
                Ok(()) => "removed",
                Err(_) => "could not be removed (permission or concurrent change)",
            };
            return Err(SimilarityError::SnapshotExpired(format!(
                "snapshot age {} ms exceeds max age {} ms; expired snapshot {removal}; rerun the search to create a fresh snapshot",
                age_ms, options.max_age_ms
            )));
        }
        Ok(LoadedSnapshot {
            payload,
            retained_charge,
            file_bytes,
        })
    })();
    if validated.is_err() {
        budget.release(retained_charge);
    }
    validated.map(Some)
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    written: u64,
    payload_limit: u64,
    limit_exceeded: bool,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W, payload_limit: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
            payload_limit,
            limit_exceeded: false,
        }
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let projected = self.written.saturating_add(buf.len() as u64);
        if projected > self.payload_limit {
            self.limit_exceeded = true;
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "snapshot payload exceeds configured size bound",
            ));
        }
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        self.written = self.written.saturating_add(written as u64);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn build_header_bytes(
    created_unix_ms: u64,
    payload_len: u64,
    payload_sha256: &str,
) -> Result<[u8; SNAPSHOT_HEADER_BYTES], SimilarityError> {
    let line = format!(
        "{}\t{}\t{}\t{}",
        SNAPSHOT_FILE_SCHEMA_VERSION, created_unix_ms, payload_len, payload_sha256
    );
    if line.len() > SNAPSHOT_HEADER_BYTES - 1 {
        return Err(invalid(
            "snapshot header line exceeds fixed header capacity",
        ));
    }
    let mut header = [b' '; SNAPSHOT_HEADER_BYTES];
    header[..line.len()].copy_from_slice(line.as_bytes());
    header[SNAPSHOT_HEADER_BYTES - 1] = b'\n';
    Ok(header)
}

fn next_temp_path(directory: &Path, corpus_key: &str, attempt: u32) -> PathBuf {
    directory.join(format!(
        "{}{}{}{}-{}",
        SNAPSHOT_TEMP_PREFIX,
        corpus_key,
        SNAPSHOT_TEMP_MARKER,
        std::process::id(),
        attempt
    ))
}

/// Atomically write a snapshot to `target`.
///
/// `allow_replace` must only be true after the caller validated that an existing
/// target is an engine snapshot that may be rebuilt (e.g. `refresh`). Foreign
/// or corrupt targets are rejected before any rename.
pub(crate) fn write_snapshot_file(
    target: &Path,
    allow_replace: bool,
    data: SnapshotWriteData<'_>,
    options: &SnapshotOptions,
    budget: &mut MemoryBudget,
) -> Result<u64, SimilarityError> {
    let options = options.clone().sanitized();
    let parent = target
        .parent()
        .ok_or_else(|| invalid("snapshot target has no parent directory"))?;
    let directory = fs::canonicalize(parent).map_err(|source| SimilarityError::Io {
        path: parent.display().to_string(),
        source,
    })?;
    let target = directory.join(
        target
            .file_name()
            .ok_or_else(|| invalid("snapshot target has no file name"))?,
    );
    match fs::symlink_metadata(&target) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err(invalid(
                    "snapshot target exists and is not an engine snapshot file",
                ));
            }
            if !allow_replace {
                return Err(invalid(
                    "snapshot target already exists and replacement was not explicitly allowed",
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(SimilarityError::Io {
                path: target.display().to_string(),
                source,
            });
        }
    }
    if options.max_bytes <= SNAPSHOT_HEADER_BYTES as u64 {
        return Err(SimilarityError::LimitExceeded {
            what: "snapshot_max_bytes".to_string(),
            actual: (SNAPSHOT_HEADER_BYTES as u64).saturating_add(1),
            limit: options.max_bytes,
        });
    }
    let payload_limit = options.max_bytes - SNAPSHOT_HEADER_BYTES as u64;
    let created = data.created_unix_ms;
    let limits_digest = index_limits_digest(data.limits);
    let write_payload = SnapshotPayloadWrite {
        payload_schema_version: SNAPSHOT_PAYLOAD_SCHEMA_VERSION,
        snapshot_id: data.snapshot_id,
        corpus_key: data.corpus_key,
        created_unix_ms: created,
        fingerprint_version: FINGERPRINT_VERSION,
        fingerprint_schema_version: FINGERPRINT_SCHEMA_VERSION,
        normalization_version: NORMALIZATION_VERSION,
        algorithm_version: SIMILARITY_ALGORITHM_VERSION,
        candidate_filter_version: CANDIDATE_FILTER_VERSION,
        candidate_filter_profile_version: CANDIDATE_FILTER_PROFILE_VERSION,
        content_coverage_model_version: CONTENT_COVERAGE_MODEL_VERSION,
        content_sampling_policy: CONTENT_SAMPLING_POLICY,
        query_identity_contract: SNAPSHOT_QUERY_IDENTITY_CONTRACT,
        accounting_version: SEARCH_ACCOUNTING_SCHEMA_VERSION,
        index_limits_sha256: &limits_digest,
        files: data.files,
        indexed: data.indexed,
        walk_skipped_count: data.walk_skipped_count,
        walk_skipped_sample: data.walk_skipped_sample,
        skipped_count: data.skipped_count,
        skipped_sample: data.skipped_sample,
    };

    // Serialize in a fixed-size buffered stream while hashing the payload.
    budget.charge("snapshot_serialization_buffer", SERIALIZE_BUFFER_BYTES)?;
    let write_result: Result<(PathBuf, u64), SimilarityError> = (|| {
        let mut created_temp: Option<(PathBuf, File)> = None;
        for attempt in 0..64u32 {
            let candidate = next_temp_path(&directory, data.corpus_key, attempt);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&candidate)
            {
                Ok(mut file) => {
                    // Fixed header placeholder; real header written after the
                    // payload hash/length are known. The file cursor is left
                    // at offset 256 so the payload follows it immediately.
                    file.write_all(&[0u8; SNAPSHOT_HEADER_BYTES])
                        .map_err(|source| SimilarityError::Io {
                            path: candidate.display().to_string(),
                            source,
                        })?;
                    created_temp = Some((candidate, file));
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(SimilarityError::Io {
                        path: candidate.display().to_string(),
                        source,
                    });
                }
            }
        }
        let (temp_path, file) = created_temp
            .ok_or_else(|| invalid("could not allocate a unique snapshot temp file"))?;
        let mut guard = TempFileGuard::new(temp_path.clone());
        let buffered = BufWriter::with_capacity(SERIALIZE_BUFFER_BYTES as usize, file);
        let mut hashing = HashingWriter::new(buffered, payload_limit);
        if let Err(error) = serde_json::to_writer(&mut hashing, &write_payload) {
            if hashing.limit_exceeded {
                return Err(SimilarityError::LimitExceeded {
                    what: "snapshot_max_bytes".to_string(),
                    actual: (SNAPSHOT_HEADER_BYTES as u64)
                        .saturating_add(hashing.written)
                        .saturating_add(1),
                    limit: options.max_bytes,
                });
            }
            if error.is_io() {
                return Err(SimilarityError::Io {
                    path: temp_path.display().to_string(),
                    source: io::Error::new(io::ErrorKind::Other, error.to_string()),
                });
            }
            return Err(SimilarityError::Json(error));
        }
        if hashing.limit_exceeded {
            return Err(SimilarityError::LimitExceeded {
                what: "snapshot_max_bytes".to_string(),
                actual: (SNAPSHOT_HEADER_BYTES as u64)
                    .saturating_add(hashing.written)
                    .saturating_add(1),
                limit: options.max_bytes,
            });
        }
        hashing.flush().map_err(|source| SimilarityError::Io {
            path: temp_path.display().to_string(),
            source,
        })?;
        let payload_len = hashing.written;
        let digest = hex_bytes(&hashing.hasher.finalize());
        let buffered = hashing.inner;
        let mut file = buffered.into_inner().map_err(|error| SimilarityError::Io {
            path: temp_path.display().to_string(),
            source: error.into_error(),
        })?;
        let header = build_header_bytes(created, payload_len, &digest)?;
        file.seek(SeekFrom::Start(0))
            .map_err(|source| SimilarityError::Io {
                path: temp_path.display().to_string(),
                source,
            })?;
        file.write_all(&header)
            .map_err(|source| SimilarityError::Io {
                path: temp_path.display().to_string(),
                source,
            })?;
        file.flush().map_err(|source| SimilarityError::Io {
            path: temp_path.display().to_string(),
            source,
        })?;
        drop(file);

        // Re-check target type immediately before replacing/renaming.
        match fs::symlink_metadata(&target) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(invalid(
                        "snapshot target changed type; refusing to overwrite",
                    ));
                }
                if !allow_replace {
                    return Err(invalid(
                        "snapshot target appeared concurrently; refusing to overwrite",
                    ));
                }
                // Confirm the target still looks like our fixed-format file
                // header before an allowed refresh replacement.
                let mut existing = File::open(&target).map_err(|source| SimilarityError::Io {
                    path: target.display().to_string(),
                    source,
                })?;
                let mut existing_header = [0u8; SNAPSHOT_HEADER_BYTES];
                existing
                    .read_exact(&mut existing_header)
                    .map_err(|_| invalid("snapshot target header changed before replace"))?;
                parse_snapshot_header(&existing_header).map_err(|_| {
                    invalid("snapshot target is no longer a valid engine snapshot; refusing to overwrite")
                })?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if allow_replace {
                    // Target removed concurrently; still fine to install the
                    // newly built engine snapshot.
                }
            }
            Err(source) => {
                return Err(SimilarityError::Io {
                    path: target.display().to_string(),
                    source,
                });
            }
        }
        match fs::rename(&temp_path, &target) {
            Ok(()) => {
                guard.disarm();
            }
            Err(first_error) => {
                // Windows may refuse rename-over-existing. Only if this is an
                // explicitly allowed replacement of a file that still parses
                // as our header, remove then rename; otherwise keep error.
                let retryable = allow_replace
                    && matches!(
                        first_error.kind(),
                        io::ErrorKind::AlreadyExists | io::ErrorKind::PermissionDenied
                    )
                    && fs::symlink_metadata(&target)
                        .map(|metadata| metadata.is_file() && !metadata.file_type().is_symlink())
                        .unwrap_or(false);
                if !retryable {
                    return Err(SimilarityError::Io {
                        path: target.display().to_string(),
                        source: first_error,
                    });
                }
                fs::remove_file(&target).map_err(|source| SimilarityError::Io {
                    path: target.display().to_string(),
                    source,
                })?;
                fs::rename(&temp_path, &target).map_err(|source| SimilarityError::Io {
                    path: target.display().to_string(),
                    source,
                })?;
                guard.disarm();
            }
        }
        Ok((temp_path, payload_len))
    })();
    budget.release(SERIALIZE_BUFFER_BYTES);
    let (_temp_path, payload_len) = write_result?;
    Ok((SNAPSHOT_HEADER_BYTES as u64).saturating_add(payload_len))
}
