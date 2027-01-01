//! Bounded, deterministic corpus similarity search with explicit accounting,
//! snapshot-bound cursor pagination and three candidate modes.
//!
//! Modes:
//! - `COMPLETE`: enumerate every same-format indexed pair (reference mode; no
//!   candidate filtering). Resource caps still apply and are reported.
//! - `INDEXED`: candidate-filter v4 (rare evidence tokens, structural profile
//!   buckets, an incomplete-surface safety bucket, and the V0.3.4 additive
//!   evidence-token-set Jaccard>=1/4 channel, with row-at-a-time bounded
//!   evaluation, explicit work budget and periodic deadline checks). INDEXED is
//!   heuristic/approximate and is not an exhaustive guarantee; COMPLETE is the
//!   exhaustive reference.
//! - `BOUNDED`: indexed candidate basis with graceful partial pages on the
//!   wall-clock budget and cursor continuation for candidate batches.
//!
//! The legacy `candidate_pairs` / `pairs_evaluated` / `total_matches` fields
//! remain for historical document compatibility and describe the evaluated
//! batch of this result page. The additive `search` envelope carries the full
//! accounting and cursor metadata.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use layertrace_core::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::compare::{
    COMPARISON_SCHEMA_VERSION, PairwiseComparison, compare_fingerprints, validate_comparison,
};
use crate::error::SimilarityError;
use crate::fingerprint::{
    FINGERPRINT_VERSION, Fingerprint, fingerprint_bytes, is_supported_fingerprint_version,
    read_bounded_bytes,
};
use crate::limits::SimilarityLimits;
use crate::memory::{
    MEMORY_ACCOUNTING_MODEL_VERSION, MemoryBudget, serialized_size_bytes, token_set_estimate_bytes,
};
use crate::normalize::{bound_string, domain_digest};
use crate::similarity::{SIMILARITY_ALGORITHM_VERSION, feature_tokens, round6, score_micros};
use crate::snapshot::{
    self, LoadedSnapshot, SnapshotFileRecord, SnapshotIndexEntry, SnapshotOptions, SnapshotPayload,
    SnapshotWriteData,
};

pub const CORPUS_SCHEMA_VERSION: &str = "layertrace.similarity.corpus.v1";
pub const SEARCH_ACCOUNTING_SCHEMA_VERSION: &str = "layertrace.similarity.search-accounting.v1";
pub const CURSOR_VERSION: &str = "layertrace.similarity.cursor.v1";
pub const CANDIDATE_FILTER_VERSION: &str = "layertrace.candidate-filter.v4";
/// Historical V0.3.2 filter identity retained for legacy predicate tests and
/// explicit incompatibility diagnostics. Production search uses v4.
pub const CANDIDATE_FILTER_VERSION_V2: &str = "layertrace.candidate-filter.v2";
/// Historical V0.3.4 Revision 2 filter identity. Superseded by v4 because its
/// intermediate overlap-map cap semantics were incorrect; kept for legacy
/// predicate regression coverage and explicit old-snapshot rejection.
pub const CANDIDATE_FILTER_VERSION_V3: &str = "layertrace.candidate-filter.v3";
pub const COMPLETE_ENUMERATION_VERSION: &str = "layertrace.candidate-filter.complete.v1";
pub const CANDIDATE_FILTER_PROFILE_VERSION: &str = "layertrace.candidate-profile.v2";

/// V0.3.4 evidence-token overlap channel: a same-format pair is a candidate
/// when shared / union >= 1/4 (exact integer comparison, no floating point).
/// This recovers pairs in homogeneous corpora where every shared evidence
/// token is corpus-common and therefore excluded by the rarity channel.
const CANDIDATE_TOKEN_JACCARD_DENOMINATOR: u64 = 4;

/// Default deterministic candidate-generation work budget (V0.3.4.1/V0.3.4.2).
///
/// Work units are a deterministic counter of **charged work already performed**
/// during candidate generation (not CPU cycles, not milliseconds, not bytes,
/// and not merely a pre-reservation total). The v4 selector charges:
/// - initial indexed-file count;
/// - every token visited in the document-frequency scan;
/// - every token visited in the kept-token scan;
/// - every token inserted into the rare-token index;
/// - one unit per rare-token, profile-bucket and incomplete-surface pair
///   attempt;
/// - every token inserted while building the full format-keyed token index;
/// - every token visited in per-row token setup (lookup/partition setup);
/// - the exact precomputed `row_increments` already executed for a completed
///   row, plus `touched.len()` pair evaluations for that row.
///
/// A row's `row_increments + touched_upper_bound` reservation is checked with
/// `checked_add` before counts are modified; reservation is not charged as
/// work unless the row actually runs, and `work_units` never exceeds the
/// budget. Exhaustion stops candidate generation explicitly and marks the
/// search PARTIAL with `CANDIDATE_WORK_BUDGET`; it never sets candidate-cap
/// truncation (`candidate_enumeration_truncated`, reserved for eligible pairs
/// dropped by the candidate cap). Memory-budget charges are separate.
///
/// See `docs/V0.3.4.2_WORK_UNITS.md` for the phase-by-phase definition and
/// worked accounting examples.
pub const DEFAULT_CANDIDATE_WORK_BUDGET: u64 = 100_000_000;
/// Maximum number of work units between deadline checks inside candidate
/// generation loops.
const CANDIDATE_DEADLINE_CHECK_INTERVAL: u64 = 4_096;

const MAX_SKIPPED_SAMPLE: usize = 32;
const MAX_UNEXAMINED_PAIR_SAMPLE: usize = 16;
const MAX_CURSOR_BYTES: usize = 8192;
const MAX_WALK_ENTRIES_FACTOR: usize = 16;
const MAX_WALK_ENTRY_FLOOR: usize = 1024;
const CANDIDATE_RARITY_DIVISOR: usize = 4;
const CANDIDATE_RARITY_MIN_THRESHOLD: usize = 3;

/// Candidate-mode selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SearchMode {
    Complete,
    Indexed,
    Bounded,
}

impl SearchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "COMPLETE",
            Self::Indexed => "INDEXED",
            Self::Bounded => "BOUNDED",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_uppercase().as_str() {
            "COMPLETE" => Some(Self::Complete),
            "INDEXED" => Some(Self::Indexed),
            "BOUNDED" => Some(Self::Bounded),
            _ => None,
        }
    }

    pub fn candidate_basis(self) -> &'static str {
        match self {
            Self::Complete => "ALL_SAME_FORMAT_PAIRS",
            Self::Indexed | Self::Bounded => "INDEXED_V4_EVIDENCE_BLOCKS",
        }
    }

    pub fn candidate_filter_version(self) -> &'static str {
        match self {
            Self::Complete => COMPLETE_ENUMERATION_VERSION,
            Self::Indexed | Self::Bounded => CANDIDATE_FILTER_VERSION,
        }
    }
}

/// Identity record for one indexed corpus file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusEntry {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub format: String,
    pub normalized_fingerprint_sha256: String,
}

/// One skipped corpus entry (bounded sample).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusSkippedEntry {
    pub path: String,
    pub reason: String,
}

/// One ranked corpus match containing the full explainable comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorpusMatch {
    pub rank: usize,
    pub comparison: PairwiseComparison,
}

/// Stable identity of one candidate pair in the deterministic candidate basis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairReference {
    pub candidate_ordinal: usize,
    pub path_a: String,
    pub path_b: String,
    pub sha256_a: String,
    pub sha256_b: String,
    pub format: String,
}

/// Display pagination metadata for one result page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchPagination {
    pub page_number: usize,
    pub page_size: usize,
    pub matches_emitted_before_page: usize,
    pub match_offset_in_batch: usize,
    pub batch_matches_total: usize,
    pub returned_matches: usize,
    pub remaining_matches_in_batch: usize,
    pub rank_scope: String,
    pub batch_rank_start: usize,
    pub continuation_available: bool,
    pub continuation_action: String,
    /// Opaque deterministic cursor bound to snapshot, query identity and
    /// candidate ordinal state; absent when no further page/batch exists.
    pub next_cursor: Option<String>,
}

/// Clear accounting of every search stage and every truncation/continuation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorpusSearchEnvelope {
    pub accounting_version: String,
    pub cursor_version: String,
    pub mode: SearchMode,
    pub candidate_basis: String,
    pub candidate_filter_version: String,
    /// `COMPLETE` when all pairs in the declared search basis were evaluated
    /// across the cursor chain without interruption or cap truncation; else
    /// `PARTIAL`. For INDEXED/BOUNDED this means the heuristic candidate basis
    /// (which may exclude pairs and may itself be truncated), not all
    /// same-format pairs. See `exhaustive_search` for the exhaustive question.
    pub search_status: String,
    pub complete_search: bool,
    /// True only when this result is an exhaustive search over all comparable
    /// same-format pairs (COMPLETE mode, fully evaluated, no truncation).
    /// Absent on historical documents; `None` preserves their original
    /// `complete_search` semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exhaustive_search: Option<bool>,
    pub snapshot_id: String,
    pub query_id: String,

    // Dataset and pair accounting.
    pub input_files: usize,
    pub indexed_files: usize,
    pub excluded_files: usize,
    pub total_pairs_all_input_files: usize,
    pub indexed_unordered_pairs: usize,
    pub possible_comparable_pairs: usize,
    pub candidate_pairs_available: usize,
    /// True only when at least one pair eligible for the candidate filter was
    /// not stored because the candidate cap was reached. Work-budget or
    /// deadline stops are reported separately and never set this flag.
    pub candidate_enumeration_truncated: bool,
    /// True when deterministic candidate-generation work budget was exhausted
    /// before candidate enumeration completed. Historical documents default to
    /// false with zero work units/budget.
    #[serde(default)]
    pub candidate_work_budget_exhausted: bool,
    #[serde(default)]
    pub candidate_work_units: u64,
    #[serde(default)]
    pub candidate_work_budget: u64,
    pub pairs_skipped_by_candidate_filter: Option<usize>,
    pub candidate_filter_reduction: Option<f64>,

    // Evaluation batch accounting.
    pub batch_start_candidate: usize,
    pub batch_planned_end_candidate: usize,
    pub batch_end_candidate_exclusive: usize,
    pub pairs_evaluated_in_batch: usize,
    pub pairs_unexamined_in_batch: usize,
    pub pairs_evaluated_in_session: usize,
    pub pairs_unexamined: usize,
    pub pairs_unexamined_reason: Option<String>,
    pub search_truncation_reasons: Vec<String>,
    pub last_evaluated_pair: Option<PairReference>,
    pub first_unexamined_pair: Option<PairReference>,
    pub unexamined_pair_sample: Vec<PairReference>,
    pub unexamined_pair_sample_truncated: bool,
    pub candidate_enumeration_rule: String,

    // Match/display accounting for this page.
    pub matching_pairs_in_evaluated_batch: usize,
    pub displayed_pairs: usize,
    pub remaining_matching_pairs_in_batch: usize,
    pub display_truncated: bool,
    pub display_truncation_reason: Option<String>,
    pub continuation_available: bool,
    pub continuation_action: String,
    pub pagination: SearchPagination,
}

/// Deterministic cursor payload bound to snapshot and query identities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusCursor {
    pub cursor_version: String,
    pub snapshot_id: String,
    pub query_id: String,
    /// Optional canonical-corpus-root binding for V0.3.3 cursors. Legacy V0.3.2
    /// cursors omit it and remain decodable/validatable against snapshot and
    /// query identity; new cursors always bind the canonical root key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corpus_key: Option<String>,
    pub candidate_count: usize,
    pub candidate_enumeration_truncated: bool,
    /// Start of the batch to resume (if `batch_end == batch_start`, the batch
    /// has not yet been evaluated and starts here).
    pub batch_start: usize,
    /// Evaluated end (exclusive) of the current batch; equal to `batch_start`
    /// when the cursor points to an unevaluated next batch.
    pub batch_end: usize,
    /// Next match offset within the current evaluated batch.
    pub match_offset: usize,
    pub pages_emitted: usize,
    pub matches_emitted: usize,
}

/// Options for a single page of paginated corpus search.
#[derive(Debug, Clone)]
pub struct CorpusSearchOptions {
    pub mode: SearchMode,
    pub min_score: f64,
    pub max_results: Option<usize>,
    pub cursor: Option<String>,
    /// Optional reusable integrity-verified snapshot/cache configuration.
    pub snapshot: Option<SnapshotOptions>,
    /// Optional accounted per-operation memory budget in bytes. `None` uses
    /// the conservative default budget; an explicit value is also bounded by
    /// the hard envelope and is reported in execution metadata.
    pub memory_budget_bytes: Option<u64>,
}

impl CorpusSearchOptions {
    pub fn new(mode: SearchMode, min_score: f64, max_results: Option<usize>) -> Self {
        Self {
            mode,
            min_score,
            max_results,
            cursor: None,
            snapshot: None,
            memory_budget_bytes: None,
        }
    }

    pub fn with_cursor(mut self, cursor: Option<String>) -> Self {
        self.cursor = cursor;
        self
    }

    pub fn with_snapshot(mut self, snapshot: Option<SnapshotOptions>) -> Self {
        self.snapshot = snapshot;
        self
    }

    pub fn with_memory_budget(mut self, bytes: Option<u64>) -> Self {
        self.memory_budget_bytes = bytes;
        self
    }
}

/// Deterministic execution/cache/memory metadata reported when snapshot or
/// memory options are explicitly engaged. Omitted on legacy/default calls so
/// existing result documents remain byte-compatible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusExecutionMetadata {
    pub accounting_model_version: String,
    /// `DISABLED`, `CREATED`, `REUSED`, or `REFRESHED`.
    pub snapshot_status: String,
    pub snapshot_file: Option<String>,
    pub snapshot_file_bytes: u64,
    /// File records checked against the snapshot walk list.
    pub verified_files: usize,
    /// Files re-read and SHA-256 verified against cached SHA-256 values.
    pub verification_sha256_files: usize,
    pub verification_bytes_read: u64,
    pub reused_indexed_files: usize,
    pub fingerprint_attempts: usize,
    pub fingerprinted_files: usize,
    pub fingerprint_bytes_read: u64,
    pub candidate_tokens_computed_files: usize,
    pub candidate_filter_rebuilt: bool,
    pub memory_budget_bytes: u64,
    pub memory_peak_accounted_bytes: u64,
}

/// Complete corpus search result (legacy fields + additive search envelope).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorpusSearchResult {
    pub schema_version: String,
    pub algorithm_version: String,
    pub fingerprint_version: String,
    pub root: String,
    pub limits: SimilarityLimits,
    pub min_score: f64,
    pub entries: Vec<CorpusEntry>,
    pub skipped_count: usize,
    pub skipped_sample: Vec<CorpusSkippedEntry>,
    /// Legacy field: candidate pairs in the evaluated batch (cap-limited).
    pub candidate_pairs: usize,
    /// Legacy field: pairs evaluated in the evaluated batch.
    pub pairs_evaluated: usize,
    /// Legacy field: true when the candidate basis is not completely evaluated.
    pub pairs_truncated: bool,
    /// Legacy field: matching pairs found in the evaluated batch.
    pub total_matches: usize,
    /// Legacy field: ranked page of matches (ranks contiguous from 1).
    pub matches: Vec<CorpusMatch>,
    /// Legacy field: true when matches in the evaluated batch exceed this page.
    pub matches_truncated: bool,
    /// Additive V0.3.2 accounting/continuation envelope (absent on old docs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<CorpusSearchEnvelope>,
    /// Additive V0.3.3 execution/cache/memory metadata (absent on old docs
    /// and on default operations that do not engage snapshot/memory options).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<CorpusExecutionMetadata>,
}

struct WalkOutcome {
    files: Vec<(String, PathBuf)>,
    skipped_count: usize,
    skipped_sample: Vec<CorpusSkippedEntry>,
}

struct WalkState {
    files: Vec<(String, PathBuf)>,
    skipped_count: usize,
    skipped_sample: Vec<CorpusSkippedEntry>,
    visited_entries: usize,
    entry_budget: usize,
}

impl WalkState {
    fn skip(&mut self, relative: &str, reason: &str) {
        self.skipped_count = self.skipped_count.saturating_add(1);
        if self.skipped_sample.len() < MAX_SKIPPED_SAMPLE {
            self.skipped_sample.push(CorpusSkippedEntry {
                path: relative.to_string(),
                reason: reason.to_string(),
            });
        }
    }
}

fn relative_label(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn walk_directory(
    root: &Path,
    directory: &Path,
    depth: u32,
    limits: &SimilarityLimits,
    state: &mut WalkState,
) -> Result<(), SimilarityError> {
    let display = directory.display().to_string();
    let entries = fs::read_dir(directory).map_err(|source| SimilarityError::Io {
        path: display.clone(),
        source,
    })?;
    let mut children: Vec<(String, PathBuf, fs::FileType)> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| SimilarityError::Io {
            path: display.clone(),
            source,
        })?;
        state.visited_entries = state.visited_entries.saturating_add(1);
        if state.visited_entries > state.entry_budget {
            return Err(SimilarityError::LimitExceeded {
                what: "walk_entries".to_string(),
                actual: state.visited_entries as u64,
                limit: state.entry_budget as u64,
            });
        }
        let file_type = entry.file_type().map_err(|source| SimilarityError::Io {
            path: entry.path().display().to_string(),
            source,
        })?;
        children.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
            file_type,
        ));
    }
    children.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.as_os_str().cmp(right.1.as_os_str()))
    });

    for (_, path, file_type) in children {
        let relative = relative_label(root, &path);
        if file_type.is_symlink() {
            state.skip(&relative, "SYMLINK_NOT_FOLLOWED");
            continue;
        }
        if file_type.is_dir() {
            if depth >= limits.walk_depth {
                return Err(SimilarityError::LimitExceeded {
                    what: "walk_depth".to_string(),
                    actual: (depth + 1) as u64,
                    limit: limits.walk_depth as u64,
                });
            }
            walk_directory(root, &path, depth + 1, limits, state)?;
            continue;
        }
        if file_type.is_file() {
            if state.files.len() >= limits.max_files {
                return Err(SimilarityError::LimitExceeded {
                    what: "max_files".to_string(),
                    actual: (state.files.len() + 1) as u64,
                    limit: limits.max_files as u64,
                });
            }
            state.files.push((relative, path));
        } else {
            state.skip(&relative, "NOT_A_REGULAR_FILE");
        }
    }
    Ok(())
}

/// Legacy V0.3.1 deterministic same-format candidate filter over raw candidate
/// tokens (kept for historical regression/fuzz coverage).
pub fn select_candidate_pairs(
    formats: &[String],
    candidate_tokens: &[BTreeSet<String>],
    max_candidate_pairs: usize,
) -> (Vec<(usize, usize)>, bool) {
    if formats.len() != candidate_tokens.len() {
        return (Vec::new(), false);
    }
    let cap = max_candidate_pairs.max(1);
    let mut index: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (position, tokens) in candidate_tokens.iter().enumerate() {
        for token in tokens {
            index.entry(token.clone()).or_default().push(position);
        }
    }
    let mut candidate_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut pairs_truncated = false;
    'tokens: for positions in index.values() {
        for left in 0..positions.len() {
            for right in (left + 1)..positions.len() {
                let (i, j) = (positions[left], positions[right]);
                let (i, j) = if i < j { (i, j) } else { (j, i) };
                if formats[i] != formats[j] {
                    continue;
                }
                if candidate_pairs.contains(&(i, j)) {
                    continue;
                }
                if candidate_pairs.len() >= cap {
                    pairs_truncated = true;
                    break 'tokens;
                }
                candidate_pairs.insert((i, j));
            }
        }
    }
    (candidate_pairs.into_iter().collect(), pairs_truncated)
}

/// Deterministic V0.3.2 indexed candidate filter (legacy predicate retained
/// for historical regression/fuzz coverage; production V0.3.4 uses
/// [`select_candidate_pairs_v3`]).
///
/// Candidate predicate (all same-format only):
/// 1. the two files share at least one evidence token whose within-format
///    document frequency is rare (`<= max(3, ceil(25% of same-format files))`);
///    evidence tokens are section descriptors, libraries, imported functions,
///    exports, content chunk hashes and the empty-surface fallback;
/// 2. or they share the same structural profile bucket (normalized section
///    descriptors + architecture/bitness/endianness, or empty-surface profile);
/// 3. or either file has an incomplete feature surface (parser notes marking
///    unavailable/truncated features, or sampled/partial content coverage), so
///    missing properties are never used to exclude a pair.
///
/// Section names alone are never evidence tokens. Returns sorted `(i, j)`
/// pairs with `i < j`; if more than `max_candidate_pairs.max(1)` candidates
/// exist, enumeration stops deterministically and the bool is true.
pub fn select_candidate_pairs_v2(
    formats: &[String],
    candidate_tokens: &[BTreeSet<String>],
    profile_keys: &[String],
    incomplete_surface: &[bool],
    max_candidate_pairs: usize,
) -> (Vec<(usize, usize)>, bool) {
    if candidate_tokens.len() != formats.len()
        || profile_keys.len() != formats.len()
        || incomplete_surface.len() != formats.len()
    {
        return (Vec::new(), false);
    }
    // Borrow existing sets/keys; the core never clones token or profile strings.
    let token_refs: Vec<&BTreeSet<String>> = candidate_tokens.iter().collect();
    let profile_refs: Vec<&str> = profile_keys.iter().map(String::as_str).collect();
    select_candidate_pairs_v3_impl(
        formats,
        &token_refs,
        &profile_refs,
        incomplete_surface,
        max_candidate_pairs,
        None,
    )
}

/// Deterministic V0.3.4 indexed candidate filter.
///
/// Identical to the V0.3.2 predicate (rare evidence token OR matching structural
/// profile bucket OR incomplete feature surface) plus one additive channel:
/// a same-format pair is also a candidate when the Jaccard overlap of its full
/// evidence-token sets is at least 1/4 (`shared * 4 >= union`).
///
/// The additive channel exists because the rarity rule is corpus-relative: in
/// a homogeneous corpus (for example many build variants of one program) every
/// informative token can appear in more than 25% of files and be discarded as
/// "common", leaving no rare token even for highly similar pairs. Token-set
/// overlap does not depend on document frequency.
pub fn select_candidate_pairs_v3(
    formats: &[String],
    candidate_tokens: &[BTreeSet<String>],
    profile_keys: &[String],
    incomplete_surface: &[bool],
    max_candidate_pairs: usize,
) -> (Vec<(usize, usize)>, bool) {
    if candidate_tokens.len() != formats.len()
        || profile_keys.len() != formats.len()
        || incomplete_surface.len() != formats.len()
    {
        return (Vec::new(), false);
    }
    let token_refs: Vec<&BTreeSet<String>> = candidate_tokens.iter().collect();
    let profile_refs: Vec<&str> = profile_keys.iter().map(String::as_str).collect();
    select_candidate_pairs_v3_impl(
        formats,
        &token_refs,
        &profile_refs,
        incomplete_surface,
        max_candidate_pairs,
        Some(CANDIDATE_TOKEN_JACCARD_DENOMINATOR),
    )
}

/// Borrowing implementation shared by the V0.3.2 predicate
/// (`token_jaccard_denominator = None`, byte-for-byte legacy behaviour) and the
/// V0.3.4 predicate (`Some(4)`), so cached tokens are never cloned just to run
/// candidate selection.
fn select_candidate_pairs_v3_impl<'a>(
    formats: &'a [String],
    candidate_tokens: &[&'a BTreeSet<String>],
    profile_keys: &[&'a str],
    incomplete_surface: &[bool],
    max_candidate_pairs: usize,
    token_jaccard_denominator: Option<u64>,
) -> (Vec<(usize, usize)>, bool) {
    let count = formats.len();
    if candidate_tokens.len() != count
        || profile_keys.len() != count
        || incomplete_surface.len() != count
    {
        return (Vec::new(), false);
    }
    if count < 2 {
        return (Vec::new(), false);
    }
    let cap = max_candidate_pairs.max(1);

    let mut format_counts: BTreeMap<&'a str, usize> = BTreeMap::new();
    for format in formats {
        *format_counts.entry(format.as_str()).or_insert(0) += 1;
    }
    let mut format_thresholds: BTreeMap<&'a str, usize> = BTreeMap::new();
    for (format, total) in &format_counts {
        let threshold = total
            .div_ceil(CANDIDATE_RARITY_DIVISOR)
            .max(CANDIDATE_RARITY_MIN_THRESHOLD);
        format_thresholds.insert(*format, threshold);
    }

    // Within-format document frequency for evidence tokens (sets are unique).
    let mut document_frequency: BTreeMap<(&'a str, &'a str), usize> = BTreeMap::new();
    for (position, tokens) in candidate_tokens.iter().enumerate() {
        let format = formats[position].as_str();
        for token in tokens.iter() {
            *document_frequency
                .entry((format, token.as_str()))
                .or_insert(0) += 1;
        }
    }
    let mut kept_tokens: Vec<Vec<&'a str>> = Vec::with_capacity(count);
    for (position, tokens) in candidate_tokens.iter().enumerate() {
        let format = formats[position].as_str();
        let threshold = format_thresholds
            .get(format)
            .copied()
            .unwrap_or(CANDIDATE_RARITY_MIN_THRESHOLD);
        let kept: Vec<&'a str> = tokens
            .iter()
            .filter(|token| {
                document_frequency
                    .get(&(format, token.as_str()))
                    .copied()
                    .unwrap_or(usize::MAX)
                    <= threshold
            })
            .map(String::as_str)
            .collect();
        kept_tokens.push(kept);
    }

    let mut token_index: BTreeMap<&'a str, Vec<usize>> = BTreeMap::new();
    for (position, tokens) in kept_tokens.iter().enumerate() {
        for token in tokens {
            token_index.entry(*token).or_default().push(position);
        }
    }
    let mut profile_buckets: BTreeMap<(&'a str, &'a str), Vec<usize>> = BTreeMap::new();
    for position in 0..count {
        profile_buckets
            .entry((formats[position].as_str(), profile_keys[position]))
            .or_default()
            .push(position);
    }
    let mut format_positions: BTreeMap<&'a str, Vec<usize>> = BTreeMap::new();
    let mut incomplete_by_format: BTreeMap<&'a str, Vec<usize>> = BTreeMap::new();
    for position in 0..count {
        let format = formats[position].as_str();
        format_positions.entry(format).or_default().push(position);
        if incomplete_surface[position] {
            incomplete_by_format
                .entry(format)
                .or_default()
                .push(position);
        }
    }

    let mut pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut truncated = false;
    let add_pair =
        |pairs: &mut BTreeSet<(usize, usize)>, truncated: &mut bool, i: usize, j: usize| -> bool {
            if i == j || formats[i] != formats[j] {
                return true;
            }
            let pair = if i < j { (i, j) } else { (j, i) };
            if pairs.contains(&pair) {
                return true;
            }
            if pairs.len() >= cap {
                *truncated = true;
                return false;
            }
            pairs.insert(pair);
            true
        };

    'tokens: for positions in token_index.values() {
        for left in 0..positions.len() {
            for right in (left + 1)..positions.len() {
                if !add_pair(
                    &mut pairs,
                    &mut truncated,
                    positions[left],
                    positions[right],
                ) {
                    break 'tokens;
                }
            }
        }
    }
    if !truncated {
        'profiles: for positions in profile_buckets.values() {
            for left in 0..positions.len() {
                for right in (left + 1)..positions.len() {
                    if !add_pair(
                        &mut pairs,
                        &mut truncated,
                        positions[left],
                        positions[right],
                    ) {
                        break 'profiles;
                    }
                }
            }
        }
    }
    if !truncated {
        'incomplete: for (format, incomplete_positions) in &incomplete_by_format {
            let Some(all_positions) = format_positions.get(format) else {
                continue;
            };
            for &incomplete in incomplete_positions {
                for &other in all_positions {
                    if !add_pair(&mut pairs, &mut truncated, incomplete, other) {
                        break 'incomplete;
                    }
                }
            }
        }
    }
    // V0.3.4 additive channel: same-format evidence-token-set Jaccard.
    // Runs only when the rare-token/profile/incomplete channels did not hit the
    // cap, so legacy v2 ordering and results are unchanged when the denominator
    // is `None`. Pair overlap counts are capped by the same hard pair cap to
    // keep time and working memory bounded; hitting the cap sets `truncated`.
    if !truncated {
        if let Some(denominator) = token_jaccard_denominator {
            let mut full_index: BTreeMap<(&'a str, &'a str), Vec<usize>> = BTreeMap::new();
            for (position, tokens) in candidate_tokens.iter().enumerate() {
                let format = formats[position].as_str();
                for token in tokens.iter() {
                    full_index
                        .entry((format, token.as_str()))
                        .or_default()
                        .push(position);
                }
            }
            let mut shared_counts: BTreeMap<(usize, usize), u32> = BTreeMap::new();
            'overlap: for positions in full_index.values() {
                for left in 0..positions.len() {
                    for right in (left + 1)..positions.len() {
                        let (i, j) = if positions[left] < positions[right] {
                            (positions[left], positions[right])
                        } else {
                            (positions[right], positions[left])
                        };
                        if i == j {
                            continue;
                        }
                        if let Some(count) = shared_counts.get_mut(&(i, j)) {
                            *count = count.saturating_add(1);
                        } else {
                            if shared_counts.len() >= cap {
                                truncated = true;
                                break 'overlap;
                            }
                            shared_counts.insert((i, j), 1);
                        }
                    }
                }
            }
            if !truncated {
                'jaccard: for (&(i, j), &shared) in &shared_counts {
                    let union = candidate_tokens[i]
                        .len()
                        .saturating_add(candidate_tokens[j].len())
                        .saturating_sub(shared as usize);
                    if union > 0 && (shared as u64).saturating_mul(denominator) >= union as u64 {
                        if !add_pair(&mut pairs, &mut truncated, i, j) {
                            break 'jaccard;
                        }
                    }
                }
            }
        }
    }
    (pairs.into_iter().collect(), truncated)
}

/// Result of deterministic V0.3.4.1 candidate generation.
///
/// The three stop conditions are intentionally separate:
/// - `candidate_cap_truncated`: at least one *eligible* pair was not stored
///   because `max_candidate_pairs` was reached (candidate-truncation contract).
/// - `work_budget_exhausted`: deterministic work budget stopped enumeration
///   before completion (search must be reported PARTIAL with a work reason,
///   never as an exhaustive/complete candidate enumeration).
/// - `deadline_exceeded`: a deadline check inside a candidate loop expired.
///   Production callers map this to `SimilarityError::Timeout`; no partial
///   result is returned as complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateSelectionOutcome {
    pub pairs: Vec<(usize, usize)>,
    pub candidate_cap_truncated: bool,
    pub work_budget_exhausted: bool,
    pub deadline_exceeded: bool,
    pub work_units: u64,
}

struct CandidateWorkState<'a> {
    used: u64,
    budget: u64,
    exhausted: bool,
    deadline_hit: bool,
    since_check: u64,
    deadline_check: &'a mut dyn FnMut() -> bool,
}

impl<'a> CandidateWorkState<'a> {
    fn check_deadline(&mut self) -> bool {
        if self.deadline_hit {
            return false;
        }
        self.since_check = 0;
        if (self.deadline_check)() {
            self.deadline_hit = true;
            false
        } else {
            true
        }
    }

    /// Consume deterministic work units. Returns false when the work budget
    /// would be exceeded (state becomes exhausted) or when a periodic deadline
    /// check expires.
    fn consume(&mut self, units: u64) -> bool {
        if self.exhausted || self.deadline_hit {
            return false;
        }
        let Some(next) = self.used.checked_add(units) else {
            self.exhausted = true;
            return false;
        };
        if next > self.budget {
            self.exhausted = true;
            return false;
        }
        self.used = next;
        self.since_check = self.since_check.saturating_add(units);
        if self.since_check >= CANDIDATE_DEADLINE_CHECK_INTERVAL {
            self.check_deadline()
        } else {
            true
        }
    }

    fn stopped(&self) -> bool {
        self.exhausted || self.deadline_hit
    }
}

fn candidate_outcome(
    pairs: BTreeSet<(usize, usize)>,
    candidate_cap_truncated: bool,
    work: &CandidateWorkState<'_>,
) -> CandidateSelectionOutcome {
    CandidateSelectionOutcome {
        pairs: pairs.into_iter().collect(),
        candidate_cap_truncated,
        work_budget_exhausted: work.exhausted,
        deadline_exceeded: work.deadline_hit,
        work_units: work.used,
    }
}

/// Insert an eligible pair; returns false when a candidate cap overflow means
/// enumeration can stop (an eligible pair could not be stored).
fn add_candidate_pair_v4(
    pairs: &mut BTreeSet<(usize, usize)>,
    formats: &[String],
    cap: usize,
    cap_truncated: &mut bool,
    i: usize,
    j: usize,
) -> bool {
    if i == j || formats[i] != formats[j] {
        return true;
    }
    let pair = if i < j { (i, j) } else { (j, i) };
    if pairs.contains(&pair) {
        return true;
    }
    if pairs.len() >= cap {
        *cap_truncated = true;
        return false;
    }
    pairs.insert(pair);
    true
}

/// Deterministic V0.3.4.1 indexed candidate filter (production v4).
///
/// Predicate: the exact V0.3.4 union of rare evidence tokens, structural
/// profile buckets, incomplete-surface safety and evidence-token-set
/// Jaccard >= 1/4. The implementation fixes V0.3.4 Findings F-01/F-02:
/// - candidate cap is only checked against eligible pairs (deduplicated union
///   across channels), never against an intermediate overlap map;
/// - overlap counts are evaluated one file row at a time in a dense `Vec<u32>`
///   (no unbounded intermediate pair map), in deterministic `(i, j)` order;
/// - deterministic work units are bounded by `DEFAULT_CANDIDATE_WORK_BUDGET`
///   and deadline checks run inside every expensive loop at fixed intervals.
pub fn select_candidate_pairs_v4(
    formats: &[String],
    candidate_tokens: &[BTreeSet<String>],
    profile_keys: &[String],
    incomplete_surface: &[bool],
    max_candidate_pairs: usize,
) -> CandidateSelectionOutcome {
    select_candidate_pairs_v4_with_work_budget(
        formats,
        candidate_tokens,
        profile_keys,
        incomplete_surface,
        max_candidate_pairs,
        DEFAULT_CANDIDATE_WORK_BUDGET,
    )
}

/// Test/tool entry point with an explicit deterministic work budget.
pub fn select_candidate_pairs_v4_with_work_budget(
    formats: &[String],
    candidate_tokens: &[BTreeSet<String>],
    profile_keys: &[String],
    incomplete_surface: &[bool],
    max_candidate_pairs: usize,
    work_budget: u64,
) -> CandidateSelectionOutcome {
    let token_refs: Vec<&BTreeSet<String>> = candidate_tokens.iter().collect();
    let profile_refs: Vec<&str> = profile_keys.iter().map(String::as_str).collect();
    select_candidate_pairs_v4_impl(
        formats,
        &token_refs,
        &profile_refs,
        incomplete_surface,
        max_candidate_pairs,
        work_budget,
    )
}

fn select_candidate_pairs_v4_impl(
    formats: &[String],
    candidate_tokens: &[&BTreeSet<String>],
    profile_keys: &[&str],
    incomplete_surface: &[bool],
    max_candidate_pairs: usize,
    work_budget: u64,
) -> CandidateSelectionOutcome {
    let mut never_deadline = || false;
    select_candidate_pairs_v4_core(
        formats,
        candidate_tokens,
        profile_keys,
        incomplete_surface,
        max_candidate_pairs,
        work_budget,
        &mut never_deadline,
    )
}

fn select_candidate_pairs_v4_core(
    formats: &[String],
    candidate_tokens: &[&BTreeSet<String>],
    profile_keys: &[&str],
    incomplete_surface: &[bool],
    max_candidate_pairs: usize,
    work_budget: u64,
    deadline_check: &mut dyn FnMut() -> bool,
) -> CandidateSelectionOutcome {
    let count = formats.len();
    let mut pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut work = CandidateWorkState {
        used: 0,
        budget: work_budget,
        exhausted: false,
        deadline_hit: false,
        since_check: 0,
        deadline_check,
    };
    if candidate_tokens.len() != count
        || profile_keys.len() != count
        || incomplete_surface.len() != count
        || count < 2
    {
        return candidate_outcome(pairs, false, &work);
    }
    let cap = max_candidate_pairs.max(1);
    let mut cap_truncated = false;
    if !work.check_deadline() {
        return candidate_outcome(pairs, cap_truncated, &work);
    }
    if !work.consume(count as u64) {
        return candidate_outcome(pairs, cap_truncated, &work);
    }

    let mut format_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for format in formats {
        *format_counts.entry(format.as_str()).or_insert(0) += 1;
    }
    let mut format_thresholds: BTreeMap<&str, usize> = BTreeMap::new();
    for (format, total) in &format_counts {
        let threshold = total
            .div_ceil(CANDIDATE_RARITY_DIVISOR)
            .max(CANDIDATE_RARITY_MIN_THRESHOLD);
        format_thresholds.insert(*format, threshold);
    }

    // Within-format document frequency for evidence tokens.
    let mut document_frequency: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (position, tokens) in candidate_tokens.iter().enumerate() {
        if !work.consume(tokens.len() as u64) {
            return candidate_outcome(pairs, cap_truncated, &work);
        }
        let format = formats[position].as_str();
        for (token_index, token) in tokens.iter().enumerate() {
            *document_frequency
                .entry((format, token.as_str()))
                .or_insert(0) += 1;
            if (token_index + 1) % CANDIDATE_DEADLINE_CHECK_INTERVAL as usize == 0
                && !work.check_deadline()
            {
                return candidate_outcome(pairs, cap_truncated, &work);
            }
        }
    }

    let mut kept_tokens: Vec<Vec<&str>> = Vec::with_capacity(count);
    for (position, tokens) in candidate_tokens.iter().enumerate() {
        if !work.consume(tokens.len() as u64) {
            return candidate_outcome(pairs, cap_truncated, &work);
        }
        let format = formats[position].as_str();
        let threshold = format_thresholds
            .get(format)
            .copied()
            .unwrap_or(CANDIDATE_RARITY_MIN_THRESHOLD);
        let mut kept: Vec<&str> = Vec::new();
        for (token_index, token) in tokens.iter().enumerate() {
            if document_frequency
                .get(&(format, token.as_str()))
                .copied()
                .unwrap_or(usize::MAX)
                <= threshold
            {
                kept.push(token.as_str());
            }
            if (token_index + 1) % CANDIDATE_DEADLINE_CHECK_INTERVAL as usize == 0
                && !work.check_deadline()
            {
                return candidate_outcome(pairs, cap_truncated, &work);
            }
        }
        kept_tokens.push(kept);
    }

    let mut token_index: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (position, tokens) in kept_tokens.iter().enumerate() {
        if !work.consume(tokens.len() as u64) {
            return candidate_outcome(pairs, cap_truncated, &work);
        }
        for (seen_index, token) in tokens.iter().enumerate() {
            token_index.entry(*token).or_default().push(position);
            if (seen_index + 1) % CANDIDATE_DEADLINE_CHECK_INTERVAL as usize == 0
                && !work.check_deadline()
            {
                return candidate_outcome(pairs, cap_truncated, &work);
            }
        }
    }
    let mut profile_buckets: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for position in 0..count {
        profile_buckets
            .entry((formats[position].as_str(), profile_keys[position]))
            .or_default()
            .push(position);
    }
    let mut format_positions: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut incomplete_by_format: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for position in 0..count {
        let format = formats[position].as_str();
        format_positions.entry(format).or_default().push(position);
        if incomplete_surface[position] {
            incomplete_by_format
                .entry(format)
                .or_default()
                .push(position);
        }
    }

    'tokens: for positions in token_index.values() {
        for left in 0..positions.len() {
            for right in (left + 1)..positions.len() {
                if !work.consume(1) {
                    break 'tokens;
                }
                if !add_candidate_pair_v4(
                    &mut pairs,
                    formats,
                    cap,
                    &mut cap_truncated,
                    positions[left],
                    positions[right],
                ) {
                    break 'tokens;
                }
            }
        }
    }
    if work.stopped() || cap_truncated {
        return candidate_outcome(pairs, cap_truncated, &work);
    }
    'profiles: for positions in profile_buckets.values() {
        for left in 0..positions.len() {
            for right in (left + 1)..positions.len() {
                if !work.consume(1) {
                    break 'profiles;
                }
                if !add_candidate_pair_v4(
                    &mut pairs,
                    formats,
                    cap,
                    &mut cap_truncated,
                    positions[left],
                    positions[right],
                ) {
                    break 'profiles;
                }
            }
        }
    }
    if work.stopped() || cap_truncated {
        return candidate_outcome(pairs, cap_truncated, &work);
    }
    'incomplete: for (format, incomplete_positions) in &incomplete_by_format {
        let Some(all_positions) = format_positions.get(format) else {
            continue;
        };
        for &incomplete in incomplete_positions {
            for &other in all_positions {
                if !work.consume(1) {
                    break 'incomplete;
                }
                if !add_candidate_pair_v4(
                    &mut pairs,
                    formats,
                    cap,
                    &mut cap_truncated,
                    incomplete,
                    other,
                ) {
                    break 'incomplete;
                }
            }
        }
    }
    if work.stopped() || cap_truncated {
        return candidate_outcome(pairs, cap_truncated, &work);
    }

    // Full evidence-token index for the Jaccard channel. Built once; work is
    // charged per token occurrence and deadline checks run periodically inside
    // the loop. No intermediate pair-overlap map is allocated (F-02).
    let mut full_index: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for (position, tokens) in candidate_tokens.iter().enumerate() {
        if !work.consume(tokens.len() as u64) {
            return candidate_outcome(pairs, cap_truncated, &work);
        }
        let format = formats[position].as_str();
        for (token_index, token) in tokens.iter().enumerate() {
            full_index
                .entry((format, token.as_str()))
                .or_default()
                .push(position);
            if (token_index + 1) % CANDIDATE_DEADLINE_CHECK_INTERVAL as usize == 0
                && !work.check_deadline()
            {
                return candidate_outcome(pairs, cap_truncated, &work);
            }
        }
    }

    // Row-at-a-time exact overlap evaluation. For file i, counts[j] accumulates
    // |tokens_i intersect tokens_j| for j > i. Every pair is evaluated in
    // deterministic (i, j) order; only pairs that pass the Jaccard threshold
    // are offered to the candidate-cap check.
    let mut counts: Vec<u32> = vec![0; count];
    let mut touched: Vec<usize> = Vec::new();
    for i in 0..count {
        if !work.check_deadline() {
            return candidate_outcome(pairs, cap_truncated, &work);
        }
        let format = formats[i].as_str();
        if format_counts.get(format).copied().unwrap_or(0) < 2 {
            continue;
        }
        let token_units = candidate_tokens[i].len() as u64;
        if !work.consume(token_units) {
            return candidate_outcome(pairs, cap_truncated, &work);
        }
        // Exact count of upcoming overlap increments for this row.
        let mut row_increments: u64 = 0;
        for (token_index, token) in candidate_tokens[i].iter().enumerate() {
            if let Some(positions) = full_index.get(&(format, token.as_str())) {
                let after = positions.partition_point(|&position| position <= i);
                row_increments =
                    row_increments.saturating_add((positions.len().saturating_sub(after)) as u64);
            }
            if (token_index + 1) % CANDIDATE_DEADLINE_CHECK_INTERVAL as usize == 0
                && !work.check_deadline()
            {
                return candidate_outcome(pairs, cap_truncated, &work);
            }
        }
        // Reserve increments + an upper bound on touched-pair evaluations
        // (at most one touched entry per other file) before modifying counts.
        let row_eval_bound = count.saturating_sub(i + 1) as u64;
        let row_reserve = row_increments.saturating_add(row_eval_bound);
        let Some(projected) = work.used.checked_add(row_reserve) else {
            work.exhausted = true;
            return candidate_outcome(pairs, cap_truncated, &work);
        };
        if projected > work.budget {
            work.exhausted = true;
            return candidate_outcome(pairs, cap_truncated, &work);
        }
        if !work.check_deadline() {
            return candidate_outcome(pairs, cap_truncated, &work);
        }

        let mut deadline_during_row = false;
        let mut ops_since_check: u64 = 0;
        'row_increments: for token in candidate_tokens[i].iter() {
            if let Some(positions) = full_index.get(&(format, token.as_str())) {
                let after = positions.partition_point(|&position| position <= i);
                for &j in &positions[after..] {
                    if counts[j] == 0 {
                        touched.push(j);
                    }
                    counts[j] = counts[j].saturating_add(1);
                    ops_since_check += 1;
                    if ops_since_check >= CANDIDATE_DEADLINE_CHECK_INTERVAL {
                        ops_since_check = 0;
                        if (work.deadline_check)() {
                            work.deadline_hit = true;
                            deadline_during_row = true;
                            break 'row_increments;
                        }
                    }
                }
            }
        }
        if deadline_during_row {
            for &j in &touched {
                counts[j] = 0;
            }
            return candidate_outcome(pairs, cap_truncated, &work);
        }
        work.used = work.used.saturating_add(row_increments);
        work.used = work.used.saturating_add(touched.len() as u64);
        work.since_check = work
            .since_check
            .saturating_add(row_increments.saturating_add(touched.len() as u64));
        if work.since_check >= CANDIDATE_DEADLINE_CHECK_INTERVAL && !work.check_deadline() {
            for &j in &touched {
                counts[j] = 0;
            }
            return candidate_outcome(pairs, cap_truncated, &work);
        }
        touched.sort_unstable();
        let mut cap_stop = false;
        for &j in &touched {
            let shared = counts[j] as usize;
            counts[j] = 0;
            let union = candidate_tokens[i]
                .len()
                .saturating_add(candidate_tokens[j].len())
                .saturating_sub(shared);
            if union > 0
                && (shared as u64).saturating_mul(CANDIDATE_TOKEN_JACCARD_DENOMINATOR)
                    >= union as u64
            {
                if !add_candidate_pair_v4(&mut pairs, formats, cap, &mut cap_truncated, i, j) {
                    cap_stop = true;
                    break;
                }
            }
        }
        if cap_stop {
            break;
        }
        touched.clear();
    }
    candidate_outcome(pairs, cap_truncated, &work)
}

fn collect_corpus_files(
    root: &Path,
    limits: &SimilarityLimits,
) -> Result<WalkOutcome, SimilarityError> {
    let metadata = fs::metadata(root).map_err(|source| SimilarityError::Io {
        path: root.display().to_string(),
        source,
    })?;
    if !metadata.is_dir() {
        return Err(SimilarityError::UnsupportedFormat {
            path: root.display().to_string(),
            reason: "corpus input is not a directory".to_string(),
        });
    }
    let entry_budget = limits
        .max_files
        .saturating_mul(MAX_WALK_ENTRIES_FACTOR)
        .saturating_add(MAX_WALK_ENTRY_FLOOR);
    let mut state = WalkState {
        files: Vec::new(),
        skipped_count: 0,
        skipped_sample: Vec::new(),
        visited_entries: 0,
        entry_budget,
    };
    walk_directory(root, root, 0, limits, &mut state)?;
    state.files.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.as_os_str().cmp(right.1.as_os_str()))
    });
    Ok(WalkOutcome {
        files: state.files,
        skipped_count: state.skipped_count,
        skipped_sample: state.skipped_sample,
    })
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

fn check_deadline(started: Instant, timeout_ms: u64) -> Result<(), SimilarityError> {
    let elapsed = elapsed_ms(started);
    if elapsed >= timeout_ms {
        return Err(SimilarityError::Timeout {
            elapsed_ms: elapsed,
            limit_ms: timeout_ms,
        });
    }
    Ok(())
}

fn deadline_reached(started: Instant, timeout_ms: u64) -> bool {
    elapsed_ms(started) >= timeout_ms
}

fn compare_match_order(left: &CorpusMatch, right: &CorpusMatch) -> Ordering {
    let left_score = left.comparison.overall_score.map(score_micros).unwrap_or(0);
    let right_score = right
        .comparison
        .overall_score
        .map(score_micros)
        .unwrap_or(0);
    right_score
        .cmp(&left_score)
        .then_with(|| {
            right
                .comparison
                .exact_identity
                .identical
                .cmp(&left.comparison.exact_identity.identical)
        })
        .then_with(|| {
            left.comparison
                .artifact_a
                .sha256
                .cmp(&right.comparison.artifact_a.sha256)
        })
        .then_with(|| {
            left.comparison
                .artifact_b
                .sha256
                .cmp(&right.comparison.artifact_b.sha256)
        })
        .then_with(|| {
            left.comparison
                .artifact_a
                .path
                .cmp(&right.comparison.artifact_a.path)
        })
        .then_with(|| {
            left.comparison
                .artifact_b
                .path
                .cmp(&right.comparison.artifact_b.path)
        })
}

type Indexed = SnapshotIndexEntry;

enum CandidateBasis {
    Complete,
    Indexed(Vec<(usize, usize)>),
}

impl CandidateBasis {
    fn pair_at(
        &self,
        ordinal: usize,
        formats: &[String],
        possible_comparable: usize,
    ) -> Option<(usize, usize)> {
        if ordinal >= possible_comparable {
            return None;
        }
        match self {
            Self::Complete => {
                let mut current = 0usize;
                for i in 0..formats.len() {
                    for j in (i + 1)..formats.len() {
                        if formats[i] != formats[j] {
                            continue;
                        }
                        if current == ordinal {
                            return Some((i, j));
                        }
                        current += 1;
                    }
                }
                None
            }
            Self::Indexed(pairs) => pairs.get(ordinal).copied(),
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let bytes = text.as_bytes();
    let nibble = |byte: u8| -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut index = 0usize;
    while index < bytes.len() {
        let high = nibble(bytes[index])?;
        let low = nibble(bytes[index + 1])?;
        out.push((high << 4) | low);
        index += 2;
    }
    Some(out)
}

/// Encode a cursor as `ltc1.<hex-json>.<sha256>`.
pub fn encode_cursor(cursor: &CorpusCursor) -> Result<String, SimilarityError> {
    let bytes = serde_json::to_vec(cursor).map_err(SimilarityError::Json)?;
    let checksum = sha256_hex(&bytes);
    let token = format!("ltc1.{}.{}", hex_encode(&bytes), checksum);
    if token.len() > MAX_CURSOR_BYTES {
        return Err(SimilarityError::InvalidResult(
            "encoded cursor exceeds hard cursor size bound".to_string(),
        ));
    }
    Ok(token)
}

/// Decode and validate a cursor token against expected snapshot/query identity.
pub fn decode_cursor_token(
    token: &str,
    expected_snapshot: &str,
    expected_query: &str,
) -> Result<CorpusCursor, SimilarityError> {
    let token = token.trim();
    if token.is_empty() || token.len() > MAX_CURSOR_BYTES {
        return Err(SimilarityError::InvalidCursor(
            "cursor is empty or exceeds the hard cursor size bound".to_string(),
        ));
    }
    let mut parts = token.split('.');
    let prefix = parts.next().unwrap_or("");
    let payload_hex = parts.next().unwrap_or("");
    let checksum = parts.next().unwrap_or("");
    if prefix != "ltc1" || parts.next().is_some() || checksum.len() != 64 {
        return Err(SimilarityError::InvalidCursor(
            "cursor is not in ltc1.<payload>.<checksum> format".to_string(),
        ));
    }
    let payload = hex_decode(payload_hex).ok_or_else(|| {
        SimilarityError::InvalidCursor("cursor payload is not canonical hex".to_string())
    })?;
    let actual_checksum = sha256_hex(&payload);
    if actual_checksum != checksum.to_ascii_lowercase() {
        return Err(SimilarityError::InvalidCursor(
            "cursor checksum does not match its payload".to_string(),
        ));
    }
    let cursor: CorpusCursor = serde_json::from_slice(&payload).map_err(|_| {
        SimilarityError::InvalidCursor("cursor payload JSON is invalid".to_string())
    })?;
    if cursor.cursor_version != CURSOR_VERSION {
        return Err(SimilarityError::InvalidCursor(format!(
            "unsupported cursor version '{}'",
            cursor.cursor_version
        )));
    }
    if !layertrace_core::is_sha256_hex(&cursor.snapshot_id)
        || !layertrace_core::is_sha256_hex(&cursor.query_id)
        || cursor
            .corpus_key
            .as_deref()
            .is_some_and(|key| !layertrace_core::is_sha256_hex(key))
    {
        return Err(SimilarityError::InvalidCursor(
            "cursor identity digests are not canonical SHA-256".to_string(),
        ));
    }
    if cursor.snapshot_id != expected_snapshot {
        return Err(SimilarityError::StaleCursor(
            "cursor was issued for a different corpus snapshot (files changed, deleted or added)"
                .to_string(),
        ));
    }
    if cursor.query_id != expected_query {
        return Err(SimilarityError::InvalidCursor(
            "cursor is bound to a different search mode, threshold, filter version or limits"
                .to_string(),
        ));
    }
    if cursor.batch_start > cursor.batch_end || cursor.batch_end > cursor.candidate_count {
        return Err(SimilarityError::InvalidCursor(
            "cursor candidate offsets are outside the candidate basis".to_string(),
        ));
    }
    if cursor.candidate_count > 0 && cursor.batch_end == cursor.batch_start {
        if cursor.match_offset != 0 {
            return Err(SimilarityError::InvalidCursor(
                "cursor with an unevaluated batch must have match_offset 0".to_string(),
            ));
        }
        if cursor.batch_start >= cursor.candidate_count {
            return Err(SimilarityError::InvalidCursor(
                "cursor points past the end of the candidate basis".to_string(),
            ));
        }
    }
    if cursor.batch_end > cursor.batch_start && cursor.match_offset > cursor.candidate_count {
        return Err(SimilarityError::InvalidCursor(
            "cursor match offset is outside the candidate basis".to_string(),
        ));
    }
    if cursor.candidate_count == 0 {
        return Err(SimilarityError::InvalidCursor(
            "cursor cannot reference an empty candidate basis".to_string(),
        ));
    }
    Ok(cursor)
}

fn snapshot_identity(
    observations: &[(String, u64)],
    indexed: &[Indexed],
    skipped_count: usize,
    skipped_sample: &[CorpusSkippedEntry],
) -> String {
    let mut material = String::from("layertrace.similarity.snapshot.v2\n");
    for (path, size) in observations {
        material.push_str(&format!("W|{path}|{size}\n"));
    }
    for item in indexed {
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
    material.push_str(&format!("SKIPPED_COUNT|{skipped_count}\n"));
    for skipped in skipped_sample {
        material.push_str(&format!("S|{}|{}\n", skipped.path, skipped.reason));
    }
    domain_digest("layertrace.similarity.snapshot.v2", material.as_bytes())
}

fn query_identity(
    mode: SearchMode,
    snapshot_id: &str,
    min_score: f64,
    limits: &SimilarityLimits,
) -> String {
    let mut query_limits = limits.clone();
    // Page size is a display choice: changing it across pages does not change
    // candidate membership, score or ranking. Every other effective limit is
    // part of the cursor query identity.
    query_limits.max_results = 1;
    let limits_json = serde_json::to_string(&query_limits).unwrap_or_default();
    let material = format!(
        "query.v1\nmode={}\ncandidate_basis={}\ncandidate_filter={}\nsnapshot={}\nmin_score_micros={}\nalgorithm={}\nfingerprint={}\nlimits={}\n",
        mode.as_str(),
        mode.candidate_basis(),
        mode.candidate_filter_version(),
        snapshot_id,
        score_micros(min_score),
        SIMILARITY_ALGORITHM_VERSION,
        FINGERPRINT_VERSION,
        limits_json
    );
    domain_digest("layertrace.similarity.cursor.query.v1", material.as_bytes())
}

fn pair_reference(ordinal: usize, pair: (usize, usize), indexed: &[Indexed]) -> PairReference {
    PairReference {
        candidate_ordinal: ordinal,
        path_a: indexed[pair.0].entry.path.clone(),
        path_b: indexed[pair.1].entry.path.clone(),
        sha256_a: indexed[pair.0].entry.sha256.clone(),
        sha256_b: indexed[pair.1].entry.sha256.clone(),
        format: indexed[pair.0].entry.format.clone(),
    }
}

fn estimate_match_bytes(comparison: &PairwiseComparison) -> u64 {
    serialized_size_bytes(comparison).saturating_add(256)
}

fn estimate_matches_bytes(matches: &[CorpusMatch]) -> u64 {
    let mut total = 0u64;
    for matched in matches {
        total = total.saturating_add(estimate_match_bytes(&matched.comparison));
    }
    total
}

fn estimate_formats_bytes(formats: &[String]) -> u64 {
    let mut total = 64u64;
    for format in formats {
        total = total.saturating_add(format.len() as u64).saturating_add(48);
    }
    total
}

fn estimate_walk_bytes(walk: &WalkOutcome) -> u64 {
    let mut total = 256u64;
    for (relative, path) in &walk.files {
        total = total
            .saturating_add(relative.len() as u64)
            .saturating_add(path.as_os_str().len() as u64)
            .saturating_add(96);
    }
    for skipped in walk.skipped_sample.iter() {
        total = total
            .saturating_add(skipped.path.len() as u64)
            .saturating_add(skipped.reason.len() as u64)
            .saturating_add(96);
    }
    total
}

fn estimate_snapshot_file_records_bytes(walk: &WalkOutcome) -> u64 {
    let mut total = 128u64;
    for (relative, _) in &walk.files {
        total = total
            .saturating_add(relative.len() as u64)
            .saturating_add(256);
    }
    total
}

fn estimate_reuse_observations_bytes(walk: &WalkOutcome) -> u64 {
    let mut total = 256u64;
    for (relative, _) in &walk.files {
        total = total
            .saturating_add(relative.len() as u64)
            .saturating_add(48);
    }
    for skipped in walk.skipped_sample.iter() {
        total = total
            .saturating_add(skipped.path.len() as u64)
            .saturating_add(skipped.reason.len() as u64)
            .saturating_add(96);
    }
    // Bound for skipped-sample clones built alongside observations.
    total.saturating_add((MAX_SKIPPED_SAMPLE as u64).saturating_mul(96))
}

fn estimate_candidate_filter_work(
    formats: &[String],
    indexed: &[Indexed],
) -> Result<u64, SimilarityError> {
    let mut token_total = 64u64;
    for item in indexed {
        token_total = token_total
            .saturating_add(token_set_estimate_bytes(&item.tokens_v2))
            .saturating_add(item.profile_key.len() as u64)
            .saturating_add(128);
    }
    let format_total =
        checked_format_total_entries(formats.iter().map(|format| format.len() as u64))?;
    let mut same_format_counts: BTreeMap<&str, u64> = BTreeMap::new();
    for format in formats {
        *same_format_counts.entry(format.as_str()).or_insert(0) += 1;
    }
    let same_format_pairs: u64 = same_format_counts
        .values()
        .map(|count| count.saturating_mul(count.saturating_sub(1)) / 2)
        .fold(0u64, u64::saturating_add);
    Ok(estimate_candidate_filter_work_parts(
        token_total,
        format_total,
        formats.len(),
        same_format_pairs,
    ))
}

/// Checked accumulation for the per-format memory estimate entry
/// (`format.len() + 48`). Overflow is reported as an explicit resource-limit
/// error instead of silently saturating to an incorrect estimate. In the
/// production engine formats come from the bounded parser (`PE`/`ELF`/`MACH_O`)
/// so overflow is unreachable, but the arithmetic is explicit for hostile or
/// future callers.
fn checked_format_total_entries<I>(lengths: I) -> Result<u64, SimilarityError>
where
    I: IntoIterator<Item = u64>,
{
    let mut total = 0u64;
    for length in lengths {
        let entry = length
            .checked_add(48)
            .ok_or_else(|| SimilarityError::LimitExceeded {
                what: "candidate_filter_format_estimate".to_string(),
                actual: u64::MAX,
                limit: u64::MAX,
            })?;
        total = total
            .checked_add(entry)
            .ok_or_else(|| SimilarityError::LimitExceeded {
                what: "candidate_filter_format_estimate".to_string(),
                actual: u64::MAX,
                limit: u64::MAX,
            })?;
    }
    Ok(total)
}

fn estimate_candidate_filter_work_parts(
    token_total: u64,
    format_total: u64,
    file_count: usize,
    same_format_pairs: u64,
) -> u64 {
    // V0.3.4.1 accounting: candidate pairs are stored in a BTreeSet bounded by
    // min(same_format_pairs, candidate cap), and converted to a Vec while the
    // work charge is still held. Charge both conservatively (64 B node +
    // 16 B Vec slot + slack per maximum candidate). V0.3.4.1 removed the
    // intermediate overlap-pair map entirely (row-at-a-time dense counts).
    let candidate_pair_bound =
        same_format_pairs.min(SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS as u64);
    let pair_storage_bound = candidate_pair_bound.saturating_mul(96);
    // Per-row dense overlap count vector (u32 per indexed file, with slack).
    let row_counts_bound = (file_count as u64).saturating_mul(16);
    // Working maps: document frequency, rare-token index, full token index,
    // kept-token vectors, profile/format buckets (multiplier 4 is conservative
    // for the serialized-size-based token estimate, not an exact byte measure).
    token_total
        .saturating_mul(4)
        .saturating_add(format_total)
        .saturating_add(1024)
        .saturating_add(pair_storage_bound)
        .saturating_add(row_counts_bound)
}

struct BuiltCandidateBasis {
    basis: CandidateBasis,
    candidate_count: usize,
    candidate_cap_truncated: bool,
    work_budget_exhausted: bool,
    work_units: u64,
}

fn estimate_candidate_basis_bytes(pair_count: usize) -> u64 {
    (pair_count as u64).saturating_mul(16).saturating_add(64)
}

#[allow(clippy::too_many_arguments)]
fn build_candidate_basis(
    mode: SearchMode,
    formats: &[String],
    indexed: &[Indexed],
    possible_comparable: usize,
    started: Instant,
    timeout_ms: u64,
    candidate_work_budget: u64,
    budget: &mut MemoryBudget,
) -> Result<BuiltCandidateBasis, SimilarityError> {
    match mode {
        SearchMode::Complete => Ok(BuiltCandidateBasis {
            basis: CandidateBasis::Complete,
            candidate_count: possible_comparable,
            candidate_cap_truncated: false,
            work_budget_exhausted: false,
            work_units: 0,
        }),
        SearchMode::Indexed | SearchMode::Bounded => {
            let work_charge = estimate_candidate_filter_work(formats, indexed)?;
            budget.charge("candidate_filter_work", work_charge)?;
            let candidate_tokens: Vec<&BTreeSet<String>> =
                indexed.iter().map(|item| &item.tokens_v2).collect();
            let profile_keys: Vec<&str> = indexed
                .iter()
                .map(|item| item.profile_key.as_str())
                .collect();
            let incomplete_surface: Vec<bool> =
                indexed.iter().map(|item| item.incomplete_surface).collect();
            let mut deadline_check = || deadline_reached(started, timeout_ms);
            let outcome = select_candidate_pairs_v4_core(
                formats,
                &candidate_tokens,
                &profile_keys,
                &incomplete_surface,
                SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS,
                candidate_work_budget,
                &mut deadline_check,
            );
            // Candidate-filter working maps/vectors are released once the
            // sorted basis is built; only the bounded pair vector is retained.
            budget.release(work_charge);
            if outcome.deadline_exceeded {
                return Err(SimilarityError::Timeout {
                    elapsed_ms: elapsed_ms(started),
                    limit_ms: timeout_ms,
                });
            }
            let pair_count = outcome.pairs.len();
            budget.charge(
                "candidate_pairs_basis",
                estimate_candidate_basis_bytes(pair_count),
            )?;
            Ok(BuiltCandidateBasis {
                basis: CandidateBasis::Indexed(outcome.pairs),
                candidate_count: pair_count,
                candidate_cap_truncated: outcome.candidate_cap_truncated,
                work_budget_exhausted: outcome.work_budget_exhausted,
                work_units: outcome.work_units,
            })
        }
    }
}

fn incomplete_surface(fingerprint: &Fingerprint) -> bool {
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

struct FreshIndexOutcome {
    indexed: Vec<Indexed>,
    observations: Vec<(String, u64)>,
    skipped_count: usize,
    skipped_sample: Vec<CorpusSkippedEntry>,
    files: Vec<SnapshotFileRecord>,
    fingerprint_attempts: usize,
    fingerprinted_files: usize,
    fingerprint_bytes_read: u64,
    candidate_tokens_computed_files: usize,
}

enum FreshFileOutcome {
    Indexed {
        item: Indexed,
        read_bytes: u64,
    },
    Skipped {
        reason: String,
        sha256: Option<String>,
        read_bytes: u64,
    },
}

fn index_corpus_fresh(
    walk: &WalkOutcome,
    limits: &SimilarityLimits,
    budget: &mut MemoryBudget,
    started: Instant,
    timeout_ms: u64,
    collect_snapshot_records: bool,
) -> Result<FreshIndexOutcome, SimilarityError> {
    let mut skipped_count = walk.skipped_count;
    let mut skipped_sample = walk.skipped_sample.clone();
    let mut total_bytes: u64 = 0;
    let mut indexed: Vec<Indexed> = Vec::new();
    let mut observations: Vec<(String, u64)> = Vec::with_capacity(walk.files.len());
    let mut files: Vec<SnapshotFileRecord> = if collect_snapshot_records {
        Vec::with_capacity(walk.files.len())
    } else {
        Vec::new()
    };
    let mut fingerprint_attempts = 0usize;
    let mut fingerprinted_files = 0usize;
    let mut fingerprint_bytes_read = 0u64;
    let mut candidate_tokens_computed_files = 0usize;

    for (relative, path) in &walk.files {
        check_deadline(started, timeout_ms)?;
        let metadata = fs::metadata(path).map_err(|source| SimilarityError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let metadata_len = metadata.len();
        if metadata_len > limits.max_file_size {
            observations.push((relative.clone(), metadata_len));
            skipped_count = skipped_count.saturating_add(1);
            if skipped_sample.len() < MAX_SKIPPED_SAMPLE {
                skipped_sample.push(CorpusSkippedEntry {
                    path: relative.clone(),
                    reason: "FILE_TOO_LARGE".to_string(),
                });
            }
            if collect_snapshot_records {
                files.push(SnapshotFileRecord {
                    path: relative.clone(),
                    size_bytes: metadata_len,
                    sha256: None,
                    skip_reason: Some("FILE_TOO_LARGE".to_string()),
                    indexed_index: None,
                });
            }
            continue;
        }
        let projected = total_bytes.saturating_add(metadata_len);
        if projected > limits.max_total_bytes {
            return Err(SimilarityError::LimitExceeded {
                what: "max_total_bytes".to_string(),
                actual: projected,
                limit: limits.max_total_bytes,
            });
        }

        budget.charge("input_file_bytes", metadata_len)?;
        let mut charged = metadata_len;
        let result = (|| -> Result<FreshFileOutcome, SimilarityError> {
            let bytes = read_bounded_bytes(path, limits.max_file_size)?;
            let read_len = bytes.len() as u64;
            if read_len > charged {
                let extra = read_len - charged;
                budget.charge("input_file_bytes_actual", extra)?;
                charged = read_len;
            }
            let projected = total_bytes.saturating_add(read_len);
            if projected > limits.max_total_bytes {
                return Err(SimilarityError::LimitExceeded {
                    what: "max_total_bytes".to_string(),
                    actual: projected,
                    limit: limits.max_total_bytes,
                });
            }
            total_bytes = projected;
            let fingerprint = match fingerprint_bytes(&bytes, relative, limits) {
                Ok(fingerprint) => fingerprint,
                Err(SimilarityError::UnsupportedFormat { .. }) => {
                    return Ok(FreshFileOutcome::Skipped {
                        reason: "UNSUPPORTED_FORMAT".to_string(),
                        sha256: Some(sha256_hex(&bytes)),
                        read_bytes: read_len,
                    });
                }
                Err(SimilarityError::MalformedBinary { .. }) => {
                    return Ok(FreshFileOutcome::Skipped {
                        reason: "MALFORMED_BINARY".to_string(),
                        sha256: Some(sha256_hex(&bytes)),
                        read_bytes: read_len,
                    });
                }
                Err(SimilarityError::InputTooLarge { .. }) => {
                    return Ok(FreshFileOutcome::Skipped {
                        reason: "FILE_TOO_LARGE".to_string(),
                        sha256: None,
                        read_bytes: read_len,
                    });
                }
                Err(error) => return Err(error),
            };
            let tokens = feature_tokens(&fingerprint.normalized);
            let tokens_v2 = tokens.candidate_tokens_v2();
            let profile_key = tokens.candidate_profile_key();
            let incomplete_surface = incomplete_surface(&fingerprint);
            let entry = CorpusEntry {
                path: relative.clone(),
                sha256: fingerprint.exact_identity.sha256.clone(),
                size_bytes: fingerprint.exact_identity.size_bytes,
                format: fingerprint.parser.format.clone(),
                normalized_fingerprint_sha256: fingerprint.normalized_fingerprint_sha256.clone(),
            };
            let item = Indexed {
                entry,
                fingerprint,
                tokens_v2,
                profile_key,
                incomplete_surface,
            };
            let estimated = snapshot::estimate_snapshot_index_entry_bytes(&item);
            budget.charge("indexed_fingerprint_estimate", estimated)?;
            Ok(FreshFileOutcome::Indexed {
                item,
                read_bytes: read_len,
            })
        })();
        budget.release(charged);
        match result? {
            FreshFileOutcome::Indexed { item, read_bytes } => {
                observations.push((relative.clone(), read_bytes));
                fingerprint_attempts = fingerprint_attempts.saturating_add(1);
                fingerprinted_files = fingerprinted_files.saturating_add(1);
                fingerprint_bytes_read = fingerprint_bytes_read.saturating_add(read_bytes);
                candidate_tokens_computed_files = candidate_tokens_computed_files.saturating_add(1);
                let indexed_index = indexed.len();
                if collect_snapshot_records {
                    files.push(SnapshotFileRecord {
                        path: relative.clone(),
                        size_bytes: item.entry.size_bytes,
                        sha256: Some(item.entry.sha256.clone()),
                        skip_reason: None,
                        indexed_index: Some(indexed_index),
                    });
                }
                indexed.push(item);
            }
            FreshFileOutcome::Skipped {
                reason,
                sha256,
                read_bytes,
            } => {
                fingerprint_attempts = fingerprint_attempts.saturating_add(1);
                fingerprint_bytes_read = fingerprint_bytes_read.saturating_add(read_bytes);
                skipped_count = skipped_count.saturating_add(1);
                if skipped_sample.len() < MAX_SKIPPED_SAMPLE {
                    skipped_sample.push(CorpusSkippedEntry {
                        path: relative.clone(),
                        reason: reason.clone(),
                    });
                }
                let record_size = if sha256.is_some() {
                    read_bytes
                } else {
                    metadata_len
                };
                observations.push((relative.clone(), record_size));
                if collect_snapshot_records {
                    files.push(SnapshotFileRecord {
                        path: relative.clone(),
                        size_bytes: record_size,
                        sha256,
                        skip_reason: Some(reason),
                        indexed_index: None,
                    });
                }
            }
        }
    }
    Ok(FreshIndexOutcome {
        indexed,
        observations,
        skipped_count,
        skipped_sample,
        files,
        fingerprint_attempts,
        fingerprinted_files,
        fingerprint_bytes_read,
        candidate_tokens_computed_files,
    })
}

struct ReuseData {
    indexed: Vec<Indexed>,
    observations: Vec<(String, u64)>,
    skipped_count: usize,
    skipped_sample: Vec<CorpusSkippedEntry>,
    verification_sha256_files: usize,
    verification_bytes_read: u64,
}

fn reuse_loaded_snapshot(
    walk: &WalkOutcome,
    loaded: LoadedSnapshot,
    budget: &mut MemoryBudget,
    started: Instant,
    timeout_ms: u64,
) -> Result<ReuseData, SimilarityError> {
    let retained_charge = loaded.retained_charge;
    let observation_charge = estimate_reuse_observations_bytes(walk);
    if let Err(error) = budget.charge("corpus_observations", observation_charge) {
        budget.release(retained_charge);
        return Err(error);
    }
    let result = (|| -> Result<ReuseData, SimilarityError> {
        let payload: SnapshotPayload = loaded.payload;
        if walk.skipped_count != payload.walk_skipped_count
            || walk.skipped_sample != payload.walk_skipped_sample
        {
            return Err(SimilarityError::StaleSnapshot(
                "corpus directory entry set changed since snapshot creation".to_string(),
            ));
        }
        if walk.files.len() != payload.files.len() {
            return Err(SimilarityError::StaleSnapshot(
                "corpus file set changed since snapshot creation".to_string(),
            ));
        }
        let mut observations: Vec<(String, u64)> = Vec::with_capacity(walk.files.len());
        let mut skipped_count = walk.skipped_count;
        let mut skipped_sample = walk.skipped_sample.clone();
        let mut verification_sha256_files = 0usize;
        let mut verification_bytes_read = 0u64;
        for ((relative, path), record) in walk.files.iter().zip(payload.files.iter()) {
            check_deadline(started, timeout_ms)?;
            if relative != &record.path {
                return Err(SimilarityError::StaleSnapshot(format!(
                    "corpus file set changed at relative path '{}'",
                    relative
                )));
            }
            let metadata = match fs::metadata(path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(SimilarityError::StaleSnapshot(format!(
                        "corpus file '{}' was removed after snapshot creation",
                        relative
                    )));
                }
                Err(source) => {
                    return Err(SimilarityError::Io {
                        path: path.display().to_string(),
                        source,
                    });
                }
            };
            if metadata.len() != record.size_bytes {
                return Err(SimilarityError::StaleSnapshot(format!(
                    "corpus file '{}' size changed since snapshot creation",
                    relative
                )));
            }
            observations.push((relative.clone(), metadata.len()));
            if let Some(reason) = &record.skip_reason {
                skipped_count = skipped_count.saturating_add(1);
                if skipped_sample.len() < MAX_SKIPPED_SAMPLE {
                    skipped_sample.push(CorpusSkippedEntry {
                        path: relative.clone(),
                        reason: reason.clone(),
                    });
                }
                if reason == "FILE_TOO_LARGE" {
                    continue;
                }
            }
            let expected_sha = record.sha256.as_deref().ok_or_else(|| {
                SimilarityError::InvalidSnapshot(
                    "snapshot file record is missing SHA-256 during verification".to_string(),
                )
            })?;
            let hashed = snapshot::stream_file_sha256(path, started, timeout_ms)?;
            verification_sha256_files = verification_sha256_files.saturating_add(1);
            verification_bytes_read = verification_bytes_read.saturating_add(hashed.bytes_read);
            if hashed.bytes_read != record.size_bytes {
                return Err(SimilarityError::StaleSnapshot(format!(
                    "corpus file '{}' size changed during snapshot verification",
                    relative
                )));
            }
            if hashed.sha256 != expected_sha {
                return Err(SimilarityError::StaleSnapshot(format!(
                    "corpus file '{}' content SHA-256 changed since snapshot creation",
                    relative
                )));
            }
        }
        if skipped_count != payload.skipped_count || skipped_sample != payload.skipped_sample {
            return Err(SimilarityError::StaleSnapshot(
                "corpus skipped-file accounting changed since snapshot creation".to_string(),
            ));
        }
        let actual_snapshot_id = snapshot_identity(
            &observations,
            &payload.indexed,
            skipped_count,
            &skipped_sample,
        );
        if actual_snapshot_id != payload.snapshot_id {
            return Err(SimilarityError::InvalidSnapshot(
                "snapshot_id does not match the verified corpus/index state".to_string(),
            ));
        }
        Ok(ReuseData {
            indexed: payload.indexed,
            observations,
            skipped_count,
            skipped_sample,
            verification_sha256_files,
            verification_bytes_read,
        })
    })();
    if result.is_err() {
        budget.release(observation_charge);
        budget.release(retained_charge);
    }
    result
}

struct EvaluatedBatch {
    start: usize,
    planned_end: usize,
    end: usize,
    matches: Vec<CorpusMatch>,
    timed_out: bool,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_batch_range(
    indexed: &[Indexed],
    basis: &CandidateBasis,
    formats: &[String],
    possible_comparable: usize,
    start: usize,
    planned_end: usize,
    limits: &SimilarityLimits,
    min_score: f64,
    started: Instant,
    timeout_ms: u64,
    allow_graceful_timeout: bool,
    budget: &mut MemoryBudget,
) -> Result<EvaluatedBatch, SimilarityError> {
    let mut matches: Vec<CorpusMatch> = Vec::new();
    let mut evaluated = 0usize;
    let mut timed_out = false;
    for ordinal in start..planned_end {
        if deadline_reached(started, timeout_ms) {
            if allow_graceful_timeout && evaluated > 0 {
                timed_out = true;
                break;
            }
            return Err(SimilarityError::Timeout {
                elapsed_ms: elapsed_ms(started),
                limit_ms: timeout_ms,
            });
        }
        let (i, j) = basis
            .pair_at(ordinal, formats, possible_comparable)
            .ok_or_else(|| {
                SimilarityError::InvalidResult(format!(
                    "candidate ordinal {ordinal} is outside the candidate basis"
                ))
            })?;
        let comparison =
            compare_fingerprints(&indexed[i].fingerprint, &indexed[j].fingerprint, limits);
        validate_comparison(&comparison)?;
        let include = comparison.exact_identity.identical
            || comparison.overall_score.unwrap_or(0.0) >= min_score;
        if include {
            budget.charge("retained_batch_match", estimate_match_bytes(&comparison))?;
            matches.push(CorpusMatch {
                rank: 0,
                comparison,
            });
        }
        evaluated += 1;
    }
    matches.sort_by(compare_match_order);
    Ok(EvaluatedBatch {
        start,
        planned_end,
        end: start + evaluated,
        matches,
        timed_out,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_search_page(
    root: &Path,
    limits: &SimilarityLimits,
    options: &CorpusSearchOptions,
    strict_timeout: bool,
    candidate_work_budget: u64,
) -> Result<CorpusSearchResult, SimilarityError> {
    if !options.min_score.is_finite() {
        return Err(SimilarityError::InvalidResult(
            "min_score must be a finite number".to_string(),
        ));
    }
    let min_score = round6(options.min_score.clamp(0.0, 1.0));
    let mut effective = limits.clone().sanitized();
    if let Some(requested) = options.max_results {
        effective.max_results = requested.clamp(1, SimilarityLimits::HARD_MAX_RESULTS);
    }
    let started = Instant::now();
    let timeout_ms = effective.timeout_ms;
    let mode = options.mode;
    let page_size = effective.max_results;
    let report_execution = options.snapshot.is_some() || options.memory_budget_bytes.is_some();
    let mut budget = MemoryBudget::resolve(options.memory_budget_bytes);

    let walk = collect_corpus_files(root, &effective)?;
    check_deadline(started, timeout_ms)?;
    let corpus_key = crate::snapshot::corpus_key(root)?;
    let walk_charge = estimate_walk_bytes(&walk);
    budget.charge("walk_corpus_entries", walk_charge)?;

    // Snapshot preparation is binding-only (creates/validates the cache
    // directory and derives the deterministic per-corpus snapshot path).
    let snapshot_context = match &options.snapshot {
        Some(requested) => {
            let sanitized = requested.clone().sanitized();
            let (_, key, target) = crate::snapshot::prepare_snapshot_location(root, &sanitized)?;
            Some((sanitized, key, target))
        }
        None => None,
    };

    let mut snapshot_status = "DISABLED".to_string();
    let mut snapshot_file: Option<String> = None;
    let mut snapshot_file_bytes = 0u64;
    let mut verified_files = 0usize;
    let mut verification_sha256_files = 0usize;
    let mut verification_bytes_read = 0u64;
    let mut reused_indexed_files = 0usize;
    let mut fingerprint_attempts = 0usize;
    let mut fingerprinted_files = 0usize;
    let mut fingerprint_bytes_read = 0u64;
    let mut candidate_tokens_computed_files = 0usize;
    let mut reuse_outcome: Option<ReuseData> = None;
    let mut snapshot_needs_write = false;
    let mut allow_snapshot_replace = false;

    if let Some((snapshot_options, corpus_key, target)) = &snapshot_context {
        match crate::snapshot::read_snapshot_file(
            target,
            corpus_key,
            &effective,
            snapshot_options,
            &mut budget,
            started,
            timeout_ms,
        )? {
            Some(loaded) => {
                let loaded_file_bytes = loaded.file_bytes;
                let loaded_charge = loaded.retained_charge;
                if snapshot_options.refresh {
                    // The snapshot passed full structural/integrity validation;
                    // explicit refresh rebuilds and replaces it.
                    budget.release(loaded_charge);
                    drop(loaded);
                    snapshot_status = "REFRESHED".to_string();
                    snapshot_needs_write = true;
                    allow_snapshot_replace = true;
                } else {
                    match reuse_loaded_snapshot(&walk, loaded, &mut budget, started, timeout_ms) {
                        Ok(reused) => {
                            snapshot_status = "REUSED".to_string();
                            snapshot_file =
                                Some(bound_string(&target.display().to_string(), 1024).0);
                            snapshot_file_bytes = loaded_file_bytes;
                            verified_files = walk.files.len();
                            verification_sha256_files = reused.verification_sha256_files;
                            verification_bytes_read = reused.verification_bytes_read;
                            reused_indexed_files = reused.indexed.len();
                            reused_indexed_files = reused_indexed_files.min(effective.max_files);
                            reuse_outcome = Some(reused);
                        }
                        Err(SimilarityError::StaleSnapshot(reason)) if snapshot_options.refresh => {
                            // Only a fully validated engine snapshot may be
                            // replaced after a stale-set mismatch and explicit
                            // refresh. Corrupt/foreign files never reach here.
                            let _ = reason;
                            snapshot_status = "REFRESHED".to_string();
                            snapshot_needs_write = true;
                            allow_snapshot_replace = true;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            None => {
                snapshot_status = "CREATED".to_string();
                snapshot_needs_write = true;
                allow_snapshot_replace = false;
            }
        }
    }

    let (indexed, observations, skipped_count, skipped_sample) = if let Some(reused) = reuse_outcome
    {
        (
            reused.indexed,
            reused.observations,
            reused.skipped_count,
            reused.skipped_sample,
        )
    } else {
        // Charge for the observation vector built alongside fresh indexing,
        // and for snapshot file records only when a snapshot will be written.
        budget.charge(
            "corpus_observations",
            estimate_reuse_observations_bytes(&walk),
        )?;
        let collect_snapshot_records = snapshot_context.is_some();
        if collect_snapshot_records {
            budget.charge(
                "snapshot_file_records",
                estimate_snapshot_file_records_bytes(&walk),
            )?;
        }
        let fresh = index_corpus_fresh(
            &walk,
            &effective,
            &mut budget,
            started,
            timeout_ms,
            collect_snapshot_records,
        )?;
        fingerprint_attempts = fresh.fingerprint_attempts;
        fingerprinted_files = fresh.fingerprinted_files;
        fingerprint_bytes_read = fresh.fingerprint_bytes_read;
        candidate_tokens_computed_files = fresh.candidate_tokens_computed_files;
        if snapshot_context.is_some() && snapshot_needs_write {
            let (snapshot_options, corpus_key, target) = snapshot_context
                .as_ref()
                .expect("snapshot context exists when write is requested");
            let snapshot_id = snapshot_identity(
                &fresh.observations,
                &fresh.indexed,
                fresh.skipped_count,
                &fresh.skipped_sample,
            );
            let created_unix_ms = crate::snapshot::now_unix_ms();
            let written = crate::snapshot::write_snapshot_file(
                target,
                allow_snapshot_replace,
                SnapshotWriteData {
                    snapshot_id: &snapshot_id,
                    corpus_key,
                    created_unix_ms,
                    limits: &effective,
                    files: &fresh.files,
                    indexed: &fresh.indexed,
                    walk_skipped_count: walk.skipped_count,
                    walk_skipped_sample: &walk.skipped_sample,
                    skipped_count: fresh.skipped_count,
                    skipped_sample: &fresh.skipped_sample,
                },
                snapshot_options,
                &mut budget,
            )?;
            snapshot_file = Some(bound_string(&target.display().to_string(), 1024).0);
            snapshot_file_bytes = written;
        }
        (
            fresh.indexed,
            fresh.observations,
            fresh.skipped_count,
            fresh.skipped_sample,
        )
    };
    check_deadline(started, timeout_ms)?;

    let indexed_count = indexed.len();
    let excluded_count = skipped_count;
    let input_files = indexed_count.saturating_add(excluded_count);
    let total_pairs_all_input_files = input_files.saturating_mul(input_files.saturating_sub(1)) / 2;
    let indexed_unordered_pairs = indexed_count.saturating_mul(indexed_count.saturating_sub(1)) / 2;
    let formats: Vec<String> = indexed
        .iter()
        .map(|item| item.entry.format.clone())
        .collect();
    budget.charge("indexed_formats", estimate_formats_bytes(&formats))?;
    let possible_comparable: usize = (0..indexed_count)
        .map(|i| {
            (i + 1..indexed_count)
                .filter(|j| formats[i] == formats[*j])
                .count()
        })
        .sum();
    let snapshot_id = snapshot_identity(&observations, &indexed, skipped_count, &skipped_sample);

    let built = build_candidate_basis(
        mode,
        &formats,
        &indexed,
        possible_comparable,
        started,
        timeout_ms,
        candidate_work_budget,
        &mut budget,
    )?;
    let basis = built.basis;
    let candidate_count = built.candidate_count;
    let candidate_list_truncated = built.candidate_cap_truncated;
    let candidate_work_budget_exhausted = built.work_budget_exhausted;
    let candidate_work_units = built.work_units;
    check_deadline(started, timeout_ms)?;

    let query_id = query_identity(mode, &snapshot_id, min_score, &effective);
    let cursor_state = match &options.cursor {
        Some(token) => Some(decode_cursor_token(token, &snapshot_id, &query_id)?),
        None => None,
    };
    if let Some(cursor) = &cursor_state {
        if cursor
            .corpus_key
            .as_deref()
            .is_some_and(|key| key != corpus_key)
        {
            return Err(SimilarityError::StaleCursor(
                "cursor was issued for a different corpus root path".to_string(),
            ));
        }
        if cursor.candidate_count != candidate_count
            || cursor.candidate_enumeration_truncated != candidate_list_truncated
        {
            return Err(SimilarityError::InvalidCursor(
                "cursor candidate basis does not match the current deterministic candidate list"
                    .to_string(),
            ));
        }
    }
    let pages_emitted_before = cursor_state
        .as_ref()
        .map(|cursor| cursor.pages_emitted)
        .unwrap_or(0);
    let matches_emitted_before = cursor_state
        .as_ref()
        .map(|cursor| cursor.matches_emitted)
        .unwrap_or(0);

    let batch: EvaluatedBatch;
    let match_offset: usize;
    match cursor_state {
        None => {
            if candidate_count == 0 {
                batch = EvaluatedBatch {
                    start: 0,
                    planned_end: 0,
                    end: 0,
                    matches: Vec::new(),
                    timed_out: false,
                };
                match_offset = 0;
            } else {
                let planned_end = effective.max_candidate_pairs.min(candidate_count);
                batch = evaluate_batch_range(
                    &indexed,
                    &basis,
                    &formats,
                    possible_comparable,
                    0,
                    planned_end,
                    &effective,
                    min_score,
                    started,
                    timeout_ms,
                    !strict_timeout,
                    &mut budget,
                )?;
                match_offset = 0;
            }
        }
        Some(cursor) => {
            if cursor.batch_end > cursor.batch_start {
                // Re-evaluate the exact already-evaluated batch so match
                // offsets remain stable. A timeout here is an error because a
                // partial slice of this batch could silently reorder/skip.
                let existing = evaluate_batch_range(
                    &indexed,
                    &basis,
                    &formats,
                    possible_comparable,
                    cursor.batch_start,
                    cursor.batch_end,
                    &effective,
                    min_score,
                    started,
                    timeout_ms,
                    false,
                    &mut budget,
                )?;
                if cursor.match_offset < existing.matches.len() {
                    batch = existing;
                    match_offset = cursor.match_offset;
                } else {
                    if cursor.match_offset > existing.matches.len() {
                        return Err(SimilarityError::InvalidCursor(
                            "cursor match offset exceeds the matches in its evaluated batch"
                                .to_string(),
                        ));
                    }
                    if cursor.batch_end >= candidate_count {
                        return Err(SimilarityError::InvalidCursor(
                            "cursor does not reference a remaining match or candidate batch"
                                .to_string(),
                        ));
                    }
                    // The re-evaluated previous batch is not part of this
                    // operation's output; release its retained-match
                    // accounting before charging the next candidate batch.
                    let previous_charge = estimate_matches_bytes(&existing.matches);
                    budget.release(previous_charge);
                    drop(existing);
                    let next_start = cursor.batch_end;
                    let next_planned_end = next_start
                        .saturating_add(effective.max_candidate_pairs)
                        .min(candidate_count);
                    batch = evaluate_batch_range(
                        &indexed,
                        &basis,
                        &formats,
                        possible_comparable,
                        next_start,
                        next_planned_end,
                        &effective,
                        min_score,
                        started,
                        timeout_ms,
                        !strict_timeout,
                        &mut budget,
                    )?;
                    match_offset = 0;
                }
            } else {
                // Cursor points to the next candidate batch (not yet evaluated).
                if cursor.batch_start >= candidate_count {
                    return Err(SimilarityError::InvalidCursor(
                        "cursor points past the end of the candidate basis".to_string(),
                    ));
                }
                let next_start = cursor.batch_start;
                let next_planned_end = next_start
                    .saturating_add(effective.max_candidate_pairs)
                    .min(candidate_count);
                batch = evaluate_batch_range(
                    &indexed,
                    &basis,
                    &formats,
                    possible_comparable,
                    next_start,
                    next_planned_end,
                    &effective,
                    min_score,
                    started,
                    timeout_ms,
                    !strict_timeout,
                    &mut budget,
                )?;
                match_offset = 0;
            }
        }
    }

    let batch_matches_total = batch.matches.len();
    if match_offset > batch_matches_total {
        return Err(SimilarityError::InvalidCursor(
            "cursor match offset exceeds batch matches".to_string(),
        ));
    }
    let page_end = match_offset
        .saturating_add(page_size)
        .min(batch_matches_total);
    let mut page_matches: Vec<CorpusMatch> = batch
        .matches
        .into_iter()
        .skip(match_offset)
        .take(page_end.saturating_sub(match_offset))
        .collect();
    for (index, matched) in page_matches.iter_mut().enumerate() {
        matched.rank = index + 1;
    }
    let returned_matches = page_matches.len();
    let remaining_matches_in_batch = batch_matches_total.saturating_sub(page_end);

    let pages_emitted_now = pages_emitted_before.saturating_add(1);
    let matches_emitted_now = matches_emitted_before.saturating_add(returned_matches);
    let mut next_cursor: Option<String> = None;
    let mut continuation_action = "NONE".to_string();
    if remaining_matches_in_batch > 0 {
        let payload = CorpusCursor {
            cursor_version: CURSOR_VERSION.to_string(),
            snapshot_id: snapshot_id.clone(),
            query_id: query_id.clone(),
            corpus_key: Some(corpus_key.clone()),
            candidate_count,
            candidate_enumeration_truncated: candidate_list_truncated,
            batch_start: batch.start,
            batch_end: batch.end,
            match_offset: page_end,
            pages_emitted: pages_emitted_now,
            matches_emitted: matches_emitted_now,
        };
        next_cursor = Some(encode_cursor(&payload)?);
        continuation_action = "NEXT_PAGE".to_string();
    } else if batch.end < candidate_count {
        let payload = CorpusCursor {
            cursor_version: CURSOR_VERSION.to_string(),
            snapshot_id: snapshot_id.clone(),
            query_id: query_id.clone(),
            corpus_key: Some(corpus_key.clone()),
            candidate_count,
            candidate_enumeration_truncated: candidate_list_truncated,
            batch_start: batch.end,
            batch_end: batch.end,
            match_offset: 0,
            pages_emitted: pages_emitted_now,
            matches_emitted: matches_emitted_now,
        };
        next_cursor = Some(encode_cursor(&payload)?);
        continuation_action = "NEXT_CANDIDATE_BATCH".to_string();
    }

    let pairs_evaluated_in_batch = batch.end.saturating_sub(batch.start);
    let pairs_unexamined_in_batch = batch.planned_end.saturating_sub(batch.end);
    let pairs_unexamined = candidate_count.saturating_sub(batch.end);
    let complete_search = !batch.timed_out
        && batch.end == candidate_count
        && !candidate_list_truncated
        && !candidate_work_budget_exhausted;
    let search_status = if complete_search {
        "COMPLETE"
    } else {
        "PARTIAL"
    };
    let mut search_truncation_reasons: Vec<String> = Vec::new();
    if batch.timed_out {
        search_truncation_reasons.push("TIME_BUDGET".to_string());
    }
    if batch.planned_end < candidate_count {
        search_truncation_reasons.push("CANDIDATE_PAIR_BUDGET".to_string());
    }
    if candidate_list_truncated {
        search_truncation_reasons.push("CANDIDATE_ENUMERATION_CAP".to_string());
    }
    if candidate_work_budget_exhausted {
        search_truncation_reasons.push("CANDIDATE_WORK_BUDGET".to_string());
    }
    let pairs_unexamined_reason = if search_truncation_reasons.is_empty() {
        None
    } else {
        Some(search_truncation_reasons.join("+"))
    };

    let last_evaluated_pair = if batch.end > 0 {
        basis
            .pair_at(batch.end - 1, &formats, possible_comparable)
            .map(|pair| pair_reference(batch.end - 1, pair, &indexed))
    } else {
        None
    };
    let first_unexamined_pair = if batch.end < candidate_count {
        basis
            .pair_at(batch.end, &formats, possible_comparable)
            .map(|pair| pair_reference(batch.end, pair, &indexed))
    } else {
        None
    };
    let mut unexamined_pair_sample = Vec::new();
    let sample_end = batch
        .end
        .saturating_add(MAX_UNEXAMINED_PAIR_SAMPLE)
        .min(candidate_count);
    for ordinal in batch.end..sample_end {
        if let Some(pair) = basis.pair_at(ordinal, &formats, possible_comparable) {
            unexamined_pair_sample.push(pair_reference(ordinal, pair, &indexed));
        }
    }
    let unexamined_pair_sample_truncated = pairs_unexamined > unexamined_pair_sample.len();

    let (pairs_skipped_by_candidate_filter, candidate_filter_reduction) = match mode {
        SearchMode::Complete => (Some(0usize), Some(0.0f64)),
        SearchMode::Indexed | SearchMode::Bounded => {
            if candidate_list_truncated || candidate_work_budget_exhausted {
                (None, None)
            } else {
                let skipped = possible_comparable.saturating_sub(candidate_count);
                let reduction = if possible_comparable == 0 {
                    0.0
                } else {
                    1.0 - (candidate_count as f64 / possible_comparable as f64)
                };
                (Some(skipped), Some(reduction))
            }
        }
    };
    let rank_scope = if batch.start == 0
        && batch.end == candidate_count
        && !candidate_list_truncated
        && !candidate_work_budget_exhausted
        && !batch.timed_out
    {
        "FULL_EVALUATED_SET_RANK"
    } else {
        "EVALUATION_BATCH_RANK"
    };
    let candidate_enumeration_rule = match mode {
        SearchMode::Complete => "complete: indexed entries sorted by relative path; pairs (i,j) with i<j and same format enumerated in (i,j) ordinal order; no candidate filter".to_string(),
        SearchMode::Indexed | SearchMode::Bounded => "indexed-v4: same-format pairs (i,j) sorted by relative path ordinal; selected by the union of rare evidence tokens (df<=max(3,ceil(25% of same-format files))), structural profile buckets, incomplete-surface safety bucket, and evidence-token-set Jaccard>=1/4; section names alone excluded; row-at-a-time exact overlap evaluation with explicit candidate cap, deterministic work budget and periodic deadline checks".to_string(),
    };
    let pagination = SearchPagination {
        page_number: pages_emitted_now,
        page_size,
        matches_emitted_before_page: matches_emitted_before,
        match_offset_in_batch: match_offset,
        batch_matches_total,
        returned_matches,
        remaining_matches_in_batch,
        rank_scope: rank_scope.to_string(),
        batch_rank_start: match_offset + 1,
        continuation_available: next_cursor.is_some(),
        continuation_action: continuation_action.clone(),
        next_cursor: next_cursor.clone(),
    };
    let search_envelope = CorpusSearchEnvelope {
        accounting_version: SEARCH_ACCOUNTING_SCHEMA_VERSION.to_string(),
        cursor_version: CURSOR_VERSION.to_string(),
        mode,
        candidate_basis: mode.candidate_basis().to_string(),
        candidate_filter_version: mode.candidate_filter_version().to_string(),
        search_status: search_status.to_string(),
        complete_search,
        exhaustive_search: Some(mode == SearchMode::Complete && complete_search),
        snapshot_id,
        query_id,
        input_files,
        indexed_files: indexed_count,
        excluded_files: excluded_count,
        total_pairs_all_input_files,
        indexed_unordered_pairs,
        possible_comparable_pairs: possible_comparable,
        candidate_pairs_available: candidate_count,
        candidate_enumeration_truncated: candidate_list_truncated,
        candidate_work_budget_exhausted,
        candidate_work_units,
        candidate_work_budget,
        pairs_skipped_by_candidate_filter,
        candidate_filter_reduction,
        batch_start_candidate: batch.start,
        batch_planned_end_candidate: batch.planned_end,
        batch_end_candidate_exclusive: batch.end,
        pairs_evaluated_in_batch,
        pairs_unexamined_in_batch,
        pairs_evaluated_in_session: batch.end,
        pairs_unexamined,
        pairs_unexamined_reason,
        search_truncation_reasons,
        last_evaluated_pair,
        first_unexamined_pair,
        unexamined_pair_sample,
        unexamined_pair_sample_truncated,
        candidate_enumeration_rule,
        matching_pairs_in_evaluated_batch: batch_matches_total,
        displayed_pairs: returned_matches,
        remaining_matching_pairs_in_batch: remaining_matches_in_batch,
        display_truncated: remaining_matches_in_batch > 0,
        display_truncation_reason: if remaining_matches_in_batch > 0 {
            Some("DISPLAY_PAGE_LIMIT".to_string())
        } else {
            None
        },
        continuation_available: next_cursor.is_some(),
        continuation_action,
        pagination,
    };

    let execution = if report_execution {
        Some(CorpusExecutionMetadata {
            accounting_model_version: MEMORY_ACCOUNTING_MODEL_VERSION.to_string(),
            snapshot_status,
            snapshot_file,
            snapshot_file_bytes,
            verified_files,
            verification_sha256_files,
            verification_bytes_read,
            reused_indexed_files,
            fingerprint_attempts,
            fingerprinted_files,
            fingerprint_bytes_read,
            candidate_tokens_computed_files,
            candidate_filter_rebuilt: matches!(mode, SearchMode::Indexed | SearchMode::Bounded),
            memory_budget_bytes: budget.limit_bytes(),
            memory_peak_accounted_bytes: budget.peak_bytes(),
        })
    } else {
        None
    };

    let root_label = bound_string(&root.display().to_string(), 1024).0;
    let result = CorpusSearchResult {
        schema_version: CORPUS_SCHEMA_VERSION.to_string(),
        algorithm_version: SIMILARITY_ALGORITHM_VERSION.to_string(),
        fingerprint_version: FINGERPRINT_VERSION.to_string(),
        root: root_label,
        limits: effective,
        min_score,
        entries: indexed.into_iter().map(|item| item.entry).collect(),
        skipped_count,
        skipped_sample,
        candidate_pairs: pairs_evaluated_in_batch,
        pairs_evaluated: pairs_evaluated_in_batch,
        pairs_truncated: !complete_search || candidate_list_truncated,
        total_matches: batch_matches_total,
        matches: page_matches,
        matches_truncated: batch_matches_total > returned_matches,
        search: Some(search_envelope),
        execution,
    };
    validate_corpus_result(&result)?;
    Ok(result)
}

/// One page of deterministic corpus search with explicit accounting.
///
/// `COMPLETE` and `INDEXED` enforce the wall-clock deadline strictly (timeout
/// error). `BOUNDED` returns a partial page with a continuation cursor when
/// the deadline is reached after at least one candidate evaluation in a new
/// batch.
pub fn search_corpus_page(
    root: &Path,
    limits: &SimilarityLimits,
    options: &CorpusSearchOptions,
) -> Result<CorpusSearchResult, SimilarityError> {
    search_corpus_page_with_work_budget(root, limits, options, DEFAULT_CANDIDATE_WORK_BUDGET)
}

fn search_corpus_page_with_work_budget(
    root: &Path,
    limits: &SimilarityLimits,
    options: &CorpusSearchOptions,
    candidate_work_budget: u64,
) -> Result<CorpusSearchResult, SimilarityError> {
    let strict_timeout = options.mode != SearchMode::Bounded;
    execute_search_page(root, limits, options, strict_timeout, candidate_work_budget)
}

/// Backwards-compatible corpus search.
///
/// This wrapper uses `COMPLETE` reference mode (all same-format pairs, no
/// candidate filter) with strict deadline handling and the first result page,
/// so historical callers never silently lose pairs to a candidate filter.
/// Use [`search_corpus_page`] with `SearchMode::Indexed` or `SearchMode::Bounded`
/// for candidate-filtered or bounded paginated searches.
pub fn search_corpus(
    root: &Path,
    limits: &SimilarityLimits,
    min_score: f64,
    max_results: Option<usize>,
) -> Result<CorpusSearchResult, SimilarityError> {
    let options = CorpusSearchOptions::new(SearchMode::Complete, min_score, max_results);
    execute_search_page(root, limits, &options, true, DEFAULT_CANDIDATE_WORK_BUDGET)
}

fn validate_pair_reference(
    pair: &PairReference,
    envelope: &CorpusSearchEnvelope,
) -> Result<(), SimilarityError> {
    if pair.candidate_ordinal >= envelope.candidate_pairs_available
        || pair.path_a.is_empty()
        || pair.path_b.is_empty()
        || !layertrace_core::is_sha256_hex(&pair.sha256_a)
        || !layertrace_core::is_sha256_hex(&pair.sha256_b)
    {
        return Err(SimilarityError::InvalidResult(
            "search accounting pair reference is invalid".to_string(),
        ));
    }
    Ok(())
}

/// Validate a corpus search result document (legacy or V0.3.2 envelope).
pub fn validate_corpus_result(result: &CorpusSearchResult) -> Result<(), SimilarityError> {
    if result.schema_version != CORPUS_SCHEMA_VERSION {
        return Err(SimilarityError::InvalidResult(format!(
            "unsupported corpus schema '{}'",
            result.schema_version
        )));
    }
    // Version constants may advance across releases while historical reports
    // remain readable: accept legacy fingerprint/comparison versions here and
    // rely on validate_comparison for the per-match version consistency.
    if result.algorithm_version != SIMILARITY_ALGORITHM_VERSION {
        return Err(SimilarityError::InvalidResult(
            "corpus result version does not match the engine".to_string(),
        ));
    }
    if !is_supported_fingerprint_version(&result.fingerprint_version) {
        return Err(SimilarityError::InvalidResult(
            "corpus result fingerprint version is not supported".to_string(),
        ));
    }
    if !result.min_score.is_finite() || !(0.0..=1.0).contains(&result.min_score) {
        return Err(SimilarityError::InvalidResult(
            "min_score is outside [0, 1]".to_string(),
        ));
    }
    if result.entries.len() > SimilarityLimits::HARD_MAX_FILES {
        return Err(SimilarityError::InvalidResult(
            "corpus entries exceed the hard file limit".to_string(),
        ));
    }
    if result.matches.len() > SimilarityLimits::HARD_MAX_RESULTS
        || result.matches.len() > result.limits.max_results
    {
        return Err(SimilarityError::InvalidResult(
            "corpus matches exceed the result limit".to_string(),
        ));
    }
    if result.skipped_sample.len() > MAX_SKIPPED_SAMPLE {
        return Err(SimilarityError::InvalidResult(
            "skipped sample exceeds its bound".to_string(),
        ));
    }
    if result.total_matches < result.matches.len() {
        return Err(SimilarityError::InvalidResult(
            "total_matches is smaller than returned matches".to_string(),
        ));
    }
    if result.pairs_evaluated > result.candidate_pairs {
        return Err(SimilarityError::InvalidResult(
            "pairs_evaluated exceeds candidate_pairs".to_string(),
        ));
    }
    for (index, entry) in result.entries.iter().enumerate() {
        if !layertrace_core::is_sha256_hex(&entry.sha256)
            || !layertrace_core::is_sha256_hex(&entry.normalized_fingerprint_sha256)
        {
            return Err(SimilarityError::InvalidResult(
                "corpus entry digest is not canonical SHA-256".to_string(),
            ));
        }
        if index > 0 && result.entries[index - 1].path > entry.path {
            return Err(SimilarityError::InvalidResult(
                "corpus entries are not sorted by path".to_string(),
            ));
        }
    }
    for (index, matched) in result.matches.iter().enumerate() {
        if matched.rank != index + 1 {
            return Err(SimilarityError::InvalidResult(
                "corpus match ranks are not contiguous from 1".to_string(),
            ));
        }
        if matched.comparison.schema_version != COMPARISON_SCHEMA_VERSION {
            return Err(SimilarityError::InvalidResult(
                "corpus match carries a foreign comparison schema".to_string(),
            ));
        }
        validate_comparison(&matched.comparison)?;
        if matched.comparison.fingerprint_version != result.fingerprint_version {
            return Err(SimilarityError::InvalidResult(
                "corpus match fingerprint version disagrees with result".to_string(),
            ));
        }
        if !matched.comparison.comparable {
            return Err(SimilarityError::InvalidResult(
                "corpus match must be a comparable same-format pair".to_string(),
            ));
        }
        let matches_min = matched.comparison.exact_identity.identical
            || matched.comparison.overall_score.unwrap_or(0.0) >= result.min_score;
        if !matches_min {
            return Err(SimilarityError::InvalidResult(
                "corpus match falls below the declared min_score".to_string(),
            ));
        }
        for artifact in [
            &matched.comparison.artifact_a,
            &matched.comparison.artifact_b,
        ] {
            let known = result
                .entries
                .iter()
                .any(|entry| entry.sha256 == artifact.sha256 && entry.path == artifact.path);
            if !known {
                return Err(SimilarityError::InvalidResult(
                    "corpus match artifact is not present in indexed entries".to_string(),
                ));
            }
        }
    }

    if let Some(envelope) = &result.search {
        if envelope.accounting_version != SEARCH_ACCOUNTING_SCHEMA_VERSION
            || envelope.cursor_version != CURSOR_VERSION
        {
            return Err(SimilarityError::InvalidResult(
                "corpus search accounting version is not supported".to_string(),
            ));
        }
        if !layertrace_core::is_sha256_hex(&envelope.snapshot_id)
            || !layertrace_core::is_sha256_hex(&envelope.query_id)
        {
            return Err(SimilarityError::InvalidResult(
                "corpus search identity digests are not canonical SHA-256".to_string(),
            ));
        }
        let filter_version_supported = match envelope.mode {
            SearchMode::Indexed | SearchMode::Bounded => {
                (envelope.candidate_filter_version == CANDIDATE_FILTER_VERSION
                    && envelope.candidate_basis == "INDEXED_V4_EVIDENCE_BLOCKS")
                    || ((envelope.candidate_filter_version == CANDIDATE_FILTER_VERSION_V3
                        || envelope.candidate_filter_version == CANDIDATE_FILTER_VERSION_V2)
                        && envelope.candidate_basis == "INDEXED_V2_EVIDENCE_BLOCKS")
            }
            SearchMode::Complete => {
                envelope.candidate_filter_version == COMPLETE_ENUMERATION_VERSION
                    && envelope.candidate_basis == "ALL_SAME_FORMAT_PAIRS"
            }
        };
        if !filter_version_supported {
            return Err(SimilarityError::InvalidResult(
                "corpus search mode/basis/filter version mismatch".to_string(),
            ));
        }
        if !matches!(envelope.search_status.as_str(), "COMPLETE" | "PARTIAL")
            || envelope.complete_search != (envelope.search_status == "COMPLETE")
        {
            return Err(SimilarityError::InvalidResult(
                "corpus search_status disagrees with complete_search".to_string(),
            ));
        }
        if let Some(exhaustive) = envelope.exhaustive_search {
            if exhaustive != (envelope.mode == SearchMode::Complete && envelope.complete_search) {
                return Err(SimilarityError::InvalidResult(
                    "exhaustive_search disagrees with mode/complete_search".to_string(),
                ));
            }
        }
        if envelope.candidate_work_budget == 0 {
            if envelope.candidate_work_units != 0 || envelope.candidate_work_budget_exhausted {
                return Err(SimilarityError::InvalidResult(
                    "legacy zero work budget cannot report work units or exhaustion".to_string(),
                ));
            }
        } else if envelope.candidate_work_units > envelope.candidate_work_budget {
            return Err(SimilarityError::InvalidResult(
                "candidate work units exceed the declared work budget".to_string(),
            ));
        }
        let work_reason_present = envelope
            .search_truncation_reasons
            .iter()
            .any(|reason| reason == "CANDIDATE_WORK_BUDGET");
        if work_reason_present != envelope.candidate_work_budget_exhausted {
            return Err(SimilarityError::InvalidResult(
                "candidate work-budget reason disagrees with exhaustion flag".to_string(),
            ));
        }
        if envelope.candidate_work_budget_exhausted
            && (envelope.complete_search
                || envelope.search_status != "PARTIAL"
                || envelope.candidate_work_budget == 0)
        {
            return Err(SimilarityError::InvalidResult(
                "work-budget exhaustion must be an explicit PARTIAL result".to_string(),
            ));
        }
        if envelope.indexed_files != result.entries.len()
            || envelope.excluded_files != result.skipped_count
            || envelope.input_files
                != envelope
                    .indexed_files
                    .saturating_add(envelope.excluded_files)
        {
            return Err(SimilarityError::InvalidResult(
                "corpus file accounting disagrees with entries/skipped count".to_string(),
            ));
        }
        if envelope.indexed_unordered_pairs
            != envelope
                .indexed_files
                .saturating_mul(envelope.indexed_files.saturating_sub(1))
                / 2
            || envelope.total_pairs_all_input_files
                != envelope
                    .input_files
                    .saturating_mul(envelope.input_files.saturating_sub(1))
                    / 2
            || envelope.possible_comparable_pairs > envelope.indexed_unordered_pairs
        {
            return Err(SimilarityError::InvalidResult(
                "corpus pair accounting is inconsistent".to_string(),
            ));
        }
        if envelope.candidate_pairs_available > envelope.possible_comparable_pairs
            || envelope.batch_start_candidate > envelope.batch_end_candidate_exclusive
            || envelope.batch_end_candidate_exclusive > envelope.batch_planned_end_candidate
            || envelope.batch_planned_end_candidate > envelope.candidate_pairs_available
            || envelope.pairs_evaluated_in_batch
                != envelope
                    .batch_end_candidate_exclusive
                    .saturating_sub(envelope.batch_start_candidate)
            || envelope.pairs_unexamined_in_batch
                != envelope
                    .batch_planned_end_candidate
                    .saturating_sub(envelope.batch_end_candidate_exclusive)
            || envelope.pairs_evaluated_in_session != envelope.batch_end_candidate_exclusive
            || envelope.pairs_unexamined
                != envelope
                    .candidate_pairs_available
                    .saturating_sub(envelope.batch_end_candidate_exclusive)
        {
            return Err(SimilarityError::InvalidResult(
                "corpus search batch accounting is inconsistent".to_string(),
            ));
        }
        if envelope.complete_search
            && (envelope.batch_end_candidate_exclusive != envelope.candidate_pairs_available
                || envelope.candidate_enumeration_truncated
                || envelope.candidate_work_budget_exhausted)
        {
            return Err(SimilarityError::InvalidResult(
                "complete search must evaluate all enumerable candidates".to_string(),
            ));
        }
        if envelope.pairs_unexamined > 0 {
            if envelope.first_unexamined_pair.is_none() {
                return Err(SimilarityError::InvalidResult(
                    "unexamined pairs require first_unexamined_pair visibility".to_string(),
                ));
            }
        } else if envelope.first_unexamined_pair.is_some() {
            return Err(SimilarityError::InvalidResult(
                "first_unexamined_pair set without unexamined pairs".to_string(),
            ));
        }
        if let Some(pair) = &envelope.last_evaluated_pair {
            validate_pair_reference(pair, envelope)?;
        }
        if let Some(pair) = &envelope.first_unexamined_pair {
            validate_pair_reference(pair, envelope)?;
            if pair.candidate_ordinal != envelope.batch_end_candidate_exclusive {
                return Err(SimilarityError::InvalidResult(
                    "first_unexamined_pair ordinal does not match evaluated boundary".to_string(),
                ));
            }
        }
        if envelope.unexamined_pair_sample.len() > MAX_UNEXAMINED_PAIR_SAMPLE {
            return Err(SimilarityError::InvalidResult(
                "unexamined pair sample exceeds its bound".to_string(),
            ));
        }
        for pair in &envelope.unexamined_pair_sample {
            validate_pair_reference(pair, envelope)?;
        }
        if envelope.unexamined_pair_sample_truncated
            != (envelope.pairs_unexamined > envelope.unexamined_pair_sample.len())
        {
            return Err(SimilarityError::InvalidResult(
                "unexamined pair sample truncation flag is inconsistent".to_string(),
            ));
        }
        if envelope.matching_pairs_in_evaluated_batch != result.total_matches
            || envelope.displayed_pairs != result.matches.len()
            || envelope.pairs_evaluated_in_batch != result.pairs_evaluated
            || envelope.pairs_evaluated_in_batch != result.candidate_pairs
            || envelope.continuation_available != envelope.pagination.continuation_available
            || envelope.continuation_action != envelope.pagination.continuation_action
        {
            return Err(SimilarityError::InvalidResult(
                "corpus search envelope disagrees with legacy result fields".to_string(),
            ));
        }
        if envelope.display_truncated != (envelope.remaining_matching_pairs_in_batch > 0)
            || envelope.pagination.remaining_matches_in_batch
                != envelope.remaining_matching_pairs_in_batch
            || envelope.pagination.returned_matches != result.matches.len()
            || envelope.pagination.batch_matches_total != envelope.matching_pairs_in_evaluated_batch
            || envelope.pagination.page_size != result.limits.max_results
            || envelope
                .pagination
                .match_offset_in_batch
                .saturating_add(envelope.displayed_pairs)
                .saturating_add(envelope.remaining_matching_pairs_in_batch)
                != envelope.matching_pairs_in_evaluated_batch
        {
            return Err(SimilarityError::InvalidResult(
                "corpus pagination accounting is inconsistent".to_string(),
            ));
        }
        if envelope.display_truncated != envelope.display_truncation_reason.is_some() {
            return Err(SimilarityError::InvalidResult(
                "display truncation reason disagrees with display_truncated".to_string(),
            ));
        }
        if envelope.continuation_available != envelope.pagination.next_cursor.is_some() {
            return Err(SimilarityError::InvalidResult(
                "continuation availability disagrees with next_cursor".to_string(),
            ));
        }
        if let Some(cursor_token) = &envelope.pagination.next_cursor {
            let cursor =
                decode_cursor_token(cursor_token, &envelope.snapshot_id, &envelope.query_id)?;
            if cursor.candidate_count != envelope.candidate_pairs_available
                || cursor.candidate_enumeration_truncated
                    != envelope.candidate_enumeration_truncated
            {
                return Err(SimilarityError::InvalidResult(
                    "next_cursor candidate basis disagrees with search envelope".to_string(),
                ));
            }
        }
        if let (Some(skipped), Some(reduction)) = (
            envelope.pairs_skipped_by_candidate_filter,
            envelope.candidate_filter_reduction,
        ) {
            if skipped > envelope.possible_comparable_pairs
                || envelope.candidate_pairs_available.saturating_add(skipped)
                    != envelope.possible_comparable_pairs
            {
                return Err(SimilarityError::InvalidResult(
                    "candidate filter accounting is inconsistent".to_string(),
                ));
            }
            let expected = if envelope.possible_comparable_pairs == 0 {
                0.0
            } else {
                1.0 - envelope.candidate_pairs_available as f64
                    / envelope.possible_comparable_pairs as f64
            };
            if !reduction.is_finite() || (reduction - expected).abs() > 1e-9 {
                return Err(SimilarityError::InvalidResult(
                    "candidate filter reduction is inconsistent".to_string(),
                ));
            }
        } else if envelope.mode == SearchMode::Complete
            || (!envelope.candidate_enumeration_truncated
                && !envelope.candidate_work_budget_exhausted)
        {
            return Err(SimilarityError::InvalidResult(
                "candidate filter accounting must be present unless enumeration was truncated or stopped by the work budget"
                    .to_string(),
            ));
        }
    }
    if let Some(execution) = &result.execution {
        if execution.accounting_model_version != MEMORY_ACCOUNTING_MODEL_VERSION {
            return Err(SimilarityError::InvalidResult(
                "corpus execution accounting model version is not supported".to_string(),
            ));
        }
        if execution.memory_budget_bytes == 0
            || execution.memory_budget_bytes > crate::memory::HARD_MAX_CORPUS_MEMORY_BUDGET_BYTES
            || execution.memory_peak_accounted_bytes > execution.memory_budget_bytes
        {
            return Err(SimilarityError::InvalidResult(
                "corpus execution memory accounting is outside its declared budget".to_string(),
            ));
        }
        let snapshot_status_ok = match execution.snapshot_status.as_str() {
            "DISABLED" => {
                execution.snapshot_file.is_none()
                    && execution.snapshot_file_bytes == 0
                    && execution.verified_files == 0
                    && execution.verification_sha256_files == 0
                    && execution.verification_bytes_read == 0
                    && execution.reused_indexed_files == 0
            }
            "CREATED" | "REFRESHED" => {
                execution.snapshot_file.as_deref().is_some_and(|path| {
                    !path.is_empty()
                        && path.len() <= 1024
                        && !path.chars().any(|ch| ch.is_control())
                }) && execution.snapshot_file_bytes >= 256
                    && execution.verified_files == 0
                    && execution.verification_sha256_files == 0
                    && execution.verification_bytes_read == 0
                    && execution.reused_indexed_files == 0
            }
            "REUSED" => {
                execution.snapshot_file.as_deref().is_some_and(|path| {
                    !path.is_empty()
                        && path.len() <= 1024
                        && !path.chars().any(|ch| ch.is_control())
                }) && execution.snapshot_file_bytes >= 256
                    && execution.reused_indexed_files == result.entries.len()
                    && execution.verified_files >= execution.reused_indexed_files
                    && execution.verification_sha256_files >= execution.reused_indexed_files
                    && execution.verification_sha256_files <= execution.verified_files
                    && (execution.verification_sha256_files > 0
                        || execution.verification_bytes_read == 0)
                    && execution.fingerprint_attempts == 0
                    && execution.fingerprinted_files == 0
                    && execution.fingerprint_bytes_read == 0
                    && execution.candidate_tokens_computed_files == 0
            }
            _ => false,
        };
        let fresh_counts_ok = match execution.snapshot_status.as_str() {
            "DISABLED" | "CREATED" | "REFRESHED" => {
                // These paths index every surviving entry fresh.
                execution.fingerprinted_files == result.entries.len()
                    && execution.candidate_tokens_computed_files == result.entries.len()
            }
            "REUSED" => true,
            _ => false,
        };
        if !snapshot_status_ok
            || !fresh_counts_ok
            || execution.fingerprinted_files > execution.fingerprint_attempts
            || execution.fingerprint_attempts
                > result.entries.len().saturating_add(result.skipped_count)
            || execution.fingerprinted_files
                > result.entries.len().saturating_add(result.skipped_count)
            || execution.candidate_tokens_computed_files > execution.fingerprinted_files
            || execution.verified_files > result.entries.len().saturating_add(result.skipped_count)
        {
            return Err(SimilarityError::InvalidResult(
                "corpus execution snapshot/cache accounting is inconsistent".to_string(),
            ));
        }
        if execution.snapshot_status == "DISABLED" && execution.snapshot_file.is_some() {
            return Err(SimilarityError::InvalidResult(
                "disabled snapshot execution must not report a snapshot file".to_string(),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod v0341_tests {
    use super::*;

    fn token_sets(count: usize, tokens_per_file: usize) -> Vec<BTreeSet<String>> {
        (0..count)
            .map(|_| {
                (0..tokens_per_file)
                    .map(|token| format!("api:common{token}"))
                    .collect()
            })
            .collect()
    }

    #[test]
    fn candidate_work_estimate_accounts_candidate_cap_and_saturates() {
        let exact = estimate_candidate_filter_work_parts(1_000, 100, 1_000, 1_000_000);
        // token_total*4 + format_total + 1024 + 500_000*96 + 1000*16
        assert_eq!(exact, 4_000 + 100 + 1_024 + 48_000_000 + 16_000);
        let overflow = estimate_candidate_filter_work_parts(u64::MAX, u64::MAX, 4_096, u64::MAX);
        assert_eq!(overflow, u64::MAX);
        let overflow_pairs = estimate_candidate_filter_work_parts(1, 1, 4_096, u64::MAX);
        assert_eq!(overflow_pairs, 1 * 4 + 1 + 1_024 + 48_000_000 + 4_096 * 16);
    }

    #[test]
    fn v4_deadline_is_checked_immediately_and_inside_expensive_loops() {
        let formats = vec!["PE".to_string(); 5];
        let token_sets = token_sets(5, 3_000);
        let profiles: Vec<String> = (0..5).map(|index| format!("p{index}")).collect();
        let incomplete = vec![false; 5];
        let token_refs: Vec<&BTreeSet<String>> = token_sets.iter().collect();
        let profile_refs: Vec<&str> = profiles.iter().map(String::as_str).collect();

        let mut immediate_calls = 0usize;
        let mut immediate = || {
            immediate_calls += 1;
            true
        };
        let immediate_outcome = select_candidate_pairs_v4_core(
            &formats,
            &token_refs,
            &profile_refs,
            &incomplete,
            100,
            DEFAULT_CANDIDATE_WORK_BUDGET,
            &mut immediate,
        );
        assert_eq!(immediate_calls, 1);
        assert!(immediate_outcome.deadline_exceeded);
        assert_eq!(immediate_outcome.work_units, 0);
        assert!(!immediate_outcome.work_budget_exhausted);
        assert!(!immediate_outcome.candidate_cap_truncated);

        // Threshold call numbers exercise: 2 = document-frequency/index build,
        // 7 = full token index build, 11 = inside the Jaccard row increments.
        for threshold in [2usize, 4, 7, 10, 11] {
            let mut calls = 0usize;
            let mut deadline = || {
                calls += 1;
                calls >= threshold
            };
            let outcome = select_candidate_pairs_v4_core(
                &formats,
                &token_refs,
                &profile_refs,
                &incomplete,
                100,
                DEFAULT_CANDIDATE_WORK_BUDGET,
                &mut deadline,
            );
            assert!(
                outcome.deadline_exceeded,
                "threshold {threshold} should expire a deadline (calls={calls})"
            );
            assert!(!outcome.work_budget_exhausted);
            assert!(!outcome.candidate_cap_truncated);
            assert!(outcome.pairs.is_empty());
        }
    }

    #[test]
    fn v4_work_budget_exhaustion_during_rows_is_bounded_and_not_cap_truncation() {
        let formats = vec!["PE".to_string(); 5];
        let token_sets = token_sets(5, 3_000);
        let profiles: Vec<String> = (0..5).map(|index| format!("p{index}")).collect();
        let incomplete = vec![false; 5];
        let token_refs: Vec<&BTreeSet<String>> = token_sets.iter().collect();
        let profile_refs: Vec<&str> = profiles.iter().map(String::as_str).collect();
        let mut never_deadline = || false;
        let outcome = select_candidate_pairs_v4_core(
            &formats,
            &token_refs,
            &profile_refs,
            &incomplete,
            100,
            50_000,
            &mut never_deadline,
        );
        assert!(outcome.work_budget_exhausted);
        assert!(outcome.work_units <= 50_000);
        assert!(
            outcome.work_units < 50_000,
            "row reservation stopped before overshoot"
        );
        assert!(!outcome.deadline_exceeded);
        assert!(!outcome.candidate_cap_truncated);
        let mut never_deadline_again = || false;
        let repeat = select_candidate_pairs_v4_core(
            &formats,
            &token_refs,
            &profile_refs,
            &incomplete,
            100,
            50_000,
            &mut never_deadline_again,
        );
        assert_eq!(outcome, repeat);
    }
}

#[cfg(test)]
mod v0342_tests {
    use super::*;
    use crate::synthetic::{SyntheticPeSection, SyntheticPeSpec, build_pe};
    use std::fs;

    fn write_pe_corpus(dir: &Path, count: u64) {
        fs::create_dir_all(dir).expect("create corpus");
        for index in 0..count {
            let bytes = build_pe(&SyntheticPeSpec::baseline(900 + index));
            fs::write(dir.join(format!("variant-{index:02}.exe")), bytes).expect("write PE");
        }
    }

    #[test]
    fn r05_checked_format_total_rejects_overflow() {
        assert_eq!(checked_format_total_entries([0u64, 0, 0]).unwrap(), 3 * 48);
        assert_eq!(
            checked_format_total_entries([2u64, 3, 5]).unwrap(),
            50 + 51 + 53
        );
        let err = checked_format_total_entries([u64::MAX]).expect_err("entry overflow");
        match err {
            SimilarityError::LimitExceeded { what, .. } => {
                assert_eq!(what, "candidate_filter_format_estimate");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let err = checked_format_total_entries([u64::MAX - 100, 100]).expect_err("sum overflow");
        assert!(matches!(err, SimilarityError::LimitExceeded { .. }));
        assert!(checked_format_total_entries([]).unwrap() == 0);
    }

    #[test]
    fn r05_touched_evaluation_deadline_stop_is_explicit_and_bounded() {
        let formats = vec!["PE".to_string(); 5];
        let token_sets: Vec<BTreeSet<String>> = (0..5)
            .map(|_| (0..2).map(|token| format!("api:t{token}")).collect())
            .collect();
        let profiles: Vec<String> = (0..5).map(|index| format!("p{index}")).collect();
        let incomplete = vec![false; 5];
        let token_refs: Vec<&BTreeSet<String>> = token_sets.iter().collect();
        let profile_refs: Vec<&str> = profiles.iter().map(String::as_str).collect();

        // Call 1 is the initial check. Each completed row uses two checks (row
        // top and immediately after reservation). Expire on the check right
        // before row 3's touched evaluation: rows 0..=2 have completed.
        let mut calls = 0usize;
        let mut deadline = || {
            calls += 1;
            calls >= 9
        };
        let outcome = select_candidate_pairs_v4_core(
            &formats,
            &token_refs,
            &profile_refs,
            &incomplete,
            100,
            DEFAULT_CANDIDATE_WORK_BUDGET,
            &mut deadline,
        );
        assert_eq!(calls, 9);
        assert!(outcome.deadline_exceeded);
        assert!(!outcome.work_budget_exhausted);
        assert!(!outcome.candidate_cap_truncated);
        assert_eq!(
            outcome.pairs.len(),
            9,
            "only completed rows 0..=2 are retained"
        );
        assert!(outcome.pairs.contains(&(0, 1)));
        assert!(outcome.pairs.contains(&(2, 4)));
        assert!(!outcome.pairs.contains(&(3, 4)), "row 3 never ran");
    }

    #[test]
    fn r05_btreeset_to_vec_conversion_at_hard_cap_is_sorted_and_bounded() {
        let mut pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
        'build: for i in 0..1001usize {
            for j in (i + 1)..1001usize {
                pairs.insert((i, j));
                if pairs.len() == SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS {
                    break 'build;
                }
            }
        }
        assert_eq!(pairs.len(), SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS);
        let mut never_deadline = || false;
        let work = CandidateWorkState {
            used: 123,
            budget: DEFAULT_CANDIDATE_WORK_BUDGET,
            exhausted: false,
            deadline_hit: false,
            since_check: 0,
            deadline_check: &mut never_deadline,
        };
        let started = Instant::now();
        let outcome = candidate_outcome(pairs, false, &work);
        let elapsed = started.elapsed();
        assert_eq!(
            outcome.pairs.len(),
            SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS
        );
        assert!(outcome.pairs.windows(2).all(|window| window[0] < window[1]));
        assert!(!outcome.deadline_exceeded);
        assert!(!outcome.work_budget_exhausted);
        assert!(!outcome.candidate_cap_truncated);
        assert_eq!(outcome.work_units, 123, "conversion adds no work units");
        println!(
            "R05_BTREESET_TO_VEC_NS={} PAIRS={}",
            elapsed.as_nanos(),
            outcome.pairs.len()
        );
    }

    #[test]
    fn r01_engine_work_budget_exhaustion_is_explicit_partial_and_separate_from_cap() {
        let workspace = tempfile::tempdir().expect("tempdir");
        let corpus = workspace.path().join("corpus");
        write_pe_corpus(&corpus, 6);
        let limits = SimilarityLimits::default();
        let options = CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50));

        // Test C: production public path uses DEFAULT budget unchanged.
        assert_eq!(DEFAULT_CANDIDATE_WORK_BUDGET, 100_000_000);
        let default_result =
            search_corpus_page(&corpus, &limits, &options).expect("default search");
        validate_corpus_result(&default_result).expect("default result valid");
        let default_env = default_result.search.as_ref().expect("envelope");
        assert_eq!(
            default_env.candidate_work_budget,
            DEFAULT_CANDIDATE_WORK_BUDGET
        );
        assert_eq!(
            default_env.candidate_filter_version,
            CANDIDATE_FILTER_VERSION
        );
        assert_eq!(default_env.candidate_basis, "INDEXED_V4_EVIDENCE_BLOCKS");
        assert!(!default_env.candidate_work_budget_exhausted);
        assert!(!default_env.candidate_enumeration_truncated);
        assert_eq!(default_env.exhaustive_search, Some(false));
        assert!(default_env.complete_search);
        let default_units = default_env.candidate_work_units;
        assert!(
            default_units > 20,
            "default synthetic workload too small: {default_units}"
        );

        // Internal default call must match public result byte-for-byte (serde value).
        let internal_default = search_corpus_page_with_work_budget(
            &corpus,
            &limits,
            &options,
            DEFAULT_CANDIDATE_WORK_BUDGET,
        )
        .expect("internal default search");
        assert_eq!(
            serde_json::to_value(&default_result).unwrap(),
            serde_json::to_value(&internal_default).unwrap(),
            "test-only work-budget plumbing must not change default behavior"
        );

        // Test A/B: tiny budget stops after real counted work during candidate generation.
        let small = search_corpus_page_with_work_budget(&corpus, &limits, &options, 16)
            .expect("small-budget search returns explicit partial result");
        validate_corpus_result(&small).expect("small-budget partial result valid");
        let small_env = small.search.as_ref().expect("envelope");
        assert!(small_env.candidate_work_budget_exhausted);
        assert_eq!(small_env.candidate_work_budget, 16);
        assert!(small_env.candidate_work_units > 0);
        assert!(small_env.candidate_work_units <= 16);
        assert_eq!(small_env.search_status, "PARTIAL");
        assert!(!small_env.complete_search);
        assert_eq!(small_env.exhaustive_search, Some(false));
        assert_eq!(
            small_env.search_truncation_reasons,
            vec!["CANDIDATE_WORK_BUDGET".to_string()]
        );
        assert_eq!(small_env.pairs_skipped_by_candidate_filter, None);
        assert_eq!(small_env.candidate_filter_reduction, None);
        assert!(!small_env.candidate_enumeration_truncated);
        assert_eq!(
            small_env.candidate_work_units, 6,
            "initial count charged, next scan rejected"
        );

        // Near-full budget: partial basis/work reaches final engine result.
        let near_budget = default_units - 1;
        let near = search_corpus_page_with_work_budget(&corpus, &limits, &options, near_budget)
            .expect("near-budget search returns explicit partial result");
        validate_corpus_result(&near).expect("near-budget partial result valid");
        let near_env = near.search.as_ref().expect("envelope");
        assert!(near_env.candidate_work_budget_exhausted);
        assert_eq!(near_env.candidate_work_budget, near_budget);
        assert!(near_env.candidate_work_units > 0);
        assert!(near_env.candidate_work_units <= near_budget);
        assert!(near_env.candidate_work_units < default_units);
        assert_eq!(near_env.search_status, "PARTIAL");
        assert!(!near_env.complete_search);
        assert_eq!(near_env.exhaustive_search, Some(false));
        assert!(
            near_env
                .search_truncation_reasons
                .contains(&"CANDIDATE_WORK_BUDGET".to_string())
        );
        assert_eq!(near_env.pairs_skipped_by_candidate_filter, None);
        assert_eq!(near_env.candidate_filter_reduction, None);
        assert!(!near_env.candidate_enumeration_truncated);
        assert!(near_env.candidate_pairs_available <= near_env.possible_comparable_pairs);
        assert!(near.pairs_truncated);
        println!(
            "R01_SMALL_RESULT_JSON={}",
            serde_json::to_string(&small).unwrap()
        );
        println!(
            "R01_NEAR_RESULT_JSON={}",
            serde_json::to_string(&near).unwrap()
        );
    }

    #[test]
    fn r01_independent_stop_reasons_are_distinct() {
        // Candidate-cap truncation (selector-level): cap true, work exhausted false.
        let formats = vec!["PE".to_string(); 32];
        let profiles: Vec<String> = (0..32).map(|index| format!("p{index}")).collect();
        let incomplete = vec![false; 32];
        let common: BTreeSet<String> = (0..8).map(|index| format!("t{index}")).collect();
        let token_sets = vec![common; 32];
        let cap_outcome =
            select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 495);
        assert!(cap_outcome.candidate_cap_truncated);
        assert!(!cap_outcome.work_budget_exhausted);
        assert!(!cap_outcome.deadline_exceeded);
        assert_eq!(cap_outcome.pairs.len(), 495);

        let workspace = tempfile::tempdir().expect("tempdir");
        let corpus = workspace.path().join("corpus");
        write_pe_corpus(&corpus, 6);
        let limits = SimilarityLimits::default();
        let options = CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50));

        // Memory budget exhaustion: distinct error code, never a partial result.
        let memory_error = search_corpus_page_with_work_budget(
            &corpus,
            &limits,
            &options.clone().with_memory_budget(Some(1)),
            16,
        )
        .expect_err("memory budget must fail explicitly");
        assert!(matches!(
            memory_error,
            SimilarityError::MemoryBudgetExceeded { .. }
        ));
        assert_eq!(memory_error.code(), "MEMORY_BUDGET_EXCEEDED");

        // Deadline expiry: explicit Timeout error, never a result.
        let slow_corpus = workspace.path().join("slow-corpus");
        fs::create_dir_all(&slow_corpus).expect("create slow corpus");
        let data: Vec<u8> = (0..2_000_000usize)
            .map(|index| (index % 251) as u8)
            .collect();
        let spec = SyntheticPeSpec {
            sections: vec![SyntheticPeSection::code(".text", data)],
            ..SyntheticPeSpec::minimal(true)
        };
        fs::write(slow_corpus.join("slow.exe"), build_pe(&spec)).expect("write slow PE");
        let mut tiny_timeout = SimilarityLimits::default();
        tiny_timeout.timeout_ms = 1;
        let timeout_error = search_corpus_page_with_work_budget(
            &slow_corpus,
            &tiny_timeout,
            &options,
            DEFAULT_CANDIDATE_WORK_BUDGET,
        )
        .expect_err("1ms deadline must produce Timeout error");
        assert!(matches!(timeout_error, SimilarityError::Timeout { .. }));
        assert_eq!(timeout_error.code(), "TIMEOUT");
    }
}
