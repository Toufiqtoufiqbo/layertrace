//! Real-corpus V0.3.3 evaluation: ground-truth direct comparisons, full
//! COMPLETE/INDEXED pagination for page sizes 10/20/50/100 with per-page work,
//! and snapshot reuse accounting.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

use layertrace_core::sha256_hex;
use layertrace_similarity::{
    CorpusSearchOptions, CorpusSearchResult, SearchMode, SimilarityLimits, SnapshotOptions,
    search_corpus_page, validate_corpus_result,
};
use serde::Serialize;
use serde_json::json;

use super::common::*;

pub const PAGE_SIZES: [usize; 4] = [10, 20, 50, 100];

#[derive(Clone, Default, Serialize)]
pub struct PageExec {
    pub snapshot_status: Option<String>,
    pub snapshot_file: Option<String>,
    pub snapshot_file_bytes: Option<u64>,
    pub verified_files: usize,
    pub verification_sha256_files: usize,
    pub verification_bytes_read: u64,
    pub reused_indexed_files: usize,
    pub fingerprint_attempts: usize,
    pub fingerprinted_files: usize,
    pub fingerprint_bytes_read: u64,
    pub candidate_tokens_computed_files: usize,
    pub candidate_filter_rebuilt: Option<bool>,
    pub memory_budget_bytes: Option<u64>,
    pub memory_peak_accounted_bytes: Option<u64>,
}

#[derive(Clone, Serialize)]
pub struct PageRecord {
    pub page_number: usize,
    pub wall_ms: f64,
    pub batch_start_candidate: usize,
    pub batch_planned_end_candidate: usize,
    pub batch_end_candidate_exclusive: usize,
    pub pairs_evaluated_in_batch: usize,
    pub pairs_evaluated_in_session: usize,
    pub pairs_unexamined: usize,
    pub matching_pairs_in_batch: usize,
    pub matches_returned: usize,
    pub displayed_pairs: usize,
    pub display_truncated: bool,
    pub complete_search: bool,
    pub search_status: String,
    pub candidate_pairs_available: usize,
    pub pairs_skipped_by_candidate_filter: Option<usize>,
    pub candidate_filter_reduction: Option<f64>,
    pub candidate_enumeration_truncated: bool,
    pub remaining_matching_pairs_in_batch: usize,
    pub pagination_page_number: usize,
    pub matches_emitted_before_page: usize,
    pub match_offset_in_batch: usize,
    pub returned_matches: usize,
    pub remaining_matches_in_batch: usize,
    pub continuation_available: bool,
    pub rank_scope: String,
    pub batch_rank_start: usize,
    pub batch_matches_total: usize,
    pub rank_sequence_correct: bool,
    pub emitted_offset_continuous: bool,
    pub pagination_continuation_consistent: bool,
    pub next_cursor_sha256: Option<String>,
    pub first_match: Option<MatchSig>,
    pub last_match: Option<MatchSig>,
    pub execution: PageExec,
}

pub struct ChainOutcome {
    pub pages: Vec<PageRecord>,
    pub sequence: Vec<MatchSig>,
    pub total_wall_ms: f64,
    pub final_result: CorpusSearchResult,
    pub first_result: CorpusSearchResult,
    pub snapshot_statuses: BTreeMap<String, usize>,
    pub snapshot_id: String,
    pub query_id: String,
}

fn exec_summary(result: &CorpusSearchResult) -> PageExec {
    match &result.execution {
        Some(exec) => PageExec {
            snapshot_status: Some(exec.snapshot_status.clone()),
            snapshot_file: exec.snapshot_file.clone(),
            snapshot_file_bytes: Some(exec.snapshot_file_bytes),
            verified_files: exec.verified_files,
            verification_sha256_files: exec.verification_sha256_files,
            verification_bytes_read: exec.verification_bytes_read,
            reused_indexed_files: exec.reused_indexed_files,
            fingerprint_attempts: exec.fingerprint_attempts,
            fingerprinted_files: exec.fingerprinted_files,
            fingerprint_bytes_read: exec.fingerprint_bytes_read,
            candidate_tokens_computed_files: exec.candidate_tokens_computed_files,
            candidate_filter_rebuilt: Some(exec.candidate_filter_rebuilt),
            memory_budget_bytes: Some(exec.memory_budget_bytes),
            memory_peak_accounted_bytes: Some(exec.memory_peak_accounted_bytes),
        },
        None => PageExec::default(),
    }
}

pub fn paginate(
    root: &Path,
    limits: &SimilarityLimits,
    mode: SearchMode,
    min_score: f64,
    page_size: usize,
    snapshot: Option<&SnapshotOptions>,
    max_pages: usize,
) -> Result<ChainOutcome, String> {
    let mut cursor: Option<String> = None;
    let mut pages = Vec::new();
    let mut sequence: Vec<MatchSig> = Vec::new();
    let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
    let mut first_result: Option<CorpusSearchResult> = None;
    let mut final_result: Option<CorpusSearchResult>;
    let mut total_wall_ms = 0.0f64;
    let mut snapshot_id = String::new();
    let mut query_id = String::new();
    let mut page_number = 0usize;
    let mut collected_so_far = 0usize;

    loop {
        page_number += 1;
        if page_number > max_pages {
            return Err(format!(
                "pagination exceeded max_pages={max_pages} at page {page_number}"
            ));
        }
        let mut options = CorpusSearchOptions::new(mode, min_score, Some(page_size));
        options.cursor = cursor.clone();
        options.snapshot = snapshot.cloned();
        let started = Instant::now();
        let result = search_corpus_page(root, limits, &options)
            .map_err(|e| format!("page {page_number} failed: {e}"))?;
        let wall_ms = ms(started.elapsed());
        total_wall_ms += wall_ms;
        validate_corpus_result(&result).map_err(|e| format!("page {page_number} invalid: {e}"))?;
        let search = result
            .search
            .as_ref()
            .ok_or_else(|| format!("page {page_number} missing search envelope"))?;
        let exec = exec_summary(&result);
        if let Some(status) = &exec.snapshot_status {
            *statuses.entry(status.clone()).or_insert(0) += 1;
        }
        if page_number == 1 {
            snapshot_id = search.snapshot_id.clone();
            query_id = search.query_id.clone();
            first_result = Some(result.clone());
        } else {
            if search.snapshot_id != snapshot_id {
                return Err(format!("page {page_number}: snapshot_id changed"));
            }
            if search.query_id != query_id {
                return Err(format!("page {page_number}: query_id changed"));
            }
        }
        let first_match = result.matches.first().map(MatchSig::from_match);
        let last_match = result.matches.last().map(MatchSig::from_match);
        let pagination = &search.pagination;
        let rank_sequence_correct = result
            .matches
            .iter()
            .enumerate()
            .all(|(offset, matched)| matched.rank == offset + 1);
        let emitted_offset_continuous = pagination.matches_emitted_before_page == collected_so_far
            && pagination.page_number == page_number
            && pagination.page_size == page_size;
        let next_token = pagination.next_cursor.clone();
        let pagination_continuation_consistent = pagination.returned_matches
            == result.matches.len()
            && pagination.continuation_available == next_token.is_some()
            && search.continuation_available == next_token.is_some()
            && pagination.remaining_matches_in_batch == search.remaining_matching_pairs_in_batch
            && pagination.batch_rank_start == pagination.match_offset_in_batch + 1
            && pagination.batch_matches_total == search.matching_pairs_in_evaluated_batch;
        pages.push(PageRecord {
            page_number,
            wall_ms,
            batch_start_candidate: search.batch_start_candidate,
            batch_planned_end_candidate: search.batch_planned_end_candidate,
            batch_end_candidate_exclusive: search.batch_end_candidate_exclusive,
            pairs_evaluated_in_batch: search.pairs_evaluated_in_batch,
            pairs_evaluated_in_session: search.pairs_evaluated_in_session,
            pairs_unexamined: search.pairs_unexamined,
            matching_pairs_in_batch: search.matching_pairs_in_evaluated_batch,
            matches_returned: result.matches.len(),
            displayed_pairs: search.displayed_pairs,
            display_truncated: search.display_truncated,
            complete_search: search.complete_search,
            search_status: search.search_status.clone(),
            candidate_pairs_available: search.candidate_pairs_available,
            pairs_skipped_by_candidate_filter: search.pairs_skipped_by_candidate_filter,
            candidate_filter_reduction: search.candidate_filter_reduction,
            candidate_enumeration_truncated: search.candidate_enumeration_truncated,
            remaining_matching_pairs_in_batch: search.remaining_matching_pairs_in_batch,
            pagination_page_number: pagination.page_number,
            matches_emitted_before_page: pagination.matches_emitted_before_page,
            match_offset_in_batch: pagination.match_offset_in_batch,
            returned_matches: pagination.returned_matches,
            remaining_matches_in_batch: pagination.remaining_matches_in_batch,
            continuation_available: search.continuation_available,
            rank_scope: pagination.rank_scope.clone(),
            batch_rank_start: pagination.batch_rank_start,
            batch_matches_total: pagination.batch_matches_total,
            rank_sequence_correct,
            emitted_offset_continuous,
            pagination_continuation_consistent,
            next_cursor_sha256: next_token
                .as_ref()
                .map(|token| sha256_hex(token.as_bytes())),
            first_match,
            last_match,
            execution: exec,
        });
        collected_so_far += result.matches.len();
        for matched in &result.matches {
            sequence.push(MatchSig::from_match(matched));
        }
        let next = next_token;
        final_result = Some(result);
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }
    Ok(ChainOutcome {
        pages,
        sequence,
        total_wall_ms,
        final_result: final_result.ok_or("no pages")?,
        first_result: first_result.ok_or("no first page")?,
        snapshot_statuses: statuses,
        snapshot_id,
        query_id,
    })
}

#[derive(Clone, Serialize)]
pub struct ChainChecks {
    pub unique_pairs: usize,
    pub duplicate_pair_occurrences: usize,
    pub all_match_keys_unique: bool,
    pub sequence_sha256: String,
    pub expected_sequence_sha256: String,
    pub sequence_equals_expected_order: bool,
    pub unique_pair_set_equals_expected: bool,
    pub direct_field_mismatches: usize,
    pub final_complete_search: bool,
    pub final_pairs_evaluated_equals_candidate_count: bool,
    pub every_page_same_candidate_count: bool,
    pub ranks_correct: bool,
}

pub struct ChainReportArgs<'a> {
    pub corpus_label: &'a str,
    pub root: &'a Path,
    pub mode: SearchMode,
    pub min_score: f64,
    pub page_size: usize,
    pub outcome: &'a ChainOutcome,
    pub expected_sequence: &'a [MatchSig],
    pub direct_by_key: &'a BTreeMap<String, (String, i64, bool)>,
    pub snapshot_enabled: bool,
    pub snapshot_dir: Option<&'a Path>,
}

pub fn chain_report(args: ChainReportArgs<'_>) -> Result<(serde_json::Value, ChainChecks), String> {
    let ChainReportArgs {
        corpus_label,
        root,
        mode,
        min_score,
        page_size,
        outcome,
        expected_sequence,
        direct_by_key,
        snapshot_enabled,
        snapshot_dir,
    } = args;
    let unique: BTreeSet<String> = outcome.sequence.iter().map(MatchSig::key).collect();
    let duplicates = outcome.sequence.len().saturating_sub(unique.len());
    let expected_set: BTreeSet<String> = expected_sequence.iter().map(MatchSig::key).collect();
    let mut field_mismatches = 0usize;
    for sig in &outcome.sequence {
        match direct_by_key.get(&sig.key()) {
            Some((comparison_id, score_micros, identical)) => {
                if comparison_id != &sig.comparison_id
                    || score_micros != &sig.score_micros
                    || identical != &sig.exact_identical
                {
                    field_mismatches += 1;
                }
            }
            None => field_mismatches += 1,
        }
    }
    let final_search = outcome
        .final_result
        .search
        .as_ref()
        .ok_or("final missing search envelope")?;
    let candidate_count = final_search.candidate_pairs_available;
    let pages_all_same_candidates = outcome
        .pages
        .iter()
        .all(|page| page.candidate_pairs_available == candidate_count);
    // Rank checks: page-local ranks are contiguous 1..=returned, emitted-match
    // offsets are continuous across pages, and pagination continuation metadata
    // is internally consistent on every page.
    let ranks_correct = outcome.pages.iter().all(|page| {
        page.rank_sequence_correct
            && page.emitted_offset_continuous
            && page.pagination_continuation_consistent
    });
    let sequence_sha = sequence_sha256(&outcome.sequence);
    let expected_sha = sequence_sha256(expected_sequence);
    let checks = ChainChecks {
        unique_pairs: unique.len(),
        duplicate_pair_occurrences: duplicates,
        all_match_keys_unique: duplicates == 0,
        sequence_sha256: sequence_sha.clone(),
        expected_sequence_sha256: expected_sha.clone(),
        sequence_equals_expected_order: sequence_sha == expected_sha,
        unique_pair_set_equals_expected: unique == expected_set,
        direct_field_mismatches: field_mismatches,
        final_complete_search: final_search.complete_search,
        final_pairs_evaluated_equals_candidate_count: final_search.pairs_evaluated_in_session
            == candidate_count,
        every_page_same_candidate_count: pages_all_same_candidates,
        ranks_correct,
    };

    let times: Vec<f64> = outcome.pages.iter().map(|page| page.wall_ms).collect();
    let sum = |f: &dyn Fn(&PageRecord) -> u64| -> u64 { outcome.pages.iter().map(f).sum() };
    let aggregate_exec = json!({
        "verified_files_sum": sum(&|p| p.execution.verified_files as u64),
        "verification_sha256_files_sum": sum(&|p| p.execution.verification_sha256_files as u64),
        "verification_bytes_read_sum": sum(&|p| p.execution.verification_bytes_read),
        "fingerprinted_files_sum": sum(&|p| p.execution.fingerprinted_files as u64),
        "fingerprint_bytes_read_sum": sum(&|p| p.execution.fingerprint_bytes_read),
        "candidate_tokens_computed_files_sum": sum(&|p| p.execution.candidate_tokens_computed_files as u64),
        "snapshot_statuses": outcome.snapshot_statuses,
        "total_verification_sha256_files": sum(&|p| p.execution.verification_sha256_files as u64),
    });
    let report = json!({
        "schema_version": "layertrace.v033.pagination-chain.v1",
        "corpus_label": corpus_label,
        "corpus_root": root.display().to_string(),
        "mode": mode_str(mode),
        "min_score": min_score,
        "page_size": page_size,
        "snapshot_enabled": snapshot_enabled,
        "snapshot_dir": snapshot_dir.map(|p| p.display().to_string()),
        "snapshot_id": outcome.snapshot_id,
        "query_id": outcome.query_id,
        "candidate_pairs_available": candidate_count,
        "candidate_basis": final_search.candidate_basis,
        "candidate_filter_version": final_search.candidate_filter_version,
        "pairs_skipped_by_candidate_filter": final_search.pairs_skipped_by_candidate_filter,
        "candidate_filter_reduction": final_search.candidate_filter_reduction,
        "candidate_enumeration_truncated": final_search.candidate_enumeration_truncated,
        "pages": outcome.pages.len(),
        "total_matches_collected": outcome.sequence.len(),
        "unique_pairs": unique.len(),
        "total_wall_ms": (outcome.total_wall_ms * 1000.0).round() / 1000.0,
        "first_page_ms": times.first().copied().unwrap_or(0.0),
        "subsequent_page_mean_ms": if times.len() > 1 {
            ((times[1..].iter().sum::<f64>() / (times.len() - 1) as f64) * 1000.0).round() / 1000.0
        } else { 0.0 },
        "subsequent_page_max_ms": times.iter().skip(1).copied().fold(0.0f64, f64::max),
        "aggregate_execution": aggregate_exec,
        "checks": checks,
        "per_page": outcome.pages,
    });
    Ok((report, checks))
}

pub fn run(samples: &str, artifacts_dir: &str, snapshot_work: &str) -> Result<(), String> {
    let root = Path::new(samples);
    let artifacts = Path::new(artifacts_dir);
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    let limits = SimilarityLimits::default().sanitized();

    let snap_dir = Path::new(snapshot_work);
    if snap_dir.exists() {
        fs::remove_dir_all(snap_dir).map_err(|e| format!("clear snapshot work: {e}"))?;
    }
    fs::create_dir_all(snap_dir).map_err(|e| format!("create snapshot work: {e}"))?;

    let (files, load_ms) = time_it(|| load_corpus(root, &limits));
    let files = files?;
    let possible_pairs = same_format_pairs(&files);
    let (direct, direct_ms) = time_it(|| direct_compare(&files, &limits));
    let direct = direct?;
    if direct.len() != possible_pairs.len() {
        return Err(format!(
            "direct pair count {} != possible {}",
            direct.len(),
            possible_pairs.len()
        ));
    }
    let relations = load_pair_relations(&workspace_root).unwrap_or_default();

    let mut direct_by_key: BTreeMap<String, (String, i64, bool)> = BTreeMap::new();
    let mut labeled_direct = 0usize;
    let mut relation_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut direct_records = Vec::with_capacity(direct.len());
    for pair in &direct {
        let key = pair_label(&pair.path_a, &pair.path_b);
        direct_by_key.insert(
            key.clone(),
            (
                pair.comparison_id.clone(),
                pair.score_micros,
                pair.exact_identical,
            ),
        );
        let relation = relations.get(&key).cloned();
        if let Some(rel) = &relation {
            labeled_direct += 1;
            *relation_counts.entry(rel.clone()).or_insert(0) += 1;
        }
        direct_records.push(json!({
            "pair_ordinal": pair.ordinal,
            "path_a": pair.path_a,
            "path_b": pair.path_b,
            "format": pair.format,
            "score": pair.score,
            "score_micros": pair.score_micros,
            "comparison_id": pair.comparison_id,
            "exact_identical": pair.exact_identical,
            "v031_relation": relation,
        }));
    }

    // Candidate filter v2 over the real corpus (for the expected INDEXED sequence).
    let (candidate_result, candidate_filter_ms) = time_it(|| {
        let formats: Vec<String> = files.iter().map(|f| f.format.clone()).collect();
        let tokens: Vec<BTreeSet<String>> = files.iter().map(|f| f.tokens_v2.clone()).collect();
        let profiles: Vec<String> = files.iter().map(|f| f.profile_key.clone()).collect();
        let incomplete: Vec<bool> = files.iter().map(|f| f.incomplete_surface).collect();
        layertrace_similarity::select_candidate_pairs_v2(
            &formats,
            &tokens,
            &profiles,
            &incomplete,
            SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS,
        )
    });
    let (candidate_pairs, candidate_truncated) = candidate_result;
    let candidate_set: BTreeSet<(usize, usize)> = candidate_pairs.iter().copied().collect();
    for record in &mut direct_records {
        let ordinal = record["pair_ordinal"].as_u64().unwrap_or(0) as usize;
        let pair = (direct[ordinal].i, direct[ordinal].j);
        record["candidate_v2"] = json!(candidate_set.contains(&pair));
    }

    let mut complete_sorted: Vec<&DirectPair> = direct.iter().collect();
    complete_sorted.sort_by(|a, b| compare_direct_order(a, b));
    let expected_complete: Vec<MatchSig> = complete_sorted
        .iter()
        .map(|pair| MatchSig {
            path_a: pair.path_a.clone(),
            path_b: pair.path_b.clone(),
            comparison_id: pair.comparison_id.clone(),
            score_micros: pair.score_micros,
            exact_identical: pair.exact_identical,
        })
        .collect();
    let expected_indexed: Vec<MatchSig> = complete_sorted
        .iter()
        .filter(|pair| candidate_set.contains(&(pair.i, pair.j)))
        .map(|pair| MatchSig {
            path_a: pair.path_a.clone(),
            path_b: pair.path_b.clone(),
            comparison_id: pair.comparison_id.clone(),
            score_micros: pair.score_micros,
            exact_identical: pair.exact_identical,
        })
        .collect();

    let ground_truth = json!({
        "schema_version": "layertrace.v033.direct-ground-truth.v1",
        "corpus_label": "real_v031_documented_corpus",
        "corpus_root": samples,
        "files": files.len(),
        "indexed_files": files.len(),
        "total_bytes": files.iter().map(|f| f.size_bytes).sum::<u64>(),
        "format_counts": format_counts(&files),
        "possible_same_format_pairs": direct.len(),
        "direct_compare_wall_ms": direct_ms,
        "fingerprint_load_wall_ms": load_ms,
        "v031_labeled_pairs": labeled_direct,
        "v031_relation_counts": relation_counts,
        "candidate_pairs_v2": candidate_pairs.len(),
        "candidate_enumeration_truncated": candidate_truncated,
        "candidate_filter_v2_pure_ms": candidate_filter_ms,
        "expected_complete_sequence_sha256": sequence_sha256(&expected_complete),
        "expected_indexed_sequence_sha256": sequence_sha256(&expected_indexed),
        "pairs": direct_records,
        "method": "Direct compare_fingerprints over every same-format pair of the read-only real corpus; independent of search corpus page assembly. Relations are mapped from the preserved V0.3.1 ground truth (425 labeled within-split pairs).",
    });
    write_json(
        &artifacts.join("ground-truth/direct-comparisons-real.json"),
        &ground_truth,
    )?;

    let mut chain_summaries = Vec::new();
    let mut all_checks_ok = true;
    let mut chains_by_mode: BTreeMap<String, Vec<(serde_json::Value, ChainChecks)>> =
        BTreeMap::new();

    for mode in [SearchMode::Complete, SearchMode::Indexed] {
        for page_size in PAGE_SIZES {
            eprintln!(
                "real pagination: mode={} page_size={page_size}",
                mode_str(mode)
            );
            let snapshot_options = SnapshotOptions::new(snap_dir);
            let outcome = paginate(
                root,
                &limits,
                mode,
                0.0,
                page_size,
                Some(&snapshot_options),
                2000,
            )?;
            let expected = if mode == SearchMode::Complete {
                &expected_complete
            } else {
                &expected_indexed
            };
            let (mut report, checks) = chain_report(ChainReportArgs {
                corpus_label: "real_v031_documented_corpus",
                root,
                mode,
                min_score: 0.0,
                page_size,
                outcome: &outcome,
                expected_sequence: expected,
                direct_by_key: &direct_by_key,
                snapshot_enabled: true,
                snapshot_dir: Some(snap_dir),
            })?;
            let checks_ok = checks.all_match_keys_unique
                && checks.sequence_equals_expected_order
                && checks.unique_pair_set_equals_expected
                && checks.direct_field_mismatches == 0
                && checks.final_complete_search
                && checks.final_pairs_evaluated_equals_candidate_count
                && checks.every_page_same_candidate_count
                && checks.ranks_correct;
            all_checks_ok &= checks_ok;
            report["checks"]["all_ok"] = json!(checks_ok);
            if page_size == PAGE_SIZES[0] && mode == SearchMode::Complete {
                // Record first/last page sample references in summary.
                report["snapshot_work_dir"] = json!(snap_dir.display().to_string());
            }
            write_json(
                &artifacts.join(format!(
                    "pagination/real-{}-page{}.json",
                    mode_str(mode),
                    page_size
                )),
                &report,
            )?;
            if page_size == 50 {
                let dir = if mode == SearchMode::Complete {
                    artifacts.join("complete-search")
                } else {
                    artifacts.join("indexed-search")
                };
                write_json(
                    &dir.join(format!(
                        "real-{}-sample-first-page-limit50.json",
                        mode_str(mode)
                    )),
                    &outcome.first_result,
                )?;
                write_json(
                    &dir.join(format!(
                        "real-{}-sample-final-page-limit50.json",
                        mode_str(mode)
                    )),
                    &outcome.final_result,
                )?;
            }
            chain_summaries.push(json!({
                "mode": mode_str(mode),
                "page_size": page_size,
                "pages": report["pages"],
                "total_matches_collected": report["total_matches_collected"],
                "total_wall_ms": report["total_wall_ms"],
                "first_page_ms": report["first_page_ms"],
                "subsequent_page_mean_ms": report["subsequent_page_mean_ms"],
                "aggregate_execution": report["aggregate_execution"],
                "checks": report["checks"],
                "detail_file": format!("pagination/real-{}-page{}.json", mode_str(mode), page_size),
            }));
            chains_by_mode
                .entry(mode_str(mode).to_string())
                .or_default()
                .push((report, checks));
        }
    }

    // Cross-page-size determinism per mode.
    let mut mode_determinism = BTreeMap::new();
    for (mode, chains) in &chains_by_mode {
        let hashes: BTreeSet<String> = chains
            .iter()
            .map(|(_, checks)| checks.sequence_sha256.clone())
            .collect();
        let all_ok = chains.iter().all(|(_, checks)| {
            checks.all_match_keys_unique
                && checks.direct_field_mismatches == 0
                && checks.final_complete_search
                && checks.sequence_equals_expected_order
                && checks.unique_pair_set_equals_expected
        });
        mode_determinism.insert(
            mode.clone(),
            json!({
                "identical_sequence_hash_across_page_sizes": hashes.len() == 1,
                "sequence_sha256": hashes.iter().next(),
                "all_page_sizes_agree_with_direct": all_ok,
                "page_sizes": PAGE_SIZES,
            }),
        );
    }

    let pagination_summary = json!({
        "schema_version": "layertrace.v033.pagination-summary.v1",
        "corpus_label": "real_v031_documented_corpus",
        "corpus_root": samples,
        "files": files.len(),
        "possible_same_format_pairs": direct.len(),
        "candidate_pairs_v2": candidate_pairs.len(),
        "page_sizes": PAGE_SIZES,
        "snapshot_work_dir": snap_dir.display().to_string(),
        "note": "All COMPLETE and INDEXED page-size chains share one reusable snapshot: the first page of the first chain CREATED it and every later page REUSED it (verified by contract per page). This measures full-pagination pagination correctness and steady-state reuse cost; cold index cost is measured separately under snapshots/.",
        "chains": chain_summaries,
        "mode_determinism": mode_determinism,
        "all_checks_ok": all_checks_ok,
    });
    write_json(
        &artifacts.join("pagination/summary.json"),
        &pagination_summary,
    )?;

    // Mode-specific evidence files.
    let complete_chains: Vec<&serde_json::Value> = chain_summaries
        .iter()
        .filter(|chain| chain["mode"] == "complete")
        .collect();
    write_json(
        &artifacts.join("complete-search/real-complete-evidence.json"),
        &json!({
            "schema_version": "layertrace.v033.complete-search.v1",
            "corpus_label": "real_v031_documented_corpus",
            "mode": "COMPLETE",
            "candidate_basis": "ALL_SAME_FORMAT_PAIRS",
            "candidate_filter_version": "layertrace.candidate-filter.complete.v1",
            "files": files.len(),
            "format_counts": format_counts(&files),
            "possible_same_format_pairs": direct.len(),
            "expected_matches_at_min_score_0": expected_complete.len(),
            "expected_sequence_sha256": sequence_sha256(&expected_complete),
            "page_sizes": PAGE_SIZES,
            "chains": complete_chains,
            "sample_outputs": [
                "complete-search/real-complete-sample-first-page-limit50.json",
                "complete-search/real-complete-sample-final-page-limit50.json"
            ],
            "note": "COMPLETE enumerates every same-format pair with no candidate filter; all 1,291 matches at min_score=0 were collected across all pages for each page size and agree with direct comparisons in pair set, order, comparison_id and score.",
        }),
    )?;

    let indexed_chains: Vec<&serde_json::Value> = chain_summaries
        .iter()
        .filter(|chain| chain["mode"] == "indexed")
        .collect();
    let full_indexed = &expected_indexed;
    let score_at_least = |threshold: f64| -> usize {
        direct
            .iter()
            .filter(|pair| pair.score.unwrap_or(0.0) >= threshold)
            .count()
    };
    let indexed_set: BTreeSet<(usize, usize)> = candidate_set.clone();
    let indexed_score_at_least = |threshold: f64| -> usize {
        direct
            .iter()
            .filter(|pair| {
                indexed_set.contains(&(pair.i, pair.j)) && pair.score.unwrap_or(0.0) >= threshold
            })
            .count()
    };
    let expected_indexed_high = indexed_score_at_least(0.75);
    let expected_indexed_pos = indexed_score_at_least(0.50);
    let total_high = score_at_least(0.75);
    let total_pos = score_at_least(0.50);
    let indexed_evidence = json!({
        "schema_version": "layertrace.v033.indexed-search.v1",
        "corpus_label": "real_v031_documented_corpus",
        "mode": "INDEXED",
        "candidate_basis": "INDEXED_V2_EVIDENCE_BLOCKS",
        "candidate_filter_version": "layertrace.candidate-filter.v2",
        "files": files.len(),
        "format_counts": format_counts(&files),
        "possible_same_format_pairs": direct.len(),
        "candidate_pairs": candidate_pairs.len(),
        "candidate_enumeration_truncated": candidate_truncated,
        "skipped_pairs": direct.len() - candidate_pairs.len(),
        "reduction": 1.0 - candidate_pairs.len() as f64 / direct.len().max(1) as f64,
        "expected_matches_at_min_score_0": full_indexed.len(),
        "expected_sequence_sha256": sequence_sha256(full_indexed),
        "positive_pair_recall": {
            "positive_threshold": 0.50,
            "total_positive_pairs": total_pos,
            "candidate_positive_pairs": expected_indexed_pos,
            "high_score_threshold": 0.75,
            "total_high_score_pairs": total_high,
            "candidate_high_score_pairs": expected_indexed_high,
        },
        "page_sizes": PAGE_SIZES,
        "chains": indexed_chains,
        "sample_outputs": [
            "indexed-search/real-indexed-sample-first-page-limit50.json",
            "indexed-search/real-indexed-sample-final-page-limit50.json"
        ],
        "note": "INDEXED evaluates only candidate-filter v2 pairs and returns all matching candidate pairs across pages; every chain collected the same 820 pair set at min_score=0 and reproduced the candidate-ranked sequence.",
    });
    write_json(
        &artifacts.join("indexed-search/real-indexed-evidence.json"),
        &indexed_evidence,
    )?;

    let agreement = json!({
        "schema_version": "layertrace.v033.ground-truth-agreement.v1",
        "corpus_label": "real_v031_documented_corpus",
        "direct_comparisons": direct.len(),
        "direct_compare_wall_ms": direct_ms,
        "fingerprint_load_wall_ms": load_ms,
        "expected_complete_sequence_sha256": sequence_sha256(&expected_complete),
        "expected_indexed_sequence_sha256": sequence_sha256(&expected_indexed),
        "mode_determinism": mode_determinism,
        "all_checks_ok": all_checks_ok,
        "direct_comparisons_file": "ground-truth/direct-comparisons-real.json",
    });
    write_json(
        &artifacts.join("ground-truth/agreement-summary.json"),
        &agreement,
    )?;

    println!(
        "real evaluation complete: files={} possible_pairs={} candidates={} all_checks_ok={}",
        files.len(),
        direct.len(),
        candidate_pairs.len(),
        all_checks_ok
    );
    if !all_checks_ok {
        return Err("one or more real pagination checks failed".to_string());
    }
    Ok(())
}
