//! Snapshot creation/reuse/refresh/expiry cost measurements on the real corpus
//! plus a small stale-snapshot probe. No executable bytes are stored in
//! snapshots; only fingerprints and derived index metadata.

use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use layertrace_core::sha256_hex;
use layertrace_similarity::{
    CorpusSearchOptions, CorpusSearchResult, SNAPSHOT_FILE_SCHEMA_VERSION, SNAPSHOT_HEADER_BYTES,
    SNAPSHOT_PAYLOAD_SCHEMA_VERSION, SearchMode, SimilarityError, SimilarityLimits,
    SnapshotOptions, search_corpus_page, validate_corpus_result, validate_snapshot_file_bytes,
    validate_snapshot_payload_bytes,
};
use serde_json::json;

use super::common::*;
use super::real_eval::paginate;

fn error_code(error: &SimilarityError) -> &'static str {
    match error {
        SimilarityError::UnsupportedFormat { .. } => "UNSUPPORTED_FORMAT",
        SimilarityError::MalformedBinary { .. } => "MALFORMED_BINARY",
        SimilarityError::Io { .. } => "IO",
        SimilarityError::InputTooLarge { .. } => "INPUT_TOO_LARGE",
        SimilarityError::LimitExceeded { .. } => "LIMIT_EXCEEDED",
        SimilarityError::Timeout { .. } => "TIMEOUT",
        SimilarityError::InvalidResult(_) => "INVALID_RESULT",
        SimilarityError::InvalidCursor(_) => "INVALID_CURSOR",
        SimilarityError::StaleCursor(_) => "STALE_CURSOR",
        SimilarityError::MemoryBudgetExceeded { .. } => "MEMORY_BUDGET_EXCEEDED",
        SimilarityError::InvalidSnapshot(_) => "INVALID_SNAPSHOT",
        SimilarityError::StaleSnapshot(_) => "STALE_SNAPSHOT",
        SimilarityError::SnapshotExpired(_) => "SNAPSHOT_EXPIRED",
        _ => "OTHER",
    }
}

fn result_fields(result: &CorpusSearchResult) -> serde_json::Value {
    let search = result.search.as_ref();
    let exec = result.execution.as_ref();
    json!({
        "matches_returned": result.matches.len(),
        "candidate_pairs_available": search.map(|s| s.candidate_pairs_available),
        "candidate_pairs_legacy": result.candidate_pairs,
        "pairs_evaluated_in_batch": search.map(|s| s.pairs_evaluated_in_batch),
        "pairs_evaluated_in_session": search.map(|s| s.pairs_evaluated_in_session),
        "matching_pairs_in_batch": search.map(|s| s.matching_pairs_in_evaluated_batch),
        "complete_search": search.map(|s| s.complete_search),
        "search_status": search.map(|s| s.search_status.clone()),
        "next_cursor_present": search.and_then(|s| s.pagination.next_cursor.as_ref()).is_some(),
        "next_cursor_sha256": search.and_then(|s| s.pagination.next_cursor.as_ref()).map(|t| sha256_hex(t.as_bytes())),
        "snapshot_id": search.map(|s| s.snapshot_id.clone()),
        "query_id": search.map(|s| s.query_id.clone()),
        "execution": exec,
    })
}

fn record_run(
    label: &str,
    description: &str,
    started: Instant,
    outcome: Result<CorpusSearchResult, SimilarityError>,
) -> serde_json::Value {
    let elapsed_ms = ms(started.elapsed());
    match outcome {
        Ok(result) => {
            if let Err(error) = validate_corpus_result(&result) {
                panic!("{label}: produced invalid result: {error}");
            }
            json!({
                "label": label,
                "description": description,
                "ok": true,
                "error_code": null,
                "elapsed_ms": elapsed_ms,
                "result": result_fields(&result),
            })
        }
        Err(error) => json!({
            "label": label,
            "description": description,
            "ok": false,
            "error_code": error_code(&error),
            "error": error.to_string(),
            "elapsed_ms": elapsed_ms,
            "result": null,
        }),
    }
}

fn snapshot_file_details(path: &Path) -> Result<serde_json::Value, String> {
    let bytes = fs::read(path).map_err(|e| format!("read snapshot: {e}"))?;
    if bytes.len() < SNAPSHOT_HEADER_BYTES {
        return Err("snapshot shorter than header".to_string());
    }
    let header_text = std::str::from_utf8(&bytes[..SNAPSHOT_HEADER_BYTES - 1])
        .map_err(|e| format!("header utf8: {e}"))?
        .trim_end();
    let parts: Vec<&str> = header_text.split('\t').collect();
    if parts.len() != 4 {
        return Err(format!("unexpected header field count: {}", parts.len()));
    }
    let payload = &bytes[SNAPSHOT_HEADER_BYTES..];
    let actual_payload_sha = sha256_hex(payload);
    let actual_file_sha = sha256_hex(&bytes);
    validate_snapshot_file_bytes(&bytes, layertrace_similarity::HARD_MAX_SNAPSHOT_BYTES)
        .map_err(|e| format!("validate snapshot file: {e}"))?;
    validate_snapshot_payload_bytes(payload, layertrace_similarity::HARD_MAX_SNAPSHOT_BYTES)
        .map_err(|e| format!("validate snapshot payload: {e}"))?;
    let payload_json: serde_json::Value =
        serde_json::from_slice(payload).map_err(|e| format!("payload json: {e}"))?;
    Ok(json!({
        "path": path.display().to_string(),
        "file_name": path.file_name().and_then(|n| n.to_str()),
        "file_bytes": bytes.len(),
        "file_sha256": actual_file_sha,
        "header_schema": parts[0],
        "header_created_unix_ms": parts[1].parse::<u64>().unwrap_or(0),
        "header_payload_len": parts[2].parse::<u64>().unwrap_or(0),
        "header_payload_sha256": parts[3],
        "actual_payload_len": payload.len(),
        "actual_payload_sha256": actual_payload_sha,
        "header_validates": validate_snapshot_file_bytes(&bytes, layertrace_similarity::HARD_MAX_SNAPSHOT_BYTES).is_ok(),
        "payload_schema_version": payload_json["payload_schema_version"],
        "expected_payload_schema_version": SNAPSHOT_PAYLOAD_SCHEMA_VERSION,
        "expected_file_schema_version": SNAPSHOT_FILE_SCHEMA_VERSION,
        "payload_top_level_keys": payload_json.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()),
        "stores_executable_bytes": payload_json.get("executable_bytes").is_some()
            || payload_json.get("raw_bytes").is_some()
            || payload_json.get("file_bytes").is_some(),
    }))
}

fn snapshot_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

fn run_page(
    root: &Path,
    limits: &SimilarityLimits,
    mode: SearchMode,
    limit: usize,
    cursor: Option<String>,
    snapshot: Option<SnapshotOptions>,
) -> (Result<CorpusSearchResult, SimilarityError>, f64) {
    let mut options = CorpusSearchOptions::new(mode, 0.0, Some(limit));
    options.cursor = cursor;
    options.snapshot = snapshot;
    let started = Instant::now();
    let outcome = search_corpus_page(root, limits, &options);
    (outcome, ms(started.elapsed()))
}

pub fn run(samples: &str, artifacts_dir: &str, work_dir: &str) -> Result<(), String> {
    let root = Path::new(samples);
    let artifacts = Path::new(artifacts_dir);
    let work = Path::new(work_dir);
    let limits = SimilarityLimits::default().sanitized();
    let snap_dir = work.join("real-snapshots");
    if work.exists() {
        fs::remove_dir_all(work).map_err(|e| format!("clear snapshot work: {e}"))?;
    }
    fs::create_dir_all(&snap_dir).map_err(|e| format!("create snap dir: {e}"))?;

    let mut runs: Vec<serde_json::Value> = Vec::new();

    // 1. Fresh no-snapshot pages: page 1, then two cursor continuations. Each
    // page re-walks, re-reads, re-hashes and re-fingerprints the whole corpus.
    let (p1, ms1) = run_page(root, &limits, SearchMode::Indexed, 50, None, None);
    let p1_result = p1.map_err(|e| format!("fresh page1: {e}"))?;
    let cursor1 = p1_result
        .search
        .as_ref()
        .and_then(|s| s.pagination.next_cursor.clone());
    let mut runs_with_timing = Vec::new();
    let started = Instant::now();
    let synthetic_elapsed = ms1;
    let _ = synthetic_elapsed;
    let mut fresh1_record = record_run(
        "fresh_no_snapshot_page1_limit50",
        "No snapshot: full walk, read, SHA-256, fingerprinting, candidate derivation and compare for page 1 (50 displayed of 820).",
        started,
        Ok(p1_result),
    );
    fresh1_record["elapsed_ms"] = json!(ms1);
    runs_with_timing.push(fresh1_record);
    let mut cursor = cursor1;
    for page_number in 2..=3usize {
        let started = Instant::now();
        let outcome = run_page(root, &limits, SearchMode::Indexed, 50, cursor.take(), None);
        let elapsed = outcome.1;
        let next_cursor = outcome
            .0
            .as_ref()
            .ok()
            .and_then(|result| result.search.as_ref())
            .and_then(|search| search.pagination.next_cursor.clone());
        let mut record = record_run(
            &format!("fresh_no_snapshot_page{page_number}_limit50"),
            "No snapshot continuation page: the whole corpus is re-indexed per page.",
            started,
            outcome.0,
        );
        record["elapsed_ms"] = json!(elapsed);
        runs_with_timing.push(record);
        cursor = next_cursor;
    }
    runs.extend(runs_with_timing);

    // Fresh single full INDEXED page limit 1000 (all 820 matches in one page) for
    // a like-for-like cold/no-cache comparison with the baseline JSON.
    let started = Instant::now();
    let full_fresh = run_page(root, &limits, SearchMode::Indexed, 1000, None, None);
    runs.push(record_run(
        "fresh_no_snapshot_indexed_full_limit1000",
        "No snapshot: one full INDEXED page evaluating all 820 candidates and returning all 820 matches.",
        started,
        full_fresh.0,
    ));

    // 2. Snapshot creation (cold index).
    let started = Instant::now();
    let created = run_page(
        root,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(SnapshotOptions::new(&snap_dir)),
    );
    let created_result = created.0.map_err(|e| format!("snapshot create: {e}"))?;
    let created_cursor = created_result
        .search
        .as_ref()
        .and_then(|s| s.pagination.next_cursor.clone());
    let mut create_record = record_run(
        "snapshot_create_page1_limit50",
        "First run with --snapshot: indexes the corpus and atomically writes the integrity-verified snapshot (CREATED).",
        started,
        Ok(created_result),
    );
    if create_record["result"]["execution"]["snapshot_status"] != "CREATED" {
        return Err(format!(
            "expected CREATED, got {}",
            create_record["result"]["execution"]
        ));
    }
    runs.push(create_record);
    let files_after_create = snapshot_files(&snap_dir);
    if files_after_create.len() != 1 {
        return Err(format!(
            "expected exactly one snapshot file, got {files_after_create:?}"
        ));
    }
    let snapshot_path = files_after_create[0].clone();
    let snapshot_details_before = snapshot_file_details(&snapshot_path)?;
    let payload_sha_before = snapshot_details_before["actual_payload_sha256"].clone();
    let semantics_before = snapshot_semantics(&snapshot_path)?;

    // 3. Snapshot reuse page 1 (repeat of the same page), then cursor pages 2/3.
    for repeat in 1..=3usize {
        let started = Instant::now();
        let outcome = run_page(
            root,
            &limits,
            SearchMode::Indexed,
            50,
            None,
            Some(SnapshotOptions::new(&snap_dir)),
        );
        let elapsed = outcome.1;
        let mut record = record_run(
            &format!("snapshot_reuse_page1_repeat{repeat}"),
            "REUSED snapshot: walk/stat, SHA-256 re-verification of every file, snapshot load/validate, derived-token revalidation; no fingerprinting.",
            started,
            outcome.0,
        );
        record["elapsed_ms"] = json!(elapsed);
        if record["result"]["execution"]["snapshot_status"] != "REUSED" {
            return Err(format!(
                "expected REUSED, got {}",
                record["result"]["execution"]
            ));
        }
        runs.push(record);
    }
    let mut resume_cursor = created_cursor.clone();
    for page_number in 2..=3usize {
        let started = Instant::now();
        let outcome = run_page(
            root,
            &limits,
            SearchMode::Indexed,
            50,
            resume_cursor.take(),
            Some(SnapshotOptions::new(&snap_dir)),
        );
        let elapsed = outcome.1;
        let mut record = record_run(
            &format!("snapshot_reuse_resume_page{page_number}_limit50"),
            "REUSED snapshot continuation from the previous page's cursor.",
            started,
            outcome.0,
        );
        record["elapsed_ms"] = json!(elapsed);
        resume_cursor = None;
        if record["result"]["execution"]["snapshot_status"] != "REUSED" {
            return Err(format!(
                "expected REUSED, got {}",
                record["result"]["execution"]
            ));
        }
        runs.push(record);
    }

    // 4. Full reuse pagination page size 50 (all 17 pages).
    let chain_started = Instant::now();
    let chain = paginate(
        root,
        &limits,
        SearchMode::Indexed,
        0.0,
        50,
        Some(&SnapshotOptions::new(&snap_dir)),
        100,
    )?;
    let chain_wall_ms = ms(chain_started.elapsed());
    let chain_page_times: Vec<f64> = chain.pages.iter().map(|p| p.wall_ms).collect();
    let chain_sequence_hash = sequence_sha256(&chain.sequence);
    runs.push(json!({
        "label": "snapshot_reuse_full_pagination_indexed_page50",
        "description": "Full INDEXED pagination (all 17 pages, 820 matches) with snapshot REUSED on every page.",
        "ok": true,
        "elapsed_ms": chain_wall_ms,
        "result": {
            "pages": chain.pages.len(),
            "matches_collected": chain.sequence.len(),
            "sequence_sha256": chain_sequence_hash,
            "final_complete_search": chain.final_result.search.as_ref().map(|s| s.complete_search),
            "snapshot_statuses": chain.snapshot_statuses,
            "page_times_ms": chain_page_times,
            "mean_page_ms": chain_wall_ms / chain.pages.len().max(1) as f64,
        }
    }));

    // 5. Explicit refresh (rebuild and atomically replace the validated snapshot).
    let started = Instant::now();
    let mut refresh_options = SnapshotOptions::new(&snap_dir);
    refresh_options.refresh = true;
    let refreshed = run_page(
        root,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(refresh_options),
    );
    let refresh_elapsed = refreshed.1;
    let mut refresh_record = record_run(
        "snapshot_refresh_page1_limit50",
        "Explicit refresh of the validated snapshot (REFRESHED): full re-index and atomic replacement.",
        started,
        refreshed.0,
    );
    refresh_record["elapsed_ms"] = json!(refresh_elapsed);
    if refresh_record["result"]["execution"]["snapshot_status"] != "REFRESHED" {
        return Err(format!(
            "expected REFRESHED, got {}",
            refresh_record["result"]["execution"]
        ));
    }
    runs.push(refresh_record);
    let snapshot_details_after = snapshot_file_details(&snapshot_path)?;
    let payload_sha_after = snapshot_details_after["actual_payload_sha256"].clone();
    let semantics_after = snapshot_semantics(&snapshot_path)?;
    let files_after_refresh = snapshot_files(&snap_dir);
    let semantic_payload_identical = semantics_before.semantic_payload_sha256
        == semantics_after.semantic_payload_sha256
        && semantics_before.snapshot_id == semantics_after.snapshot_id;
    if !semantic_payload_identical {
        return Err("rebuilt snapshot semantic payload differed from original".to_string());
    }

    // 6. Expiry on a copied snapshot: expires, returns SnapshotExpired, removes
    // only after the snapshot content validated.
    let expiry_dir = work.join("expiry-snapshots");
    fs::create_dir_all(&expiry_dir).map_err(|e| format!("create expiry dir: {e}"))?;
    let expiry_path = expiry_dir.join(snapshot_path.file_name().unwrap());
    fs::copy(&snapshot_path, &expiry_path).map_err(|e| format!("copy snapshot: {e}"))?;
    thread::sleep(Duration::from_millis(40));
    let expiry_options = SnapshotOptions {
        directory: expiry_dir.clone(),
        max_age_ms: 15,
        max_bytes: layertrace_similarity::DEFAULT_SNAPSHOT_MAX_BYTES,
        refresh: false,
    };
    let started = Instant::now();
    let expired_outcome = run_page(
        root,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(expiry_options),
    );
    let expiry_record = record_run(
        "snapshot_expired_after_max_age",
        "Snapshot older than max_age_ms (15 ms) is rejected as SnapshotExpired and the validated expired file is removed.",
        started,
        expired_outcome.0,
    );
    if expiry_record["ok"] != false || expiry_record["error_code"] != "SNAPSHOT_EXPIRED" {
        return Err(format!("expected SNAPSHOT_EXPIRED, got {expiry_record}"));
    }
    let expiry_files_remaining = snapshot_files(&expiry_dir).len();
    if expiry_files_remaining != 0 {
        return Err("expired validated snapshot was not removed".to_string());
    }
    runs.push(expiry_record);

    // 7. Stale snapshot + refresh probe on an 8-file fixture scratch corpus.
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    let fixtures = workspace_root.join("artifacts/v0.3.0-similarity-engine/fingerprint-fixtures");
    let small_corpus = work.join("stale-probe-corpus");
    let small_snap = work.join("stale-probe-snapshots");
    fs::create_dir_all(&small_corpus).map_err(|e| format!("small corpus: {e}"))?;
    fs::create_dir_all(&small_snap).map_err(|e| format!("small snap: {e}"))?;
    let subset = [
        "different-sha-a.exe",
        "different-sha-b.exe",
        "identical-a.exe",
        "identical-b.exe",
        "metadata-only-a.exe",
        "metadata-only-b.exe",
        "similar-sections-a.exe",
        "similar-sections-b.exe",
    ];
    for name in subset {
        fs::copy(fixtures.join(name), small_corpus.join(name))
            .map_err(|e| format!("copy {name}: {e}"))?;
    }
    let small_limits = SimilarityLimits::default().sanitized();
    let (small_created, small_created_ms) = run_page(
        &small_corpus,
        &small_limits,
        SearchMode::Indexed,
        20,
        None,
        Some(SnapshotOptions::new(&small_snap)),
    );
    let small_created = small_created.map_err(|e| format!("small create: {e}"))?;
    let stale_probe = json!({
        "corpus": small_corpus.display().to_string(),
        "create_status": small_created.execution.as_ref().map(|e| e.snapshot_status.clone()),
        "create_ms": small_created_ms,
        "matches": small_created.matches.len(),
        "next_cursor": small_created.search.as_ref().and_then(|s| s.pagination.next_cursor.clone()).is_some(),
    });
    let stale_cursor_token = small_created
        .search
        .as_ref()
        .and_then(|s| s.pagination.next_cursor.clone());
    // Same-size content mutation of one file.
    let target = small_corpus.join("metadata-only-a.exe");
    let mut bytes = fs::read(&target).map_err(|e| format!("read target: {e}"))?;
    *bytes.last_mut().ok_or("empty target")? ^= 0x01;
    fs::write(&target, &bytes).map_err(|e| format!("write target: {e}"))?;
    let (stale_outcome, stale_ms) = run_page(
        &small_corpus,
        &small_limits,
        SearchMode::Indexed,
        20,
        None,
        Some(SnapshotOptions::new(&small_snap)),
    );
    let stale_record = match stale_outcome {
        Ok(result) => json!({
            "ok": true,
            "unexpected_status": result.execution.as_ref().map(|e| e.snapshot_status.clone()),
        }),
        Err(error) => json!({
            "ok": false,
            "error_code": error_code(&error),
            "error": error.to_string(),
            "elapsed_ms": stale_ms,
        }),
    };
    if stale_record["error_code"] != "STALE_SNAPSHOT" {
        return Err(format!("expected STALE_SNAPSHOT, got {stale_record}"));
    }
    // Saved cursor from the pre-change snapshot must be stale too.
    let (stale_cursor_outcome, _) = run_page(
        &small_corpus,
        &small_limits,
        SearchMode::Indexed,
        20,
        stale_cursor_token,
        Some(SnapshotOptions::new(&small_snap)),
    );
    let stale_cursor_code = stale_cursor_outcome
        .err()
        .map(|e| error_code(&e).to_string());
    let mut small_refresh = SnapshotOptions::new(&small_snap);
    small_refresh.refresh = true;
    let (refreshed_outcome, refresh_ms) = run_page(
        &small_corpus,
        &small_limits,
        SearchMode::Indexed,
        20,
        None,
        Some(small_refresh),
    );
    let refreshed = refreshed_outcome.map_err(|e| format!("small refresh: {e}"))?;
    let stale_refresh_probe = json!({
        "create": stale_probe,
        "corpus_mutation": "metadata-only-a.exe last byte XOR 0x01 (same file size, changed SHA-256)",
        "unchanged_run": stale_record,
        "saved_pre_change_cursor_with_snapshot": {
            "error_code": stale_cursor_code,
        },
        "refresh_run": {
            "snapshot_status": refreshed.execution.as_ref().map(|e| e.snapshot_status.clone()),
            "elapsed_ms": refresh_ms,
            "matches": refreshed.matches.len(),
        },
    });

    // Copy the derived snapshot (no executable bytes) as artifact evidence.
    let artifacts_snapshot = artifacts.join("snapshots/real-derived-snapshot.ltsnap");
    fs::copy(&snapshot_path, &artifacts_snapshot)
        .map_err(|e| format!("copy snapshot artifact: {e}"))?;
    let artifacts_snapshot_sha = sha256_file(&artifacts_snapshot)?;

    let report = json!({
        "schema_version": "layertrace.v033.snapshot-costs.v1",
        "corpus_label": "real_v031_documented_corpus",
        "corpus_root": samples,
        "files": 83,
        "file_bytes": 218378108u64,
        "snapshot_directory": snap_dir.display().to_string(),
        "snapshot_file": {
            "before_refresh": snapshot_details_before,
            "after_refresh": snapshot_details_after,
            "semantics_before_refresh": semantics_before,
            "semantics_after_refresh": semantics_after,
            "semantic_payload_sha256_identical_across_rebuild": semantic_payload_identical,
            "raw_payload_sha256_identical_across_rebuild": payload_sha_before == payload_sha_after,
            "file_sha256_identical_across_rebuild": snapshot_details_before["file_sha256"] == snapshot_details_after["file_sha256"],
            "rebuild_timestamp_note": "The rebuilt snapshot deliberately records a new created_unix_ms in its header/payload, so raw file/payload SHA-256 changes deterministically only due to the wall-clock binding; snapshot_id and the semantic payload (excluding created_unix_ms) are identical.",
            "files_in_snapshot_dir_after_refresh": files_after_refresh.len(),
        },
        "immutable_derived_snapshot_artifact": {
            "path": "snapshots/real-derived-snapshot.ltsnap",
            "sha256": artifacts_snapshot_sha,
            "bytes": fs::metadata(&artifacts_snapshot).map(|m| m.len()).unwrap_or(0),
            "stores_executable_bytes": false,
            "note": "Integrity-verified snapshot containing fingerprints and derived candidate metadata only; no sample executable bytes."
        },
        "expiry_probe": {
            "removed_validated_file": expiry_files_remaining == 0,
            "files_remaining": expiry_files_remaining,
            "max_age_ms": 15,
            "sleep_ms": 40
        },
        "stale_snapshot_probe": stale_refresh_probe,
        "runs": runs,
        "method": "Wall-clock timings around search_corpus_page in the release evaluation binary on one Windows host; file-system cache is warm after the first fresh run. Reuse still re-walks, re-reads and SHA-256-hashes all 83 files on every page; timing comparisons are descriptive, not a hard guarantee.",
    });
    write_json(
        &artifacts.join("snapshots/real-snapshot-costs.json"),
        &report,
    )?;
    println!("snapshot evaluation complete");
    Ok(())
}
