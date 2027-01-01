//! V0.3.3 determinism scenarios on the real corpus: input/creation order,
//! page size, resumed cursors, rebuilt snapshots, different root paths, cached
//! reuse and post-snapshot corpus changes.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use layertrace_core::sha256_hex;
use layertrace_similarity::{
    CorpusSearchOptions, CorpusSearchResult, SNAPSHOT_HEADER_BYTES, SearchMode, SimilarityError,
    SimilarityLimits, SnapshotOptions, search_corpus_page, validate_corpus_result,
};
use serde_json::{Value, json};

use super::common::*;

fn error_code(error: &SimilarityError) -> &'static str {
    match error {
        SimilarityError::InvalidCursor(_) => "INVALID_CURSOR",
        SimilarityError::StaleCursor(_) => "STALE_CURSOR",
        SimilarityError::InvalidSnapshot(_) => "INVALID_SNAPSHOT",
        SimilarityError::StaleSnapshot(_) => "STALE_SNAPSHOT",
        SimilarityError::SnapshotExpired(_) => "SNAPSHOT_EXPIRED",
        SimilarityError::MemoryBudgetExceeded { .. } => "MEMORY_BUDGET_EXCEEDED",
        SimilarityError::LimitExceeded { .. } => "LIMIT_EXCEEDED",
        SimilarityError::Timeout { .. } => "TIMEOUT",
        _ => "OTHER",
    }
}

fn run_page_raw(
    root: &Path,
    limits: &SimilarityLimits,
    mode: SearchMode,
    limit: usize,
    cursor: Option<String>,
    snapshot: Option<SnapshotOptions>,
) -> Result<CorpusSearchResult, SimilarityError> {
    let mut options = CorpusSearchOptions::new(mode, 0.0, Some(limit));
    options.cursor = cursor;
    options.snapshot = snapshot;
    let result = search_corpus_page(root, limits, &options)?;
    validate_corpus_result(&result).expect("engine result validates");
    Ok(result)
}

fn run_page(
    root: &Path,
    limits: &SimilarityLimits,
    mode: SearchMode,
    limit: usize,
    cursor: Option<String>,
    snapshot: Option<SnapshotOptions>,
) -> Result<CorpusSearchResult, String> {
    run_page_raw(root, limits, mode, limit, cursor, snapshot)
        .map_err(|error| format!("{}: {error}", error_code(&error)))
}

fn entries_sha(result: &CorpusSearchResult) -> String {
    let material = result
        .entries
        .iter()
        .map(|entry| {
            format!(
                "{}|{}|{}|{}|{}",
                entry.path,
                entry.sha256,
                entry.size_bytes,
                entry.format,
                entry.normalized_fingerprint_sha256
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    sha256_hex(material.as_bytes())
}

fn digest(result: &CorpusSearchResult) -> Value {
    let sequence: Vec<MatchSig> = result.matches.iter().map(MatchSig::from_match).collect();
    let search = result.search.as_ref();
    let exec = result.execution.as_ref();
    json!({
        "matches": result.matches.len(),
        "total_matches": result.total_matches,
        "sequence_sha256": sequence_sha256(&sequence),
        "entries": result.entries.len(),
        "entries_sha256": entries_sha(result),
        "snapshot_id": search.map(|s| s.snapshot_id.clone()),
        "query_id": search.map(|s| s.query_id.clone()),
        "snapshot_status": exec.map(|e| e.snapshot_status.clone()),
        "complete_search": search.map(|s| s.complete_search),
        "first_match": sequence.first(),
        "last_match": sequence.last(),
    })
}

fn snapshot_file_name(dir: &Path) -> Result<String, String> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("read snapshot dir: {e}"))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("ltsnap"))
        .collect();
    files.sort();
    if files.len() != 1 {
        return Err(format!(
            "expected one snapshot in {}, got {}",
            dir.display(),
            files.len()
        ));
    }
    files[0]
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_string)
        .ok_or_else(|| "non-UTF8 snapshot file name".to_string())
}

fn snapshot_file_names(dir: &Path) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map_err(|e| format!("read snapshot dir {}: {e}", dir.display()))?
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().extension().and_then(|e| e.to_str()) == Some("ltsnap"))
        .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();
    Ok(names)
}

fn snapshot_payload_sha(dir: &Path) -> Result<String, String> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("read snapshot dir: {e}"))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("ltsnap"))
        .collect();
    files.sort();
    if files.len() != 1 {
        return Err(format!(
            "expected one snapshot in {}, got {}",
            dir.display(),
            files.len()
        ));
    }
    let bytes = fs::read(&files[0]).map_err(|e| format!("read snapshot: {e}"))?;
    if bytes.len() < SNAPSHOT_HEADER_BYTES {
        return Err("short snapshot".to_string());
    }
    Ok(sha256_hex(&bytes[SNAPSHOT_HEADER_BYTES..]))
}

fn copy_tree(src: &Path, dst: &Path, reverse: bool) -> Result<usize, String> {
    let files = walk_files(src)?;
    fs::create_dir_all(dst).map_err(|e| format!("mkdir copy: {e}"))?;
    let mut ordered: Vec<(String, PathBuf)> = files;
    if reverse {
        ordered.reverse();
    }
    let mut count = 0usize;
    for (rel, path) in ordered {
        let target = dst.join(&rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::copy(&path, &target).map_err(|e| format!("copy {}: {e}", rel))?;
        count += 1;
    }
    Ok(count)
}

fn same_content(left: &CorpusSearchResult, right: &CorpusSearchResult) -> bool {
    let ls = left.search.as_ref();
    let rs = right.search.as_ref();
    left.entries == right.entries
        && left.matches == right.matches
        && left.total_matches == right.total_matches
        && ls.map(|s| &s.snapshot_id) == rs.map(|s| &s.snapshot_id)
        && ls.map(|s| &s.query_id) == rs.map(|s| &s.query_id)
        && ls.map(|s| s.complete_search) == rs.map(|s| s.complete_search)
}

fn seq_of(result: &CorpusSearchResult) -> Vec<MatchSig> {
    result.matches.iter().map(MatchSig::from_match).collect()
}

pub fn run(samples: &str, artifacts_dir: &str, work_dir: &str) -> Result<(), String> {
    let root = Path::new(samples);
    let artifacts = Path::new(artifacts_dir);
    let work = Path::new(work_dir).join("determinism");
    if work.exists() {
        fs::remove_dir_all(&work).map_err(|e| format!("clear determinism work: {e}"))?;
    }
    fs::create_dir_all(&work).map_err(|e| format!("mkdir determinism work: {e}"))?;
    let limits = SimilarityLimits::default().sanitized();
    let mut scenarios = Vec::new();

    // 1. Reference fresh full result (no snapshot; 820 matches, one page).
    let started = Instant::now();
    let reference = run_page(root, &limits, SearchMode::Indexed, 1000, None, None)?;
    let reference_ms = ms(started.elapsed());
    if reference.matches.len() != 820 {
        return Err(format!(
            "reference expected 820 matches, got {}",
            reference.matches.len()
        ));
    }
    let reference_digest = digest(&reference);
    let reference_seq = seq_of(&reference);
    scenarios.push(json!({
        "scenario": "reference_fresh_full_indexed_no_snapshot",
        "elapsed_ms": reference_ms,
        "digest": reference_digest,
    }));

    // 2. Repeat fresh run: deterministic across independent full re-indexing.
    let started = Instant::now();
    let repeat = run_page(root, &limits, SearchMode::Indexed, 1000, None, None)?;
    let repeat_ok = same_content(&reference, &repeat);
    scenarios.push(json!({
        "scenario": "repeat_fresh_full_indexed",
        "elapsed_ms": ms(started.elapsed()),
        "identical_entries_matches_snapshot_query": repeat_ok,
        "digest": digest(&repeat),
    }));
    if !repeat_ok {
        return Err("repeat fresh run differed".to_string());
    }

    // 3. Snapshot creation (CREATED) and resumed cursor chain across all 17
    // pages for page size 50, using snapshot reuse per page.
    let snap_a = work.join("snap-a");
    fs::create_dir_all(&snap_a).map_err(|e| format!("mkdir snap-a: {e}"))?;
    let created = run_page(
        root,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(SnapshotOptions::new(&snap_a)),
    )?;
    let created_status = created
        .execution
        .as_ref()
        .map(|e| e.snapshot_status.clone());
    if created_status.as_deref() != Some("CREATED") {
        return Err(format!("expected CREATED, got {created_status:?}"));
    }
    let payload_sha_created = snapshot_payload_sha(&snap_a)?;
    let semantics_created = snapshot_semantics(&snap_a.join(snapshot_file_name(&snap_a)?))?;
    let created_seq: Vec<MatchSig> = created.matches.iter().map(MatchSig::from_match).collect();
    let mut cursor = created
        .search
        .as_ref()
        .and_then(|s| s.pagination.next_cursor.clone())
        .ok_or("missing cursor after created page1")?;
    let mut chain_sequence = created_seq.clone();
    let mut chain_pages = 1usize;
    let mut statuses = BTreeSet::new();
    statuses.insert(created_status.clone().unwrap_or_default());
    let mut first_resumed_page: Option<CorpusSearchResult> = None;
    let mut cursor_after_page2: Option<String> = None;
    loop {
        if chain_pages > 100 {
            return Err("resume chain exceeded 100 pages".to_string());
        }
        let resumed = run_page(
            root,
            &limits,
            SearchMode::Indexed,
            50,
            Some(cursor.clone()),
            Some(SnapshotOptions::new(&snap_a)),
        )?;
        let status = resumed
            .execution
            .as_ref()
            .map(|e| e.snapshot_status.clone())
            .unwrap_or_default();
        statuses.insert(status.clone());
        if status != "REUSED" {
            return Err(format!("expected REUSED on resumed page, got {status}"));
        }
        if chain_pages == 1 {
            first_resumed_page = Some(resumed.clone());
            cursor_after_page2 = resumed
                .search
                .as_ref()
                .and_then(|s| s.pagination.next_cursor.clone());
        }
        chain_sequence.extend(resumed.matches.iter().map(MatchSig::from_match));
        chain_pages += 1;
        let next = resumed
            .search
            .as_ref()
            .and_then(|s| s.pagination.next_cursor.clone());
        match next {
            Some(token) => cursor = token,
            None => {
                let complete = resumed
                    .search
                    .as_ref()
                    .map(|s| s.complete_search)
                    .unwrap_or(false);
                if !complete {
                    return Err("final resumed page not complete".to_string());
                }
                break;
            }
        }
    }
    let chain_ok = chain_sequence == reference_seq && chain_pages == 17;
    if !chain_ok {
        return Err(format!(
            "resumed snapshot chain mismatch: pages={chain_pages} matches={} reference={}",
            chain_sequence.len(),
            reference_seq.len()
        ));
    }
    // Replay page 2 from the saved cursor: identical output.
    let replay_page2 = run_page(
        root,
        &limits,
        SearchMode::Indexed,
        50,
        Some(
            created
                .search
                .as_ref()
                .unwrap()
                .pagination
                .next_cursor
                .clone()
                .unwrap(),
        ),
        Some(SnapshotOptions::new(&snap_a)),
    )?;
    let replay_identical = first_resumed_page
        .as_ref()
        .map(|page| page.matches == replay_page2.matches)
        .unwrap_or(false);
    if !replay_identical {
        return Err("cursor replay page2 differed".to_string());
    }
    let _ = cursor_after_page2;
    scenarios.push(json!({
        "scenario": "snapshot_created_then_resumed_cursor_chain_page50",
        "created_status": created_status,
        "resumed_page_statuses": statuses,
        "pages": chain_pages,
        "matches": chain_sequence.len(),
        "sequence_sha256": sequence_sha256(&chain_sequence),
        "reference_sequence_sha256": sequence_sha256(&reference_seq),
        "sequence_identical_to_reference": chain_ok,
        "saved_cursor_page2_replay_identical": replay_identical,
        "snapshot_payload_sha256": payload_sha_created,
        "snapshot_semantics_before": semantics_created,
    }));

    // 4. Explicit refresh (rebuilt snapshot): identical output and semantic
    // payload (independent of the wall-clock creation timestamp).
    let mut refresh_options = SnapshotOptions::new(&snap_a);
    refresh_options.refresh = true;
    let started = Instant::now();
    let refreshed = run_page(
        root,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(refresh_options),
    )?;
    let refreshed_status = refreshed
        .execution
        .as_ref()
        .map(|e| e.snapshot_status.clone());
    let payload_sha_refreshed = snapshot_payload_sha(&snap_a)?;
    let semantics_refreshed = snapshot_semantics(&snap_a.join(snapshot_file_name(&snap_a)?))?;
    let semantic_identical = semantics_refreshed.semantic_payload_sha256
        == semantics_created.semantic_payload_sha256
        && semantics_refreshed.snapshot_id == semantics_created.snapshot_id;
    let rebuilt_ok = refreshed_status.as_deref() == Some("REFRESHED") && semantic_identical;
    scenarios.push(json!({
        "scenario": "snapshot_refresh_rebuilt",
        "elapsed_ms": ms(started.elapsed()),
        "status": refreshed_status,
        "payload_sha256_before": payload_sha_created,
        "payload_sha256_after": payload_sha_refreshed,
        "semantic_payload_sha256_before": semantics_created.semantic_payload_sha256,
        "semantic_payload_sha256_after": semantics_refreshed.semantic_payload_sha256,
        "semantic_payload_identical": semantic_identical,
        "creation_timestamp_changed": semantics_refreshed.created_unix_ms != semantics_created.created_unix_ms,
        "raw_payload_bytes_identical": payload_sha_refreshed == payload_sha_created,
        "snapshot_id_before": semantics_created.snapshot_id,
        "snapshot_id_after": semantics_refreshed.snapshot_id,
        "semantics_before": semantics_created,
        "semantics_after": semantics_refreshed,
        "note": "Rebuilds intentionally carry a new created_unix_ms in header and payload; snapshot_id and all index/file/version fields are deterministic and identical.",
    }));
    if !rebuilt_ok {
        return Err("snapshot refresh semantic payload differed".to_string());
    }

    // 5. Cached snapshot reuse for full single-page result.
    let started = Instant::now();
    let cached = run_page(
        root,
        &limits,
        SearchMode::Indexed,
        1000,
        None,
        Some(SnapshotOptions::new(&snap_a)),
    )?;
    let cached_ok = same_content(&reference, &cached)
        && cached
            .execution
            .as_ref()
            .map(|e| e.snapshot_status.as_str())
            == Some("REUSED");
    scenarios.push(json!({
        "scenario": "cached_snapshot_reuse_full_result",
        "elapsed_ms": ms(started.elapsed()),
        "identical_entries_matches_snapshot_query": cached_ok,
        "digest": digest(&cached),
    }));
    if !cached_ok {
        return Err("cached snapshot result differed".to_string());
    }

    // 6. Different root path with identical content: fresh indexing and a
    // freshly created snapshot produce identical content/query identities and
    // matches; the snapshot payload itself binds the canonical root (corpus_key),
    // so payload/file hashes differ across roots by design.
    let copy_root = work.join("copy-root");
    let copied = copy_tree(root, &copy_root, false)?;
    let started = Instant::now();
    let copy_fresh = run_page(&copy_root, &limits, SearchMode::Indexed, 1000, None, None)?;
    let copy_fresh_ok = same_content(&reference, &copy_fresh);
    let snap_copy = work.join("snap-copy-root");
    fs::create_dir_all(&snap_copy).map_err(|e| format!("mkdir snap-copy: {e}"))?;
    let copy_created = run_page(
        &copy_root,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(SnapshotOptions::new(&snap_copy)),
    )?;
    // The snapshot cache is keyed by a deterministic file name derived from
    // the canonical corpus root. Pointing the original root's snapshot
    // directory at the copy root must NOT load the foreign root snapshot: it
    // creates a separate root-keyed snapshot and leaves the original untouched.
    let original_snapshot_path = snap_a.join(snapshot_file_name(&snap_a)?);
    let original_file_sha_before = sha256_file(&original_snapshot_path)?;
    let foreign_dir_run = run_page(
        &copy_root,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(SnapshotOptions::new(&snap_a)),
    )?;
    let foreign_dir_status = foreign_dir_run
        .execution
        .as_ref()
        .map(|e| e.snapshot_status.clone());
    let snap_a_files = snapshot_file_names(&snap_a)?;
    let original_preserved = original_snapshot_path.exists()
        && sha256_file(&original_snapshot_path)? == original_file_sha_before;
    // Adversarial poisoning: place the original-root snapshot bytes under the
    // file name expected for the copy root. The payload corpus_key binding must
    // reject it as InvalidSnapshot without overwriting it.
    let copy_snapshot_file = snapshot_file_name(&snap_copy)?;
    let poison_dir = work.join("snap-poison");
    fs::create_dir_all(&poison_dir).map_err(|e| format!("mkdir snap-poison: {e}"))?;
    let poisoned_path = poison_dir.join(&copy_snapshot_file);
    fs::copy(&original_snapshot_path, &poisoned_path)
        .map_err(|e| format!("plant poison snapshot: {e}"))?;
    let poisoned_file_sha_before = sha256_file(&poisoned_path)?;
    let poisoned_error = run_page_raw(
        &copy_root,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(SnapshotOptions::new(&poison_dir)),
    )
    .err()
    .map(|e| error_code(&e));
    let poison_preserved =
        poisoned_path.exists() && sha256_file(&poisoned_path)? == poisoned_file_sha_before;
    // Cursor from original root on copy root: StaleCursor (new cursors bind
    // canonical root key).
    let cross_root_cursor = run_page_raw(
        &copy_root,
        &limits,
        SearchMode::Indexed,
        50,
        Some(
            created
                .search
                .as_ref()
                .unwrap()
                .pagination
                .next_cursor
                .clone()
                .unwrap(),
        ),
        Some(SnapshotOptions::new(&snap_copy)),
    )
    .err()
    .map(|e| error_code(&e));
    scenarios.push(json!({
        "scenario": "different_root_identical_content",
        "files_copied": copied,
        "elapsed_ms": ms(started.elapsed()),
        "fresh_index_identical": copy_fresh_ok,
        "copy_snapshot_status": copy_created.execution.as_ref().map(|e| e.snapshot_status.clone()),
        "content_snapshot_id_equal": copy_fresh.search.as_ref().map(|s| &s.snapshot_id) == reference.search.as_ref().map(|s| &s.snapshot_id),
        "query_id_equal": copy_fresh.search.as_ref().map(|s| &s.query_id) == reference.search.as_ref().map(|s| &s.query_id),
        "entries_identical": copy_fresh.entries == reference.entries,
        "matches_identical": copy_fresh.matches == reference.matches,
        "foreign_root_snapshot_dir_run": {
            "status": foreign_dir_status,
            "original_root_snapshot_file_name": original_snapshot_path.file_name().and_then(|n| n.to_str()),
            "copy_root_snapshot_file_name": copy_snapshot_file,
            "snapshot_files_in_dir_after": snap_a_files,
            "original_snapshot_preserved_unmodified": original_preserved,
            "note": "Foreign snapshot is never loaded for a different root; a distinct root-keyed cache file is created alongside it."
        },
        "poisoned_foreign_snapshot_at_copy_root_filename": {
            "error_code": poisoned_error,
            "poisoned_foreign_file_preserved_unmodified": poison_preserved,
        },
        "original_root_cursor_on_copy_root_error": cross_root_cursor,
    }));
    if !copy_fresh_ok {
        return Err("copy-root fresh result differed".to_string());
    }
    if foreign_dir_status.as_deref() != Some("CREATED")
        || !original_preserved
        || snap_a_files.len() != 2
    {
        return Err(format!(
            "foreign snapshot dir handling unexpected: status={foreign_dir_status:?} preserved={original_preserved} files={snap_a_files:?}"
        ));
    }
    if poisoned_error.as_deref() != Some("INVALID_SNAPSHOT") || !poison_preserved {
        return Err(format!(
            "expected INVALID_SNAPSHOT for foreign payload at expected filename, got {poisoned_error:?}"
        ));
    }
    if cross_root_cursor.as_deref() != Some("STALE_CURSOR") {
        return Err(format!(
            "expected STALE_CURSOR for cross-root cursor, got {cross_root_cursor:?}"
        ));
    }

    // 7. Reversed file-creation order copy.
    let reverse_root = work.join("reverse-root");
    let copied_reverse = copy_tree(root, &reverse_root, true)?;
    let started = Instant::now();
    let reverse_fresh = run_page(
        &reverse_root,
        &limits,
        SearchMode::Indexed,
        1000,
        None,
        None,
    )?;
    let reverse_ok = same_content(&reference, &reverse_fresh);
    scenarios.push(json!({
        "scenario": "reversed_file_creation_order_root",
        "files_copied": copied_reverse,
        "elapsed_ms": ms(started.elapsed()),
        "identical_entries_matches_snapshot_query": reverse_ok,
        "digest": digest(&reverse_fresh),
    }));
    if !reverse_ok {
        return Err("reverse-creation-order root result differed".to_string());
    }

    // 8. Post-snapshot corpus changes on a mutable copy with its own snapshot.
    let mutable = work.join("mutable-root");
    copy_tree(root, &mutable, false)?;
    let snap_mut = work.join("snap-mutable");
    fs::create_dir_all(&snap_mut).map_err(|e| format!("mkdir snap-mut: {e}"))?;
    let mut_created = run_page(
        &mutable,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(SnapshotOptions::new(&snap_mut)),
    )?;
    let mut_cursor = mut_created
        .search
        .as_ref()
        .and_then(|s| s.pagination.next_cursor.clone())
        .ok_or("missing mutable cursor")?;
    let target_rel = "PE/controlled_o2_stripped.exe";
    let target = mutable.join(target_rel);
    let original_bytes = fs::read(&target).map_err(|e| format!("read mutable target: {e}"))?;
    let mut changed_bytes = original_bytes.clone();
    *changed_bytes.last_mut().ok_or("empty target")? ^= 0x01;
    fs::write(&target, &changed_bytes).map_err(|e| format!("write changed target: {e}"))?;

    let same_size_edit_snapshot_error = run_page_raw(
        &mutable,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(SnapshotOptions::new(&snap_mut)),
    )
    .err()
    .map(|e| error_code(&e));
    let same_size_edit_cursor_with_snapshot = run_page_raw(
        &mutable,
        &limits,
        SearchMode::Indexed,
        50,
        Some(mut_cursor.clone()),
        Some(SnapshotOptions::new(&snap_mut)),
    )
    .err()
    .map(|e| error_code(&e));
    let same_size_edit_cursor_without_snapshot = run_page_raw(
        &mutable,
        &limits,
        SearchMode::Indexed,
        50,
        Some(mut_cursor.clone()),
        None,
    )
    .err()
    .map(|e| error_code(&e));
    let mut refresh_mut = SnapshotOptions::new(&snap_mut);
    refresh_mut.refresh = true;
    let edit_refresh = run_page(
        &mutable,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(refresh_mut),
    )?;
    let edit_refresh_status = edit_refresh
        .execution
        .as_ref()
        .map(|e| e.snapshot_status.clone());
    let no_snapshot_after_edit =
        run_page(&mutable, &limits, SearchMode::Indexed, 1000, None, None)?;
    let edit_changed_matches = no_snapshot_after_edit
        .search
        .as_ref()
        .map(|s| &s.snapshot_id)
        != reference.search.as_ref().map(|s| &s.snapshot_id)
        && no_snapshot_after_edit.entries != reference.entries;

    // Delete a file -> stale snapshot.
    let delete_abs = mutable.join("PE/controlled_os.exe");
    let deleted_bytes = fs::read(&delete_abs).map_err(|e| format!("read delete target: {e}"))?;
    fs::remove_file(&delete_abs).map_err(|e| format!("delete target: {e}"))?;
    let delete_snapshot_error = run_page_raw(
        &mutable,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(SnapshotOptions::new(&snap_mut)),
    )
    .err()
    .map(|e| error_code(&e));
    // Add a file -> stale snapshot.
    fs::copy(
        mutable.join("PE/controlled_o0.exe"),
        mutable.join("added-copy.exe"),
    )
    .map_err(|e| format!("add target: {e}"))?;
    let add_snapshot_error = run_page_raw(
        &mutable,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(SnapshotOptions::new(&snap_mut)),
    )
    .err()
    .map(|e| error_code(&e));

    // Restore the original content/file set, refresh, and verify the rebuilt
    // snapshot returns to the original deterministic result.
    fs::remove_file(mutable.join("added-copy.exe")).map_err(|e| format!("remove added: {e}"))?;
    fs::write(&delete_abs, &deleted_bytes).map_err(|e| format!("restore deleted: {e}"))?;
    fs::write(&target, &original_bytes).map_err(|e| format!("restore edited: {e}"))?;
    let mut restore_refresh = SnapshotOptions::new(&snap_mut);
    restore_refresh.refresh = true;
    let restored_refresh = run_page(
        &mutable,
        &limits,
        SearchMode::Indexed,
        50,
        None,
        Some(restore_refresh),
    )?;
    let restored_full = run_page(
        &mutable,
        &limits,
        SearchMode::Indexed,
        1000,
        None,
        Some(SnapshotOptions::new(&snap_mut)),
    )?;
    let restored_ok = same_content(&reference, &restored_full)
        && restored_full
            .execution
            .as_ref()
            .map(|e| e.snapshot_status.as_str())
            == Some("REUSED");
    scenarios.push(json!({
        "scenario": "post_snapshot_corpus_changes",
        "same_size_edit": {
            "snapshot_run_error": same_size_edit_snapshot_error,
            "saved_cursor_with_snapshot_error": same_size_edit_cursor_with_snapshot,
            "saved_cursor_without_snapshot_error": same_size_edit_cursor_without_snapshot,
            "refresh_status": edit_refresh_status,
            "fresh_index_after_edit_changed_entries_and_snapshot_id": edit_changed_matches,
        },
        "deleted_file_snapshot_error": delete_snapshot_error,
        "added_file_snapshot_error": add_snapshot_error,
        "restore_then_refresh": {
            "refresh_status": restored_refresh.execution.as_ref().map(|e| e.snapshot_status.clone()),
            "full_reuse_status": restored_full.execution.as_ref().map(|e| e.snapshot_status.clone()),
            "identical_entries_matches_snapshot_query_to_reference": restored_ok,
        },
    }));
    if same_size_edit_snapshot_error.as_deref() != Some("STALE_SNAPSHOT")
        || delete_snapshot_error.as_deref() != Some("STALE_SNAPSHOT")
        || add_snapshot_error.as_deref() != Some("STALE_SNAPSHOT")
        || !restored_ok
        || !edit_changed_matches
    {
        return Err("post-snapshot change determinism scenario failed".to_string());
    }

    let report = json!({
        "schema_version": "layertrace.v033.determinism.v1",
        "corpus_label": "real_v031_documented_corpus",
        "corpus_root": samples,
        "work_dir": work.display().to_string(),
        "reference_digest": reference_digest,
        "scenarios": scenarios,
        "note": "Each copy contains only temporary working copies created by the harness; the external read-only sample directory was never modified. Cross-root snapshot/cursor rejection confirms canonical-root binding; legacy cursors lacking corpus_key remain readable by explicit compatibility design (documented limitation).",
    });
    write_json(
        &artifacts.join("determinism/real-determinism.json"),
        &report,
    )?;
    println!("determinism evaluation complete");
    Ok(())
}
