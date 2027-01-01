//! Fresh V0.3.3 stage-level performance decomposition on the documented real
//! corpus. Times are wall-clock measurements on one host; repeated runs are
//! sequential (no parallel heavy work) and are descriptive, not guarantees.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use layertrace_core::sha256_hex;
use layertrace_similarity::similarity::feature_tokens;
use layertrace_similarity::{
    CorpusSearchOptions, Fingerprint, HARD_MAX_SNAPSHOT_BYTES, SearchMode, SimilarityLimits,
    SnapshotOptions, compare_fingerprints, fingerprint_bytes, search_corpus_page,
    select_candidate_pairs_v2, validate_snapshot_file_bytes,
};
use serde_json::{Value, json};

fn ms(duration: Duration) -> f64 {
    (duration.as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0
}

fn walk(root: &Path, current: &Path, out: &mut Vec<(String, PathBuf)>) -> std::io::Result<()> {
    let mut children: Vec<_> = fs::read_dir(current)?.filter_map(|e| e.ok()).collect();
    children.sort_by_key(|e| e.file_name());
    for child in children {
        let ty = child.file_type()?;
        if ty.is_dir() {
            walk(root, &child.path(), out)?;
        } else if ty.is_file() {
            let path = child.path();
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn stats(samples: &[f64]) -> Value {
    if samples.is_empty() {
        return json!({"count": 0});
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mean = sorted.iter().sum::<f64>() / sorted.len() as f64;
    let median = if sorted.len() % 2 == 1 {
        sorted[sorted.len() / 2]
    } else {
        (sorted[sorted.len() / 2 - 1] + sorted[sorted.len() / 2]) / 2.0
    };
    json!({
        "count": sorted.len(),
        "samples_ms": sorted,
        "min_ms": sorted[0],
        "max_ms": sorted[sorted.len() - 1],
        "mean_ms": (mean * 1000.0).round() / 1000.0,
        "median_ms": (median * 1000.0).round() / 1000.0,
    })
}

fn search_page(
    root: &Path,
    limits: &SimilarityLimits,
    mode: SearchMode,
    limit: usize,
    cursor: Option<String>,
    snapshot: Option<SnapshotOptions>,
) -> Result<(Duration, layertrace_similarity::CorpusSearchResult), String> {
    let mut options = CorpusSearchOptions::new(mode, 0.0, Some(limit)).with_cursor(cursor);
    options.snapshot = snapshot;
    let started = Instant::now();
    let result = search_corpus_page(root, limits, &options).map_err(|e| format!("search: {e}"))?;
    Ok((started.elapsed(), result))
}

fn exec_json(result: &layertrace_similarity::CorpusSearchResult) -> Value {
    match &result.execution {
        Some(exec) => json!({
            "snapshot_status": exec.snapshot_status,
            "verified_files": exec.verified_files,
            "verification_sha256_files": exec.verification_sha256_files,
            "verification_bytes_read": exec.verification_bytes_read,
            "reused_indexed_files": exec.reused_indexed_files,
            "fingerprint_attempts": exec.fingerprint_attempts,
            "fingerprinted_files": exec.fingerprinted_files,
            "fingerprint_bytes_read": exec.fingerprint_bytes_read,
            "candidate_tokens_computed_files": exec.candidate_tokens_computed_files,
            "candidate_filter_rebuilt": exec.candidate_filter_rebuilt,
            "memory_budget_bytes": exec.memory_budget_bytes,
            "memory_peak_accounted_bytes": exec.memory_peak_accounted_bytes,
        }),
        None => Value::Null,
    }
}

pub fn run(samples: &str, artifacts: &str, work: &str) -> Result<(), String> {
    let root = Path::new(samples);
    let work_dir = Path::new(work);
    fs::create_dir_all(work_dir).map_err(|e| format!("create work dir: {e}"))?;
    let snapshot_dir = work_dir.join("perf-snapshot");
    if snapshot_dir.exists() {
        fs::remove_dir_all(&snapshot_dir).map_err(|e| format!("clean snapshot dir: {e}"))?;
    }
    let limits = SimilarityLimits::default().sanitized();

    // Stage 1: directory walk, 3 repeats.
    let mut walk_samples = Vec::new();
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for repeat in 0..3 {
        let mut walked = Vec::new();
        let started = Instant::now();
        walk(root, root, &mut walked).map_err(|e| format!("walk: {e}"))?;
        walk_samples.push(ms(started.elapsed()));
        walked.sort_by(|a, b| a.0.cmp(&b.0));
        if repeat == 0 {
            files = walked;
        }
    }
    let total_bytes: u64 = files
        .iter()
        .map(|(_, p)| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();

    // Stage 2: file reads and standalone SHA-256 (snapshot verification work),
    // 3 repeats. Read and SHA are timed separately within each pass.
    let mut verify_read_samples = Vec::new();
    let mut verify_sha_samples = Vec::new();
    let mut verify_bytes = Vec::new();
    for _ in 0..3 {
        let mut read_ms = 0.0f64;
        let mut sha_ms = 0.0f64;
        let mut bytes_read = 0u64;
        for (_, path) in &files {
            let started = Instant::now();
            let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            read_ms += ms(started.elapsed());
            bytes_read += bytes.len() as u64;
            let started = Instant::now();
            let _ = sha256_hex(&bytes);
            sha_ms += ms(started.elapsed());
        }
        verify_read_samples.push((read_ms * 1000.0).round() / 1000.0);
        verify_sha_samples.push((sha_ms * 1000.0).round() / 1000.0);
        verify_bytes.push(bytes_read);
    }

    // Stage 3: fingerprinting, 3 repeats (file reading excluded from timer,
    // internal SHA-256 and parser+normalization are included in fingerprint_bytes).
    let mut fingerprint_samples = Vec::new();
    let mut fingerprints: Vec<Fingerprint> = Vec::new();
    for repeat in 0..3 {
        let mut pass_ms = 0.0f64;
        let mut pass_fps = Vec::new();
        for (rel, path) in &files {
            let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let started = Instant::now();
            let fp = fingerprint_bytes(&bytes, rel, &limits)
                .map_err(|e| format!("fingerprint {rel}: {e}"))?;
            pass_ms += ms(started.elapsed());
            if repeat == 0 {
                pass_fps.push(fp);
            }
        }
        fingerprint_samples.push((pass_ms * 1000.0).round() / 1000.0);
        if repeat == 0 {
            fingerprints = pass_fps;
        }
    }
    let formats: Vec<String> = fingerprints
        .iter()
        .map(|fp| fp.parser.format.clone())
        .collect();

    // Stage 4: feature tokens + candidate tokens/profile, 3 repeats.
    let mut feature_token_samples = Vec::new();
    let mut candidate_token_samples = Vec::new();
    let mut tokens_v2: Vec<BTreeSet<String>> = Vec::new();
    let mut profiles: Vec<String> = Vec::new();
    let mut incomplete: Vec<bool> = Vec::new();
    for repeat in 0..3 {
        let mut feature_ms = 0.0f64;
        let mut candidate_ms = 0.0f64;
        let mut pass_tokens = Vec::new();
        let mut pass_profiles = Vec::new();
        let mut pass_incomplete = Vec::new();
        for fp in &fingerprints {
            let started = Instant::now();
            let tokens = feature_tokens(&fp.normalized);
            feature_ms += ms(started.elapsed());
            let started = Instant::now();
            let tv2 = tokens.candidate_tokens_v2();
            let profile = tokens.candidate_profile_key();
            candidate_ms += ms(started.elapsed());
            let unavailable_note = fp.parser.notes.iter().any(|note| {
                note == "sections_truncated"
                    || note == "imports_truncated"
                    || note == "symbols_truncated"
                    || note == "mach_o_import_functions_not_parsed"
                    || note == "mach_o_exports_not_parsed"
            });
            let incomplete_cov = fp
                .normalized
                .content_coverage
                .as_ref()
                .is_some_and(|c| c.status == "SAMPLED" || c.status == "PARTIAL");
            pass_incomplete.push(unavailable_note || incomplete_cov);
            pass_tokens.push(tv2);
            pass_profiles.push(profile);
        }
        feature_token_samples.push((feature_ms * 1000.0).round() / 1000.0);
        candidate_token_samples.push((candidate_ms * 1000.0).round() / 1000.0);
        if repeat == 0 {
            tokens_v2 = pass_tokens;
            profiles = pass_profiles;
            incomplete = pass_incomplete;
        }
    }

    // Stage 5: candidate generation (filter v2), 3 repeats.
    let mut candidate_gen_samples = Vec::new();
    let mut candidate_pairs: Vec<(usize, usize)> = Vec::new();
    let mut candidate_truncated = false;
    for repeat in 0..3 {
        let started = Instant::now();
        let (pairs, truncated) = select_candidate_pairs_v2(
            &formats,
            &tokens_v2,
            &profiles,
            &incomplete,
            SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS,
        );
        candidate_gen_samples.push(ms(started.elapsed()));
        if repeat == 0 {
            candidate_pairs = pairs;
            candidate_truncated = truncated;
        }
    }
    let mut complete_pairs: Vec<(usize, usize)> = Vec::new();
    let n = formats.len();
    for i in 0..n {
        for j in (i + 1)..n {
            if formats[i] == formats[j] {
                complete_pairs.push((i, j));
            }
        }
    }

    // Stage 6: pair comparison for indexed candidates and exhaustive complete
    // pairs, 3 repeats each.
    let mut indexed_compare_samples = Vec::new();
    let mut complete_compare_samples = Vec::new();
    for _ in 0..3 {
        let started = Instant::now();
        let mut matches = 0usize;
        for &(i, j) in &candidate_pairs {
            let cmp = compare_fingerprints(&fingerprints[i], &fingerprints[j], &limits);
            if cmp.overall_score.unwrap_or(0.0) >= 0.0 {
                matches += 1;
            }
        }
        let elapsed = ms(started.elapsed());
        indexed_compare_samples.push(elapsed);
        assert!(matches <= candidate_pairs.len());
        let started = Instant::now();
        let mut matches = 0usize;
        for &(i, j) in &complete_pairs {
            let cmp = compare_fingerprints(&fingerprints[i], &fingerprints[j], &limits);
            if cmp.overall_score.unwrap_or(0.0) >= 0.0 {
                matches += 1;
            }
        }
        let elapsed = ms(started.elapsed());
        complete_compare_samples.push(elapsed);
        assert!(matches <= complete_pairs.len());
    }

    // Stage 7: snapshot creation, then reuse warm-up + 3 repeated runs.
    let snapshot_create = {
        let (elapsed, result) = search_page(
            root,
            &limits,
            SearchMode::Indexed,
            20,
            None,
            Some(SnapshotOptions::new(&snapshot_dir)),
        )?;
        assert_eq!(
            result
                .execution
                .as_ref()
                .map(|e| e.snapshot_status.as_str()),
            Some("CREATED"),
            "first snapshot run must create"
        );
        json!({
            "elapsed_ms": ms(elapsed),
            "matches": result.matches.len(),
            "candidate_pairs_available": result.search.as_ref().map(|s| s.candidate_pairs_available),
            "execution": exec_json(&result),
        })
    };
    let mut snapshot_reuse_samples = Vec::new();
    let mut snapshot_reuse_statuses = Vec::new();
    let mut snapshot_reuse_exec: Vec<Value> = Vec::new();
    let mut snapshot_reuse_matches = Vec::new();
    for repeat in 0..4 {
        let (elapsed, result) = search_page(
            root,
            &limits,
            SearchMode::Indexed,
            20,
            None,
            Some(SnapshotOptions::new(&snapshot_dir)),
        )?;
        let status = result
            .execution
            .as_ref()
            .map(|e| e.snapshot_status.clone())
            .unwrap_or_default();
        assert_eq!(status, "REUSED", "snapshot reuse run must be REUSED");
        snapshot_reuse_statuses.push(status);
        snapshot_reuse_matches.push(result.matches.len());
        if repeat == 0 {
            snapshot_reuse_exec.push(exec_json(&result));
        }
        snapshot_reuse_samples.push(ms(elapsed));
    }
    let snapshot_file = fs::read_dir(&snapshot_dir)
        .map_err(|e| format!("read snapshot dir: {e}"))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("ltsnap"))
        .ok_or_else(|| "snapshot file missing after creation".to_string())?;
    let snapshot_bytes = fs::read(&snapshot_file).map_err(|e| format!("read snapshot: {e}"))?;
    let snapshot_file_sha = sha256_hex(&snapshot_bytes);
    let mut snapshot_validation_samples = Vec::new();
    for _ in 0..3 {
        let started = Instant::now();
        validate_snapshot_file_bytes(&snapshot_bytes, HARD_MAX_SNAPSHOT_BYTES)
            .map_err(|e| format!("validate snapshot file bytes: {e}"))?;
        snapshot_validation_samples.push(ms(started.elapsed()));
    }

    // Stage 8: pagination via cursor on reused snapshot (5 pages, page size 10).
    let mut pagination_pages = Vec::new();
    let mut cursor: Option<String> = None;
    let mut unique_pairs = BTreeSet::new();
    for page_number in 1..=5usize {
        let (elapsed, result) = search_page(
            root,
            &limits,
            SearchMode::Indexed,
            10,
            cursor.clone(),
            Some(SnapshotOptions::new(&snapshot_dir)),
        )?;
        let search = result
            .search
            .as_ref()
            .ok_or_else(|| "pagination result missing search envelope".to_string())?;
        for m in &result.matches {
            let a = &m.comparison.artifact_a.path;
            let b = &m.comparison.artifact_b.path;
            let key = if a <= b {
                format!("{a}|{b}")
            } else {
                format!("{b}|{a}")
            };
            assert!(unique_pairs.insert(key), "duplicate pair across pages");
        }
        let next = search.pagination.next_cursor.clone();
        pagination_pages.push(json!({
            "page_number": page_number,
            "elapsed_ms": ms(elapsed),
            "returned_matches": result.matches.len(),
            "matches_emitted_before_page": search.pagination.matches_emitted_before_page,
            "pairs_evaluated_in_batch": search.pairs_evaluated_in_batch,
            "pairs_evaluated_in_session": search.pairs_evaluated_in_session,
            "pairs_unexamined": search.pairs_unexamined,
            "complete_search": search.complete_search,
            "continuation_available": search.continuation_available,
            "next_cursor_present": next.is_some(),
            "execution": exec_json(&result),
        }));
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }

    // Stage 9: full-result reuse (limit 1000) and serialization, 3 repeats.
    let (full_result_ms, full_result) = search_page(
        root,
        &limits,
        SearchMode::Indexed,
        1000,
        None,
        Some(SnapshotOptions::new(&snapshot_dir)),
    )?;
    let full_result_exec = exec_json(&full_result);
    let full_result_matches = full_result.matches.len();
    let mut compact_serialization_samples = Vec::new();
    let mut pretty_serialization_samples = Vec::new();
    let mut compact_bytes = 0usize;
    let mut pretty_bytes = 0usize;
    for _ in 0..3 {
        let started = Instant::now();
        let bytes =
            serde_json::to_vec(&full_result).map_err(|e| format!("serialize compact: {e}"))?;
        compact_serialization_samples.push(ms(started.elapsed()));
        compact_bytes = bytes.len();
        let started = Instant::now();
        let text = serde_json::to_string_pretty(&full_result)
            .map_err(|e| format!("serialize pretty: {e}"))?;
        pretty_serialization_samples.push(ms(started.elapsed()));
        pretty_bytes = text.len();
    }

    // Memory accounting reported by the engine (accounted operation budget).
    let budget = full_result
        .execution
        .as_ref()
        .map(|e| e.memory_budget_bytes)
        .unwrap_or(0);
    let peak = full_result
        .execution
        .as_ref()
        .map(|e| e.memory_peak_accounted_bytes)
        .unwrap_or(0);

    let out = json!({
        "schema_version": "layertrace.v033.perf-stage-timings.v1",
        "method": "In-process wall-clock timings on the release evaluation binary, Windows single host, warm filesystem cache after the first pass; sequential only. Cold/warm process-level CLI measurements with external WorkingSet/PrivateMemorySize64 polling are recorded separately in performance/performance-v033.json.",
        "corpus_root": root.display().to_string(),
        "files": files.len(),
        "total_bytes": total_bytes,
        "stages": {
            "walk": {"repeats": stats(&walk_samples)},
            "file_read_for_verification": {"bytes_per_repeat": verify_bytes, "repeats": stats(&verify_read_samples), "note": "fs::read of every file; 3 repeats; read and SHA timed separately."},
            "sha256_standalone_for_verification": {"repeats": stats(&verify_sha_samples)},
            "fingerprinting": {"repeats": stats(&fingerprint_samples), "note": "fingerprint_bytes includes internal SHA-256, parser work, normalization and bounded content model; file read excluded from timer."},
            "feature_tokens": {"repeats": stats(&feature_token_samples)},
            "candidate_tokens_v2_and_profile": {"repeats": stats(&candidate_token_samples)},
            "candidate_generation": {"repeats": stats(&candidate_gen_samples), "candidate_pairs": candidate_pairs.len(), "enumeration_truncated": candidate_truncated, "possible_comparable_pairs": complete_pairs.len()},
            "pair_comparison_indexed_candidates": {"repeats": stats(&indexed_compare_samples), "pairs": candidate_pairs.len()},
            "pair_comparison_complete": {"repeats": stats(&complete_compare_samples), "pairs": complete_pairs.len()},
            "snapshot_create": snapshot_create,
            "snapshot_reuse": {"warmup_plus_repeats": stats(&snapshot_reuse_samples), "statuses": snapshot_reuse_statuses, "matches_per_run": snapshot_reuse_matches, "execution": snapshot_reuse_exec.first(), "note": "First sample is reuse warm-up; remaining three are repeated runs. Reuse re-verifies all files each page."},
            "snapshot_file_load_and_validation": {"file_bytes": snapshot_bytes.len(), "file_sha256": snapshot_file_sha, "repeats": stats(&snapshot_validation_samples), "note": "validate_snapshot_file_bytes over file bytes read outside the timer; includes fixed-header validation, payload SHA-256, JSON parse, semantic validation and cached fingerprint revalidation/derived metadata check."},
            "pagination_snapshot_reuse_page_size_10": {"pages": pagination_pages, "unique_pairs_across_5_pages": unique_pairs.len()},
            "full_result_reuse_limit_1000": {"elapsed_ms": ms(full_result_ms), "matches_returned": full_result_matches, "execution": full_result_exec},
            "serialization_compact": {"repeats": stats(&compact_serialization_samples), "bytes": compact_bytes},
            "serialization_pretty": {"repeats": stats(&pretty_serialization_samples), "bytes": pretty_bytes},
        },
        "memory_accounting": {
            "memory_budget_bytes": budget,
            "memory_peak_accounted_bytes_reported": peak,
            "note": "Accounted operation memory as reported by engine execution metadata; excludes parser-internal allocations, stack, allocator overhead and OS cache. External process peaks are measured separately."
        }
    });
    let out_dir = Path::new(artifacts).join("performance");
    fs::create_dir_all(&out_dir).map_err(|e| format!("create performance dir: {e}"))?;
    let out_path = out_dir.join("stage-timings-v033.json");
    fs::write(
        &out_path,
        serde_json::to_vec_pretty(&out).map_err(|e| format!("serialize output: {e}"))?,
    )
    .map_err(|e| format!("write stage timings: {e}"))?;
    println!(
        "perf stages written to {}: candidates={}/{} snapshot_bytes={} reuse_mean_ms={}",
        out_path.display(),
        candidate_pairs.len(),
        complete_pairs.len(),
        snapshot_bytes.len(),
        stats(&snapshot_reuse_samples)["mean_ms"]
    );
    Ok(())
}
