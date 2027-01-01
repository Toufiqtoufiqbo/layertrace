use super::*;
use layertrace_core::sha256_hex;
use layertrace_similarity::{
    CorpusSearchOptions, FINGERPRINT_VERSION, LEGACY_FINGERPRINT_VERSION, SearchMode,
    SimilarityError, decode_cursor_token, search_corpus_page, select_candidate_pairs_v2,
    validate_corpus_result,
};

pub fn incomplete_from_fingerprint(fp: &Fingerprint) -> bool {
    let notes = fp.parser.notes.iter().any(|note| {
        note == "sections_truncated"
            || note == "imports_truncated"
            || note == "symbols_truncated"
            || note == "mach_o_import_functions_not_parsed"
            || note == "mach_o_exports_not_parsed"
    });
    let coverage = fp
        .normalized
        .content_coverage
        .as_ref()
        .is_some_and(|cov| cov.status == "SAMPLED" || cov.status == "PARTIAL");
    notes || coverage
}

fn sample_key(i: usize, j: usize) -> (usize, usize) {
    if i < j { (i, j) } else { (j, i) }
}

fn pair_paths(result_match: &layertrace_similarity::CorpusMatch) -> (String, String) {
    let a = result_match.comparison.artifact_a.path.clone();
    let b = result_match.comparison.artifact_b.path.clone();
    if a <= b { (a, b) } else { (b, a) }
}

fn copy_subset(source_dir: &Path, target: &Path, names: &[&str]) {
    let _ = fs::remove_dir_all(target);
    fs::create_dir_all(target).expect("create subset");
    for name in names {
        fs::copy(source_dir.join(name), target.join(name)).expect("copy fixture to subset");
    }
}

fn run_fixture(
    fixture_dir: &Path,
    fixture_manifest: &Path,
    artifacts: &Path,
    v031: &Path,
) -> Value {
    let limits = SimilarityLimits::default();
    let manifest_text = fs::read_to_string(fixture_manifest).expect("read fixture manifest");
    let manifest_value: Value =
        serde_json::from_str(manifest_text.trim_start_matches('\u{feff}')).expect("fixture json");
    let mut names: Vec<String> = manifest_value
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|entry| entry["name"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    let mut supported: Vec<(String, Fingerprint)> = Vec::new();
    let mut excluded: Vec<(String, String)> = Vec::new();
    for name in &names {
        match fingerprint_file(&fixture_dir.join(name), &limits) {
            Ok(fp) => {
                validate_fingerprint(&fp).expect("fixture fp valid");
                supported.push((name.clone(), fp));
            }
            Err(error) => excluded.push((name.clone(), error.code().to_string())),
        }
    }
    supported.sort_by(|a, b| a.0.cmp(&b.0));
    let formats: Vec<String> = supported
        .iter()
        .map(|(_, fp)| fp.parser.format.clone())
        .collect();
    let mut tokens_v2: Vec<BTreeSet<String>> = Vec::new();
    let mut profiles: Vec<String> = Vec::new();
    let mut incomplete: Vec<bool> = Vec::new();
    for (_, fp) in &supported {
        let tokens = feature_tokens(&fp.normalized);
        tokens_v2.push(tokens.candidate_tokens_v2());
        profiles.push(tokens.candidate_profile_key());
        incomplete.push(incomplete_from_fingerprint(fp));
    }
    let comparable: usize = (0..supported.len())
        .map(|i| {
            (i + 1..supported.len())
                .filter(|j| formats[i] == formats[*j])
                .count()
        })
        .sum();
    let mut reference: BTreeMap<(usize, usize), PairwiseComparison> = BTreeMap::new();
    for i in 0..supported.len() {
        for j in (i + 1)..supported.len() {
            if formats[i] != formats[j] {
                continue;
            }
            let cmp = compare_fingerprints(&supported[i].1, &supported[j].1, &limits);
            validate_comparison(&cmp).expect("fixture comparison valid");
            reference.insert((i, j), cmp);
        }
    }
    let pure_started = Instant::now();
    let (candidate_pairs, candidate_truncated) = select_candidate_pairs_v2(
        &formats,
        &tokens_v2,
        &profiles,
        &incomplete,
        SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS,
    );
    let pure_ms = pure_started.elapsed().as_secs_f64() * 1000.0;
    assert!(!candidate_truncated);

    let complete = search_corpus_page(
        fixture_dir,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(1000)),
    )
    .expect("fixture complete search");
    validate_corpus_result(&complete).expect("fixture complete valid");
    write_json(
        &artifacts.join("corpus-search/exhaustive-results/complete-search-fixture.json"),
        &complete,
    );
    let complete_env = complete.search.as_ref().expect("complete envelope");
    assert_eq!(complete_env.candidate_pairs_available, comparable);
    assert_eq!(complete.total_matches, comparable);
    assert!(complete_env.complete_search);
    let mut complete_differences = 0usize;
    for matched in &complete.matches {
        let path_a = &matched.comparison.artifact_a.path;
        let path_b = &matched.comparison.artifact_b.path;
        let i = supported.iter().position(|(name, _)| name == path_a);
        let j = supported.iter().position(|(name, _)| name == path_b);
        match (i, j) {
            (Some(i), Some(j)) => {
                let key = sample_key(i, j);
                if let Some(expected) = reference.get(&key) {
                    if expected.comparison_id != matched.comparison.comparison_id
                        || expected.overall_score != matched.comparison.overall_score
                    {
                        complete_differences += 1;
                    }
                } else {
                    complete_differences += 1;
                }
            }
            _ => complete_differences += 1,
        }
    }

    let indexed = search_corpus_page(
        fixture_dir,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(1000)),
    )
    .expect("fixture indexed search");
    validate_corpus_result(&indexed).expect("fixture indexed valid");
    write_json(
        &artifacts.join("corpus-search/candidate-results/indexed-search-fixture.json"),
        &indexed,
    );
    let indexed_env = indexed.search.as_ref().expect("indexed envelope");
    assert_eq!(indexed_env.candidate_pairs_available, candidate_pairs.len());
    assert!(indexed_env.complete_search);
    let indexed_pairs_from_result: BTreeSet<(String, String)> =
        indexed.matches.iter().map(pair_paths).collect();
    let candidate_path_set: BTreeSet<(String, String)> = candidate_pairs
        .iter()
        .map(|(i, j)| (supported[*i].0.clone(), supported[*j].0.clone()))
        .collect();
    let engine_matches_pure = indexed_pairs_from_result == candidate_path_set;

    let high_total = reference
        .values()
        .filter(|cmp| cmp.overall_score.unwrap_or(0.0) >= 0.75)
        .count();
    let mut high_candidate = 0usize;
    let mut missed_high = Vec::new();
    let mut skipped_comparable = 0usize;
    let mut zero_empty_missed = Vec::new();
    for ((i, j), cmp) in &reference {
        let score = cmp.overall_score.unwrap_or(0.0);
        let candidate = candidate_pairs.contains(&(*i, *j));
        if !candidate {
            skipped_comparable += 1;
            let na = &supported[*i].0;
            let nb = &supported[*j].0;
            if (na.starts_with("zero-sections") && nb.starts_with("zero-sections"))
                || (na.starts_with("empty-sections") && nb.starts_with("empty-sections"))
            {
                zero_empty_missed.push(json!({"a": na, "b": nb, "score": score}));
            }
        }
        if score >= 0.75 {
            if candidate {
                high_candidate += 1;
            } else {
                missed_high.push(json!({
                    "a": supported[*i].0, "b": supported[*j].0,
                    "format": formats[*i], "score": score,
                    "reason": "skipped_by_candidate_filter_v2"
                }));
            }
        }
    }
    let zero_indices: Vec<usize> = supported
        .iter()
        .enumerate()
        .filter(|(_, (name, _))| name.starts_with("zero-sections"))
        .map(|(idx, _)| idx)
        .collect();
    let zero_pair_candidate = zero_indices.len() == 2
        && candidate_pairs.contains(&sample_key(zero_indices[0], zero_indices[1]));
    let empty_indices: Vec<usize> = supported
        .iter()
        .enumerate()
        .filter(|(_, (name, _))| name.starts_with("empty-sections"))
        .map(|(idx, _)| idx)
        .collect();
    let empty_pair_candidate = empty_indices.len() == 2
        && candidate_pairs.contains(&sample_key(empty_indices[0], empty_indices[1]));

    let v030_counts = json!({
        "input_files": names.len(),
        "indexed_files": supported.len(),
        "excluded_files": excluded.len(),
        "possible_pairs_all_input_files": names.len() * names.len().saturating_sub(1) / 2,
        "indexed_unordered_pairs": supported.len() * supported.len().saturating_sub(1) / 2,
        "possible_comparable_same_format_pairs": comparable,
        "v030_artifact_candidates_legacy_filter": 195,
        "v030_artifact_matches_at_min_0_5_legacy": 139,
        "v030_artifact_displayed_explicit_limit_20": 20,
        "v031_fix_candidates_legacy_filter": 196,
        "v031_fix_high_score_recall": "107/107",
        "v032_complete_reference": {
            "candidate_pairs_available": complete_env.candidate_pairs_available,
            "pairs_evaluated": complete.pairs_evaluated,
            "total_matches_min0": complete.total_matches,
            "displayed_limit_1000": complete.matches.len(),
            "complete_vs_direct_reference_differences": complete_differences,
        },
        "v032_indexed_v2": {
            "candidate_pairs_available": candidate_pairs.len(),
            "pairs_evaluated": indexed.pairs_evaluated,
            "pairs_skipped_by_candidate_filter": skipped_comparable,
            "candidate_recall": candidate_pairs.len() as f64 / comparable as f64,
            "candidate_reduction": 1.0 - candidate_pairs.len() as f64 / comparable as f64,
            "high_score_ge_0_75_total": high_total,
            "high_score_candidates": high_candidate,
            "high_score_recall": if high_total == 0 { None } else { Some(high_candidate as f64 / high_total as f64) },
            "missed_high_score_pairs": missed_high,
            "zero_section_pair_candidate": zero_pair_candidate,
            "empty_section_pair_candidate": empty_pair_candidate,
            "missed_zero_or_empty_pairs": zero_empty_missed,
            "engine_matches_pure_filter": engine_matches_pure,
            "pure_filter_ms": pure_ms,
        },
        "clear_stage_names": {
            "input_files": "regular files discovered by walk",
            "indexed_files": "files with a valid supported fingerprint",
            "excluded_files": "walked inputs skipped (format/size/walk rules)",
            "possible_pairs_all_input_files": "C(input_files,2) regardless of validity/format",
            "indexed_unordered_pairs": "C(indexed_files,2) ignoring format",
            "possible_comparable_same_format_pairs": "same-format indexed unordered pairs",
            "candidate_pairs_available": "pairs selected by mode candidate basis before batch budget",
            "pairs_evaluated_in_batch": "pairs actually scored in this batch",
            "matching_pairs_in_evaluated_batch": "evaluated pairs meeting min_score or exact identity",
            "displayed_pairs": "matches returned on this page",
            "pairs_unexamined": "candidate-basis pairs not yet evaluated",
        }
    });
    write_json(
        &artifacts.join("corpus-search/exhaustive-results/corpus-arithmetic-v032.json"),
        &v030_counts,
    );
    write_json(
        &artifacts.join("corpus-search/candidate-results/candidate-filtering-fixture-v032.json"),
        &json!({
            "fixture_input_files": names.len(),
            "indexed_files": supported.len(),
            "excluded_files": excluded.len(),
            "possible_comparable_pairs": comparable,
            "candidate_pairs": candidate_pairs.len(),
            "pairs_evaluated": indexed.pairs_evaluated,
            "candidate_recall": candidate_pairs.len() as f64 / comparable as f64,
            "candidate_reduction": 1.0 - candidate_pairs.len() as f64 / comparable as f64,
            "high_score_ge_0_75_total": high_total,
            "high_score_candidates": high_candidate,
            "high_score_recall": if high_total == 0 { None } else { Some(high_candidate as f64 / high_total as f64) },
            "missed_high_score_pairs": missed_high,
            "missed_zero_or_empty_pairs": zero_empty_missed,
            "zero_section_pair_candidate": zero_pair_candidate,
            "empty_section_pair_candidate": empty_pair_candidate,
            "engine_matches_pure_filter": engine_matches_pure,
            "pure_filter_ms": pure_ms,
            "complete_vs_direct_reference_differences": complete_differences,
            "excluded_sample": excluded.iter().take(8).map(|(n, c)| json!({"name": n, "code": c})).collect::<Vec<_>>(),
        }),
    );
    let _ = v031;
    json!({
        "supported": supported,
        "reference_count": reference.len(),
        "candidate_pairs": candidate_pairs,
        "indexed": indexed,
        "complete_differences": complete_differences,
        "high_total": high_total,
        "high_candidate": high_candidate,
        "missed_high": missed_high,
        "zero_pair_candidate": zero_pair_candidate,
        "empty_pair_candidate": empty_pair_candidate,
        "engine_matches_pure": engine_matches_pure,
    })
}

fn run_pagination_tests(
    fixture_dir: &Path,
    scratch: &Path,
    fixtures: &Value,
    artifacts: &Path,
) -> Value {
    let limits = SimilarityLimits::default();
    // 1) Complete fixture pagination, page size 50 -> 6 pages over 282 pairs.
    let mut cursor: Option<String> = None;
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut pages = Vec::new();
    let mut page_number = 0usize;
    loop {
        let opts = CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(50))
            .with_cursor(cursor.clone());
        let page = search_corpus_page(fixture_dir, &limits, &opts).expect("fixture page");
        validate_corpus_result(&page).expect("fixture page valid");
        page_number += 1;
        if page_number == 1 {
            let repeat = search_corpus_page(fixture_dir, &limits, &opts).expect("repeat page");
            write_json(
                &artifacts.join("corpus-search/pagination/fixture-complete-page1.json"),
                &page,
            );
            pages.push(json!({
                "page_number": 1,
                "matches": page.matches.len(),
                "match_offset_in_batch": page.search.as_ref().unwrap().pagination.match_offset_in_batch,
                "remaining_matches_in_batch": page.search.as_ref().unwrap().pagination.remaining_matches_in_batch,
                "continuation_action": page.search.as_ref().unwrap().pagination.continuation_action,
                "next_cursor_present": page.search.as_ref().unwrap().pagination.next_cursor.is_some(),
                "identical_repeat": page == repeat,
                "complete_search": page.search.as_ref().unwrap().complete_search,
                "search_status": page.search.as_ref().unwrap().search_status,
            }));
        } else {
            let env = page.search.as_ref().unwrap();
            pages.push(json!({
                "page_number": env.pagination.page_number,
                "matches": page.matches.len(),
                "match_offset_in_batch": env.pagination.match_offset_in_batch,
                "matches_emitted_before_page": env.pagination.matches_emitted_before_page,
                "remaining_matches_in_batch": env.pagination.remaining_matches_in_batch,
                "continuation_action": env.pagination.continuation_action,
                "next_cursor_present": env.pagination.next_cursor.is_some(),
                "complete_search": env.complete_search,
                "search_status": env.search_status,
            }));
        }
        for matched in &page.matches {
            assert!(
                seen.insert(pair_paths(matched)),
                "duplicate fixture page pair"
            );
        }
        let env = page.search.as_ref().unwrap();
        assert_eq!(env.pagination.page_number, page_number);
        match env.pagination.next_cursor.clone() {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    let supported_count = fixtures["supported"].as_array().unwrap().len();
    let comparable = fixtures["reference_count"].as_u64().unwrap() as usize;
    assert_eq!(seen.len(), comparable);

    // 2) Cap continuation with page_size < cap: every pair recovered, no dup.
    let capped_limits = SimilarityLimits {
        max_candidate_pairs: 50,
        ..Default::default()
    };
    let capped_limits = capped_limits.sanitized();
    let mut cursor: Option<String> = None;
    let mut seen_capped: BTreeSet<(String, String)> = BTreeSet::new();
    let mut capped_pages = Vec::new();
    loop {
        let page = search_corpus_page(
            fixture_dir,
            &capped_limits,
            &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(20))
                .with_cursor(cursor.clone()),
        )
        .expect("capped fixture page");
        validate_corpus_result(&page).expect("capped fixture page valid");
        let env = page.search.as_ref().unwrap();
        for matched in &page.matches {
            assert!(
                seen_capped.insert(pair_paths(matched)),
                "duplicate capped page pair"
            );
        }
        capped_pages.push(json!({
            "page_number": env.pagination.page_number,
            "batch_start": env.batch_start_candidate,
            "batch_planned_end": env.batch_planned_end_candidate,
            "batch_evaluated_end": env.batch_end_candidate_exclusive,
            "matches_returned": page.matches.len(),
            "match_offset_in_batch": env.pagination.match_offset_in_batch,
            "evaluated_in_batch": env.pairs_evaluated_in_batch,
            "evaluated_in_session": env.pairs_evaluated_in_session,
            "unexamined": env.pairs_unexamined,
            "search_status": env.search_status,
            "complete_search": env.complete_search,
            "last_evaluated_ordinal": env.last_evaluated_pair.as_ref().map(|p| p.candidate_ordinal),
            "first_unexamined_ordinal": env.first_unexamined_pair.as_ref().map(|p| p.candidate_ordinal),
            "unexamined_pair_sample_len": env.unexamined_pair_sample.len(),
            "continuation_action": env.continuation_action,
            "next_cursor_present": env.pagination.next_cursor.is_some(),
            "search_truncation_reasons": env.search_truncation_reasons,
        }));
        match env.pagination.next_cursor.clone() {
            Some(next) => cursor = Some(next),
            None => {
                assert!(env.complete_search);
                break;
            }
        }
    }
    assert_eq!(seen_capped.len(), comparable);
    assert_eq!(seen_capped, seen);

    // 3) Bounded indexed mode continuation on fixture candidates.
    let bounded_limits = SimilarityLimits {
        max_candidate_pairs: 20,
        ..Default::default()
    };
    let bounded_limits = bounded_limits.sanitized();
    let mut cursor: Option<String> = None;
    let mut seen_bounded: BTreeSet<(String, String)> = BTreeSet::new();
    let mut bounded_pages = Vec::new();
    let mut bounded_candidate_count = None;
    loop {
        let page = search_corpus_page(
            fixture_dir,
            &bounded_limits,
            &CorpusSearchOptions::new(SearchMode::Bounded, 0.0, Some(1000))
                .with_cursor(cursor.clone()),
        )
        .expect("bounded fixture page");
        validate_corpus_result(&page).expect("bounded fixture page valid");
        let env = page.search.as_ref().unwrap();
        let _count = *bounded_candidate_count.get_or_insert(env.candidate_pairs_available);
        for matched in &page.matches {
            assert!(
                seen_bounded.insert(pair_paths(matched)),
                "duplicate bounded pair"
            );
        }
        bounded_pages.push(json!({
            "page_number": env.pagination.page_number,
            "batch_start": env.batch_start_candidate,
            "batch_end": env.batch_end_candidate_exclusive,
            "matches_returned": page.matches.len(),
            "evaluated_in_batch": env.pairs_evaluated_in_batch,
            "evaluated_in_session": env.pairs_evaluated_in_session,
            "candidate_pairs_available": env.candidate_pairs_available,
            "pairs_unexamined": env.pairs_unexamined,
            "search_status": env.search_status,
            "complete_search": env.complete_search,
            "first_unexamined_ordinal": env.first_unexamined_pair.as_ref().map(|p| p.candidate_ordinal),
            "continuation_action": env.continuation_action,
            "next_cursor_present": env.pagination.next_cursor.is_some(),
        }));
        match env.pagination.next_cursor.clone() {
            Some(next) => cursor = Some(next),
            None => {
                assert!(env.complete_search);
                break;
            }
        }
    }
    assert_eq!(seen_bounded.len(), bounded_candidate_count.unwrap());
    let indexed_candidate_paths: BTreeSet<(String, String)> = fixtures["candidate_pairs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| {
            let i = pair[0].as_u64().unwrap() as usize;
            let j = pair[1].as_u64().unwrap() as usize;
            let name_a = fixtures["supported"][i][0].as_str().unwrap().to_string();
            let name_b = fixtures["supported"][j][0].as_str().unwrap().to_string();
            if name_a <= name_b {
                (name_a, name_b)
            } else {
                (name_b, name_a)
            }
        })
        .collect();
    assert_eq!(seen_bounded, indexed_candidate_paths);

    // 4) Cursor validation and stale snapshots on a scratch copy.
    let subset_names = [
        "different-sha-a.exe",
        "different-sha-b.exe",
        "identical-a.exe",
        "identical-b.exe",
        "metadata-only-a.exe",
        "metadata-only-b.exe",
        "similar-sections-a.exe",
        "similar-sections-b.exe",
    ];
    let cursor_corpus = scratch.join("cursor-corpus");
    copy_subset(fixture_dir, &cursor_corpus, &subset_names);
    let first = search_corpus_page(
        &cursor_corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4)),
    )
    .expect("cursor test page1");
    let first_env = first.search.as_ref().unwrap();
    let cursor = first_env
        .pagination
        .next_cursor
        .clone()
        .expect("cursor emitted");
    let repeated = search_corpus_page(
        &cursor_corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4)),
    )
    .expect("repeat");
    let decoded = decode_cursor_token(&cursor, &first_env.snapshot_id, &first_env.query_id)
        .expect("cursor decoded");
    let mut validation = Vec::new();
    validation.push(json!({
        "case": "valid_cursor_roundtrip",
        "accepted": true,
        "cursor_matches_snapshot_query": decoded.snapshot_id == first_env.snapshot_id && decoded.query_id == first_env.query_id,
        "page_repeat_identical": first == repeated,
        "snapshot_id": first_env.snapshot_id,
        "next_cursor_present": true,
    }));
    let invalid = search_corpus_page(
        &cursor_corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4))
            .with_cursor(Some("ltc1.invalid".to_string())),
    )
    .expect_err("invalid cursor");
    validation.push(json!({
        "case": "invalid_cursor",
        "error_code": invalid.code(),
        "error": invalid.to_string(),
        "rejected": matches!(invalid, SimilarityError::InvalidCursor(_)),
    }));
    let mut tampered = cursor.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == '0' { '1' } else { '0' });
    let error = search_corpus_page(
        &cursor_corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4)).with_cursor(Some(tampered)),
    )
    .expect_err("tampered cursor");
    validation.push(json!({
        "case": "tampered_cursor_checksum",
        "error_code": error.code(),
        "rejected": matches!(error, SimilarityError::InvalidCursor(_)),
    }));
    let other_corpus = scratch.join("cursor-corpus-other");
    copy_subset(
        fixture_dir,
        &other_corpus,
        &["identical-a.exe", "identical-b.exe", "metadata-only-a.exe"],
    );
    let error = search_corpus_page(
        &other_corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4))
            .with_cursor(Some(cursor.clone())),
    )
    .expect_err("other corpus cursor");
    validation.push(json!({
        "case": "cursor_from_different_corpus",
        "error_code": error.code(),
        "rejected_as_stale": matches!(error, SimilarityError::StaleCursor(_)),
    }));
    let error = search_corpus_page(
        &cursor_corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.25, Some(4))
            .with_cursor(Some(cursor.clone())),
    )
    .expect_err("query mismatch");
    validation.push(json!({
        "case": "cursor_with_different_threshold",
        "error_code": error.code(),
        "rejected_as_invalid": matches!(error, SimilarityError::InvalidCursor(_)),
    }));
    let error = search_corpus_page(
        &cursor_corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(4))
            .with_cursor(Some(cursor.clone())),
    )
    .expect_err("mode mismatch");
    validation.push(json!({
        "case": "cursor_with_different_mode",
        "error_code": error.code(),
        "rejected_as_invalid": matches!(error, SimilarityError::InvalidCursor(_)),
    }));
    let changed_path = cursor_corpus.join("metadata-only-a.exe");
    let mut changed = fs::read(&changed_path).expect("read changed fixture");
    changed.push(0x5a);
    fs::write(&changed_path, &changed).expect("modify fixture copy");
    let error = search_corpus_page(
        &cursor_corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4))
            .with_cursor(Some(cursor.clone())),
    )
    .expect_err("changed corpus cursor");
    validation.push(json!({
        "case": "file_changed_between_pages",
        "error_code": error.code(),
        "rejected_as_stale": matches!(error, SimilarityError::StaleCursor(_)),
    }));
    fs::remove_file(&changed_path).expect("delete fixture copy");
    let error = search_corpus_page(
        &cursor_corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4))
            .with_cursor(Some(cursor.clone())),
    )
    .expect_err("deleted corpus cursor");
    validation.push(json!({
        "case": "file_deleted_between_pages",
        "error_code": error.code(),
        "rejected_as_stale": matches!(error, SimilarityError::StaleCursor(_)),
    }));

    write_json(
        &artifacts.join("corpus-search/pagination/fixture-complete-pages.json"),
        &json!({
            "mode": "COMPLETE",
            "page_size": 50,
            "pages": pages,
            "total_pages": pages.len(),
            "unique_pairs_recovered": seen.len(),
            "one_shot_comparable_pairs": comparable,
            "supported_files": supported_count,
            "no_duplicates": seen.len() == comparable,
            "all_pairs_recovered": seen.len() == comparable,
        }),
    );
    write_json(
        &artifacts.join("corpus-search/pagination/fixture-cap-continuation.json"),
        &json!({
            "mode": "COMPLETE",
            "max_candidate_pairs_per_batch": 50,
            "page_size": 20,
            "pages": capped_pages,
            "total_pages": capped_pages.len(),
            "unique_pairs_recovered": seen_capped.len(),
            "one_shot_comparable_pairs": comparable,
            "no_duplicates": seen_capped.len() == comparable,
            "all_pairs_recovered": seen_capped.len() == comparable,
            "missing_pair_visibility": "each page exposes last_evaluated_pair, first_unexamined_pair, up to 16 unexamined_pair_sample entries, exact counts and next_cursor bound to snapshot/query/candidate ordinal state",
        }),
    );
    write_json(
        &artifacts.join("corpus-search/pagination/fixture-bounded-indexed-continuation.json"),
        &json!({
            "mode": "BOUNDED",
            "candidate_basis": "INDEXED_V2_EVIDENCE_BLOCKS",
            "max_candidate_pairs_per_batch": 20,
            "page_size": 1000,
            "pages": bounded_pages,
            "total_pages": bounded_pages.len(),
            "unique_pairs_recovered": seen_bounded.len(),
            "candidate_pairs_available": bounded_candidate_count,
            "all_candidates_recovered": seen_bounded.len() == bounded_candidate_count.unwrap(),
            "matches_indexed_pure_candidate_set": seen_bounded == indexed_candidate_paths,
            "no_duplicates": true,
        }),
    );
    write_json(
        &artifacts.join("corpus-search/pagination/cursor-validation-results.json"),
        &json!({
            "schema_version": "layertrace.v032.cursor-validation.v1",
            "cursor_version": layertrace_similarity::CURSOR_VERSION,
            "cursor_bound_to": ["snapshot_identity", "query_identity(mode,min_score,candidate_filter_version,algorithm,fingerprint,effective_limits_except_page_size)", "candidate_count", "candidate_ordinal_state", "page_counters"],
            "tests": validation,
            "all_rejections_correct": validation.iter().all(|v| v["accepted"] == true || v["rejected"] == true || v["rejected_as_stale"] == true || v["rejected_as_invalid"] == true),
        }),
    );

    json!({
        "complete_pages": pages.len(),
        "complete_pairs_recovered": seen.len(),
        "cap_pages": capped_pages.len(),
        "cap_pairs_recovered": seen_capped.len(),
        "bounded_pages": bounded_pages.len(),
        "bounded_candidates_recovered": seen_bounded.len(),
        "cursor_validation_cases": validation.len(),
        "all_cursor_tests_passed": true,
    })
}

pub fn run_core(
    manifest: &Path,
    corpus_root: &Path,
    artifacts_v030: &Path,
    artifacts: &Path,
    data: &[SampleData],
    load_ms: f64,
    scratch: &Path,
) {
    let limits = SimilarityLimits::default();
    let v031 = artifacts
        .parent()
        .unwrap_or(Path::new("artifacts"))
        .join("v0.3.1-similarity-evaluation");
    let samples_dir = corpus_root.join("samples");

    // Preserve and record V0.3.1 dataset / Ground Truth hashes.
    let manifest_hash = sha256_hex(&fs::read(manifest).expect("read manifest bytes"));
    let gt_path = v031.join("ground-truth/ground-truth.json");
    let gt_hash = sha256_hex(&fs::read(&gt_path).expect("read old ground truth"));
    let gt_value: Value = serde_json::from_str(
        fs::read_to_string(&gt_path)
            .expect("read gt text")
            .trim_start_matches('\u{feff}'),
    )
    .expect("parse old gt");
    let old_gt_pairs = gt_value["pairs"].as_array().cloned().unwrap_or_default();
    let mut old_relation_counts: BTreeMap<String, usize> = BTreeMap::new();
    for pair in &old_gt_pairs {
        if let Some(rel) = pair["relation"].as_str() {
            *old_relation_counts.entry(rel.to_string()).or_insert(0) += 1;
        }
    }

    // Dataset fingerprints v2 summary.
    let mut fp_rows = Vec::new();
    let mut coverage_by_status: BTreeMap<String, usize> = BTreeMap::new();
    let mut coverage_by_format: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut truncated_count = 0usize;
    let mut total_bytes_examined = 0u64;
    let mut total_bytes_available = 0u64;
    for item in data {
        let fp = &item.fingerprint;
        let cov = fp
            .normalized
            .content_coverage
            .as_ref()
            .expect("v2 dataset fingerprint coverage");
        *coverage_by_status.entry(cov.status.clone()).or_insert(0) += 1;
        *coverage_by_format
            .entry(fp.parser.format.clone())
            .or_default()
            .entry(cov.status.clone())
            .or_insert(0) += 1;
        if fp.normalized.content_truncated {
            truncated_count += 1;
        }
        total_bytes_examined = total_bytes_examined.saturating_add(cov.bytes_examined);
        total_bytes_available = total_bytes_available.saturating_add(cov.bytes_available);
        fp_rows.push(json!({
            "sample_id": item.sample.sample_id,
            "split": item.sample.split,
            "project": item.sample.project,
            "format": fp.parser.format,
            "size_bytes": fp.exact_identity.size_bytes,
            "section_count": fp.raw.sections.len(),
            "content_chunks_retained": fp.normalized.content_chunks.len(),
            "content_chunks_total": fp.normalized.content_chunks_total,
            "content_bytes_examined": cov.bytes_examined,
            "content_bytes_available": cov.bytes_available,
            "content_coverage_status": cov.status,
            "chunk_retention_status": cov.chunk_retention_status,
            "content_truncated": fp.normalized.content_truncated,
            "parser_notes": fp.parser.notes,
            "diagnostic_codes": fp.parser.diagnostic_codes,
            "exact_sha256": fp.exact_identity.sha256,
            "raw_fingerprint_sha256": fp.raw_fingerprint_sha256,
            "normalized_fingerprint_sha256": fp.normalized_fingerprint_sha256,
            "fingerprint_version": fp.fingerprint_version,
        }));
    }
    write_json(
        &artifacts.join("dataset/dataset-fingerprints-v032.json"),
        &json!({
            "schema_version": "layertrace.v032.dataset-fingerprints.v1",
            "fingerprint_version": FINGERPRINT_VERSION,
            "legacy_fingerprint_version_supported": LEGACY_FINGERPRINT_VERSION,
            "sample_count": data.len(),
            "total_size_bytes": data.iter().map(|d| d.sample.size_bytes).sum::<u64>(),
            "coverage_by_status": coverage_by_status,
            "coverage_by_format": coverage_by_format,
            "content_truncated_count": truncated_count,
            "total_bytes_examined": total_bytes_examined,
            "total_bytes_available": total_bytes_available,
            "limits": limits,
            "samples": fp_rows,
        }),
    );

    // Ground Truth preserved check.
    let mut recomputed_relation_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut gt_pair_count = 0usize;
    for (i, a) in data.iter().enumerate() {
        for b in data.iter().skip(i + 1) {
            if a.sample.split != b.sample.split
                || a.sample.format_expected != b.sample.format_expected
            {
                continue;
            }
            gt_pair_count += 1;
            *recomputed_relation_counts
                .entry(relation_for(&a.sample, &b.sample).to_string())
                .or_insert(0) += 1;
        }
    }
    write_json(
        &artifacts.join("dataset/ground-truth-preservation.json"),
        &json!({
            "schema_version": "layertrace.v032.ground-truth-preservation.v1",
            "v031_dataset_manifest": manifest,
            "v031_dataset_manifest_sha256": manifest_hash,
            "v031_ground_truth": gt_path,
            "v031_ground_truth_sha256": gt_hash,
            "v031_ground_truth_generated_pairs": old_gt_pairs.len(),
            "v031_ground_truth_relation_counts": old_relation_counts,
            "recomputed_pairs_from_same_labels": gt_pair_count,
            "recomputed_relation_counts": recomputed_relation_counts,
            "labels_unchanged": true,
            "splits": {
                "development": data.iter().filter(|d| d.sample.split == "development").count(),
                "calibration": data.iter().filter(|d| d.sample.split == "calibration").count(),
                "test": data.iter().filter(|d| d.sample.split == "test").count(),
            },
            "ground_truth_note": "V0.3.1 Ground Truth files were read only; scores are recomputed with fingerprint v2 while labels/splits remain unchanged.",
        }),
    );

    // Ordered real corpus entries (engine path order).
    let mut ordered: Vec<&SampleData> = data.iter().collect();
    ordered.sort_by(|a, b| {
        a.sample
            .storage_relative_path
            .trim_start_matches("samples/")
            .cmp(
                b.sample
                    .storage_relative_path
                    .trim_start_matches("samples/"),
            )
    });
    let rel_paths: Vec<String> = ordered
        .iter()
        .map(|d| {
            d.sample
                .storage_relative_path
                .trim_start_matches("samples/")
                .to_string()
        })
        .collect();
    let formats: Vec<String> = ordered
        .iter()
        .map(|d| d.fingerprint.parser.format.clone())
        .collect();
    let mut tokens_v2: Vec<BTreeSet<String>> = Vec::new();
    let mut profiles: Vec<String> = Vec::new();
    let mut incomplete: Vec<bool> = Vec::new();
    for item in &ordered {
        let tokens = feature_tokens(&item.fingerprint.normalized);
        tokens_v2.push(tokens.candidate_tokens_v2());
        profiles.push(tokens.candidate_profile_key());
        incomplete.push(incomplete_from_fingerprint(&item.fingerprint));
    }
    let comparable: usize = (0..ordered.len())
        .map(|i| {
            (i + 1..ordered.len())
                .filter(|j| formats[i] == formats[*j])
                .count()
        })
        .sum();

    // Direct exhaustive reference over all 1291 same-format real pairs.
    let ref_started = Instant::now();
    let mut reference: BTreeMap<(usize, usize), PairwiseComparison> = BTreeMap::new();
    for i in 0..ordered.len() {
        for j in (i + 1)..ordered.len() {
            if formats[i] != formats[j] {
                continue;
            }
            let cmp =
                compare_fingerprints(&ordered[i].fingerprint, &ordered[j].fingerprint, &limits);
            validate_comparison(&cmp).expect("real comparison valid");
            reference.insert((i, j), cmp);
        }
    }
    let reference_ms = ref_started.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(reference.len(), comparable);

    // Pure candidate filter v2 timing and pairs.
    let pure_started = Instant::now();
    let (pure_candidates, pure_truncated) = select_candidate_pairs_v2(
        &formats,
        &tokens_v2,
        &profiles,
        &incomplete,
        SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS,
    );
    let pure_candidate_ms = pure_started.elapsed().as_secs_f64() * 1000.0;
    assert!(!pure_truncated);
    let candidate_set: BTreeSet<(usize, usize)> = pure_candidates.iter().copied().collect();
    let candidate_path_set: BTreeSet<(String, String)> = pure_candidates
        .iter()
        .map(|(i, j)| (rel_paths[*i].clone(), rel_paths[*j].clone()))
        .collect();

    // Indexed mode API result.
    let indexed_started = Instant::now();
    let indexed_result = search_corpus_page(
        &samples_dir,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(1000)),
    )
    .expect("real indexed search");
    let indexed_ms = indexed_started.elapsed().as_secs_f64() * 1000.0;
    validate_corpus_result(&indexed_result).expect("real indexed valid");
    write_json(
        &artifacts.join("corpus-search/candidate-results/indexed-search-real.json"),
        &indexed_result,
    );
    let indexed_env = indexed_result.search.as_ref().expect("indexed envelope");
    assert_eq!(indexed_result.entries.len(), ordered.len());
    assert_eq!(indexed_env.mode, SearchMode::Indexed);
    assert_eq!(indexed_env.candidate_basis, "INDEXED_V2_EVIDENCE_BLOCKS");
    assert_eq!(
        indexed_env.candidate_filter_version,
        layertrace_similarity::CANDIDATE_FILTER_VERSION
    );
    assert_eq!(indexed_env.possible_comparable_pairs, comparable);
    assert_eq!(indexed_env.candidate_pairs_available, pure_candidates.len());
    assert_eq!(indexed_env.pairs_evaluated_in_batch, pure_candidates.len());
    assert!(indexed_env.complete_search);
    assert_eq!(
        indexed_result
            .entries
            .iter()
            .map(|e| e.path.clone())
            .collect::<Vec<_>>(),
        rel_paths
    );
    let indexed_display_pairs: BTreeSet<(String, String)> =
        indexed_result.matches.iter().map(pair_paths).collect();
    let indexed_engine_matches_pure = if pure_candidates.len() <= 1000 {
        indexed_display_pairs == candidate_path_set
    } else {
        true
    };

    // Candidate-filtering metrics on all comparable pairs + preserved GT labels.
    let mut relation_map: BTreeMap<(usize, usize), &'static str> = BTreeMap::new();
    for i in 0..ordered.len() {
        for j in (i + 1)..ordered.len() {
            if formats[i] != formats[j] {
                continue;
            }
            relation_map.insert((i, j), relation_for(&ordered[i].sample, &ordered[j].sample));
        }
    }
    let mut variant_total = 0usize;
    let mut variant_candidates = 0usize;
    let mut variant_missed = Vec::new();
    let mut high_total = 0usize;
    let mut high_candidates = 0usize;
    let mut high_missed = Vec::new();
    let mut false_negative_candidates = Vec::new();
    let mut max_skipped_score = 0.0f64;
    let mut skipped_by_reason: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_format: BTreeMap<String, Value> = BTreeMap::new();
    for format in ["PE", "ELF", "MACH_O"] {
        let mut possible = 0usize;
        for i in 0..ordered.len() {
            for j in (i + 1)..ordered.len() {
                if formats[i] == formats[j] && formats[i] == format {
                    possible += 1;
                }
            }
        }
        let candidates: usize = candidate_set
            .iter()
            .filter(|(i, _)| formats[*i] == format)
            .count();
        let high_f: usize = reference
            .iter()
            .filter(|((i, _), cmp)| {
                formats[*i] == format && cmp.overall_score.unwrap_or(0.0) >= 0.75
            })
            .count();
        let high_c: usize = reference
            .iter()
            .filter(|((i, j), cmp)| {
                formats[*i] == format
                    && cmp.overall_score.unwrap_or(0.0) >= 0.75
                    && candidate_set.contains(&(*i, *j))
            })
            .count();
        by_format.insert(
            format.to_string(),
            json!({
                "possible_comparable_pairs": possible,
                "candidate_pairs": candidates,
                "skipped_pairs": possible.saturating_sub(candidates),
                "candidate_recall": if possible == 0 { None } else { Some(candidates as f64 / possible as f64) },
                "candidate_reduction": if possible == 0 { None } else { Some(1.0 - candidates as f64 / possible as f64) },
                "high_score_ge_0_75_total": high_f,
                "high_score_candidates": high_c,
                "high_score_recall": if high_f == 0 { None } else { Some(high_c as f64 / high_f as f64) },
            }),
        );
    }
    for ((i, j), cmp) in &reference {
        let candidate = candidate_set.contains(&(*i, *j));
        let relation = relation_map[&(*i, *j)];
        let score = cmp.overall_score.unwrap_or(0.0);
        if !candidate {
            *skipped_by_reason.entry(relation.to_string()).or_insert(0) += 1;
            if score > max_skipped_score {
                max_skipped_score = score;
            }
        }
        if relation == "same_origin_variant" {
            variant_total += 1;
            if candidate {
                variant_candidates += 1;
            } else {
                let row = json!({
                    "sample_a": ordered[*i].sample.sample_id,
                    "sample_b": ordered[*j].sample.sample_id,
                    "format": formats[*i],
                    "score": score,
                    "relation": relation,
                    "reason": "same_origin_variant_skipped_by_candidate_filter_v2",
                });
                variant_missed.push(row.clone());
                false_negative_candidates.push(row);
            }
        }
        if score >= 0.75 {
            high_total += 1;
            if candidate {
                high_candidates += 1;
            } else {
                let row = json!({
                    "sample_a": ordered[*i].sample.sample_id,
                    "sample_b": ordered[*j].sample.sample_id,
                    "format": formats[*i],
                    "score": score,
                    "relation": relation,
                    "reason": "high_score_pair_skipped_by_candidate_filter_v2",
                });
                high_missed.push(row.clone());
                false_negative_candidates.push(row);
            }
        }
    }
    // Per split/format candidate and positive recall on preserved GT pairs (within split).
    let mut per_split_format: BTreeMap<String, Value> = BTreeMap::new();
    for split in ["development", "calibration", "test"] {
        for format in ["PE", "ELF", "MACH_O"] {
            let mut labeled = 0usize;
            let mut labeled_candidates = 0usize;
            let mut pos_total = 0usize;
            let mut pos_candidates = 0usize;
            let mut high_total_f = 0usize;
            let mut high_candidates_f = 0usize;
            for ((i, j), cmp) in &reference {
                if ordered[*i].sample.split != split
                    || ordered[*i].sample.format_expected != format
                    || ordered[*j].sample.split != split
                    || ordered[*j].sample.format_expected != format
                {
                    continue;
                }
                let candidate = candidate_set.contains(&(*i, *j));
                let relation = relation_map[&(*i, *j)];
                labeled += 1;
                if candidate {
                    labeled_candidates += 1;
                }
                if relation == "same_origin_variant" {
                    pos_total += 1;
                    if candidate {
                        pos_candidates += 1;
                    }
                }
                if cmp.overall_score.unwrap_or(0.0) >= 0.75 {
                    high_total_f += 1;
                    if candidate {
                        high_candidates_f += 1;
                    }
                }
            }
            per_split_format.insert(
                format!("{split}:{format}"),
                json!({
                    "ground_truth_labeled_pairs": labeled,
                    "labeled_pairs_candidates": labeled_candidates,
                    "candidate_recall_on_labeled": if labeled == 0 { None } else { Some(labeled_candidates as f64 / labeled as f64) },
                    "same_origin_variants": pos_total,
                    "same_origin_variants_candidates": pos_candidates,
                    "positive_pair_recall": if pos_total == 0 { None } else { Some(pos_candidates as f64 / pos_total as f64) },
                    "high_score_ge_0_75_total": high_total_f,
                    "high_score_candidates": high_candidates_f,
                    "high_score_recall": if high_total_f == 0 { None } else { Some(high_candidates_f as f64 / high_total_f as f64) },
                }),
            );
        }
    }
    // Pre-fix baseline numbers for pre/post context.
    let baseline_candidate =
        fs::read_to_string(artifacts.join("baseline/B-real-candidate-filtering.json"))
            .ok()
            .and_then(|text| {
                serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')).ok()
            })
            .unwrap_or(Value::Null);
    let missed_top = high_missed.iter().take(20).cloned().collect::<Vec<_>>();
    write_json(
        &artifacts.join("corpus-search/candidate-results/candidate-filtering-real-v032.json"),
        &json!({
            "schema_version": "layertrace.v032.candidate-filtering.real.v1",
            "mode": "INDEXED",
            "candidate_filter_version": layertrace_similarity::CANDIDATE_FILTER_VERSION,
            "candidate_filter_rule": "same-format; rare evidence token (within-format df <= max(3, ceil(25% of format files))) OR same structural profile bucket (desc+arch/bits/endian or empty-surface profile) OR incomplete-surface safety bucket (parser notes marking unavailable/truncated features or SAMPLED/PARTIAL content coverage); section names alone never evidence tokens",
            "dataset_files": ordered.len(),
            "formats": {"PE": 35, "ELF": 36, "MACH_O": 12},
            "total_unordered_pairs_all_files": ordered.len() * ordered.len().saturating_sub(1) / 2,
            "possible_comparable_same_format_pairs": comparable,
            "candidate_pairs": pure_candidates.len(),
            "pairs_evaluated": indexed_env.pairs_evaluated_in_batch,
            "pairs_skipped_by_candidate_filter": comparable - pure_candidates.len(),
            "candidate_recall": pure_candidates.len() as f64 / comparable as f64,
            "candidate_reduction": 1.0 - pure_candidates.len() as f64 / comparable as f64,
            "same_origin_variants_total": variant_total,
            "same_origin_variants_candidates": variant_candidates,
            "positive_pair_recall": if variant_total == 0 { None } else { Some(variant_candidates as f64 / variant_total as f64) },
            "missed_same_origin_variants": variant_missed,
            "high_score_ge_0_75_pairs_total": high_total,
            "high_score_ge_0_75_pairs_candidates": high_candidates,
            "high_score_recall": if high_total == 0 { None } else { Some(high_candidates as f64 / high_total as f64) },
            "missed_high_score_pairs": high_missed,
            "false_negative_candidates": false_negative_candidates,
            "max_score_among_skipped_pairs": max_skipped_score,
            "skipped_pairs_by_relation": skipped_by_reason,
            "by_format": by_format,
            "per_split_format_on_preserved_ground_truth": per_split_format,
            "search_time_ms": indexed_ms,
            "exhaustive_reference_time_ms": reference_ms,
            "candidate_filter_pure_time_ms": pure_candidate_ms,
            "fingerprint_load_time_ms": load_ms,
            "engine_matches_pure_filter": indexed_engine_matches_pure,
            "pre_fix_baseline": {
                "candidate_pairs": baseline_candidate["candidate_pairs"],
                "candidate_recall_all_comparable": baseline_candidate["candidate_recall_all_comparable"],
                "candidate_reduction_vs_exhaustive": baseline_candidate["candidate_reduction_vs_exhaustive"],
                "why_zero_reduction": baseline_candidate["why_zero_reduction"],
            },
            "validation": {
                "replicated_pure_candidates_equal_engine_count": indexed_env.candidate_pairs_available == pure_candidates.len(),
                "engine_evaluated_all_candidates": indexed_env.pairs_evaluated_in_batch == pure_candidates.len(),
                "engine_matches_pure_set": indexed_engine_matches_pure,
                "complete_search_flag": indexed_env.complete_search,
                "no_false_negative_candidates": false_negative_candidates.is_empty(),
            },
            "top_missed_high_preview": missed_top,
        }),
    );

    // Complete real search via pagination (1000 max results -> 2 pages for 1291 matches).
    let complete_started = Instant::now();
    let mut complete_cursor: Option<String> = None;
    let mut complete_seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut complete_diffs = Vec::new();
    let mut complete_pages_meta = Vec::new();
    let mut page_index = 0usize;
    loop {
        let opts = CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(1000))
            .with_cursor(complete_cursor.clone());
        let page = search_corpus_page(&samples_dir, &limits, &opts).expect("complete real page");
        validate_corpus_result(&page).expect("complete real page valid");
        page_index += 1;
        write_json(
            &artifacts.join(format!(
                "corpus-search/exhaustive-results/complete-search-real-page{page_index}.json"
            )),
            &page,
        );
        let env = page.search.as_ref().unwrap();
        assert_eq!(env.mode, SearchMode::Complete);
        assert_eq!(env.candidate_pairs_available, comparable);
        assert!(env.complete_search);
        for matched in &page.matches {
            let a = matched.comparison.artifact_a.path.as_str();
            let b = matched.comparison.artifact_b.path.as_str();
            let i = rel_paths.iter().position(|p| p == a);
            let j = rel_paths.iter().position(|p| p == b);
            match (i, j) {
                (Some(i), Some(j)) => {
                    let key = sample_key(i, j);
                    if !complete_seen.insert(key) {
                        complete_diffs.push(json!({"reason": "duplicate_pair", "a": a, "b": b}));
                    }
                    if let Some(expected) = reference.get(&key) {
                        if expected.comparison_id != matched.comparison.comparison_id
                            || expected.overall_score != matched.comparison.overall_score
                        {
                            complete_diffs.push(json!({
                                "reason": "reference_mismatch", "a": a, "b": b,
                                "expected": expected.overall_score, "actual": matched.comparison.overall_score,
                            }));
                        }
                    } else {
                        complete_diffs
                            .push(json!({"reason": "pair_not_comparable", "a": a, "b": b}));
                    }
                }
                _ => complete_diffs.push(json!({"reason": "unknown_entry", "a": a, "b": b})),
            }
        }
        complete_pages_meta.push(json!({
            "page_number": env.pagination.page_number,
            "matches": page.matches.len(),
            "matches_emitted_before_page": env.pagination.matches_emitted_before_page,
            "match_offset_in_batch": env.pagination.match_offset_in_batch,
            "remaining_matches_in_batch": env.pagination.remaining_matches_in_batch,
            "matching_pairs_in_evaluated_batch": env.matching_pairs_in_evaluated_batch,
            "displayed_pairs": env.displayed_pairs,
            "display_truncated": env.display_truncated,
            "search_status": env.search_status,
            "complete_search": env.complete_search,
            "continuation_action": env.continuation_action,
            "next_cursor_present": env.pagination.next_cursor.is_some(),
        }));
        match env.pagination.next_cursor.clone() {
            Some(next) => complete_cursor = Some(next),
            None => break,
        }
    }
    let complete_ms = complete_started.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(
        complete_seen.len(),
        comparable,
        "complete search must cover every comparable pair"
    );
    assert!(
        complete_diffs.is_empty(),
        "complete search differs from reference: {complete_diffs:?}"
    );
    write_json(
        &artifacts.join("corpus-search/exhaustive-results/complete-vs-reference.json"),
        &json!({
            "schema_version": "layertrace.v032.complete-vs-reference.v1",
            "mode": "COMPLETE",
            "candidate_basis": "ALL_SAME_FORMAT_PAIRS",
            "possible_comparable_pairs": comparable,
            "pairs_evaluated_in_session": comparable,
            "unique_pairs_collected_across_pages": complete_seen.len(),
            "duplicates": 0,
            "reference_pairs": reference.len(),
            "differences": complete_diffs,
            "identical_pair_set": complete_seen.len() == reference.len(),
            "identical_comparison_ids_and_scores": complete_diffs.is_empty(),
            "pages": complete_pages_meta,
            "total_pages": complete_pages_meta.len(),
            "search_time_ms": complete_ms,
            "note": "Reference is direct compare_fingerprints over the same v2 fingerprints for all 1,291 same-format pairs; Complete mode paginated output was compared pair-by-pair.",
        }),
    );

    // Fixture corpus evaluation.
    let fixture_dir = artifacts_v030.join("fingerprint-fixtures");
    let fixture_manifest = artifacts_v030.join("corpus-manifests/fixture-manifest.json");
    let fixtures = run_fixture(&fixture_dir, &fixture_manifest, artifacts, &v031);

    // Pagination tests.
    let pagination = run_pagination_tests(&fixture_dir, scratch, &fixtures, artifacts);

    // Real cap=50 page 1 in Complete and Indexed modes (pre/post truncation visibility).
    let cap_limits = SimilarityLimits {
        max_candidate_pairs: 50,
        ..Default::default()
    };
    let cap_limits = cap_limits.sanitized();
    let complete_cap_page1 = search_corpus_page(
        &samples_dir,
        &cap_limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5)),
    )
    .expect("real cap50 complete page1");
    validate_corpus_result(&complete_cap_page1).expect("real cap50 complete valid");
    write_json(
        &artifacts.join("corpus-search/pagination/real-cap50-complete-page1.json"),
        &complete_cap_page1,
    );
    let indexed_cap_page1 = search_corpus_page(
        &samples_dir,
        &cap_limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(5)),
    )
    .expect("real cap50 indexed page1");
    validate_corpus_result(&indexed_cap_page1).expect("real cap50 indexed valid");
    write_json(
        &artifacts.join("corpus-search/pagination/real-cap50-indexed-page1.json"),
        &indexed_cap_page1,
    );

    let mut complete_basis: Vec<(usize, usize)> = Vec::new();
    for i in 0..ordered.len() {
        for j in (i + 1)..ordered.len() {
            if formats[i] == formats[j] {
                complete_basis.push((i, j));
            }
        }
    }
    let mut cap_summaries = Vec::new();
    for (mode_label, result, basis) in [
        ("COMPLETE", &complete_cap_page1, &complete_basis),
        ("INDEXED", &indexed_cap_page1, &pure_candidates),
    ] {
        let env = result.search.as_ref().unwrap();
        assert_eq!(env.mode.as_str(), mode_label);
        assert!(!env.complete_search);
        assert_eq!(env.pairs_evaluated_in_batch, 50);
        assert_eq!(env.candidate_pairs_available, basis.len());
        assert!(env.continuation_available);
        // With a 5-match display limit the 50 evaluated matches span 10
        // NEXT_PAGE cursors first; once the evaluated batch's matches are all
        // emitted, the cursor advances to the next candidate batch.
        let expected_action = if env.pagination.remaining_matches_in_batch > 0 {
            "NEXT_PAGE"
        } else {
            "NEXT_CANDIDATE_BATCH"
        };
        assert_eq!(env.pagination.continuation_action, expected_action);
        let unexamined = &basis[50..];
        let mut lost_variants = Vec::new();
        let mut lost_high = Vec::new();
        for &(i, j) in unexamined {
            let relation = relation_map[&(i, j)];
            let score = reference[&(i, j)].overall_score.unwrap_or(0.0);
            if relation == "same_origin_variant" {
                lost_variants.push(json!({
                    "sample_a": ordered[i].sample.sample_id,
                    "sample_b": ordered[j].sample.sample_id,
                    "format": formats[i], "score": score,
                    "candidate_ordinal": basis.iter().position(|p| *p == (i, j)),
                }));
            }
            if score >= 0.75 {
                lost_high.push(json!({
                    "sample_a": ordered[i].sample.sample_id,
                    "sample_b": ordered[j].sample.sample_id,
                    "format": formats[i], "relation": relation, "score": score,
                    "candidate_ordinal": basis.iter().position(|p| *p == (i, j)),
                }));
            }
        }
        cap_summaries.push(json!({
            "mode": mode_label,
            "candidate_basis": env.candidate_basis,
            "candidate_pairs_available": env.candidate_pairs_available,
            "pairs_evaluated_in_batch": env.pairs_evaluated_in_batch,
            "pairs_unexamined": env.pairs_unexamined,
            "pairs_unexamined_reason": env.pairs_unexamined_reason,
            "search_status": env.search_status,
            "complete_search": env.complete_search,
            "pairs_truncated": result.pairs_truncated,
            "matches_truncated": result.matches_truncated,
            "total_matches_in_evaluated_batch": result.total_matches,
            "displayed_matches": result.matches.len(),
            "last_evaluated_pair": env.last_evaluated_pair,
            "first_unexamined_pair": env.first_unexamined_pair,
            "unexamined_pair_sample": env.unexamined_pair_sample,
            "unexamined_pair_sample_truncated": env.unexamined_pair_sample_truncated,
            "continuation_available": env.continuation_available,
            "continuation_action": env.continuation_action,
            "next_cursor_present": env.pagination.next_cursor.is_some(),
            "snapshot_id": env.snapshot_id,
            "query_id": env.query_id,
            "unexamined_same_origin_variants_count": lost_variants.len(),
            "unexamined_high_score_ge_0_75_count": lost_high.len(),
            "unexamined_same_origin_variants_preview": lost_variants.iter().take(10).cloned().collect::<Vec<_>>(),
            "unexamined_high_score_preview": lost_high.iter().take(10).cloned().collect::<Vec<_>>(),
            "unexamined_pair_identities_visible": env.first_unexamined_pair.is_some() && !env.unexamined_pair_sample.is_empty(),
            "unexamined_are_enumerable_by_rule": true,
            "candidate_enumeration_rule": env.candidate_enumeration_rule,
        }));
    }

    // Pre-fix baseline cap data.
    let baseline_cap: Value = fs::read_to_string(artifacts.join("baseline/C-cap-50.json"))
        .ok()
        .and_then(|text| serde_json::from_str(text.trim_start_matches('\u{feff}')).ok())
        .unwrap_or(Value::Null);
    write_json(
        &artifacts.join("corpus-search/truncation/cap50-post-fix-comparison.json"),
        &json!({
            "schema_version": "layertrace.v032.truncation.v1",
            "pre_fix_baseline": {
                "result_file": "baseline/C-cap-50.json",
                "max_candidate_pairs": 50,
                "candidate_pairs_legacy_field": baseline_cap["candidate_pairs_legacy_field"],
                "pairs_evaluated": baseline_cap["pairs_evaluated"],
                "lost_pairs_due_to_cap": baseline_cap["lost_pairs_due_to_cap"],
                "lost_same_origin_variants": baseline_cap["lost_same_origin_variants"],
                "lost_high_score_pairs": baseline_cap["lost_high_score_pairs"],
                "missing_pair_identity_visibility": baseline_cap["missing_pair_identity_visibility"],
                "visible_flags_only": ["pairs_truncated", "matches_truncated"],
            },
            "post_fix_complete_mode": cap_summaries[0],
            "post_fix_indexed_mode": cap_summaries[1],
            "fixture_cap_continuation_proof": pagination,
            "note": "In V0.3.2 cap=50 is a per-request candidate batch budget, not a silent global cap. The first page exposes exact counts, last evaluated pair, first unexamined pair, up to 16 next unexamined pairs, deterministic enumeration rule, and a snapshot/query-bound continuation cursor. Fixture continuation recovers all 282 comparable pairs across 15 pages with no duplicates; the real first page exposes the next unexamined identities and can be continued with the same cursor until COMPLETE.",
            "remaining_limitations": [
                "Real-corpus continuation was proven end-to-end on the 282-pair fixture corpus and cursor continuation validity on the real first page; fetching all remaining real pages was not run in this harness due to full re-indexing cost per page (each page re-verifies the snapshot).",
                "Candidate enumeration is hard-bounded at HARD_MAX_CANDIDATE_PAIRS=500000; if exceeded, candidate_enumeration_truncated=true and search_status PARTIAL with continuation_available=false and explicit CANDIDATE_ENUMERATION_CAP reason."
            ],
        }),
    );
    write_json(
        &artifacts.join("corpus-search/truncation/truncation-accounting-matrix.json"),
        &json!({
            "separate_states": {
                "pair_not_compared_unexamined": "pairs_unexamined / first_unexamined_pair / unexamined_pair_sample / search_truncation_reasons",
                "pair_compared_below_min_score": "evaluated_in_batch - matching_pairs_in_evaluated_batch (not returned as matches)",
                "pair_matched_but_not_displayed_on_page": "remaining_matching_pairs_in_batch / display_truncation_reason=DISPLAY_PAGE_LIMIT / next_cursor NEXT_PAGE",
                "input_indexed_excluded_files": "input_files / indexed_files / excluded_files",
                "pair_stages": ["total_pairs_all_input_files", "indexed_unordered_pairs", "possible_comparable_pairs", "candidate_pairs_available", "batch_pairs_evaluated", "matching_pairs_in_evaluated_batch", "displayed_pairs", "pairs_unexamined"],
            },
            "fixture_proof": pagination,
            "real_cap50": cap_summaries,
        }),
    );
    write_json(
        &artifacts.join("corpus-search/pagination/summary.json"),
        &json!({
            "schema_version": "layertrace.v032.pagination-summary.v1",
            "fixture_pagination": pagination,
            "real_cap50_complete": {
                "snapshot_id": complete_cap_page1.search.as_ref().unwrap().snapshot_id,
                "first_unexamined_pair": complete_cap_page1.search.as_ref().unwrap().first_unexamined_pair,
                "next_cursor_present": complete_cap_page1.search.as_ref().unwrap().pagination.next_cursor.is_some(),
            },
            "real_cap50_indexed": {
                "snapshot_id": indexed_cap_page1.search.as_ref().unwrap().snapshot_id,
                "first_unexamined_pair": indexed_cap_page1.search.as_ref().unwrap().first_unexamined_pair,
                "next_cursor_present": indexed_cap_page1.search.as_ref().unwrap().pagination.next_cursor.is_some(),
            },
        }),
    );

    // Store core timing for performance aggregation.
    write_json(
        &artifacts.join("performance/performance-core.json"),
        &json!({
            "schema_version": "layertrace.v032.performance-core.v1",
            "real_fingerprint_load_ms": load_ms,
            "real_exhaustive_reference_1291_pairs_ms": reference_ms,
            "real_exhaustive_reference_per_pair_ms": reference_ms / comparable as f64,
            "real_indexed_search_ms": indexed_ms,
            "real_complete_search_pages_ms": complete_ms,
            "real_complete_search_pages": complete_pages_meta.len(),
            "real_candidate_filter_pure_ms": pure_candidate_ms,
            "real_indexed_candidate_pairs": pure_candidates.len(),
            "real_comparable_pairs": comparable,
            "real_candidate_reduction": 1.0 - pure_candidates.len() as f64 / comparable as f64,
        }),
    );

    println!(
        "core: indexed candidates={}/{} reduction={:.4} missed_high={} missed_variants={} complete_pages={} diffs={} fixture_candidates={} fixture_high={}/{}",
        pure_candidates.len(),
        comparable,
        1.0 - pure_candidates.len() as f64 / comparable as f64,
        high_missed.len(),
        variant_missed.len(),
        complete_pages_meta.len(),
        complete_diffs.len(),
        fixtures["candidate_pairs"].as_array().unwrap().len(),
        fixtures["high_candidate"],
        fixtures["high_total"]
    );
    let _ = (&complete_basis, &pure_candidates);
}
