//! V0.3.2 regression tests: completeness, pagination, content coverage,
//! score comparability, graph provenance and historical compatibility.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use layertrace_core::Confidence;
use layertrace_investigation_graph::{GraphLimits, NodePayload};
use layertrace_similarity::synthetic::{
    SyntheticPeSection, SyntheticPeSpec, build_pe, elf_baseline, macho_baseline, patterned_bytes,
    pe_baseline, pseudo_random_bytes,
};
use layertrace_similarity::{
    CANDIDATE_FILTER_VERSION, CANDIDATE_FILTER_VERSION_V2, CANDIDATE_FILTER_VERSION_V3,
    ComparisonStatus, CorpusSearchOptions, FINGERPRINT_VERSION, Fingerprint,
    LEGACY_FINGERPRINT_VERSION, ResultDocument, SearchMode, SimilarityError, SimilarityLimits,
    availability_signature, build_comparison_graph, build_corpus_graph, compare_fingerprints,
    decode_cursor_token, fingerprint_bytes, parse_result_document, search_corpus,
    search_corpus_page, select_candidate_pairs_v2, validate_comparison, validate_corpus_result,
    validate_fingerprint,
};
use support::*;

fn workspace_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join(relative)
}

fn copy_fixture_subset(target: &Path, names: &[&str]) {
    fs::create_dir_all(target).expect("create temp corpus");
    let fixtures = workspace_path("artifacts/v0.3.0-similarity-engine/fingerprint-fixtures");
    for name in names {
        fs::copy(fixtures.join(name), target.join(name)).expect("copy fixture");
    }
}

fn pe_single_section(data: Vec<u8>) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.sections = vec![SyntheticPeSection::code(".text", data)];
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    build_pe(&spec)
}

fn pair_key(left: &str, right: &str) -> (String, String) {
    if left <= right {
        (left.to_string(), right.to_string())
    } else {
        (right.to_string(), left.to_string())
    }
}

#[test]
fn legacy_v1_documents_remain_readable_verifiable_and_graphable() {
    // Legacy fingerprint seed (v1, no content_coverage fields).
    let fp_text = fs::read_to_string(workspace_path(
        "fuzz/seeds/similarity/fingerprint-tiny.json",
    ))
    .expect("read legacy fingerprint seed");
    let legacy_fp: Fingerprint = serde_json::from_str(fp_text.trim_start_matches('\u{feff}'))
        .expect("legacy fingerprint parses");
    assert_eq!(legacy_fp.fingerprint_version, LEGACY_FINGERPRINT_VERSION);
    assert!(legacy_fp.raw.content_coverage.is_none());
    assert!(legacy_fp.normalized.content_coverage.is_none());
    validate_fingerprint(&legacy_fp).expect("legacy v1 fingerprint digest still validates");

    // Legacy V0.3.0 comparison document.
    let comparison_text = fs::read_to_string(workspace_path(
        "artifacts/v0.3.0-similarity-engine/comparison-results/metadata-only.json",
    ))
    .expect("read legacy comparison");
    let document = parse_result_document(comparison_text.trim_start_matches('\u{feff}'))
        .expect("legacy comparison parses");
    match &document {
        ResultDocument::Comparison(comparison) => {
            assert_eq!(comparison.fingerprint_version, LEGACY_FINGERPRINT_VERSION);
            assert!(comparison.content_coverage.is_none());
            validate_comparison(comparison).expect("legacy comparison validates");
            let graph = build_comparison_graph(comparison, &GraphLimits::default())
                .expect("legacy comparison graph builds");
            assert!(graph.validate(&GraphLimits::default()).valid);
        }
        _ => panic!("expected legacy comparison"),
    }

    // Legacy V0.3.0 corpus document (v1, no search envelope).
    let corpus_text = fs::read_to_string(workspace_path(
        "artifacts/v0.3.0-similarity-engine/corpus-manifests/corpus-search-result.json",
    ))
    .expect("read legacy corpus");
    let corpus_document = parse_result_document(corpus_text.trim_start_matches('\u{feff}'))
        .expect("legacy corpus parses");
    match &corpus_document {
        ResultDocument::Corpus(corpus) => {
            assert_eq!(corpus.fingerprint_version, LEGACY_FINGERPRINT_VERSION);
            assert!(corpus.search.is_none());
            validate_corpus_result(corpus).expect("legacy corpus validates");
            let graph = build_corpus_graph(corpus, &GraphLimits::default())
                .expect("legacy corpus graph builds");
            assert!(graph.validate(&GraphLimits::default()).valid);
        }
        _ => panic!("expected legacy corpus"),
    }
}

#[test]
fn candidate_v2_is_rare_profile_and_incomplete_safe_never_name_only() {
    let formats: Vec<String> = vec!["PE".to_string(); 5];
    // Deliberately no name: tokens. A common library token (df=5 > threshold 3)
    // must not be the only reason a pair becomes a candidate.
    let mut tokens: Vec<BTreeSet<String>> = vec![BTreeSet::new(); 5];
    for set in &mut tokens {
        set.insert("lib:kernel32.dll".to_string());
        set.insert("name:.text".to_string());
    }
    tokens[0].insert("api:rare_api".to_string());
    tokens[1].insert("api:rare_api".to_string());
    tokens[2].insert("desc:unique-2".to_string());
    tokens[3].insert("desc:unique-3".to_string());
    let profiles: Vec<String> = vec![
        "p0".into(),
        "p1".into(),
        "p2".into(),
        "p2".into(),
        "p4".into(),
    ];
    let incomplete = vec![false, false, false, false, true];

    let (pairs, truncated) =
        select_candidate_pairs_v2(&formats, &tokens, &profiles, &incomplete, 100);
    assert!(!truncated);
    // Expected: (0,1) rare api, (2,3) same profile, (0..4,4) incomplete bucket,
    // plus nothing based on name/common library alone.
    let expected: BTreeSet<(usize, usize)> =
        BTreeSet::from([(0, 1), (0, 4), (1, 4), (2, 3), (2, 4), (3, 4)]);
    assert_eq!(pairs.iter().copied().collect::<BTreeSet<_>>(), expected);
    assert!(!pairs.contains(&(0, 2)));
    assert!(!pairs.contains(&(1, 3)));
    let repeat = select_candidate_pairs_v2(&formats, &tokens, &profiles, &incomplete, 100);
    assert_eq!((pairs.clone(), truncated), repeat);

    let (capped, capped_truncated) =
        select_candidate_pairs_v2(&formats, &tokens, &profiles, &incomplete, 2);
    assert!(capped_truncated);
    assert_eq!(capped.len(), 2);
    assert!(capped.iter().all(|pair| pairs.contains(pair)));

    // Format restriction and mismatched lengths.
    let mixed = vec!["PE".into(), "ELF".into(), "PE".into()];
    let mixed_tokens = vec![
        BTreeSet::from(["api:x".to_string()]),
        BTreeSet::from(["api:x".to_string()]),
        BTreeSet::from(["api:x".to_string()]),
    ];
    let (same_format, _) = select_candidate_pairs_v2(
        &mixed,
        &mixed_tokens,
        &["p".into(), "p".into(), "p".into()],
        &[false, false, false],
        100,
    );
    assert!(
        same_format
            .iter()
            .all(|(i, j)| mixed[*i] == mixed[*j] && i < j)
    );
    let (empty, flag) =
        select_candidate_pairs_v2(&formats[..2], &tokens, &profiles, &incomplete, 10);
    assert!(empty.is_empty() && !flag);

    // Zero-section empty-surface fallback still yields a v2 candidate pair.
    let zero_a = zero_section_pe(1);
    let zero_b = zero_section_pe(2);
    let left = fingerprint_bytes(&zero_a, "zero-a.exe", &SimilarityLimits::default()).expect("fp");
    let right = fingerprint_bytes(&zero_b, "zero-b.exe", &SimilarityLimits::default()).expect("fp");
    let left_tokens = layertrace_similarity::similarity::feature_tokens(&left.normalized);
    let right_tokens = layertrace_similarity::similarity::feature_tokens(&right.normalized);
    let (zero_pairs, zero_trunc) = select_candidate_pairs_v2(
        &["PE".into(), "PE".into()],
        &[
            left_tokens.candidate_tokens_v2(),
            right_tokens.candidate_tokens_v2(),
        ],
        &[
            left_tokens.candidate_profile_key(),
            right_tokens.candidate_profile_key(),
        ],
        &[false, false],
        10,
    );
    assert!(!zero_trunc);
    assert_eq!(zero_pairs, vec![(0, 1)]);
    assert!(
        left_tokens
            .candidate_tokens_v2()
            .iter()
            .all(|t| t.starts_with("empty_surface"))
    );
    assert_eq!(
        CANDIDATE_FILTER_VERSION_V2,
        "layertrace.candidate-filter.v2"
    );
    assert_eq!(
        CANDIDATE_FILTER_VERSION_V3,
        "layertrace.candidate-filter.v3"
    );
    assert_eq!(CANDIDATE_FILTER_VERSION, "layertrace.candidate-filter.v4");
}

#[test]
fn full_file_content_detects_tail_after_1mib_and_discloses_partial_coverage() {
    let limits = SimilarityLimits::default();
    let data = pseudo_random_bytes(75, 1536 * 1024);
    let base = pe_single_section(data.clone());
    let mut tail_data = data.clone();
    for byte in tail_data.iter_mut().skip(1200 * 1024).take(128) {
        *byte ^= 0xA5;
    }
    let tail = pe_single_section(tail_data);

    let fp_base = fingerprint_bytes(&base, "base.exe", &limits).expect("base fp");
    let fp_tail = fingerprint_bytes(&tail, "tail.exe", &limits).expect("tail fp");
    validate_fingerprint(&fp_base).expect("base valid");
    validate_fingerprint(&fp_tail).expect("tail valid");
    assert_eq!(fp_base.fingerprint_version, FINGERPRINT_VERSION);
    let cov_base = fp_base
        .normalized
        .content_coverage
        .as_ref()
        .expect("v2 coverage");
    let cov_tail = fp_tail
        .normalized
        .content_coverage
        .as_ref()
        .expect("v2 coverage");
    assert_eq!(cov_base.status, "FULL");
    assert_eq!(cov_base.bytes_examined, cov_base.bytes_available);
    assert!(cov_base.bytes_available >= 1536 * 1024);
    assert_eq!(cov_tail.status, "FULL");
    assert!(cov_base.chunk_hashes_retained <= limits.max_content_chunks);

    let fixed = compare_fingerprints(&fp_base, &fp_tail, &limits);
    validate_comparison(&fixed).expect("fixed comparison valid");
    let content_fixed = fixed
        .components
        .iter()
        .find(|component| component.name == "content")
        .expect("content component");
    assert!(
        content_fixed.score.expect("content score") < 1.0,
        "tail edit after 1 MiB must change content similarity: {content_fixed:?}"
    );
    let coverage_fixed = fixed
        .content_coverage
        .as_ref()
        .expect("comparison coverage");
    assert_eq!(coverage_fixed.status, "FULL");
    assert!(coverage_fixed.fully_examined_content);
    assert!(!coverage_fixed.sampled_score_hides_byte_difference);

    // Baseline D regression retained under a 1 MiB content budget: the
    // sampled prefix can still score 1.0, but it must be disclosed as PARTIAL
    // with unexamined ranges, never as full-content verification.
    let small_budget = SimilarityLimits {
        max_content_bytes_per_file: 1024 * 1024,
        ..Default::default()
    };
    let fp_small_base = fingerprint_bytes(&base, "base.exe", &small_budget).expect("small fp a");
    let fp_small_tail = fingerprint_bytes(&tail, "tail.exe", &small_budget).expect("small fp b");
    validate_fingerprint(&fp_small_base).expect("small valid a");
    validate_fingerprint(&fp_small_tail).expect("small valid b");
    let partial = compare_fingerprints(&fp_small_base, &fp_small_tail, &small_budget);
    validate_comparison(&partial).expect("partial comparison valid");
    let content_partial = partial
        .components
        .iter()
        .find(|component| component.name == "content")
        .expect("content component");
    assert_eq!(content_partial.score, Some(1.0));
    let coverage_partial = partial.content_coverage.as_ref().expect("coverage");
    assert_eq!(coverage_partial.status, "PARTIAL");
    assert!(!coverage_partial.fully_examined_content);
    assert!(!coverage_partial.byte_coverage_complete);
    let side = coverage_partial.a.as_ref().expect("coverage a");
    assert_eq!(side.bytes_examined, 1024 * 1024);
    assert_eq!(side.bytes_unexamined, 512 * 1024);
    assert_eq!(side.unexamined_ranges_count, 1);
    assert_eq!(side.unexamined_ranges[0].length, 512 * 1024);
    assert!(coverage_partial.disclosure.contains("only part"));
    assert!(
        coverage_partial
            .disclosure
            .contains("not a full-content identity claim")
    );
    assert!(partial.summary.contains("content_coverage=PARTIAL"));
    assert!(partial.summary.contains("fully_examined_content=false"));
    assert!(
        partial
            .limitations
            .iter()
            .any(|item| item.contains("content coverage is PARTIAL"))
    );
}

#[test]
fn content_null_is_distinct_from_zero_and_short_sections_are_explicit() {
    let limits = SimilarityLimits::default();
    let empty_a = fingerprint_bytes(&empty_section_pe(1), "empty-a.exe", &limits).expect("fp");
    let empty_b = fingerprint_bytes(&empty_section_pe(2), "empty-b.exe", &limits).expect("fp");
    validate_fingerprint(&empty_a).expect("empty valid");
    let empty_cmp = compare_fingerprints(&empty_a, &empty_b, &limits);
    let empty_content = empty_cmp
        .components
        .iter()
        .find(|component| component.name == "content")
        .expect("component");
    assert!(!empty_content.available);
    assert_eq!(empty_content.score, None);
    assert_eq!(
        empty_a.normalized.content_coverage.as_ref().unwrap().status,
        "NONE"
    );
    assert_eq!(empty_cmp.content_coverage.as_ref().unwrap().status, "NONE");
    assert_eq!(empty_cmp.overall_score, Some(1.0));

    let short_a = pe_single_section(patterned_bytes(71, 100));
    let short_b = pe_single_section(patterned_bytes(72, 100));
    let fp_a = fingerprint_bytes(&short_a, "short-a.exe", &limits).expect("fp");
    let fp_b = fingerprint_bytes(&short_b, "short-b.exe", &limits).expect("fp");
    let short_cmp = compare_fingerprints(&fp_a, &fp_b, &limits);
    let short_content = short_cmp
        .components
        .iter()
        .find(|component| component.name == "content")
        .expect("component");
    assert!(short_content.available);
    assert_eq!(short_content.score, Some(0.0));
    let short_cov = short_cmp.content_coverage.as_ref().expect("coverage");
    assert_eq!(short_cov.status, "FULL");
    assert!(short_cov.fully_examined_content);
    assert_eq!(
        fp_a.normalized
            .content_coverage
            .as_ref()
            .unwrap()
            .chunk_hashes_retained,
        1
    );
    // JSON null and 0.0 remain distinct for both component and coverage.
    let empty_json = serde_json::to_value(&empty_cmp).unwrap();
    let short_json = serde_json::to_value(&short_cmp).unwrap();
    assert!(empty_json["components"][3]["score"].is_null());
    assert_eq!(short_json["components"][3]["score"], serde_json::json!(0.0));
    let _ = empty_json["content_coverage"]["status"];
}

#[test]
fn pagination_is_snapshot_bound_deterministic_and_rejects_bad_or_stale_cursors() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    let names = [
        "different-sha-a.exe",
        "different-sha-b.exe",
        "identical-a.exe",
        "identical-b.exe",
        "metadata-only-a.exe",
        "metadata-only-b.exe",
        "similar-sections-a.exe",
        "similar-sections-b.exe",
    ];
    copy_fixture_subset(&corpus, &names);
    let limits = SimilarityLimits::default();

    let options = CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4));
    let first = search_corpus_page(&corpus, &limits, &options).expect("page 1");
    validate_corpus_result(&first).expect("page 1 valid");
    let first_env = first.search.as_ref().expect("envelope");
    assert_eq!(first_env.mode, SearchMode::Complete);
    assert_eq!(first_env.possible_comparable_pairs, 28);
    assert!(
        first_env.complete_search,
        "all 28 pairs fit in the default budget"
    );
    assert_eq!(first.matches.len(), 4);
    assert_eq!(first_env.pagination.page_number, 1);
    assert_eq!(first_env.pagination.remaining_matches_in_batch, 24);
    let cursor1 = first_env
        .pagination
        .next_cursor
        .clone()
        .expect("next cursor");
    assert_eq!(first_env.pagination.continuation_action, "NEXT_PAGE");

    // Repeated identical request is byte-for-byte deterministic in value.
    let repeat = search_corpus_page(&corpus, &limits, &options).expect("repeat page 1");
    assert_eq!(first, repeat);

    // Collect all pages; snapshot-bound cursor must not duplicate or skip.
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut page_requests = 0usize;
    let mut current = first.clone();
    loop {
        page_requests += 1;
        for matched in &current.matches {
            let key = pair_key(
                &matched.comparison.artifact_a.path,
                &matched.comparison.artifact_b.path,
            );
            assert!(seen.insert(key), "pair duplicated across pages");
        }
        let env = current.search.as_ref().expect("envelope");
        let Some(cursor) = env.pagination.next_cursor.clone() else {
            break;
        };
        current = search_corpus_page(
            &corpus,
            &limits,
            &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4)).with_cursor(Some(cursor)),
        )
        .expect("next page");
    }
    assert_eq!(
        seen.len(),
        28,
        "all 28 comparable pairs delivered across pages"
    );
    assert_eq!(page_requests, 7);
    assert!(current.search.as_ref().unwrap().complete_search);
    assert_eq!(current.search.as_ref().unwrap().pagination.page_number, 7);

    // Changing page size is allowed because it does not alter candidate/rank identity.
    let page2_different_size = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(6))
            .with_cursor(Some(cursor1.clone())),
    )
    .expect("page 2 with different page size");
    assert_eq!(page2_different_size.matches.len(), 6);
    assert_eq!(
        page2_different_size
            .search
            .as_ref()
            .unwrap()
            .pagination
            .matches_emitted_before_page,
        4
    );
    for matched in &page2_different_size.matches {
        let key = pair_key(
            &matched.comparison.artifact_a.path,
            &matched.comparison.artifact_b.path,
        );
        assert!(first.matches.iter().all(|prior| pair_key(
            &prior.comparison.artifact_a.path,
            &prior.comparison.artifact_b.path
        ) != key));
    }

    // Invalid and tampered cursors.
    let error = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4))
            .with_cursor(Some("not-a-cursor".to_string())),
    )
    .expect_err("invalid cursor");
    assert!(
        matches!(error, SimilarityError::InvalidCursor(_)),
        "{error:?}"
    );
    assert_eq!(error.code(), "INVALID_CURSOR");
    let mut tampered = cursor1.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == '0' { '1' } else { '0' });
    let error = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4)).with_cursor(Some(tampered)),
    )
    .expect_err("tampered cursor");
    assert!(
        matches!(error, SimilarityError::InvalidCursor(_)),
        "{error:?}"
    );

    // Cursor from a different corpus (different snapshot).
    let other = workspace.path().join("other");
    copy_fixture_subset(
        &other,
        &["identical-a.exe", "identical-b.exe", "metadata-only-a.exe"],
    );
    let error = search_corpus_page(
        &other,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4))
            .with_cursor(Some(cursor1.clone())),
    )
    .expect_err("wrong corpus cursor");
    assert!(
        matches!(error, SimilarityError::StaleCursor(_)),
        "{error:?}"
    );
    assert_eq!(error.code(), "STALE_CURSOR");

    // Query mismatch (different threshold / mode) with same snapshot.
    let error = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.99, Some(4))
            .with_cursor(Some(cursor1.clone())),
    )
    .expect_err("query mismatch cursor");
    assert!(
        matches!(error, SimilarityError::InvalidCursor(_)),
        "{error:?}"
    );
    let error = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(4))
            .with_cursor(Some(cursor1.clone())),
    )
    .expect_err("mode mismatch cursor");
    assert!(
        matches!(error, SimilarityError::InvalidCursor(_)),
        "{error:?}"
    );

    // Content change between pages -> stale snapshot.
    let mut changed_bytes = fs::read(corpus.join("metadata-only-a.exe")).expect("read");
    changed_bytes.push(0u8);
    fs::write(corpus.join("metadata-only-a.exe"), &changed_bytes).expect("write changed");
    let error = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4))
            .with_cursor(Some(cursor1.clone())),
    )
    .expect_err("changed corpus cursor");
    assert!(
        matches!(error, SimilarityError::StaleCursor(_)),
        "{error:?}"
    );

    // Deletion between pages -> stale snapshot.
    fs::remove_file(corpus.join("metadata-only-a.exe")).expect("delete file");
    let error = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(4)).with_cursor(Some(cursor1)),
    )
    .expect_err("deleted corpus cursor");
    assert!(
        matches!(error, SimilarityError::StaleCursor(_)),
        "{error:?}"
    );
}

#[test]
fn candidate_cap_is_continuable_and_every_missing_pair_is_visible_by_ordinal() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    let names = [
        "different-sha-a.exe",
        "different-sha-b.exe",
        "identical-a.exe",
        "identical-b.exe",
        "metadata-only-a.exe",
        "metadata-only-b.exe",
        "similar-sections-a.exe",
        "similar-sections-b.exe",
    ];
    copy_fixture_subset(&corpus, &names);
    let limits = SimilarityLimits {
        max_candidate_pairs: 5,
        ..Default::default()
    };
    let limits = limits.sanitized();
    let options = CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(1000));

    let mut current = search_corpus_page(&corpus, &limits, &options).expect("first capped page");
    validate_corpus_result(&current).expect("capped page valid");
    let env = current.search.as_ref().unwrap();
    assert!(!env.complete_search);
    assert_eq!(env.search_status, "PARTIAL");
    assert_eq!(env.candidate_pairs_available, 28);
    assert_eq!(env.pairs_evaluated_in_session, 5);
    assert_eq!(env.pairs_unexamined, 23);
    assert_eq!(
        env.pairs_unexamined_reason.as_deref(),
        Some("CANDIDATE_PAIR_BUDGET")
    );
    assert_eq!(
        env.last_evaluated_pair.as_ref().unwrap().candidate_ordinal,
        4
    );
    assert_eq!(
        env.first_unexamined_pair
            .as_ref()
            .unwrap()
            .candidate_ordinal,
        5
    );
    assert_eq!(env.unexamined_pair_sample.len(), 16);
    assert!(env.unexamined_pair_sample_truncated);
    assert_eq!(env.continuation_action, "NEXT_CANDIDATE_BATCH");
    assert!(env.continuation_available);
    assert_eq!(current.pairs_evaluated, 5);
    assert!(current.pairs_truncated);
    let cursor = env
        .pagination
        .next_cursor
        .clone()
        .expect("continuation cursor");
    let decoded =
        decode_cursor_token(&cursor, &env.snapshot_id, &env.query_id).expect("cursor decodes");
    assert_eq!(decoded.batch_start, 5);
    assert_eq!(decoded.batch_end, 5);
    assert_eq!(decoded.candidate_count, 28);

    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut ordinals: Vec<usize> = Vec::new();
    let mut pages = 0usize;
    loop {
        pages += 1;
        let env = current.search.as_ref().unwrap();
        for matched in &current.matches {
            let key = pair_key(
                &matched.comparison.artifact_a.path,
                &matched.comparison.artifact_b.path,
            );
            assert!(seen.insert(key), "pair duplicated during cap continuation");
        }
        if let Some(last) = &env.last_evaluated_pair {
            ordinals.push(last.candidate_ordinal);
        }
        let Some(next) = env.pagination.next_cursor.clone() else {
            break;
        };
        current = search_corpus_page(
            &corpus,
            &limits,
            &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(1000))
                .with_cursor(Some(next)),
        )
        .expect("continuation page");
    }
    assert_eq!(seen.len(), 28, "cap continuation must recover all pairs");
    assert_eq!(pages, 6, "28 pairs at 5 per batch = 6 batches");
    assert_eq!(ordinals, vec![4, 9, 14, 19, 24, 27]);
    let final_env = current.search.as_ref().unwrap();
    assert!(final_env.complete_search);
    assert_eq!(final_env.search_status, "COMPLETE");
    assert_eq!(final_env.pairs_unexamined, 0);
    assert_eq!(final_env.pairs_evaluated_in_session, 28);
    assert!(!final_env.continuation_available);
}

#[test]
fn indexed_and_bounded_modes_report_candidate_accounting_and_continuation() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    let names = [
        "different-sha-a.exe",
        "different-sha-b.exe",
        "identical-a.exe",
        "identical-b.exe",
        "metadata-only-a.exe",
        "metadata-only-b.exe",
        "similar-sections-a.exe",
        "similar-sections-b.exe",
    ];
    copy_fixture_subset(&corpus, &names);
    let limits = SimilarityLimits::default();
    let indexed = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(1000)),
    )
    .expect("indexed search");
    validate_corpus_result(&indexed).expect("indexed valid");
    let env = indexed.search.as_ref().unwrap();
    assert_eq!(env.mode, SearchMode::Indexed);
    assert_eq!(env.candidate_basis, "INDEXED_V4_EVIDENCE_BLOCKS");
    assert_eq!(env.candidate_filter_version, CANDIDATE_FILTER_VERSION);
    assert_eq!(env.exhaustive_search, Some(false));
    assert_eq!(env.possible_comparable_pairs, 28);
    assert!(env.candidate_pairs_available <= env.possible_comparable_pairs);
    assert_eq!(
        env.candidate_pairs_available + env.pairs_skipped_by_candidate_filter.unwrap(),
        env.possible_comparable_pairs
    );
    assert!(env.candidate_filter_reduction.unwrap() >= 0.0);
    assert!(
        env.complete_search,
        "indexed mode must evaluate its entire candidate basis"
    );

    // Bounded mode with a tiny cap returns partial pages and a cursor that
    // eventually evaluates the exact same candidate basis with no duplicates.
    let mut bounded_limits = limits.clone();
    bounded_limits.max_candidate_pairs = 3;
    let bounded_limits = bounded_limits.sanitized();
    let first = search_corpus_page(
        &corpus,
        &bounded_limits,
        &CorpusSearchOptions::new(SearchMode::Bounded, 0.0, Some(1000)),
    )
    .expect("bounded page 1");
    let first_env = first.search.as_ref().unwrap();
    assert_eq!(first_env.mode, SearchMode::Bounded);
    assert_eq!(
        first_env.candidate_pairs_available,
        env.candidate_pairs_available
    );
    let candidate_count = first_env.candidate_pairs_available;
    if candidate_count > 3 {
        assert!(!first_env.complete_search);
        assert!(first_env.continuation_available);
        let mut current = first;
        let mut evaluated = current.search.as_ref().unwrap().pairs_evaluated_in_batch;
        while let Some(cursor) = current
            .search
            .as_ref()
            .unwrap()
            .pagination
            .next_cursor
            .clone()
        {
            current = search_corpus_page(
                &corpus,
                &bounded_limits,
                &CorpusSearchOptions::new(SearchMode::Bounded, 0.0, Some(1000))
                    .with_cursor(Some(cursor)),
            )
            .expect("bounded continuation");
            evaluated += current.search.as_ref().unwrap().pairs_evaluated_in_batch;
        }
        assert_eq!(evaluated, candidate_count);
        assert!(current.search.as_ref().unwrap().complete_search);
    } else {
        assert!(first_env.complete_search);
    }
}

#[test]
fn score_comparability_cases_distinguish_availability_signatures() {
    let limits = SimilarityLimits::default();
    let (baseline_a, baseline_b) = metadata_only_pe();
    let fp_a = fingerprint_bytes(&baseline_a, "a.exe", &limits).unwrap();
    let fp_b = fingerprint_bytes(&baseline_b, "b.exe", &limits).unwrap();
    let all_four = compare_fingerprints(&fp_a, &fp_b, &limits);
    assert_eq!(all_four.overall_score, Some(1.0));
    assert_eq!(
        all_four.components.iter().filter(|c| c.available).count(),
        4
    );

    // Case 1: same numeric score (1.0) with a different availability signature.
    let zero_a = zero_section_pe(1);
    let zero_b = zero_section_pe(2);
    let zero_fp_a = fingerprint_bytes(&zero_a, "z-a.exe", &limits).unwrap();
    let zero_fp_b = fingerprint_bytes(&zero_b, "z-b.exe", &limits).unwrap();
    let zero_unavailable = compare_fingerprints(&zero_fp_a, &zero_fp_b, &limits);
    assert_eq!(zero_unavailable.overall_score, Some(1.0));
    assert_ne!(
        availability_signature(&all_four),
        availability_signature(&zero_unavailable)
    );
    let zero_content = zero_unavailable
        .components
        .iter()
        .find(|c| c.name == "content")
        .unwrap();
    assert!(!zero_content.available);
    assert_eq!(zero_content.score, None);
    assert!(zero_content.unavailable_reason.is_some());
    assert_eq!(zero_content.effective_weight, 0.0);

    // Case 2: same availability signature, different scores.
    let (similar_a, similar_b) = similar_sections_pe();
    let sim_fp_a = fingerprint_bytes(&similar_a, "sa.exe", &limits).unwrap();
    let sim_fp_b = fingerprint_bytes(&similar_b, "sb.exe", &limits).unwrap();
    let all_four_lower = compare_fingerprints(&sim_fp_a, &sim_fp_b, &limits);
    assert!(all_four_lower.overall_score.unwrap() < 1.0);
    assert_eq!(
        availability_signature(&all_four),
        availability_signature(&all_four_lower),
        "same available components/effective weights must share signature even with different scores"
    );

    // Case 3: different formats.
    let elf = fingerprint_bytes(&elf_baseline(2), "x.elf", &limits).unwrap();
    let mismatch = compare_fingerprints(&fp_a, &elf, &limits);
    assert_eq!(mismatch.status, ComparisonStatus::FormatMismatch);
    assert_eq!(mismatch.overall_score, None);
    assert!(
        mismatch
            .components
            .iter()
            .all(|c| !c.available && c.score.is_none())
    );
    let mismatch_cov = mismatch.content_coverage.as_ref().unwrap();
    assert_eq!(mismatch_cov.status, "NOT_EVALUATED");

    // Case 4: Mach-O with unavailable import-function/export parsing notes.
    let macho_a = fingerprint_bytes(&macho_baseline(3), "m-a.macho", &limits).unwrap();
    let macho_b = fingerprint_bytes(&macho_baseline(4), "m-b.macho", &limits).unwrap();
    let macho_cmp = compare_fingerprints(&macho_a, &macho_b, &limits);
    assert!(
        macho_cmp
            .unavailable_features
            .iter()
            .any(|item| item.contains("mach_o_import_functions_not_parsed"))
    );
    assert!(
        macho_cmp
            .unavailable_features
            .iter()
            .any(|item| item.contains("mach_o_exports_not_parsed"))
    );
    assert!(
        macho_cmp
            .limitations
            .iter()
            .all(|item| !item.to_ascii_lowercase().contains("family detection is"))
    );

    // Case 5: truncated/partial content coverage is explicit and not full.
    let small = SimilarityLimits {
        max_content_bytes_per_file: 4096,
        ..Default::default()
    };
    let large = pe_single_section(pseudo_random_bytes(88, 8192));
    let fp_large = fingerprint_bytes(&large, "large.exe", &small).unwrap();
    let cov = fp_large.normalized.content_coverage.as_ref().unwrap();
    assert_eq!(cov.status, "PARTIAL");
    assert!(!cov.fully_examined());

    // Case 6: empty sections -> content null (not 0.0).
    let empty_a = fingerprint_bytes(&empty_section_pe(1), "ea.exe", &limits).unwrap();
    let empty_b = fingerprint_bytes(&empty_section_pe(2), "eb.exe", &limits).unwrap();
    let empty_cmp = compare_fingerprints(&empty_a, &empty_b, &limits);
    assert_eq!(empty_cmp.content_coverage.as_ref().unwrap().status, "NONE");
    assert_eq!(empty_cmp.components[3].score, None);

    // Case 7: metadata missing fields (ELF has no PE alignment/timestamp).
    let elf_fp = fingerprint_bytes(&elf_baseline(7), "e.elf", &limits).unwrap();
    assert_eq!(elf_fp.raw.file_metadata.pe_timestamp, None);
    assert_eq!(elf_fp.raw.file_metadata.section_alignment, None);
    assert_eq!(elf_fp.normalized.metadata.section_alignment, None);

    // Case 8: normalization excludes some raw fields, disclosed in raw_field_differences.
    let ts_only = {
        let spec = SyntheticPeSpec::baseline(91);
        let mut other = spec.clone();
        other.timestamp = 0x6600_0001;
        (build_pe(&spec), build_pe(&other))
    };
    let ts_fp_a = fingerprint_bytes(&ts_only.0, "ts-a.exe", &limits).unwrap();
    let ts_fp_b = fingerprint_bytes(&ts_only.1, "ts-b.exe", &limits).unwrap();
    let ts_cmp = compare_fingerprints(&ts_fp_a, &ts_fp_b, &limits);
    assert_eq!(ts_cmp.overall_score, Some(1.0));
    assert!(!ts_cmp.exact_identity.identical);
    assert!(
        ts_cmp
            .raw_field_differences
            .contains(&"raw.file_metadata.pe_timestamp".to_string())
    );
    assert!(
        ts_fp_a
            .normalizations
            .iter()
            .any(|record| record.field.contains("pe_timestamp"))
    );
}

#[test]
fn graph_preserves_confirmed_vs_unverified_and_records_completeness_and_coverage() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    let names = [
        "different-sha-a.exe",
        "different-sha-b.exe",
        "identical-a.exe",
        "identical-b.exe",
        "metadata-only-a.exe",
        "metadata-only-b.exe",
        "similar-sections-a.exe",
        "similar-sections-b.exe",
    ];
    copy_fixture_subset(&corpus, &names);
    let limits = SimilarityLimits {
        max_candidate_pairs: 2,
        ..Default::default()
    };
    let limits = limits.sanitized();
    let partial = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Bounded, 0.0, Some(1000)),
    )
    .expect("partial bounded search");
    let env = partial.search.as_ref().unwrap();
    assert!(!env.complete_search);
    assert!(env.pairs_unexamined > 0);
    let graph =
        build_corpus_graph(&partial, &GraphLimits::default()).expect("partial graph builds");
    assert!(graph.validate(&GraphLimits::default()).valid);
    assert!(partial.matches.iter().all(|matched| {
        matched.comparison.exact_identity.identical
            || matched.comparison.content_coverage.as_ref().is_some()
    }));
    let mut saw_search_metadata = false;
    let mut saw_confirmed_evidence = false;
    let mut saw_unverified_evidence = false;
    for node in &graph.nodes {
        match &node.payload {
            NodePayload::Evidence(evidence) => {
                if evidence.confidence == Confidence::Confirmed {
                    saw_confirmed_evidence = true;
                } else if evidence.confidence == Confidence::Unverified {
                    saw_unverified_evidence = true;
                }
                assert!(
                    !evidence
                        .description
                        .to_ascii_lowercase()
                        .contains("malware family")
                );
                assert!(
                    !evidence
                        .description
                        .to_ascii_lowercase()
                        .contains("attribution=")
                );
            }
            NodePayload::BinaryFinding(finding) => {
                assert!(
                    !finding
                        .metadata
                        .keys()
                        .any(|key| key.to_ascii_lowercase().contains("attribution")
                            || key.to_ascii_lowercase().contains("family"))
                );
                if finding.metadata.get("finding_subtype").map(String::as_str)
                    == Some("similarity_comparison")
                {
                    assert_eq!(
                        finding
                            .metadata
                            .get("corpus_search_status")
                            .map(String::as_str),
                        Some("PARTIAL")
                    );
                    assert_eq!(
                        finding
                            .metadata
                            .get("corpus_snapshot_id")
                            .map(String::as_str),
                        Some(env.snapshot_id.as_str())
                    );
                    let expected_unexamined = env.pairs_unexamined.to_string();
                    assert_eq!(
                        finding
                            .metadata
                            .get("corpus_pairs_unexamined")
                            .map(String::as_str),
                        Some(expected_unexamined.as_str())
                    );
                    assert_eq!(
                        finding
                            .metadata
                            .get("corpus_continuation_available")
                            .map(String::as_str),
                        Some("true")
                    );
                    assert!(finding.metadata.contains_key("content_coverage_status"));
                    assert_eq!(
                        finding
                            .metadata
                            .get("fingerprint_version")
                            .map(String::as_str),
                        Some(FINGERPRINT_VERSION)
                    );
                    saw_search_metadata = true;
                }
            }
            _ => {}
        }
    }
    assert!(
        saw_search_metadata,
        "comparison findings must carry corpus completeness metadata"
    );
    let _ = (saw_confirmed_evidence, saw_unverified_evidence);

    // Standalone exact copy -> CONFIRMED; structural non-identical -> UNVERIFIED.
    let exact_bytes = pe_baseline(5);
    let exact_fp_a =
        fingerprint_bytes(&exact_bytes, "copy-a.exe", &SimilarityLimits::default()).unwrap();
    let exact_fp_b =
        fingerprint_bytes(&exact_bytes, "copy-b.exe", &SimilarityLimits::default()).unwrap();
    let exact_cmp = compare_fingerprints(&exact_fp_a, &exact_fp_b, &SimilarityLimits::default());
    let exact_graph = build_comparison_graph(&exact_cmp, &GraphLimits::default()).unwrap();
    assert!(exact_graph.nodes.iter().any(|node| matches!(
        &node.payload,
        NodePayload::Evidence(evidence) if evidence.confidence == Confidence::Confirmed
    )));
    let structural_fp_a = fingerprint_bytes(
        &metadata_only_pe().0,
        "s-a.exe",
        &SimilarityLimits::default(),
    )
    .unwrap();
    let structural_fp_b = fingerprint_bytes(
        &metadata_only_pe().1,
        "s-b.exe",
        &SimilarityLimits::default(),
    )
    .unwrap();
    let structural_cmp = compare_fingerprints(
        &structural_fp_a,
        &structural_fp_b,
        &SimilarityLimits::default(),
    );
    let structural_graph =
        build_comparison_graph(&structural_cmp, &GraphLimits::default()).unwrap();
    assert!(structural_graph.nodes.iter().any(|node| matches!(
        &node.payload,
        NodePayload::Evidence(evidence) if evidence.confidence == Confidence::Unverified
    )));
    assert!(!structural_cmp.exact_identity.identical);
}

#[test]
fn search_corpus_wrapper_is_complete_reference_and_validates() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    let names = [
        "different-sha-a.exe",
        "different-sha-b.exe",
        "identical-a.exe",
        "identical-b.exe",
        "metadata-only-a.exe",
        "metadata-only-b.exe",
        "similar-sections-a.exe",
        "similar-sections-b.exe",
    ];
    copy_fixture_subset(&corpus, &names);
    let result = search_corpus(&corpus, &SimilarityLimits::default(), 0.0, Some(1000))
        .expect("compatibility wrapper search");
    validate_corpus_result(&result).expect("valid");
    let env = result.search.as_ref().expect("envelope");
    assert_eq!(env.mode, SearchMode::Complete);
    assert_eq!(env.possible_comparable_pairs, 28);
    assert_eq!(result.candidate_pairs, 28);
    assert_eq!(result.total_matches, 28);
    assert!(env.complete_search);
    let _ = BTreeMap::<String, usize>::new();
    let _ = Path::new(".");
}
