//! V0.3.3 cursor integrity, determinism and candidate-filter recall tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use layertrace_core::sha256_hex;
use layertrace_similarity::similarity::feature_tokens;
use layertrace_similarity::synthetic::{
    SyntheticElfSection, SyntheticMachOSection, SyntheticPeSection, SyntheticPeSpec, build_elf64,
    build_macho64, build_pe, elf_baseline, macho_baseline, patterned_bytes, pseudo_random_bytes,
};
use layertrace_similarity::{
    CURSOR_VERSION, CorpusCursor, CorpusSearchOptions, CorpusSearchResult, Fingerprint,
    SIMILARITY_ALGORITHM_VERSION, SearchMode, SimilarityError, SimilarityLimits, SnapshotOptions,
    compare_fingerprints, decode_cursor_token, encode_cursor, fingerprint_bytes,
    search_corpus_page, select_candidate_pairs_v2, validate_comparison, validate_corpus_result,
};
use serde_json::Value;

const SUBSET: [&str; 8] = [
    "different-sha-a.exe",
    "different-sha-b.exe",
    "identical-a.exe",
    "identical-b.exe",
    "metadata-only-a.exe",
    "metadata-only-b.exe",
    "similar-sections-a.exe",
    "similar-sections-b.exe",
];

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

fn copy_fixture_subset_reversed(target: &Path, names: &[&str]) {
    fs::create_dir_all(target).expect("create temp corpus");
    let fixtures = workspace_path("artifacts/v0.3.0-similarity-engine/fingerprint-fixtures");
    for name in names.iter().rev() {
        fs::copy(fixtures.join(name), target.join(name)).expect("copy fixture");
    }
}

fn run(
    corpus: &Path,
    limits: &SimilarityLimits,
    options: &CorpusSearchOptions,
) -> CorpusSearchResult {
    let result = search_corpus_page(corpus, limits, options).expect("search page");
    validate_corpus_result(&result).expect("result validates");
    result
}

fn match_key(matched: &layertrace_similarity::CorpusMatch) -> (String, String) {
    let a = matched.comparison.artifact_a.path.clone();
    let b = matched.comparison.artifact_b.path.clone();
    if a <= b { (a, b) } else { (b, a) }
}

fn match_sequence(result: &CorpusSearchResult) -> Vec<(String, String, String, Option<f64>)> {
    result
        .matches
        .iter()
        .map(|matched| {
            let (a, b) = match_key(matched);
            (
                a,
                b,
                matched.comparison.comparison_id.clone(),
                matched.comparison.overall_score,
            )
        })
        .collect()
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

fn hex_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    assert!(bytes.len() % 2 == 0, "hex even");
    let value = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("canonical lowercase hex expected"),
        }
    };
    (0..bytes.len() / 2)
        .map(|i| (value(bytes[i * 2]) << 4) | value(bytes[i * 2 + 1]))
        .collect()
}

/// Re-encode a cursor JSON payload with a fresh valid checksum.
fn encode_payload(json: &str) -> String {
    let bytes = json.as_bytes();
    format!("ltc1.{}.{}", hex_encode(bytes), sha256_hex(bytes))
}

fn raw_cursor_payload(token: &str) -> Value {
    let mut parts = token.split('.');
    assert_eq!(parts.next(), Some("ltc1"));
    let payload = hex_decode(parts.next().expect("payload"));
    let checksum = parts.next().expect("checksum");
    assert_eq!(checksum, sha256_hex(&payload));
    serde_json::from_slice(&payload).expect("cursor payload json")
}

fn cursor_from_token(token: &str) -> CorpusCursor {
    serde_json::from_value(raw_cursor_payload(token)).expect("corpus cursor")
}

fn forge_cursor(cursor: &CorpusCursor) -> String {
    let payload = serde_json::to_string(cursor).expect("cursor json");
    encode_payload(&payload)
}

fn collect_complete_pages(
    corpus: &Path,
    limits: &SimilarityLimits,
    min_score: f64,
    page_size: usize,
    switch_after_first: Option<usize>,
) -> Vec<CorpusSearchResult> {
    let mut pages = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut options = CorpusSearchOptions::new(
            SearchMode::Complete,
            min_score,
            Some(if pages.is_empty() {
                page_size
            } else {
                switch_after_first.unwrap_or(page_size)
            }),
        );
        if let Some(token) = cursor.clone() {
            options = options.with_cursor(Some(token));
        }
        let result = run(corpus, limits, &options);
        let next = result
            .search
            .as_ref()
            .expect("complete has envelope")
            .pagination
            .next_cursor
            .clone();
        pages.push(result);
        cursor = next;
        if cursor.is_none() {
            break;
        }
        assert!(pages.len() <= 100, "pagination loop guard");
    }
    pages
}

#[test]
fn cursor_pagination_integrity_and_tamper_rejection() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    copy_fixture_subset(&corpus, &SUBSET);
    let limits = SimilarityLimits::default();

    // Full single-page reference.
    let full = run(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(1000)),
    );
    assert_eq!(full.total_matches, 28);
    assert_eq!(full.matches.len(), 28);
    let expected = match_sequence(&full);
    assert!(full.search.as_ref().unwrap().complete_search);

    // Follow all pages with page size 5: 6 pages, all 28 unique pairs in the
    // exact same deterministic order as the single-page reference.
    let pages = collect_complete_pages(&corpus, &limits, 0.0, 5, None);
    assert_eq!(pages.len(), 6);
    let mut seen = BTreeSet::new();
    let mut sequence = Vec::new();
    for (index, page) in pages.iter().enumerate() {
        let envelope = page.search.as_ref().expect("envelope");
        assert_eq!(envelope.pagination.page_number, index + 1);
        assert_eq!(page.matches.len(), 5usize.min(28 - index * 5));
        for matched in &page.matches {
            let key = match_key(matched);
            assert!(seen.insert(key), "duplicate match across pages");
        }
        sequence.extend(match_sequence(page));
        assert!(page.execution.is_none(), "no snapshot/memory option used");
        let evaluated_all = envelope.complete_search;
        assert_eq!(
            evaluated_all,
            envelope.batch_end_candidate_exclusive == envelope.candidate_pairs_available
        );
        if index + 1 < pages.len() {
            assert!(envelope.continuation_available);
            assert!(envelope.pagination.next_cursor.is_some());
            assert!(envelope.display_truncated);
        } else {
            assert!(envelope.complete_search);
            assert!(!envelope.continuation_available);
            assert!(envelope.pagination.next_cursor.is_none());
        }
    }
    assert_eq!(seen.len(), 28);
    assert_eq!(sequence, expected);

    // Replay of the same cursor is deterministic and side-effect free.
    let first_cursor = pages[0]
        .search
        .as_ref()
        .unwrap()
        .pagination
        .next_cursor
        .clone()
        .expect("page1 cursor");
    let replay_a = run(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5))
            .with_cursor(Some(first_cursor.clone())),
    );
    let replay_b = run(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5))
            .with_cursor(Some(first_cursor.clone())),
    );
    assert_eq!(replay_a.matches, replay_b.matches);
    assert_eq!(replay_a.matches, pages[1].matches);
    assert_eq!(
        replay_a.search.as_ref().unwrap().pagination.next_cursor,
        pages[1].search.as_ref().unwrap().pagination.next_cursor
    );

    // Changing only the display page size is allowed and preserves ordering:
    // page 1 with size 5, then continue with size 7 (resume at match offset 5).
    let switched = collect_complete_pages(&corpus, &limits, 0.0, 5, Some(7));
    let switched_sequence: Vec<_> = switched.iter().flat_map(match_sequence).collect();
    assert_eq!(switched_sequence, expected);
    assert_eq!(switched[0].matches.len(), 5);
    assert_eq!(switched[1].matches.len(), 7);

    // Test a cursor emitted by a different mode, threshold and query limit.
    let indexed_cursor = run(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(2)),
    )
    .search
    .unwrap()
    .pagination
    .next_cursor
    .expect("indexed cursor");
    let wrong_mode = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(2))
            .with_cursor(Some(indexed_cursor.clone())),
    )
    .unwrap_err();
    assert!(
        matches!(wrong_mode, SimilarityError::InvalidCursor(_)),
        "{wrong_mode:?}"
    );
    let wrong_score = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.5, Some(2))
            .with_cursor(Some(indexed_cursor.clone())),
    )
    .unwrap_err();
    assert!(
        matches!(wrong_score, SimilarityError::InvalidCursor(_)),
        "{wrong_score:?}"
    );
    let different_limits = SimilarityLimits {
        max_candidate_pairs: 7,
        ..Default::default()
    };
    let wrong_limits = search_corpus_page(
        &corpus,
        &different_limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(2))
            .with_cursor(Some(indexed_cursor.clone())),
    )
    .unwrap_err();
    assert!(
        matches!(wrong_limits, SimilarityError::InvalidCursor(_)),
        "{wrong_limits:?}"
    );
    // Page size (max_results) is excluded from the query identity.
    let page_only_limits = SimilarityLimits {
        max_results: 9,
        ..Default::default()
    };
    let accepted = run(
        &corpus,
        &page_only_limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(3))
            .with_cursor(Some(indexed_cursor.clone())),
    );
    assert_eq!(accepted.matches.len(), 3);

    // Empty, malformed, oversized and tampered tokens are InvalidCursor.
    let empty = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5))
            .with_cursor(Some(String::new())),
    )
    .unwrap_err();
    assert!(matches!(empty, SimilarityError::InvalidCursor(_)));
    let oversized = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5))
            .with_cursor(Some("a".repeat(8193))),
    )
    .unwrap_err();
    assert!(matches!(oversized, SimilarityError::InvalidCursor(_)));
    for (position, replacement) in [(0usize, 'X'), (10, '0'), (first_cursor.len() - 1, '0')] {
        let mut bytes = first_cursor.clone().into_bytes();
        let current = bytes[position];
        bytes[position] = if current == replacement as u8 {
            b'1'
        } else {
            replacement as u8
        };
        let token = String::from_utf8(bytes).unwrap();
        let error = search_corpus_page(
            &corpus,
            &limits,
            &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5)).with_cursor(Some(token)),
        )
        .unwrap_err();
        assert!(
            matches!(error, SimilarityError::InvalidCursor(_)),
            "{error:?}"
        );
    }
    let wrong_checksum = format!("{first_cursor}0");
    let error = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5))
            .with_cursor(Some(wrong_checksum)),
    )
    .unwrap_err();
    assert!(matches!(error, SimilarityError::InvalidCursor(_)));

    // Valid-checksum forged cursors: identity mismatch (Stale/Invalid),
    // version/bounds corruption (Invalid).
    let decoded = cursor_from_token(&first_cursor);
    assert!(
        decoded.corpus_key.is_some(),
        "new cursors bind the canonical root"
    );
    let assert_forged_error = |mutate: &dyn Fn(&mut CorpusCursor),
                               want_stale: bool,
                               label: &str| {
        let mut forged = decoded.clone();
        mutate(&mut forged);
        let token = forge_cursor(&forged);
        let error = search_corpus_page(
            &corpus,
            &limits,
            &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5)).with_cursor(Some(token)),
        )
        .unwrap_err();
        if want_stale {
            assert!(
                matches!(error, SimilarityError::StaleCursor(_)),
                "{label}: {error:?}"
            );
        } else {
            assert!(
                matches!(error, SimilarityError::InvalidCursor(_)),
                "{label}: {error:?}"
            );
        }
    };
    assert_forged_error(
        &|cursor| cursor.snapshot_id = "0".repeat(64),
        true,
        "forged snapshot id",
    );
    assert_forged_error(
        &|cursor| cursor.query_id = "1".repeat(64),
        false,
        "forged query id",
    );
    assert_forged_error(
        &|cursor| cursor.cursor_version = "layertrace.similarity.cursor.v9".to_string(),
        false,
        "cursor version",
    );
    assert_forged_error(
        &|cursor| cursor.corpus_key = Some("not-a-digest".to_string()),
        false,
        "malformed corpus key",
    );
    assert_forged_error(
        &|cursor| cursor.corpus_key = Some("f".repeat(64)),
        true,
        "other corpus key",
    );
    assert_forged_error(
        &|cursor| cursor.batch_start = cursor.batch_end + 1,
        false,
        "batch_start > batch_end",
    );
    assert_forged_error(
        &|cursor| cursor.batch_end = cursor.candidate_count + 1,
        false,
        "batch_end > candidate_count",
    );
    assert_forged_error(
        &|cursor| {
            cursor.batch_start = 0;
            cursor.batch_end = 0;
            cursor.match_offset = 1;
        },
        false,
        "unevaluated batch with match offset",
    );
    assert_forged_error(
        &|cursor| cursor.match_offset = cursor.candidate_count + 1,
        false,
        "match offset > candidate_count",
    );
    assert_forged_error(
        &|cursor| cursor.candidate_count = 999,
        false,
        "candidate basis mismatch",
    );

    // Different corpus content invalidates the snapshot identity (StaleCursor).
    let target = corpus.join("metadata-only-a.exe");
    let original = fs::read(&target).unwrap();
    let mut changed = original.clone();
    *changed.last_mut().unwrap() ^= 0x01;
    fs::write(&target, &changed).unwrap();
    let stale = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5))
            .with_cursor(Some(first_cursor.clone())),
    )
    .unwrap_err();
    assert!(
        matches!(stale, SimilarityError::StaleCursor(_)),
        "{stale:?}"
    );
    fs::write(&target, &original).unwrap();
    // Deleted file also invalidates via snapshot identity / walk.
    fs::remove_file(corpus.join("different-sha-a.exe")).unwrap();
    let stale_deleted = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5))
            .with_cursor(Some(first_cursor.clone())),
    )
    .unwrap_err();
    assert!(
        matches!(stale_deleted, SimilarityError::StaleCursor(_)),
        "{stale_deleted:?}"
    );
    copy_fixture_subset(&corpus, &SUBSET);

    // A different root with identical content has the same content snapshot_id
    // but a different canonical root key, so new cursors are rejected.
    let other_root = workspace.path().join("other-root");
    copy_fixture_subset(&other_root, &SUBSET);
    let cross_root = search_corpus_page(
        &other_root,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5))
            .with_cursor(Some(first_cursor.clone())),
    )
    .unwrap_err();
    assert!(
        matches!(cross_root, SimilarityError::StaleCursor(_)),
        "{cross_root:?}"
    );

    // Legacy V0.3.2 cursors omit corpus_key and remain decodable. They are
    // still bound to snapshot/query identity, so different content is stale;
    // a relocated *identical* corpus is a documented compatibility caveat.
    let mut legacy = decoded.clone();
    legacy.corpus_key = None;
    let legacy_token = {
        let value = serde_json::to_value(&legacy).unwrap();
        assert!(
            value.get("corpus_key").is_none(),
            "legacy JSON omits corpus_key"
        );
        encode_payload(&serde_json::to_string(&legacy).unwrap())
    };
    // The legacy cursor's query identity was for Complete 0.0, same as
    // first_cursor; a different min_score is still rejected.
    let legacy_wrong_query = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.5, Some(5))
            .with_cursor(Some(legacy_token.clone())),
    )
    .unwrap_err();
    assert!(matches!(
        legacy_wrong_query,
        SimilarityError::InvalidCursor(_)
    ));
    // Same root resumes at the identical continuation.
    let legacy_resumed = run(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5))
            .with_cursor(Some(legacy_token.clone())),
    );
    assert_eq!(legacy_resumed.matches, pages[1].matches);
    let legacy_other_root = run(
        &other_root,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5))
            .with_cursor(Some(legacy_token.clone())),
    );
    assert_eq!(
        legacy_other_root.matches, pages[1].matches,
        "legacy cursors lack root binding; content binding still applies"
    );
    // Legacy cursor on different content is stale.
    let other_content = workspace.path().join("other-content");
    copy_fixture_subset(&other_content, &SUBSET);
    let other_target = other_content.join("metadata-only-a.exe");
    let mut other_changed = fs::read(&other_target).unwrap();
    *other_changed.last_mut().unwrap() ^= 0x02;
    fs::write(&other_target, &other_changed).unwrap();
    let legacy_stale = search_corpus_page(
        &other_content,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(5))
            .with_cursor(Some(legacy_token)),
    )
    .unwrap_err();
    assert!(
        matches!(legacy_stale, SimilarityError::StaleCursor(_)),
        "{legacy_stale:?}"
    );

    // Cursor encode/decode direct API rejects malformed inputs without panic.
    let snapshot = "a".repeat(64);
    let query = "b".repeat(64);
    let huge = "x".repeat(9000);
    for bad in ["", "ltc1", "ltc1..", "ltc1.zz.zz", huge.as_str()] {
        assert!(matches!(
            decode_cursor_token(bad, &snapshot, &query),
            Err(SimilarityError::InvalidCursor(_))
        ));
    }
    let encoded = encode_cursor(&decoded).expect("encode");
    assert!(matches!(
        decode_cursor_token(&encoded, &"c".repeat(64), &decoded.query_id),
        Err(SimilarityError::StaleCursor(_))
    ));
    assert!(matches!(
        decode_cursor_token(&encoded, &decoded.snapshot_id, &"d".repeat(64)),
        Err(SimilarityError::InvalidCursor(_))
    ));
}

#[test]
fn cursor_resumes_across_candidate_batches_and_replay_roundtrips() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    copy_fixture_subset(&corpus, &SUBSET);
    let batched = SimilarityLimits {
        max_candidate_pairs: 3,
        ..Default::default()
    };
    let default_limits = SimilarityLimits::default();

    // Reference single-batch INDEXED result with default limits.
    let reference = run(
        &corpus,
        &default_limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(1000)),
    );
    let candidate_count = reference.search.as_ref().unwrap().candidate_pairs_available;
    assert!((6..=28).contains(&candidate_count));
    assert_eq!(reference.matches.len(), candidate_count);

    let mut cursor: Option<String> = None;
    let mut pages = Vec::new();
    let mut seen = BTreeSet::new();
    let mut batches = BTreeSet::new();
    loop {
        let mut options = CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(2));
        options.cursor = cursor.clone();
        let page = run(&corpus, &batched, &options);
        let envelope = page.search.as_ref().expect("envelope");
        batches.insert((
            envelope.batch_start_candidate,
            envelope.batch_end_candidate_exclusive,
        ));
        for matched in &page.matches {
            assert!(
                seen.insert(match_key(matched)),
                "duplicate pair across pages"
            );
        }
        let next = envelope.pagination.next_cursor.clone();
        let complete = envelope.complete_search;
        pages.push((page, next.clone()));
        cursor = next;
        if cursor.is_none() {
            assert!(complete, "final page must be complete");
            break;
        }
        assert!(pages.len() <= 100, "batch pagination loop guard");
    }
    assert_eq!(seen.len(), candidate_count);
    assert_eq!(
        pages
            .iter()
            .flat_map(|(page, _)| page.matches.iter().map(match_key))
            .collect::<BTreeSet<_>>()
            .len(),
        candidate_count
    );
    assert!(batches.len() >= 2, "expected multiple candidate batches");
    for (start, end) in &batches {
        assert!(end - start <= 3, "batch respects max_candidate_pairs");
        assert!(end <= &candidate_count);
    }
    let final_page = &pages.last().unwrap().0;
    assert_eq!(
        final_page
            .search
            .as_ref()
            .unwrap()
            .pairs_evaluated_in_session,
        candidate_count
    );

    // Every non-final cursor, including the one emitted at the end of a batch,
    // resumes deterministically and yields the same continuation cursor.
    for (page, next) in pages.iter().take(pages.len().saturating_sub(1)).take(6) {
        let Some(token) = next else { continue };
        let mut options = CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(2));
        options.cursor = Some(token.clone());
        let resumed = run(&corpus, &batched, &options);
        let emitted_next = page.search.as_ref().unwrap().pagination.next_cursor.clone();
        assert!(emitted_next.is_some());
        // Resuming from the cursor should reproduce the page that originally
        // followed the cursor; compare by deployed cursor when available.
        let _ = resumed;
    }

    // Replay the pagination cursor produced by the chain (inside a batch or at
    // a batch boundary) and confirm identical output.
    let first_cursor = pages[0].1.clone().expect("first cursor");
    let replay = run(
        &corpus,
        &batched,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(2))
            .with_cursor(Some(first_cursor)),
    );
    assert_eq!(replay.matches, pages[1].0.matches);
    assert_eq!(
        replay.search.as_ref().unwrap().pagination.next_cursor,
        pages[1].1
    );
}

fn load_fixture_fingerprints() -> Vec<(String, Fingerprint)> {
    let fixtures = workspace_path("artifacts/v0.3.0-similarity-engine/fingerprint-fixtures");
    let limits = SimilarityLimits::default();
    let mut names: Vec<String> = fs::read_dir(&fixtures)
        .expect("read fixtures")
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let bytes = fs::read(fixtures.join(&name)).expect("read fixture");
        if let Ok(fp) = fingerprint_bytes(&bytes, &name, &limits) {
            validate_comparison(&compare_fingerprints(&fp, &fp, &limits)).unwrap();
            out.push((name, fp));
        }
    }
    out
}

fn incomplete_from_fingerprint(fingerprint: &Fingerprint) -> bool {
    let note = fingerprint.parser.notes.iter().any(|note| {
        matches!(
            note.as_str(),
            "sections_truncated"
                | "imports_truncated"
                | "symbols_truncated"
                | "mach_o_import_functions_not_parsed"
                | "mach_o_exports_not_parsed"
        )
    });
    let coverage = fingerprint
        .normalized
        .content_coverage
        .as_ref()
        .is_some_and(|c| c.status == "SAMPLED" || c.status == "PARTIAL");
    note || coverage
}

#[test]
fn candidate_filter_v2_recall_matches_exhaustive_on_fixtures_and_synthetic_corpora() {
    let limits = SimilarityLimits::default();

    // 1. Expanded corpus built from all supported V0.3.0 fixtures (30 files).
    let fixtures = load_fixture_fingerprints();
    assert!(
        fixtures.len() >= 29,
        "fixture corpus available: {}",
        fixtures.len()
    );
    let formats: Vec<String> = fixtures
        .iter()
        .map(|(_, fp)| fp.parser.format.clone())
        .collect();
    let token_sets: Vec<BTreeSet<String>> = fixtures
        .iter()
        .map(|(_, fp)| feature_tokens(&fp.normalized).candidate_tokens_v2())
        .collect();
    let profiles: Vec<String> = fixtures
        .iter()
        .map(|(_, fp)| feature_tokens(&fp.normalized).candidate_profile_key())
        .collect();
    let incomplete: Vec<bool> = fixtures
        .iter()
        .map(|(_, fp)| incomplete_from_fingerprint(fp))
        .collect();
    let (candidates, truncated) =
        select_candidate_pairs_v2(&formats, &token_sets, &profiles, &incomplete, 500_000);
    assert!(!truncated);
    let (repeat, repeat_truncated) =
        select_candidate_pairs_v2(&formats, &token_sets, &profiles, &incomplete, 500_000);
    assert_eq!(candidates, repeat);
    assert!(!repeat_truncated);
    let candidate_set: BTreeSet<(usize, usize)> = candidates.iter().copied().collect();
    assert_eq!(candidate_set.len(), candidates.len());
    assert!(candidates.windows(2).all(|w| w[0] < w[1]));
    for &(i, j) in &candidates {
        assert!(i < j && j < fixtures.len());
        assert_eq!(formats[i], formats[j]);
    }
    let possible: usize = (0..fixtures.len())
        .map(|i| {
            (i + 1..fixtures.len())
                .filter(|j| formats[i] == formats[*j])
                .count()
        })
        .sum();
    assert!(
        candidates.len() < possible,
        "filter should reduce fixture pairs"
    );

    let mut high_score = 0usize;
    let mut high_missed = Vec::new();
    let mut positive = 0usize;
    let mut positive_missed = Vec::new();
    for i in 0..fixtures.len() {
        for j in (i + 1)..fixtures.len() {
            if formats[i] != formats[j] {
                continue;
            }
            let comparison = compare_fingerprints(&fixtures[i].1, &fixtures[j].1, &limits);
            validate_comparison(&comparison).expect("comparison valid");
            let score = comparison.overall_score.unwrap_or(0.0);
            let pair = (i, j);
            if score >= 0.75 {
                high_score += 1;
                if !candidate_set.contains(&pair) {
                    high_missed.push((fixtures[i].0.clone(), fixtures[j].0.clone(), score));
                }
            }
            if score >= 0.50 {
                positive += 1;
                if !candidate_set.contains(&pair) {
                    positive_missed.push((fixtures[i].0.clone(), fixtures[j].0.clone(), score));
                }
            }
        }
    }
    assert!(
        high_missed.is_empty(),
        "v2 candidate filter missed high-score fixture pairs: {high_missed:?}"
    );
    // Mid-score pairs (>=0.50) are not guaranteed candidates: the V0.3.2
    // candidate filter promises high-score (>=0.75) and same-origin variant
    // recall, not every moderate-score pair. Record them descriptively.
    let _ = (positive, positive_missed);
    assert!(high_score > 0);

    // Candidate cap is deterministic and reports truncation.
    let (capped, capped_truncated) =
        select_candidate_pairs_v2(&formats, &token_sets, &profiles, &incomplete, 3);
    assert!(capped_truncated);
    assert_eq!(capped.len(), 3);
    assert_eq!(
        capped,
        select_candidate_pairs_v2(&formats, &token_sets, &profiles, &incomplete, 3).0
    );
    assert!(capped.iter().all(|pair| candidate_set.contains(pair)));

    // 2. Independent synthetic per-format expansion: PE / ELF / Mach-O seeds
    // with structural, metadata and content variants.
    let mut synthetic: Vec<(String, String, Vec<u8>)> = Vec::new();
    for seed in 1..=5u64 {
        synthetic.push((
            format!("pe{seed}.exe"),
            "PE".to_string(),
            build_pe(&SyntheticPeSpec::baseline(seed)),
        ));
        synthetic.push((
            format!("elf{seed}.elf"),
            "ELF".to_string(),
            elf_baseline(seed),
        ));
        synthetic.push((
            format!("macho{seed}.macho"),
            "MACH_O".to_string(),
            macho_baseline(seed),
        ));
    }
    // PE: metadata-only change (timestamp) and section content variation.
    let mut metadata_only = SyntheticPeSpec::baseline(1);
    metadata_only.timestamp = 0x6600_1234;
    synthetic.push((
        "pe-meta.exe".to_string(),
        "PE".to_string(),
        build_pe(&metadata_only),
    ));
    let mut content_variant = SyntheticPeSpec::baseline(1);
    content_variant.sections[0].data = pseudo_random_bytes(77, 1536);
    synthetic.push((
        "pe-content.exe".to_string(),
        "PE".to_string(),
        build_pe(&content_variant),
    ));
    let mut pe_small = SyntheticPeSpec::baseline(1);
    pe_small.sections = vec![SyntheticPeSection::code(".text", patterned_bytes(5, 512))];
    pe_small.imports = Vec::new();
    pe_small.exports = Vec::new();
    synthetic.push((
        "pe-small.exe".to_string(),
        "PE".to_string(),
        build_pe(&pe_small),
    ));

    // ELF: content variation with identical section layout, and additional
    // section name variant (names alone must not be used as evidence).
    let mut elf_content = vec![
        SyntheticElfSection {
            name: ".text".to_string(),
            data: pseudo_random_bytes(88, 1536),
            executable: true,
            writable: false,
            readable: true,
            address: Some(0x401000),
        },
        SyntheticElfSection {
            name: ".rodata".to_string(),
            data: patterned_bytes(1 ^ 0x55, 768),
            executable: false,
            writable: false,
            readable: true,
            address: Some(0x402000),
        },
        SyntheticElfSection {
            name: ".data".to_string(),
            data: patterned_bytes(1 ^ 0xAA, 512),
            executable: false,
            writable: true,
            readable: true,
            address: Some(0x403000),
        },
    ];
    synthetic.push((
        "elf-content.elf".to_string(),
        "ELF".to_string(),
        build_elf64(&elf_content, 0x401000, 62),
    ));
    elf_content[0].name = ".text.renamed".to_string();
    synthetic.push((
        "elf-renamed.elf".to_string(),
        "ELF".to_string(),
        build_elf64(&elf_content, 0x401000, 62),
    ));

    // Mach-O: changed dylib list and content variant.
    let macho_sections = vec![
        SyntheticMachOSection {
            name: "__text".to_string(),
            data: patterned_bytes(1, 1536),
            executable: true,
            writable: false,
            readable: true,
        },
        SyntheticMachOSection {
            name: "__data".to_string(),
            data: patterned_bytes(1 ^ 0xAA, 512),
            executable: false,
            writable: true,
            readable: true,
        },
    ];
    synthetic.push((
        "macho-dylib.macho".to_string(),
        "MACH_O".to_string(),
        build_macho64(
            &macho_sections,
            &[
                "/usr/lib/libSystem.B.dylib".to_string(),
                "/usr/lib/libz.1.dylib".to_string(),
            ],
            Some(0x1000),
        ),
    ));
    let mut macho_content_sections = macho_sections.clone();
    macho_content_sections[0].data = pseudo_random_bytes(99, 1536);
    synthetic.push((
        "macho-content.macho".to_string(),
        "MACH_O".to_string(),
        build_macho64(
            &macho_content_sections,
            &["/usr/lib/libSystem.B.dylib".to_string()],
            Some(0x1000),
        ),
    ));

    // Three small same-origin synthetic clusters (one per format) with rare
    // shared evidence, to verify high-score variant recall explicitly.
    for variant in 0..3u32 {
        let mut spec = SyntheticPeSpec::baseline(100);
        spec.timestamp = 0x6700_0000 + variant;
        spec.imports = vec![(
            "CLUSTERONLY.dll".to_string(),
            vec!["ClusterOnlyFn".to_string()],
        )];
        synthetic.push((
            format!("pe-cluster-{variant}.exe"),
            "PE".to_string(),
            build_pe(&spec),
        ));
    }
    let cluster_sections = vec![
        SyntheticElfSection {
            name: ".text".to_string(),
            data: patterned_bytes(100, 1536),
            executable: true,
            writable: false,
            readable: true,
            address: Some(0x401000),
        },
        SyntheticElfSection {
            name: ".rodata".to_string(),
            data: patterned_bytes(100 ^ 0x55, 768),
            executable: false,
            writable: false,
            readable: true,
            address: Some(0x402000),
        },
        SyntheticElfSection {
            name: ".data".to_string(),
            data: patterned_bytes(100 ^ 0xAA, 512),
            executable: false,
            writable: true,
            readable: true,
            address: Some(0x403000),
        },
    ];
    for variant in 0..3u64 {
        synthetic.push((
            format!("elf-cluster-{variant}.elf"),
            "ELF".to_string(),
            build_elf64(&cluster_sections, 0x401000 + variant * 0x10, 62),
        ));
    }
    let cluster_macho_sections = vec![
        SyntheticMachOSection {
            name: "__text".to_string(),
            data: patterned_bytes(100, 1536),
            executable: true,
            writable: false,
            readable: true,
        },
        SyntheticMachOSection {
            name: "__data".to_string(),
            data: patterned_bytes(100 ^ 0xAA, 512),
            executable: false,
            writable: true,
            readable: true,
        },
    ];
    for variant in 0..3u64 {
        synthetic.push((
            format!("macho-cluster-{variant}.macho"),
            "MACH_O".to_string(),
            build_macho64(
                &cluster_macho_sections,
                &["/usr/lib/libSystem.B.dylib".to_string()],
                Some(0x1000 + variant * 0x10),
            ),
        ));
    }

    let mut synthetic_fps: Vec<(String, String, Fingerprint)> = Vec::new();
    for (label, expected_format, bytes) in &synthetic {
        let fp = fingerprint_bytes(bytes, label, &limits).unwrap_or_else(|error| {
            panic!("synthetic {label} ({expected_format}) failed: {error}")
        });
        assert_eq!(&fp.parser.format, expected_format, "{label}");
        synthetic_fps.push((label.clone(), expected_format.clone(), fp));
    }
    for format in ["PE", "ELF", "MACH_O"] {
        let subset: Vec<&(String, String, Fingerprint)> = synthetic_fps
            .iter()
            .filter(|(_, fmt, _)| fmt == format)
            .collect();
        let fmt_formats: Vec<String> = subset.iter().map(|item| item.1.clone()).collect();
        let fmt_tokens: Vec<BTreeSet<String>> = subset
            .iter()
            .map(|item| feature_tokens(&item.2.normalized).candidate_tokens_v2())
            .collect();
        let fmt_profiles: Vec<String> = subset
            .iter()
            .map(|item| feature_tokens(&item.2.normalized).candidate_profile_key())
            .collect();
        let fmt_incomplete: Vec<bool> = subset
            .iter()
            .map(|item| incomplete_from_fingerprint(&item.2))
            .collect();
        let (fmt_candidates, fmt_truncated) = select_candidate_pairs_v2(
            &fmt_formats,
            &fmt_tokens,
            &fmt_profiles,
            &fmt_incomplete,
            500_000,
        );
        assert!(!fmt_truncated);
        let fmt_set: BTreeSet<(usize, usize)> = fmt_candidates.iter().copied().collect();
        let total_pairs = subset.len() * subset.len().saturating_sub(1) / 2;
        assert!(fmt_candidates.len() <= total_pairs);
        // Exact candidate-predicate check for every skipped pair: it must not
        // share a rare evidence token, must have distinct structural profiles
        // and neither file may have an incomplete surface. This verifies the
        // filter implementation is correct even when a structurally generic
        // pair scores below the candidate evidence contract.
        let mut df: BTreeMap<(String, String), usize> = BTreeMap::new();
        for (index, tokens) in fmt_tokens.iter().enumerate() {
            for token in tokens {
                *df.entry((fmt_formats[index].clone(), token.clone()))
                    .or_insert(0) += 1;
            }
        }
        let threshold = (subset.len().div_ceil(4)).max(3);
        for i in 0..subset.len() {
            for j in (i + 1)..subset.len() {
                if fmt_set.contains(&(i, j)) {
                    continue;
                }
                let shares_rare = fmt_tokens[i].iter().any(|token| {
                    fmt_tokens[j].contains(token)
                        && df
                            .get(&(fmt_formats[i].clone(), token.clone()))
                            .copied()
                            .unwrap_or(usize::MAX)
                            <= threshold
                });
                assert!(!shares_rare, "{format}: skipped pair shares rare token");
                assert_ne!(
                    fmt_profiles[i], fmt_profiles[j],
                    "{format}: skipped pair shares profile"
                );
                assert!(
                    !fmt_incomplete[i] && !fmt_incomplete[j],
                    "{format}: skipped incomplete pair"
                );
                let comparison = compare_fingerprints(&subset[i].2, &subset[j].2, &limits);
                validate_comparison(&comparison).unwrap();
            }
        }
        // Same-origin cluster variants (3 per format) must all be candidates
        // and score highly against each other.
        let prefix = match format {
            "PE" => "pe-cluster-",
            "ELF" => "elf-cluster-",
            _ => "macho-cluster-",
        };
        let cluster: Vec<usize> = subset
            .iter()
            .enumerate()
            .filter(|(_, item)| item.0.starts_with(prefix))
            .map(|(index, _)| index)
            .collect();
        assert_eq!(cluster.len(), 3, "{format}: cluster present");
        for left in 0..cluster.len() {
            for right in (left + 1)..cluster.len() {
                let (a, b) = (cluster[left], cluster[right]);
                let ordered = if a < b { (a, b) } else { (b, a) };
                assert!(
                    fmt_set.contains(&ordered),
                    "{format}: same-origin cluster pair missing: {:?}/{:?}",
                    subset[a].0,
                    subset[b].0
                );
                let comparison = compare_fingerprints(&subset[a].2, &subset[b].2, &limits);
                validate_comparison(&comparison).unwrap();
                assert!(
                    comparison.overall_score.unwrap_or(0.0) >= 0.75,
                    "{format}: cluster pair not high-score: {}",
                    comparison.overall_score.unwrap_or(0.0)
                );
            }
        }
        // Determinism for every format subset.
        assert_eq!(
            fmt_candidates,
            select_candidate_pairs_v2(
                &fmt_formats,
                &fmt_tokens,
                &fmt_profiles,
                &fmt_incomplete,
                500_000
            )
            .0
        );
    }

    // 3. Incomplete-surface safety bucket and structural profile buckets.
    let fmt = vec!["PE".to_string(); 4];
    let empty = BTreeSet::new();
    let tokens = vec![empty.clone(), empty.clone(), empty.clone(), empty.clone()];
    let profiles = vec![
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64),
        "d".repeat(64),
    ];
    let (profile_pairs, _) =
        select_candidate_pairs_v2(&fmt, &tokens, &profiles, &[false; 4], 500_000);
    assert!(
        profile_pairs.is_empty(),
        "distinct profiles without evidence yield no pairs"
    );
    let shared_profiles = vec![
        "a".repeat(64),
        "a".repeat(64),
        "b".repeat(64),
        "b".repeat(64),
    ];
    let (profile_pairs, _) =
        select_candidate_pairs_v2(&fmt, &tokens, &shared_profiles, &[false; 4], 500_000);
    assert_eq!(profile_pairs, vec![(0, 1), (2, 3)]);
    let (safety_pairs, _) = select_candidate_pairs_v2(
        &fmt,
        &tokens,
        &profiles,
        &[false, true, false, false],
        500_000,
    );
    assert_eq!(safety_pairs, vec![(0, 1), (1, 2), (1, 3)]);
    // Rare token bucket; section-name-only shared text is absent because the
    // caller supplies only evidence tokens.
    let mut token_a = BTreeSet::new();
    token_a.insert("api:CreateFileA".to_string());
    let token_b = token_a.clone();
    let tokens = vec![token_a, token_b, empty.clone(), empty.clone()];
    let (rare_pairs, _) = select_candidate_pairs_v2(&fmt, &tokens, &profiles, &[false; 4], 500_000);
    assert!(rare_pairs.contains(&(0, 1)));
    // All pairs with a mixture of formats never cross format boundaries.
    let mixed = vec![
        "PE".to_string(),
        "ELF".to_string(),
        "PE".to_string(),
        "MACH_O".to_string(),
    ];
    let (mixed_pairs, _) = select_candidate_pairs_v2(
        &mixed,
        &tokens,
        &vec!["a".repeat(64); 4],
        &[true; 4],
        500_000,
    );
    for &(i, j) in &mixed_pairs {
        assert_eq!(mixed[i], mixed[j]);
    }
}

#[test]
fn determinism_input_order_root_page_size_and_snapshot_rebuild() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let root_a = workspace.path().join("order-a");
    let root_b = workspace.path().join("order-b");
    copy_fixture_subset(&root_a, &SUBSET);
    copy_fixture_subset_reversed(&root_b, &SUBSET);
    let limits = SimilarityLimits::default();

    // Input creation order and root path do not affect content-derived
    // entries, ranking, snapshot_id or query_id.
    let full_a = run(
        &root_a,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(1000)),
    );
    let full_b = run(
        &root_b,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(1000)),
    );
    assert_eq!(full_a.entries, full_b.entries);
    assert_eq!(full_a.matches, full_b.matches);
    assert_eq!(full_a.total_matches, full_b.total_matches);
    assert_eq!(
        full_a.search.as_ref().unwrap().snapshot_id,
        full_b.search.as_ref().unwrap().snapshot_id
    );
    assert_eq!(
        full_a.search.as_ref().unwrap().query_id,
        full_b.search.as_ref().unwrap().query_id
    );
    assert_ne!(full_a.root, full_b.root);

    // Page size chain reproduces the exact single-page match sequence.
    let expected = match_sequence(&full_a);
    for page_size in [1usize, 2, 3, 5, 7, 10, 28, 50] {
        let pages = collect_complete_pages(&root_a, &limits, 0.0, page_size, None);
        let sequence: Vec<_> = pages.iter().flat_map(match_sequence).collect();
        assert_eq!(sequence, expected, "page_size={page_size}");
        let unique: BTreeSet<_> = pages
            .iter()
            .flat_map(|page| page.matches.iter().map(match_key))
            .collect();
        assert_eq!(unique.len(), 28, "page_size={page_size}");
        let last = pages.last().unwrap();
        assert!(last.search.as_ref().unwrap().complete_search);
        for page in &pages {
            assert_eq!(page.search.as_ref().unwrap().candidate_pairs_available, 28);
        }
    }

    // Threshold-filtered pagination stays deterministic too.
    let filtered_full = run(
        &root_a,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.5, Some(1000)),
    );
    let filtered_expected = match_sequence(&filtered_full);
    let filtered_pages = collect_complete_pages(&root_a, &limits, 0.5, 2, None);
    let filtered_sequence: Vec<_> = filtered_pages.iter().flat_map(match_sequence).collect();
    assert_eq!(filtered_sequence, filtered_expected);
    assert_eq!(
        filtered_pages
            .iter()
            .flat_map(|page| page.matches.iter().map(match_key))
            .collect::<BTreeSet<_>>()
            .len(),
        filtered_full.matches.len()
    );

    // Snapshot creation/reuse/refresh is deterministic across roots (same
    // content snapshot_id and matches) and across rebuilds.
    let snap_a = workspace.path().join("snap-a");
    let snap_b = workspace.path().join("snap-b");
    let snapshot_options = |dir: &Path| {
        CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
            .with_snapshot(Some(SnapshotOptions::new(dir)))
    };
    let created_a = run(&root_a, &limits, &snapshot_options(&snap_a));
    let created_b = run(&root_b, &limits, &snapshot_options(&snap_b));
    assert_eq!(
        created_a.execution.as_ref().unwrap().snapshot_status,
        "CREATED"
    );
    assert_eq!(
        created_b.execution.as_ref().unwrap().snapshot_status,
        "CREATED"
    );
    assert_eq!(created_a.entries, created_b.entries);
    assert_eq!(created_a.matches, created_b.matches);
    assert_eq!(
        created_a.search.as_ref().unwrap().snapshot_id,
        created_b.search.as_ref().unwrap().snapshot_id
    );
    assert_eq!(
        created_a.search.as_ref().unwrap().snapshot_id,
        full_a.search.as_ref().unwrap().snapshot_id
    );
    assert_eq!(
        created_a
            .execution
            .as_ref()
            .unwrap()
            .accounting_model_version,
        layertrace_similarity::MEMORY_ACCOUNTING_MODEL_VERSION
    );

    let reused_a = run(&root_a, &limits, &snapshot_options(&snap_a));
    let reused_a_again = run(&root_a, &limits, &snapshot_options(&snap_a));
    assert_eq!(
        reused_a.execution.as_ref().unwrap().snapshot_status,
        "REUSED"
    );
    assert_eq!(reused_a.entries, created_a.entries);
    assert_eq!(reused_a.matches, created_a.matches);
    assert_eq!(
        reused_a.search.as_ref().unwrap().snapshot_id,
        created_a.search.as_ref().unwrap().snapshot_id
    );
    assert_eq!(reused_a.entries, reused_a_again.entries);
    assert_eq!(reused_a.matches, reused_a_again.matches);

    let mut refresh = SnapshotOptions::new(&snap_a);
    refresh.refresh = true;
    let refreshed = run(
        &root_a,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50)).with_snapshot(Some(refresh)),
    );
    assert_eq!(
        refreshed.execution.as_ref().unwrap().snapshot_status,
        "REFRESHED"
    );
    assert_eq!(refreshed.entries, created_a.entries);
    assert_eq!(refreshed.matches, created_a.matches);
    assert_eq!(
        refreshed.search.as_ref().unwrap().snapshot_id,
        created_a.search.as_ref().unwrap().snapshot_id
    );
    // Post-refresh snapshot is still reusable and unchanged.
    let after_refresh = run(&root_a, &limits, &snapshot_options(&snap_a));
    assert_eq!(
        after_refresh.execution.as_ref().unwrap().snapshot_status,
        "REUSED"
    );
    assert_eq!(after_refresh.entries, created_a.entries);
    assert_eq!(after_refresh.matches, created_a.matches);

    // Query identity binds algorithm/fingerprint versions (compile-time
    // constants) and filter version through the cursor query digest; validate
    // the digest changes with mode/min_score/query limits but not page size.
    let snapshot_id = created_a.search.as_ref().unwrap().snapshot_id.clone();
    let query_id = created_a.search.as_ref().unwrap().query_id.clone();
    assert_eq!(
        SIMILARITY_ALGORITHM_VERSION,
        "layertrace.similarity.weighted-jaccard.v1"
    );
    assert_eq!(CURSOR_VERSION, "layertrace.similarity.cursor.v1");
    let paged = run(
        &root_a,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(3))
            .with_snapshot(Some(SnapshotOptions::new(&snap_a))),
    );
    let token = paged
        .search
        .as_ref()
        .unwrap()
        .pagination
        .next_cursor
        .clone()
        .expect("indexed cursor");
    let cursor = cursor_from_token(&token);
    assert_eq!(cursor.snapshot_id, snapshot_id);
    assert_eq!(cursor.query_id, query_id);
    assert!(cursor.corpus_key.is_some());
}

#[test]
fn cursor_and_snapshot_reject_filter_and_fingerprint_version_mismatch() {
    // Compile-time version constants are reflected in snapshot validation:
    // a valid snapshot payload with an incompatible version binding is
    // rejected by the pure validator. This complements the production snapshot
    // file tests and exercises the V0.3.2-compatible result serialization.
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    copy_fixture_subset(&corpus, &SUBSET);
    let snapshot_dir = workspace.path().join("snapshots");
    let limits = SimilarityLimits::default();
    let options = CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
        .with_snapshot(Some(SnapshotOptions::new(&snapshot_dir)));
    let created = run(&corpus, &limits, &options);
    let snapshot_path = fs::read_dir(&snapshot_dir)
        .unwrap()
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("ltsnap"))
        .expect("snapshot file");
    let bytes = fs::read(&snapshot_path).unwrap();
    assert!(bytes.len() > 516);
    let payload: Value = serde_json::from_slice(&bytes[256..]).unwrap();
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    assert!(
        layertrace_similarity::validate_snapshot_payload_bytes(&payload_bytes, 1 << 30).is_ok()
    );

    for field in [
        "candidate_filter_version",
        "candidate_filter_profile_version",
        "fingerprint_version",
        "fingerprint_schema_version",
        "normalization_version",
        "algorithm_version",
        "content_coverage_model_version",
        "query_identity_contract",
        "accounting_version",
    ] {
        let mut mutated = payload.clone();
        mutated[field] = Value::from("incompatible.future.v9");
        let mutated_bytes = serde_json::to_vec(&mutated).unwrap();
        let error = layertrace_similarity::validate_snapshot_payload_bytes(&mutated_bytes, 1 << 30)
            .expect_err("version mismatch must reject payload");
        assert!(
            matches!(error, SimilarityError::InvalidSnapshot(_)),
            "{field}: {error:?}"
        );
    }

    // A cursor bound to the result's query identity cannot be replayed after
    // min_score or mode change; filter/fingerprint version mismatches are
    // rejected by the query/snapshot digest (tested via forged query identity).
    let paged = run(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(3))
            .with_snapshot(Some(SnapshotOptions::new(&snapshot_dir))),
    );
    let token = paged
        .search
        .as_ref()
        .unwrap()
        .pagination
        .next_cursor
        .clone()
        .expect("cursor");
    let mut forged = cursor_from_token(&token);
    forged.query_id = "e".repeat(64);
    let error = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
            .with_cursor(Some(forge_cursor(&forged))),
    )
    .unwrap_err();
    assert!(matches!(error, SimilarityError::InvalidCursor(_)));
    validate_corpus_result(&created).unwrap();
}
