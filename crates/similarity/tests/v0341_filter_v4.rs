//! V0.3.4.1 candidate-filter v4 regression tests for Findings F-01/F-02/F-05.

use std::collections::BTreeSet;

use layertrace_similarity::{
    CANDIDATE_FILTER_VERSION, CORPUS_SCHEMA_VERSION, CorpusSearchOptions, CorpusSearchResult,
    DEFAULT_CANDIDATE_WORK_BUDGET, SearchMode, SimilarityError, SimilarityLimits, SnapshotOptions,
    search_corpus_page, select_candidate_pairs_v2, select_candidate_pairs_v3,
    select_candidate_pairs_v4, select_candidate_pairs_v4_with_work_budget,
    synthetic::{SyntheticPeSpec, build_pe},
    validate_corpus_result,
};

fn tokens(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

#[test]
fn f02_case_a_1001_files_low_jaccard_is_not_falsely_truncated() {
    let n = 1001usize;
    let formats = vec!["PE".to_string(); n];
    let profiles: Vec<String> = (0..n).map(|index| format!("p{index}")).collect();
    let incomplete = vec![false; n];
    let token_sets: Vec<BTreeSet<String>> = (0..n)
        .map(|index| {
            let mut set = BTreeSet::new();
            set.insert("api:common".to_string());
            for k in 0..10 {
                set.insert(format!("uniq:{index}:{k}"));
            }
            set
        })
        .collect();

    let (v2_pairs, v2_truncated) =
        select_candidate_pairs_v2(&formats, &token_sets, &profiles, &incomplete, 500_000);
    assert!(v2_pairs.is_empty());
    assert!(!v2_truncated);

    let outcome = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 500_000);
    assert!(outcome.pairs.is_empty(), "no pair reaches Jaccard >= 1/4");
    assert!(
        !outcome.candidate_cap_truncated,
        "intermediate overlap volume must not look like candidate-cap truncation"
    );
    assert!(!outcome.work_budget_exhausted);
    assert!(!outcome.deadline_exceeded);
    assert!(outcome.work_units <= DEFAULT_CANDIDATE_WORK_BUDGET);
    assert!(
        outcome.work_units >= 500_000,
        "overlap increments were actually counted"
    );

    let repeat = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 500_000);
    assert_eq!(outcome, repeat);
}

#[test]
fn f02_case_b_32_identical_cap_495_returns_495_and_reports_cap_truncation() {
    let n = 32usize;
    let formats = vec!["PE".to_string(); n];
    let profiles: Vec<String> = (0..n).map(|index| format!("p{index}")).collect();
    let incomplete = vec![false; n];
    let common: Vec<String> = (0..8).map(|index| format!("t{index}")).collect();
    let common_refs: Vec<&str> = common.iter().map(String::as_str).collect();
    let token_sets = vec![tokens(&common_refs); n];

    let capped = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 495);
    assert_eq!(
        capped.pairs.len(),
        495,
        "must return the 495 storable eligible pairs"
    );
    assert!(capped.candidate_cap_truncated);
    assert!(!capped.work_budget_exhausted);
    assert!(!capped.deadline_exceeded);
    assert!(capped.pairs.windows(2).all(|window| window[0] < window[1]));
    assert!(capped.pairs.iter().all(|(i, j)| i < j && *j < n));
    let repeat = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 495);
    assert_eq!(capped, repeat);

    let exact = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 496);
    assert_eq!(exact.pairs.len(), 496);
    assert!(!exact.candidate_cap_truncated);
    assert!(capped.pairs.iter().all(|pair| exact.pairs.contains(pair)));

    let larger = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 497);
    assert_eq!(larger.pairs.len(), 496);
    assert!(!larger.candidate_cap_truncated);
}

#[test]
fn f05_case_c_6_files_profiles_cap14_returns_two_profile_pairs_without_partial() {
    let formats = vec!["PE".to_string(); 6];
    let profiles = ["p0", "p1", "p2", "p3", "p0", "p1"]
        .iter()
        .map(|value| (*value).to_string())
        .collect::<Vec<_>>();
    let incomplete = vec![false; 6];
    let token_sets: Vec<BTreeSet<String>> = (0..6)
        .map(|index| {
            let mut set = BTreeSet::new();
            set.insert("api:common".to_string());
            for k in 0..5 {
                set.insert(format!("uniq:{index}:{k}"));
            }
            set
        })
        .collect();

    let legacy_v3 = select_candidate_pairs_v3(&formats, &token_sets, &profiles, &incomplete, 14);
    assert_eq!(legacy_v3.0, vec![(0, 4), (1, 5)]);
    assert!(
        legacy_v3.1,
        "historical v3 exhibited the intermediate-map false truncation"
    );

    let outcome = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 14);
    assert_eq!(outcome.pairs, vec![(0, 4), (1, 5)]);
    assert!(
        !outcome.candidate_cap_truncated,
        "two eligible/deduplicated profile pairs do not exceed cap 14"
    );
    assert!(!outcome.work_budget_exhausted);
    assert!(!outcome.deadline_exceeded);
    let repeat = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 14);
    assert_eq!(outcome, repeat);
}

#[test]
fn f02_case_d_exact_cap_and_deterministic_overflow_selection() {
    let formats = vec!["PE".to_string(); 6];
    let profiles: Vec<String> = (0..6).map(|index| format!("p{index}")).collect();
    let incomplete = vec![false; 6];
    let common: Vec<String> = (0..8).map(|index| format!("t{index}")).collect();
    let common_refs: Vec<&str> = common.iter().map(String::as_str).collect();
    let token_sets = vec![tokens(&common_refs); 6];

    // All C(6,2)=15 pairs qualify by Jaccard.
    let exact = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 15);
    assert_eq!(exact.pairs.len(), 15);
    assert!(
        !exact.candidate_cap_truncated,
        "exact cap is not truncation"
    );

    let capped = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 14);
    assert_eq!(capped.pairs.len(), 14);
    assert!(capped.candidate_cap_truncated);
    let expected: Vec<(usize, usize)> = vec![
        (0, 1),
        (0, 2),
        (0, 3),
        (0, 4),
        (0, 5),
        (1, 2),
        (1, 3),
        (1, 4),
        (1, 5),
        (2, 3),
        (2, 4),
        (2, 5),
        (3, 4),
        (3, 5),
    ];
    assert_eq!(
        capped.pairs, expected,
        "lexicographically first deterministic cap slice"
    );
    let repeat = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 14);
    assert_eq!(capped, repeat);
}

#[test]
fn v4_union_deduplicates_cross_channel_pairs_and_restricts_format() {
    let formats = vec!["PE".to_string(), "PE".to_string(), "ELF".to_string()];
    let token_sets = vec![
        tokens(&["api:shared", "desc:x"]),
        tokens(&["api:shared", "desc:y"]),
        tokens(&["api:shared", "desc:z"]),
    ];
    let profiles = vec!["same".to_string(), "same".to_string(), "same".to_string()];
    let incomplete = vec![false; 3];
    let outcome = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 100);
    assert_eq!(outcome.pairs, vec![(0, 1)]);
    assert!(!outcome.candidate_cap_truncated);
    assert!(!outcome.work_budget_exhausted);
}

#[test]
fn f01_work_budget_exhaustion_is_explicit_and_never_candidate_truncation() {
    let formats = vec!["PE".to_string(); 4];
    let profiles: Vec<String> = (0..4).map(|index| format!("p{index}")).collect();
    let incomplete = vec![false; 4];
    let common = tokens(&["a", "b", "c", "d"]);
    let token_sets = vec![common; 4];

    let tiny = select_candidate_pairs_v4_with_work_budget(
        &formats,
        &token_sets,
        &profiles,
        &incomplete,
        100,
        1,
    );
    assert!(tiny.work_budget_exhausted);
    assert!(!tiny.candidate_cap_truncated);
    assert!(!tiny.deadline_exceeded);
    assert!(tiny.work_units <= 1);
    assert!(tiny.pairs.is_empty());

    let partial = select_candidate_pairs_v4_with_work_budget(
        &formats,
        &token_sets,
        &profiles,
        &incomplete,
        100,
        20,
    );
    assert!(partial.work_budget_exhausted);
    assert!(!partial.candidate_cap_truncated);
    assert!(!partial.deadline_exceeded);
    assert!(partial.work_units <= 20);
    let repeat = select_candidate_pairs_v4_with_work_budget(
        &formats,
        &token_sets,
        &profiles,
        &incomplete,
        100,
        20,
    );
    assert_eq!(partial, repeat);
}

#[test]
fn f06_candidate_basis_filter_identity_and_exhaustive_metadata() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    std::fs::create_dir_all(&corpus).expect("mkdir");
    for index in 0..3u64 {
        let bytes = build_pe(&SyntheticPeSpec::baseline(200 + index));
        std::fs::write(corpus.join(format!("file-{index}.exe")), bytes).expect("write");
    }
    let limits = SimilarityLimits::default();
    let indexed = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50)),
    )
    .expect("indexed");
    validate_corpus_result(&indexed).expect("indexed valid");
    let env = indexed.search.as_ref().expect("envelope");
    assert_eq!(env.candidate_basis, "INDEXED_V4_EVIDENCE_BLOCKS");
    assert_eq!(env.candidate_filter_version, CANDIDATE_FILTER_VERSION);
    assert_eq!(env.exhaustive_search, Some(false));
    assert_eq!(env.candidate_work_budget, DEFAULT_CANDIDATE_WORK_BUDGET);
    assert!(env.candidate_work_units > 0);
    assert!(env.candidate_work_units <= env.candidate_work_budget);
    assert!(!env.candidate_work_budget_exhausted);

    let complete = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(50)),
    )
    .expect("complete");
    validate_corpus_result(&complete).expect("complete valid");
    let cenv = complete.search.as_ref().expect("envelope");
    assert_eq!(cenv.candidate_basis, "ALL_SAME_FORMAT_PAIRS");
    assert_eq!(
        cenv.candidate_filter_version,
        "layertrace.candidate-filter.complete.v1"
    );
    assert_eq!(cenv.complete_search, true);
    assert_eq!(cenv.exhaustive_search, Some(true));
    assert_eq!(cenv.candidate_work_units, 0);

    // Historical result compatibility: v3 filter version with its v2-era
    // basis label validates unchanged. Mismatched new basis/v3 is rejected.
    let mut historical = serde_json::to_value(&indexed).expect("serialize indexed");
    historical["search"]["candidate_filter_version"] =
        serde_json::Value::from("layertrace.candidate-filter.v3");
    historical["search"]["candidate_basis"] = serde_json::Value::from("INDEXED_V2_EVIDENCE_BLOCKS");
    historical["search"]["exhaustive_search"] = serde_json::Value::Null;
    historical["search"]["candidate_work_budget"] = serde_json::Value::from(0);
    historical["search"]["candidate_work_units"] = serde_json::Value::from(0);
    let historical_doc: CorpusSearchResult =
        serde_json::from_value(historical).expect("historical shape deserializes");
    validate_corpus_result(&historical_doc).expect("v3/v2-basis result remains valid");

    let mut invalid = serde_json::to_value(&indexed).expect("serialize indexed");
    invalid["search"]["candidate_filter_version"] =
        serde_json::Value::from("layertrace.candidate-filter.v3");
    invalid["search"]["candidate_basis"] = serde_json::Value::from("INDEXED_V4_EVIDENCE_BLOCKS");
    let invalid_doc: CorpusSearchResult =
        serde_json::from_value(invalid).expect("shape deserializes");
    assert!(
        validate_corpus_result(&invalid_doc).is_err(),
        "v3 with v4 basis must reject"
    );
    assert_eq!(CORPUS_SCHEMA_VERSION, "layertrace.similarity.corpus.v1");
}

#[test]
fn f03_memory_budget_reserves_candidate_bound_upfront_and_releases_cleanly() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    std::fs::create_dir_all(&corpus).expect("mkdir");
    for index in 0..4u64 {
        let spec = SyntheticPeSpec::baseline(100 + index);
        let bytes = build_pe(&spec);
        std::fs::write(corpus.join(format!("variant-{index}.exe")), bytes).expect("write fixture");
    }
    let limits = SimilarityLimits::default();
    let snapshot_dir = workspace.path().join("snapshots");

    // Small budget is rejected explicitly at the candidate work reservation
    // (which now includes the conservative candidate-pair bound) before any
    // candidate set / snapshot allocation.
    let tight = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
            .with_snapshot(Some(SnapshotOptions::new(&snapshot_dir)))
            .with_memory_budget(Some(50_000)),
    )
    .expect_err("tight budget must fail explicitly");
    assert!(
        matches!(tight, SimilarityError::MemoryBudgetExceeded { .. }),
        "expected MemoryBudgetExceeded, got {tight:?}"
    );
    let leftover: Vec<_> = std::fs::read_dir(&snapshot_dir)
        .map(|entries| entries.filter_map(|entry| entry.ok()).collect())
        .unwrap_or_default();
    assert!(
        leftover.is_empty(),
        "failed budget run must leave no snapshot/temp file"
    );

    // A generous budget succeeds and reports accounted peak <= budget, then a
    // reused run succeeds with the same snapshot.
    let generous = 64 * 1024 * 1024u64;
    let created = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
            .with_snapshot(Some(SnapshotOptions::new(&snapshot_dir)))
            .with_memory_budget(Some(generous)),
    )
    .expect("generous budget run");
    let created_exec = created.execution.as_ref().expect("execution metadata");
    assert_eq!(created_exec.snapshot_status, "CREATED");
    assert!(created_exec.memory_peak_accounted_bytes <= generous);
    assert!(created_exec.memory_budget_bytes == generous);
    let env = created.search.as_ref().expect("search envelope");
    assert_eq!(env.candidate_work_budget, DEFAULT_CANDIDATE_WORK_BUDGET);
    assert!(env.candidate_work_units <= env.candidate_work_budget);
    assert!(!env.candidate_work_budget_exhausted);

    let reused = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
            .with_snapshot(Some(SnapshotOptions::new(&snapshot_dir)))
            .with_memory_budget(Some(generous)),
    )
    .expect("reused budget run");
    let reused_exec = reused.execution.as_ref().expect("execution metadata");
    assert_eq!(reused_exec.snapshot_status, "REUSED");
    assert!(reused_exec.memory_peak_accounted_bytes <= generous);

    // Accounted peak did not regress into unaccounted growth: a budget equal
    // to the measured accounted peak must still succeed for the reused path.
    let exact_budget = reused_exec.memory_peak_accounted_bytes;
    let exact = search_corpus_page(
        &corpus,
        &limits,
        &CorpusSearchOptions::new(SearchMode::Indexed, 0.0, Some(50))
            .with_snapshot(Some(SnapshotOptions::new(&snapshot_dir)))
            .with_memory_budget(Some(exact_budget)),
    )
    .expect("budget equal to accounted peak succeeds");
    assert_eq!(exact.execution.expect("exec").snapshot_status, "REUSED");
}
