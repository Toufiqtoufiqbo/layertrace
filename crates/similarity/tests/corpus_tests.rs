mod support;

use std::fs;
use std::path::{Path, PathBuf};

use layertrace_similarity::synthetic::{elf_baseline, macho_baseline, pe_baseline};
use layertrace_similarity::{
    CorpusSearchResult, SimilarityError, SimilarityLimits, build_corpus_graph, search_corpus,
    validate_corpus_result,
};
use support::*;

fn write_file(directory: &Path, name: &str, bytes: &[u8]) {
    fs::write(directory.join(name), bytes).expect("write fixture");
}

fn build_corpus_directory(root: &Path, reverse_creation: bool) {
    fs::create_dir_all(root).expect("create corpus dir");
    let (baseline_bytes, metadata_bytes) = metadata_only_pe();
    let similar_bytes = similar_sections_pe().1;
    let unrelated_bytes = unrelated_pe().1;
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("a-baseline.exe", baseline_bytes),
        ("b-metadata.exe", metadata_bytes),
        ("c-similar.exe", similar_bytes),
        ("d-unrelated.exe", unrelated_bytes),
        ("e-elf.elf", elf_baseline(2)),
        ("f-macho.macho", macho_baseline(3)),
        ("x-random.bin", random_bytes()),
        ("y-corrupt.exe", corrupt_pe_truncated()),
        (
            "z-notes.txt",
            b"plain text note, not an executable".to_vec(),
        ),
    ];
    let mut order: Vec<usize> = (0..files.len()).collect();
    if reverse_creation {
        order.reverse();
    }
    for index in order {
        write_file(root, files[index].0, &files[index].1);
    }
}

fn file_hashes(root: &Path) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = fs::read_dir(root)
        .expect("read dir")
        .map(|entry| {
            let entry = entry.expect("entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            let bytes = fs::read(entry.path()).expect("read file");
            (name, layertrace_core::sha256_hex(&bytes))
        })
        .collect();
    entries.sort();
    entries
}

#[test]
fn corpus_search_indexes_filters_ranks_and_explains() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("corpus");
    build_corpus_directory(&corpus, false);
    let before = file_hashes(&corpus);

    let result = search_corpus(&corpus, &limits(), 0.5, Some(10)).expect("corpus search");
    validate_corpus_result(&result).expect("corpus result validates");
    assert_eq!(result.entries.len(), 6);
    assert_eq!(result.skipped_count, 3);
    assert_eq!(result.skipped_sample.len(), 3);
    assert!(
        result
            .skipped_sample
            .iter()
            .any(|entry| entry.path == "x-random.bin" && entry.reason == "UNSUPPORTED_FORMAT")
    );
    assert!(
        result
            .skipped_sample
            .iter()
            .any(|entry| entry.path == "y-corrupt.exe" && entry.reason == "MALFORMED_BINARY")
    );
    assert!(
        result
            .skipped_sample
            .iter()
            .any(|entry| entry.path == "z-notes.txt" && entry.reason == "UNSUPPORTED_FORMAT")
    );
    let entry_paths: Vec<&str> = result
        .entries
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    let mut sorted_paths = entry_paths.clone();
    sorted_paths.sort();
    assert_eq!(entry_paths, sorted_paths);
    assert!(
        result
            .entries
            .iter()
            .all(|entry| entry.format == "PE" || entry.format == "ELF" || entry.format == "MACH_O")
    );
    assert!(!result.pairs_truncated);
    assert_eq!(result.pairs_evaluated, result.candidate_pairs);
    assert!(result.candidate_pairs >= 1);
    assert_eq!(result.matches.len(), 3);
    assert_eq!(result.total_matches, 3);
    assert!(!result.matches_truncated);
    assert_eq!(result.matches[0].rank, 1);
    assert_eq!(result.matches[1].rank, 2);
    assert_eq!(result.matches[2].rank, 3);

    let top = &result.matches[0].comparison;
    assert_eq!(top.artifact_a.path, "a-baseline.exe");
    assert_eq!(top.artifact_b.path, "b-metadata.exe");
    assert!(!top.exact_identity.identical);
    assert_eq!(top.overall_score, Some(1.0));
    assert!(
        top.raw_field_differences
            .iter()
            .any(|field| field == "raw.file_metadata.pe_timestamp")
    );
    assert_eq!(
        result.matches[1].comparison.overall_score,
        result.matches[2].comparison.overall_score
    );
    assert!(
        result
            .matches
            .iter()
            .all(|matched| matched.comparison.overall_score.unwrap_or(0.0) >= result.min_score)
    );

    // Threshold and result limit.
    let strict = search_corpus(&corpus, &limits(), 0.999, Some(10)).expect("strict search");
    assert_eq!(strict.total_matches, 1);
    assert_eq!(strict.matches.len(), 1);
    assert_eq!(strict.matches[0].comparison.overall_score, Some(1.0));

    let limited = search_corpus(&corpus, &limits(), 0.0, Some(2)).expect("limited search");
    assert_eq!(limited.matches.len(), 2);
    assert_eq!(limited.total_matches, 6);
    assert!(limited.total_matches > limited.matches.len());
    assert!(limited.matches_truncated);
    assert_eq!(limited.matches[0].rank, 1);
    assert_eq!(limited.matches[1].rank, 2);

    // Explanation bounds.
    let bounded_limits = SimilarityLimits {
        max_explanation_features: 3,
        ..Default::default()
    };
    let bounded = search_corpus(&corpus, &bounded_limits, 0.5, Some(10)).expect("bounded");
    for matched in &bounded.matches {
        assert!(matched.comparison.shared_features.len() <= 3);
        assert!(matched.comparison.different_features.len() <= 3);
        for component in &matched.comparison.components {
            assert!(component.shared_features.len() <= 3);
            assert!(component.different_features.len() <= 3);
        }
    }

    // Search never modifies corpus source files.
    assert_eq!(before, file_hashes(&corpus));
}

#[test]
fn corpus_is_order_independent_and_deterministic() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let first_dir = workspace.path().join("first");
    let second_dir = workspace.path().join("second");
    build_corpus_directory(&first_dir, false);
    build_corpus_directory(&second_dir, true);

    let first = search_corpus(&first_dir, &limits(), 0.5, Some(10)).expect("first");
    let second = search_corpus(&second_dir, &limits(), 0.5, Some(10)).expect("second");
    assert_eq!(first.entries, second.entries);
    assert_eq!(first.skipped_sample, second.skipped_sample);
    assert_eq!(first.skipped_count, second.skipped_count);
    assert_eq!(first.candidate_pairs, second.candidate_pairs);
    assert_eq!(first.total_matches, second.total_matches);
    assert_eq!(first.matches.len(), second.matches.len());
    for (left, right) in first.matches.iter().zip(second.matches.iter()) {
        assert_eq!(left.rank, right.rank);
        assert_eq!(left.comparison, right.comparison);
    }

    let third = search_corpus(&first_dir, &limits(), 0.5, Some(10)).expect("repeat");
    assert_eq!(first, third);

    let first_graph = build_corpus_graph(
        &first,
        &layertrace_investigation_graph::GraphLimits::default(),
    )
    .expect("first graph");
    let second_graph = build_corpus_graph(
        &second,
        &layertrace_investigation_graph::GraphLimits::default(),
    )
    .expect("second graph");
    assert_eq!(first_graph, second_graph);
    assert_eq!(first_graph.graph_id, second_graph.graph_id);
}

#[test]
fn corpus_respects_file_total_pair_result_and_timeout_limits() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("limits");
    fs::create_dir_all(&corpus).expect("dir");
    let baseline = pe_baseline(1);
    for index in 0..6 {
        write_file(&corpus, &format!("sample-{index}.exe"), &baseline);
    }

    let max_files = SimilarityLimits {
        max_files: 2,
        ..Default::default()
    };
    let error =
        search_corpus(&corpus, &max_files, 0.0, Some(10)).expect_err("max_files must be enforced");
    assert!(matches!(error, SimilarityError::LimitExceeded { .. }));
    assert_eq!(error.code(), "LIMIT_EXCEEDED");

    let max_total = SimilarityLimits {
        max_file_size: 8192,
        max_total_bytes: 8192,
        ..Default::default()
    };
    let error = search_corpus(&corpus, &max_total, 0.0, Some(10))
        .expect_err("max_total_bytes must be enforced");
    assert!(matches!(error, SimilarityError::LimitExceeded { .. }));

    let candidate_cap = SimilarityLimits {
        max_candidate_pairs: 1,
        ..Default::default()
    };
    let result = search_corpus(&corpus, &candidate_cap, 0.0, Some(10)).expect("capped search");
    validate_corpus_result(&result).expect("capped result validates");
    assert_eq!(result.candidate_pairs, 1);
    assert_eq!(result.pairs_evaluated, 1);
    assert!(result.pairs_truncated);

    let result = search_corpus(&corpus, &limits(), 0.0, Some(100_000)).expect("clamped results");
    assert_eq!(
        result.limits.max_results,
        SimilarityLimits::HARD_MAX_RESULTS
    );
    assert!(result.matches.len() <= result.limits.max_results);
    assert!(result.total_matches >= result.matches.len());

    let tiny_timeout = SimilarityLimits {
        timeout_ms: 1,
        ..Default::default()
    };
    let error =
        search_corpus(&corpus, &tiny_timeout, 0.0, Some(10)).expect_err("timeout must be enforced");
    assert!(
        matches!(error, SimilarityError::Timeout { .. }),
        "{error:?}"
    );
    assert_eq!(error.code(), "TIMEOUT");
}

#[test]
fn corpus_rejects_invalid_inputs_cleanly() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let file = workspace.path().join("single.exe");
    write_file(workspace.path(), "single.exe", &pe_baseline(1));
    let error = search_corpus(&file, &limits(), 0.5, Some(10)).expect_err("not a directory");
    assert!(matches!(error, SimilarityError::UnsupportedFormat { .. }));
    let missing = workspace.path().join("missing");
    let error = search_corpus(&missing, &limits(), 0.5, Some(10)).expect_err("missing dir");
    assert!(matches!(error, SimilarityError::Io { .. }));
    let error =
        search_corpus(workspace.path(), &limits(), f64::NAN, Some(10)).expect_err("nan threshold");
    assert!(matches!(error, SimilarityError::InvalidResult(_)));

    // Empty directory returns an empty, valid result.
    let empty = workspace.path().join("empty");
    fs::create_dir_all(&empty).expect("empty dir");
    let result: CorpusSearchResult =
        search_corpus(&empty, &limits(), 0.5, Some(10)).expect("empty corpus");
    validate_corpus_result(&result).expect("empty valid");
    assert!(result.entries.is_empty());
    assert!(result.matches.is_empty());
    assert_eq!(result.total_matches, 0);
}

#[test]
fn corpus_skips_oversized_files_and_walk_depth_errors() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let corpus = workspace.path().join("skips");
    fs::create_dir_all(&corpus).expect("dir");
    write_file(&corpus, "small.exe", &tiny_valid_pe());
    write_file(&corpus, "large.exe", &pe_baseline(1));
    let limits = SimilarityLimits {
        max_file_size: 1024,
        ..Default::default()
    };
    let result = search_corpus(&corpus, &limits, 0.0, Some(10)).expect("search with skip");
    assert_eq!(result.entries.len(), 1);
    assert_eq!(result.skipped_count, 1);
    assert!(
        result
            .skipped_sample
            .iter()
            .any(|entry| entry.path == "large.exe" && entry.reason == "FILE_TOO_LARGE")
    );

    let nested = workspace.path().join("nested");
    fs::create_dir_all(nested.join("a/b/c")).expect("nested dirs");
    write_file(&nested.join("a/b/c"), "deep.exe", &tiny_valid_pe());
    let shallow = SimilarityLimits {
        walk_depth: 1,
        ..Default::default()
    };
    let error = search_corpus(&nested, &shallow, 0.0, Some(10)).expect_err("depth limit");
    assert!(matches!(error, SimilarityError::LimitExceeded { .. }));
}

#[allow(dead_code)]
fn _pathbuf_marker(_: PathBuf) {}
