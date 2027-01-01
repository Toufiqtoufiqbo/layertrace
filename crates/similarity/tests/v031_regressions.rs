//! V0.3.1 regression tests for defects proven by the independent evaluation.
//!
//! Defect 1: files with zero sections and no imports/exports/content chunks
//! had an empty candidate-token set, so candidate filtering could never pair
//! them even when their structural comparison score was 1.0.
//!
//! Defect 2 (testability gap): candidate pair selection was embedded only in
//! filesystem search; `select_candidate_pairs` exposes the pure deterministic
//! filter for direct regression and fuzz coverage (cap and format behavior).

use std::collections::BTreeSet;
use std::fs;

use layertrace_similarity::similarity::feature_tokens;
use layertrace_similarity::synthetic::{SyntheticPeSpec, build_pe};
use layertrace_similarity::{
    SimilarityLimits, compare_fingerprints, fingerprint_bytes, search_corpus,
    select_candidate_pairs, validate_comparison, validate_corpus_result,
};

fn zero_section_pe(timestamp: u32) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.timestamp = timestamp;
    spec.sections = Vec::new();
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    build_pe(&spec)
}

#[test]
fn zero_section_pe_pair_has_fallback_candidate_tokens_and_is_found() {
    let limits = SimilarityLimits::default();
    let left_bytes = zero_section_pe(1);
    let right_bytes = zero_section_pe(2);
    let left = fingerprint_bytes(&left_bytes, "zero-a.exe", &limits).expect("left fp");
    let right = fingerprint_bytes(&right_bytes, "zero-b.exe", &limits).expect("right fp");
    let left_tokens = feature_tokens(&left.normalized).candidate_tokens();
    let right_tokens = feature_tokens(&right.normalized).candidate_tokens();
    assert!(
        !left_tokens.is_empty(),
        "empty-surface fallback must add tokens"
    );
    assert!(
        !right_tokens.is_empty(),
        "empty-surface fallback must add tokens"
    );
    assert!(
        left_tokens.intersection(&right_tokens).next().is_some(),
        "two zero-section binaries must share at least one candidate token"
    );

    let comparison = compare_fingerprints(&left, &right, &limits);
    validate_comparison(&comparison).expect("comparison validates");
    assert!(!comparison.exact_identity.identical);
    assert_eq!(comparison.overall_score, Some(1.0));

    let workspace = tempfile::tempdir().expect("tempdir");
    fs::write(workspace.path().join("zero-a.exe"), &left_bytes).expect("write a");
    fs::write(workspace.path().join("zero-b.exe"), &right_bytes).expect("write b");
    let result = search_corpus(workspace.path(), &limits, 0.5, Some(10)).expect("search");
    validate_corpus_result(&result).expect("result validates");
    assert_eq!(result.entries.len(), 2);
    assert_eq!(
        result.candidate_pairs, 1,
        "zero-section pair must be a candidate"
    );
    assert_eq!(result.pairs_evaluated, 1);
    assert_eq!(result.total_matches, 1);
    assert_eq!(result.matches.len(), 1);
    assert_eq!(result.matches[0].comparison.overall_score, Some(1.0));
    assert!(!result.matches[0].comparison.exact_identity.identical);
}

#[test]
fn select_candidate_pairs_is_same_format_deterministic_and_bounded() {
    let formats = vec![
        "PE".to_string(),
        "PE".to_string(),
        "ELF".to_string(),
        "ELF".to_string(),
        "PE".to_string(),
    ];
    let mut tokens: Vec<BTreeSet<String>> = vec![BTreeSet::new(); formats.len()];
    tokens[0].insert("name:.text".to_string());
    tokens[0].insert("lib:kernel32.dll".to_string());
    tokens[1].insert("name:.text".to_string());
    tokens[1].insert("lib:user32.dll".to_string());
    tokens[2].insert("name:.text".to_string());
    tokens[3].insert("name:.text".to_string());
    tokens[4].insert("lib:kernel32.dll".to_string());

    let (full, truncated) = select_candidate_pairs(&formats, &tokens, 100);
    assert!(!truncated);
    // PE pairs sharing tokens: (0,1), (0,4) plus (1,4) via shared .text? no,
    // (1,4) share no token; ELF pair (2,3) shares .text. Cross-format pairs
    // sharing .text are excluded.
    let expected: Vec<(usize, usize)> = vec![(0, 1), (0, 4), (2, 3)];
    assert_eq!(full, expected);
    assert!(
        full.iter()
            .all(|(i, j)| i < j && formats[*i] == formats[*j])
    );

    let repeat = select_candidate_pairs(&formats, &tokens, 100);
    assert_eq!(repeat, (full.clone(), false));

    let (capped, capped_truncated) = select_candidate_pairs(&formats, &tokens, 2);
    assert!(capped_truncated);
    assert_eq!(capped.len(), 2);
    assert!(capped.iter().all(|pair| full.contains(pair)));

    let (one, one_truncated) = select_candidate_pairs(&formats, &tokens, 1);
    assert!(one_truncated);
    assert_eq!(one, vec![(0, 4)]); // token order: lib:kernel32.dll is visited before name:.text

    // Mismatched slice lengths must not panic.
    let (empty, truncated_bad) = select_candidate_pairs(&formats[..2], &tokens, 10);
    assert!(empty.is_empty());
    assert!(!truncated_bad);
}
