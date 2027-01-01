//! V0.3.4 candidate-filter v3 regression tests.
//!
//! The additive evidence-token Jaccard channel exists because the V0.3.2
//! rarity rule is corpus-relative: in a homogeneous corpus every shared token
//! can exceed the rarity threshold, so v2 skips even near-identical variants.

use std::collections::BTreeSet;

use layertrace_similarity::{
    CANDIDATE_FILTER_VERSION, CANDIDATE_FILTER_VERSION_V2, CANDIDATE_FILTER_VERSION_V3,
    select_candidate_pairs_v2, select_candidate_pairs_v3,
};

fn tokens(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

fn pair_set(pairs: &[(usize, usize)]) -> BTreeSet<(usize, usize)> {
    pairs.iter().copied().collect()
}

#[test]
fn v3_recovers_homogeneous_corpus_pairs_where_v2_rarity_discards_all_shared_tokens() {
    // Six same-format files, all sharing the same evidence tokens. The rarity
    // threshold is max(3, ceil(6/4)) = 3, so every shared token has df=6 and
    // is discarded by v2. Profiles are distinct to isolate the Jaccard channel.
    let formats = vec!["PE".to_string(); 6];
    let common = ["lib:kernel32.dll", "api:malloc", "chunk:aaaa", "desc:d"];
    let token_sets: Vec<BTreeSet<String>> = (0..6).map(|_| tokens(&common)).collect();
    let profiles: Vec<String> = (0..6).map(|index| format!("profile-{index}")).collect();
    let incomplete = vec![false; 6];

    let (legacy, legacy_truncated) =
        select_candidate_pairs_v2(&formats, &token_sets, &profiles, &incomplete, 100);
    assert!(
        legacy.is_empty(),
        "v2 rarity channel must not select these pairs"
    );
    assert!(!legacy_truncated);

    let (current, truncated) =
        select_candidate_pairs_v3(&formats, &token_sets, &profiles, &incomplete, 100);
    assert!(!truncated);
    assert_eq!(current.len(), 15, "all C(6,2) pairs are candidates in v3");
    for i in 0..6 {
        for j in (i + 1)..6 {
            assert!(current.contains(&(i, j)));
        }
    }
}

#[test]
fn v3_jaccard_threshold_is_exact_integer_boundary() {
    // Six PE files => rarity threshold max(3, ceil(6/4)) = 3. Tokens "a" and
    // "b" appear in four files (df=4), so they are non-rare and cannot select
    // a pair through the v2 rarity channel.
    let formats = vec!["PE".to_string(); 6];
    let profiles: Vec<String> = (0..6).map(|index| format!("p{index}")).collect();
    let incomplete = vec![false; 6];

    let at_boundary = vec![
        tokens(&["a", "b", "c", "d"]),
        tokens(&["a", "b", "f", "g", "h", "i"]),
        tokens(&["a", "b", "k", "l", "m", "n", "o", "p", "q"]),
        tokens(&["a", "b", "r", "s", "t", "u", "v", "w", "x"]),
        tokens(&["y1", "y2", "y3", "y4"]),
        tokens(&["z1", "z2", "z3", "z4"]),
    ];
    let (legacy, _) =
        select_candidate_pairs_v2(&formats, &at_boundary, &profiles, &incomplete, 100);
    assert!(
        legacy.is_empty(),
        "no pair should qualify through v2 channels"
    );
    // pair (0,1): shared=2, union=8 => Jaccard exactly 1/4 => included.
    let (pairs, truncated) =
        select_candidate_pairs_v3(&formats, &at_boundary, &profiles, &incomplete, 100);
    assert!(!truncated);
    assert_eq!(pairs, vec![(0, 1)]);

    // pair (0,1): shared=2, union=9 => Jaccard below 1/4 => excluded.
    let below_boundary = vec![
        tokens(&["a", "b", "c", "d"]),
        tokens(&["a", "b", "f", "g", "h", "i", "j"]),
        tokens(&["a", "b", "k2", "l", "m", "n", "o", "p", "q"]),
        tokens(&["a", "b", "r", "s", "t", "u", "v", "w", "x"]),
        tokens(&["y1", "y2", "y3", "y4"]),
        tokens(&["z1", "z2", "z3", "z4"]),
    ];
    let (pairs, truncated) =
        select_candidate_pairs_v3(&formats, &below_boundary, &profiles, &incomplete, 100);
    assert!(!truncated);
    assert!(pairs.is_empty());
    let (legacy, _) =
        select_candidate_pairs_v2(&formats, &below_boundary, &profiles, &incomplete, 100);
    assert!(legacy.is_empty());
}

#[test]
fn v3_is_a_deterministic_superset_of_v2_and_respects_format_isolation() {
    // Four PE + four ELF files; all eight share four common evidence tokens
    // (df=4 per format > rarity threshold 3), so only the Jaccard channel can
    // select them. Profiles are all distinct and nothing is incomplete.
    let mut formats = vec!["PE".to_string(); 4];
    formats.extend(vec!["ELF".to_string(); 4]);
    let token_sets = vec![
        tokens(&["lib:common", "api:common", "chunk:common", "desc:x"]),
        tokens(&["lib:common", "api:common", "chunk:common", "desc:x"]),
        tokens(&["lib:common", "api:common", "chunk:common", "desc:x"]),
        tokens(&["lib:common", "api:common", "chunk:common", "desc:x"]),
        tokens(&["lib:common", "api:common", "chunk:common", "desc:x"]),
        tokens(&["lib:common", "api:common", "chunk:common", "desc:x"]),
        tokens(&["lib:common", "api:common", "chunk:common", "desc:x"]),
        tokens(&["lib:common", "api:common", "chunk:common", "desc:x"]),
    ];
    let profiles: Vec<String> = (0..8).map(|index| format!("p{index}")).collect();
    let incomplete = vec![false; 8];

    let (v2, _) = select_candidate_pairs_v2(&formats, &token_sets, &profiles, &incomplete, 100);
    assert!(v2.is_empty());
    let (v3, truncated) =
        select_candidate_pairs_v3(&formats, &token_sets, &profiles, &incomplete, 100);
    assert!(!truncated);
    assert_eq!(v3.len(), 12, "C(4,2) PE + C(4,2) ELF pairs");
    let (v3_repeat, _) =
        select_candidate_pairs_v3(&formats, &token_sets, &profiles, &incomplete, 100);
    assert_eq!(v3, v3_repeat);
    for (i, j) in &v3 {
        assert!(i < j);
        assert_eq!(
            formats[*i], formats[*j],
            "v3 must never pair cross-format files"
        );
    }
    assert!(v3.contains(&(0, 1)));
    assert!(v3.contains(&(4, 7)));
    assert!(!v3.contains(&(0, 4)));
}

#[test]
fn v3_empty_token_sets_are_not_jaccard_candidates_and_cap_is_reported() {
    let formats = vec!["PE".to_string(); 4];
    let empty = vec![
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
        BTreeSet::new(),
    ];
    let profiles = vec![
        "p0".to_string(),
        "p1".to_string(),
        "p2".to_string(),
        "p3".to_string(),
    ];
    let incomplete = vec![false; 4];
    let (pairs, truncated) =
        select_candidate_pairs_v3(&formats, &empty, &profiles, &incomplete, 100);
    assert!(pairs.is_empty());
    assert!(!truncated);

    // Four identical token sets => 6 overlapping pairs; cap=2 must set the
    // truncation flag and return at most two deterministic pairs.
    let shared = vec![tokens(&["api:common"]); 4];
    let (capped, capped_truncated) =
        select_candidate_pairs_v3(&formats, &shared, &profiles, &incomplete, 2);
    assert!(capped_truncated);
    assert!(capped.len() <= 2);
    let (capped_again, _) = select_candidate_pairs_v3(&formats, &shared, &profiles, &incomplete, 2);
    assert_eq!(capped, capped_again);

    let (unbounded, unbounded_truncated) =
        select_candidate_pairs_v3(&formats, &shared, &profiles, &incomplete, 100);
    assert!(!unbounded_truncated);
    assert_eq!(unbounded.len(), 6);
}

#[test]
fn candidate_filter_versions_are_distinct_and_documented() {
    assert_eq!(CANDIDATE_FILTER_VERSION, "layertrace.candidate-filter.v4");
    assert_eq!(
        CANDIDATE_FILTER_VERSION_V3,
        "layertrace.candidate-filter.v3"
    );
    assert_eq!(
        CANDIDATE_FILTER_VERSION_V2,
        "layertrace.candidate-filter.v2"
    );
    assert_ne!(CANDIDATE_FILTER_VERSION, CANDIDATE_FILTER_VERSION_V3);
    assert_ne!(CANDIDATE_FILTER_VERSION, CANDIDATE_FILTER_VERSION_V2);
}
