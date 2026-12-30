use std::collections::BTreeSet;
use std::time::Instant;

use layertrace_similarity::{
    DEFAULT_CANDIDATE_WORK_BUDGET, select_candidate_pairs_v2, select_candidate_pairs_v4,
    select_candidate_pairs_v4_with_work_budget,
};

fn tokens(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

fn run_case(name: &str, n: usize, k: usize, unique: usize, cap: usize, budget: u64) {
    let formats = vec!["PE".to_string(); n];
    let profiles: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
    let incomplete = vec![false; n];
    let token_sets: Vec<BTreeSet<String>> = (0..n)
        .map(|i| {
            let mut set = BTreeSet::new();
            for t in 0..k {
                set.insert(format!("chunk:common{t}"));
            }
            for u in 0..unique {
                set.insert(format!("uniq:{i}:{u}"));
            }
            set
        })
        .collect();
    let possible = n * n.saturating_sub(1) / 2;
    let contributions = k as u128 * possible as u128;
    let started = Instant::now();
    let (v2_pairs, v2_trunc) =
        select_candidate_pairs_v2(&formats, &token_sets, &profiles, &incomplete, cap);
    let v2_ms = started.elapsed().as_secs_f64() * 1000.0;
    let started = Instant::now();
    let outcome = select_candidate_pairs_v4_with_work_budget(
        &formats, &token_sets, &profiles, &incomplete, cap, budget,
    );
    let v4_ms = started.elapsed().as_secs_f64() * 1000.0;
    println!(
        "{{\"kind\":\"perf\",\"case\":\"{name}\",\"files\":{n},\"common_tokens\":{k},\"unique_tokens\":{unique},\"possible_pairs\":{possible},\"pair_contributions\":{contributions},\"cap\":{cap},\"work_budget\":{budget},\"v2_pairs\":{},\"v2_cap_truncated\":{},\"v2_ms\":{:.3},\"v4_pairs\":{},\"v4_cap_truncated\":{},\"v4_work_exhausted\":{},\"v4_deadline_exceeded\":{},\"v4_work_units\":{},\"v4_ms\":{:.3}}}",
        v2_pairs.len(), v2_trunc, v2_ms, outcome.pairs.len(),
        outcome.candidate_cap_truncated, outcome.work_budget_exhausted,
        outcome.deadline_exceeded, outcome.work_units, v4_ms
    );
}

fn work_boundary_matrix() {
    // n=2, one shared token, distinct profiles: deterministic tiny workload.
    let formats = vec!["PE".to_string(), "PE".to_string()];
    let token_sets = vec![tokens(&["a"]), tokens(&["a"])];
    let profiles = vec!["p0".to_string(), "p1".to_string()];
    let incomplete = vec![false, false];
    for budget in 0..=20u64 {
        let out = select_candidate_pairs_v4_with_work_budget(
            &formats, &token_sets, &profiles, &incomplete, 100, budget,
        );
        println!(
            "{{\"kind\":\"work_boundary\",\"budget\":{budget},\"pairs\":{},\"pairs_value\":{:?},\"cap_truncated\":{},\"work_exhausted\":{},\"deadline\":{},\"work_units\":{}}}",
            out.pairs.len(), out.pairs, out.candidate_cap_truncated,
            out.work_budget_exhausted, out.deadline_exceeded, out.work_units
        );
    }
    // Overflow / extreme budgets.
    for budget in [u64::MAX - 1, u64::MAX] {
        let out = select_candidate_pairs_v4_with_work_budget(
            &formats, &token_sets, &profiles, &incomplete, 100, budget,
        );
        println!(
            "{{\"kind\":\"work_extreme\",\"budget\":{budget},\"pairs\":{},\"cap_truncated\":{},\"work_exhausted\":{},\"deadline\":{},\"work_units\":{}}}",
            out.pairs.len(), out.candidate_cap_truncated, out.work_budget_exhausted,
            out.deadline_exceeded, out.work_units
        );
    }
}

fn cap_channel_cases() {
    // Case C geometry: 6 files, profiles p0,p1,p2,p3,p0,p1, cap 14,
    // each file has common token + 5 unique tokens => Jaccard below 1/4.
    let formats = vec!["PE".to_string(); 6];
    let profiles = ["p0", "p1", "p2", "p3", "p0", "p1"]
        .iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let incomplete = vec![false; 6];
    let sets: Vec<BTreeSet<String>> = (0..6)
        .map(|i| {
            let mut s = BTreeSet::new();
            s.insert("api:common".to_string());
            for k in 0..5 { s.insert(format!("uniq:{i}:{k}")); }
            s
        })
        .collect();
    let out = select_candidate_pairs_v4(&formats, &sets, &profiles, &incomplete, 14);
    println!("{{\"kind\":\"cap_case_c\",\"pairs\":{:?},\"cap_truncated\":{},\"work_exhausted\":{},\"work_units\":{}}}",
        out.pairs, out.candidate_cap_truncated, out.work_budget_exhausted, out.work_units);

    // v2 fills cap exactly (3 profile pairs among files 0..2); file 3 disjoint.
    let formats = vec!["PE".to_string(); 4];
    let profiles = vec!["p0","p0","p0","p1"].iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let incomplete = vec![false; 4];
    let sets = vec![
        tokens(&["a","b","c","d"]),
        tokens(&["a","b","c","d"]),
        tokens(&["a","b","c","d"]),
        tokens(&["x","y","z","w"]),
    ];
    let out = select_candidate_pairs_v4(&formats, &sets, &profiles, &incomplete, 3);
    println!("{{\"kind\":\"cap_v2_exact_no_extra\",\"pairs\":{:?},\"cap_truncated\":{},\"work_exhausted\":{},\"work_units\":{}}}",
        out.pairs, out.candidate_cap_truncated, out.work_budget_exhausted, out.work_units);

    // v2 fills cap but Jaccard has an additional eligible pair (0,3): cap=true.
    let sets = vec![tokens(&["a","b","c","d"]); 4];
    let out = select_candidate_pairs_v4(&formats, &sets, &profiles, &incomplete, 3);
    println!("{{\"kind\":\"cap_v2_cap_with_jaccard_extra\",\"pairs\":{:?},\"cap_truncated\":{},\"work_exhausted\":{},\"work_units\":{}}}",
        out.pairs, out.candidate_cap_truncated, out.work_budget_exhausted, out.work_units);

    let out = select_candidate_pairs_v4(&formats, &sets, &profiles, &incomplete, 6);
    println!("{{\"kind\":\"cap_exact_all_six\",\"pairs\":{:?},\"cap_truncated\":{},\"work_exhausted\":{},\"work_units\":{}}}",
        out.pairs, out.candidate_cap_truncated, out.work_budget_exhausted, out.work_units);

    // Mismatched length input must return empty outcome without panic.
    let out = select_candidate_pairs_v4(&formats, &sets[..2], &profiles, &incomplete, 10);
    println!("{{\"kind\":\"malformed_lengths\",\"pairs\":{},\"cap_truncated\":{},\"work_exhausted\":{},\"deadline\":{},\"work_units\":{}}}",
        out.pairs.len(), out.candidate_cap_truncated, out.work_budget_exhausted,
        out.deadline_exceeded, out.work_units);
}

fn main() {
    let default = DEFAULT_CANDIDATE_WORK_BUDGET;
    run_case("stress_300_1000_all_shared", 300, 1000, 1, 500_000, default);
    run_case("stress_512_5000_all_shared", 512, 5000, 1, 500_000, default);
    run_case("stress_512_1shared_10unique", 512, 1, 10, 500_000, default);
    run_case("low_jaccard_1001_1shared_10unique", 1001, 1, 10, 500_000, default);
    run_case("cap100_300_1000_all_shared", 300, 1000, 1, 100, default);
    run_case("small_budget_300_1000", 300, 1000, 1, 500_000, 1000);
    run_case("small_6_1shared_5unique", 6, 1, 5, 14, default);
    work_boundary_matrix();
    cap_channel_cases();
}
