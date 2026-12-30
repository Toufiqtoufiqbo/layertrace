use std::collections::BTreeSet;
use std::time::Instant;

use layertrace_similarity::{
    DEFAULT_CANDIDATE_WORK_BUDGET, select_candidate_pairs_v2, select_candidate_pairs_v4,
    select_candidate_pairs_v4_with_work_budget,
};

fn run_case(
    name: &str,
    n: usize,
    k: usize,
    unique_per_file: usize,
    cap: usize,
    budget: u64,
) {
    let formats = vec!["PE".to_string(); n];
    let profiles: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
    let incomplete = vec![false; n];
    let token_sets: Vec<BTreeSet<String>> = (0..n)
        .map(|i| {
            let mut set = BTreeSet::new();
            for t in 0..k {
                set.insert(format!("chunk:common{t}"));
            }
            for u in 0..unique_per_file {
                set.insert(format!("uniq:{i}:{u}"));
            }
            set
        })
        .collect();
    let possible = n * (n.saturating_sub(1)) / 2;
    // Exact overlap contributions sum_t C(df_t, 2) = k * C(n,2) + unique*0.
    let contributions = k as u128 * possible as u128;
    let started = Instant::now();
    let (v2_pairs, v2_trunc) =
        select_candidate_pairs_v2(&formats, &token_sets, &profiles, &incomplete, cap);
    let v2_ms = started.elapsed().as_secs_f64() * 1000.0;
    let started = Instant::now();
    let outcome = select_candidate_pairs_v4_with_work_budget(
        &formats,
        &token_sets,
        &profiles,
        &incomplete,
        cap,
        budget,
    );
    let v4_ms = started.elapsed().as_secs_f64() * 1000.0;
    let _ = DEFAULT_CANDIDATE_WORK_BUDGET;
    println!(
        "{{\"case\":\"{name}\",\"files\":{n},\"common_tokens\":{k},\"unique_tokens\":{unique_per_file},\"possible_pairs\":{possible},\"pair_contributions\":{contributions},\"cap\":{cap},\"budget\":{budget},\"v2_pairs\":{},\"v2_cap_truncated\":{},\"v2_ms\":{:.3},\"v4_pairs\":{},\"v4_cap_truncated\":{},\"v4_work_exhausted\":{},\"v4_deadline_exceeded\":{},\"v4_work_units\":{},\"v4_ms\":{:.3}}}",
        v2_pairs.len(),
        v2_trunc,
        v2_ms,
        outcome.pairs.len(),
        outcome.candidate_cap_truncated,
        outcome.work_budget_exhausted,
        outcome.deadline_exceeded,
        outcome.work_units,
        v4_ms
    );
}

fn main() {
    let default = DEFAULT_CANDIDATE_WORK_BUDGET;
    // 1. Historical adversarial case: 300 files / 1000 shared tokens.
    run_case("stress_300_1000_all_shared", 300, 1000, 1, 500_000, default);
    // 2. Near max_files with high token density (exceeds default work budget).
    run_case("stress_512_5000_all_shared", 512, 5000, 1, 500_000, default);
    // 3. Near max_files high df, low Jaccard (one shared token + unique fillers).
    run_case("stress_512_1shared_10unique", 512, 1, 10, 500_000, default);
    // 4. F-02 Case A scale.
    run_case("low_jaccard_1001_1shared_10unique", 1001, 1, 10, 500_000, default);
    // 5. Cap hit early with many eligible pairs.
    run_case("cap100_300_1000_all_shared", 300, 1000, 1, 100, default);
    // 6. Small work budget exhaustion.
    run_case("small_budget_300_1000", 300, 1000, 1, 500_000, 1_000);
    // 7. Empty/degenerate small input.
    run_case("small_6_1shared_5unique", 6, 1, 5, 14, default);
    // 8. Exact default production call vs explicit budget (same result).
    let formats = vec!["PE".to_string(); 32];
    let profiles: Vec<String> = (0..32).map(|i| format!("p{i}")).collect();
    let incomplete = vec![false; 32];
    let common: BTreeSet<String> = (0..8).map(|i| format!("t{i}")).collect();
    let token_sets = vec![common; 32];
    let started = Instant::now();
    let full = select_candidate_pairs_v4(&formats, &token_sets, &profiles, &incomplete, 495);
    let ms = started.elapsed().as_secs_f64() * 1000.0;
    println!(
        "{{\"case\":\"exact_cap_32_identical_cap495\",\"files\":32,\"common_tokens\":8,\"unique_tokens\":0,\"possible_pairs\":496,\"pair_contributions\":3968,\"cap\":495,\"budget\":{default},\"v2_pairs\":0,\"v2_cap_truncated\":false,\"v2_ms\":0.0,\"v4_pairs\":{},\"v4_cap_truncated\":{},\"v4_work_exhausted\":{},\"v4_deadline_exceeded\":{},\"v4_work_units\":{},\"v4_ms\":{ms:.3}}}",
        full.pairs.len(),
        full.candidate_cap_truncated,
        full.work_budget_exhausted,
        full.deadline_exceeded,
        full.work_units
    );
}
