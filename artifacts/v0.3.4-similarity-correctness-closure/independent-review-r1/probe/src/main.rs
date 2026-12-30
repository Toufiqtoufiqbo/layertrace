use std::collections::BTreeSet;
use std::time::Instant;

use layertrace_similarity::{select_candidate_pairs_v2, select_candidate_pairs_v3};

fn tokens(values: &[String]) -> BTreeSet<String> {
    values.iter().cloned().collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("edge");
    match mode {
        "edge" => {
            // 1. n=1001, every pair shares exactly one common token (df=1001,
            // non-rare) and otherwise unique tokens; cap=500,000.
            let n = 1001usize;
            let cap = 500_000usize;
            let formats = vec!["PE".to_string(); n];
            let profiles: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
            let incomplete = vec![false; n];
            let token_sets: Vec<BTreeSet<String>> = (0..n)
                .map(|i| {
                    let mut set = BTreeSet::new();
                    set.insert("api:common".to_string());
                    for k in 0..10 {
                        set.insert(format!("uniq:{i}:{k}"));
                    }
                    set
                })
                .collect();
            let started = Instant::now();
            let (v2, v2_trunc) = select_candidate_pairs_v2(&formats, &token_sets, &profiles, &incomplete, cap);
            let v2_ms = started.elapsed().as_secs_f64() * 1000.0;
            let started = Instant::now();
            let (v3, v3_trunc) = select_candidate_pairs_v3(&formats, &token_sets, &profiles, &incomplete, cap);
            let v3_ms = started.elapsed().as_secs_f64() * 1000.0;
            println!("edge_false_truncation n={n} cap={cap} total_pairs={} shared=1 union=21 jaccard=0.0476", n * (n - 1) / 2);
            println!("v2 pairs={} truncated={} ms={v2_ms:.3}", v2.len(), v2_trunc);
            println!("v3 pairs={} truncated={} ms={v3_ms:.3}", v3.len(), v3_trunc);

            // 2. Exact cap boundary with identical token sets (all pairs qualify).
            let n = 32usize; // C(32,2)=496
            let formats = vec!["PE".to_string(); n];
            let profiles: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
            let incomplete = vec![false; n];
            let common: Vec<String> = (0..8).map(|i| format!("t{i}")).collect();
            let sets = vec![tokens(&common); n];
            for cap in [495usize, 496, 497] {
                let (pairs, trunc) = select_candidate_pairs_v3(&formats, &sets, &profiles, &incomplete, cap);
                println!("boundary n=32 total=496 cap={cap} pairs={} truncated={trunc}", pairs.len());
            }
        }
        "fuzzcase" => {
            // Mirrors the fuzz target's 6-file / cap=14 geometry: all six files
            // share one non-rare common token; only 4 distinct profile buckets.
            let n = 6usize;
            let cap = 14usize;
            let formats = vec!["PE".to_string(); n];
            let profiles = vec!["p0", "p1", "p2", "p3", "p0", "p1"].iter().map(|s| s.to_string()).collect::<Vec<_>>();
            let incomplete = vec![false; n];
            let sets = vec![tokens(&["api:common".to_string()]) ; n];
            let (v2, t2) = select_candidate_pairs_v2(&formats, &sets, &profiles, &incomplete, cap);
            let (v3, t3) = select_candidate_pairs_v3(&formats, &sets, &profiles, &incomplete, cap);
            println!("fuzzcase n=6 cap=14 v2 pairs={} trunc={t2} | v3 pairs={} trunc={t3} (fuzz assertion expects v3 len==cap when trunc)", v2.len(), v3.len());
        }
        "stress" => {
            let n: usize = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(200);
            let k: usize = args.get(3).and_then(|v| v.parse().ok()).unwrap_or(500);
            let cap = 500_000usize;
            let formats = vec!["PE".to_string(); n];
            let profiles: Vec<String> = (0..n).map(|i| format!("p{i}")).collect();
            let incomplete = vec![false; n];
            let token_sets: Vec<BTreeSet<String>> = (0..n)
                .map(|i| {
                    let mut set = BTreeSet::new();
                    for t in 0..k {
                        set.insert(format!("chunk:common{t}"));
                    }
                    set.insert(format!("uniq:{i}"));
                    set
                })
                .collect();
            let pairs_total = n * (n - 1) / 2;
            let started = Instant::now();
            let (v2, v2_trunc) = select_candidate_pairs_v2(&formats, &token_sets, &profiles, &incomplete, cap);
            let v2_ms = started.elapsed().as_secs_f64() * 1000.0;
            let started = Instant::now();
            let (v3, v3_trunc) = select_candidate_pairs_v3(&formats, &token_sets, &profiles, &incomplete, cap);
            let v3_ms = started.elapsed().as_secs_f64() * 1000.0;
            println!("stress n={n} k={k} possible_pairs={pairs_total} overlap_increments={}", pairs_total as u128 * k as u128);
            println!("v2 pairs={} truncated={} ms={v2_ms:.1}", v2.len(), v2_trunc);
            println!("v3 pairs={} truncated={} ms={v3_ms:.1}", v3.len(), v3_trunc);
        }
        _ => eprintln!("usage: probe [edge|stress n k]"),
    }
}
