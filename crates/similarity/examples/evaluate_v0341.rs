//! V0.3.4.1 candidate-filter evaluation harness (examples only).
//!
//! Usage: evaluate_v0341 <samples-dir> <compiler-binaries-dir> <out-file>
//!
//! Independently re-evaluates the V0.3.4 datasets with legacy v2, legacy v3
//! and corrected production v4 against exhaustive COMPLETE scores.

// Shared V0.3.3 evaluation harness; this binary uses only a subset of it.
#[allow(dead_code)]
#[path = "evaluate_v033/common.rs"]
mod common;
#[path = "evaluate_v033/synth.rs"]
mod synth;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

use layertrace_similarity::{
    SimilarityLimits, compare_fingerprints, select_candidate_pairs_v2, select_candidate_pairs_v3,
    select_candidate_pairs_v4,
};
use serde_json::{Value, json};

use common::*;

#[derive(Clone, Copy)]
enum FilterKind {
    V2,
    V3,
    V4,
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    values[values.len() / 2]
}

struct FilterRun {
    pairs: Vec<(usize, usize)>,
    cap_truncated: bool,
    work_exhausted: bool,
    deadline_exceeded: bool,
    work_units: u64,
    filter_ms: f64,
}

fn filter_pairs(files: &[LoadedFile], kind: FilterKind, cap: usize) -> FilterRun {
    let formats: Vec<String> = files.iter().map(|f| f.format.clone()).collect();
    let tokens: Vec<BTreeSet<String>> = files.iter().map(|f| f.tokens_v2.clone()).collect();
    let profiles: Vec<String> = files.iter().map(|f| f.profile_key.clone()).collect();
    let incomplete: Vec<bool> = files.iter().map(|f| f.incomplete_surface).collect();
    let mut times = Vec::new();
    let mut pairs = Vec::new();
    let mut cap_truncated = false;
    let mut work_exhausted = false;
    let mut deadline_exceeded = false;
    let mut work_units = 0u64;
    for _ in 0..3 {
        let started = Instant::now();
        match kind {
            FilterKind::V2 => {
                let (p, t) =
                    select_candidate_pairs_v2(&formats, &tokens, &profiles, &incomplete, cap);
                pairs = p;
                cap_truncated = t;
                work_exhausted = false;
                deadline_exceeded = false;
                work_units = 0;
            }
            FilterKind::V3 => {
                let (p, t) =
                    select_candidate_pairs_v3(&formats, &tokens, &profiles, &incomplete, cap);
                pairs = p;
                cap_truncated = t;
                work_exhausted = false;
                deadline_exceeded = false;
                work_units = 0;
            }
            FilterKind::V4 => {
                let outcome =
                    select_candidate_pairs_v4(&formats, &tokens, &profiles, &incomplete, cap);
                pairs = outcome.pairs;
                cap_truncated = outcome.candidate_cap_truncated;
                work_exhausted = outcome.work_budget_exhausted;
                deadline_exceeded = outcome.deadline_exceeded;
                work_units = outcome.work_units;
            }
        }
        times.push(ms(started.elapsed()));
    }
    FilterRun {
        pairs,
        cap_truncated,
        work_exhausted,
        deadline_exceeded,
        work_units,
        filter_ms: median(times),
    }
}

fn observe(
    files: &[LoadedFile],
    possible: &[(usize, usize)],
    exhaustive_scores: &[Option<f64>],
    relations: &BTreeMap<String, String>,
    kind: FilterKind,
) -> Value {
    let run = filter_pairs(files, kind, 500_000);
    let candidate_set: BTreeSet<(usize, usize)> = run.pairs.iter().copied().collect();
    let candidate_pairs: Vec<(usize, usize)> = possible
        .iter()
        .copied()
        .filter(|pair| candidate_set.contains(pair))
        .collect();
    let limits = SimilarityLimits::default().sanitized();
    let started = Instant::now();
    for &(i, j) in &candidate_pairs {
        let comparison =
            compare_fingerprints(&files[i].fingerprint, &files[j].fingerprint, &limits);
        let _ = comparison.overall_score;
    }
    let indexed_compare_ms = ms(started.elapsed());

    let mut positive_total = 0usize;
    let mut positive_candidates = 0usize;
    let mut high_total = 0usize;
    let mut high_candidates = 0usize;
    let mut skipped_positive = 0usize;
    let mut skipped_high = 0usize;
    let mut max_skipped_score: Option<f64> = None;
    let mut same_origin_total = 0usize;
    let mut same_origin_candidates = 0usize;
    let mut false_negatives = Vec::new();
    for (ordinal, &(i, j)) in possible.iter().enumerate() {
        let score = exhaustive_scores[ordinal].unwrap_or(0.0);
        let is_candidate = candidate_set.contains(&(i, j));
        let rel = relations.get(&pair_label(&files[i].rel, &files[j].rel));
        if !is_candidate {
            max_skipped_score = Some(match max_skipped_score {
                Some(current) => current.max(score),
                None => score,
            });
        }
        if score >= 0.50 {
            positive_total += 1;
            if is_candidate {
                positive_candidates += 1;
            } else {
                skipped_positive += 1;
                if false_negatives.len() < 12 {
                    false_negatives.push(json!({
                        "path_a": files[i].rel, "path_b": files[j].rel,
                        "score": score, "threshold": 0.50, "relation": rel,
                    }));
                }
            }
        }
        if score >= 0.75 {
            high_total += 1;
            if is_candidate {
                high_candidates += 1;
            } else {
                skipped_high += 1;
                if false_negatives.len() < 12 {
                    false_negatives.push(json!({
                        "path_a": files[i].rel, "path_b": files[j].rel,
                        "score": score, "threshold": 0.75, "relation": rel,
                    }));
                }
            }
        }
        if rel.map(String::as_str) == Some("same_origin_variant") {
            same_origin_total += 1;
            if is_candidate {
                same_origin_candidates += 1;
            }
        }
    }
    let ratio = |num: usize, den: usize| -> Option<f64> {
        if den == 0 {
            None
        } else {
            Some(num as f64 / den as f64)
        }
    };
    let reduction = 1.0 - candidate_pairs.len() as f64 / possible.len().max(1) as f64;
    json!({
        "filter_version": match kind {
            FilterKind::V2 => "layertrace.candidate-filter.v2",
            FilterKind::V3 => "layertrace.candidate-filter.v3",
            FilterKind::V4 => "layertrace.candidate-filter.v4",
        },
        "files": files.len(),
        "format_counts": format_counts(files),
        "possible_same_format_pairs": possible.len(),
        "candidate_pairs": candidate_pairs.len(),
        "evaluated_pairs": candidate_pairs.len(),
        "skipped_pairs": possible.len() - candidate_pairs.len(),
        "candidate_cap_truncated": run.cap_truncated,
        "work_budget_exhausted": run.work_exhausted,
        "deadline_exceeded": run.deadline_exceeded,
        "candidate_work_units": run.work_units,
        "candidate_enumeration_truncated": run.cap_truncated,
        "reduction": reduction,
        "positive_pairs_score_ge_0_50": positive_total,
        "positive_pairs_candidates": positive_candidates,
        "positive_pair_recall": ratio(positive_candidates, positive_total),
        "skipped_positive_pairs": skipped_positive,
        "high_score_pairs_score_ge_0_75": high_total,
        "high_score_pairs_candidates": high_candidates,
        "high_score_pair_recall": ratio(high_candidates, high_total),
        "skipped_high_score_pairs": skipped_high,
        "max_skipped_pair_score": max_skipped_score,
        "same_origin_variant_ground_truth_pairs": same_origin_total,
        "same_origin_variant_candidates": same_origin_candidates,
        "same_origin_variant_recall": ratio(same_origin_candidates, same_origin_total),
        "false_negative_sample": false_negatives,
        "candidate_filter_pure_ms_median_of_3": run.filter_ms,
        "indexed_compare_candidates_ms": indexed_compare_ms,
        "filter_plus_indexed_compare_ms": run.filter_ms + indexed_compare_ms,
    })
}

fn evaluate_dataset(
    label: &str,
    corpus_kind: &str,
    files: &[LoadedFile],
    limits: &SimilarityLimits,
    relations: &BTreeMap<String, String>,
) -> Value {
    let possible = same_format_pairs(files);
    let started = Instant::now();
    let mut exhaustive_scores: Vec<Option<f64>> = Vec::with_capacity(possible.len());
    for &(i, j) in &possible {
        let comparison = compare_fingerprints(&files[i].fingerprint, &files[j].fingerprint, limits);
        exhaustive_scores.push(comparison.overall_score);
    }
    let exhaustive_ms = ms(started.elapsed());
    let v2 = observe(
        files,
        &possible,
        &exhaustive_scores,
        relations,
        FilterKind::V2,
    );
    let v3 = observe(
        files,
        &possible,
        &exhaustive_scores,
        relations,
        FilterKind::V3,
    );
    let v4 = observe(
        files,
        &possible,
        &exhaustive_scores,
        relations,
        FilterKind::V4,
    );
    json!({
        "label": label,
        "corpus_kind": corpus_kind,
        "exhaustive_compare_all_pairs_ms": exhaustive_ms,
        "v2": v2,
        "v3": v3,
        "v4": v4,
    })
}

fn subset(files: &[LoadedFile], format: &str) -> Vec<LoadedFile> {
    files
        .iter()
        .filter(|file| file.format == format)
        .cloned()
        .collect()
}

fn fingerprint_items(
    items: &[(String, Vec<u8>)],
    limits: &SimilarityLimits,
) -> Result<Vec<LoadedFile>, String> {
    let mut out = Vec::with_capacity(items.len());
    for (rel, bytes) in items {
        let fingerprint = layertrace_similarity::fingerprint_bytes(bytes, rel, limits)
            .map_err(|error| format!("fingerprint {rel}: {error}"))?;
        let tokens = layertrace_similarity::similarity::feature_tokens(&fingerprint.normalized);
        out.push(LoadedFile {
            rel: rel.clone(),
            size_bytes: bytes.len() as u64,
            format: fingerprint.parser.format.clone(),
            tokens_v2: tokens.candidate_tokens_v2(),
            profile_key: tokens.candidate_profile_key(),
            incomplete_surface: incomplete_surface(&fingerprint),
            fingerprint,
        });
    }
    Ok(out)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: evaluate_v0341 <samples-dir> <compiler-binaries-dir> <out-file>");
        std::process::exit(2);
    }
    if let Err(error) = run(&args[1], &args[2], &args[3]) {
        eprintln!("evaluate_v0341 failed: {error}");
        std::process::exit(1);
    }
}

fn run(samples: &str, compiler_binaries: &str, out_file: &str) -> Result<(), String> {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    let limits = SimilarityLimits::default().sanitized();
    let relations = load_pair_relations(&workspace_root)?;
    let real_files = load_corpus(Path::new(samples), &limits)?;

    let mut datasets = Vec::new();
    datasets.push(evaluate_dataset(
        "real_all_formats",
        "REAL_V031_DOCUMENTED_CORPUS",
        &real_files,
        &limits,
        &relations,
    ));
    let mut synthetic_by_format: BTreeMap<String, Vec<LoadedFile>> = BTreeMap::new();
    for format in synth::FORMATS {
        let ext = match format {
            "PE" => "exe",
            "ELF" => "elf",
            _ => "macho",
        };
        let items: Vec<(String, Vec<u8>)> = (0..40)
            .map(|index| {
                (
                    format!("synthetic/{format}/synth-{index:03}.{ext}"),
                    synth::balanced_bytes(format, index),
                )
            })
            .collect();
        synthetic_by_format.insert(format.to_string(), fingerprint_items(&items, &limits)?);
    }
    for format in ["PE", "ELF", "MACH_O"] {
        let real_subset = subset(&real_files, format);
        datasets.push(evaluate_dataset(
            &format!("real_{format}"),
            "REAL_V031_DOCUMENTED_CORPUS",
            &real_subset,
            &limits,
            &relations,
        ));
        let synthetic_subset = synthetic_by_format.get(format).cloned().unwrap_or_default();
        datasets.push(evaluate_dataset(
            &format!("synthetic_only_{format}_40"),
            "SYNTHETIC_ONLY_NOT_REAL_EVALUATION",
            &synthetic_subset,
            &limits,
            &relations,
        ));
        let mut mixed = real_subset;
        mixed.extend(synthetic_subset);
        datasets.push(evaluate_dataset(
            &format!("expanded_real_plus_synthetic_{format}"),
            "EXPANDED_REAL_PLUS_SYNTHETIC_NOT_REAL_ONLY",
            &mixed,
            &limits,
            &relations,
        ));
    }

    if Path::new(compiler_binaries).is_dir() {
        let compiler_files = load_corpus(Path::new(compiler_binaries), &limits)?;
        let mut compiler_relations = BTreeMap::new();
        for i in 0..compiler_files.len() {
            for j in (i + 1)..compiler_files.len() {
                compiler_relations.insert(
                    pair_label(&compiler_files[i].rel, &compiler_files[j].rel),
                    "same_origin_variant".to_string(),
                );
            }
        }
        datasets.push(evaluate_dataset(
            "compiler_diversity_16_gcc_variants",
            "CONTROLLED_BUILD_VARIANTS_SINGLE_ORIGIN_NOT_REAL_EVALUATION",
            &compiler_files,
            &limits,
            &compiler_relations,
        ));
    }

    let report = json!({
        "schema_version": "layertrace.v0341.candidate-filter-v4-evaluation.v1",
        "thresholds": {
            "positive_pair_score_ge": 0.50,
            "high_score_pair_score_ge": 0.75,
            "note": "Descriptive analysis thresholds only; never used for candidate membership.",
        },
        "production_filter_version": "layertrace.candidate-filter.v4",
        "v4_change": "Same predicate as v3 (legacy v2 channels + evidence-token-set Jaccard >= 1/4) with row-at-a-time exact overlap evaluation, candidate cap only on eligible pairs, deterministic work budget and periodic deadline checks.",
        "datasets": datasets,
        "synthetic_label": "SYNTHETIC and CONTROLLED rows are NOT real evaluation; only REAL_V031_DOCUMENTED_CORPUS rows use the read-only 83-sample dataset.",
        "method": "For each dataset: compute exhaustive same-format scores once; run v2/v3/v4 predicates; compare candidate counts, reduction, recall, work budget/cap/deadline flags and timings.",
    });
    write_json(Path::new(out_file), &report)?;
    println!(
        "v0.3.4.1 filter evaluation complete: datasets={}",
        report["datasets"]
            .as_array()
            .map(|rows| rows.len())
            .unwrap_or(0)
    );
    Ok(())
}
