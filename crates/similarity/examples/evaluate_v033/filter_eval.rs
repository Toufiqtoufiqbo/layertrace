//! Candidate-filter v2 correctness/recall/reduction evaluation against
//! exhaustive same-format search, per format, on the real corpus and clearly
//! labelled synthetic expansions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

use layertrace_similarity::{
    Fingerprint, SimilarityLimits, compare_fingerprints, fingerprint_bytes,
    select_candidate_pairs_v2,
};
use serde_json::{Value, json};

use super::common::*;
use super::synth::{FORMATS as SYNTH_FORMATS, balanced_bytes};

pub fn fingerprint_set(
    items: &[(String, Vec<u8>)],
    limits: &SimilarityLimits,
) -> Result<Vec<LoadedFile>, String> {
    let mut out = Vec::with_capacity(items.len());
    for (rel, bytes) in items {
        let fingerprint =
            fingerprint_bytes(bytes, rel, limits).map_err(|e| format!("fp {rel}: {e}"))?;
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

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    values[values.len() / 2]
}

pub fn evaluate_dataset(
    label: &str,
    corpus_kind: &str,
    files: &[LoadedFile],
    limits: &SimilarityLimits,
    relations: &BTreeMap<String, String>,
) -> Result<Value, String> {
    let n = files.len();
    let formats: Vec<String> = files.iter().map(|f| f.format.clone()).collect();
    let tokens: Vec<BTreeSet<String>> = files.iter().map(|f| f.tokens_v2.clone()).collect();
    let profiles: Vec<String> = files.iter().map(|f| f.profile_key.clone()).collect();
    let incomplete: Vec<bool> = files.iter().map(|f| f.incomplete_surface).collect();
    let mut filter_times = Vec::new();
    let mut candidates = Vec::new();
    let mut truncated = false;
    for _ in 0..3 {
        let started = Instant::now();
        let (pairs, trunc) =
            select_candidate_pairs_v2(&formats, &tokens, &profiles, &incomplete, 500_000);
        filter_times.push(ms(started.elapsed()));
        candidates = pairs;
        truncated = trunc;
    }
    let filter_ms = median(filter_times.clone());
    let candidate_set: BTreeSet<(usize, usize)> = candidates.iter().copied().collect();
    let possible: Vec<(usize, usize)> = same_format_pairs(files);
    let candidate_pairs: Vec<(usize, usize)> = candidates
        .iter()
        .copied()
        .filter(|pair| possible.binary_search(pair).is_ok())
        .collect();
    let skipped_pairs = possible.len() - candidate_pairs.len();

    let started = Instant::now();
    let mut exhaustive_scores: Vec<Option<f64>> = Vec::with_capacity(possible.len());
    for &(i, j) in &possible {
        let comparison = compare_fingerprints(&files[i].fingerprint, &files[j].fingerprint, limits);
        exhaustive_scores.push(comparison.overall_score);
    }
    let exhaustive_compare_ms = ms(started.elapsed());

    let started = Instant::now();
    for &(i, j) in &candidate_pairs {
        let comparison = compare_fingerprints(&files[i].fingerprint, &files[j].fingerprint, limits);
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
    let mut false_negatives = Vec::new();
    let mut same_origin_total = 0usize;
    let mut same_origin_candidates = 0usize;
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
                if false_negatives.len() < 10 {
                    false_negatives.push(json!({
                        "path_a": files[i].rel, "path_b": files[j].rel, "score": score,
                        "threshold": 0.50, "relation": rel,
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
                if false_negatives.len() < 10 {
                    false_negatives.push(json!({
                        "path_a": files[i].rel, "path_b": files[j].rel, "score": score,
                        "threshold": 0.75, "relation": rel,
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
    let mut format_counts_map: BTreeMap<String, usize> = BTreeMap::new();
    for format in &formats {
        *format_counts_map.entry(format.clone()).or_insert(0) += 1;
    }
    Ok(json!({
        "label": label,
        "corpus_kind": corpus_kind,
        "files": n,
        "format_counts": format_counts_map,
        "possible_same_format_pairs": possible.len(),
        "candidate_pairs": candidate_pairs.len(),
        "evaluated_pairs": candidate_pairs.len(),
        "skipped_pairs": skipped_pairs,
        "candidate_enumeration_truncated": truncated,
        "candidate_pairs_over_possible": ratio(candidate_pairs.len(), possible.len()),
        "reduction": 1.0 - ratio(candidate_pairs.len(), possible.len()).unwrap_or(0.0),
        "positive_pairs_score_ge_0_50": positive_total,
        "positive_pairs_candidates": positive_candidates,
        "positive_pair_recall": ratio(positive_candidates, positive_total),
        "skipped_positive_pairs": skipped_positive,
        "high_score_pairs_score_ge_0_75": high_total,
        "high_score_pairs_candidates": high_candidates,
        "high_score_pair_recall": ratio(high_candidates, high_total),
        "skipped_high_score_pairs": skipped_high,
        "max_skipped_pair_score": max_skipped_score,
        "false_negative_sample": false_negatives,
        "same_origin_variant_ground_truth_pairs": same_origin_total,
        "same_origin_variant_candidates": same_origin_candidates,
        "same_origin_variant_recall": ratio(same_origin_candidates, same_origin_total),
        "timings_ms": {
            "candidate_filter_v2_pure_median_of_3": filter_ms,
            "candidate_filter_v2_pure_runs": filter_times,
            "exhaustive_compare_all_pairs": exhaustive_compare_ms,
            "indexed_compare_candidates": indexed_compare_ms,
            "exhaustive_per_pair": exhaustive_compare_ms / possible.len().max(1) as f64,
            "indexed_per_candidate": indexed_compare_ms / candidate_pairs.len().max(1) as f64,
        },
        "filter_plus_indexed_compare_ms": filter_ms + indexed_compare_ms,
        "exhaustive_compare_ms": exhaustive_compare_ms,
        "correctness": {
            "no_positive_false_negatives": skipped_positive == 0,
            "no_high_score_false_negatives": skipped_high == 0,
            "no_same_origin_variant_false_negatives": same_origin_total == same_origin_candidates,
            "candidate_ranking_deterministic_by_construction_btreeset": true,
        },
    }))
}

fn subset(files: &[LoadedFile], format: &str, prefix: Option<&str>) -> Vec<LoadedFile> {
    files
        .iter()
        .filter(|file| file.format == format)
        .filter(|file| match prefix {
            Some(prefix) => file.rel.starts_with(prefix),
            None => true,
        })
        .cloned()
        .collect()
}

pub fn run(samples: &str, artifacts_dir: &str) -> Result<(), String> {
    let root = Path::new(samples);
    let artifacts = Path::new(artifacts_dir);
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
    let limits = SimilarityLimits::default().sanitized();
    let relations = load_pair_relations(&workspace_root)?;
    let real_files = load_corpus(root, &limits)?;

    // Synthetic expansion: 10 origin groups x 4 variants = 40 files per format.
    let synthetic_formats = ["PE", "ELF", "MACH_O"];
    let mut synthetic_by_format: BTreeMap<String, Vec<LoadedFile>> = BTreeMap::new();
    for format in synthetic_formats {
        let items: Vec<(String, Vec<u8>)> = (0..40)
            .map(|index| {
                let ext = match format {
                    "PE" => "exe",
                    "ELF" => "elf",
                    _ => "macho",
                };
                (
                    format!("synthetic/{format}/synth-{index:03}.{ext}"),
                    balanced_bytes(format, index),
                )
            })
            .collect();
        let loaded = fingerprint_set(&items, &limits)?;
        for file in &loaded {
            if file.format != format {
                return Err(format!(
                    "synthetic builder for {format} produced format {} ({})",
                    file.format, file.rel
                ));
            }
        }
        synthetic_by_format.insert(format.to_string(), loaded);
    }
    if SYNTH_FORMATS.len() != 3 {
        return Err("unexpected synthetic format count".to_string());
    }

    let mut datasets = Vec::new();
    // Real pooled (all formats) and per real format.
    datasets.push(evaluate_dataset(
        "real_all_formats",
        "REAL_V031_DOCUMENTED_CORPUS",
        &real_files,
        &limits,
        &relations,
    )?);
    for format in ["PE", "ELF", "MACH_O"] {
        let real_subset = subset(&real_files, format, None);
        datasets.push(evaluate_dataset(
            &format!("real_{format}"),
            "REAL_V031_DOCUMENTED_CORPUS",
            &real_subset,
            &limits,
            &relations,
        )?);
        let synthetic_subset = synthetic_by_format.get(format).cloned().unwrap_or_default();
        datasets.push(evaluate_dataset(
            &format!("synthetic_only_{format}_40"),
            "SYNTHETIC_ONLY_NOT_REAL_EVALUATION",
            &synthetic_subset,
            &limits,
            &relations,
        )?);
        let mut mixed = real_subset;
        mixed.extend(synthetic_subset);
        datasets.push(evaluate_dataset(
            &format!("expanded_real_plus_synthetic_{format}"),
            "EXPANDED_REAL_PLUS_SYNTHETIC_NOT_REAL_ONLY",
            &mixed,
            &limits,
            &relations,
        )?);
    }

    // Assert the real-corpus invariants that V0.3.2 established, without
    // altering synthetic expectations (reported descriptively).
    for dataset in &datasets {
        let kind = dataset["corpus_kind"].as_str().unwrap_or("");
        if kind == "REAL_V031_DOCUMENTED_CORPUS" {
            let correctness = &dataset["correctness"];
            if correctness["no_positive_false_negatives"] != true
                || correctness["no_high_score_false_negatives"] != true
                || correctness["no_same_origin_variant_false_negatives"] != true
            {
                return Err(format!(
                    "real corpus filter correctness failed for {}: {}",
                    dataset["label"], correctness
                ));
            }
        }
    }

    let mut real_all: Option<Value> = None;
    for dataset in &datasets {
        if dataset["label"] == "real_all_formats" {
            real_all = Some(dataset.clone());
        }
    }
    let real_all = real_all.ok_or("missing real all dataset")?;
    let report = json!({
        "schema_version": "layertrace.v033.candidate-filter-evaluation.v1",
        "thresholds": {
            "positive_pair_score_ge": 0.50,
            "high_score_pair_score_ge": 0.75,
            "note": "Working analysis thresholds carried from V0.3.1/V0.3.2; not a calibrated product threshold and never used to filter candidate membership."
        },
        "real_all_summary": real_all,
        "datasets": datasets,
        "synthetic_label": "SYNTHETIC rows are generated synthetic load corpora, NOT real evaluation. Only rows marked REAL_V031_DOCUMENTED_CORPUS (and the real portions of expanded rows) come from the read-only 83-sample documented dataset.",
        "method": "For each dataset: build candidate-filter v2 candidate pairs from fingerprints, measure pure filter time (median of 3), compare every same-format pair exhaustively, compare candidates separately, and count candidate coverage/recall/reduction. Candidate correctness is judged against exhaustive scores; reduction never overrides recall.",
    });
    write_json(
        &artifacts.join("large-corpus/filter-v2-evaluation.json"),
        &report,
    )?;
    let ground_truth_copy = json!({
        "schema_version": "layertrace.v033.filter-ground-truth.v1",
        "real_all_summary": report["real_all_summary"],
        "real_format_datasets": report["datasets"].as_array().map(|rows| rows.iter().filter(|row| {
            row["corpus_kind"] == "REAL_V031_DOCUMENTED_CORPUS" && row["label"] != "real_all_formats"
        }).cloned().collect::<Vec<_>>()),
        "full_evaluation_file": "large-corpus/filter-v2-evaluation.json",
    });
    write_json(
        &artifacts.join("ground-truth/filter-v2-recall.json"),
        &ground_truth_copy,
    )?;
    println!("filter evaluation complete: datasets={}", datasets.len());
    Ok(())
}
