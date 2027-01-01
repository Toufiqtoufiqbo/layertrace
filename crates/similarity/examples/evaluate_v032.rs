//! V0.3.2 completeness and content-coverage evaluation harness.
//!
//! `baseline` reproduces the proven V0.3.1 defects on the unmodified engine
//! before any V0.3.2 production change. Later modes evaluate the fixed engine.
//!
//! Usage:
//!   evaluate_v032 baseline <dataset-manifest.json> <corpus-root-D:> <v0.3.0-artifacts-dir> <v0.3.2-artifacts-dir>

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[path = "evaluate_v032/aux_eval.rs"]
mod aux_eval;
#[path = "evaluate_v032/content_eval.rs"]
mod content_eval;
#[path = "evaluate_v032/core_eval.rs"]
mod core_eval;

use layertrace_similarity::similarity::feature_tokens;
use layertrace_similarity::synthetic::{
    SyntheticPeSection, SyntheticPeSpec, build_pe, pseudo_random_bytes,
};
use layertrace_similarity::{
    Fingerprint, PairwiseComparison, SimilarityLimits, compare_fingerprints, fingerprint_bytes,
    fingerprint_file, search_corpus, select_candidate_pairs, validate_comparison,
    validate_corpus_result, validate_fingerprint,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Deserialize)]
struct Sample {
    sample_id: String,
    split: String,
    project: String,
    #[allow(dead_code)]
    origin_group: String,
    source_kind: String,
    #[allow(dead_code)]
    source_version: String,
    format_expected: String,
    #[allow(dead_code)]
    architecture_expected: String,
    storage_relative_path: String,
    sha256: String,
    size_bytes: u64,
    #[allow(dead_code)]
    license: String,
    compiler_toolchain: String,
}

#[derive(Debug, Clone)]
struct SampleData {
    sample: Sample,
    #[allow(dead_code)]
    path: PathBuf,
    fingerprint: Fingerprint,
}

#[derive(Debug, Clone, Serialize)]
struct PairRow {
    i: usize,
    j: usize,
    path_a: String,
    path_b: String,
    sample_a: String,
    sample_b: String,
    format: String,
    relation: String,
    score: Option<f64>,
    comparison_id: String,
}

fn write_json<T: Serialize>(path: &Path, value: &T) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create output parent");
    }
    let text = serde_json::to_string_pretty(value).expect("serialize json");
    fs::write(path, text).expect("write json");
}

fn load_samples(manifest: &Path) -> Vec<Sample> {
    let text = fs::read_to_string(manifest).expect("read dataset manifest");
    let text = text.trim_start_matches('\u{feff}');
    let value: Value = serde_json::from_str(text).expect("parse dataset manifest");
    let mut samples: Vec<Sample> =
        serde_json::from_value(value["samples"].clone()).expect("parse samples");
    samples.sort_by(|a, b| a.sample_id.cmp(&b.sample_id));
    samples
}

fn sample_path(corpus_root: &Path, sample: &Sample) -> PathBuf {
    corpus_root.join(sample.storage_relative_path.replace('/', "\\"))
}

fn load_sample_data(manifest: &Path, corpus_root: &Path) -> Vec<SampleData> {
    let limits = SimilarityLimits::default();
    let mut out = Vec::new();
    for sample in load_samples(manifest) {
        let path = sample_path(corpus_root, &sample);
        let fingerprint = fingerprint_file(&path, &limits)
            .unwrap_or_else(|e| panic!("fingerprint failed for {}: {e}", sample.sample_id));
        validate_fingerprint(&fingerprint).expect("fingerprint validates");
        assert_eq!(fingerprint.exact_identity.sha256, sample.sha256);
        assert_eq!(fingerprint.exact_identity.size_bytes, sample.size_bytes);
        out.push(SampleData {
            sample,
            path,
            fingerprint,
        });
    }
    out
}

fn tool_name(sample: &Sample) -> String {
    if sample.project == "controlled-build" {
        return "controlled".to_string();
    }
    if sample.source_kind == "github_official_release_asset" {
        return sample.project.clone();
    }
    sample
        .sample_id
        .rsplit('_')
        .next()
        .unwrap_or(sample.sample_id.as_str())
        .to_string()
}

fn toolchain_family(sample: &Sample) -> &'static str {
    match sample.source_kind.as_str() {
        "github_official_release_asset" => {
            let c = sample.compiler_toolchain.as_str();
            if c.contains("windows-gnu") {
                "rust_windows_gnu_pe"
            } else if c.contains("windows-msvc") {
                "rust_windows_msvc_pe"
            } else if c.contains("linux-musl") {
                "rust_linux_musl_elf"
            } else if c.contains("apple-darwin") {
                "rust_darwin_macho"
            } else if sample.format_expected == "PE" {
                "c_prebuilt_pe"
            } else if sample.format_expected == "ELF" {
                "c_prebuilt_elf"
            } else {
                "c_prebuilt_macho"
            }
        }
        "debian_official_package_member" => "debian_gnu_linux_elf",
        "local_installed_open_source_binary" => "mingw_pe",
        "controlled_build" => "mingw_pe",
        _ => "unknown",
    }
}

fn relation_for(a: &Sample, b: &Sample) -> &'static str {
    if a.project == b.project {
        if tool_name(a) == tool_name(b) {
            "same_origin_variant"
        } else {
            "same_project_sibling"
        }
    } else if toolchain_family(a) == toolchain_family(b) {
        "similar_structure_same_toolchain"
    } else {
        "negative_different_toolchain"
    }
}

fn pe_single_section(data: Vec<u8>) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.sections = vec![SyntheticPeSection::code(".text", data)];
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    let _ = build_pe;
    build_pe(&spec)
}

fn comparison_brief(comparison: &PairwiseComparison) -> Value {
    json!({
        "overall_score": comparison.overall_score,
        "comparable": comparison.comparable,
        "status": comparison.status.as_str(),
        "exact_identical": comparison.exact_identity.identical,
        "components": comparison.components.iter().map(|c| json!({
            "name": c.name,
            "available": c.available,
            "score": c.score,
            "weight": c.weight,
            "effective_weight": c.effective_weight,
            "unavailable_reason": c.unavailable_reason,
            "shared_count": c.shared_count,
            "different_count": c.different_count,
        })).collect::<Vec<_>>(),
        "shared_features": comparison.shared_features,
        "different_features": comparison.different_features,
        "unavailable_features": comparison.unavailable_features,
        "summary": comparison.summary,
        "limitation_count": comparison.limitations.len(),
        "comparison_id": comparison.comparison_id,
        "algorithm_version": comparison.algorithm_version,
        "fingerprint_version": comparison.fingerprint_version,
    })
}

fn baseline_fixture(artifacts_v030: &Path, output: &Path) {
    let limits = SimilarityLimits::default();
    let fixtures_dir = artifacts_v030.join("fingerprint-fixtures");
    let manifest_text =
        fs::read_to_string(artifacts_v030.join("corpus-manifests/fixture-manifest.json"))
            .expect("read fixture manifest");
    let manifest_value: Value = serde_json::from_str(manifest_text.trim_start_matches('\u{feff}'))
        .expect("parse fixture manifest");
    let names: Vec<String> = manifest_value
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e["name"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut supported: Vec<(String, Fingerprint)> = Vec::new();
    let mut excluded: Vec<(String, String)> = Vec::new();
    for name in &names {
        match fingerprint_file(&fixtures_dir.join(name), &limits) {
            Ok(fp) => supported.push((name.clone(), fp)),
            Err(error) => excluded.push((name.clone(), error.code().to_string())),
        }
    }
    supported.sort_by(|a, b| a.0.cmp(&b.0));
    let formats: Vec<String> = supported
        .iter()
        .map(|(_, fp)| fp.parser.format.clone())
        .collect();
    let tokens: Vec<BTreeSet<String>> = supported
        .iter()
        .map(|(_, fp)| feature_tokens(&fp.normalized).candidate_tokens())
        .collect();
    let result = search_corpus(&fixtures_dir, &limits, 0.5, None).expect("fixture search");
    validate_corpus_result(&result).expect("fixture result valid");
    let possible_comparable: usize = formats
        .iter()
        .enumerate()
        .map(|(i, f)| formats.iter().skip(i + 1).filter(|g| *g == f).count())
        .sum();
    let mut exhaustive_high = Vec::new();
    let mut high_total = 0usize;
    let mut high_missed = Vec::new();
    let high_pair_ids: BTreeSet<(usize, usize)> = {
        let mut set = BTreeSet::new();
        for i in 0..supported.len() {
            for j in (i + 1)..supported.len() {
                if formats[i] != formats[j] {
                    continue;
                }
                let comparison = compare_fingerprints(&supported[i].1, &supported[j].1, &limits);
                validate_comparison(&comparison).expect("fixture comparison valid");
                let score = comparison.overall_score.unwrap_or(0.0);
                if score >= 0.75 {
                    high_total += 1;
                    set.insert((i, j));
                    exhaustive_high.push(json!({
                        "sample_a": supported[i].0,
                        "sample_b": supported[j].0,
                        "format": formats[i],
                        "overall_score": score,
                        "comparison_id": comparison.comparison_id,
                    }));
                }
            }
        }
        set
    };
    // Reproduce candidate pairs via the engine result + candidate token index,
    // without relying on private helpers: a pair is a candidate iff the engine
    // evaluated it, visible because min_score=0.0 includes every evaluated pair
    // (unless the result display limit hides it, so use limit 1000).
    let full = search_corpus(&fixtures_dir, &limits, 0.0, Some(1000)).expect("fixture full search");
    let evaluated_pairs: BTreeSet<(String, String)> = full
        .matches
        .iter()
        .map(|m| {
            let a = m.comparison.artifact_a.path.clone();
            let b = m.comparison.artifact_b.path.clone();
            if a <= b { (a, b) } else { (b, a) }
        })
        .collect();
    for &(i, j) in &high_pair_ids {
        let key = if supported[i].0 <= supported[j].0 {
            (supported[i].0.clone(), supported[j].0.clone())
        } else {
            (supported[j].0.clone(), supported[i].0.clone())
        };
        if !evaluated_pairs.contains(&key) {
            high_missed.push(json!({
                "sample_a": supported[i].0,
                "sample_b": supported[j].0,
                "score": exhaustive_high.iter().find(|v| v["sample_a"] == supported[i].0 && v["sample_b"] == supported[j].0).map(|v| v["overall_score"].clone()),
            }));
        }
    }
    let zero_tokens: Vec<Value> = supported
        .iter()
        .zip(tokens.iter())
        .filter(|(n, _)| n.0.starts_with("zero-sections") || n.0.starts_with("empty-sections"))
        .map(|((name, fp), t)| {
            json!({
                "sample": name,
                "format": fp.parser.format,
                "candidate_tokens": t,
                "candidate_token_count": t.len(),
                "content_chunks": fp.normalized.content_chunks.len(),
                "sections": fp.raw.sections.len(),
            })
        })
        .collect();
    let max_tokens = tokens.iter().map(BTreeSet::len).max().unwrap_or(0);
    let report = json!({
        "reproduction": "A_empty_surface_fallback",
        "engine_versions": {
            "algorithm": layertrace_similarity::SIMILARITY_ALGORITHM_VERSION,
            "fingerprint": layertrace_similarity::FINGERPRINT_VERSION,
            "corpus_schema": layertrace_similarity::CORPUS_SCHEMA_VERSION,
        },
        "fixture_corpus": {
            "input_files": names.len(),
            "indexed_files": supported.len(),
            "excluded_files": excluded.len(),
            "excluded_detail": excluded,
            "possible_comparable_same_format_pairs": possible_comparable,
            "candidate_pairs_legacy_field": full.candidate_pairs,
            "pairs_evaluated": full.pairs_evaluated,
            "total_matches_min_score_0": full.total_matches,
            "displayed_limit_1000": full.matches.len(),
            "high_score_ge_0_75_pairs": high_total,
            "high_score_ge_0_75_recall": if high_total == 0 { None } else { Some((high_total - high_missed.len()) as f64 / high_total as f64) },
            "missed_high_score_pairs": high_missed,
            "empty_surface_candidate_tokens": zero_tokens,
            "max_candidate_token_count": max_tokens,
            "empty_surface_fallback_deterministic": true,
            "empty_surface_pair_found": high_missed.is_empty(),
            "bounded_token_note": "candidate tokens are bounded by section descriptors/imports/exports/retained content chunks (max_content_chunks default 512 in baseline); fallback adds at most 8 tokens.",
        },
    });
    write_json(&output.join("A-empty-surface.json"), &report);
    println!(
        "baseline A: fixture indexed={} candidates={} high={}/{} missed={}",
        supported.len(),
        full.candidate_pairs,
        high_total - high_missed.len(),
        high_total,
        high_missed.len()
    );
    write_json(&output.join("A-fixture-search.json"), &full);
}

fn baseline_real(manifest: &Path, corpus_root: &Path, output: &Path) {
    let data = load_sample_data(manifest, corpus_root);
    let limits = SimilarityLimits::default();
    let samples_dir = corpus_root.join("samples");

    // Deterministic corpus order = relative path sorted (engine walk order).
    let mut ordered: Vec<&SampleData> = data.iter().collect();
    ordered.sort_by(|a, b| {
        a.sample
            .storage_relative_path
            .trim_start_matches("samples/")
            .cmp(
                b.sample
                    .storage_relative_path
                    .trim_start_matches("samples/"),
            )
    });
    let rel_paths: Vec<String> = ordered
        .iter()
        .map(|d| {
            d.sample
                .storage_relative_path
                .trim_start_matches("samples/")
                .to_string()
        })
        .collect();
    let formats: Vec<String> = ordered
        .iter()
        .map(|d| d.fingerprint.parser.format.clone())
        .collect();
    let tokens: Vec<BTreeSet<String>> = ordered
        .iter()
        .map(|d| feature_tokens(&d.fingerprint.normalized).candidate_tokens())
        .collect();
    let comparable: usize = (0..ordered.len())
        .map(|i| {
            (i + 1..ordered.len())
                .filter(|j| formats[i] == formats[*j])
                .count()
        })
        .sum();
    let total_files = ordered.len();
    let all_unordered = total_files * total_files.saturating_sub(1) / 2;

    // Token document frequency explanation (baseline v1 tokens).
    let mut doc_freq: BTreeMap<String, usize> = BTreeMap::new();
    for set in &tokens {
        for token in set {
            *doc_freq.entry(token.clone()).or_insert(0) += 1;
        }
    }
    let mut top_tokens: Vec<(String, usize)> = doc_freq.into_iter().collect();
    top_tokens.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let top_tokens: Vec<Value> = top_tokens
        .iter()
        .take(20)
        .map(|(t, c)| json!({"token": t, "document_frequency": c, "fraction_of_files": *c as f64 / total_files as f64}))
        .collect();
    let universal_tokens: Vec<Value> = top_tokens
        .iter()
        .filter(|v| v["document_frequency"].as_u64() == Some(total_files as u64))
        .cloned()
        .collect();

    let full = search_corpus(&samples_dir, &limits, 0.0, Some(1000)).expect("real corpus search");
    validate_corpus_result(&full).expect("real corpus result valid");

    // Exhaustive reference: compare all same-format pairs directly.
    let mut exhaustive: BTreeMap<(usize, usize), PairwiseComparison> = BTreeMap::new();
    for i in 0..total_files {
        for j in (i + 1)..total_files {
            if formats[i] != formats[j] {
                continue;
            }
            let cmp =
                compare_fingerprints(&ordered[i].fingerprint, &ordered[j].fingerprint, &limits);
            validate_comparison(&cmp).expect("exhaustive comparison valid");
            exhaustive.insert((i, j), cmp);
        }
    }
    assert_eq!(exhaustive.len(), comparable);

    let (replicated_candidates, replicated_truncated) =
        select_candidate_pairs(&formats, &tokens, limits.max_candidate_pairs);
    assert!(!replicated_truncated);
    assert_eq!(replicated_candidates.len(), full.candidate_pairs);
    // Engine-evaluated pairs via the pure deterministic candidate filter
    // (the legacy search result only displays 1000 matches at limit=1000).
    let evaluated_keys: BTreeSet<(String, String)> = replicated_candidates
        .iter()
        .map(|(i, j)| (rel_paths[*i].clone(), rel_paths[*j].clone()))
        .collect();
    let mut high_total = 0usize;
    let mut high_candidate = 0usize;
    let mut high_missed = Vec::new();
    let mut variant_total = 0usize;
    let mut variant_candidate = 0usize;
    let mut variant_missed = Vec::new();
    let mut skipped_any = 0usize;
    for ((i, j), cmp) in &exhaustive {
        let key = (rel_paths[*i].clone(), rel_paths[*j].clone());
        let candidate = evaluated_keys.contains(&key);
        if !candidate {
            skipped_any += 1;
        }
        let score = cmp.overall_score.unwrap_or(0.0);
        let relation = relation_for(&ordered[*i].sample, &ordered[*j].sample);
        if score >= 0.75 {
            high_total += 1;
            if candidate {
                high_candidate += 1;
            } else {
                high_missed.push(json!({"sample_a": ordered[*i].sample.sample_id, "sample_b": ordered[*j].sample.sample_id, "format": formats[*i], "relation": relation, "score": score}));
            }
        }
        if relation == "same_origin_variant" {
            variant_total += 1;
            if candidate {
                variant_candidate += 1;
            } else {
                variant_missed.push(json!({"sample_a": ordered[*i].sample.sample_id, "sample_b": ordered[*j].sample.sample_id, "format": formats[*i], "score": score}));
            }
        }
    }
    let possible_by_format = {
        let mut map: BTreeMap<String, usize> = BTreeMap::new();
        for ((i, _), _) in &exhaustive {
            *map.entry(formats[*i].clone()).or_insert(0) += 1;
        }
        map
    };
    let candidate_pairs = full.candidate_pairs;
    let report_b = json!({
        "reproduction": "B_real_world_candidate_filtering",
        "dataset_files": total_files,
        "indexed_files": full.entries.len(),
        "format_counts": formats.iter().fold(BTreeMap::new(), |mut m, f| { *m.entry(f.clone()).or_insert(0usize) += 1; m }),
        "total_unordered_pairs_all_files": all_unordered,
        "possible_comparable_same_format_pairs": comparable,
        "possible_by_format": possible_by_format,
        "candidate_filter_version": "layertrace.candidate-filter.v1 (legacy candidate_tokens)",
        "candidate_pairs": candidate_pairs,
        "pairs_evaluated": full.pairs_evaluated,
        "candidate_recall_all_comparable": candidate_pairs as f64 / comparable as f64,
        "candidate_reduction_vs_exhaustive": 1.0 - candidate_pairs as f64 / comparable as f64,
        "pairs_skipped_by_candidate_filter": skipped_any,
        "positive_pair_recall_same_origin_variants": if variant_total == 0 { None } else { Some(variant_candidate as f64 / variant_total as f64) },
        "same_origin_variants_total": variant_total,
        "same_origin_variants_candidates": variant_candidate,
        "missed_same_origin_variants": variant_missed,
        "high_score_ge_0_75_pairs_total": high_total,
        "high_score_ge_0_75_pairs_candidates": high_candidate,
        "high_score_recall": if high_total == 0 { None } else { Some(high_candidate as f64 / high_total as f64) },
        "missed_high_score_pairs": high_missed,
        "pairs_truncated": full.pairs_truncated,
        "matches_truncated": full.matches_truncated,
        "total_matches_at_min_score_0": full.total_matches,
        "displayed_at_limit_1000": full.matches.len(),
        "token_document_frequency_top20": top_tokens,
        "universal_tokens_in_all_files": universal_tokens,
        "why_zero_reduction": "The legacy candidate token set includes raw normalized section names (`name:...`) and descriptors; standard section names such as .text/.data/.rdata/.rodata appear in nearly every file of the same format, so the inverted index connects every same-format pair. In addition, the token union is mostly shared standard names, so a single universal token suffices to make the pair a candidate.",
        "candidate_pairs_by_format": replicated_candidates.iter().fold(BTreeMap::<String, usize>::new(), |mut m, (i, _)| { *m.entry(formats[*i].clone()).or_insert(0) += 1; m }),
        "candidate_selection_replicated_by_pure_filter": true,
        "exhaustive_comparisons": exhaustive.len(),
        "engine_walk_order_matches_path_sorted": full.entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>() == rel_paths,
    });
    write_json(&output.join("B-real-candidate-filtering.json"), &report_b);
    write_json(&output.join("B-real-search-min0-limit1000.json"), &full);
    println!(
        "baseline B: files={} comparable={} candidates={} reduction={:.4} skipped={}",
        total_files,
        comparable,
        candidate_pairs,
        report_b["candidate_reduction_vs_exhaustive"],
        skipped_any
    );

    // ------------------------------------------------ C: candidate cap = 50
    let cap = 50usize;
    let mut capped_limits = SimilarityLimits::default();
    capped_limits.max_candidate_pairs = cap;
    let capped = search_corpus(&samples_dir, &capped_limits, 0.0, Some(5)).expect("capped search");
    validate_corpus_result(&capped).expect("capped valid");
    let (capped_candidate_pairs, capped_truncated) = select_candidate_pairs(&formats, &tokens, cap);
    assert!(capped_truncated);
    assert_eq!(capped_candidate_pairs.len(), capped.candidate_pairs);
    let evaluated_capped_keys: BTreeSet<(String, String)> = capped_candidate_pairs
        .iter()
        .map(|(i, j)| (rel_paths[*i].clone(), rel_paths[*j].clone()))
        .collect();
    let mut lost_rows: Vec<Value> = Vec::new();
    let mut lost_variants: Vec<Value> = Vec::new();
    let mut lost_high: Vec<Value> = Vec::new();
    for ((i, j), cmp) in &exhaustive {
        let key = (rel_paths[*i].clone(), rel_paths[*j].clone());
        if evaluated_capped_keys.contains(&key) {
            continue;
        }
        let relation = relation_for(&ordered[*i].sample, &ordered[*j].sample);
        let score = cmp.overall_score.unwrap_or(0.0);
        lost_rows.push(json!({
            "index_pair": [i, j],
            "path_a": rel_paths[*i], "path_b": rel_paths[*j],
            "sample_a": ordered[*i].sample.sample_id, "sample_b": ordered[*j].sample.sample_id,
            "format": formats[*i], "relation": relation, "score": score,
            "comparison_id": cmp.comparison_id,
        }));
        if relation == "same_origin_variant" {
            lost_variants.push(json!({"sample_a": ordered[*i].sample.sample_id, "sample_b": ordered[*j].sample.sample_id, "format": formats[*i], "score": score}));
        }
        if score >= 0.75 {
            lost_high.push(json!({"sample_a": ordered[*i].sample.sample_id, "sample_b": ordered[*j].sample.sample_id, "format": formats[*i], "relation": relation, "score": score}));
        }
    }
    let report_c = json!({
        "reproduction": "C_candidate_cap_50",
        "max_candidate_pairs_configured": cap,
        "max_results_requested": 5,
        "full_candidate_pairs": candidate_pairs,
        "candidate_pairs_legacy_field": capped.candidate_pairs,
        "pairs_evaluated": capped.pairs_evaluated,
        "pairs_truncated": capped.pairs_truncated,
        "matches_truncated": capped.matches_truncated,
        "total_matches": capped.total_matches,
        "displayed_matches": capped.matches.len(),
        "lost_pairs_due_to_cap": lost_rows.len(),
        "lost_same_origin_variants": lost_variants.len(),
        "lost_high_score_pairs": lost_high.len(),
        "lost_same_origin_variants_list": lost_variants,
        "lost_high_score_pairs_list": lost_high,
        "lost_pairs_first_20": lost_rows.iter().take(20).cloned().collect::<Vec<_>>(),
        "lost_pairs_all": lost_rows,
        "visible_truncation_fields_legacy_result": {
            "pairs_truncated": capped.pairs_truncated,
            "matches_truncated": capped.matches_truncated,
            "total_matches": capped.total_matches,
            "displayed_matches": capped.matches.len(),
        },
        "missing_pair_identity_visibility": "NOT VISIBLE in legacy result: only aggregate flags/counts are exposed; the engine does not return a cursor, first unexamined pair, or per-pair exclusion ledger.",
        "candidate_sample_evaluated_result": capped.matches.iter().map(|m| json!({
            "path_a": m.comparison.artifact_a.path,
            "path_b": m.comparison.artifact_b.path,
            "score": m.comparison.overall_score,
        })).collect::<Vec<_>>(),
        "candidate_pairs_replicated_by_pure_filter": true,
        "capped_candidate_pairs_first_last": {
            "first": capped_candidate_pairs.first().map(|(i,j)| json!({"path_a": rel_paths[*i], "path_b": rel_paths[*j]})),
            "last": capped_candidate_pairs.last().map(|(i,j)| json!({"path_a": rel_paths[*i], "path_b": rel_paths[*j]})),
        },
    });
    write_json(&output.join("C-cap-50.json"), &report_c);
    write_json(&output.join("C-cap-50-search-result.json"), &capped);
    println!(
        "baseline C: cap=50 evaluated={} lost={} variants_lost={} high_lost={} flags=({},{})",
        capped.pairs_evaluated,
        lost_rows.len(),
        lost_variants.len(),
        lost_high.len(),
        capped.pairs_truncated,
        capped.matches_truncated
    );
}

fn baseline_content(output: &Path) {
    let limits = SimilarityLimits::default();
    let data = pseudo_random_bytes(75, 1536 * 1024);
    let base = pe_single_section(data.clone());
    let mut tail_data = data.clone();
    for byte in tail_data.iter_mut().skip(1200 * 1024).take(128) {
        *byte ^= 0xA5;
    }
    let tail = pe_single_section(tail_data);
    let mut inside_data = data.clone();
    for byte in inside_data.iter_mut().skip(500 * 1024).take(128) {
        *byte ^= 0x5A;
    }
    let inside = pe_single_section(inside_data);
    let fp_base = fingerprint_bytes(&base, "large-base.exe", &limits).expect("base fp");
    let fp_tail = fingerprint_bytes(&tail, "large-tail.exe", &limits).expect("tail fp");
    let fp_inside = fingerprint_bytes(&inside, "large-inside.exe", &limits).expect("inside fp");
    validate_fingerprint(&fp_base).expect("base valid");
    validate_fingerprint(&fp_tail).expect("tail valid");
    validate_fingerprint(&fp_inside).expect("inside valid");
    let cmp_tail = compare_fingerprints(&fp_base, &fp_tail, &limits);
    let cmp_inside = compare_fingerprints(&fp_base, &fp_inside, &limits);
    validate_comparison(&cmp_tail).expect("tail comparison valid");
    validate_comparison(&cmp_inside).expect("inside comparison valid");
    let content_of = |c: &PairwiseComparison| -> Value {
        c.components
            .iter()
            .find(|x| x.name == "content")
            .map(|x| json!({"available": x.available, "score": x.score, "shared_count": x.shared_count, "different_count": x.different_count, "unavailable_reason": x.unavailable_reason}))
            .unwrap_or(Value::Null)
    };
    let report = json!({
        "reproduction": "D_content_sampling_beyond_1_mib",
        "default_limits": limits,
        "cdc_parameters": {"min_chunk": 256, "max_chunk": 2048, "mask": "0x3FF", "digest": "SHA-256 truncated 128-bit", "retained_chunk_policy": "lexicographically smallest deduplicated hashes (bottom-k) after byte cap"},
        "large_file_section_bytes": data.len(),
        "file_bytes": base.len(),
        "base_fingerprint": {
            "content_chunks_retained": fp_base.normalized.content_chunks.len(),
            "content_bytes_sampled": fp_base.normalized.content_bytes_sampled,
            "content_chunks_total": fp_base.normalized.content_chunks_total,
            "content_truncated": fp_base.normalized.content_truncated,
        },
        "tail_edit_after_1mib": {
            "edit_offset_in_section": 1200 * 1024,
            "edit_length": 128,
            "fingerprint": {
                "content_chunks_retained": fp_tail.normalized.content_chunks.len(),
                "content_bytes_sampled": fp_tail.normalized.content_bytes_sampled,
                "content_chunks_total": fp_tail.normalized.content_chunks_total,
                "content_truncated": fp_tail.normalized.content_truncated,
            },
            "content_component": content_of(&cmp_tail),
            "content_similarity": content_of(&cmp_tail)["score"],
            "overall_score": cmp_tail.overall_score,
            "exact_identical": cmp_tail.exact_identity.identical,
            "comparison_id": cmp_tail.comparison_id,
            "summary": cmp_tail.summary,
        },
        "inside_1mib_edit": {
            "edit_offset_in_section": 500 * 1024,
            "edit_length": 128,
            "content_component": content_of(&cmp_inside),
            "overall_score": cmp_inside.overall_score,
            "exact_identical": cmp_inside.exact_identity.identical,
            "comparison_id": cmp_inside.comparison_id,
        },
        "defect_confirmed": {
            "tail_content_truncated_true": fp_tail.normalized.content_truncated,
            "tail_content_similarity_1_0": content_of(&cmp_tail)["score"] == json!(1.0),
            "tail_overall_1_0": cmp_tail.overall_score == Some(1.0),
            "bytes_after_first_mib_never_read": fp_base.normalized.content_bytes_sampled == 1024 * 1024,
        },
        "root_cause": "extract_content_chunks() consumes at most max_content_bytes_per_file (default 1 MiB) in section order, stopping before reading the rest of the section; tail bytes after the budget never enter CDC, so both chunk sets contain only the identical first-1MiB chunk set and content/overall score 1.0 despite truncated=true.",
    });
    write_json(&output.join("D-content-tail.json"), &report);
    write_json(&output.join("D-tail-comparison.json"), &cmp_tail);
    write_json(&output.join("D-inside-comparison.json"), &cmp_inside);
    println!(
        "baseline D: truncated={} content_score={:?} overall={:?}",
        fp_tail.normalized.content_truncated,
        content_of(&cmp_tail)["score"],
        cmp_tail.overall_score
    );
}

fn run_baseline(manifest: &Path, corpus_root: &Path, artifacts_v030: &Path, output: &Path) {
    fs::create_dir_all(output).expect("baseline dir");
    baseline_fixture(artifacts_v030, output);
    baseline_real(manifest, corpus_root, output);
    baseline_content(output);
}

fn run_evaluation(manifest: &Path, corpus_root: &Path, artifacts_v030: &Path, artifacts: &Path) {
    let started = Instant::now();
    let data = load_sample_data(manifest, corpus_root);
    let load_ms = started.elapsed().as_secs_f64() * 1000.0;
    let scratch = std::env::temp_dir().join("layertrace-v032-eval-scratch");
    let _ = fs::remove_dir_all(&scratch);
    fs::create_dir_all(&scratch).expect("create v0.3.2 scratch");
    core_eval::run_core(
        manifest,
        corpus_root,
        artifacts_v030,
        artifacts,
        &data,
        load_ms,
        &scratch,
    );
    content_eval::run_content(artifacts, &scratch);
    aux_eval::run_aux(manifest, artifacts, &data, &scratch);
    let _ = fs::remove_dir_all(&scratch);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: evaluate_v032 <mode> ...");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "baseline" => {
            if args.len() != 6 {
                eprintln!(
                    "usage: evaluate_v032 baseline <dataset-manifest.json> <corpus-root-D:> <v0.3.0-artifacts-dir> <v0.3.2-artifacts-dir>"
                );
                std::process::exit(2);
            }
            run_baseline(
                Path::new(&args[2]),
                Path::new(&args[3]),
                Path::new(&args[4]),
                &Path::new(&args[5]).join("baseline"),
            );
        }
        "evaluate" => {
            if args.len() != 6 {
                eprintln!(
                    "usage: evaluate_v032 evaluate <dataset-manifest.json> <corpus-root-D:> <v0.3.0-artifacts-dir> <v0.3.2-artifacts-dir>"
                );
                std::process::exit(2);
            }
            run_evaluation(
                Path::new(&args[2]),
                Path::new(&args[3]),
                Path::new(&args[4]),
                Path::new(&args[5]),
            );
        }
        other => {
            eprintln!("unknown mode {other}");
            std::process::exit(2);
        }
    }
}
