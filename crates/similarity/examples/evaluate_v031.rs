//! V0.3.1 independent evaluation harness for the V0.3.0 similarity engine.
//!
//! New evaluation-only example; it does not modify the V0.3.0 production
//! implementation. It computes dataset fingerprints, ground-truth pair
//! comparisons, metrics, candidate-filtering recall, weight sensitivity,
//! normalization ablations, CDC experiments, score-comparability cases,
//! Evidence Graph checks and benchmarks.
//!
//! Usage:
//!   evaluate_v031 <mode> <dataset-manifest.json> <corpus-root-D:> <artifacts-root>

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use layertrace_investigation_graph::{
    GraphExport, GraphLimits, GraphSourceRecord, NodePayload, RelationshipType,
};
use layertrace_similarity::similarity::feature_tokens;
use layertrace_similarity::synthetic::{
    SyntheticPeSection, SyntheticPeSpec, build_pe, macho_baseline, patterned_bytes,
    pseudo_random_bytes,
};
use layertrace_similarity::{
    Fingerprint, PairwiseComparison, SimilarityLimits, build_comparison_graph,
    compare_fingerprints, fingerprint_bytes, fingerprint_file, search_corpus, validate_comparison,
    validate_corpus_result, validate_fingerprint,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const THRESHOLD: f64 = 0.75;
const V030_ARTIFACT_REL: &str = "artifacts/v0.3.0-similarity-engine";

#[derive(Debug, Clone, Deserialize)]
struct Sample {
    sample_id: String,
    split: String,
    project: String,
    origin_group: String,
    source_kind: String,
    source_version: String,
    format_expected: String,
    // Manifest schema field, kept for completeness of the dataset record.
    #[allow(dead_code)]
    architecture_expected: String,
    storage_relative_path: String,
    sha256: String,
    size_bytes: u64,
    // Manifest schema field, kept for completeness of the dataset record.
    #[allow(dead_code)]
    license: String,
    compiler_toolchain: String,
}

#[derive(Debug, Clone)]
struct SampleData {
    sample: Sample,
    path: PathBuf,
    fingerprint: Fingerprint,
}

fn load_samples(manifest: &Path) -> Vec<Sample> {
    let text = fs::read_to_string(manifest).expect("read dataset manifest");
    let text = text.trim_start_matches('\u{feff}');
    let value: Value = serde_json::from_str(text).expect("parse dataset manifest");
    let mut samples: Vec<Sample> =
        serde_json::from_value(value["samples"].clone()).expect("parse dataset samples");
    samples.sort_by(|a, b| a.sample_id.cmp(&b.sample_id));
    samples
}

fn sample_path(corpus_root: &Path, sample: &Sample) -> PathBuf {
    corpus_root.join(sample.storage_relative_path.replace('/', "\\"))
}

fn load_sample_data(manifest: &Path, corpus_root: &Path) -> Vec<SampleData> {
    let limits = SimilarityLimits::default();
    let samples = load_samples(manifest);
    let mut out = Vec::with_capacity(samples.len());
    for sample in samples {
        let path = sample_path(corpus_root, &sample);
        let fp = fingerprint_file(&path, &limits)
            .unwrap_or_else(|error| panic!("fingerprint failed for {}: {error}", sample.sample_id));
        validate_fingerprint(&fp).expect("fingerprint validates");
        assert_eq!(
            fp.exact_identity.sha256, sample.sha256,
            "sha256 mismatch {}",
            sample.sample_id
        );
        assert_eq!(
            fp.exact_identity.size_bytes, sample.size_bytes,
            "size mismatch {}",
            sample.sample_id
        );
        out.push(SampleData {
            sample,
            path,
            fingerprint: fp,
        });
    }
    out
}

fn write_json<T: Serialize>(path: &Path, value: &T) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create output parent");
    }
    let text = serde_json::to_string_pretty(value).expect("serialize json");
    fs::write(path, text).expect("write json");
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

// ---------------------------------------------------------------- metrics

#[derive(Debug, Clone, Default, Serialize)]
struct BinaryMetrics {
    positives: usize,
    negatives: usize,
    threshold: f64,
    tp: usize,
    fp: usize,
    tn: usize,
    fn_count: usize,
    precision: Option<f64>,
    recall: Option<f64>,
    f1: Option<f64>,
    roc_auc: Option<f64>,
    pr_auc: Option<f64>,
    insufficient_sample: bool,
}

fn round6(value: f64) -> f64 {
    ((value * 1_000_000.0).round() / 1_000_000.0).clamp(0.0, 1.0)
}

fn weighted_average_precision(pos_scores: &[f64], neg_scores: &mut [f64]) -> Option<f64> {
    if pos_scores.is_empty() || neg_scores.is_empty() {
        return None;
    }
    // Merge all scores with labels (positive = true).
    let mut all: Vec<(f64, bool)> = pos_scores.iter().map(|s| (*s, true)).collect();
    all.extend(neg_scores.iter().map(|s| (*s, false)));
    all.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.1.cmp(&a.1))
    });
    let total_pos = pos_scores.len() as f64;
    let mut tp = 0.0;
    let mut fp = 0.0;
    let mut prev_recall = 0.0;
    let mut ap = 0.0;
    let mut index = 0usize;
    while index < all.len() {
        let score = all[index].0;
        let mut group_tp = 0.0;
        let mut group_fp = 0.0;
        while index < all.len() && (all[index].0 - score).abs() < 1e-12 {
            if all[index].1 {
                group_tp += 1.0;
            } else {
                group_fp += 1.0;
            }
            index += 1;
        }
        tp += group_tp;
        fp += group_fp;
        let recall = tp / total_pos;
        let precision = tp / (tp + fp);
        ap += (recall - prev_recall) * precision;
        prev_recall = recall;
    }
    Some(ap)
}

fn roc_auc(pos_scores: &[f64], neg_scores: &[f64]) -> Option<f64> {
    if pos_scores.is_empty() || neg_scores.is_empty() {
        return None;
    }
    let mut all: Vec<(f64, bool)> = pos_scores.iter().map(|s| (*s, true)).collect();
    all.extend(neg_scores.iter().map(|s| (*s, false)));
    all.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut pos_rank_sum = 0.0f64;
    let mut index = 0usize;
    let mut rank = 1.0f64;
    while index < all.len() {
        let score = all[index].0;
        let mut end = index;
        while end < all.len() && (all[end].0 - score).abs() < 1e-12 {
            end += 1;
        }
        let count = (end - index) as f64;
        let avg_rank = rank + (count - 1.0) / 2.0;
        for item in &all[index..end] {
            if item.1 {
                pos_rank_sum += avg_rank;
            }
        }
        rank += count;
        index = end;
    }
    let n_pos = pos_scores.len() as f64;
    let n_neg = neg_scores.len() as f64;
    Some((pos_rank_sum - n_pos * (n_pos + 1.0) / 2.0) / (n_pos * n_neg))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PairSummary {
    pair_id: String,
    split: String,
    format: String,
    sample_a: String,
    sample_b: String,
    project_a: String,
    project_b: String,
    relation: String,
    same_origin: bool,
    similar_toolchain: bool,
    comparable: bool,
    status: String,
    exact_identical: bool,
    overall_score: Option<f64>,
    components: BTreeMap<String, Option<f64>>,
    available_components: Vec<String>,
    unavailable_component_count: usize,
    unavailable_features: usize,
    shared_feature_count: usize,
    different_feature_count: usize,
    raw_field_differences: Vec<String>,
    comparison_id: String,
}

fn compute_metrics(
    items: &[&PairSummary],
    positives: impl Fn(&PairSummary) -> bool,
    negatives: impl Fn(&PairSummary) -> bool,
) -> BinaryMetrics {
    let mut pos_scores = Vec::new();
    let mut neg_scores = Vec::new();
    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut tn = 0usize;
    let mut fn_count = 0usize;
    for item in items {
        if let Some(score) = item.overall_score {
            if positives(item) {
                pos_scores.push(score);
                if score >= THRESHOLD {
                    tp += 1;
                } else {
                    fn_count += 1;
                }
            } else if negatives(item) {
                neg_scores.push(score);
                if score >= THRESHOLD {
                    fp += 1;
                } else {
                    tn += 1;
                }
            }
        }
    }
    let precision = if tp + fp > 0 {
        Some(tp as f64 / (tp + fp) as f64)
    } else {
        None
    };
    let recall = if tp + fn_count > 0 {
        Some(tp as f64 / (tp + fn_count) as f64)
    } else {
        None
    };
    let f1 = match (precision, recall) {
        (Some(p), Some(r)) if p + r > 0.0 => Some(2.0 * p * r / (p + r)),
        _ => None,
    };
    BinaryMetrics {
        positives: pos_scores.len(),
        negatives: neg_scores.len(),
        threshold: THRESHOLD,
        tp,
        fp,
        tn,
        fn_count,
        precision,
        recall,
        f1,
        roc_auc: roc_auc(&pos_scores, &neg_scores),
        pr_auc: weighted_average_precision(&pos_scores, &mut neg_scores),
        insufficient_sample: pos_scores.len() < 3 || neg_scores.len() < 3,
    }
}

// --------------------------------------------------------------- modes

fn run_fingerprints(manifest: &Path, corpus_root: &Path, artifacts: &Path) {
    let data = load_sample_data(manifest, corpus_root);
    let mut summaries = Vec::new();
    let mut by_format = BTreeMap::new();
    let mut by_split = BTreeMap::new();
    for item in &data {
        let fp = &item.fingerprint;
        *by_format.entry(fp.parser.format.clone()).or_insert(0usize) += 1;
        *by_split.entry(item.sample.split.clone()).or_insert(0usize) += 1;
        summaries.push(json!({
            "sample_id": item.sample.sample_id,
            "split": item.sample.split,
            "project": item.sample.project,
            "origin_group": item.sample.origin_group,
            "source_kind": item.sample.source_kind,
            "source_version": item.sample.source_version,
            "expected_format": item.sample.format_expected,
            "detected_format": fp.parser.format,
            "architecture": fp.normalized.metadata.architecture,
            "machine_type": fp.normalized.metadata.machine_type,
            "bits": fp.normalized.metadata.bits,
            "endianness": fp.normalized.metadata.endianness,
            "entry_point_present": fp.normalized.metadata.entry_point_present,
            "entry_point_section": fp.normalized.metadata.entry_point_section,
            "section_count": fp.raw.sections.len(),
            "import_library_count": fp.raw.import_libraries.len(),
            "imported_function_count": fp.raw.imported_functions.len(),
            "export_count": fp.raw.exports.len(),
            "content_chunk_count": fp.normalized.content_chunks.len(),
            "content_bytes_sampled": fp.normalized.content_bytes_sampled,
            "content_chunks_total": fp.normalized.content_chunks_total,
            "content_truncated": fp.normalized.content_truncated,
            "parser_notes": fp.parser.notes,
            "diagnostic_codes": fp.parser.diagnostic_codes,
            "exact_sha256": fp.exact_identity.sha256,
            "size_bytes": fp.exact_identity.size_bytes,
            "raw_fingerprint_sha256": fp.raw_fingerprint_sha256,
            "normalized_fingerprint_sha256": fp.normalized_fingerprint_sha256,
            "normalization_rule_count": fp.normalizations.len(),
        }));
    }
    let summary = json!({
        "schema_version": "layertrace.v031.dataset-fingerprints.v1",
        "sample_count": data.len(),
        "by_format": by_format,
        "by_split": by_split,
        "samples": summaries,
        "fingerprint_version": layertrace_similarity::FINGERPRINT_VERSION,
        "limits": SimilarityLimits::default(),
    });
    write_json(
        &artifacts.join("dataset/dataset-fingerprints.json"),
        &summary,
    );
    println!(
        "fingerprints: {} samples {:?} {:?}",
        data.len(),
        by_format,
        by_split
    );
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

fn build_pairs(
    data: &[SampleData],
) -> Vec<(
    String,
    String,
    &SampleData,
    &SampleData,
    &'static str,
    bool,
    bool,
)> {
    let mut pairs = Vec::new();
    for (i, a) in data.iter().enumerate() {
        for b in data.iter().skip(i + 1) {
            if a.sample.split != b.sample.split
                || a.sample.format_expected != b.sample.format_expected
            {
                continue;
            }
            let same_origin = a.sample.project == b.sample.project;
            let pair_id = format!(
                "{}-{}-{}--{}",
                a.sample.split, a.sample.format_expected, a.sample.sample_id, b.sample.sample_id
            );
            let (relation, similar_toolchain) = if same_origin {
                if tool_name(&a.sample) == tool_name(&b.sample) {
                    ("same_origin_variant", true)
                } else {
                    ("same_project_sibling", true)
                }
            } else {
                let similar = toolchain_family(&a.sample) == toolchain_family(&b.sample);
                (
                    if similar {
                        "similar_structure_same_toolchain"
                    } else {
                        "negative_different_toolchain"
                    },
                    similar,
                )
            };
            pairs.push((
                pair_id,
                a.sample.format_expected.clone(),
                a,
                b,
                relation,
                same_origin,
                similar_toolchain,
            ));
        }
    }
    pairs
}

fn run_ground_truth(manifest: &Path, corpus_root: &Path, artifacts: &Path) {
    let data = load_sample_data(manifest, corpus_root);
    let limits = SimilarityLimits::default();
    let pairs = build_pairs(&data);
    let mut ground_truth = Vec::new();
    let mut summaries: Vec<PairSummary> = Vec::new();
    let mut full_comparisons: Vec<PairwiseComparison> = Vec::new();
    for (pair_id, format, a, b, relation, same_origin, similar_toolchain) in &pairs {
        let comparison = compare_fingerprints(&a.fingerprint, &b.fingerprint, &limits);
        validate_comparison(&comparison).expect("comparison validates");
        let mut components = BTreeMap::new();
        let mut available = Vec::new();
        for component in &comparison.components {
            components.insert(component.name.clone(), component.score);
            if component.available {
                available.push(component.name.clone());
            }
        }
        let summary = PairSummary {
            pair_id: pair_id.clone(),
            split: a.sample.split.clone(),
            format: format.clone(),
            sample_a: a.sample.sample_id.clone(),
            sample_b: b.sample.sample_id.clone(),
            project_a: a.sample.project.clone(),
            project_b: b.sample.project.clone(),
            relation: relation.to_string(),
            same_origin: *same_origin,
            similar_toolchain: *similar_toolchain,
            comparable: comparison.comparable,
            status: comparison.status.as_str().to_string(),
            exact_identical: comparison.exact_identity.identical,
            overall_score: comparison.overall_score,
            components,
            available_components: available,
            unavailable_component_count: comparison
                .components
                .iter()
                .filter(|c| !c.available)
                .count(),
            unavailable_features: comparison.unavailable_features.len(),
            shared_feature_count: comparison.shared_features.len(),
            different_feature_count: comparison.different_features.len(),
            raw_field_differences: comparison.raw_field_differences.clone(),
            comparison_id: comparison.comparison_id.clone(),
        };
        summaries.push(summary);
        ground_truth.push(json!({
            "pair_id": pair_id,
            "split": a.sample.split,
            "format": format,
            "sample_a": a.sample.sample_id,
            "sample_b": b.sample.sample_id,
            "project_a": a.sample.project,
            "project_b": b.sample.project,
            "relation": relation,
            "same_origin": same_origin,
            "similar_toolchain": similar_toolchain,
            "exact_identity_expected": false,
            "label_note": match *relation {
                "same_origin_variant" => "same upstream project and same tool/binary identity, differing version/build/flags",
                "same_project_sibling" => "same upstream project but different tool/binary; shared build ecosystem but not a same-source variant",
                "similar_structure_same_toolchain" => "different projects sharing format and compiler/runtime family; structural confounder, not origin proof",
                _ => "different projects and different toolchain/runtime family",
            }
        }));
        full_comparisons.push(comparison);
    }
    // Include cross-format/cross-split counts for transparency.
    let total_pairs_all = data.len() * data.len().saturating_sub(1) / 2;
    let same_format_all = {
        let mut sum = 0usize;
        for fmt in ["PE", "ELF", "MACH_O"] {
            let n = data
                .iter()
                .filter(|d| d.sample.format_expected == fmt)
                .count();
            sum += n * n.saturating_sub(1) / 2;
        }
        sum
    };
    write_json(
        &artifacts.join("ground-truth/ground-truth.json"),
        &json!({
            "schema_version": "layertrace.v031.ground-truth.v1",
            "generated_pairs": ground_truth.len(),
            "total_dataset_files": data.len(),
            "total_unordered_pairs_all_files": total_pairs_all,
            "total_same_format_pairs_all_splits": same_format_all,
            "cross_format_or_cross_split_pairs_not_scored": total_pairs_all - ground_truth.len(),
            "relation_definitions": {
                "same_origin_variant": "same upstream project and same tool identity (or controlled same source) with different version/build/flags",
                "same_project_sibling": "same upstream project/package but a different binary/tool; excluded from variant positive and independent-negatives metrics, reported separately",
                "similar_structure_same_toolchain": "different upstream projects sharing format and compiler/runtime family; intentional structural confounder",
                "negative_different_toolchain": "different upstream projects and different toolchain/runtime family"
            },
            "pairs": ground_truth
        }),
    );
    write_json(
        &artifacts.join("ground-truth/pair-comparisons.json"),
        &summaries,
    );

    // Metrics per split and format for two schemes.
    let schemes = [
        "variant_vs_all_other_origin",
        "variant_vs_different_toolchain",
    ];
    let mut metrics = serde_json::Map::new();
    for scheme in schemes {
        let mut by_split_format = serde_json::Map::new();
        for split in ["development", "calibration", "test"] {
            for format in ["PE", "ELF", "MACH_O"] {
                let items: Vec<&PairSummary> = summaries
                    .iter()
                    .filter(|p| p.split == split && p.format == format)
                    .collect();
                let m = if scheme == "variant_vs_all_other_origin" {
                    compute_metrics(
                        &items,
                        |p| p.relation == "same_origin_variant",
                        |p| {
                            p.relation.starts_with("similar_structure")
                                || p.relation == "negative_different_toolchain"
                        },
                    )
                } else {
                    compute_metrics(
                        &items,
                        |p| p.relation == "same_origin_variant",
                        |p| p.relation == "negative_different_toolchain",
                    )
                };
                by_split_format.insert(
                    format!("{split}:{format}"),
                    serde_json::to_value(m).unwrap(),
                );
            }
        }
        metrics.insert(scheme.to_string(), Value::Object(by_split_format));
    }
    // Non-metric categories reported separately: siblings and same-toolchain confounders.
    let category_stats = |relation: &str| -> Value {
        let items: Vec<&PairSummary> = summaries
            .iter()
            .filter(|p| p.relation == relation)
            .collect();
        let scores: Vec<f64> = items.iter().filter_map(|p| p.overall_score).collect();
        let mean = if scores.is_empty() {
            None
        } else {
            Some(scores.iter().sum::<f64>() / scores.len() as f64)
        };
        let max = scores
            .iter()
            .cloned()
            .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.max(v))));
        json!({
            "count": items.len(),
            "scores_ge_threshold_0_75": scores.iter().filter(|s| **s >= THRESHOLD).count(),
            "mean_score": mean,
            "max_score": max,
            "samples": items.iter().take(20).map(|p| json!({
                "pair_id": p.pair_id, "split": p.split, "format": p.format,
                "sample_a": p.sample_a, "sample_b": p.sample_b, "overall_score": p.overall_score,
                "components": p.components
            })).collect::<Vec<_>>(),
            "by_split_format_counts": {
                "development": items.iter().filter(|p| p.split=="development").count(),
                "calibration": items.iter().filter(|p| p.split=="calibration").count(),
                "test": items.iter().filter(|p| p.split=="test").count(),
            }
        })
    };
    write_json(
        &artifacts.join("ground-truth/metrics-real.json"),
        &json!({
            "schema_version": "layertrace.v031.real-metrics.v1",
            "working_threshold": THRESHOLD,
            "note": "Pairs are correlated within projects; raw counts are reported and positive counts in held-out test are tiny (3/3/2 for PE/ELF/Mach-O), so rates are unstable and insufficient for population error estimates. No naive pair-level confidence interval is claimed. Similar-toolchain different-origin pairs are confounders; same-project siblings are reported separately and excluded from variant/negative metrics.",
            "schemes": metrics,
            "separate_categories": {
                "same_project_sibling": category_stats("same_project_sibling"),
                "similar_structure_same_toolchain": category_stats("similar_structure_same_toolchain")
            },
            "split_counts": {
                "development": data.iter().filter(|d| d.sample.split=="development").count(),
                "calibration": data.iter().filter(|d| d.sample.split=="calibration").count(),
                "test": data.iter().filter(|d| d.sample.split=="test").count(),
            }
        }),
    );

    // False positives / false negatives at fixed threshold 0.75 across all splits.
    let mut fp = Vec::new();
    let mut fn_list = Vec::new();
    for (summary, comparison) in summaries.iter().zip(full_comparisons.iter()) {
        let score = summary.overall_score.unwrap_or(0.0);
        if (summary.relation.starts_with("similar_structure")
            || summary.relation == "negative_different_toolchain")
            && score >= THRESHOLD
        {
            fp.push(json!({
                "pair": summary,
                "comparison_summary": comparison.summary,
                "unavailable_features": comparison.unavailable_features,
                "shared_features": comparison.shared_features,
                "different_features": comparison.different_features,
                "comparison_id": comparison.comparison_id,
            }));
        }
        if summary.relation == "same_origin_variant" && score < THRESHOLD {
            fn_list.push(json!({
                "pair": summary,
                "comparison_summary": comparison.summary,
                "unavailable_features": comparison.unavailable_features,
                "shared_features": comparison.shared_features,
                "different_features": comparison.different_features,
            }));
        }
    }
    write_json(
        &artifacts.join("ground-truth/false-positives-real.json"),
        &json!({
            "threshold": THRESHOLD,
            "count": fp.len(),
            "definition": "different-origin pair with overall structural score >= threshold (origin-discrimination false positive; includes same-toolchain similar-structure confounders)",
            "cases": fp
        }),
    );
    write_json(
        &artifacts.join("ground-truth/false-negatives-real.json"),
        &json!({
            "threshold": THRESHOLD,
            "count": fn_list.len(),
            "definition": "same-origin pair with overall structural score < threshold",
            "cases": fn_list
        }),
    );

    // Exact identity with a copied path (no executable execution).
    let src = data
        .iter()
        .find(|d| d.sample.sample_id == "controlled_o2")
        .expect("controlled_o2 present");
    let tmp_dir = corpus_root.join("tmp-exact-identity");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("create tmp exact dir");
    let copy_path = tmp_dir.join("copy with spaces & unicode-ملف.exe");
    fs::copy(&src.path, &copy_path).expect("copy exact sample");
    let left = fingerprint_file(&src.path, &limits).expect("fp left");
    let right = fingerprint_file(&copy_path, &limits).expect("fp right");
    let exact_cmp = compare_fingerprints(&left, &right, &limits);
    validate_comparison(&exact_cmp).expect("exact comparison validates");
    let graph = build_comparison_graph(&exact_cmp, &GraphLimits::default()).expect("exact graph");
    let exact_graph_validation = graph.validate(&GraphLimits::default());
    let evidence_confirmed = graph.nodes.iter().any(|node| match &node.payload {
        NodePayload::Evidence(evidence) => {
            evidence.confidence == layertrace_core::Confidence::Confirmed
        }
        _ => false,
    });
    write_json(
        &artifacts.join("ground-truth/exact-identity.json"),
        &json!({
            "source_sample": src.sample.sample_id,
            "copy_path_label_has_unicode_and_spaces": true,
            "exact_identical": exact_cmp.exact_identity.identical,
            "status": exact_cmp.status.as_str(),
            "overall_score": exact_cmp.overall_score,
            "comparison_id_equal": {
                "left_fp": left.normalized_fingerprint_sha256 == right.normalized_fingerprint_sha256,
                "raw_fp": left.raw_fingerprint_sha256 == right.raw_fingerprint_sha256,
            },
            "graph_valid": exact_graph_validation.valid,
            "graph_evidence_confirmed": evidence_confirmed,
            "comparison_id": exact_cmp.comparison_id,
        }),
    );
    let _ = fs::remove_dir_all(&tmp_dir);

    println!(
        "ground-truth: {} pairs ({} cross-format/cross-split excluded); fp={} fn={}",
        summaries.len(),
        total_pairs_all - summaries.len(),
        fp.len(),
        fn_list.len()
    );
}

// ------------------------------------------------------- candidate mode

fn replicate_candidate_pairs(
    formats: &[String],
    tokens: &[std::collections::BTreeSet<String>],
    cap: usize,
) -> (BTreeSet<(usize, usize)>, bool) {
    let mut index: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (position, token_set) in tokens.iter().enumerate() {
        for token in token_set {
            index.entry(token.clone()).or_default().push(position);
        }
    }
    let mut pairs = BTreeSet::new();
    let mut truncated = false;
    'tokens: for positions in index.values() {
        for left in 0..positions.len() {
            for right in (left + 1)..positions.len() {
                let (i, j) = (positions[left], positions[right]);
                let (i, j) = if i < j { (i, j) } else { (j, i) };
                if formats[i] != formats[j] {
                    continue;
                }
                if pairs.contains(&(i, j)) {
                    continue;
                }
                if pairs.len() >= cap {
                    truncated = true;
                    break 'tokens;
                }
                pairs.insert((i, j));
            }
        }
    }
    (pairs, truncated)
}

fn run_candidate(manifest: &Path, corpus_root: &Path, artifacts: &Path) {
    let data = load_sample_data(manifest, corpus_root);
    let limits = SimilarityLimits::default();

    // Corpus order is the same deterministic relative-path order used by
    // search_corpus: samples/<format>/<sample_id>.<ext> sorted by relative path.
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

    let samples_dir = corpus_root.join("samples");
    let full_result =
        search_corpus(&samples_dir, &limits, 0.0, Some(1000)).expect("real corpus search");
    validate_corpus_result(&full_result).expect("real corpus result validates");
    let (full_candidates, full_truncated) =
        replicate_candidate_pairs(&formats, &tokens, limits.max_candidate_pairs);
    assert!(!full_truncated);
    assert_eq!(
        full_candidates.len(),
        full_result.candidate_pairs,
        "replicated candidate count matches engine"
    );
    assert_eq!(full_result.pairs_evaluated, full_candidates.len());
    assert_eq!(full_result.entries.len(), ordered.len());
    for (pos, entry) in full_result.entries.iter().enumerate() {
        assert_eq!(
            entry.path, rel_paths[pos],
            "entry order matches corpus walk"
        );
    }

    // Exhaustive same-format comparison over all 83 real files.
    let total_files = ordered.len();
    let total_unordered_all = total_files * total_files.saturating_sub(1) / 2;
    let possible_same_format: usize = formats
        .iter()
        .enumerate()
        .map(|(i, f)| formats.iter().skip(i + 1).filter(|g| *g == f).count())
        .sum();
    let mut exhaustive: BTreeMap<(usize, usize), PairwiseComparison> = BTreeMap::new();
    for i in 0..total_files {
        for j in (i + 1)..total_files {
            if formats[i] != formats[j] {
                continue;
            }
            let comparison =
                compare_fingerprints(&ordered[i].fingerprint, &ordered[j].fingerprint, &limits);
            validate_comparison(&comparison).expect("exhaustive comparison validates");
            exhaustive.insert((i, j), comparison);
        }
    }
    assert_eq!(exhaustive.len(), possible_same_format);

    let relation_for = |i: usize, j: usize| -> String {
        let a = &ordered[i].sample;
        let b = &ordered[j].sample;
        if a.project == b.project {
            if tool_name(a) == tool_name(b) {
                "same_origin_variant".to_string()
            } else {
                "same_project_sibling".to_string()
            }
        } else if toolchain_family(a) == toolchain_family(b) {
            "similar_structure_same_toolchain".to_string()
        } else {
            "negative_different_toolchain".to_string()
        }
    };

    let mut skipped = Vec::new();
    let mut high_score_pairs = 0usize;
    let mut high_score_candidates = 0usize;
    let mut missed_high_score = Vec::new();
    let mut same_origin_pairs = 0usize;
    let mut same_origin_candidates = 0usize;
    let mut missed_same_origin = Vec::new();
    let mut skipped_by_format: BTreeMap<String, usize> = BTreeMap::new();
    let mut candidates_by_format: BTreeMap<String, usize> = BTreeMap::new();
    let mut possible_by_format: BTreeMap<String, usize> = BTreeMap::new();
    for ((i, j), comparison) in &exhaustive {
        let fmt = formats[*i].clone();
        *possible_by_format.entry(fmt.clone()).or_insert(0) += 1;
        let candidate = full_candidates.contains(&(*i, *j));
        if candidate {
            *candidates_by_format.entry(fmt.clone()).or_insert(0) += 1;
        } else {
            *skipped_by_format.entry(fmt.clone()).or_insert(0) += 1;
        }
        let score = comparison.overall_score.unwrap_or(0.0);
        let relation = relation_for(*i, *j);
        let is_same_origin = relation == "same_origin_variant";
        if is_same_origin {
            same_origin_pairs += 1;
            if candidate {
                same_origin_candidates += 1;
            } else {
                missed_same_origin.push(json!({
                    "sample_a": ordered[*i].sample.sample_id, "sample_b": ordered[*j].sample.sample_id,
                    "format": fmt, "score": score, "comparison_id": comparison.comparison_id,
                    "candidate_tokens_a": tokens[*i], "candidate_tokens_b": tokens[*j],
                }));
            }
        }
        if score >= THRESHOLD {
            high_score_pairs += 1;
            if candidate {
                high_score_candidates += 1;
            } else {
                missed_high_score.push(json!({
                    "sample_a": ordered[*i].sample.sample_id, "sample_b": ordered[*j].sample.sample_id,
                    "format": fmt, "relation": relation, "score": score,
                    "components": comparison.components.iter().map(|c| (c.name.clone(), c.score)).collect::<BTreeMap<_,_>>(),
                    "candidate_tokens_a": tokens[*i], "candidate_tokens_b": tokens[*j],
                    "comparison_id": comparison.comparison_id,
                }));
            }
        }
        if !candidate {
            skipped.push((
                *i,
                *j,
                fmt,
                relation,
                score,
                comparison.comparison_id.clone(),
            ));
        }
    }
    let skipped_count = skipped.len();
    let max_skipped_score = skipped
        .iter()
        .map(|x| x.4)
        .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.max(v))));
    let empty_token_files: Vec<String> = ordered
        .iter()
        .enumerate()
        .filter(|(idx, _)| tokens[*idx].is_empty())
        .map(|(_, d)| d.sample.sample_id.clone())
        .collect();

    write_json(
        &artifacts.join("candidate-filtering/real-corpus-search.json"),
        &serde_json::to_value(&full_result).unwrap(),
    );
    write_json(
        &artifacts.join("candidate-filtering/real-candidate-filtering.json"),
        &json!({
            "schema_version": "layertrace.v031.candidate-filtering.real.v1",
            "input_files": total_files,
            "valid_indexed_files": full_result.entries.len(),
            "excluded_files": full_result.skipped_count,
            "total_unordered_pairs_all_files": total_unordered_all,
            "possible_same_format_pairs_all_indexed": possible_same_format,
            "candidate_pairs": full_candidates.len(),
            "evaluated_pairs": full_result.pairs_evaluated,
            "skipped_pairs_by_candidate_filter": skipped_count,
            "candidate_recall_all_comparable": full_candidates.len() as f64 / possible_same_format as f64,
            "reduction_vs_exhaustive_same_format": 1.0 - (full_candidates.len() as f64 / possible_same_format as f64),
            "same_origin_variant_pairs_total": same_origin_pairs,
            "same_origin_variant_pairs_candidates": same_origin_candidates,
            "positive_pair_recall": if same_origin_pairs == 0 { None } else { Some(same_origin_candidates as f64 / same_origin_pairs as f64) },
            "missed_same_origin_variants": missed_same_origin,
            "high_score_ge_0_75_pairs_total": high_score_pairs,
            "high_score_ge_0_75_pairs_candidates": high_score_candidates,
            "high_score_recall": if high_score_pairs == 0 { None } else { Some(high_score_candidates as f64 / high_score_pairs as f64) },
            "missed_high_score_pairs": missed_high_score,
            "max_score_among_skipped_pairs": max_skipped_score,
            "skipped_by_format": skipped_by_format,
            "candidate_by_format": candidates_by_format,
            "possible_by_format": possible_by_format,
            "empty_candidate_token_files": empty_token_files,
            "pairs_truncated": full_result.pairs_truncated,
            "matches_truncated": full_result.matches_truncated,
            "search_total_matches_at_min_score_0": full_result.total_matches,
            "search_displayed_matches_at_limit_1000": full_result.matches.len(),
            "validation": {
                "replicated_candidates_equal_engine": true,
                "engine_entries_equal_indexed_files": true,
                "engine_total_matches_equal_candidates": full_result.total_matches == full_candidates.len(),
            }
        }),
    );

    // Cap behavior test: max_candidate_pairs = 50, displayed limit 5.
    let cap = 50usize;
    let capped_limits = SimilarityLimits {
        max_candidate_pairs: cap,
        ..Default::default()
    };
    let capped_result =
        search_corpus(&samples_dir, &capped_limits, 0.0, Some(5)).expect("capped search");
    validate_corpus_result(&capped_result).expect("capped result validates");
    let (capped_pairs, capped_truncated) = replicate_candidate_pairs(&formats, &tokens, cap);
    assert!(capped_truncated);
    assert_eq!(capped_pairs.len(), capped_result.candidate_pairs);
    assert_eq!(capped_result.pairs_evaluated, capped_pairs.len());
    let lost_pairs: Vec<(usize, usize)> =
        full_candidates.difference(&capped_pairs).copied().collect();
    let mut lost_same_origin = Vec::new();
    let mut lost_high_score = Vec::new();
    for (i, j) in &lost_pairs {
        if let Some(comparison) = exhaustive.get(&(*i, *j)) {
            let score = comparison.overall_score.unwrap_or(0.0);
            let relation = relation_for(*i, *j);
            if relation == "same_origin_variant" {
                lost_same_origin.push(json!({
                    "sample_a": ordered[*i].sample.sample_id, "sample_b": ordered[*j].sample.sample_id,
                    "format": formats[*i], "score": score
                }));
            }
            if score >= THRESHOLD {
                lost_high_score.push(json!({
                    "sample_a": ordered[*i].sample.sample_id, "sample_b": ordered[*j].sample.sample_id,
                    "format": formats[*i], "relation": relation, "score": score
                }));
            }
        }
    }
    write_json(
        &artifacts.join("candidate-filtering/cap-behavior.json"),
        &json!({
            "schema_version": "layertrace.v031.candidate-cap.v1",
            "max_candidate_pairs_configured": cap,
            "max_results_requested": 5,
            "pairs_truncated": capped_result.pairs_truncated,
            "matches_truncated": capped_result.matches_truncated,
            "candidate_pairs": capped_result.candidate_pairs,
            "evaluated_pairs": capped_result.pairs_evaluated,
            "total_matches": capped_result.total_matches,
            "displayed_matches": capped_result.matches.len(),
            "full_candidate_pairs": full_candidates.len(),
            "lost_pairs_due_to_cap": lost_pairs.len(),
            "lost_same_origin_variants": lost_same_origin.len(),
            "lost_same_origin_examples": lost_same_origin.iter().take(10).cloned().collect::<Vec<_>>(),
            "lost_high_score_pairs": lost_high_score.len(),
            "lost_high_score_examples": lost_high_score.iter().take(10).cloned().collect::<Vec<_>>(),
            "user_visible_truncation_flags": ["pairs_truncated", "matches_truncated"],
            "engine_result_flags_verified": capped_result.pairs_truncated && capped_result.matches_truncated,
            "note": "Cap truncation is reported explicitly in JSON fields and in human output; lost pairs are not listed by the engine, only counts/flags."
        }),
    );

    // V0.3.0 synthetic fixture corpus arithmetic and candidate recall
    // (baseline artifact values preserved separately; current engine counts
    // reflect the V0.3.1 empty-surface fallback fix).
    let v030_dir = artifacts
        .parent()
        .map(|p| p.join("v0.3.0-similarity-engine"))
        .unwrap_or_else(|| PathBuf::from(V030_ARTIFACT_REL));
    let fixtures_dir = v030_dir.join("fingerprint-fixtures");
    let v030_corpus_artifact: Value = serde_json::from_str(
        fs::read_to_string(v030_dir.join("corpus-manifests/corpus-search-result.json"))
            .expect("read v030 corpus result")
            .trim_start_matches('\u{feff}'),
    )
    .expect("parse v030 corpus result");
    let v030_artifact_candidates = v030_corpus_artifact["candidate_pairs"]
        .as_u64()
        .unwrap_or(0) as usize;
    let v030_artifact_total_matches =
        v030_corpus_artifact["total_matches"].as_u64().unwrap_or(0) as usize;
    let v030_artifact_displayed = v030_corpus_artifact["matches"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    let v030_artifact_entries = v030_corpus_artifact["entries"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    let v030_artifact_skipped =
        v030_corpus_artifact["skipped_count"].as_u64().unwrap_or(0) as usize;
    let manifest_text = fs::read_to_string(v030_dir.join("corpus-manifests/fixture-manifest.json"))
        .unwrap_or_default();
    let manifest_value: Value =
        serde_json::from_str(manifest_text.trim_start_matches('\u{feff}')).unwrap_or(Value::Null);
    let fixture_names: Vec<String> = manifest_value
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e["name"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut fixture_fps: Vec<(String, Result<Fingerprint, String>)> = Vec::new();
    for name in &fixture_names {
        let path = fixtures_dir.join(name);
        match fingerprint_file(&path, &limits) {
            Ok(fp) => fixture_fps.push((name.clone(), Ok(fp))),
            Err(error) => fixture_fps.push((name.clone(), Err(error.code().to_string()))),
        }
    }
    let mut fixture_supported: Vec<(String, Fingerprint)> = fixture_fps
        .iter()
        .filter_map(|(name, fp)| fp.as_ref().ok().map(|f| (name.clone(), f.clone())))
        .collect();
    fixture_supported.sort_by(|a, b| a.0.cmp(&b.0));
    let fixture_excluded: Vec<(String, String)> = fixture_fps
        .iter()
        .filter_map(|(name, fp)| fp.as_ref().err().map(|e| (name.clone(), e.clone())))
        .collect();
    let f_formats: Vec<String> = fixture_supported
        .iter()
        .map(|(_, fp)| fp.parser.format.clone())
        .collect();
    let f_tokens: Vec<BTreeSet<String>> = fixture_supported
        .iter()
        .map(|(_, fp)| feature_tokens(&fp.normalized).candidate_tokens())
        .collect();
    let f_search = search_corpus(&fixtures_dir, &limits, 0.5, None).expect("v030 fixture search");
    validate_corpus_result(&f_search).expect("v030 fixture search validates");
    let (f_candidates, f_capped) =
        replicate_candidate_pairs(&f_formats, &f_tokens, limits.max_candidate_pairs);
    assert_eq!(f_candidates.len(), f_search.candidate_pairs);
    let f_total_possible_all = fixture_names.len() * fixture_names.len().saturating_sub(1) / 2;
    let f_total_possible_indexed_unordered =
        fixture_supported.len() * fixture_supported.len().saturating_sub(1) / 2;
    let f_possible_comparable = f_formats
        .iter()
        .enumerate()
        .map(|(i, f)| f_formats.iter().skip(i + 1).filter(|g| *g == f).count())
        .sum::<usize>();
    let mut f_exhaustive: Vec<(usize, usize, f64, String)> = Vec::new();
    for i in 0..fixture_supported.len() {
        for j in (i + 1)..fixture_supported.len() {
            if f_formats[i] != f_formats[j] {
                continue;
            }
            let comparison =
                compare_fingerprints(&fixture_supported[i].1, &fixture_supported[j].1, &limits);
            f_exhaustive.push((
                i,
                j,
                comparison.overall_score.unwrap_or(0.0),
                comparison.comparison_id.clone(),
            ));
        }
    }
    let mut f_high_total = 0usize;
    let mut f_high_candidate = 0usize;
    let mut f_missed_high = Vec::new();
    let mut f_missed_any_same_origin = Vec::new();
    for (i, j, score, _cid) in &f_exhaustive {
        let candidate = f_candidates.contains(&(*i, *j));
        if *score >= 0.75 {
            f_high_total += 1;
            if candidate {
                f_high_candidate += 1;
            } else {
                f_missed_high.push(json!({
                    "sample_a": fixture_supported[*i].0, "sample_b": fixture_supported[*j].0,
                    "format": f_formats[*i], "score": score,
                    "candidate_tokens_a": f_tokens[*i], "candidate_tokens_b": f_tokens[*j],
                }));
            }
        }
        if !candidate {
            let a = &fixture_supported[*i].0;
            let b = &fixture_supported[*j].0;
            if a.starts_with("zero-sections") && b.starts_with("zero-sections")
                || a.starts_with("empty-sections") && b.starts_with("empty-sections")
            {
                f_missed_any_same_origin
                    .push(json!({"sample_a": a, "sample_b": b, "score": score}));
            }
        }
    }
    let current_high_missed = f_missed_high.len();
    let current_zero_empty_missed = f_missed_any_same_origin.len();
    let baseline_artifact_counts_ok = v030_artifact_entries == 30
        && v030_artifact_skipped == 6
        && v030_artifact_candidates == 195
        && v030_artifact_total_matches == 139
        && v030_artifact_displayed == 20;
    let post_fix_counts_ok = f_search.entries.len() == v030_artifact_entries
        && f_search.skipped_count == v030_artifact_skipped
        && f_search.candidate_pairs == v030_artifact_candidates + 1
        && f_search.total_matches == v030_artifact_total_matches + 1
        && current_high_missed == 0
        && current_zero_empty_missed == 0;
    let zero_pair_candidate = fixture_supported
        .iter()
        .enumerate()
        .filter(|(_, (name, _))| name.starts_with("zero-sections"))
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    let zero_pair_is_candidate = zero_pair_candidate.len() == 2
        && f_candidates.contains(&(zero_pair_candidate[0], zero_pair_candidate[1]));
    write_json(
        &artifacts.join("candidate-filtering/v030-fixture-search.json"),
        &serde_json::to_value(&f_search).unwrap(),
    );
    write_json(
        &artifacts.join("corpus/v030-corpus-arithmetic.json"),
        &json!({
            "schema_version": "layertrace.v031.corpus-arithmetic.v1",
            "source_artifacts": ["artifacts/v0.3.0-similarity-engine/fingerprint-fixtures",
                                 "artifacts/v0.3.0-similarity-engine/corpus-manifests/corpus-search-result.json",
                                 "artifacts/v0.3.0-similarity-engine/corpus-manifests/corpus-search-summary.json"],
            "input_files": fixture_names.len(),
            "valid_indexed_files": fixture_supported.len(),
            "excluded_files": fixture_excluded.len(),
            "excluded_detail": fixture_excluded,
            "possible_pairs_all_input_files": f_total_possible_all,
            "possible_pairs_all_indexed_ignoring_format": f_total_possible_indexed_unordered,
            "possible_comparable_same_format_pairs_indexed": f_possible_comparable,
            "v030_artifact_counts": {
                "entries": v030_artifact_entries,
                "skipped": v030_artifact_skipped,
                "candidate_pairs": v030_artifact_candidates,
                "total_matches_at_min_score_0_5": v030_artifact_total_matches,
                "displayed_results_explicit_limit_20": v030_artifact_displayed,
                "matches_truncated": v030_corpus_artifact["matches_truncated"],
                "pairs_truncated": v030_corpus_artifact["pairs_truncated"],
                "display_limit_used_by_generator": 20,
            },
            "post_fix_engine_counts": {
                "candidate_pairs": f_search.candidate_pairs,
                "evaluated_pairs": f_search.pairs_evaluated,
                "skipped_by_candidate_filter": f_possible_comparable - f_search.candidate_pairs,
                "total_matches_at_min_score_0_5": f_search.total_matches,
                "displayed_results_default_limit_50": f_search.matches.len(),
                "matches_truncated": f_search.matches_truncated,
                "pairs_truncated": f_search.pairs_truncated,
            },
            "candidate_pairs": v030_artifact_candidates,
            "evaluated_pairs": v030_artifact_candidates,
            "skipped_by_candidate_filter": f_possible_comparable - v030_artifact_candidates,
            "matched_pairs_at_min_score_0_5": v030_artifact_total_matches,
            "displayed_results_v030_explicit_limit_20": v030_artifact_displayed,
            "matches_truncated": v030_corpus_artifact["matches_truncated"],
            "pairs_truncated": v030_corpus_artifact["pairs_truncated"],
            "candidate_ratio_using_all_input_pairs_630": v030_artifact_candidates as f64 / f_total_possible_all as f64,
            "candidate_ratio_using_indexed_unordered_435": v030_artifact_candidates as f64 / f_total_possible_indexed_unordered as f64,
            "candidate_ratio_using_comparable_same_format_282": v030_artifact_candidates as f64 / f_possible_comparable as f64,
            "matched_ratio_of_candidates": v030_artifact_total_matches as f64 / v030_artifact_candidates as f64,
            "displayed_ratio_of_matched": v030_artifact_displayed as f64 / v030_artifact_total_matches as f64,
            "post_fix_candidate_ratio_using_comparable_same_format_282": f_search.candidate_pairs as f64 / f_possible_comparable as f64,
            "exhaustive_high_score_ge_0_75_pairs": f_high_total,
            "high_score_candidates_post_fix": f_high_candidate,
            "high_score_recall_post_fix": if f_high_total == 0 { None } else { Some(f_high_candidate as f64 / f_high_total as f64) },
            "missed_high_score_pairs": f_missed_high,
            "missed_empty_or_zero_section_pairs": f_missed_any_same_origin,
            "replicated_candidates_equal_engine": true,
            "zero_section_candidate_tokens": fixture_supported.iter().zip(f_tokens.iter()).filter(|(n, _)| n.0.starts_with("zero-sections")).map(|(n,t)| json!({"sample": n.0, "candidate_tokens": t})).collect::<Vec<_>>(),
            "baseline_artifact_counts_ok": baseline_artifact_counts_ok,
            "post_fix_counts_ok": post_fix_counts_ok,
            "zero_section_pair_is_candidate_after_fix": zero_pair_is_candidate,
            "v030_report_claim_check": {
                "v030_report_stated_630_possible_pairs": "630 is C(36,2) over all input files; it is not the comparable indexed denominator. The engine only creates pairs among the 30 indexed files and only across same formats, so the correct same-format denominator is C(24,2)+C(3,2)+C(3,2)=282 (C(30,2)=435 includes cross-format pairs that are never scored).",
                "v030_artifact_counts_match_reported_values": baseline_artifact_counts_ok,
                "v030_displayed_20_was_explicit_limit_not_default": true,
                "v030_missed_zero_section_pair_in_candidate_filter": true,
                "post_fix_recovered_zero_section_pair": zero_pair_is_candidate,
            }
        }),
    );

    println!(
        "candidate: real candidates={}/{} high_missed={} same_origin_missed={} fixture baseline_candidates={} post_fix_candidates={} missed_high={} artifact_counts_ok={} post_fix_ok={}",
        full_candidates.len(),
        possible_same_format,
        missed_high_score.len(),
        missed_same_origin.len(),
        v030_artifact_candidates,
        f_search.candidate_pairs,
        current_high_missed,
        baseline_artifact_counts_ok,
        post_fix_counts_ok
    );
    let _ = (&f_exhaustive, f_capped);
}

// ------------------------------------------------------- weights/context

fn overall_for_weights(summary: &PairSummary, weights: &[f64; 4]) -> Option<f64> {
    let names = ["metadata", "sections", "imports_exports", "content"];
    let mut weighted = 0.0;
    let mut total = 0.0;
    for (index, name) in names.iter().enumerate() {
        if summary.available_components.iter().any(|c| c == name) {
            if let Some(score) = summary.components.get(*name).and_then(|v| *v) {
                weighted += weights[index] * score;
                total += weights[index];
            }
        }
    }
    if total > 0.0 {
        Some(round6(weighted / total))
    } else {
        None
    }
}

fn spearman(a: &[f64], b: &[f64]) -> Option<f64> {
    if a.len() != b.len() || a.len() < 2 {
        return None;
    }
    let ranks = |values: &[f64]| -> Vec<f64> {
        let mut indexed: Vec<(usize, f64)> = values.iter().cloned().enumerate().collect();
        indexed.sort_by(|x, y| x.1.partial_cmp(&y.1).unwrap_or(std::cmp::Ordering::Equal));
        let mut out = vec![0.0; values.len()];
        let mut index = 0usize;
        let mut rank = 1.0f64;
        while index < indexed.len() {
            let mut end = index;
            while end < indexed.len() && (indexed[end].1 - indexed[index].1).abs() < 1e-12 {
                end += 1;
            }
            let count = (end - index) as f64;
            let avg = rank + (count - 1.0) / 2.0;
            for k in index..end {
                out[indexed[k].0] = avg;
            }
            rank += count;
            index = end;
        }
        out
    };
    let ra = ranks(a);
    let rb = ranks(b);
    let n = a.len() as f64;
    let mean_a = ra.iter().sum::<f64>() / n;
    let mean_b = rb.iter().sum::<f64>() / n;
    let mut num = 0.0;
    let mut da = 0.0;
    let mut db = 0.0;
    for i in 0..a.len() {
        let xa = ra[i] - mean_a;
        let xb = rb[i] - mean_b;
        num += xa * xb;
        da += xa * xa;
        db += xb * xb;
    }
    if da == 0.0 || db == 0.0 {
        None
    } else {
        Some(num / (da * db).sqrt())
    }
}

fn load_pair_summaries(artifacts: &Path) -> Vec<PairSummary> {
    let path = artifacts.join("ground-truth/pair-comparisons.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let text = text.trim_start_matches('\u{feff}');
    serde_json::from_str(text).expect("parse pair-comparisons.json")
}

fn run_weights(_manifest: &Path, _corpus_root: &Path, artifacts: &Path) {
    let summaries = load_pair_summaries(artifacts);
    let baseline: [f64; 4] = [0.20, 0.35, 0.20, 0.25];
    let names = ["metadata", "sections", "imports_exports", "content"];
    let mut variants: Vec<(String, String, [f64; 4])> = Vec::new();
    variants.push((
        "baseline".into(),
        "declared V0.3.0 weights".into(),
        baseline,
    ));
    for (idx, name) in names.iter().enumerate() {
        for pct in [-20.0f64, -10.0, 10.0, 20.0] {
            let mut w = baseline;
            w[idx] *= 1.0 + pct / 100.0;
            let total: f64 = w.iter().sum();
            for value in &mut w {
                *value /= total;
            }
            variants.push((
                format!("{name}_{pct:+.0}"),
                format!(
                    "{name} weight multiplied by {:.2} then renormalized",
                    1.0 + pct / 100.0
                ),
                w,
            ));
        }
        let mut removed = baseline;
        removed[idx] = 0.0;
        let total: f64 = removed.iter().sum();
        for value in &mut removed {
            *value /= total;
        }
        variants.push((
            format!("remove_{name}"),
            format!("{name} weight set to 0; remaining weights renormalized"),
            removed,
        ));
    }
    let mut equal = [0.25f64; 4];
    let total: f64 = equal.iter().sum();
    for value in &mut equal {
        *value /= total;
    }
    variants.push((
        "equal_weights".into(),
        "equal 0.25 weights (diagnostic only, not proposed)".into(),
        equal,
    ));

    let dev_cal: Vec<&PairSummary> = summaries
        .iter()
        .filter(|p| p.split == "development" || p.split == "calibration")
        .collect();
    let dev_cal_labeled: Vec<&PairSummary> = dev_cal
        .iter()
        .cloned()
        .filter(|p| {
            p.relation == "same_origin_variant"
                || p.relation.starts_with("similar_structure")
                || p.relation == "negative_different_toolchain"
        })
        .collect();
    let base_scores: Vec<f64> = dev_cal_labeled
        .iter()
        .filter_map(|p| p.overall_score)
        .collect();

    let mut variant_results = Vec::new();
    for (variant_name, description, weights) in &variants {
        let mut updated: Vec<PairSummary> = dev_cal_labeled.iter().map(|p| (*p).clone()).collect();
        let mut scores = Vec::new();
        let mut delta_sum = 0.0;
        let mut max_delta = 0.0f64;
        let mut changed_gt_0_05 = 0usize;
        for pair in &mut updated {
            let new_score = overall_for_weights(pair, weights);
            if let (Some(old), Some(new)) = (pair.overall_score, new_score) {
                let delta = (new - old).abs();
                delta_sum += delta;
                if delta > max_delta {
                    max_delta = delta;
                }
                if delta > 0.05 {
                    changed_gt_0_05 += 1;
                }
            }
            pair.overall_score = new_score;
            if let Some(score) = new_score {
                scores.push(score);
            }
        }
        let refs: Vec<&PairSummary> = updated.iter().collect();
        let combined = compute_metrics(
            &refs,
            |p| p.relation == "same_origin_variant",
            |p| {
                p.relation.starts_with("similar_structure")
                    || p.relation == "negative_different_toolchain"
            },
        );
        let mut by_format = serde_json::Map::new();
        for format in ["PE", "ELF", "MACH_O"] {
            let items: Vec<&PairSummary> = refs
                .iter()
                .cloned()
                .filter(|p| p.format == format)
                .collect();
            let m = compute_metrics(
                &items,
                |p| p.relation == "same_origin_variant",
                |p| {
                    p.relation.starts_with("similar_structure")
                        || p.relation == "negative_different_toolchain"
                },
            );
            by_format.insert(format.to_string(), serde_json::to_value(m).unwrap());
        }
        variant_results.push(json!({
            "variant": variant_name,
            "description": description,
            "weights": {
                "metadata": weights[0], "sections": weights[1], "imports_exports": weights[2], "content": weights[3]
            },
            "dev_cal_pairs_scored": scores.len(),
            "mean_abs_score_delta_vs_baseline": if scores.is_empty() { None } else { Some(delta_sum / scores.len() as f64) },
            "max_abs_score_delta_vs_baseline": max_delta,
            "pairs_changed_gt_0_05": changed_gt_0_05,
            "spearman_rank_correlation_vs_baseline": spearman(&base_scores, &scores),
            "combined_dev_cal_metrics": combined,
            "dev_cal_by_format": by_format,
        }));
    }

    // Availability composition counts (score comparability context).
    let mut availability_signatures: BTreeMap<String, usize> = BTreeMap::new();
    for pair in &summaries {
        let sig = pair.available_components.join("+");
        *availability_signatures.entry(sig).or_insert(0) += 1;
    }
    let missing_component_deltas = {
        // Pairs where a component is unavailable: recompute baseline vs equal weights.
        let mut rows = Vec::new();
        for pair in &summaries {
            if pair.unavailable_component_count > 0 || pair.available_components.len() < 4 {
                rows.push(json!({
                    "pair_id": pair.pair_id, "split": pair.split, "format": pair.format,
                    "available_components": pair.available_components,
                    "baseline_score": pair.overall_score,
                    "unavailable_component_count": pair.unavailable_component_count,
                    "unavailable_features": pair.unavailable_features,
                }));
            }
        }
        rows
    };
    write_json(
        &artifacts.join("weights/weight-sensitivity.json"),
        &json!({
            "schema_version": "layertrace.v031.weight-sensitivity.v1",
            "note": "Sensitivity was computed on development+calibration pairs only; held-out test was not used to select weights. No alternative weights are proposed; baseline remains declared weights.",
            "baseline_weights": {"metadata": 0.20, "sections": 0.35, "imports_exports": 0.20, "content": 0.25},
            "dev_cal_labeled_pairs": dev_cal_labeled.len(),
            "availability_signature_counts_all_pairs": availability_signatures,
            "variants": variant_results,
            "pairs_with_missing_components_or_parser_notes": missing_component_deltas,
        }),
    );

    // Threshold sweep on fixed baseline scores (no weight/threshold used to alter engine).
    let thresholds = [0.30, 0.40, 0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80];
    let mut sweep = serde_json::Map::new();
    for scheme in [
        "variant_vs_all_other_origin",
        "variant_vs_different_toolchain",
    ] {
        let mut scheme_rows = Vec::new();
        for threshold in thresholds {
            let mut row = serde_json::Map::new();
            row.insert("threshold".into(), json!(threshold));
            for split in ["development", "calibration", "test"] {
                for format in ["PE", "ELF", "MACH_O"] {
                    let items: Vec<&PairSummary> = summaries
                        .iter()
                        .filter(|p| p.split == split && p.format == format)
                        .collect();
                    let pos: Vec<f64> = items
                        .iter()
                        .filter(|p| p.relation == "same_origin_variant")
                        .filter_map(|p| p.overall_score)
                        .collect();
                    let neg: Vec<f64> = items
                        .iter()
                        .filter(|p| {
                            if scheme == "variant_vs_all_other_origin" {
                                p.relation.starts_with("similar_structure")
                                    || p.relation == "negative_different_toolchain"
                            } else {
                                p.relation == "negative_different_toolchain"
                            }
                        })
                        .filter_map(|p| p.overall_score)
                        .collect();
                    let tp = pos.iter().filter(|s| **s >= threshold).count();
                    let fn_count = pos.len() - tp;
                    let fp = neg.iter().filter(|s| **s >= threshold).count();
                    let tn = neg.len() - fp;
                    let precision = if tp + fp > 0 {
                        Some(tp as f64 / (tp + fp) as f64)
                    } else {
                        None
                    };
                    let recall = if tp + fn_count > 0 {
                        Some(tp as f64 / (tp + fn_count) as f64)
                    } else {
                        None
                    };
                    let f1 = match (precision, recall) {
                        (Some(p), Some(r)) if p + r > 0.0 => Some(2.0 * p * r / (p + r)),
                        _ => None,
                    };
                    row.insert(format!("{split}:{format}"), json!({
                        "positives": pos.len(), "negatives": neg.len(), "tp": tp, "fn": fn_count, "fp": fp, "tn": tn,
                        "precision": precision, "recall": recall, "f1": f1,
                    }));
                }
            }
            scheme_rows.push(Value::Object(row));
        }
        sweep.insert(scheme.to_string(), Value::Array(scheme_rows));
    }
    write_json(
        &artifacts.join("ground-truth/threshold-sweep.json"),
        &json!({
            "schema_version": "layertrace.v031.threshold-sweep.v1",
            "note": "Scores are continuous; no threshold is exposed as an engine decision. 0.75 was a synthetic working threshold from V0.3.0 and is not calibrated for real-world variants. No threshold is selected from held-out test.",
            "thresholds": thresholds,
            "results": sweep,
        }),
    );
    println!(
        "weights: {} variants on {} dev+cal labeled pairs; threshold sweep written",
        variants.len(),
        dev_cal_labeled.len()
    );
}

fn pe_single_section(data: Vec<u8>) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.sections = vec![SyntheticPeSection::code(".text", data)];
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    build_pe(&spec)
}

fn chunk_stats(a: &Fingerprint, b: &Fingerprint) -> (usize, usize, usize, Option<f64>) {
    let set_a: BTreeSet<&String> = a.normalized.content_chunks.iter().collect();
    let set_b: BTreeSet<&String> = b.normalized.content_chunks.iter().collect();
    let shared = set_a.intersection(&set_b).count();
    let union = set_a.union(&set_b).count();
    let score = if set_a.is_empty() || set_b.is_empty() {
        None
    } else if union == 0 {
        Some(1.0)
    } else {
        Some(round6(shared as f64 / union as f64))
    };
    (set_a.len(), set_b.len(), shared, score)
}

fn content_case(
    name: &str,
    description: &str,
    a_bytes: &[u8],
    b_bytes: &[u8],
    limits: &SimilarityLimits,
) -> Value {
    let fp_a = fingerprint_bytes(a_bytes, "a.exe", limits).expect("content fp a");
    let fp_b = fingerprint_bytes(b_bytes, "b.exe", limits).expect("content fp b");
    let comparison = compare_fingerprints(&fp_a, &fp_b, limits);
    validate_comparison(&comparison).expect("content comparison");

    let (count_a, count_b, shared, direct_jaccard) = chunk_stats(&fp_a, &fp_b);
    let content = comparison
        .components
        .iter()
        .find(|c| c.name == "content")
        .expect("content component");
    json!({
        "case": name,
        "description": description,
        "bytes_a": a_bytes.len(),
        "bytes_b": b_bytes.len(),
        "chunks_a": count_a,
        "chunks_b": count_b,
        "shared_chunks": shared,
        "union_chunks": count_a + count_b - shared,
        "direct_chunk_jaccard": direct_jaccard,
        "content_component_score": content.score,
        "content_component_available": content.available,
        "content_unavailable_reason": content.unavailable_reason,
        "content_shared_count": content.shared_count,
        "content_different_count": content.different_count,
        "content_truncated_a": fp_a.normalized.content_truncated,
        "content_truncated_b": fp_b.normalized.content_truncated,
        "content_bytes_sampled_a": fp_a.normalized.content_bytes_sampled,
        "content_bytes_sampled_b": fp_b.normalized.content_bytes_sampled,
        "content_chunks_total_a": fp_a.normalized.content_chunks_total,
        "content_chunks_total_b": fp_b.normalized.content_chunks_total,
        "overall_score": comparison.overall_score,
        "exact_identical": comparison.exact_identity.identical,
        "status": comparison.status.as_str(),
        "chunk_digest_length_hex": fp_a.normalized.content_chunks.first().map(|c| c.len()),
        "comparison_id": comparison.comparison_id,
    })
}

fn shift_pe_section_offsets(mut bytes: Vec<u8>, delta: usize) -> Vec<u8> {
    // Synthetic PE layout: PE at 0x80, COFF at 0x84, optional at 0x98.
    let opt = 0x98usize;
    let num_sections = u16::from_le_bytes([bytes[0x86], bytes[0x87]]) as usize;
    let size_opt = u16::from_le_bytes([bytes[0x94], bytes[0x95]]) as usize;
    let section_table = opt + size_opt;
    let headers_size = u32::from_le_bytes([
        bytes[opt + 60],
        bytes[opt + 61],
        bytes[opt + 62],
        bytes[opt + 63],
    ]) as usize;
    let mut header = bytes[..headers_size].to_vec();
    let rest = bytes.split_off(headers_size);
    let mut updated = Vec::with_capacity(bytes.len() + delta);
    updated.extend_from_slice(&header);
    updated.extend(std::iter::repeat_n(0u8, delta));
    updated.extend_from_slice(&rest);
    let new_headers = (headers_size + delta) as u32;
    updated[opt + 60..opt + 64].copy_from_slice(&new_headers.to_le_bytes());
    for index in 0..num_sections {
        let entry = section_table + index * 40;
        let old = u32::from_le_bytes([
            updated[entry + 20],
            updated[entry + 21],
            updated[entry + 22],
            updated[entry + 23],
        ]) as usize;
        let new = (old + delta) as u32;
        updated[entry + 20..entry + 24].copy_from_slice(&new.to_le_bytes());
    }
    // header unused mut warning avoided by clearing
    header.clear();
    updated
}

fn two_section_pe(order_reversed: bool) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    let text = SyntheticPeSection::code(".text", pseudo_random_bytes(81, 8192));
    let data = SyntheticPeSection::data(".data", pseudo_random_bytes(82, 8192), true);
    spec.sections = if order_reversed {
        vec![data, text]
    } else {
        vec![text, data]
    };
    build_pe(&spec)
}

fn run_content(_manifest: &Path, _corpus_root: &Path, artifacts: &Path) {
    let limits = SimilarityLimits::default();
    let base_data = pseudo_random_bytes(70, 32768);
    let base_pe = pe_single_section(base_data.clone());
    let mut cases = Vec::new();
    cases.push(content_case(
        "identical",
        "byte-identical PE with one 32 KiB section",
        &base_pe,
        &base_pe,
        &limits,
    ));

    for (label, offset) in [
        ("flip_start_1byte", 0usize),
        ("flip_middle_1byte", 16384),
        ("flip_near_end_1byte", 32767),
    ] {
        let mut edited = base_data.clone();
        edited[offset] ^= 0x01;
        let other = pe_single_section(edited);
        cases.push(content_case(
            label,
            &format!("one byte flipped at section/output offset {offset}"),
            &base_pe,
            &other,
            &limits,
        ));
    }
    for insert_len in [64usize, 512] {
        let middle = 16384usize;
        let mut inserted = Vec::new();
        inserted.extend_from_slice(&base_data[..middle]);
        inserted.extend_from_slice(&pseudo_random_bytes(900 + insert_len as u64, insert_len));
        inserted.extend_from_slice(&base_data[middle..]);
        let other = pe_single_section(inserted);
        cases.push(content_case(
            &format!("insert_{insert_len}_mid"),
            &format!("insert {insert_len} bytes in the middle of section data"),
            &base_pe,
            &other,
            &limits,
        ));
    }
    {
        let middle = 16384usize;
        let delete_len = 256usize;
        let mut deleted = Vec::new();
        deleted.extend_from_slice(&base_data[..middle]);
        deleted.extend_from_slice(&base_data[middle + delete_len..]);
        let other = pe_single_section(deleted);
        cases.push(content_case(
            "delete_256_mid",
            "delete 256 bytes from the middle of section data",
            &base_pe,
            &other,
            &limits,
        ));
    }
    {
        // Moved block: swap two 4096-byte blocks.
        let mut moved = base_data.clone();
        let block_a = base_data[4096..8192].to_vec();
        let block_b = base_data[16384..20480].to_vec();
        moved[4096..8192].copy_from_slice(&block_b);
        moved[16384..20480].copy_from_slice(&block_a);
        let other = pe_single_section(moved);
        cases.push(content_case(
            "move_4k_blocks",
            "swap two 4096-byte content blocks within the section",
            &base_pe,
            &other,
            &limits,
        ));
    }
    {
        let normal = two_section_pe(false);
        let reversed = two_section_pe(true);
        cases.push(content_case(
            "section_order_changed",
            "same .text/.data section bytes, reversed section order and layout",
            &normal,
            &reversed,
            &limits,
        ));
    }
    {
        let shifted = shift_pe_section_offsets(base_pe.clone(), 128);
        cases.push(content_case(
            "section_offsets_shifted_128",
            "same section bytes, raw file offsets and headers size shifted by 128 bytes",
            &base_pe,
            &shifted,
            &limits,
        ));
    }
    {
        let smaller = pe_single_section(base_data[..8192].to_vec());
        cases.push(content_case(
            "truncated_prefix_quarter",
            "section truncated from 32768 to first 8192 bytes",
            &base_pe,
            &smaller,
            &limits,
        ));
    }
    {
        let short_a = pe_single_section(patterned_bytes(71, 100));
        let short_b = pe_single_section(patterned_bytes(71, 100));
        let short_c = pe_single_section(patterned_bytes(72, 100));
        cases.push(content_case(
            "short_section_under_min_chunk_identical",
            "identical 100-byte section (< 256-byte CDC minimum)",
            &short_a,
            &short_b,
            &limits,
        ));
        cases.push(content_case(
            "short_section_under_min_chunk_different",
            "different 100-byte sections (< 256-byte CDC minimum)",
            &short_a,
            &short_c,
            &limits,
        ));
    }
    {
        let mut spec_a = SyntheticPeSpec::minimal(true);
        spec_a.sections = vec![SyntheticPeSection {
            name: ".empty".into(),
            data: Vec::new(),
            characteristics: 0x6000_0020,
            virtual_size: Some(0),
        }];
        spec_a.imports = Vec::new();
        spec_a.exports = Vec::new();
        let mut spec_b = spec_a.clone();
        spec_b.timestamp = 0x6600_0001;
        let empty_a = build_pe(&spec_a);
        let empty_b = build_pe(&spec_b);
        cases.push(content_case(
            "empty_section",
            "two PE files with an empty zero-size section and a timestamp difference",
            &empty_a,
            &empty_b,
            &limits,
        ));
    }
    {
        let repeated = patterned_bytes(73, 32768);
        let rep_pe = pe_single_section(repeated.clone());
        cases.push(content_case(
            "high_repetition_identical",
            "32 KiB repeated-pattern data",
            &rep_pe,
            &rep_pe,
            &limits,
        ));
        let mut flipped = repeated.clone();
        flipped[16000] ^= 0x5A;
        let flip_pe = pe_single_section(flipped);
        cases.push(content_case(
            "high_repetition_one_byte",
            "repeated-pattern data with one byte changed",
            &rep_pe,
            &flip_pe,
            &limits,
        ));
        let shifted_phase = pe_single_section(repeated[7..].to_vec());
        cases.push(content_case(
            "high_repetition_phase_shift",
            "repeated-pattern data with 7 leading bytes removed",
            &rep_pe,
            &shifted_phase,
            &limits,
        ));
    }
    {
        // Content sample cap (1 MiB default): modify bytes beyond sampled window vs inside it.
        let large_base_data = pseudo_random_bytes(75, 1536 * 1024);
        let large_base = pe_single_section(large_base_data.clone());
        let mut tail_modified = large_base_data.clone();
        for byte in tail_modified.iter_mut().skip(1200 * 1024).take(128) {
            *byte ^= 0xA5;
        }
        let tail_pe = pe_single_section(tail_modified);
        let mut inside_modified = large_base_data.clone();
        for byte in inside_modified.iter_mut().skip(500 * 1024).take(128) {
            *byte ^= 0x5A;
        }
        let inside_pe = pe_single_section(inside_modified);
        cases.push(content_case(
            "over_1mib_cap_tail_modified",
            "1.5 MiB section; bytes after 1 MiB sample cap changed, sampled first 1 MiB identical",
            &large_base,
            &tail_pe,
            &limits,
        ));
        cases.push(content_case(
            "over_1mib_cap_inside_modified",
            "1.5 MiB section; bytes inside first 1 MiB sample window changed",
            &large_base,
            &inside_pe,
            &limits,
        ));
    }

    // Bottom-k determinism and cap subset checks.
    let larger_data = pseudo_random_bytes(76, 262144);
    let larger_pe = pe_single_section(larger_data);
    let fp1 = fingerprint_bytes(&larger_pe, "a.exe", &limits).expect("fp1");
    let fp2 = fingerprint_bytes(&larger_pe, "a.exe", &limits).expect("fp2");
    let limit64 = SimilarityLimits {
        max_content_chunks: 64,
        ..Default::default()
    };
    let fp64 = fingerprint_bytes(&larger_pe, "a.exe", &limit64).expect("fp64");
    let subset_ok = fp64.normalized.content_chunks.len() == 64
        && fp64.normalized.content_chunks
            == fp1
                .normalized
                .content_chunks
                .iter()
                .take(64)
                .cloned()
                .collect::<Vec<_>>();
    let same_order_chunks = {
        let fp_norm =
            fingerprint_bytes(&two_section_pe(false), "two.exe", &limits).expect("two normal");
        let fp_rev =
            fingerprint_bytes(&two_section_pe(true), "two.exe", &limits).expect("two reversed");
        fp_norm.normalized.content_chunks == fp_rev.normalized.content_chunks
    };
    let determinism = json!({
        "schema_version": "layertrace.v031.content-bottomk.v1",
        "repeated_fingerprint_equal": fp1 == fp2,
        "retained_chunk_count_default": fp1.normalized.content_chunks.len(),
        "retained_chunk_count_limit_64": fp64.normalized.content_chunks.len(),
        "limit_64_is_first_64_of_default_sorted_bottom_k": subset_ok,
        "section_order_does_not_change_chunk_set_when_under_sample_budget": same_order_chunks,
        "chunk_digest_hex_length": fp1.normalized.content_chunks.first().map(|c| c.len()),
        "chunk_digest_bits": fp1.normalized.content_chunks.first().map(|c| c.len() * 4),
        "truncated_default_for_32k_data": fp1.normalized.content_truncated,
        "content_chunks_total_default": fp1.normalized.content_chunks_total,
        "content_bytes_sampled_default": fp1.normalized.content_bytes_sampled,
    });

    write_json(
        &artifacts.join("content/content-chunking-results.json"),
        &json!({
            "schema_version": "layertrace.v031.content-experiments.v1",
            "cdc_parameters": {"min_chunk_bytes": 256, "max_chunk_bytes": 2048, "mask": "0x3FF (documented average ~1024 bytes)", "digest": "SHA-256 truncated to first 16 bytes (128 bits, 32 hex chars)"},
            "cases": cases,
            "limitations_observed": [
                "Gear CDC resynchronizes after a local edit, but chunk boundary shifts near inserted/deleted bytes reduce overlap.",
                "Bottom-k retains the lexicographically smallest chunk hashes, deterministic for identical data and limits.",
                "The 1 MiB per-file sample cap hides modifications beyond the sampled bytes: two files identical in the sampled window score content 1.0 despite different tails.",
                "Repeated data collapses to a small deduplicated chunk set; content Jaccard reflects distinct chunks, not byte volume."
            ]
        }),
    );
    write_json(
        &artifacts.join("content/content-bottom-k-determinism.json"),
        &determinism,
    );
    println!(
        "content: {} cases; bottomk deterministic={} subset={}",
        cases.len(),
        fp1 == fp2,
        subset_ok
    );
}

// --------------------------------------------------- normalization mode

fn score_token_sets(
    a: &layertrace_similarity::similarity::FeatureTokens,
    b: &layertrace_similarity::similarity::FeatureTokens,
) -> (BTreeMap<String, f64>, Option<f64>) {
    let names = ["metadata", "sections", "imports_exports", "content"];
    let weights = [0.20, 0.35, 0.20, 0.25];
    let jaccard = |x: &BTreeSet<String>, y: &BTreeSet<String>| -> f64 {
        let inter = x.intersection(y).count();
        let union = x.union(y).count();
        if union == 0 {
            1.0
        } else {
            round6(inter as f64 / union as f64)
        }
    };
    let mut components = BTreeMap::new();
    let metadata = jaccard(&a.metadata, &b.metadata);
    let sections = jaccard(&a.sections, &b.sections);
    let imports = jaccard(&a.imports_exports, &b.imports_exports);
    components.insert("metadata".to_string(), metadata);
    components.insert("sections".to_string(), sections);
    components.insert("imports_exports".to_string(), imports);
    let content_available = !a.content.is_empty() && !b.content.is_empty();
    let mut weighted = weights[0] * metadata + weights[1] * sections + weights[2] * imports;
    let mut total = weights[0] + weights[1] + weights[2];
    if content_available {
        let content = jaccard(&a.content, &b.content);
        components.insert("content".to_string(), content);
        weighted += weights[3] * content;
        total += weights[3];
    }
    let _ = names;
    (
        components,
        if total > 0.0 {
            Some(round6(weighted / total))
        } else {
            None
        },
    )
}

fn apply_ablation(
    fp: &Fingerprint,
    tokens: &mut layertrace_similarity::similarity::FeatureTokens,
    ops: &[&str],
) {
    let meta = &fp.raw.file_metadata;
    for op in ops {
        match *op {
            "timestamp" => {
                tokens
                    .metadata
                    .insert(format!("raw.pe_timestamp={:?}", meta.pe_timestamp));
            }
            "image_base" => {
                tokens
                    .metadata
                    .insert(format!("raw.image_base={:?}", meta.image_base));
            }
            "entry_point" => {
                tokens
                    .metadata
                    .insert(format!("raw.entry_point={:?}", meta.entry_point));
            }
            "file_size" => {
                tokens
                    .metadata
                    .insert(format!("raw.file_size={}", meta.file_size));
            }
            "section_addresses" => {
                for (idx, section) in fp.raw.sections.iter().enumerate() {
                    tokens
                        .sections
                        .insert(format!("raw.section[{idx}].va={}", section.virtual_address));
                }
            }
            "section_offsets" => {
                for (idx, section) in fp.raw.sections.iter().enumerate() {
                    tokens
                        .sections
                        .insert(format!("raw.section[{idx}].offset={}", section.file_offset));
                }
            }
            "exact_section_sizes_and_entropy" => {
                for (idx, section) in fp.raw.sections.iter().enumerate() {
                    tokens.sections.insert(format!(
                        "raw.section[{idx}].sizes={}:{}:{}",
                        section.virtual_size, section.file_size, section.entropy_scaled
                    ));
                }
            }
            "case_sensitive_sections" => {
                for (idx, section) in fp.raw.sections.iter().enumerate() {
                    tokens
                        .sections
                        .insert(format!("raw.section[{idx}].name={}", section.name));
                }
            }
            "case_sensitive_imports_exports" => {
                for (idx, library) in fp.raw.import_libraries.iter().enumerate() {
                    tokens
                        .imports_exports
                        .insert(format!("raw.lib[{idx}]={library}"));
                }
                for (idx, function) in fp.raw.imported_functions.iter().enumerate() {
                    tokens
                        .imports_exports
                        .insert(format!("raw.api[{idx}]={function}"));
                }
                for (idx, export) in fp.raw.exports.iter().enumerate() {
                    tokens
                        .imports_exports
                        .insert(format!("raw.exp[{idx}]={}", export.name));
                }
            }
            "export_ordinals_addresses" => {
                for (idx, export) in fp.raw.exports.iter().enumerate() {
                    tokens.imports_exports.insert(format!(
                        "raw.exp_meta[{idx}]={}:0x{:x}",
                        export.ordinal, export.address
                    ));
                }
            }
            "content_with_layout" => {
                for (idx, section) in fp.raw.sections.iter().enumerate() {
                    tokens.content.insert(format!(
                        "layout[{idx}]={}:0x{:x}:{}",
                        section.name, section.file_offset, section.file_size
                    ));
                }
            }
            "section_order_insensitive" => {
                tokens.sections.retain(|token| !token.starts_with("order="));
            }
            other => panic!("unknown ablation op {other}"),
        }
    }
}

fn ablation_score(
    a: &Fingerprint,
    b: &Fingerprint,
    ops: &[&str],
) -> (BTreeMap<String, f64>, Option<f64>) {
    let mut ta = feature_tokens(&a.normalized);
    let mut tb = feature_tokens(&b.normalized);
    apply_ablation(a, &mut ta, ops);
    apply_ablation(b, &mut tb, ops);
    score_token_sets(&ta, &tb)
}

fn u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}
fn u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}
fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn pe_optional_and_table(bytes: &[u8]) -> (usize, usize) {
    let opt = 0x98usize;
    let size_opt = u16_le(bytes, 0x94) as usize;
    (opt, opt + size_opt)
}

fn normalization_record_fields(fp: &Fingerprint) -> Vec<String> {
    fp.normalizations.iter().map(|n| n.field.clone()).collect()
}

fn run_normalization(_manifest: &Path, _corpus_root: &Path, artifacts: &Path) {
    let limits = SimilarityLimits::default();
    let mut cases = Vec::new();
    let two_opts = [
        "timestamp",
        "image_base",
        "entry_point",
        "section_addresses",
        "section_offsets",
        "exact_section_sizes_and_entropy",
        "case_sensitive_sections",
        "case_sensitive_imports_exports",
        "export_ordinals_addresses",
        "content_with_layout",
        "file_size",
    ];

    let mut add_case = |case_name: &str,
                        field_changed: &str,
                        description: &str,
                        a_bytes: Vec<u8>,
                        b_bytes: Vec<u8>,
                        relevant_ops: &[&str],
                        important_change_expected: bool| {
        let fp_a = fingerprint_bytes(&a_bytes, "case-a", &limits).expect("norm fp a");
        let fp_b = fingerprint_bytes(&b_bytes, "case-b", &limits).expect("norm fp b");
        let comparison = compare_fingerprints(&fp_a, &fp_b, &limits);
        validate_comparison(&comparison).expect("norm comparison valid");
        let mut components = BTreeMap::new();
        for component in &comparison.components {
            if let Some(score) = component.score {
                components.insert(component.name.clone(), score);
            }
        }
        // Validate harness token scoring reproduces engine default overall.
        let replay = score_token_sets(
            &feature_tokens(&fp_a.normalized),
            &feature_tokens(&fp_b.normalized),
        );
        let replay_matches_engine = replay.1 == comparison.overall_score;
        let mut single_ablations = serde_json::Map::new();
        for op in relevant_ops {
            let (ablated_components, ablated_overall) = ablation_score(&fp_a, &fp_b, &[op]);
            single_ablations.insert(
                op.to_string(),
                json!({"overall": ablated_overall, "components": ablated_components}),
            );
        }
        let (all_components, all_overall) = ablation_score(&fp_a, &fp_b, &two_opts);
        let rules = normalization_record_fields(&fp_a);
        let rule_found = match field_changed {
            "pe_timestamp" => rules.iter().any(|r| r.contains("pe_timestamp")),
            "image_base" | "entry_point" => rules.iter().any(|r| r.contains("entry_point")),
            "section_addresses" => rules.iter().any(|r| r.contains("virtual_address")),
            "section_offsets" => rules.iter().any(|r| r.contains("file_offset")),
            "section_sizes_entropy" => rules
                .iter()
                .any(|r| r.contains("virtual_size") || r.contains("entropy")),
            "section_order" => rules
                .iter()
                .any(|r| r.contains("order") || r.contains("sections order")),
            "section_name_case" => rules
                .iter()
                .any(|r| r.contains(".name") || r.contains("name")),
            "imports_exports_case_path" => rules.iter().any(|r| r.contains("import_libraries")),
            "exports_ordinal_address" => rules
                .iter()
                .any(|r| r.contains("exports[].ordinal") || r.contains("ordinal")),
            "content_layout" | "content" => rules.iter().any(|r| r.contains("content_chunks")),
            _ => false,
        };
        cases.push(json!({
            "case": case_name,
            "field_changed": field_changed,
            "description": description,
            "important_change_expected": important_change_expected,
            "default": {
                "overall_score": comparison.overall_score,
                "components": components,
                "exact_identical": comparison.exact_identity.identical,
                "status": comparison.status.as_str(),
                "raw_field_differences": comparison.raw_field_differences,
                "raw_field_difference_count": comparison.raw_field_differences.len(),
                "shared_feature_count": comparison.shared_features.len(),
                "different_feature_count": comparison.different_features.len(),
                "unavailable_features": comparison.unavailable_features,
                "summary": comparison.summary,
            },
            "harness_replay_matches_engine": replay_matches_engine,
            "normalization_rule_mentions_field": rule_found,
            "single_field_ablations": single_ablations,
            "all_normalizations_disabled": {"overall": all_overall, "components": all_components},
            "comparison_id": comparison.comparison_id,
        }));
    };

    // 1. PE timestamp only.
    let base_spec = SyntheticPeSpec::baseline(301);
    let mut ts_spec = base_spec.clone();
    ts_spec.timestamp = 0x6600_0001;
    add_case(
        "pe_timestamp_only",
        "pe_timestamp",
        "PE timestamp changed, all else identical",
        build_pe(&base_spec),
        build_pe(&ts_spec),
        &["timestamp"],
        false,
    );
    // 2. Image base only.
    let mut ib_spec = base_spec.clone();
    ib_spec.image_base = Some(0x1_8000_0000);
    add_case(
        "image_base_only",
        "image_base",
        "PE image base changed, all else identical",
        build_pe(&base_spec),
        build_pe(&ib_spec),
        &["image_base"],
        false,
    );
    // 3. Entry point within same section.
    let minimal = SyntheticPeSpec::minimal(true);
    let mut minimal_4k = minimal.clone();
    minimal_4k.sections = vec![SyntheticPeSection::code(
        ".text",
        patterned_bytes(311, 4096),
    )];
    let ep_bytes_a = build_pe(&minimal_4k);
    let mut ep_bytes_b = ep_bytes_a.clone();
    let ep_a = u32_le(&ep_bytes_b, 0x98 + 16);
    put_u32(&mut ep_bytes_b, 0x98 + 16, ep_a + 0x20);
    add_case(
        "entry_point_offset_only",
        "entry_point",
        "entry RVA moved by +0x20 inside the same .text section",
        ep_bytes_a,
        ep_bytes_b,
        &["entry_point"],
        false,
    );
    // 4. Section absolute virtual addresses + entry shifted.
    let sa_bytes_a = build_pe(&minimal_4k);
    let mut sa_bytes_b = sa_bytes_a.clone();
    let (opt, table) = pe_optional_and_table(&sa_bytes_b);
    let nsec = u16_le(&sa_bytes_b, 0x86) as usize;
    let entry = u32_le(&sa_bytes_b, opt + 16);
    put_u32(&mut sa_bytes_b, opt + 16, entry + 0x2000);
    for idx in 0..nsec {
        let base = table + idx * 40;
        let va = u32_le(&sa_bytes_b, base + 12);
        put_u32(&mut sa_bytes_b, base + 12, va + 0x2000);
    }
    add_case(
        "section_addresses_shifted",
        "section_addresses",
        "section virtual addresses and entry RVA shifted by +0x2000; file bytes/layout otherwise identical",
        sa_bytes_a,
        sa_bytes_b,
        &["section_addresses", "entry_point"],
        false,
    );
    // 5. Section file offsets shifted.
    let off_bytes_a = build_pe(&minimal_4k);
    let off_bytes_b = shift_pe_section_offsets(off_bytes_a.clone(), 128);
    add_case(
        "section_offsets_shifted",
        "section_offsets",
        "section raw offsets shifted by +128 bytes with same section bytes",
        off_bytes_a,
        off_bytes_b,
        &["section_offsets"],
        false,
    );
    // 6. Section order reordered (entry stays in .text).
    let mut order_a_spec = SyntheticPeSpec::minimal(true);
    order_a_spec.sections = vec![
        SyntheticPeSection::code(".text", patterned_bytes(312, 2048)),
        SyntheticPeSection::data(".data", patterned_bytes(313, 1024), true),
    ];
    order_a_spec.entry_point_rva = Some(0x1000);
    let mut order_b_spec = order_a_spec.clone();
    order_b_spec.sections.reverse();
    order_b_spec.entry_point_rva = Some(0x2000);
    add_case(
        "section_order_reordered",
        "section_order",
        "same section descriptors/bytes; .text/.data order reversed and entry adjusted to stay in .text",
        build_pe(&order_a_spec),
        build_pe(&order_b_spec),
        &["section_order_insensitive"],
        false,
    );
    // 7. Section size quantization (small change inside same buckets).
    let mut size_a_spec = SyntheticPeSpec::minimal(true);
    size_a_spec.section_alignment = 1;
    size_a_spec.file_alignment = 1;
    size_a_spec.sections = vec![SyntheticPeSection::code(
        ".text",
        patterned_bytes(314, 1500),
    )];
    let mut size_b_spec = size_a_spec.clone();
    size_b_spec.sections = vec![SyntheticPeSection::code(
        ".text",
        patterned_bytes(314, 1520),
    )];
    add_case(
        "section_size_small_padding_difference",
        "section_sizes_entropy",
        "section raw size 1500 vs 1520 bytes (same size bucket/band)",
        build_pe(&size_a_spec),
        build_pe(&size_b_spec),
        &["exact_section_sizes_and_entropy", "file_size"],
        false,
    );
    let mut size_big_spec = size_a_spec.clone();
    size_big_spec.sections = vec![SyntheticPeSection::code(
        ".text",
        patterned_bytes(314, 5120),
    )];
    add_case(
        "section_size_important_doubling",
        "section_sizes_entropy",
        "section raw size 1500 vs 5120 bytes (different size bucket)",
        build_pe(&size_a_spec),
        build_pe(&size_big_spec),
        &["exact_section_sizes_and_entropy", "file_size"],
        true,
    );
    // 8. Entropy band same vs important entropy change.
    let mut ent_a_spec = SyntheticPeSpec::minimal(true);
    ent_a_spec.sections = vec![SyntheticPeSection::code(
        ".text",
        (0..2048).map(|i| (i % 16) as u8).collect(),
    )];
    let mut ent_b_spec = ent_a_spec.clone();
    ent_b_spec.sections = vec![SyntheticPeSection::code(
        ".text",
        (0..2048).map(|i| (i % 17) as u8).collect(),
    )];
    add_case(
        "entropy_same_band_small_change",
        "section_sizes_entropy",
        "byte histograms with 16 vs 17 symbols (entropy 4.0 vs 4.09, same 0.5 band)",
        build_pe(&ent_a_spec),
        build_pe(&ent_b_spec),
        &["exact_section_sizes_and_entropy"],
        false,
    );
    let mut ent_c_spec = ent_a_spec.clone();
    ent_c_spec.sections = vec![SyntheticPeSection::code(
        ".text",
        pseudo_random_bytes(315, 2048),
    )];
    add_case(
        "entropy_important_change",
        "section_sizes_entropy",
        "16-symbol pattern vs pseudo-random high-entropy section",
        build_pe(&ent_a_spec),
        build_pe(&ent_c_spec),
        &["exact_section_sizes_and_entropy"],
        true,
    );
    // 9. Section name case.
    let mut name_b_spec = base_spec.clone();
    name_b_spec.sections[0].name = ".TEXT".to_string();
    add_case(
        "section_name_case_only",
        "section_name_case",
        "section name .text vs .TEXT",
        build_pe(&base_spec),
        build_pe(&name_b_spec),
        &["case_sensitive_sections"],
        false,
    );
    // 10. Imports library path/case and function case (equal string lengths).
    let mut import_a_spec = base_spec.clone();
    import_a_spec.imports = vec![
        (
            "C:\\aa\\KERNEL32.dll".to_string(),
            vec![
                "CreateFileA".to_string(),
                "ReadFile".to_string(),
                "CloseHandle".to_string(),
            ],
        ),
        ("USER32.dll".to_string(), vec!["MessageBoxA".to_string()]),
    ];
    let mut import_b_spec = import_a_spec.clone();
    import_b_spec.imports = vec![
        (
            "D:\\bb\\kernel32.dll".to_string(),
            vec![
                "createfilea".to_string(),
                "readfile".to_string(),
                "CLOSEHANDLE".to_string(),
            ],
        ),
        ("user32.DLL".to_string(), vec!["messageboxa".to_string()]),
    ];
    add_case(
        "imports_library_path_and_case",
        "imports_exports_case_path",
        "same-length import strings: library path/case and function case differ only",
        build_pe(&import_a_spec),
        build_pe(&import_b_spec),
        &["case_sensitive_imports_exports"],
        false,
    );
    let mut import_c_spec = base_spec.clone();
    import_c_spec.imports[0].1[0] = "WriteFile".to_string();
    add_case(
        "imports_important_function_change",
        "imports_exports_case_path",
        "CreateFileA replaced by WriteFile",
        build_pe(&base_spec),
        build_pe(&import_c_spec),
        &["case_sensitive_imports_exports"],
        true,
    );
    // 11. Exports case and important rename.
    let mut exp_b_spec = base_spec.clone();
    exp_b_spec.exports = vec!["ENTRY".to_string(), "Helper".to_string()];
    add_case(
        "exports_name_case_only",
        "imports_exports_case_path",
        "export names entry/helper vs ENTRY/Helper",
        build_pe(&base_spec),
        build_pe(&exp_b_spec),
        &["case_sensitive_imports_exports"],
        false,
    );
    let mut exp_c_spec = base_spec.clone();
    exp_c_spec.exports = vec!["entry".to_string(), "different_export".to_string()];
    add_case(
        "exports_important_rename",
        "imports_exports_case_path",
        "helper export renamed to different_export",
        build_pe(&base_spec),
        build_pe(&exp_c_spec),
        &["case_sensitive_imports_exports"],
        true,
    );
    // 12. Export address only (patch AddressOfFunctions entry RVA).
    let exp_base = build_pe(&base_spec);
    let fp_exp = fingerprint_bytes(&exp_base, "exp", &limits).expect("fp exp");
    let edata = fp_exp
        .raw
        .sections
        .iter()
        .find(|s| s.name == ".edata")
        .expect(".edata section");
    let edata_offset = edata.file_offset as usize;
    let functions_rva = u32_le(&exp_base, edata_offset + 28);
    let mut exp_bytes_b = exp_base.clone();
    let mut patched = false;
    for section in &fp_exp.raw.sections {
        let span = section.virtual_size.max(section.file_size);
        if functions_rva as u64 >= section.virtual_address
            && (functions_rva as u64) < section.virtual_address + span
        {
            let delta = functions_rva as u64 - section.virtual_address;
            if delta < section.file_size {
                let file_offset = section.file_offset as usize + delta as usize;
                let old = u32_le(&exp_bytes_b, file_offset);
                put_u32(&mut exp_bytes_b, file_offset, old + 0x20);
                patched = true;
                break;
            }
        }
    }
    assert!(patched, "patched export address");
    add_case(
        "export_address_only",
        "exports_ordinal_address",
        "first export function RVA changed by +0x20; names unchanged",
        exp_base,
        exp_bytes_b,
        &["export_ordinals_addresses"],
        false,
    );
    // 13. Content layout only.
    let layout_bytes_a = build_pe(&minimal_4k);
    let layout_bytes_b = shift_pe_section_offsets(layout_bytes_a.clone(), 128);
    add_case(
        "content_layout_offsets_changed",
        "content_layout",
        "same section bytes, file offsets shifted by +128",
        layout_bytes_a,
        layout_bytes_b,
        &["content_with_layout", "section_offsets"],
        false,
    );
    // 14. Important content change.
    let content_a_spec = minimal_4k.clone();
    let mut content_b_spec = minimal_4k.clone();
    content_b_spec.sections = vec![SyntheticPeSection::code(
        ".text",
        pseudo_random_bytes(316, 4096),
    )];
    add_case(
        "content_important_change",
        "content",
        "same section structure/imports/metadata, entirely different section bytes",
        build_pe(&content_a_spec),
        build_pe(&content_b_spec),
        &["content_with_layout"],
        true,
    );
    // 15. Architecture/bits important change.
    let pe32_spec = SyntheticPeSpec::minimal(false);
    let pe64_spec = SyntheticPeSpec::minimal(true);
    add_case(
        "architecture_x86_vs_x86_64",
        "metadata_architecture",
        "PE32 x86 vs PE32+ x86-64 minimal images",
        build_pe(&pe32_spec),
        build_pe(&pe64_spec),
        &[],
        true,
    );

    // Check all raw diffs retained and normalization rules documented.
    let all_rules_documented = cases
        .iter()
        .all(|c| c["harness_replay_matches_engine"].as_bool() == Some(true));
    write_json(
        &artifacts.join("normalization/normalization-ablation-results.json"),
        &json!({
            "schema_version": "layertrace.v031.normalization-ablation.v1",
            "note": "Ablations are evaluated in this harness by adding back raw-field tokens; production V0.3.0 normalization was not modified. default score is the engine comparison; all_normalizations_disabled represents a raw-field token variant (not a production mode).",
            "harness_replay_matches_engine_for_all_cases": all_rules_documented,
            "important_change_tests_must_not_score_1_0": true,
            "cases": cases,
        }),
    );

    // Important-change assertion summary independent of score display.
    let value: Value = serde_json::from_str(
        &fs::read_to_string(artifacts.join("normalization/normalization-ablation-results.json"))
            .expect("read normalization results"),
    )
    .expect("parse");
    let mut important_total = 0usize;
    let mut important_flagged = 0usize;
    if let Some(arr) = value["cases"].as_array() {
        for c in arr {
            if c["important_change_expected"].as_bool() == Some(true) {
                important_total += 1;
                let default = &c["default"];
                let overall = default["overall_score"].as_f64().unwrap_or(1.0);
                let diff_count = default["different_feature_count"].as_u64().unwrap_or(0);
                let raw_diff = default["raw_field_difference_count"].as_u64().unwrap_or(0);
                let components_below_one = default["components"]
                    .as_object()
                    .map(|m| m.values().any(|v| v.as_f64().is_some_and(|x| x < 0.999999)))
                    .unwrap_or(false);
                if overall < 1.0 && (diff_count > 0 || raw_diff > 0) && components_below_one {
                    important_flagged += 1;
                }
            }
        }
    }
    write_json(
        &artifacts.join("normalization/important-change-audit.json"),
        &json!({
            "important_change_cases": important_total,
            "flagged_with_differences": important_flagged,
            "rule": "default overall score < 1.0, at least one component < 1.0 or different feature, and explanation/raw differences present",
        }),
    );
    println!(
        "normalization: {} cases; important_change {}/{} flagged; replay_all={}",
        cases.len(),
        important_flagged,
        important_total,
        all_rules_documented
    );
}

// --------------------------------------------------- comparability mode

fn describe_comparability_case(name: &str, a_bytes: &[u8], b_bytes: &[u8]) -> Value {
    let limits = SimilarityLimits::default();
    let fp_a = fingerprint_bytes(a_bytes, "a", &limits).expect("comp fp a");
    let fp_b = fingerprint_bytes(b_bytes, "b", &limits).expect("comp fp b");
    let comparison = compare_fingerprints(&fp_a, &fp_b, &limits);
    validate_comparison(&comparison).expect("comp comparison validates");
    let mut component_rows = Vec::new();
    let mut signature_parts = Vec::new();
    let mut effective_sum = 0.0;
    for component in &comparison.components {
        effective_sum += component.effective_weight;
        let status = match component.score {
            Some(value) => format!("{value:.6}"),
            None => "null".to_string(),
        };
        component_rows.push(json!({
            "name": component.name,
            "available": component.available,
            "score": component.score,
            "score_is_null": component.score.is_none(),
            "score_is_zero": component.score == Some(0.0),
            "weight": component.weight,
            "effective_weight": component.effective_weight,
            "unavailable_reason": component.unavailable_reason,
            "feature_lists_truncated": component.feature_lists_truncated,
            "shared_count": component.shared_count,
            "different_count": component.different_count,
        }));
        signature_parts.push(format!(
            "{}:{}",
            component.name,
            if component.available {
                status
            } else {
                "unavailable".to_string()
            }
        ));
    }
    json!({
        "case": name,
        "status": comparison.status.as_str(),
        "comparable": comparison.comparable,
        "exact_identical": comparison.exact_identity.identical,
        "overall_score": comparison.overall_score,
        "overall_score_is_null": comparison.overall_score.is_none(),
        "components": component_rows,
        "availability_signature": signature_parts.join("|"),
        "effective_weight_sum": effective_sum,
        "unavailable_features": comparison.unavailable_features,
        "parser_notes_a": fp_a.parser.notes,
        "parser_notes_b": fp_b.parser.notes,
        "fingerprint_version": comparison.fingerprint_version,
        "algorithm_version": comparison.algorithm_version,
        "summary": comparison.summary,
        "comparison_id": comparison.comparison_id,
    })
}

fn run_comparability(_manifest: &Path, _corpus_root: &Path, artifacts: &Path) {
    let limits = SimilarityLimits::default();
    let base = build_pe(&SyntheticPeSpec::baseline(401));
    let identical_all_components =
        describe_comparability_case("identical_pe_all_four_components", &base, &base);

    let mut zero_spec_a = SyntheticPeSpec::minimal(true);
    zero_spec_a.sections = Vec::new();
    zero_spec_a.imports = Vec::new();
    zero_spec_a.exports = Vec::new();
    let mut zero_spec_b = zero_spec_a.clone();
    zero_spec_b.timestamp = 0x6600_0001;
    let zero_a = build_pe(&zero_spec_a);
    let zero_b = build_pe(&zero_spec_b);
    let zero_components =
        describe_comparability_case("zero_sections_content_unavailable", &zero_a, &zero_b);

    let mut empty_spec = SyntheticPeSpec::minimal(true);
    empty_spec.sections = vec![SyntheticPeSection {
        name: ".empty".into(),
        data: Vec::new(),
        characteristics: 0x6000_0020,
        virtual_size: Some(0),
    }];
    empty_spec.imports = Vec::new();
    empty_spec.exports = Vec::new();
    let empty_a = build_pe(&empty_spec);
    let empty_components =
        describe_comparability_case("empty_section_content_unavailable", &empty_a, &empty_a);

    let short_a = pe_single_section(patterned_bytes(71, 100));
    let short_diff = pe_single_section(patterned_bytes(72, 100));
    let short_content_zero =
        describe_comparability_case("short_section_content_zero", &short_a, &short_diff);

    let macho = macho_baseline(402);
    let macho_pair = describe_comparability_case("macho_parser_notes_self", &macho, &macho);

    let elf = layertrace_similarity::synthetic::elf_baseline(403);
    let format_mismatch = describe_comparability_case("pe_vs_elf_format_mismatch", &base, &elf);

    // Equal numeric scores with different availability signatures:
    let mut equal_score_cases = Vec::new();
    if identical_all_components["overall_score"].as_f64()
        == zero_components["overall_score"].as_f64()
    {
        equal_score_cases.push(json!({
            "overall_score": identical_all_components["overall_score"],
            "case_a": "identical_pe_all_four_components",
            "signature_a": identical_all_components["availability_signature"],
            "case_b": "zero_sections_content_unavailable",
            "signature_b": zero_components["availability_signature"],
            "signatures_differ": identical_all_components["availability_signature"] != zero_components["availability_signature"],
        }));
    }
    // Short-section different content has content score 0.0 and overall 0.75.
    let null_vs_zero = json!({
        "content_absent_case": "zero_sections_content_unavailable",
        "content_absent_score_is_null": zero_components["components"][3]["score_is_null"],
        "content_zero_case": "short_section_content_zero",
        "content_zero_score": short_content_zero["components"][3]["score"],
        "content_zero_score_is_zero": short_content_zero["components"][3]["score_is_zero"],
        "overall_absent_case": zero_components["overall_score"],
        "overall_zero_content_case": short_content_zero["overall_score"],
        "json_absence_distinct_from_zero": zero_components["components"][3]["score"].is_null() && short_content_zero["components"][3]["score"] == 0.0,
    });
    let _ = limits;

    let effective_weight_ok = [
        &identical_all_components,
        &zero_components,
        &empty_components,
        &short_content_zero,
        &macho_pair,
    ]
    .iter()
    .all(|c| (c["effective_weight_sum"].as_f64().unwrap_or(0.0) - 1.0).abs() < 1e-5);
    let mismatch_null =
        format_mismatch["overall_score"].is_null() && format_mismatch["comparable"] == false;
    let mismatch_unavailable = format_mismatch["components"]
        .as_array()
        .map(|a| a.iter().all(|c| c["available"] == false))
        .unwrap_or(false);
    let macho_notes_visible = macho_pair["unavailable_features"]
        .as_array()
        .map(|a| {
            a.iter().any(|v| {
                v.as_str()
                    .unwrap_or("")
                    .contains("mach_o_exports_not_parsed")
            })
        })
        .unwrap_or(false);
    let zero_content_visible = zero_components["components"][3]["available"] == false
        && zero_components["components"][3]["score"].is_null();
    let null_distinct = null_vs_zero["json_absence_distinct_from_zero"] == true;
    let checks = json!({
        "all_effective_weight_sums_are_1_when_comparable": effective_weight_ok,
        "format_mismatch_overall_is_null": mismatch_null,
        "format_mismatch_components_all_unavailable": mismatch_unavailable,
        "macho_parser_notes_visible": macho_notes_visible,
        "zero_sections_content_unavailable_visible": zero_content_visible,
        "null_not_equal_zero_for_missing_content": null_distinct,
    });

    write_json(
        &artifacts.join("normalization/score-comparability.json"),
        &json!({
            "schema_version": "layertrace.v031.score-comparability.v1",
            "note": "Existing pairwise result exposes per-component available flags, effective weights, unavailable_reason, unavailable_features and parser notes. These tests verify whether that interface is sufficient to distinguish equal numeric scores with different evidence composition. No new schema field was added in V0.3.1; a derived availability signature is documented as the recommended consumer check and a future additive score_comparability field is recommended only if multiple consumers aggregate scores without inspecting components.",
            "cases": [identical_all_components, zero_components, empty_components, short_content_zero, macho_pair, format_mismatch],
            "equal_overall_score_different_signature": equal_score_cases,
            "null_vs_zero": null_vs_zero,
            "checks": checks,
        }),
    );
    println!("comparability: checks={}", checks);
}

// ---------------------------------------------------------- graph mode

fn find_finding<'a>(
    graph: &'a layertrace_investigation_graph::InvestigationGraph,
    subtype: &str,
) -> Vec<&'a layertrace_investigation_graph::BinaryFindingNode> {
    graph
        .nodes
        .iter()
        .filter_map(|node| match &node.payload {
            NodePayload::BinaryFinding(finding)
                if finding.metadata.get("finding_subtype").map(String::as_str) == Some(subtype) =>
            {
                Some(finding)
            }
            _ => None,
        })
        .collect()
}

fn verify_graph_for_comparison(
    label: &str,
    comparison: &PairwiseComparison,
    graph: &layertrace_investigation_graph::InvestigationGraph,
    graph_limits: &GraphLimits,
) -> (Value, bool) {
    let validation = graph.validate(graph_limits);
    let evidence_nodes: Vec<_> = graph
        .nodes
        .iter()
        .filter_map(|node| match &node.payload {
            NodePayload::Evidence(evidence) => Some(evidence),
            _ => None,
        })
        .collect();
    let artifact_nodes: Vec<_> = graph
        .nodes
        .iter()
        .filter_map(|node| match &node.payload {
            NodePayload::Artifact(artifact) => Some(artifact),
            _ => None,
        })
        .collect();
    let fingerprint_findings = find_finding(graph, "similarity_fingerprint");
    let comparison_findings = find_finding(graph, "similarity_comparison");
    let expected_evidence_id = format!(
        "sim-evidence-{}",
        comparison
            .comparison_id
            .strip_prefix("sim-")
            .unwrap_or(&comparison.comparison_id)
    );
    let evidence_id_ok =
        evidence_nodes.len() == 1 && evidence_nodes[0].evidence_id == expected_evidence_id;
    let evidence_confidence_ok = evidence_nodes.len() == 1
        && if comparison.exact_identity.identical {
            evidence_nodes[0].confidence == layertrace_core::Confidence::Confirmed
        } else {
            evidence_nodes[0].confidence == layertrace_core::Confidence::Unverified
        };
    let primary_digest = if (
        comparison.artifact_a.sha256.as_str(),
        comparison.artifact_a.path.as_str(),
    ) <= (
        comparison.artifact_b.sha256.as_str(),
        comparison.artifact_b.path.as_str(),
    ) {
        &comparison.artifact_a.sha256
    } else {
        &comparison.artifact_b.sha256
    };
    let evidence_anchor_ok =
        evidence_nodes.len() == 1 && &evidence_nodes[0].source_artifact_sha256 == primary_digest;
    let expected_artifact_digests: BTreeSet<&str> = [
        comparison.artifact_a.sha256.as_str(),
        comparison.artifact_b.sha256.as_str(),
    ]
    .into_iter()
    .collect();
    let artifact_refs_ok = artifact_nodes.len() == expected_artifact_digests.len()
        && artifact_nodes
            .iter()
            .all(|a| expected_artifact_digests.contains(a.artifact_sha256.as_str()));
    let comparison_metadata_ok = comparison_findings.len() == 2
        && comparison_findings.iter().all(|finding| {
            finding.metadata.get("comparison_id") == Some(&comparison.comparison_id)
                && finding.metadata.get("algorithm_version") == Some(&comparison.algorithm_version)
                && finding.metadata.get("fingerprint_version")
                    == Some(&comparison.fingerprint_version)
                && finding.metadata.get("status").map(String::as_str)
                    == Some(comparison.status.as_str())
                && finding.metadata.get("overall_score").map(String::as_str)
                    == Some(layertrace_similarity::format_score(comparison.overall_score).as_str())
                && finding.metadata.get("exact_identity").map(String::as_str)
                    == Some(if comparison.exact_identity.identical {
                        "true"
                    } else {
                        "false"
                    })
        });
    let roles_ok = comparison_findings
        .iter()
        .map(|f| f.metadata.get("role").map(String::as_str))
        .collect::<BTreeSet<_>>()
        == BTreeSet::from([Some("primary"), Some("peer")]);
    let finding_evidence_links_ok = comparison_findings
        .iter()
        .all(|f| f.evidence_id.as_deref() == Some(expected_evidence_id.as_str()));
    let query = graph.query(graph_limits);
    let query_finding_evidence_ok = comparison_findings.iter().all(|f| {
        // Find node id by recomputing payload id.
        let payload = NodePayload::BinaryFinding((*f).clone());
        let id = payload.compute_id();
        let result = query.evidence_for_finding(&id);
        result
            .items
            .iter()
            .any(|e| e.evidence_id == expected_evidence_id)
    });
    let rel_counts = graph.relationship_counts();
    let allowed_relationships = graph.edges.iter().all(|edge| {
        matches!(
            edge.relationship,
            RelationshipType::AnalyzedBy
                | RelationshipType::LocatedIn
                | RelationshipType::SupportedBy
                | RelationshipType::References
        )
    });
    let only_existing_node_types = graph.nodes.iter().all(|node| {
        matches!(
            node.payload,
            NodePayload::Artifact(_) | NodePayload::Evidence(_) | NodePayload::BinaryFinding(_)
        )
    });
    let no_attribution_claim = graph.nodes.iter().all(|node| match &node.payload {
        NodePayload::BinaryFinding(f) => !f.metadata.keys().any(|k| {
            k.to_ascii_lowercase().contains("attribution")
                || k.to_ascii_lowercase().contains("family")
        }),
        _ => true,
    });
    let ids_canonical = graph
        .nodes
        .iter()
        .all(|node| layertrace_investigation_graph::is_node_id(&node.node_id))
        && graph
            .edges
            .iter()
            .all(|edge| layertrace_investigation_graph::is_edge_id(&edge.edge_id));
    let export_ok = {
        let source = GraphSourceRecord::from_case(
            graph.case_id.clone(),
            graph.report_schema_version.clone(),
            None,
            false,
        );
        match GraphExport::new(graph.clone(), source, graph_limits) {
            Ok(export) => {
                let text = export.to_json_pretty().unwrap_or_default();
                GraphExport::from_json(&text)
                    .map(|parsed| parsed.revalidate(graph_limits).valid)
                    .unwrap_or(false)
            }
            Err(_) => false,
        }
    };
    let passed = validation.valid
        && evidence_id_ok
        && evidence_confidence_ok
        && evidence_anchor_ok
        && artifact_refs_ok
        && comparison_metadata_ok
        && roles_ok
        && finding_evidence_links_ok
        && query_finding_evidence_ok
        && allowed_relationships
        && only_existing_node_types
        && no_attribution_claim
        && ids_canonical
        && export_ok;
    let report = json!({
        "label": label,
        "valid": validation.valid,
        "errors": validation.errors,
        "nodes": graph.nodes.len(),
        "edges": graph.edges.len(),
        "artifact_nodes": artifact_nodes.len(),
        "evidence_nodes": evidence_nodes.len(),
        "fingerprint_findings": fingerprint_findings.len(),
        "comparison_findings": comparison_findings.len(),
        "relationship_counts": rel_counts.iter().map(|(k,v)| (k.as_str().to_string(), *v)).collect::<BTreeMap<_,_>>(),
        "checks": {
            "validation_valid": validation.valid,
            "evidence_id_derived_from_comparison_id": evidence_id_ok,
            "evidence_confidence_rule": evidence_confidence_ok,
            "evidence_anchor_canonical_primary": evidence_anchor_ok,
            "artifact_references_match_result": artifact_refs_ok,
            "comparison_metadata_matches_engine_result": comparison_metadata_ok,
            "primary_peer_roles_present": roles_ok,
            "finding_supported_by_comparison_evidence": finding_evidence_links_ok,
            "query_evidence_for_finding_works": query_finding_evidence_ok,
            "only_existing_relationship_types": allowed_relationships,
            "only_existing_node_types": only_existing_node_types,
            "no_attribution_family_claims": no_attribution_claim,
            "canonical_ids": ids_canonical,
            "export_roundtrip_revalidates": export_ok,
        },
        "passed": passed,
    });
    (report, passed)
}

fn run_graph(manifest: &Path, corpus_root: &Path, artifacts: &Path) {
    let data = load_sample_data(manifest, corpus_root);
    let limits = SimilarityLimits::default();
    let graph_limits = GraphLimits::default();
    let mut results = Vec::new();
    let mut all_passed = true;

    // Choose real pairs: same-origin controlled variants, similar-toolchain confounder, different-toolchain negative.
    let pair_choices = [
        (
            "real_same_origin_controlled_o2_vs_os",
            "controlled_o2",
            "controlled_os",
        ),
        (
            "real_same_origin_fd_cross_version_pe",
            "github_fd_v10_5_1_pe",
            "github_fd_v10_5_2_pe",
        ),
        (
            "real_similar_toolchain_confounder_pe",
            "github_ripgrep_15_1_0_pe",
            "github_hyperfine_v2_0_0_pe",
        ),
        (
            "real_different_toolchain_pe",
            "local_gitfw_coreutils_ls",
            "local_mingw_binutils_ld",
        ),
    ];
    for (label, id_a, id_b) in pair_choices {
        let a = data
            .iter()
            .find(|d| d.sample.sample_id == id_a)
            .expect("graph sample a");
        let b = data
            .iter()
            .find(|d| d.sample.sample_id == id_b)
            .expect("graph sample b");
        let comparison = compare_fingerprints(&a.fingerprint, &b.fingerprint, &limits);
        validate_comparison(&comparison).expect("graph pair comparison validates");
        let graph = build_comparison_graph(&comparison, &graph_limits).expect("graph builds");
        let (report, passed) =
            verify_graph_for_comparison(label, &comparison, &graph, &graph_limits);
        all_passed &= passed;
        results.push(report);

        // Argument-order invariance and determinism.
        let swapped = compare_fingerprints(&b.fingerprint, &a.fingerprint, &limits);
        let swapped_graph = build_comparison_graph(&swapped, &graph_limits).expect("swapped graph");
        let repeat_graph =
            build_comparison_graph(&comparison, &graph_limits).expect("repeat graph");
        let invariance = json!({
            "label": label,
            "comparison_id_equal_on_swap": comparison.comparison_id == swapped.comparison_id,
            "graph_equal_on_swap": graph == swapped_graph,
            "graph_id_equal_on_swap": graph.graph_id == swapped_graph.graph_id,
            "repeat_graph_equal": graph == repeat_graph,
        });
        all_passed &= invariance["comparison_id_equal_on_swap"] == true
            && invariance["graph_equal_on_swap"] == true
            && invariance["repeat_graph_equal"] == true;
        results.push(invariance);
    }

    // Format mismatch graph: explicit non-comparison must still carry no score and Unverified confidence.
    let pe = fingerprint_bytes(&build_pe(&SyntheticPeSpec::baseline(411)), "pe", &limits)
        .expect("pe fp");
    let elf = fingerprint_bytes(
        &layertrace_similarity::synthetic::elf_baseline(412),
        "elf",
        &limits,
    )
    .expect("elf fp");
    let mismatch = compare_fingerprints(&pe, &elf, &limits);
    let mismatch_graph = build_comparison_graph(&mismatch, &graph_limits).expect("mismatch graph");
    let (mismatch_report, mismatch_passed) = verify_graph_for_comparison(
        "format_mismatch_pe_elf",
        &mismatch,
        &mismatch_graph,
        &graph_limits,
    );
    all_passed &= mismatch_passed;
    results.push(mismatch_report);
    results.push(json!({
        "label": "format_mismatch_semantics",
        "overall_score_is_null": mismatch.overall_score.is_none(),
        "comparison_finding_metadata": find_finding(&mismatch_graph, "similarity_comparison").iter().map(|f| json!({
            "status": f.metadata.get("status"), "comparable": f.metadata.get("comparable"), "overall_score": f.metadata.get("overall_score")
        })).collect::<Vec<_>>(),
    }));

    // Exact identity copy semantics already tested in ground-truth, but verify graph here too.
    let controlled = data
        .iter()
        .find(|d| d.sample.sample_id == "controlled_o2")
        .expect("controlled");
    let tmp_dir = corpus_root.join("tmp-graph-exact");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("tmp graph dir");
    let copy_path = tmp_dir.join("copy-graph-ü.exe");
    fs::copy(&controlled.path, &copy_path).expect("copy");
    let copy_fp = fingerprint_file(&copy_path, &limits).expect("copy fp");
    let exact = compare_fingerprints(&controlled.fingerprint, &copy_fp, &limits);
    let exact_graph = build_comparison_graph(&exact, &graph_limits).expect("exact graph");
    let (exact_report, exact_passed) =
        verify_graph_for_comparison("exact_identity_copy", &exact, &exact_graph, &graph_limits);
    all_passed &= exact_passed;
    results.push(exact_report);
    let _ = fs::remove_dir_all(&tmp_dir);

    // Corpus graph from the current (post-fix) fixture search result; verify
    // semantic dedup by unique comparison_id, validation and export.
    let fixture_search_text =
        fs::read_to_string(artifacts.join("candidate-filtering/v030-fixture-search.json"))
            .expect("read current fixture search");
    let document = layertrace_similarity::parse_result_document(
        fixture_search_text.trim_start_matches('\u{feff}'),
    )
    .expect("parse current fixture result");
    let corpus_result = match &document {
        layertrace_similarity::ResultDocument::Corpus(c) => c,
        _ => panic!("not corpus"),
    };
    let corpus_graph = layertrace_similarity::build_corpus_graph(corpus_result, &graph_limits)
        .expect("corpus graph");
    let corpus_validation = corpus_graph.validate(&graph_limits);
    let corpus_repeat = layertrace_similarity::build_corpus_graph(corpus_result, &graph_limits)
        .expect("corpus repeat");
    let corpus_findings = find_finding(&corpus_graph, "similarity_comparison");
    let corpus_evidence: Vec<_> = corpus_graph
        .nodes
        .iter()
        .filter_map(|n| match &n.payload {
            NodePayload::Evidence(e) => Some(e),
            _ => None,
        })
        .collect();
    let corpus_evidence_ids: BTreeSet<&str> = corpus_evidence
        .iter()
        .map(|e| e.evidence_id.as_str())
        .collect();
    let unique_comparison_ids: BTreeSet<&str> = corpus_result
        .matches
        .iter()
        .map(|m| m.comparison.comparison_id.as_str())
        .collect();
    let corpus_graph_ok = corpus_validation.valid
        && corpus_graph == corpus_repeat
        && corpus_findings.len() == corpus_evidence.len() * 2
        && corpus_evidence_ids.len() == corpus_evidence.len()
        && corpus_evidence.len() == unique_comparison_ids.len()
        && corpus_graph.nodes.iter().all(|node| {
            matches!(
                node.payload,
                NodePayload::Artifact(_) | NodePayload::Evidence(_) | NodePayload::BinaryFinding(_)
            )
        })
        && corpus_graph.relationship_counts().keys().all(|r| {
            matches!(
                r,
                RelationshipType::AnalyzedBy
                    | RelationshipType::LocatedIn
                    | RelationshipType::SupportedBy
                    | RelationshipType::References
            )
        });
    all_passed &= corpus_graph_ok;
    results.push(json!({
        "label": "corpus_graph_current_fixture_result",
        "valid": corpus_validation.valid,
        "deterministic": corpus_graph == corpus_repeat,
        "matches": corpus_result.matches.len(),
        "unique_comparison_ids_semantic_matches": unique_comparison_ids.len(),
        "nodes": corpus_graph.nodes.len(),
        "edges": corpus_graph.edges.len(),
        "evidence_nodes": corpus_evidence.len(),
        "comparison_findings": corpus_findings.len(),
        "unique_evidence_ids": corpus_evidence_ids.len(),
        "semantic_dedup_ok": corpus_evidence.len() == unique_comparison_ids.len(),
        "no_layer_or_operation_nodes": corpus_graph.nodes.iter().all(|n| !matches!(n.payload, NodePayload::Layer(_) | NodePayload::Operation(_))),
        "no_attribution_fields": corpus_graph.nodes.iter().all(|node| match &node.payload { NodePayload::BinaryFinding(f) => !f.metadata.keys().any(|k| k.to_ascii_lowercase().contains("attribution") || k.to_ascii_lowercase().contains("family")), _ => true }),
        "passed": corpus_graph_ok,
    }));

    // Semantic duplication check: building the same comparison twice yields identical IDs and no extra evidence.
    let a = data
        .iter()
        .find(|d| d.sample.sample_id == "controlled_o2")
        .expect("a");
    let b = data
        .iter()
        .find(|d| d.sample.sample_id == "controlled_os")
        .expect("b");
    let cmp = compare_fingerprints(&a.fingerprint, &b.fingerprint, &limits);
    let cmp_rebuilt = compare_fingerprints(&a.fingerprint, &b.fingerprint, &limits);
    let g1 = build_comparison_graph(&cmp, &graph_limits).expect("g1");
    let g2 = build_comparison_graph(&cmp, &graph_limits).expect("g2");
    results.push(json!({
        "label": "semantic_duplication_check",
        "same_comparison_id": cmp.comparison_id == cmp_rebuilt.comparison_id,
        "graphs_identical": g1 == g2,
        "graph_id": g1.graph_id,
        "evidence_node_count": g1.nodes.iter().filter(|n| matches!(n.payload, NodePayload::Evidence(_))).count(),
        "passed": g1 == g2 && g1.nodes.iter().filter(|n| matches!(n.payload, NodePayload::Evidence(_))).count() == 1,
    }));

    write_json(
        &artifacts.join("graph/graph-integration-results.json"),
        &json!({
            "schema_version": "layertrace.v031.graph-integration.v1",
            "all_checks_passed": all_passed,
            "results": results,
        }),
    );
    println!("graph: all_checks_passed={all_passed}");
}

// ---------------------------------------------------------- bench mode

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn latency_stats(values: &[f64]) -> Value {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let total: f64 = sorted.iter().sum();
    json!({
        "count": sorted.len(),
        "total_ms": total,
        "avg_ms": if sorted.is_empty() { 0.0 } else { total / sorted.len() as f64 },
        "median_ms": percentile(&sorted, 0.5),
        "p95_ms": percentile(&sorted, 0.95),
        "max_ms": sorted.last().copied().unwrap_or(0.0),
    })
}

fn run_bench(manifest: &Path, corpus_root: &Path, artifacts: &Path) {
    let limits = SimilarityLimits::default();
    let samples = load_samples(manifest);

    // 1. Fingerprinting real files.
    let mut fingerprints = Vec::new();
    let mut fp_latencies = Vec::new();
    let mut fp_total_bytes = 0u64;
    for sample in &samples {
        let path = sample_path(corpus_root, sample);
        let start = Instant::now();
        let fp = fingerprint_file(&path, &limits).expect("bench fp");
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        fp_latencies.push(elapsed_ms);
        fp_total_bytes += fp.exact_identity.size_bytes;
        fingerprints.push((sample.clone(), fp));
    }
    let fp_stats = latency_stats(&fp_latencies);
    let fp_stage_elapsed_ms: f64 = fp_stats["total_ms"].as_f64().unwrap_or(0.0);

    // 2. Candidate token/index/candidate-pair generation timing (single pass over fingerprints).
    let mut fps: Vec<&Fingerprint> = fingerprints.iter().map(|(_, fp)| fp).collect();
    // Corpus walk order: sort by relative path of samples root.
    let mut order: Vec<usize> = (0..fingerprints.len()).collect();
    order.sort_by(|&a, &b| {
        let pa = fingerprints[a]
            .0
            .storage_relative_path
            .trim_start_matches("samples/");
        let pb = fingerprints[b]
            .0
            .storage_relative_path
            .trim_start_matches("samples/");
        pa.cmp(pb)
    });
    let ordered_fps: Vec<&Fingerprint> = order.iter().map(|&i| fps[i]).collect();
    let ordered_formats: Vec<String> = ordered_fps
        .iter()
        .map(|fp| fp.parser.format.clone())
        .collect();
    let token_start = Instant::now();
    let tokens: Vec<BTreeSet<String>> = ordered_fps
        .iter()
        .map(|fp| feature_tokens(&fp.normalized).candidate_tokens())
        .collect();
    let token_ms = token_start.elapsed().as_secs_f64() * 1000.0;
    let candidate_start = Instant::now();
    let (candidates, _truncated) =
        replicate_candidate_pairs(&ordered_formats, &tokens, limits.max_candidate_pairs);
    let candidate_ms = candidate_start.elapsed().as_secs_f64() * 1000.0;

    // 3. Pairwise comparison latency over all candidate pairs (already fingerprinted).
    let mut pair_latencies = Vec::new();
    for (i, j) in &candidates {
        let start = Instant::now();
        let comparison = compare_fingerprints(ordered_fps[*i], ordered_fps[*j], &limits);
        let elapsed = start.elapsed().as_secs_f64() * 1000.0;
        pair_latencies.push(elapsed);
        let _ = comparison;
    }
    let pair_stats = latency_stats(&pair_latencies);

    // 4. Full search_corpus timing on real dataset with generous timeout (default timeout tested separately).
    let samples_dir = corpus_root.join("samples");
    let bench_limits = SimilarityLimits {
        timeout_ms: 600_000,
        ..Default::default()
    };
    let search_start = Instant::now();
    let search_result =
        search_corpus(&samples_dir, &bench_limits, 0.5, Some(50)).expect("bench search");
    let search_ms = search_start.elapsed().as_secs_f64() * 1000.0;
    validate_corpus_result(&search_result).expect("bench search result validates");

    // 5. Graded real sub-corpora via temporary hardlinks.
    let graded_root = corpus_root.join("tmp-bench-subsets");
    let _ = fs::remove_dir_all(&graded_root);
    fs::create_dir_all(&graded_root).expect("graded root");
    let mut graded = Vec::new();
    let sizes = [10usize, 20, 40, 60, samples.len()];
    for n in sizes {
        if n > samples.len() {
            continue;
        }
        let dir = graded_root.join(format!("n{n:03}"));
        for (idx, (sample, _)) in fingerprints.iter().take(n).enumerate() {
            let src = sample_path(corpus_root, sample);
            let rel = sample.storage_relative_path.trim_start_matches("samples/");
            let dst = dir.join(rel.replace('/', "\\"));
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).expect("subset parent");
            }
            let _ = fs::remove_file(&dst);
            fs::hard_link(&src, &dst)
                .or_else(|_| fs::copy(&src, &dst).map(|_| ()))
                .expect("link or copy subset sample");
            let _ = idx;
        }
        let start = Instant::now();
        let result = search_corpus(&dir, &bench_limits, 0.5, Some(50)).expect("graded search");
        let elapsed = start.elapsed().as_secs_f64() * 1000.0;
        validate_corpus_result(&result).expect("graded validates");
        graded.push(json!({
            "files": n,
            "search_ms": elapsed,
            "entries": result.entries.len(),
            "skipped": result.skipped_count,
            "candidate_pairs": result.candidate_pairs,
            "evaluated_pairs": result.pairs_evaluated,
            "pairs_truncated": result.pairs_truncated,
            "total_matches": result.total_matches,
            "displayed_matches": result.matches.len(),
            "matches_truncated": result.matches_truncated,
            "input_bytes": fingerprints.iter().take(n).map(|(_, fp)| fp.exact_identity.size_bytes).sum::<u64>(),
        }));
    }
    let _ = fs::remove_dir_all(&graded_root);

    // 6. Serialization timing.
    let sample_cmp = compare_fingerprints(ordered_fps[0], ordered_fps[1], &limits);
    let cmp_json = serde_json::to_string_pretty(&sample_cmp).expect("cmp json");
    let ser_cmp_start = Instant::now();
    for _ in 0..200 {
        let text = serde_json::to_string_pretty(&sample_cmp).expect("ser");
        let parsed: PairwiseComparison = serde_json::from_str(&text).expect("de");
        validate_comparison(&parsed).expect("valid");
    }
    let ser_cmp_ms = ser_cmp_start.elapsed().as_secs_f64() * 1000.0;
    let corpus_json = serde_json::to_string_pretty(&search_result).expect("corpus json");
    let ser_corpus_start = Instant::now();
    for _ in 0..20 {
        let text = serde_json::to_string_pretty(&search_result).expect("ser");
        let parsed = layertrace_similarity::parse_result_document(&text).expect("parse corpus");
        let _ = parsed;
    }
    let ser_corpus_ms = ser_corpus_start.elapsed().as_secs_f64() * 1000.0;

    // 7. Synthetic benchmark (same harness style, synthetic PE).
    let mut synthetic_fp = Vec::new();
    for (size, seed) in [(64 * 1024usize, 501u64), (1024 * 1024, 502)] {
        let bytes = pe_single_section(pseudo_random_bytes(seed, size));
        let iterations = if size > 512 * 1024 { 4 } else { 12 };
        let start = Instant::now();
        for _ in 0..iterations {
            let _ = fingerprint_bytes(&bytes, "syn.exe", &limits).expect("syn fp");
        }
        let total_ms = start.elapsed().as_secs_f64() * 1000.0;
        synthetic_fp.push(json!({
            "input_bytes": bytes.len(), "iterations": iterations, "avg_ms": total_ms / iterations as f64,
            "throughput_mib_s": (bytes.len() as f64 / (1024.0 * 1024.0) * iterations as f64) / (total_ms / 1000.0),
        }));
    }
    let syn_a = fingerprint_bytes(
        &pe_single_section(pseudo_random_bytes(503, 262144)),
        "a",
        &limits,
    )
    .expect("syn a");
    let mut syn_data = pseudo_random_bytes(503, 262144);
    for b in syn_data.iter_mut().take(64) {
        *b ^= 0x5A;
    }
    let syn_b = fingerprint_bytes(&pe_single_section(syn_data), "b", &limits).expect("syn b");
    let start = Instant::now();
    for _ in 0..200 {
        let _ = compare_fingerprints(&syn_a, &syn_b, &limits);
    }
    let syn_pair_ms = start.elapsed().as_secs_f64() * 1000.0 / 200.0;
    let synthetic = json!({
        "fingerprinting": synthetic_fp,
        "pairwise_comparison_avg_ms": syn_pair_ms,
        "fingerprint_feature_json_bytes_total": fingerprints.iter().map(|(_, fp)| serde_json::to_string(&fp.normalized).map(|s| s.len()).unwrap_or(0)).sum::<usize>(),
    });

    // 8. Resource-limit behavior on real dataset.
    let timeout_limits = SimilarityLimits {
        timeout_ms: 1,
        ..Default::default()
    };
    let timeout_error = match search_corpus(&samples_dir, &timeout_limits, 0.5, Some(5)) {
        Ok(_) => json!({"timed_out": false}),
        Err(error) => json!({"timed_out": true, "code": error.code(), "error": error.to_string()}),
    };
    let small_file_limits = SimilarityLimits {
        max_file_size: 1024,
        ..Default::default()
    };
    let oversized_fp = {
        let sample = fingerprints
            .iter()
            .max_by_key(|(_, fp)| fp.exact_identity.size_bytes)
            .expect("largest sample");
        match fingerprint_file(&sample_path(corpus_root, &sample.0), &small_file_limits) {
            Ok(_) => json!({"rejected": false}),
            Err(error) => {
                json!({"rejected": true, "code": error.code(), "error": error.to_string()})
            }
        }
    };
    let total_limits = SimilarityLimits {
        max_file_size: 1024 * 1024,
        max_total_bytes: 1024 * 1024,
        ..Default::default()
    };
    let total_error = match search_corpus(&samples_dir, &total_limits, 0.5, Some(5)) {
        Ok(_) => json!({"rejected": false}),
        Err(error) => json!({"rejected": true, "code": error.code(), "error": error.to_string()}),
    };
    let max_files_limits = SimilarityLimits {
        max_files: 10,
        ..Default::default()
    };
    let max_files_error = match search_corpus(&samples_dir, &max_files_limits, 0.5, Some(5)) {
        Ok(_) => json!({"rejected": false}),
        Err(error) => json!({"rejected": true, "code": error.code(), "error": error.to_string()}),
    };
    let skip_large_limits = SimilarityLimits {
        max_file_size: 1024,
        ..Default::default()
    };
    let skip_result =
        search_corpus(&samples_dir, &skip_large_limits, 0.5, Some(5)).expect("skip large search");
    let skip_summary = json!({
        "entries": skip_result.entries.len(),
        "skipped_count": skip_result.skipped_count,
        "skipped_reasons": skip_result.skipped_sample.iter().map(|s| s.reason.clone()).collect::<BTreeSet<_>>(),
        "matches": skip_result.matches.len(),
    });

    let report = json!({
        "schema_version": "layertrace.v031.benchmark.v1",
        "platform": format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        "dataset": {
            "files": samples.len(),
            "total_input_bytes": fp_total_bytes,
            "by_format": {
                "PE": fingerprints.iter().filter(|(_, fp)| fp.parser.format == "PE").count(),
                "ELF": fingerprints.iter().filter(|(_, fp)| fp.parser.format == "ELF").count(),
                "MACH_O": fingerprints.iter().filter(|(_, fp)| fp.parser.format == "MACH_O").count(),
            }
        },
        "fingerprinting_real": {
            "files": samples.len(),
            "bytes": fp_total_bytes,
            "latency": fp_stats,
            "throughput_mib_s": (fp_total_bytes as f64 / (1024.0 * 1024.0)) / (fp_stage_elapsed_ms / 1000.0),
            "per_file": fingerprints.iter().zip(fp_latencies.iter()).map(|((s, fp), ms)| json!({
                "sample_id": s.sample_id, "format": fp.parser.format, "bytes": fp.exact_identity.size_bytes, "fingerprint_ms": ms
            })).collect::<Vec<_>>(),
        },
        "candidate_filtering_real": {
            "token_generation_ms": token_ms,
            "candidate_pair_generation_ms": candidate_ms,
            "candidate_pairs": candidates.len(),
            "possible_same_format_pairs": ordered_formats.iter().enumerate().map(|(i,f)| ordered_formats.iter().skip(i+1).filter(|g| *g==f).count()).sum::<usize>(),
            "reduction_fraction": 0.0,
        },
        "pairwise_comparison_real": {
            "pairs": pair_latencies.len(),
            "latency": pair_stats,
        },
        "corpus_search_real": {
            "search_ms": search_ms,
            "entries": search_result.entries.len(),
            "skipped": search_result.skipped_count,
            "candidate_pairs": search_result.candidate_pairs,
            "evaluated_pairs": search_result.pairs_evaluated,
            "pairs_truncated": search_result.pairs_truncated,
            "total_matches": search_result.total_matches,
            "displayed_matches": search_result.matches.len(),
            "matches_truncated": search_result.matches_truncated,
            "min_score": search_result.min_score,
            "display_limit": 50,
            "result_json_bytes_pretty": corpus_json.len(),
            "note": "Engine search_corpus re-reads and fingerprints corpus files; total search_ms includes indexing and comparison work.",
        },
        "graded_real_subcorpora": graded,
        "serialization": {
            "pairwise_pretty_bytes": cmp_json.len(),
            "pairwise_200_iterations_total_ms": ser_cmp_ms,
            "pairwise_avg_ms": ser_cmp_ms / 200.0,
            "corpus_pretty_bytes": corpus_json.len(),
            "corpus_20_iterations_total_ms": ser_corpus_ms,
            "corpus_avg_ms": ser_corpus_ms / 20.0,
        },
        "synthetic": synthetic,
        "limit_behavior_real": {
            "timeout_ms_1": timeout_error,
            "max_file_size_1024_single_largest": oversized_fp,
            "max_file_size_and_total_bytes_1mib_corpus": total_error,
            "max_files_10_corpus": max_files_error,
            "max_file_size_1024_corpus_skip_behavior": skip_summary,
        },
    });
    write_json(
        &artifacts.join("benchmarks/benchmark-results.json"),
        &report,
    );
    let _ = &mut fps;
    println!(
        "bench: fp_total_ms={:.1} search_ms={:.1} candidates={} pairs={} graded={}",
        fp_stage_elapsed_ms,
        search_ms,
        candidates.len(),
        pair_latencies.len(),
        graded.len()
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!(
            "usage: evaluate_v031 <mode> <dataset-manifest.json> <corpus-root> <artifacts-root>"
        );
        std::process::exit(2);
    }
    let mode = args[1].as_str();
    let manifest = PathBuf::from(&args[2]);
    let corpus_root = PathBuf::from(&args[3]);
    let artifacts = PathBuf::from(&args[4]);
    match mode {
        "fingerprints" => run_fingerprints(&manifest, &corpus_root, &artifacts),
        "ground-truth" => run_ground_truth(&manifest, &corpus_root, &artifacts),
        "candidate" => run_candidate(&manifest, &corpus_root, &artifacts),
        "weights" => run_weights(&manifest, &corpus_root, &artifacts),
        "content" => run_content(&manifest, &corpus_root, &artifacts),
        "normalization" => run_normalization(&manifest, &corpus_root, &artifacts),
        "comparability" => run_comparability(&manifest, &corpus_root, &artifacts),
        "graph" => run_graph(&manifest, &corpus_root, &artifacts),
        "bench" => run_bench(&manifest, &corpus_root, &artifacts),
        other => panic!("unknown mode {other}"),
    }
}
