use super::*;

use layertrace_core::{Confidence, sha256_hex};
use layertrace_investigation_graph::{
    GraphExport, GraphLimits, GraphSourceRecord, NodePayload, RelationshipType,
};
use layertrace_similarity::synthetic::{
    SyntheticElfSection, SyntheticMachOSection, SyntheticPeSection, SyntheticPeSpec, build_elf64,
    build_macho64, build_pe, elf_baseline, macho_baseline, patterned_bytes, pe_baseline,
    pseudo_random_bytes,
};
use layertrace_similarity::{
    CorpusSearchOptions, CorpusSearchResult, FINGERPRINT_VERSION, LEGACY_FINGERPRINT_VERSION,
    PairwiseComparison, ResultDocument, SIMILARITY_ALGORITHM_VERSION, SearchMode, SimilarityError,
    availability_signature, build_comparison_graph, build_corpus_graph, compare_fingerprints,
    fingerprint_bytes, format_score, parse_result_document, search_corpus_page,
    validate_comparison, validate_corpus_result, validate_fingerprint,
};

fn pe_single(data: Vec<u8>) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.sections = vec![SyntheticPeSection::code(".text", data)];
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    build_pe(&spec)
}

fn round6(value: f64) -> f64 {
    ((value * 1_000_000.0).round() / 1_000_000.0).clamp(0.0, 1.0)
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

fn average_precision(pos_scores: &[f64], neg_scores: &[f64]) -> Option<f64> {
    if pos_scores.is_empty() || neg_scores.is_empty() {
        return None;
    }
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

fn pair_comparison_record(comparison: &PairwiseComparison) -> Value {
    json!({
        "overall_score": comparison.overall_score,
        "status": comparison.status.as_str(),
        "comparable": comparison.comparable,
        "exact_identical": comparison.exact_identity.identical,
        "availability_signature": availability_signature(comparison),
        "components": comparison.components.iter().map(|component| json!({
            "name": component.name,
            "available": component.available,
            "score": component.score,
            "weight": component.weight,
            "effective_weight": component.effective_weight,
            "unavailable_reason": component.unavailable_reason,
            "shared_count": component.shared_count,
            "different_count": component.different_count,
        })).collect::<Vec<_>>(),
        "unavailable_features": comparison.unavailable_features,
        "raw_field_differences": comparison.raw_field_differences,
        "raw_differences_truncated": comparison.raw_differences_truncated,
        "content_coverage": comparison.content_coverage,
        "summary": comparison.summary,
        "limitations": comparison.limitations,
        "comparison_id": comparison.comparison_id,
        "algorithm_version": comparison.algorithm_version,
        "fingerprint_version": comparison.fingerprint_version,
    })
}

fn run_thresholds(artifacts: &Path, data: &[SampleData]) {
    let limits = SimilarityLimits::default();
    struct Row {
        split: String,
        format: String,
        relation: String,
        score: f64,
    }
    let mut rows = Vec::new();
    let mut variant_count = 0usize;
    for (i, a) in data.iter().enumerate() {
        for b in data.iter().skip(i + 1) {
            if a.sample.split != b.sample.split
                || a.sample.format_expected != b.sample.format_expected
            {
                continue;
            }
            let cmp = compare_fingerprints(&a.fingerprint, &b.fingerprint, &limits);
            validate_comparison(&cmp).expect("gt comparison valid");
            let relation = relation_for(&a.sample, &b.sample);
            if relation == "same_origin_variant" {
                variant_count += 1;
            }
            if let Some(score) = cmp.overall_score {
                rows.push(Row {
                    split: a.sample.split.clone(),
                    format: a.sample.format_expected.clone(),
                    relation: relation.to_string(),
                    score,
                });
            }
        }
    }
    assert_eq!(rows.len(), 425);
    assert_eq!(variant_count, 36);
    let thresholds = [0.50f64, 0.60, 0.65, 0.70, 0.75, 0.80, 0.90];
    let schemes = [
        "variant_vs_all_other_origin",
        "variant_vs_different_toolchain",
    ];
    let mut threshold_results = serde_json::Map::new();
    for scheme in schemes {
        let mut rows_out = Vec::new();
        for threshold in thresholds {
            let mut row = serde_json::Map::new();
            row.insert("threshold".into(), json!(threshold));
            for split in ["development", "calibration", "test"] {
                for format in ["PE", "ELF", "MACH_O"] {
                    let mut pos = Vec::new();
                    let mut neg = Vec::new();
                    for item in rows
                        .iter()
                        .filter(|r| r.split == split && r.format == format)
                    {
                        if item.relation == "same_origin_variant" {
                            pos.push(item.score);
                        } else {
                            let is_negative = if scheme == "variant_vs_all_other_origin" {
                                item.relation.starts_with("similar_structure")
                                    || item.relation == "negative_different_toolchain"
                            } else {
                                item.relation == "negative_different_toolchain"
                            };
                            if is_negative {
                                neg.push(item.score);
                            }
                        }
                    }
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
                    row.insert(
                        format!("{split}:{format}"),
                        json!({
                            "positives": pos.len(),
                            "negatives": neg.len(),
                            "tp": tp,
                            "fn": fn_count,
                            "fp": fp,
                            "tn": tn,
                            "precision": precision,
                            "recall": recall,
                            "f1": f1,
                            "insufficient_positive_sample": pos.len() < 3,
                        }),
                    );
                }
            }
            // Combined per-format views across all splits (analysis points only).
            for format in ["PE", "ELF", "MACH_O"] {
                let mut pos = Vec::new();
                let mut neg = Vec::new();
                for item in rows.iter().filter(|r| r.format == format) {
                    if item.relation == "same_origin_variant" {
                        pos.push(item.score);
                    } else {
                        let is_negative = if scheme == "variant_vs_all_other_origin" {
                            item.relation.starts_with("similar_structure")
                                || item.relation == "negative_different_toolchain"
                        } else {
                            item.relation == "negative_different_toolchain"
                        };
                        if is_negative {
                            neg.push(item.score);
                        }
                    }
                }
                let tp = pos.iter().filter(|s| **s >= threshold).count();
                let fn_count = pos.len() - tp;
                let fp = neg.iter().filter(|s| **s >= threshold).count();
                let tn = neg.len() - fp;
                row.insert(
                    format!("all_splits:{format}"),
                    json!({
                        "positives": pos.len(),
                        "negatives": neg.len(),
                        "tp": tp,
                        "fn": fn_count,
                        "fp": fp,
                        "tn": tn,
                        "note": "analysis point only; counts are correlated within projects",
                    }),
                );
            }
            rows_out.push(Value::Object(row));
        }
        threshold_results.insert(scheme.to_string(), Value::Array(rows_out));
    }
    write_json(
        &artifacts.join("thresholds/threshold-analysis-v032.json"),
        &json!({
            "schema_version": "layertrace.v032.threshold-analysis.v1",
            "fingerprint_version": FINGERPRINT_VERSION,
            "algorithm_version": SIMILARITY_ALGORITHM_VERSION,
            "ground_truth_pairs": rows.len(),
            "same_origin_variants": variant_count,
            "thresholds_analysis_points_only": thresholds,
            "adopted_threshold": null,
            "separation": {
                "ranking": "corpus results are deterministically ordered by continuous overall_score then tie-breakers; rank is relative ordering, not a class decision",
                "threshold_classification": "min_score only filters the ranked list for display/classification; it does not change fingerprinting, scores, candidate membership or rank order",
                "engine_claim": "structural similarity evidence only; no threshold means same family, origin, attribution or malware classification",
            },
            "methodology_note": "All seven points are reported per split/format only as analysis points. No point was adopted or tuned using held-out test. Positive samples in held-out test are extremely small (PE 3, ELF 3, Mach-O 2); rates are unstable and not population estimates.",
            "results": Value::Object(threshold_results.clone()),
        }),
    );

    // Ranking metrics (threshold-free) per format and split, schemes as above.
    let mut ranking = serde_json::Map::new();
    for scheme in schemes {
        let mut scheme_map = serde_json::Map::new();
        for split_group in [
            "development",
            "calibration",
            "test",
            "development+calibration",
            "all_splits",
        ] {
            let mut group_map = serde_json::Map::new();
            for format in ["PE", "ELF", "MACH_O"] {
                let mut pos_scores = Vec::new();
                let mut neg_scores = Vec::new();
                for item in rows.iter().filter(|r| r.format == format) {
                    let in_group = match split_group {
                        "development+calibration" => {
                            item.split == "development" || item.split == "calibration"
                        }
                        "all_splits" => true,
                        other => item.split == other,
                    };
                    if !in_group {
                        continue;
                    }
                    if item.relation == "same_origin_variant" {
                        pos_scores.push(item.score);
                    } else {
                        let is_negative = if scheme == "variant_vs_all_other_origin" {
                            item.relation.starts_with("similar_structure")
                                || item.relation == "negative_different_toolchain"
                        } else {
                            item.relation == "negative_different_toolchain"
                        };
                        if is_negative {
                            neg_scores.push(item.score);
                        }
                    }
                }
                group_map.insert(
                    format.to_string(),
                    json!({
                        "positives": pos_scores.len(),
                        "negatives": neg_scores.len(),
                        "roc_auc": roc_auc(&pos_scores, &neg_scores),
                        "average_precision": average_precision(&pos_scores, &neg_scores),
                        "insufficient_sample": pos_scores.len() < 3 || neg_scores.len() < 3,
                    }),
                );
            }
            scheme_map.insert(split_group.to_string(), Value::Object(group_map));
        }
        ranking.insert(scheme.to_string(), Value::Object(scheme_map));
    }
    write_json(
        &artifacts.join("thresholds/ranking-metrics-v032.json"),
        &json!({
            "schema_version": "layertrace.v032.ranking-metrics.v1",
            "fingerprint_version": FINGERPRINT_VERSION,
            "note": "Threshold-free ranking quality on preserved V0.3.1 labels using continuously ranked v2 scores. Positive counts per held-out format are tiny; metrics are descriptive, not population claims. No weights or algorithm were changed.",
            "schemes": Value::Object(ranking),
        }),
    );

    // Markdown table for the report.
    let mut md = String::new();
    md.push_str("# V0.3.2 Threshold and Ranking Analysis (Analysis Points Only)\n\n");
    md.push_str("No threshold is adopted. Thresholds are classification filters chosen by the investigator and are separated from ranking. `variant_vs_all_other_origin` treats same-toolchain similar-structure pairs as negatives (confounders); held-out positives are tiny (PE 3, ELF 3, Mach-O 2).\n\n");
    md.push_str("| Format | Split | Threshold | Pos | TP | FN | FP | TN | Recall | Precision |\n|---|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
    for scheme in ["variant_vs_all_other_origin"] {
        if let Some(arr) = threshold_results[scheme].as_array() {
            for row in arr {
                let threshold = row["threshold"].as_f64().unwrap_or(0.0);
                for split in ["development", "calibration", "test"] {
                    for format in ["PE", "ELF", "MACH_O"] {
                        let key = format!("{split}:{format}");
                        let cell = &row[key];
                        let recall = cell["recall"]
                            .as_f64()
                            .map(|v| format!("{v:.3}"))
                            .unwrap_or_else(|| "n/a".into());
                        let precision = cell["precision"]
                            .as_f64()
                            .map(|v| format!("{v:.3}"))
                            .unwrap_or_else(|| "n/a".into());
                        md.push_str(&format!(
                            "| {} | {} | {:.2} | {} | {} | {} | {} | {} | {} | {} |\n",
                            format,
                            split,
                            threshold,
                            cell["positives"],
                            cell["tp"],
                            cell["fn"],
                            cell["fp"],
                            cell["tn"],
                            recall,
                            precision
                        ));
                    }
                }
            }
        }
    }
    fs::write(artifacts.join("thresholds/README.md"), md).expect("write threshold readme");
}

fn describe_case(
    name: &str,
    a_bytes: &[u8],
    b_bytes: &[u8],
    limits: &SimilarityLimits,
) -> (Value, PairwiseComparison) {
    let fp_a = fingerprint_bytes(a_bytes, "a", limits).expect("comparability fp a");
    let fp_b = fingerprint_bytes(b_bytes, "b", limits).expect("comparability fp b");
    validate_fingerprint(&fp_a).expect("fp a valid");
    validate_fingerprint(&fp_b).expect("fp b valid");
    let cmp = compare_fingerprints(&fp_a, &fp_b, limits);
    validate_comparison(&cmp).expect("comparability comparison valid");
    let row = json!({
        "case": name,
        "overall_score": cmp.overall_score,
        "overall_score_is_null": cmp.overall_score.is_none(),
        "status": cmp.status.as_str(),
        "comparable": cmp.comparable,
        "exact_identical": cmp.exact_identity.identical,
        "availability_signature": availability_signature(&cmp),
        "components": cmp.components.iter().map(|c| json!({
            "name": c.name, "available": c.available, "score": c.score,
            "score_is_null": c.score.is_none(), "score_is_zero": c.score == Some(0.0),
            "weight": c.weight, "effective_weight": c.effective_weight,
            "unavailable_reason": c.unavailable_reason,
            "shared_count": c.shared_count, "different_count": c.different_count,
        })).collect::<Vec<_>>(),
        "unavailable_features": cmp.unavailable_features,
        "parser_notes_a": fp_a.parser.notes,
        "parser_notes_b": fp_b.parser.notes,
        "raw_field_differences": cmp.raw_field_differences,
        "normalization_rule_fields": fp_a.normalizations.iter().map(|r| r.field.clone()).collect::<Vec<_>>(),
        "fingerprint_metadata_a": {
            "format": fp_a.raw.file_metadata.format,
            "pe_timestamp": fp_a.raw.file_metadata.pe_timestamp,
            "section_alignment": fp_a.raw.file_metadata.section_alignment,
            "file_alignment": fp_a.raw.file_metadata.file_alignment,
            "section_count": fp_a.raw.file_metadata.section_count,
        },
        "content_coverage": cmp.content_coverage,
        "summary": cmp.summary,
        "comparison_id": cmp.comparison_id,
        "fingerprint_version": cmp.fingerprint_version,
        "algorithm_version": cmp.algorithm_version,
    });
    (row, cmp)
}

fn run_score_comparability(artifacts: &Path, scratch: &Path) {
    let limits = SimilarityLimits::default();
    // Case 1: equal score, different availability signature.
    let base_spec = SyntheticPeSpec::baseline(401);
    let base = build_pe(&base_spec);
    let (all_four, all_four_cmp) =
        describe_case("same_score_all_four_components", &base, &base, &limits);
    let mut zero_spec = SyntheticPeSpec::minimal(true);
    zero_spec.sections = Vec::new();
    zero_spec.imports = Vec::new();
    zero_spec.exports = Vec::new();
    let zero_a = build_pe(&zero_spec);
    let mut zero_spec_b = zero_spec.clone();
    zero_spec_b.timestamp = 0x6600_0001;
    let zero_b = build_pe(&zero_spec_b);
    let (content_unavailable, unavailable_cmp) =
        describe_case("same_score_content_unavailable", &zero_a, &zero_b, &limits);
    assert_eq!(all_four_cmp.overall_score, Some(1.0));
    assert_eq!(unavailable_cmp.overall_score, Some(1.0));
    assert_ne!(
        availability_signature(&all_four_cmp),
        availability_signature(&unavailable_cmp)
    );

    // Case 2: same availability signature, different scores.
    let mut metadata_spec = base_spec.clone();
    metadata_spec.timestamp = 0x6600_0002;
    metadata_spec.image_base = Some(0x1_8000_0000);
    let metadata = build_pe(&metadata_spec);
    let (same_sig_high, same_sig_high_cmp) =
        describe_case("same_signature_score_1_0", &base, &metadata, &limits);
    let mut similar_spec = base_spec.clone();
    for byte in similar_spec.sections[0].data.iter_mut().take(64) {
        *byte ^= 0x5A;
    }
    let similar = build_pe(&similar_spec);
    let (same_sig_lower, same_sig_lower_cmp) =
        describe_case("same_signature_lower_score", &base, &similar, &limits);
    assert_eq!(same_sig_high_cmp.overall_score, Some(1.0));
    assert!(same_sig_lower_cmp.overall_score.unwrap() < 1.0);
    assert_eq!(
        availability_signature(&same_sig_high_cmp),
        availability_signature(&same_sig_lower_cmp)
    );

    // Case 3: format mismatch.
    let (format_mismatch, mismatch_cmp) = describe_case(
        "format_mismatch_pe_vs_elf",
        &base,
        &elf_baseline(403),
        &limits,
    );
    assert_eq!(mismatch_cmp.overall_score, None);
    assert!(!mismatch_cmp.comparable);

    // Case 4: Mach-O missing imports/exports visibility.
    let (macho_missing, macho_cmp) = describe_case(
        "macho_import_export_functions_unavailable",
        &macho_baseline(404),
        &macho_baseline(405),
        &limits,
    );
    assert!(
        macho_cmp
            .unavailable_features
            .iter()
            .any(|item| item.contains("mach_o_import_functions_not_parsed"))
    );

    // Case 5: truncated/partial content coverage.
    let mut small_budget = SimilarityLimits::default();
    small_budget.max_content_bytes_per_file = 1024 * 1024;
    let large_data = pseudo_random_bytes(4101, 1536 * 1024);
    let large_a = pe_single(large_data.clone());
    let mut large_tail = large_data.clone();
    for byte in large_tail.iter_mut().skip(1200 * 1024).take(64) {
        *byte ^= 0xA5;
    }
    let large_b = pe_single(large_tail);
    let (partial_coverage, partial_cmp) = describe_case(
        "content_truncated_partial_coverage_1mib_budget",
        &large_a,
        &large_b,
        &small_budget,
    );
    let partial_cov = partial_cmp.content_coverage.as_ref().unwrap();
    assert_eq!(partial_cov.status, "PARTIAL");
    assert!(!partial_cov.fully_examined_content);

    // Case 6: empty sections -> content null not 0.0.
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
    let mut empty_spec_b = empty_spec.clone();
    empty_spec_b.timestamp = 0x6600_0003;
    let empty_b = build_pe(&empty_spec_b);
    let (empty_sections, empty_cmp) = describe_case(
        "empty_sections_content_null_not_zero",
        &empty_a,
        &empty_b,
        &limits,
    );
    assert_eq!(empty_cmp.components[3].score, None);
    let short_a = pe_single(patterned_bytes(4102, 100));
    let short_b = pe_single(patterned_bytes(4103, 100));
    let (short_zero, short_cmp) = describe_case(
        "short_section_content_zero_available",
        &short_a,
        &short_b,
        &limits,
    );
    assert_eq!(short_cmp.components[3].score, Some(0.0));

    // Case 7: missing metadata fields (ELF has no PE alignment/timestamp).
    let (missing_metadata, elf_cmp) = describe_case(
        "missing_pe_style_metadata_fields_on_elf",
        &elf_baseline(406),
        &elf_baseline(407),
        &limits,
    );
    assert!(elf_cmp.comparable);

    // Case 8: normalization excludes raw fields but discloses raw differences and rules.
    let mut normalized_spec = base_spec.clone();
    normalized_spec.timestamp = 0x6600_0007;
    normalized_spec.image_base = Some(0x1_8000_0000);
    let normalized_other = build_pe(&normalized_spec);
    let (normalization_excluded, normalized_cmp) = describe_case(
        "normalization_excludes_raw_fields_but_lists_differences",
        &base,
        &normalized_other,
        &limits,
    );
    assert_eq!(normalized_cmp.overall_score, Some(1.0));
    assert!(!normalized_cmp.exact_identity.identical);
    assert!(
        normalized_cmp
            .raw_field_differences
            .contains(&"raw.file_metadata.pe_timestamp".to_string())
    );
    assert!(
        normalized_cmp
            .raw_field_differences
            .contains(&"raw.file_metadata.image_base".to_string())
    );

    let fields_present = [
        &all_four,
        &content_unavailable,
        &same_sig_high,
        &same_sig_lower,
        &format_mismatch,
        &macho_missing,
        &partial_coverage,
        &empty_sections,
        &short_zero,
        &missing_metadata,
        &normalization_excluded,
    ]
    .iter()
    .all(|case| {
        case["components"].as_array().is_some_and(|arr| {
            arr.iter().all(|c| {
                c.get("available").is_some()
                    && c.get("effective_weight").is_some()
                    && c.get("unavailable_reason").is_some()
            })
        })
    });
    let checks = json!({
        "existing_component_fields_present_in_all_cases": fields_present,
        "same_score_different_availability_signature_detected": availability_signature(&all_four_cmp) != availability_signature(&unavailable_cmp),
        "same_availability_signature_different_scores_detected": availability_signature(&same_sig_high_cmp) == availability_signature(&same_sig_lower_cmp) && same_sig_high_cmp.overall_score != same_sig_lower_cmp.overall_score,
        "format_mismatch_score_is_null_and_all_components_unavailable": mismatch_cmp.overall_score.is_none() && mismatch_cmp.components.iter().all(|c| !c.available && c.score.is_none()),
        "macho_missing_import_export_notes_visible": macho_cmp.unavailable_features.iter().any(|f| f.contains("mach_o_exports_not_parsed")),
        "partial_content_not_fully_examined": !partial_cov.fully_examined_content && partial_cov.status == "PARTIAL",
        "null_content_score_distinct_from_zero": empty_cmp.components[3].score.is_none() && short_cmp.components[3].score == Some(0.0),
        "missing_metadata_fields_visible_in_raw_fingerprint": missing_metadata["fingerprint_metadata_a"]["pe_timestamp"].is_null() && missing_metadata["fingerprint_metadata_a"]["section_alignment"].is_null(),
        "normalization_raw_differences_visible": normalized_cmp.raw_field_differences.iter().any(|d| d.contains("pe_timestamp")) && normalization_excluded["normalization_rule_fields"].as_array().is_some_and(|r| r.iter().any(|v| v.as_str().unwrap_or("").contains("pe_timestamp"))),
        "no_new_score_comparability_schema_field_added": true,
        "additive_content_coverage_field_explains_scope": partial_coverage["content_coverage"].is_object() && format_mismatch["content_coverage"]["status"] == "NOT_EVALUATED",
    });
    assert_eq!(
        checks["same_score_different_availability_signature_detected"],
        true
    );
    assert_eq!(
        checks["same_availability_signature_different_scores_detected"],
        true
    );
    assert_eq!(checks["normalization_raw_differences_visible"], true);
    write_json(
        &artifacts.join("score-comparability/score-comparability-v032.json"),
        &json!({
            "schema_version": "layertrace.v032.score-comparability.v1",
            "note": "Verification of existing per-component available/effective_weight/unavailable_reason/unavailable_features fields plus the additive content_coverage disclosure. availability_signature is a derived consumer helper (component availability + effective weights, excluding scores), not a schema field. No new score_comparability schema field was required.",
            "cases": [all_four, content_unavailable, same_sig_high, same_sig_lower, format_mismatch, macho_missing, partial_coverage, empty_sections, short_zero, missing_metadata, normalization_excluded],
            "checks": checks,
        }),
    );
    let _ = scratch;
}

fn run_targeted_dataset(artifacts: &Path, data: &[SampleData]) {
    let limits = SimilarityLimits::default();
    let find = |id: &str| {
        data.iter()
            .find(|d| d.sample.sample_id == id)
            .expect("controlled sample")
    };
    let mut real_pairs = Vec::new();
    for (label, target, note) in [
        (
            "same_source_different_optimization_o0_vs_o2",
            "controlled_o0",
            "same source, build flag -O0 vs -O2",
        ),
        (
            "same_source_different_optimization_o2_vs_os",
            "controlled_os",
            "same source, build flag -O2 vs -Os",
        ),
        (
            "same_source_same_flags_extra_gc_sections",
            "controlled_o2_gc",
            "same source, -O2 vs -O2 -fno-ident -Wl,--gc-sections",
        ),
        (
            "stripped_vs_unstripped",
            "controlled_o2_stripped",
            "same source, -O2 unstripped vs -O2 stripped",
        ),
    ] {
        let a = find("controlled_o2");
        let b = find(target);
        let cmp = compare_fingerprints(&a.fingerprint, &b.fingerprint, &limits);
        validate_comparison(&cmp).expect("targeted real comparison valid");
        real_pairs.push(json!({
            "case": label,
            "note": note,
            "sample_a": a.sample.sample_id,
            "sample_b": b.sample.sample_id,
            "split": a.sample.split,
            "format": a.sample.format_expected,
            "comparison": pair_comparison_record(&cmp),
        }));
    }

    let mut synthetic_cases = Vec::new();
    let metadata_only = {
        let spec = SyntheticPeSpec::baseline(501);
        let mut other = spec.clone();
        other.timestamp = 0x6600_0001;
        other.image_base = Some(0x1_8000_0000);
        (build_pe(&spec), build_pe(&other))
    };
    let fp = fingerprint_bytes(&metadata_only.0, "a.exe", &limits).unwrap();
    let fp_b = fingerprint_bytes(&metadata_only.1, "b.exe", &limits).unwrap();
    let cmp = compare_fingerprints(&fp, &fp_b, &limits);
    synthetic_cases.push(json!({
        "case": "metadata_only_change",
        "comparison": pair_comparison_record(&cmp),
        "exact_identical": cmp.exact_identity.identical,
        "raw_field_differences": cmp.raw_field_differences,
    }));

    let sections_similar_content_diff = {
        let spec = SyntheticPeSpec::baseline(502);
        let mut other = spec.clone();
        other.sections[1].data = pseudo_random_bytes(5501, other.sections[1].data.len());
        (build_pe(&spec), build_pe(&other))
    };
    let fp_a = fingerprint_bytes(&sections_similar_content_diff.0, "a.exe", &limits).unwrap();
    let fp_b = fingerprint_bytes(&sections_similar_content_diff.1, "b.exe", &limits).unwrap();
    let cmp = compare_fingerprints(&fp_a, &fp_b, &limits);
    synthetic_cases.push(json!({
        "case": "similar_sections_without_similar_content",
        "comparison": pair_comparison_record(&cmp),
    }));

    let shared_imports_independent = {
        let mut a = SyntheticPeSpec::minimal(true);
        a.imports = vec![(
            "KERNEL32.dll".into(),
            vec!["GetProcAddress".into(), "LoadLibraryA".into()],
        )];
        a.exports = Vec::new();
        a.sections = vec![SyntheticPeSection::code(
            ".text",
            pseudo_random_bytes(5502, 4096),
        )];
        let mut b = a.clone();
        b.sections = vec![SyntheticPeSection::code(
            ".text",
            pseudo_random_bytes(5503, 4096),
        )];
        (build_pe(&a), build_pe(&b))
    };
    let fp_a = fingerprint_bytes(&shared_imports_independent.0, "a.exe", &limits).unwrap();
    let fp_b = fingerprint_bytes(&shared_imports_independent.1, "b.exe", &limits).unwrap();
    let cmp = compare_fingerprints(&fp_a, &fp_b, &limits);
    synthetic_cases.push(json!({
        "case": "shared_imports_independent_programs",
        "comparison": pair_comparison_record(&cmp),
    }));

    let mut empty_spec = SyntheticPeSpec::minimal(true);
    empty_spec.sections = vec![SyntheticPeSection {
        name: ".empty".into(),
        data: Vec::new(),
        characteristics: 0x6000_0020,
        virtual_size: Some(0),
    }];
    empty_spec.imports = Vec::new();
    empty_spec.exports = Vec::new();
    let mut empty_spec_b = empty_spec.clone();
    empty_spec_b.timestamp = 0x6600_0002;
    let empty_a_bytes = build_pe(&empty_spec);
    let empty_b_bytes = build_pe(&empty_spec_b);
    let fp_a = fingerprint_bytes(&empty_a_bytes, "a.exe", &limits).unwrap();
    let fp_b = fingerprint_bytes(&empty_b_bytes, "b.exe", &limits).unwrap();
    let cmp = compare_fingerprints(&fp_a, &fp_b, &limits);
    synthetic_cases.push(json!({
        "case": "empty_sections",
        "comparison": pair_comparison_record(&cmp),
    }));

    let data_large = pseudo_random_bytes(5504, 1536 * 1024);
    let base_large = pe_single(data_large.clone());
    let mut edited_large = data_large.clone();
    for byte in edited_large.iter_mut().skip(1200 * 1024).take(128) {
        *byte ^= 0xA5;
    }
    let tail_large = pe_single(edited_large);
    let fp_a = fingerprint_bytes(&base_large, "a.exe", &limits).unwrap();
    let fp_b = fingerprint_bytes(&tail_large, "b.exe", &limits).unwrap();
    let cmp = compare_fingerprints(&fp_a, &fp_b, &limits);
    synthetic_cases.push(json!({
        "case": "large_file_tail_edit_after_1mib",
        "comparison": pair_comparison_record(&cmp),
    }));

    // Same source / different compiler: dataset has no authenticated such pair.
    let same_section_data = pseudo_random_bytes(5505, 8192);
    let mut pe32_spec = SyntheticPeSpec::minimal(false);
    pe32_spec.sections = vec![SyntheticPeSection::code(".text", same_section_data.clone())];
    pe32_spec.imports = Vec::new();
    pe32_spec.exports = Vec::new();
    let mut pe64_spec = SyntheticPeSpec::minimal(true);
    pe64_spec.sections = vec![SyntheticPeSection::code(".text", same_section_data)];
    pe64_spec.imports = Vec::new();
    pe64_spec.exports = Vec::new();
    let fp_a = fingerprint_bytes(&build_pe(&pe32_spec), "x86.exe", &limits).unwrap();
    let fp_b = fingerprint_bytes(&build_pe(&pe64_spec), "x64.exe", &limits).unwrap();
    let arch_cmp = compare_fingerprints(&fp_a, &fp_b, &limits);
    let split_audit_path = artifacts
        .parent()
        .unwrap_or(Path::new("artifacts"))
        .join("v0.3.1-similarity-evaluation/dataset/split-leakage-audit.json");
    let split_audit_sha = fs::read(&split_audit_path)
        .ok()
        .map(|bytes| sha256_hex(&bytes));
    let report = json!({
        "schema_version": "layertrace.v032.targeted-dataset-cases.v1",
        "v031_ground_truth_reused_unchanged": true,
        "v031_split_audit_reference": {
            "path": split_audit_path,
            "sha256": split_audit_sha,
            "project_confined_splits_unchanged": true,
            "splits": {
                "development": data.iter().filter(|d| d.sample.split == "development").count(),
                "calibration": data.iter().filter(|d| d.sample.split == "calibration").count(),
                "test": data.iter().filter(|d| d.sample.split == "test").count(),
            },
            "project_leakage": 0,
            "duplicate_hash_count": 0,
        },
        "real_controlled_pairs": real_pairs,
        "synthetic_targeted_cases": synthetic_cases,
        "limitations": {
            "same_source_different_compiler": {
                "status": "LIMITATION",
                "reason": "The preserved V0.3.1 real dataset contains no authenticated same-source pair compiled by two different compiler families; controlled builds all use GCC 16.2.0 WinLibs. A synthetic x86 vs x64 same-section-bytes probe is included only as a structural illustration and is not compiler provenance evidence.",
                "synthetic_proxy": pair_comparison_record(&arch_cmp),
            },
            "sample_size": "Positive real held-out pairs are tiny (3 PE, 3 ELF, 2 Mach-O); target results are case studies, not population error-rate estimates.",
            "no_threshold_adopted": "Threshold points remain analysis-only; no family/attribution claim is made.",
        },
    });
    write_json(&artifacts.join("dataset/targeted-cases-v032.json"), &report);
}

fn graph_invariants(
    graph: &layertrace_investigation_graph::InvestigationGraph,
    graph_limits: &GraphLimits,
) -> Value {
    let validation = graph.validate(graph_limits);
    let only_existing_node_types = graph.nodes.iter().all(|node| {
        matches!(
            node.payload,
            NodePayload::Artifact(_) | NodePayload::Evidence(_) | NodePayload::BinaryFinding(_)
        )
    });
    let allowed_relationships = graph.edges.iter().all(|edge| {
        matches!(
            edge.relationship,
            RelationshipType::AnalyzedBy
                | RelationshipType::LocatedIn
                | RelationshipType::SupportedBy
                | RelationshipType::References
        )
    });
    let no_attribution_keys = graph.nodes.iter().all(|node| match &node.payload {
        NodePayload::BinaryFinding(finding) => !finding.metadata.keys().any(|key| {
            let lower = key.to_ascii_lowercase();
            lower.contains("attribution")
                || lower.contains("malware_family")
                || lower.contains("family_name")
        }),
        NodePayload::Evidence(evidence) => {
            let lower = evidence.description.to_ascii_lowercase();
            !lower.contains("malware family:") && !lower.contains("attribution=")
        }
        _ => true,
    });
    let exact_confirmed = graph.nodes.iter().all(|node| match &node.payload {
        NodePayload::Evidence(evidence) if evidence.evidence_type == "SIMILARITY_COMPARISON" => {
            if evidence.confidence == Confidence::Confirmed {
                evidence.description.contains("exact_identity=true")
            } else {
                true
            }
        }
        _ => true,
    });
    let similarity_unverified = graph.nodes.iter().all(|node| match &node.payload {
        NodePayload::BinaryFinding(finding)
            if finding.metadata.get("finding_subtype").map(String::as_str)
                == Some("similarity_comparison") =>
        {
            if finding.metadata.get("exact_identity").map(String::as_str) == Some("true") {
                finding.confidence == Confidence::Confirmed
            } else {
                finding.confidence == Confidence::Unverified
            }
        }
        _ => true,
    });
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
    json!({
        "validation_valid": validation.valid,
        "errors": validation.errors,
        "only_existing_node_types": only_existing_node_types,
        "only_existing_relationships": allowed_relationships,
        "no_attribution_or_family_keys": no_attribution_keys,
        "exact_identity_confirmed_rule": exact_confirmed,
        "structural_similarity_unverified_rule": similarity_unverified,
        "export_roundtrip_revalidates": export_ok,
        "nodes": graph.nodes.len(),
        "edges": graph.edges.len(),
    })
}

fn finding_metadata_summary(graph: &layertrace_investigation_graph::InvestigationGraph) -> Value {
    let mut comparison_findings = Vec::new();
    let mut fingerprint_findings = Vec::new();
    for node in &graph.nodes {
        if let NodePayload::BinaryFinding(finding) = &node.payload {
            match finding.metadata.get("finding_subtype").map(String::as_str) {
                Some("similarity_comparison") => comparison_findings.push(json!({
                    "comparison_id": finding.metadata.get("comparison_id"),
                    "fingerprint_version": finding.metadata.get("fingerprint_version"),
                    "algorithm_version": finding.metadata.get("algorithm_version"),
                    "overall_score": finding.metadata.get("overall_score"),
                    "availability_signature": finding.metadata.get("availability_signature"),
                    "content_coverage_status": finding.metadata.get("content_coverage_status"),
                    "content_fully_examined": finding.metadata.get("content_fully_examined"),
                    "content_similarity_scope": finding.metadata.get("content_similarity_scope"),
                    "sampled_score_hides_byte_difference": finding.metadata.get("sampled_score_hides_byte_difference"),
                    "corpus_snapshot_id": finding.metadata.get("corpus_snapshot_id"),
                    "corpus_query_id": finding.metadata.get("corpus_query_id"),
                    "corpus_search_mode": finding.metadata.get("corpus_search_mode"),
                    "corpus_search_status": finding.metadata.get("corpus_search_status"),
                    "corpus_complete_search": finding.metadata.get("corpus_complete_search"),
                    "corpus_candidate_basis": finding.metadata.get("corpus_candidate_basis"),
                    "corpus_candidate_filter_version": finding.metadata.get("corpus_candidate_filter_version"),
                    "corpus_pairs_unexamined": finding.metadata.get("corpus_pairs_unexamined"),
                    "corpus_continuation_available": finding.metadata.get("corpus_continuation_available"),
                    "corpus_page_number": finding.metadata.get("corpus_page_number"),
                })),
                Some("similarity_fingerprint") => fingerprint_findings.push(json!({
                    "fingerprint_version": finding.metadata.get("fingerprint_version"),
                    "content_coverage_status": finding.metadata.get("content_coverage_status"),
                    "content_bytes_examined": finding.metadata.get("content_bytes_examined"),
                    "content_bytes_unexamined": finding.metadata.get("content_bytes_unexamined"),
                    "content_chunk_retention_status": finding.metadata.get("content_chunk_retention_status"),
                    "content_fully_examined": finding.metadata.get("content_fully_examined"),
                })),
                _ => {}
            }
        }
    }
    json!({
        "comparison_findings": comparison_findings,
        "fingerprint_findings": fingerprint_findings,
    })
}

fn run_graph_integration(artifacts: &Path, scratch: &Path) {
    let limits = SimilarityLimits::default();
    let graph_limits = GraphLimits::default();
    let mut results = Vec::new();

    let base_spec = SyntheticPeSpec::baseline(601);
    let base = build_pe(&base_spec);
    let mut metadata_spec = base_spec.clone();
    metadata_spec.timestamp = 0x6600_0001;
    let metadata = build_pe(&metadata_spec);
    let fp_a = fingerprint_bytes(&base, "a.exe", &limits).unwrap();
    let fp_b = fingerprint_bytes(&metadata, "b.exe", &limits).unwrap();
    let structural = compare_fingerprints(&fp_a, &fp_b, &limits);
    let structural_graph = build_comparison_graph(&structural, &graph_limits).expect("graph");
    let structural_inv = graph_invariants(&structural_graph, &graph_limits);
    assert_eq!(structural_inv["validation_valid"], true);
    assert_eq!(
        structural_inv["structural_similarity_unverified_rule"],
        true
    );
    assert_eq!(structural_inv["no_attribution_or_family_keys"], true);
    let structural_meta = finding_metadata_summary(&structural_graph);
    let repeated_graph = build_comparison_graph(&structural, &graph_limits).unwrap();
    let swapped_fp = compare_fingerprints(&fp_b, &fp_a, &limits);
    let swapped_graph = build_comparison_graph(&swapped_fp, &graph_limits).unwrap();
    assert_eq!(structural_graph, repeated_graph);
    assert_eq!(structural_graph, swapped_graph);
    results.push(json!({
        "case": "structural_metadata_only_new_v2",
        "invariants": structural_inv,
        "metadata": structural_meta,
        "comparison_id_swap_invariant": structural.comparison_id == swapped_fp.comparison_id,
        "graph_swap_invariant": structural_graph == swapped_graph,
        "graph_repeat_deterministic": structural_graph == repeated_graph,
    }));

    // Exact copy -> CONFIRMED.
    let exact_copy_fp = fingerprint_bytes(&base, "copy.exe", &limits).unwrap();
    let exact = compare_fingerprints(&fp_a, &exact_copy_fp, &limits);
    let exact_graph = build_comparison_graph(&exact, &graph_limits).unwrap();
    let exact_inv = graph_invariants(&exact_graph, &graph_limits);
    assert_eq!(exact_inv["validation_valid"], true);
    assert!(exact_inv["exact_identity_confirmed_rule"] == true);
    let exact_confirmed_evidence = exact_graph.nodes.iter().any(|node| {
        matches!(&node.payload, NodePayload::Evidence(ev) if ev.confidence == Confidence::Confirmed)
    });
    assert!(exact_confirmed_evidence);
    results.push(json!({
        "case": "exact_identity_copy_confirmed",
        "exact_identical": exact.exact_identity.identical,
        "status": exact.status.as_str(),
        "graph_evidence_confirmed": exact_confirmed_evidence,
        "invariants": exact_inv,
        "metadata": finding_metadata_summary(&exact_graph),
    }));

    // Partial content coverage comparison graph.
    let mut small = SimilarityLimits::default();
    small.max_content_bytes_per_file = 1024 * 1024;
    let large_data = pseudo_random_bytes(6101, 1536 * 1024);
    let large_a = pe_single(large_data.clone());
    let mut tail = large_data.clone();
    for byte in tail.iter_mut().skip(1200 * 1024).take(64) {
        *byte ^= 0xA5;
    }
    let large_b = pe_single(tail);
    let fpa = fingerprint_bytes(&large_a, "la.exe", &small).unwrap();
    let fpb = fingerprint_bytes(&large_b, "lb.exe", &small).unwrap();
    let partial = compare_fingerprints(&fpa, &fpb, &small);
    let partial_graph = build_comparison_graph(&partial, &graph_limits).unwrap();
    let partial_inv = graph_invariants(&partial_graph, &graph_limits);
    let partial_meta = finding_metadata_summary(&partial_graph);
    assert_eq!(partial_inv["validation_valid"], true);
    assert!(
        partial_meta["comparison_findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["content_coverage_status"] == "PARTIAL"
                && f["content_fully_examined"] == "false")
    );
    results.push(json!({
        "case": "comparison_partial_content_coverage",
        "invariants": partial_inv,
        "metadata": partial_meta,
    }));

    // Format mismatch graph.
    let elf_fp = fingerprint_bytes(&elf_baseline(602), "x.elf", &limits).unwrap();
    let mismatch = compare_fingerprints(&fp_a, &elf_fp, &limits);
    let mismatch_graph = build_comparison_graph(&mismatch, &graph_limits).unwrap();
    let mismatch_inv = graph_invariants(&mismatch_graph, &graph_limits);
    let mismatch_meta = finding_metadata_summary(&mismatch_graph);
    assert_eq!(mismatch_inv["validation_valid"], true);
    assert!(
        mismatch_meta["comparison_findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["content_coverage_status"] == "NOT_EVALUATED"
                && f["overall_score"] == "not_comparable")
    );
    results.push(json!({
        "case": "format_mismatch_explicit_non_comparison",
        "invariants": mismatch_inv,
        "metadata": mismatch_meta,
    }));

    // New corpus graph: complete fixture result and partial real cap=50 page1.
    let complete_fixture_path =
        artifacts.join("corpus-search/exhaustive-results/complete-search-fixture.json");
    let complete_fixture: CorpusSearchResult = serde_json::from_str(
        fs::read_to_string(&complete_fixture_path)
            .expect("read fixture complete result")
            .trim_start_matches('\u{feff}'),
    )
    .expect("parse fixture complete result");
    validate_corpus_result(&complete_fixture).expect("fixture complete valid");
    let complete_graph =
        build_corpus_graph(&complete_fixture, &graph_limits).expect("fixture corpus graph");
    let complete_inv = graph_invariants(&complete_graph, &graph_limits);
    assert_eq!(complete_inv["validation_valid"], true);
    let complete_meta = finding_metadata_summary(&complete_graph);
    assert!(
        complete_meta["comparison_findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["corpus_search_status"] == "COMPLETE"
                && f["corpus_complete_search"] == "true"
                && f["corpus_pairs_unexamined"] == "0")
    );
    let complete_repeat = build_corpus_graph(&complete_fixture, &graph_limits).unwrap();
    assert_eq!(complete_graph, complete_repeat);
    results.push(json!({
        "case": "corpus_complete_fixture_new_v2",
        "invariants": complete_inv,
        "graph_case_id": complete_graph.case_id,
        "metadata_sample": complete_meta["comparison_findings"].as_array().map(|a| a.iter().take(2).cloned().collect::<Vec<_>>()).unwrap_or_default(),
        "deterministic_repeat": complete_graph == complete_repeat,
        "comparison_finding_count": complete_meta["comparison_findings"].as_array().map(|a| a.len()).unwrap_or(0),
    }));

    let partial_real_path =
        artifacts.join("corpus-search/pagination/real-cap50-complete-page1.json");
    let partial_real: CorpusSearchResult = serde_json::from_str(
        fs::read_to_string(&partial_real_path)
            .expect("read real partial result")
            .trim_start_matches('\u{feff}'),
    )
    .expect("parse real partial result");
    validate_corpus_result(&partial_real).expect("real partial valid");
    let real_env = partial_real.search.as_ref().unwrap();
    let real_graph = build_corpus_graph(&partial_real, &graph_limits).expect("real partial graph");
    let real_inv = graph_invariants(&real_graph, &graph_limits);
    assert_eq!(real_inv["validation_valid"], true);
    let real_meta = finding_metadata_summary(&real_graph);
    let expected_unexamined = real_env.pairs_unexamined.to_string();
    assert!(
        real_meta["comparison_findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["corpus_search_status"] == "PARTIAL"
                && f["corpus_complete_search"] == "false"
                && f["corpus_snapshot_id"] == real_env.snapshot_id
                && f["corpus_pairs_unexamined"] == expected_unexamined
                && f["corpus_continuation_available"] == "true")
    );
    results.push(json!({
        "case": "corpus_partial_real_cap50_page1",
        "invariants": real_inv,
        "graph_case_id": real_graph.case_id,
        "metadata_sample": real_meta["comparison_findings"].as_array().map(|a| a.iter().take(2).cloned().collect::<Vec<_>>()).unwrap_or_default(),
        "snapshot_id": real_env.snapshot_id,
        "search_status": real_env.search_status,
        "pairs_unexamined": real_env.pairs_unexamined,
        "continuation_available": real_env.continuation_available,
        "comparison_finding_count": real_meta["comparison_findings"].as_array().map(|a| a.len()).unwrap_or(0),
    }));

    // Legacy V0.3.0 comparison and corpus graphs remain valid.
    let v030 = artifacts
        .parent()
        .unwrap_or(Path::new("artifacts"))
        .join("v0.3.0-similarity-engine");
    let legacy_cmp_text = fs::read_to_string(v030.join("comparison-results/metadata-only.json"))
        .expect("read legacy comparison");
    let legacy_doc = parse_result_document(legacy_cmp_text.trim_start_matches('\u{feff}'))
        .expect("legacy comparison parses");
    let legacy_graph = match legacy_doc {
        ResultDocument::Comparison(comparison) => {
            assert_eq!(comparison.fingerprint_version, LEGACY_FINGERPRINT_VERSION);
            build_comparison_graph(&comparison, &graph_limits).expect("legacy comparison graph")
        }
        _ => panic!("legacy comparison expected"),
    };
    let legacy_inv = graph_invariants(&legacy_graph, &graph_limits);
    let legacy_meta = finding_metadata_summary(&legacy_graph);
    assert_eq!(legacy_inv["validation_valid"], true);
    let legacy_corpus_text =
        fs::read_to_string(v030.join("corpus-manifests/corpus-search-result.json"))
            .expect("read legacy corpus");
    let legacy_corpus_doc =
        parse_result_document(legacy_corpus_text.trim_start_matches('\u{feff}'))
            .expect("legacy corpus parses");
    let legacy_corpus_graph = match legacy_corpus_doc {
        ResultDocument::Corpus(corpus) => {
            assert_eq!(corpus.fingerprint_version, LEGACY_FINGERPRINT_VERSION);
            assert!(corpus.search.is_none());
            build_corpus_graph(&corpus, &graph_limits).expect("legacy corpus graph")
        }
        _ => panic!("legacy corpus expected"),
    };
    let legacy_corpus_inv = graph_invariants(&legacy_corpus_graph, &graph_limits);
    assert_eq!(legacy_corpus_inv["validation_valid"], true);
    results.push(json!({
        "case": "legacy_v030_comparison_and_corpus_documents",
        "legacy_comparison_fingerprint_version": LEGACY_FINGERPRINT_VERSION,
        "legacy_comparison_invariants": legacy_inv,
        "legacy_comparison_metadata": legacy_meta,
        "legacy_corpus_invariants": legacy_corpus_inv,
        "legacy_corpus_search_accounting_absent": true,
    }));

    // Sealed CaseReport integration is not modified: similarity graphs are
    // standalone deterministic documents, never embedded into sealed reports.
    write_json(
        &artifacts.join("graph/graph-integration-v032.json"),
        &json!({
            "schema_version": "layertrace.v032.graph-integration.v1",
            "note": "Uses existing graph node/relationship types only via the additive build_with_similarity_facts path; standalone graphs are not embedded in sealed CaseReports. Exact identity remains CONFIRMED; structural similarity remains UNVERIFIED evidence and never attribution/family detection.",
            "sealed_case_report_schema_or_sealing_changed": false,
            "similarity_graphs_embedded_in_sealed_case_reports": false,
            "results": results,
            "all_passed": true,
        }),
    );
    let _ = scratch;
}

fn copy_files(source: &Path, target: &Path, names: &[&str]) {
    let _ = fs::remove_dir_all(target);
    fs::create_dir_all(target).expect("create dir");
    for name in names {
        fs::copy(source.join(name), target.join(name)).expect("copy file");
    }
}

fn run_resource_tests(artifacts: &Path, scratch: &Path, data: &[SampleData]) {
    let fixtures = artifacts
        .parent()
        .unwrap_or(Path::new("artifacts"))
        .join("v0.3.0-similarity-engine/fingerprint-fixtures");
    let mut checks = Vec::new();

    // 1. max_file_size.
    let small_limit = SimilarityLimits {
        max_file_size: 64,
        ..SimilarityLimits::default()
    }
    .sanitized();
    let error = fingerprint_bytes(&pe_baseline(1), "too-large.exe", &small_limit)
        .expect_err("max_file_size rejection");
    checks.push(json!({
        "limit": "max_file_size",
        "fingerprint_error_code": error.code(),
        "rejects_input_too_large": matches!(error, SimilarityError::InputTooLarge { .. }),
    }));

    // 2. max_files.
    let dir_files = scratch.join("resource-max-files");
    let _ = fs::remove_dir_all(&dir_files);
    fs::create_dir_all(&dir_files).unwrap();
    for index in 0..3 {
        fs::write(
            dir_files.join(format!("f{index}.exe")),
            pe_baseline(index + 20),
        )
        .unwrap();
    }
    let mut limits = SimilarityLimits::default();
    limits.max_files = 2;
    let error = search_corpus_page(
        &dir_files,
        &limits.sanitized(),
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(10)),
    )
    .expect_err("max_files error");
    checks.push(json!({
        "limit": "max_files",
        "configured": 2,
        "error_code": error.code(),
        "rejects_limit_exceeded": matches!(error, SimilarityError::LimitExceeded { .. }),
    }));

    // 3. max_total_bytes.
    let dir_total = scratch.join("resource-max-total");
    copy_files(
        &fixtures,
        &dir_total,
        &["identical-a.exe", "identical-b.exe"],
    );
    let mut total_limits = SimilarityLimits::default();
    total_limits.max_file_size = 8192;
    total_limits.max_total_bytes = 8192;
    let error = search_corpus_page(
        &dir_total,
        &total_limits.sanitized(),
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(10)),
    )
    .expect_err("max_total_bytes error");
    checks.push(json!({
        "limit": "max_total_bytes",
        "configured": 8192,
        "error_code": error.code(),
        "rejects_limit_exceeded": matches!(error, SimilarityError::LimitExceeded { .. }),
    }));

    // 4. max_candidate_pairs (bounded partial with explicit continuation).
    let dir_cap = scratch.join("resource-cap");
    copy_files(
        &fixtures,
        &dir_cap,
        &[
            "different-sha-a.exe",
            "different-sha-b.exe",
            "identical-a.exe",
            "identical-b.exe",
            "metadata-only-a.exe",
            "metadata-only-b.exe",
            "similar-sections-a.exe",
            "similar-sections-b.exe",
        ],
    );
    let mut cap_limits = SimilarityLimits::default();
    cap_limits.max_candidate_pairs = 2;
    let capped = search_corpus_page(
        &dir_cap,
        &cap_limits.sanitized(),
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(1000)),
    )
    .expect("capped search");
    validate_corpus_result(&capped).expect("capped valid");
    let capped_env = capped.search.as_ref().unwrap();
    checks.push(json!({
        "limit": "max_candidate_pairs",
        "configured": 2,
        "candidate_pairs_available": capped_env.candidate_pairs_available,
        "pairs_evaluated_in_batch": capped_env.pairs_evaluated_in_batch,
        "pairs_unexamined": capped_env.pairs_unexamined,
        "search_status": capped_env.search_status,
        "continuation_available": capped_env.continuation_available,
        "first_unexamined_pair_visible": capped_env.first_unexamined_pair.is_some(),
        "no_silent_loss": !capped_env.complete_search && capped_env.continuation_available && capped_env.pairs_unexamined > 0,
    }));

    // 5. max_results hard clamp + display truncation.
    let clamped = search_corpus_page(
        &dir_cap,
        &SimilarityLimits::default(),
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(1_000_000)),
    )
    .expect("clamped result");
    checks.push(json!({
        "limit": "max_results",
        "requested": 1_000_000,
        "effective_max_results": clamped.limits.max_results,
        "hard_max_results": SimilarityLimits::HARD_MAX_RESULTS,
        "returned_matches": clamped.matches.len(),
        "clamped_to_hard": clamped.limits.max_results == SimilarityLimits::HARD_MAX_RESULTS,
    }));

    // 6. max_content_bytes partial coverage + 7. max_content_chunks sampled coverage.
    let large_data = pseudo_random_bytes(7101, 1536 * 1024);
    let large_pe = pe_single(large_data);
    let mut byte_limits = SimilarityLimits::default();
    byte_limits.max_content_bytes_per_file = 1024 * 1024;
    let fp_bytes_limited =
        fingerprint_bytes(&large_pe, "bytes-limited.exe", &byte_limits.sanitized()).expect("fp");
    validate_fingerprint(&fp_bytes_limited).expect("fp valid");
    let cov = fp_bytes_limited
        .normalized
        .content_coverage
        .as_ref()
        .unwrap();
    checks.push(json!({
        "limit": "max_content_bytes_per_file",
        "configured": 1024 * 1024,
        "coverage_status": cov.status,
        "bytes_examined": cov.bytes_examined,
        "bytes_available": cov.bytes_available,
        "bytes_unexamined": cov.bytes_unexamined,
        "unexamined_ranges_count": cov.unexamined_ranges_count,
        "fully_examined": cov.fully_examined(),
        "explicit_partial": cov.status == "PARTIAL" && cov.bytes_unexamined > 0,
    }));
    let mut chunk_limits = SimilarityLimits::default();
    chunk_limits.max_content_chunks = 1;
    let fp_chunk_limited =
        fingerprint_bytes(&large_pe, "chunks-limited.exe", &chunk_limits.sanitized()).expect("fp");
    validate_fingerprint(&fp_chunk_limited).expect("fp valid");
    let cov = fp_chunk_limited
        .normalized
        .content_coverage
        .as_ref()
        .unwrap();
    checks.push(json!({
        "limit": "max_content_chunks",
        "configured": 1,
        "coverage_status": cov.status,
        "chunk_retention_status": cov.chunk_retention_status,
        "chunks_retained": fp_chunk_limited.normalized.content_chunks.len(),
        "chunk_occurrences_total": cov.chunk_occurrences_total,
        "explicit_sampled": cov.status == "SAMPLED" && cov.chunk_retention_status == "BOTTOM_K_SAMPLED",
    }));

    // 8. timeout.
    let mut timeout_limits = SimilarityLimits::default();
    timeout_limits.timeout_ms = 1;
    let error = search_corpus_page(
        &fixtures,
        &timeout_limits.sanitized(),
        &CorpusSearchOptions::new(SearchMode::Complete, 0.0, Some(10)),
    )
    .expect_err("timeout error");
    checks.push(json!({
        "limit": "timeout_ms",
        "configured": 1,
        "error_code": error.code(),
        "rejects_timeout": matches!(error, SimilarityError::Timeout { .. }),
    }));

    // 9. serialization sizes.
    let comparison_json = serde_json::to_string_pretty(&compare_fingerprints(
        &data[0].fingerprint,
        &data[1].fingerprint,
        &SimilarityLimits::default(),
    ))
    .map(|text| text.len())
    .unwrap_or(0);
    let complete_fixture =
        fs::read(artifacts.join("corpus-search/exhaustive-results/complete-search-fixture.json"))
            .map(|bytes| bytes.len())
            .unwrap_or(0);
    let indexed_real =
        fs::read(artifacts.join("corpus-search/candidate-results/indexed-search-real.json"))
            .map(|bytes| bytes.len())
            .unwrap_or(0);
    let largest_serialized = complete_fixture.max(indexed_real).max(comparison_json);
    checks.push(json!({
        "limit": "serialization_size",
        "fixture_complete_result_bytes": complete_fixture,
        "real_indexed_result_bytes": indexed_real,
        "sample_comparison_bytes": comparison_json,
        "largest_recorded_bytes": largest_serialized,
        "bounded_by_result_limits_and_explanation_caps": true,
        "cli_report_read_limit_bytes": 64 * 1024 * 1024,
        "within_report_read_limit": largest_serialized < 64 * 1024 * 1024,
    }));

    // 10. memory limit / bounded structure honesty.
    checks.push(json!({
        "limit": "memory_limit",
        "dedicated_memory_limit_parameter": false,
        "bounded_structures": {
            "max_content_chunks_hard": SimilarityLimits::HARD_MAX_CONTENT_CHUNKS,
            "max_sections_hard": SimilarityLimits::HARD_MAX_SECTIONS,
            "max_symbols_hard": SimilarityLimits::HARD_MAX_SYMBOLS,
            "max_results_hard": SimilarityLimits::HARD_MAX_RESULTS,
            "max_candidate_pairs_hard": SimilarityLimits::HARD_MAX_CANDIDATE_PAIRS,
            "unexamined_pair_sample_bound": 16,
            "skipped_sample_bound": 32,
            "cursor_size_bound_bytes": 8192,
            "chunk_buffer_bound_bytes": 2048,
            "streaming_block_bytes": 64 * 1024,
            "content_retained_state_scales_with": "max_content_chunks, not file size",
        },
        "measured_peak_working_set": "see performance/memory-results-v032.json from run-bench-v032.ps1",
        "limitation": "The engine enforces structural bounds rather than a process-level memory budget; the binary parser still buffers a file up to max_file_size.",
    }));

    write_json(
        &artifacts.join("resource-tests/resource-tests-v032.json"),
        &json!({
            "schema_version": "layertrace.v032.resource-tests.v1",
            "checks": checks,
            "all_required_limit_checks_present": checks.len() == 10,
        }),
    );
}

fn run_performance_summary(artifacts: &Path, data: &[SampleData]) {
    let core: Value = fs::read_to_string(artifacts.join("performance/performance-core.json"))
        .ok()
        .and_then(|text| serde_json::from_str(text.trim_start_matches('\u{feff}')).ok())
        .unwrap_or(Value::Null);
    let v031_bench: Value = fs::read_to_string(
        artifacts
            .parent()
            .unwrap_or(Path::new("artifacts"))
            .join("v0.3.1-similarity-evaluation/benchmarks/benchmark-results.json"),
    )
    .ok()
    .and_then(|text| serde_json::from_str(text.trim_start_matches('\u{feff}')).ok())
    .unwrap_or(Value::Null);
    let content_large: Value = fs::read_to_string(
        artifacts.join("content-coverage/large-file-tests/large-8mib-results.json"),
    )
    .ok()
    .and_then(|text| serde_json::from_str(text.trim_start_matches('\u{feff}')).ok())
    .unwrap_or(Value::Null);
    write_json(
        &artifacts.join("performance/performance-summary-v032.json"),
        &json!({
            "schema_version": "layertrace.v032.performance-summary.v1",
            "host_note": "Single Windows x86-64 GNU host, warm release build; storage-cache and host load sensitive. Timings are descriptive, not cross-platform guarantees. V0.3.1 cold-loop outlier was documented separately.",
            "dataset_files": data.len(),
            "dataset_bytes": data.iter().map(|d| d.sample.size_bytes).sum::<u64>(),
            "core": core,
            "content_large_8mib": {
                "fingerprint_time_ms": content_large["fingerprint_time_ms"],
                "throughput_mib_per_s": content_large["throughput_mib_per_s"],
            },
            "pre_v031_reference": {
                "source": "artifacts/v0.3.1-similarity-evaluation/benchmarks/benchmark-results.json",
                "benchmark_results_sha256": fs::read(artifacts.parent().unwrap_or(Path::new("artifacts")).join("v0.3.1-similarity-evaluation/benchmarks/benchmark-results.json")).ok().map(|b| sha256_hex(&b)),
                "summary": v031_bench.get("summary").cloned().unwrap_or(Value::Null),
            },
            "memory_measurement_note": "Peak working set is measured externally by scripts/run-bench-v032.ps1 and stored in performance/memory-results-v032.json; no claim is made when the file is absent.",
        }),
    );
}

pub fn run_aux(manifest: &Path, artifacts: &Path, data: &[SampleData], scratch: &Path) {
    let _ = manifest;
    run_thresholds(artifacts, data);
    run_score_comparability(artifacts, scratch);
    run_targeted_dataset(artifacts, data);
    run_graph_integration(artifacts, scratch);
    run_resource_tests(artifacts, scratch, data);
    run_performance_summary(artifacts, data);
    println!("aux: thresholds/comparability/targeted/graph/resources/performance written");
}
