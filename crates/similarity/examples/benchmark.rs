//! Independent benchmark harness for fingerprinting, pairwise comparison,
//! corpus indexing, candidate filtering/corpus search and result serialization.
//!
//! Usage: cargo run --release -p layertrace-similarity --example benchmark -- <out.json>
//!
//! All inputs are generated synthetically in a temporary directory; no sample
//! is executed and no network is used.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use layertrace_similarity::synthetic::{
    SyntheticPeSection, SyntheticPeSpec, build_pe, pseudo_random_bytes,
};
use layertrace_similarity::{
    SimilarityLimits, compare_fingerprints, fingerprint_bytes, fingerprint_file, search_corpus,
    to_json_pretty, validate_corpus_result,
};
use serde::Serialize;

#[derive(Serialize)]
struct FingerprintMeasurement {
    input_bytes: usize,
    iterations: usize,
    total_ms: f64,
    avg_ms: f64,
    throughput_mib_s: f64,
    content_chunks: usize,
    sampled_content_bytes: u64,
    content_truncated: bool,
}

#[derive(Serialize)]
struct PairwiseMeasurement {
    input_bytes: usize,
    iterations: usize,
    total_ms: f64,
    avg_ms: f64,
    overall_score: Option<f64>,
    component_count: usize,
    shared_features: usize,
    different_features: usize,
}

#[derive(Serialize)]
struct CorpusScaleMeasurement {
    files: usize,
    total_input_bytes: u64,
    possible_pairs: u64,
    candidate_pairs: usize,
    pairs_evaluated: usize,
    all_pairs_avoided_ratio: f64,
    pairs_truncated: bool,
    indexing_iterations: usize,
    indexing_avg_ms: f64,
    indexing_files_per_s: f64,
    search_iterations: usize,
    search_avg_ms: f64,
    matches_shown: usize,
    total_matches: usize,
    skipped_count: usize,
}

#[derive(Serialize)]
struct SerializationMeasurement {
    document: String,
    json_bytes: usize,
    iterations: usize,
    total_ms: f64,
    avg_ms: f64,
    throughput_mib_s: f64,
    roundtrip_valid: bool,
}

#[derive(Serialize)]
struct BenchmarkReport {
    schema_version: String,
    algorithm_version: String,
    fingerprint_version: String,
    platform: String,
    fingerprinting: Vec<FingerprintMeasurement>,
    pairwise_comparison: PairwiseMeasurement,
    corpus_scaling: Vec<CorpusScaleMeasurement>,
    serialization: Vec<SerializationMeasurement>,
    complexity_notes: Vec<String>,
}

fn time_ms<F: FnMut()>(iterations: usize, mut body: F) -> (f64, f64) {
    let started = Instant::now();
    for _ in 0..iterations {
        body();
    }
    let total_ms = started.elapsed().as_secs_f64() * 1000.0;
    (total_ms, total_ms / iterations.max(1) as f64)
}

fn large_pe(size: usize, seed: u64) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.sections = vec![
        SyntheticPeSection::code(".text", pseudo_random_bytes(seed, size)),
        SyntheticPeSection::data(".data", pseudo_random_bytes(seed ^ 0x55, 4096), true),
    ];
    spec.imports = vec![(
        "KERNEL32.dll".to_string(),
        vec!["CreateFileA".to_string(), "ReadFile".to_string()],
    )];
    build_pe(&spec)
}

fn scaling_pe(index: usize) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.timestamp = 0x6500_0000u32.wrapping_add(index as u32);
    // Four structural groups share one section name; the second section name
    // and all content chunks stay unique. This exercises candidate filtering
    // without the broad `.idata`/`.edata` common-token effect.
    spec.sections = vec![
        SyntheticPeSection::code(
            &format!("g{}", index % 4),
            pseudo_random_bytes(index as u64 + 1, 512),
        ),
        SyntheticPeSection::data(
            &format!("d{index:04}"),
            pseudo_random_bytes(index as u64 + 1001, 512),
            true,
        ),
    ];
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    build_pe(&spec)
}

fn main() {
    let out_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("benchmark-raw.json"));
    let limits = SimilarityLimits::default();
    let mut fingerprinting = Vec::new();

    // 1. Fingerprinting at graded sizes.
    for (index, size) in [
        4 * 1024usize,
        16 * 1024,
        64 * 1024,
        256 * 1024,
        1024 * 1024,
        4 * 1024 * 1024,
    ]
    .into_iter()
    .enumerate()
    {
        let bytes = large_pe(size, 100 + index as u64);
        let iterations = match size {
            0..=16_384 => 30,
            16_385..=262_144 => 12,
            262_145..=1_048_576 => 6,
            _ => 3,
        };
        // Warm up once and capture feature counts.
        let sample = fingerprint_bytes(&bytes, "bench.exe", &limits).expect("fingerprint");
        let (total_ms, avg_ms) = time_ms(iterations, || {
            let _ = fingerprint_bytes(&bytes, "bench.exe", &limits).expect("fingerprint");
        });
        let mib = bytes.len() as f64 / (1024.0 * 1024.0);
        let throughput = if total_ms > 0.0 {
            (mib * iterations as f64) / (total_ms / 1000.0)
        } else {
            0.0
        };
        fingerprinting.push(FingerprintMeasurement {
            input_bytes: bytes.len(),
            iterations,
            total_ms,
            avg_ms,
            throughput_mib_s: throughput,
            content_chunks: sample.normalized.content_chunks.len(),
            sampled_content_bytes: sample.normalized.content_bytes_sampled,
            content_truncated: sample.normalized.content_truncated,
        });
    }

    // 2. Pairwise comparison.
    let left_bytes = large_pe(256 * 1024, 200);
    let mut right_bytes = left_bytes.clone();
    // Patch a few data-section bytes deterministically via rebuilding.
    let right_bytes_actual = {
        let mut spec = SyntheticPeSpec::minimal(true);
        let mut code = pseudo_random_bytes(200, 256 * 1024);
        for byte in code.iter_mut().take(64) {
            *byte ^= 0x5A;
        }
        spec.sections = vec![
            SyntheticPeSection::code(".text", code),
            SyntheticPeSection::data(".data", pseudo_random_bytes(200 ^ 0x55, 4096), true),
        ];
        spec.imports = vec![(
            "KERNEL32.dll".to_string(),
            vec!["CreateFileA".to_string(), "ReadFile".to_string()],
        )];
        build_pe(&spec)
    };
    right_bytes.truncate(0);
    right_bytes.extend_from_slice(&right_bytes_actual);
    let left_fp = fingerprint_bytes(&left_bytes, "left.exe", &limits).expect("left");
    let right_fp = fingerprint_bytes(&right_bytes, "right.exe", &limits).expect("right");
    let comparison = compare_fingerprints(&left_fp, &right_fp, &limits);
    let pairwise_iterations = 200;
    let (pair_total_ms, pair_avg_ms) = time_ms(pairwise_iterations, || {
        let _ = compare_fingerprints(&left_fp, &right_fp, &limits);
    });
    let pairwise_comparison = PairwiseMeasurement {
        input_bytes: left_bytes.len() + right_bytes.len(),
        iterations: pairwise_iterations,
        total_ms: pair_total_ms,
        avg_ms: pair_avg_ms,
        overall_score: comparison.overall_score,
        component_count: comparison.components.len(),
        shared_features: comparison.shared_features.len(),
        different_features: comparison.different_features.len(),
    };

    // 3. Corpus indexing and candidate-filtered search scaling.
    let workspace = std::env::temp_dir().join(format!("layertrace-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&workspace);
    fs::create_dir_all(&workspace).expect("create bench workspace");
    let corpus_sizes = [8usize, 16, 32, 64, 128, 256];
    let mut corpus_scaling = Vec::new();
    let mut serialization_source: Option<(String, String)> = None;
    for files in corpus_sizes {
        let dir = workspace.join(format!("corpus-{files}"));
        fs::create_dir_all(&dir).expect("create corpus dir");
        let mut total_bytes = 0u64;
        let mut paths = Vec::new();
        for index in 0..files {
            let bytes = scaling_pe(index);
            total_bytes += bytes.len() as u64;
            let path = dir.join(format!("file-{index:04}.exe"));
            fs::write(&path, &bytes).expect("write corpus file");
            paths.push(path);
        }
        let indexing_iterations = if files <= 32 { 3 } else { 2 };
        let (idx_total, idx_avg) = time_ms(indexing_iterations, || {
            for path in &paths {
                let _ = fingerprint_file(path, &limits).expect("fingerprint file");
            }
        });
        let search_iterations = if files <= 64 { 3 } else { 2 };
        let mut result_holder = None;
        let (search_total, search_avg) = time_ms(search_iterations, || {
            let result = search_corpus(&dir, &limits, 0.5, Some(20)).expect("corpus search");
            validate_corpus_result(&result).expect("valid corpus result");
            result_holder = Some(result);
        });
        let result = result_holder.expect("search result");
        let possible_pairs = (files as u64).saturating_mul(files.saturating_sub(1) as u64) / 2;
        let evaluated = result.pairs_evaluated as u64;
        let avoided_ratio = if possible_pairs == 0 {
            1.0
        } else {
            1.0 - (evaluated as f64 / possible_pairs as f64)
        };
        if files == 64 {
            let pretty = to_json_pretty(&result).expect("pretty");
            let compact = serde_json::to_string(&result).expect("compact");
            serialization_source = Some((pretty, compact));
        }
        corpus_scaling.push(CorpusScaleMeasurement {
            files,
            total_input_bytes: total_bytes,
            possible_pairs,
            candidate_pairs: result.candidate_pairs,
            pairs_evaluated: result.pairs_evaluated,
            all_pairs_avoided_ratio: avoided_ratio,
            pairs_truncated: result.pairs_truncated,
            indexing_iterations,
            indexing_avg_ms: idx_avg,
            indexing_files_per_s: if idx_avg > 0.0 {
                files as f64 / (idx_avg / 1000.0)
            } else {
                0.0
            },
            search_iterations,
            search_avg_ms: search_avg,
            matches_shown: result.matches.len(),
            total_matches: result.total_matches,
            skipped_count: result.skipped_count,
        });
        let _ = idx_total;
        let _ = search_total;
    }

    // 4. Result serialization.
    let mut serialization = Vec::new();
    let comparison_pretty = to_json_pretty(&comparison).expect("comparison pretty");
    let comparison_iterations = 200;
    let (comp_total, comp_avg) = time_ms(comparison_iterations, || {
        let text = to_json_pretty(&comparison).expect("pretty");
        let parsed: layertrace_similarity::PairwiseComparison =
            serde_json::from_str(&text).expect("parse comparison");
        layertrace_similarity::validate_comparison(&parsed).expect("validate comparison");
    });
    let comp_bytes = comparison_pretty.len();
    serialization.push(SerializationMeasurement {
        document: "pairwise_comparison_pretty_roundtrip".to_string(),
        json_bytes: comp_bytes,
        iterations: comparison_iterations,
        total_ms: comp_total,
        avg_ms: comp_avg,
        throughput_mib_s: if comp_total > 0.0 {
            (comp_bytes as f64 / (1024.0 * 1024.0) * comparison_iterations as f64)
                / (comp_total / 1000.0)
        } else {
            0.0
        },
        roundtrip_valid: true,
    });
    if let Some((pretty, compact)) = serialization_source {
        for (label, text) in [
            ("corpus_result_pretty_roundtrip", pretty),
            ("corpus_result_compact_roundtrip", compact),
        ] {
            let iterations = 50;
            let bytes = text.len();
            let mut valid = true;
            let (total_ms, avg_ms) = time_ms(iterations, || {
                let parsed = layertrace_similarity::parse_result_document(&text);
                valid &= parsed.is_ok();
            });
            serialization.push(SerializationMeasurement {
                document: label.to_string(),
                json_bytes: bytes,
                iterations,
                total_ms,
                avg_ms,
                throughput_mib_s: if total_ms > 0.0 {
                    (bytes as f64 / (1024.0 * 1024.0) * iterations as f64) / (total_ms / 1000.0)
                } else {
                    0.0
                },
                roundtrip_valid: valid,
            });
        }
    }

    let report = BenchmarkReport {
        schema_version: "layertrace.similarity.benchmark.v1".to_string(),
        algorithm_version: layertrace_similarity::SIMILARITY_ALGORITHM_VERSION.to_string(),
        fingerprint_version: layertrace_similarity::FINGERPRINT_VERSION.to_string(),
        platform: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        fingerprinting,
        pairwise_comparison,
        corpus_scaling,
        serialization,
        complexity_notes: vec![
            "Fingerprinting is linear in input bytes up to the content sampling cap (max_content_bytes_per_file); retained chunk sets are capped by max_content_chunks."
                .to_string(),
            "Pairwise comparison is linear in the bounded feature-set sizes, not in file byte size; feature lists are bounded by max_explanation_features."
                .to_string(),
            "Corpus search indexes candidate tokens in a single pass and evaluates only same-format pairs sharing a token, capped by max_candidate_pairs; top-k matches are retained in bounded memory."
                .to_string(),
            "Candidate filtering avoids evaluating cross-format pairs and pairs with no shared section/import/export/content token; the pair cap bounds worst-case quadratic work."
                .to_string(),
        ],
    };

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    fs::write(
        &out_path,
        serde_json::to_string_pretty(&report).expect("serialize benchmark"),
    )
    .expect("write benchmark raw");
    let _ = fs::remove_dir_all(&workspace);
    println!("benchmark written to {}", out_path.display());
}
