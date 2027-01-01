//! V0.3.3 scaling (S1 real 83; S2/S3/S4 synthetic 100/150/200) and synthetic
//! congestion corpora. Synthetic rows are clearly labelled and are never
//! presented as real-world evaluation.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;

use layertrace_similarity::synthetic::{
    SyntheticElfSection, SyntheticMachOSection, SyntheticPeSection, SyntheticPeSpec, build_elf64,
    build_macho64, build_pe, patterned_bytes, pseudo_random_bytes,
};
use layertrace_similarity::{
    CorpusSearchOptions, SearchMode, SimilarityLimits, search_corpus_page, validate_corpus_result,
};
use serde_json::{Value, json};

use super::common::*;
use super::filter_eval::{evaluate_dataset, fingerprint_set};
use super::synth::{FORMATS, balanced_bytes};

fn engine_run(root: &Path, limits: &SimilarityLimits, mode: SearchMode) -> Result<Value, String> {
    let mut options = CorpusSearchOptions::new(mode, 0.0, Some(1000));
    options.memory_budget_bytes = None;
    let started = Instant::now();
    let result = search_corpus_page(root, limits, &options)
        .map_err(|e| format!("engine {} at {}: {e}", mode_str(mode), root.display()))?;
    let elapsed_ms = ms(started.elapsed());
    validate_corpus_result(&result).map_err(|e| format!("invalid result: {e}"))?;
    let search = result.search.as_ref().ok_or("missing envelope")?;
    let format_counts: BTreeMap<String, usize> =
        result
            .entries
            .iter()
            .fold(BTreeMap::new(), |mut acc, entry| {
                *acc.entry(entry.format.clone()).or_insert(0) += 1;
                acc
            });
    Ok(json!({
        "mode": mode_str(mode),
        "ok": true,
        "elapsed_ms": elapsed_ms,
        "input_files": search.input_files,
        "indexed_files": search.indexed_files,
        "excluded_files": search.excluded_files,
        "format_counts_indexed": format_counts,
        "possible_comparable_pairs": search.possible_comparable_pairs,
        "candidate_pairs_available": search.candidate_pairs_available,
        "candidate_enumeration_truncated": search.candidate_enumeration_truncated,
        "pairs_skipped_by_candidate_filter": search.pairs_skipped_by_candidate_filter,
        "candidate_filter_reduction": search.candidate_filter_reduction,
        "pairs_evaluated_in_batch": search.pairs_evaluated_in_batch,
        "pairs_evaluated_in_session": search.pairs_evaluated_in_session,
        "matching_pairs_in_evaluated_batch": search.matching_pairs_in_evaluated_batch,
        "displayed_pairs": search.displayed_pairs,
        "display_truncated": search.display_truncated,
        "complete_search": search.complete_search,
        "search_status": search.search_status,
        "search_truncation_reasons": search.search_truncation_reasons,
        "pairs_unexamined": search.pairs_unexamined,
        "candidate_basis": search.candidate_basis,
        "candidate_filter_version": search.candidate_filter_version,
        "matches_returned": result.matches.len(),
    }))
}

fn write_corpus(root: &Path, files: &[(String, Vec<u8>)]) -> Result<(), String> {
    if root.exists() {
        fs::remove_dir_all(root).map_err(|e| format!("clear {}: {e}", root.display()))?;
    }
    fs::create_dir_all(root).map_err(|e| format!("mkdir {}: {e}", root.display()))?;
    for (name, bytes) in files {
        let path = root.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir parent: {e}"))?;
        }
        fs::write(&path, bytes).map_err(|e| format!("write {name}: {e}"))?;
    }
    Ok(())
}

fn scaling_items(count: usize) -> Vec<(String, Vec<u8>)> {
    let mut items = Vec::with_capacity(count);
    for file_index in 0..count {
        let format = FORMATS[file_index % 3];
        let format_index = file_index / 3;
        let ext = match format {
            "PE" => "exe",
            "ELF" => "elf",
            _ => "macho",
        };
        let bytes = balanced_bytes(format, format_index);
        items.push((
            format!("{format}/scale-{file_index:04}-{}.{ext}", format_index),
            bytes,
        ));
    }
    items
}

fn congestion_single_format() -> Vec<(String, Vec<u8>)> {
    (0..48)
        .map(|i| (format!("single-{i:03}.exe"), balanced_bytes("PE", i)))
        .collect()
}

fn congestion_balanced() -> Vec<(String, Vec<u8>)> {
    let mut items = Vec::new();
    for (format_index, format) in FORMATS.iter().enumerate() {
        for i in 0..16usize {
            let ext = match *format {
                "PE" => "exe",
                "ELF" => "elf",
                _ => "macho",
            };
            items.push((
                format!("{format}/bal-{format_index}-{i:03}.{ext}"),
                balanced_bytes(format, i),
            ));
        }
    }
    items
}

fn congestion_common_sections_imports() -> Vec<(String, Vec<u8>)> {
    let mut items = Vec::new();
    for i in 0..48usize {
        let seed = 7000 + i as u64;
        let mut spec = SyntheticPeSpec::baseline(seed);
        spec.timestamp = 0x6700_0000u32.wrapping_add(i as u32);
        spec.sections = vec![
            SyntheticPeSection::code(".text", patterned_bytes(seed, 1536)),
            SyntheticPeSection::data(".rdata", patterned_bytes(seed ^ 0x55, 768), false),
            SyntheticPeSection::data(".data", patterned_bytes(seed ^ 0xAA, 512), true),
        ];
        // Every file shares the same common libraries/functions; only content
        // and timestamps differ.
        spec.imports = vec![
            (
                "KERNEL32.dll".to_string(),
                vec![
                    "CreateFileA".to_string(),
                    "ReadFile".to_string(),
                    "CloseHandle".to_string(),
                ],
            ),
            ("USER32.dll".to_string(), vec!["MessageBoxA".to_string()]),
            (
                "ADVAPI32.dll".to_string(),
                vec!["RegOpenKeyExA".to_string(), "RegCloseKey".to_string()],
            ),
        ];
        spec.exports = vec!["entry".to_string(), "helper".to_string()];
        spec.export_module = Some("common.dll".to_string());
        items.push((format!("common-{i:03}.exe"), build_pe(&spec)));
    }
    items
}

fn congestion_empty_sections() -> Vec<(String, Vec<u8>)> {
    let mut items = Vec::new();
    for i in 0..16usize {
        // PE with zero-length section payloads.
        let spec = SyntheticPeSpec {
            timestamp: 0x6800_0000u32.wrapping_add(i as u32),
            sections: vec![
                SyntheticPeSection::code(".text", Vec::new()),
                SyntheticPeSection::data(".data", Vec::new(), true),
            ],
            imports: Vec::new(),
            exports: Vec::new(),
            export_module: None,
            ..SyntheticPeSpec::baseline(1)
        };
        items.push((format!("PE/empty-{i:03}.exe"), build_pe(&spec)));

        // ELF with zero-length section payloads.
        let elf_sections = vec![
            SyntheticElfSection {
                name: ".text".to_string(),
                data: Vec::new(),
                executable: true,
                writable: false,
                readable: true,
                address: Some(0x401000),
            },
            SyntheticElfSection {
                name: ".data".to_string(),
                data: Vec::new(),
                executable: false,
                writable: true,
                readable: true,
                address: Some(0x402000),
            },
        ];
        items.push((
            format!("ELF/empty-{i:03}.elf"),
            build_elf64(&elf_sections, 0x401000 + (i as u64) * 0x10, 62),
        ));

        // Mach-O with zero-length section payloads.
        let macho_sections = vec![
            SyntheticMachOSection {
                name: "__text".to_string(),
                data: Vec::new(),
                executable: true,
                writable: false,
                readable: true,
            },
            SyntheticMachOSection {
                name: "__data".to_string(),
                data: Vec::new(),
                executable: false,
                writable: true,
                readable: true,
            },
        ];
        items.push((
            format!("MACH_O/empty-{i:03}.macho"),
            build_macho64(
                &macho_sections,
                &["/usr/lib/libSystem.B.dylib".to_string()],
                Some(0x400 + (i as u64) * 0x10),
            ),
        ));
    }
    items
}

fn congestion_few_features() -> Vec<(String, Vec<u8>)> {
    let mut items = Vec::new();
    for i in 0..48usize {
        let payload = patterned_bytes(9000 + i as u64, 16);
        match i % 3 {
            0 => {
                let mut spec = SyntheticPeSpec::minimal(true);
                spec.timestamp = 0x6900_0000u32.wrapping_add(i as u32);
                spec.sections = vec![SyntheticPeSection::code(".text", payload)];
                items.push((format!("PE/few-{i:03}.exe"), build_pe(&spec)));
            }
            1 => {
                let sections = vec![SyntheticElfSection {
                    name: ".text".to_string(),
                    data: payload,
                    executable: true,
                    writable: false,
                    readable: true,
                    address: Some(0x401000),
                }];
                items.push((
                    format!("ELF/few-{i:03}.elf"),
                    build_elf64(&sections, 0x401000 + (i as u64) * 0x8, 62),
                ));
            }
            _ => {
                let sections = vec![SyntheticMachOSection {
                    name: "__text".to_string(),
                    data: payload,
                    executable: true,
                    writable: false,
                    readable: true,
                }];
                items.push((
                    format!("MACH_O/few-{i:03}.macho"),
                    build_macho64(&sections, &[], Some(0x400 + (i as u64) * 0x8)),
                ));
            }
        }
    }
    items
}

fn congestion_missing_metadata() -> Vec<(String, Vec<u8>)> {
    let mut items = Vec::new();
    for i in 0..48usize {
        let group = i / 4;
        let variant = i % 4;
        let seed = 11_000 + group as u64 * 23 + variant as u64;
        match i % 3 {
            0 => {
                let mut spec = SyntheticPeSpec::baseline(seed);
                spec.entry_point_rva = None;
                spec.image_base = None;
                spec.timestamp = 0;
                spec.exports = Vec::new();
                spec.export_module = None;
                spec.imports = vec![(
                    format!("MISSINGMETA{group}.dll"),
                    vec![format!("Entry{variant}")],
                )];
                spec.sections = vec![
                    SyntheticPeSection::code(".text", patterned_bytes(seed, 512)),
                    SyntheticPeSection::data(
                        &format!(".m{}", group % 8),
                        patterned_bytes(seed ^ 0x44, 256),
                        true,
                    ),
                ];
                items.push((format!("PE/missing-{i:03}.exe"), build_pe(&spec)));
            }
            1 => {
                let sections = vec![
                    SyntheticElfSection {
                        name: ".text".to_string(),
                        data: patterned_bytes(seed, 512),
                        executable: true,
                        writable: false,
                        readable: true,
                        address: None,
                    },
                    SyntheticElfSection {
                        name: format!(".m{}", group % 8),
                        data: patterned_bytes(seed ^ 0x44, 256),
                        executable: false,
                        writable: true,
                        readable: true,
                        address: None,
                    },
                ];
                items.push((
                    format!("ELF/missing-{i:03}.elf"),
                    build_elf64(&sections, 0, 62),
                ));
            }
            _ => {
                let sections = vec![
                    SyntheticMachOSection {
                        name: "__text".to_string(),
                        data: patterned_bytes(seed, 512),
                        executable: true,
                        writable: false,
                        readable: true,
                    },
                    SyntheticMachOSection {
                        name: format!("__m{}", group % 8),
                        data: patterned_bytes(seed ^ 0x44, 256),
                        executable: false,
                        writable: true,
                        readable: true,
                    },
                ];
                items.push((
                    format!("MACH_O/missing-{i:03}.macho"),
                    build_macho64(&sections, &[], None),
                ));
            }
        }
    }
    items
}

fn coverage_items() -> Vec<(String, Vec<u8>)> {
    let mut items = Vec::new();
    for i in 0..48usize {
        let group = i / 4;
        let variant = i % 4;
        let format = FORMATS[group % 3];
        let seed = 20_000 + group as u64 * 41 + variant as u64;
        let big = pseudo_random_bytes(seed, 8192);
        let med = pseudo_random_bytes(seed ^ 0x55, 2048);
        let ext = match format {
            "PE" => "exe",
            "ELF" => "elf",
            _ => "macho",
        };
        let bytes = match format {
            "PE" => {
                let mut spec = SyntheticPeSpec::baseline(seed);
                spec.timestamp = 0x6a00_0000u32.wrapping_add(i as u32);
                spec.sections = vec![
                    SyntheticPeSection::code(".text", big),
                    SyntheticPeSection::data(&format!(".cov{}", group % 7), med, false),
                ];
                build_pe(&spec)
            }
            "ELF" => {
                let sections = vec![
                    SyntheticElfSection {
                        name: ".text".to_string(),
                        data: big,
                        executable: true,
                        writable: false,
                        readable: true,
                        address: Some(0x401000),
                    },
                    SyntheticElfSection {
                        name: format!(".cov{}", group % 7),
                        data: med,
                        executable: false,
                        writable: false,
                        readable: true,
                        address: Some(0x402000),
                    },
                ];
                build_elf64(&sections, 0x401000, 62)
            }
            _ => {
                let sections = vec![
                    SyntheticMachOSection {
                        name: "__text".to_string(),
                        data: big,
                        executable: true,
                        writable: false,
                        readable: true,
                    },
                    SyntheticMachOSection {
                        name: format!("__cov{}", group % 7),
                        data: med,
                        executable: false,
                        writable: false,
                        readable: true,
                    },
                ];
                build_macho64(
                    &sections,
                    &["/usr/lib/libSystem.B.dylib".to_string()],
                    Some(0x400),
                )
            }
        };
        items.push((format!("{format}/coverage-{i:03}.{ext}"), bytes));
    }
    items
}

fn coverage_summary(
    items: &[(String, Vec<u8>)],
    limits: &SimilarityLimits,
) -> Result<Value, String> {
    let files = fingerprint_set(items, limits)?;
    let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
    let mut chunks: Vec<usize> = Vec::new();
    let mut bytes_examined_sum = 0u64;
    let mut bytes_available_sum = 0u64;
    let mut incomplete = 0usize;
    for file in &files {
        let cov = file
            .fingerprint
            .normalized
            .content_coverage
            .as_ref()
            .ok_or("missing coverage")?;
        *statuses.entry(cov.status.clone()).or_insert(0) += 1;
        chunks.push(file.fingerprint.normalized.content_chunks.len());
        bytes_examined_sum += cov.bytes_examined;
        bytes_available_sum += cov.bytes_available;
        if file.incomplete_surface {
            incomplete += 1;
        }
    }
    Ok(json!({
        "coverage_status_counts": statuses,
        "incomplete_surface_files": incomplete,
        "content_chunks_retained_min": chunks.iter().min().copied().unwrap_or(0),
        "content_chunks_retained_max": chunks.iter().max().copied().unwrap_or(0),
        "bytes_available_sum": bytes_available_sum,
        "bytes_examined_sum": bytes_examined_sum,
    }))
}

pub fn run(samples: &str, work_dir: &str, artifacts_dir: &str) -> Result<(), String> {
    let samples_root = Path::new(samples);
    let work = Path::new(work_dir).join("scaling");
    let artifacts = Path::new(artifacts_dir);
    if work.exists() {
        fs::remove_dir_all(&work).map_err(|e| format!("clear scaling work: {e}"))?;
    }
    fs::create_dir_all(&work).map_err(|e| format!("create scaling work: {e}"))?;
    let limits = SimilarityLimits::default().sanitized();
    let relations: BTreeMap<String, String> = BTreeMap::new();

    let mut scaling = Vec::new();
    // S1 = real 83-sample corpus (reference baseline).
    let real_indexed = engine_run(samples_root, &limits, SearchMode::Indexed)?;
    let real_complete = engine_run(samples_root, &limits, SearchMode::Complete)?;
    scaling.push(json!({
        "set": "S1",
        "corpus_label": "REAL_V031_DOCUMENTED_CORPUS",
        "files": 83,
        "total_bytes": 218378108u64,
        "engine": {"indexed": real_indexed, "complete": real_complete},
        "note": "Real corpus reference; per-format filter metrics are in larger detail in large-corpus/filter-v2-evaluation.json.",
    }));

    for (set, count) in [("S2", 100usize), ("S3", 150usize), ("S4", 200usize)] {
        let items = scaling_items(count);
        let corpus_dir = work.join(format!("{set}-{count}"));
        write_corpus(&corpus_dir, &items)?;
        let bytes: u64 = items.iter().map(|(_, bytes)| bytes.len() as u64).sum();
        let loaded = fingerprint_set(&items, &limits)?;
        let formats = format_counts(&loaded);
        let indexed = engine_run(&corpus_dir, &limits, SearchMode::Indexed)?;
        let complete = engine_run(&corpus_dir, &limits, SearchMode::Complete)?;
        scaling.push(json!({
            "set": set,
            "corpus_label": "SYNTHETIC_LOAD_CORPUS_NOT_REAL_EVALUATION",
            "files": items.len(),
            "total_bytes": bytes,
            "format_counts": formats,
            "engine": {"indexed": indexed, "complete": complete},
            "note": "Deterministic synthetic structural files built with the in-crate synthetic builders; NOT real-world samples.",
        }));
    }

    let mut congestion = Vec::new();
    type CorpusSpec = (&'static str, &'static str, Vec<(String, Vec<u8>)>);
    let corpus_specs: Vec<CorpusSpec> = vec![
        (
            "single_format",
            "One format (48 PE) with structured variant groups.",
            congestion_single_format(),
        ),
        (
            "balanced_pe_elf_macho",
            "Balanced PE/ELF/Mach-O (16 each).",
            congestion_balanced(),
        ),
        (
            "common_sections_imports",
            "48 PE files sharing identical section names, imports and exports; only content and timestamps differ.",
            congestion_common_sections_imports(),
        ),
        (
            "empty_sections",
            "48 files (16 per format) with zero-length section payloads.",
            congestion_empty_sections(),
        ),
        (
            "few_features",
            "48 minimal files with one 16-byte section and no imports/exports/dylibs.",
            congestion_few_features(),
        ),
        (
            "missing_metadata",
            "48 files with absent optional metadata (timestamp/entry/image base/exports/dylibs/addresses).",
            congestion_missing_metadata(),
        ),
    ];
    for (name, description, items) in corpus_specs {
        let corpus_dir = work.join(format!("congestion-{name}"));
        write_corpus(&corpus_dir, &items)?;
        let bytes: u64 = items.iter().map(|(_, b)| b.len() as u64).sum();
        let loaded = fingerprint_set(&items, &limits)?;
        let formats = format_counts(&loaded);
        let indexed = engine_run(&corpus_dir, &limits, SearchMode::Indexed)?;
        let complete = engine_run(&corpus_dir, &limits, SearchMode::Complete)?;
        let filter = evaluate_dataset(
            &format!("congestion_{name}"),
            "SYNTHETIC_CONGESTION_CORPUS_NOT_REAL_EVALUATION",
            &loaded,
            &limits,
            &relations,
        )?;
        congestion.push(json!({
            "name": name,
            "corpus_label": "SYNTHETIC_CONGESTION_CORPUS_NOT_REAL_EVALUATION",
            "description": description,
            "files": items.len(),
            "total_bytes": bytes,
            "format_counts": formats,
            "engine": {"indexed": indexed, "complete": complete},
            "filter": filter,
        }));
    }

    // FULL vs SAMPLED coverage congestion (same files, two chunk limits).
    let items = coverage_items();
    let coverage_dir = work.join("congestion-coverage");
    write_corpus(&coverage_dir, &items)?;
    let default_coverage = coverage_summary(&items, &limits)?;
    let mut sampled_limits = limits.clone();
    sampled_limits.max_content_chunks = 2;
    sampled_limits = sampled_limits.sanitized();
    let sampled_coverage = coverage_summary(&items, &sampled_limits)?;
    let mut partial_limits = limits.clone();
    partial_limits.max_content_bytes_per_file = 4096;
    partial_limits = partial_limits.sanitized();
    let partial_coverage = coverage_summary(&items, &partial_limits)?;

    let loaded_full = fingerprint_set(&items, &limits)?;
    let loaded_sampled = fingerprint_set(&items, &sampled_limits)?;
    let mut coverage_runs = Vec::new();
    for (variant, variant_limits, loaded, cov) in [
        (
            "full_default_limits",
            &limits,
            &loaded_full,
            default_coverage.clone(),
        ),
        (
            "sampled_max_content_chunks_2",
            &sampled_limits,
            &loaded_sampled,
            sampled_coverage.clone(),
        ),
        (
            "partial_max_content_bytes_4096",
            &partial_limits,
            &fingerprint_set(&items, &partial_limits)?,
            partial_coverage.clone(),
        ),
    ] {
        let indexed = engine_run(&coverage_dir, variant_limits, SearchMode::Indexed)?;
        let complete = engine_run(&coverage_dir, variant_limits, SearchMode::Complete)?;
        let filter = evaluate_dataset(
            &format!("congestion_coverage_{variant}"),
            "SYNTHETIC_CONGESTION_CORPUS_NOT_REAL_EVALUATION",
            loaded,
            variant_limits,
            &relations,
        )?;
        coverage_runs.push(json!({
            "variant": variant,
            "coverage": cov,
            "engine": {"indexed": indexed, "complete": complete},
            "filter": filter,
        }));
    }
    congestion.push(json!({
        "name": "coverage_full_sampled_partial",
        "corpus_label": "SYNTHETIC_CONGESTION_CORPUS_NOT_REAL_EVALUATION",
        "description": "48 synthetic files with larger content sections; same corpus evaluated under default FULL chunk retention, max_content_chunks=2 (SAMPLED), and max_content_bytes_per_file=4096 (PARTIAL).",
        "files": items.len(),
        "total_bytes": items.iter().map(|(_, b)| b.len() as u64).sum::<u64>(),
        "variants": coverage_runs,
    }));

    let report = json!({
        "schema_version": "layertrace.v033.scaling-congestion.v1",
        "real_reference": {
            "label": "REAL_V031_DOCUMENTED_CORPUS",
            "samples_root": samples,
            "files": 83,
            "bytes": 218378108u64,
            "note": "S1 is the read-only 83-sample documented dataset. S2-S4 and all congestion rows are synthetic and must not be interpreted as real-world validation.",
        },
        "scaling": scaling,
        "congestion": congestion,
        "limitations": [
            "S2-S4 are synthetic byte-load scaling corpora, not real-world software diversity.",
            "Timings are single-run wall-clock on one Windows host, no warm-up; synthetic files are small and hot in file-system cache.",
            "Candidate enumeration hard cap 500,000 was not reached by these synthetic corpora; the cap is tested separately by unit/fuzz tests and real corpus is 1,291 pairs."
        ],
    });
    write_json(
        &artifacts.join("large-corpus/scaling-and-congestion.json"),
        &report,
    )?;
    println!("scaling evaluation complete");
    Ok(())
}
