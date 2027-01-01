//! Generate the deterministic V0.3.0 synthetic fixture set, comparison matrix
//! results, false-positive probes, corpus search result and evaluation JSON.
//!
//! Usage: cargo run --release -p layertrace-similarity --example generate_artifacts -- <out_dir>

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use layertrace_core::sha256_hex;
use layertrace_similarity::synthetic::{
    SyntheticElfSection, SyntheticMachOSection, SyntheticPeSection, SyntheticPeSpec, build_elf64,
    build_macho64, build_pe, elf_baseline, macho_baseline, patterned_bytes, pe_baseline,
    pseudo_random_bytes,
};
use layertrace_similarity::{
    ComparisonStatus, Fingerprint, PairwiseComparison, SimilarityLimits, build_corpus_graph,
    compare_fingerprints, fingerprint_bytes, search_corpus, validate_comparison,
};
use serde::Serialize;

fn metadata_only_pe() -> (Vec<u8>, Vec<u8>) {
    let left_spec = SyntheticPeSpec::baseline(1);
    let mut right_spec = left_spec.clone();
    right_spec.timestamp = 0x6600_0001;
    right_spec.image_base = Some(0x1_8000_0000);
    (build_pe(&left_spec), build_pe(&right_spec))
}

fn similar_sections_pe(seed: u64) -> (Vec<u8>, Vec<u8>) {
    let left_spec = SyntheticPeSpec::baseline(seed);
    let mut right_spec = left_spec.clone();
    if let Some(section) = right_spec.sections.get_mut(0) {
        for byte in section.data.iter_mut().take(48) {
            *byte ^= 0x5A;
        }
    }
    if let Some(section) = right_spec.sections.get_mut(1) {
        for byte in section.data.iter_mut().take(24) {
            *byte ^= 0xA5;
        }
    }
    (build_pe(&left_spec), build_pe(&right_spec))
}

fn reordered_sections_pe() -> (Vec<u8>, Vec<u8>) {
    let left_spec = SyntheticPeSpec::baseline(1);
    let mut right_spec = left_spec.clone();
    right_spec.sections.reverse();
    (build_pe(&left_spec), build_pe(&right_spec))
}

fn similar_imports_pe() -> (Vec<u8>, Vec<u8>) {
    let left_spec = SyntheticPeSpec::baseline(1);
    let mut right_spec = left_spec.clone();
    right_spec.sections = vec![
        SyntheticPeSection::code(".code", patterned_bytes(777, 2048)),
        SyntheticPeSection::data(".rodata2", patterned_bytes(778, 1024), false),
        SyntheticPeSection::data(".bss", patterned_bytes(779, 768), true),
    ];
    right_spec.exports = Vec::new();
    right_spec.export_module = None;
    right_spec.timestamp = 0x6600_0002;
    (build_pe(&left_spec), build_pe(&right_spec))
}

fn shallow_overlap_pe() -> (Vec<u8>, Vec<u8>) {
    let left_spec = SyntheticPeSpec::baseline(21);
    let mut right_spec = left_spec.clone();
    right_spec.is_64 = false;
    right_spec.machine = 0x014C;
    right_spec.image_base = Some(0x0040_0000);
    for (index, section) in right_spec.sections.iter_mut().enumerate() {
        section.data = pseudo_random_bytes(900 + index as u64, section.data.len());
    }
    (build_pe(&left_spec), build_pe(&right_spec))
}

fn tiny_valid_pe() -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.section_alignment = 1;
    spec.file_alignment = 1;
    build_pe(&spec)
}

fn corrupt_pe_truncated() -> Vec<u8> {
    let bytes = pe_baseline(1);
    bytes[..0x90].to_vec()
}

fn corrupt_pe_bad_magic() -> Vec<u8> {
    let mut bytes = pe_baseline(1);
    bytes[0x98] = 0;
    bytes[0x99] = 0;
    bytes
}

fn corrupt_elf_truncated() -> Vec<u8> {
    let bytes = elf_baseline(2);
    bytes[..20].to_vec()
}

fn corrupt_macho_truncated() -> Vec<u8> {
    let bytes = macho_baseline(3);
    bytes[..8].to_vec()
}

fn pe_with_invalid_import_directory() -> Vec<u8> {
    let mut bytes = pe_baseline(1);
    let import_directory = 0x98 + 112 + 8;
    bytes[import_directory..import_directory + 4].copy_from_slice(&0x7FFF_0000u32.to_le_bytes());
    bytes
}

fn unusual_size_pe() -> Vec<u8> {
    let mut spec = SyntheticPeSpec::baseline(9);
    spec.sections = vec![
        SyntheticPeSection::code(".text", patterned_bytes(9, 300_000)),
        SyntheticPeSection::data(".data", patterned_bytes(10, 4096), true),
    ];
    spec.overlay = pseudo_random_bytes(11, 4096);
    build_pe(&spec)
}

fn empty_section_pe(timestamp: u32) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.timestamp = timestamp;
    spec.sections = vec![SyntheticPeSection {
        name: ".empty".to_string(),
        data: Vec::new(),
        characteristics: 0x6000_0020,
        virtual_size: Some(0),
    }];
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    build_pe(&spec)
}

fn zero_section_pe(timestamp: u32) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.timestamp = timestamp;
    spec.sections = Vec::new();
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    build_pe(&spec)
}

fn similar_elf(seed: u64) -> (Vec<u8>, Vec<u8>) {
    let sections_a = vec![
        SyntheticElfSection {
            name: ".text".to_string(),
            data: patterned_bytes(seed, 1536),
            executable: true,
            writable: false,
            readable: true,
            address: Some(0x401000),
        },
        SyntheticElfSection {
            name: ".rodata".to_string(),
            data: patterned_bytes(seed ^ 0x55, 768),
            executable: false,
            writable: false,
            readable: true,
            address: Some(0x402000),
        },
        SyntheticElfSection {
            name: ".data".to_string(),
            data: patterned_bytes(seed ^ 0xAA, 512),
            executable: false,
            writable: true,
            readable: true,
            address: Some(0x403000),
        },
    ];
    let mut sections_b = sections_a.clone();
    for byte in sections_b[0].data.iter_mut().take(40) {
        *byte ^= 0x3C;
    }
    (
        build_elf64(&sections_a, 0x401000, 62),
        build_elf64(&sections_b, 0x401000, 62),
    )
}

fn similar_macho(seed: u64) -> (Vec<u8>, Vec<u8>) {
    let sections_a = vec![
        SyntheticMachOSection {
            name: "__text".to_string(),
            data: patterned_bytes(seed, 1536),
            executable: true,
            writable: false,
            readable: true,
        },
        SyntheticMachOSection {
            name: "__const".to_string(),
            data: patterned_bytes(seed ^ 0x55, 768),
            executable: false,
            writable: false,
            readable: true,
        },
        SyntheticMachOSection {
            name: "__data".to_string(),
            data: patterned_bytes(seed ^ 0xAA, 512),
            executable: false,
            writable: true,
            readable: true,
        },
    ];
    let mut sections_b = sections_a.clone();
    for byte in sections_b[0].data.iter_mut().take(40) {
        *byte ^= 0x3C;
    }
    let dylibs = vec!["/usr/lib/libSystem.B.dylib".to_string()];
    (
        build_macho64(&sections_a, &dylibs, Some(0x400)),
        build_macho64(&sections_b, &dylibs, Some(0x400)),
    )
}

#[derive(Serialize)]
struct FixtureEntry {
    name: String,
    category: String,
    description: String,
    size: u64,
    sha256: String,
    expected: String,
}

#[derive(Serialize)]
struct PairSummary {
    pair_id: String,
    group: String,
    file_a: String,
    file_b: String,
    expectation: String,
    status: String,
    comparable: bool,
    exact_identical: bool,
    overall_score: Option<f64>,
    component_scores: BTreeMap<String, Option<f64>>,
    component_available: BTreeMap<String, bool>,
    component_shared_counts: BTreeMap<String, usize>,
    component_different_counts: BTreeMap<String, usize>,
    shared_feature_count: usize,
    different_feature_count: usize,
    unavailable_feature_count: usize,
    raw_field_difference_count: usize,
    raw_field_differences: Vec<String>,
    comparison_id: String,
    fingerprint_a_sha256: String,
    fingerprint_b_sha256: String,
}

#[derive(Serialize)]
struct RejectionSummary {
    input: String,
    expected: String,
    observed: String,
    code: String,
    rejected: bool,
}

#[derive(Serialize)]
struct EvaluationSummary {
    schema_version: String,
    threshold: f64,
    fixture_count: usize,
    fixture_categories: BTreeMap<String, usize>,
    pair_count: usize,
    positive_cases: usize,
    positive_true: usize,
    false_positive_cases: usize,
    false_negative_cases: usize,
    negative_cases: usize,
    true_negative_cases: usize,
    component_targeted_cases: usize,
    component_targeted_true: usize,
    rejection_checks: usize,
    rejection_checks_passed: usize,
    fingerprint_ok_checks: Vec<String>,
    by_format: BTreeMap<String, usize>,
    notes: Vec<String>,
}

#[derive(Serialize)]
struct PairSpec {
    id: &'static str,
    group: &'static str,
    a: &'static str,
    b: &'static str,
    expectation: &'static str,
}

fn write_fixture(
    fixtures_dir: &Path,
    manifest: &mut Vec<FixtureEntry>,
    name: &str,
    category: &str,
    description: &str,
    expected: &str,
    bytes: &[u8],
) {
    fs::write(fixtures_dir.join(name), bytes).expect("write fixture");
    manifest.push(FixtureEntry {
        name: name.to_string(),
        category: category.to_string(),
        description: description.to_string(),
        size: bytes.len() as u64,
        sha256: sha256_hex(bytes),
        expected: expected.to_string(),
    });
}

fn summary_for(
    pair: &PairSpec,
    comparison: &PairwiseComparison,
    fingerprints: (&Fingerprint, &Fingerprint),
) -> PairSummary {
    let mut component_scores = BTreeMap::new();
    let mut component_available = BTreeMap::new();
    let mut component_shared_counts = BTreeMap::new();
    let mut component_different_counts = BTreeMap::new();
    for component in &comparison.components {
        component_scores.insert(component.name.clone(), component.score);
        component_available.insert(component.name.clone(), component.available);
        component_shared_counts.insert(component.name.clone(), component.shared_count);
        component_different_counts.insert(component.name.clone(), component.different_count);
    }
    PairSummary {
        pair_id: pair.id.to_string(),
        group: pair.group.to_string(),
        file_a: pair.a.to_string(),
        file_b: pair.b.to_string(),
        expectation: pair.expectation.to_string(),
        status: comparison.status.as_str().to_string(),
        comparable: comparison.comparable,
        exact_identical: comparison.exact_identity.identical,
        overall_score: comparison.overall_score,
        component_scores,
        component_available,
        component_shared_counts,
        component_different_counts,
        shared_feature_count: comparison.shared_features.len(),
        different_feature_count: comparison.different_features.len(),
        unavailable_feature_count: comparison.unavailable_features.len(),
        raw_field_difference_count: comparison.raw_field_differences.len(),
        raw_field_differences: comparison.raw_field_differences.clone(),
        comparison_id: comparison.comparison_id.clone(),
        fingerprint_a_sha256: fingerprints.0.normalized_fingerprint_sha256.clone(),
        fingerprint_b_sha256: fingerprints.1.normalized_fingerprint_sha256.clone(),
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let out_dir = PathBuf::from(args.next().expect("usage: generate_artifacts <out_dir>"));
    let fixtures_dir = out_dir.join("fingerprint-fixtures");
    let results_dir = out_dir.join("comparison-results");
    let fp_cases_dir = out_dir.join("false-positive-cases");
    let manifests_dir = out_dir.join("corpus-manifests");
    for directory in [&fixtures_dir, &results_dir, &fp_cases_dir, &manifests_dir] {
        fs::create_dir_all(directory).expect("create artifact dir");
    }

    let mut manifest: Vec<FixtureEntry> = Vec::new();

    // 1. Identical byte-for-byte.
    let identical = pe_baseline(1);
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "identical-a.exe",
        "01-identical",
        "PE32+ baseline synthetic fixture",
        "identical bytes",
        &identical,
    );
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "identical-b.exe",
        "01-identical",
        "byte-identical copy of identical-a.exe",
        "identical bytes",
        &identical,
    );

    // 2. Metadata only.
    let (meta_a, meta_b) = metadata_only_pe();
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "metadata-only-a.exe",
        "02-metadata-only",
        "PE32+ baseline with timestamp 0x65000000 image base 0x140000000",
        "structural 1.0, exact false",
        &meta_a,
    );
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "metadata-only-b.exe",
        "02-metadata-only",
        "same PE with timestamp and image base changed only",
        "structural 1.0, exact false",
        &meta_b,
    );

    // 3. Similar sections.
    let (sections_a, sections_b) = similar_sections_pe(1);
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "similar-sections-a.exe",
        "03-similar-sections",
        "PE baseline seed 1",
        "high structural similarity",
        &sections_a,
    );
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "similar-sections-b.exe",
        "03-similar-sections",
        "same structure with small section data patches",
        "high structural similarity, lower content",
        &sections_b,
    );

    // 4. Reordered sections.
    let (order_a, order_b) = reordered_sections_pe();
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "section-order-a.exe",
        "04-reordered-sections",
        "PE baseline section order .text,.rdata,.data",
        "high structural similarity with order difference",
        &order_a,
    );
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "section-order-b.exe",
        "04-reordered-sections",
        "same sections in reversed order",
        "high structural similarity with order difference",
        &order_b,
    );

    // 5. Similar imports.
    let (imports_a, imports_b) = similar_imports_pe();
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "similar-imports-a.exe",
        "05-similar-imports",
        "PE baseline with kernel32/user32 imports and two exports",
        "imports_exports >= 0.9, overall mixed",
        &imports_a,
    );
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "similar-imports-b.exe",
        "05-similar-imports",
        "same imports/exports, different sections and content",
        "imports_exports >= 0.9, overall mixed",
        &imports_b,
    );

    // 6. Unrelated same format.
    let unrelated_a = pe_baseline(1);
    let unrelated_b = build_pe(&SyntheticPeSpec::minimal(false));
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "unrelated-a.exe",
        "06-unrelated",
        "PE32+ with imports/exports",
        "low structural similarity",
        &unrelated_a,
    );
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "unrelated-b.exe",
        "06-unrelated",
        "minimal PE32 x86 with no imports/exports",
        "low structural similarity",
        &unrelated_b,
    );

    // 7/8. Cross format.
    let cross_pe = pe_baseline(1);
    let cross_elf = elf_baseline(2);
    let cross_macho = macho_baseline(3);
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "cross-pe.exe",
        "07-08-cross-format",
        "synthetic PE32+ fixture",
        "cross-format not comparable",
        &cross_pe,
    );
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "cross-elf.elf",
        "07-08-cross-format",
        "synthetic ELF64 fixture",
        "cross-format not comparable",
        &cross_elf,
    );
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "cross-macho.macho",
        "07-08-cross-format",
        "synthetic Mach-O 64 fixture",
        "cross-format not comparable",
        &cross_macho,
    );

    // 9. Different SHA-256, shared structure.
    let (diffsha_a, diffsha_b) = similar_sections_pe(31);
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "different-sha-a.exe",
        "09-different-sha-shared-structure",
        "PE baseline seed 31",
        "different SHA, shared structural features",
        &diffsha_a,
    );
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "different-sha-b.exe",
        "09-different-sha-shared-structure",
        "same structure with small content patches",
        "different SHA, shared structural features",
        &diffsha_b,
    );

    // 10. Tiny files.
    let tiny = tiny_valid_pe();
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "tiny-valid-pe.exe",
        "10-tiny",
        "small valid PE32+ with section/file alignment 1",
        "fingerprint succeeds",
        &tiny,
    );
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "tiny-invalid.bin",
        "10-tiny",
        "five arbitrary bytes",
        "unsupported format rejection",
        &[0x13, 0x37, 0x00, 0xFF, 0x7F],
    );

    // 11. Corrupt files.
    for (name, description, bytes) in [
        (
            "corrupt-truncated.exe",
            "PE header truncated before optional header",
            corrupt_pe_truncated(),
        ),
        (
            "corrupt-bad-magic.exe",
            "PE optional header magic set to 0x0000",
            corrupt_pe_bad_magic(),
        ),
        (
            "corrupt-truncated.elf",
            "ELF identification plus 4 bytes (20 total)",
            corrupt_elf_truncated(),
        ),
        (
            "corrupt-truncated.macho",
            "Mach-O magic plus 4 bytes (8 total)",
            corrupt_macho_truncated(),
        ),
    ] {
        write_fixture(
            &fixtures_dir,
            &mut manifest,
            name,
            "11-corrupt",
            description,
            "controlled malformed rejection",
            &bytes,
        );
    }

    // 12. Unusual sizes.
    let unusual = unusual_size_pe();
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "unusual-size.exe",
        "12-unusual-size",
        "PE with 300,000-byte code section and 4096-byte overlay",
        "bounded fingerprint with documented content limits",
        &unusual,
    );

    // 13. Empty sections.
    let empty_a = empty_section_pe(1);
    let empty_b = empty_section_pe(2);
    let zero_a = zero_section_pe(1);
    let zero_b = zero_section_pe(2);
    for (name, description, expected, bytes) in [
        (
            "empty-sections-a.exe",
            "PE with one zero-size empty section",
            "content component unavailable, structural compared",
            &empty_a,
        ),
        (
            "empty-sections-b.exe",
            "same empty section with different timestamp",
            "content component unavailable, structural compared",
            &empty_b,
        ),
        (
            "zero-sections-a.exe",
            "PE header with zero declared sections",
            "fingerprint succeeds with PE_NO_SECTIONS diagnostic",
            &zero_a,
        ),
        (
            "zero-sections-b.exe",
            "zero-section PE with different timestamp",
            "structural 1.0, exact false, content unavailable",
            &zero_b,
        ),
    ] {
        write_fixture(
            &fixtures_dir,
            &mut manifest,
            name,
            "13-empty-sections",
            description,
            expected,
            bytes,
        );
    }

    // 14. Invalid symbol/import tables.
    let invalid_symbols = pe_with_invalid_import_directory();
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "invalid-symbols.exe",
        "14-invalid-symbols",
        "PE whose import directory RVA is unmapped; exports remain valid",
        "bounded parse with diagnostic, no panic",
        &invalid_symbols,
    );

    // 15. Random data.
    let random = pseudo_random_bytes(42, 4096);
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "random.bin",
        "15-random",
        "4096 deterministic pseudo-random bytes",
        "unsupported format rejection",
        &random,
    );

    // Additional format coverage and false-positive probes.
    let shallow = shallow_overlap_pe();
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "shallow-overlap-a.exe",
        "probe-false-positive",
        "PE32+ with baseline sections/imports and patterned data",
        "negative high-similarity probe; content stays low",
        &shallow.0,
    );
    write_fixture(
        &fixtures_dir,
        &mut manifest,
        "shallow-overlap-b.exe",
        "probe-false-positive",
        "PE32 x86 with same section names/imports but different random data",
        "negative high-similarity probe; content stays low",
        &shallow.1,
    );
    let elf_pair = similar_elf(41);
    let macho_pair = similar_macho(42);
    for (name, description, expected, bytes) in [
        (
            "elf-similar-a.elf",
            "ELF64 baseline seed 41",
            "ELF same-format comparison",
            &elf_pair.0,
        ),
        (
            "elf-similar-b.elf",
            "ELF64 same structure with small .text patches",
            "ELF same-format comparison, high similarity",
            &elf_pair.1,
        ),
        (
            "macho-similar-a.macho",
            "Mach-O 64 baseline seed 42",
            "Mach-O same-format comparison",
            &macho_pair.0,
        ),
        (
            "macho-similar-b.macho",
            "Mach-O 64 same structure with small __text patches",
            "Mach-O same-format comparison, high similarity",
            &macho_pair.1,
        ),
    ] {
        write_fixture(
            &fixtures_dir,
            &mut manifest,
            name,
            "format-coverage",
            description,
            expected,
            bytes,
        );
    }

    // ---------------------------------------------------------- fingerprints
    let limits = SimilarityLimits::default();
    let mut fingerprint_ok_checks = Vec::new();
    let mut by_format: BTreeMap<String, usize> = BTreeMap::new();
    for entry in &manifest {
        let bytes = fs::read(fixtures_dir.join(&entry.name)).expect("read fixture");
        match fingerprint_bytes(&bytes, &entry.name, &limits) {
            Ok(fingerprint) => {
                *by_format
                    .entry(fingerprint.parser.format.clone())
                    .or_insert(0) += 1;
                fingerprint_ok_checks.push(format!(
                    "{} => {} ok",
                    entry.name, fingerprint.parser.format
                ));
            }
            Err(error) => {
                fingerprint_ok_checks.push(format!(
                    "{} => {} rejected ({})",
                    entry.name,
                    entry.name,
                    error.code()
                ));
            }
        }
    }

    // ---------------------------------------------------------- pair matrix
    let pairs = vec![
        PairSpec {
            id: "identical",
            group: "positive",
            a: "identical-a.exe",
            b: "identical-b.exe",
            expectation: "exact identity true, score 1.0",
        },
        PairSpec {
            id: "metadata-only",
            group: "positive",
            a: "metadata-only-a.exe",
            b: "metadata-only-b.exe",
            expectation: "score 1.0, exact false, raw timestamp/image_base explained",
        },
        PairSpec {
            id: "similar-sections",
            group: "positive",
            a: "similar-sections-a.exe",
            b: "similar-sections-b.exe",
            expectation: "score >= 0.75, exact false, content explanation",
        },
        PairSpec {
            id: "section-order",
            group: "positive",
            a: "section-order-a.exe",
            b: "section-order-b.exe",
            expectation: "score >= 0.75, order difference listed",
        },
        PairSpec {
            id: "different-sha-shared-structure",
            group: "positive",
            a: "different-sha-a.exe",
            b: "different-sha-b.exe",
            expectation: "different SHA, score >= 0.75",
        },
        PairSpec {
            id: "zero-sections",
            group: "positive",
            a: "zero-sections-a.exe",
            b: "zero-sections-b.exe",
            expectation: "score 1.0, exact false, content unavailable",
        },
        PairSpec {
            id: "empty-sections",
            group: "positive",
            a: "empty-sections-a.exe",
            b: "empty-sections-b.exe",
            expectation: "score >= 0.75, content unavailable listed",
        },
        PairSpec {
            id: "elf-similar",
            group: "positive",
            a: "elf-similar-a.elf",
            b: "elf-similar-b.elf",
            expectation: "ELF same-format score >= 0.75",
        },
        PairSpec {
            id: "macho-similar",
            group: "positive",
            a: "macho-similar-a.macho",
            b: "macho-similar-b.macho",
            expectation: "Mach-O same-format score >= 0.75",
        },
        PairSpec {
            id: "similar-imports",
            group: "component",
            a: "similar-imports-a.exe",
            b: "similar-imports-b.exe",
            expectation: "imports_exports component >= 0.7 with shared import tokens and differing exports",
        },
        PairSpec {
            id: "unrelated-same-format",
            group: "negative",
            a: "unrelated-a.exe",
            b: "unrelated-b.exe",
            expectation: "score < 0.75, content/imports differ",
        },
        PairSpec {
            id: "shallow-overlap",
            group: "negative",
            a: "shallow-overlap-a.exe",
            b: "shallow-overlap-b.exe",
            expectation: "score < 0.75, content low, metadata differs",
        },
        PairSpec {
            id: "pe-vs-elf",
            group: "negative",
            a: "cross-pe.exe",
            b: "cross-elf.elf",
            expectation: "not comparable, format mismatch explicit",
        },
        PairSpec {
            id: "pe-vs-macho",
            group: "negative",
            a: "cross-pe.exe",
            b: "cross-macho.macho",
            expectation: "not comparable, format mismatch explicit",
        },
    ];

    let mut summaries: Vec<PairSummary> = Vec::new();
    let mut false_positive_cases: Vec<serde_json::Value> = Vec::new();
    let mut component_targeted_cases = 0usize;
    let mut component_targeted_true = 0usize;
    let threshold = 0.75;
    let mut positive_cases = 0usize;
    let mut positive_true = 0usize;
    let mut negative_cases = 0usize;
    let mut true_negative_cases = 0usize;

    for pair in &pairs {
        let a_bytes = fs::read(fixtures_dir.join(pair.a)).expect("read a");
        let b_bytes = fs::read(fixtures_dir.join(pair.b)).expect("read b");
        let fp_a = fingerprint_bytes(&a_bytes, pair.a, &limits).expect("fingerprint a");
        let fp_b = fingerprint_bytes(&b_bytes, pair.b, &limits).expect("fingerprint b");
        let comparison = compare_fingerprints(&fp_a, &fp_b, &limits);
        validate_comparison(&comparison).expect("comparison validates");
        let summary = summary_for(pair, &comparison, (&fp_a, &fp_b));
        let result_text = layertrace_similarity::to_json_pretty(&comparison).expect("json");
        fs::write(results_dir.join(format!("{}.json", pair.id)), &result_text)
            .expect("write result");

        let score = comparison.overall_score;
        match pair.group {
            "positive" => {
                positive_cases += 1;
                let passed = comparison.comparable
                    && score.is_some_and(|value| value >= threshold)
                    && (pair.id != "identical" || comparison.exact_identity.identical)
                    && (pair.id != "metadata-only" || !comparison.exact_identity.identical)
                    && (pair.id != "zero-sections" && pair.id != "empty-sections"
                        || comparison
                            .components
                            .iter()
                            .any(|component| component.name == "content" && !component.available));
                if passed {
                    positive_true += 1;
                }
            }
            "component" => {
                component_targeted_cases += 1;
                let imports = comparison
                    .components
                    .iter()
                    .find(|component| component.name == "imports_exports");
                let passed = imports
                    .and_then(|component| component.score)
                    .is_some_and(|value| value >= 0.7)
                    && comparison
                        .shared_features
                        .iter()
                        .any(|feature| feature == "imports_exports:lib:kernel32.dll")
                    && comparison
                        .different_features
                        .iter()
                        .any(|feature| feature.starts_with("imports_exports:exp:"));
                if passed {
                    component_targeted_true += 1;
                }
            }
            "negative" => {
                negative_cases += 1;
                let passed = if pair.id.starts_with("pe-vs-") {
                    comparison.status == ComparisonStatus::FormatMismatch
                        && !comparison.comparable
                        && comparison.overall_score.is_none()
                } else {
                    comparison.comparable
                        && score.is_some_and(|value| value < threshold)
                        && (pair.id != "shallow-overlap"
                            || comparison
                                .components
                                .iter()
                                .find(|component| component.name == "content")
                                .and_then(|component| component.score)
                                .is_none_or(|value| value < 0.25))
                };
                if passed {
                    true_negative_cases += 1;
                }
                if let Some(score) = score {
                    if score >= threshold || pair.id == "shallow-overlap" {
                        false_positive_cases.push(serde_json::json!({
                            "pair_id": pair.id,
                            "overall_score": score,
                            "below_working_threshold": score < threshold,
                            "content_score": comparison.components.iter().find(|c| c.name == "content").and_then(|c| c.score),
                            "components": summary.component_scores,
                            "different_features": comparison.different_features,
                            "summary": comparison.summary,
                        }));
                    }
                }
            }
            _ => {}
        }
        summaries.push(summary);
    }
    let false_negative_cases =
        positive_cases - positive_true + component_targeted_cases - component_targeted_true;
    let false_positive_count = negative_cases - true_negative_cases;

    // ------------------------------------------------------- corpus search
    let corpus = search_corpus(&fixtures_dir, &limits, 0.5, Some(20)).expect("corpus search");
    fs::write(
        manifests_dir.join("corpus-search-result.json"),
        layertrace_similarity::to_json_pretty(&corpus).expect("corpus json"),
    )
    .expect("write corpus result");
    let corpus_graph = build_corpus_graph(
        &corpus,
        &layertrace_investigation_graph::GraphLimits::default(),
    )
    .expect("corpus graph");
    fs::write(
        manifests_dir.join("corpus-graph.json"),
        layertrace_investigation_graph::to_json_pretty(&corpus_graph).expect("graph json"),
    )
    .expect("write corpus graph");

    // --------------------------------------------------- rejection checks
    let mut rejections: Vec<RejectionSummary> = Vec::new();
    for (name, expected) in [
        ("tiny-invalid.bin", "UNSUPPORTED_FORMAT"),
        ("random.bin", "UNSUPPORTED_FORMAT"),
        ("corrupt-truncated.exe", "MALFORMED_BINARY"),
        ("corrupt-bad-magic.exe", "MALFORMED_BINARY"),
        ("corrupt-truncated.elf", "MALFORMED_BINARY"),
        ("corrupt-truncated.macho", "MALFORMED_BINARY"),
    ] {
        let bytes = fs::read(fixtures_dir.join(name)).expect("read rejection fixture");
        match fingerprint_bytes(&bytes, name, &limits) {
            Ok(_) => rejections.push(RejectionSummary {
                input: name.to_string(),
                expected: expected.to_string(),
                observed: "ACCEPTED".to_string(),
                code: "NONE".to_string(),
                rejected: false,
            }),
            Err(error) => {
                let code = error.code().to_string();
                rejections.push(RejectionSummary {
                    input: name.to_string(),
                    expected: expected.to_string(),
                    observed: code.clone(),
                    rejected: code == expected,
                    code,
                });
            }
        }
    }
    let rejection_passed = rejections.iter().filter(|entry| entry.rejected).count();
    fs::write(
        fp_cases_dir.join("rejected-inputs.json"),
        serde_json::to_string_pretty(&rejections).expect("json"),
    )
    .expect("write rejections");

    // invalid-symbols accepted with diagnostic (not a rejection).
    let invalid_bytes = fs::read(fixtures_dir.join("invalid-symbols.exe")).expect("read");
    let invalid_fp = fingerprint_bytes(&invalid_bytes, "invalid-symbols.exe", &limits).expect("fp");
    fingerprint_ok_checks.push(format!(
        "invalid-symbols.exe => PE ok diagnostics={} imports={} exports={}",
        invalid_fp.parser.diagnostic_codes.join(","),
        invalid_fp.raw.import_libraries.len(),
        invalid_fp.raw.exports.len()
    ));

    // Write comparison results index and false-positive summary.
    fs::write(
        results_dir.join("comparison-matrix.json"),
        serde_json::to_string_pretty(&summaries).expect("matrix json"),
    )
    .expect("write matrix");
    fs::write(
        fp_cases_dir.join("shallow-overlap-probe.json"),
        fs::read(results_dir.join("shallow-overlap.json")).expect("read shallow"),
    )
    .expect("write fp case");
    fs::write(
        fp_cases_dir.join("format-mismatch-pe-elf.json"),
        fs::read(results_dir.join("pe-vs-elf.json")).expect("read mismatch"),
    )
    .expect("write fp case");
    fs::write(
        fp_cases_dir.join("format-mismatch-pe-macho.json"),
        fs::read(results_dir.join("pe-vs-macho.json")).expect("read mismatch"),
    )
    .expect("write fp case");
    fs::write(
        fp_cases_dir.join("metadata-only-confounder.json"),
        fs::read(results_dir.join("metadata-only.json")).expect("read metadata"),
    )
    .expect("write confounder");
    fs::write(
        fp_cases_dir.join("false-positive-cases.json"),
        serde_json::to_string_pretty(&false_positive_cases).expect("fp json"),
    )
    .expect("write fp summary");

    // Corpus manifest with SHA-256 for every fixture and search summary.
    let mut manifest_lines = String::new();
    for entry in &manifest {
        manifest_lines.push_str(&format!(
            "{}  fingerprint-fixtures/{}\n",
            entry.sha256, entry.name
        ));
    }
    fs::write(
        manifests_dir.join("fingerprint-fixtures.sha256"),
        manifest_lines,
    )
    .expect("write fixture manifest");
    fs::write(
        manifests_dir.join("fixture-manifest.json"),
        serde_json::to_string_pretty(&manifest).expect("manifest json"),
    )
    .expect("write manifest json");

    // Evaluation summary.
    let mut categories: BTreeMap<String, usize> = BTreeMap::new();
    for entry in &manifest {
        *categories.entry(entry.category.clone()).or_insert(0) += 1;
    }
    fs::write(
        manifests_dir.join("corpus-search-summary.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "entries": corpus.entries.len(),
            "skipped_count": corpus.skipped_count,
            "skipped_sample": corpus.skipped_sample,
            "candidate_pairs": corpus.candidate_pairs,
            "pairs_evaluated": corpus.pairs_evaluated,
            "pairs_truncated": corpus.pairs_truncated,
            "total_matches": corpus.total_matches,
            "matches_shown": corpus.matches.len(),
            "matches_truncated": corpus.matches_truncated,
            "top_match": corpus.matches.first().map(|m| serde_json::json!({
                "rank": m.rank,
                "score": m.comparison.overall_score,
                "exact": m.comparison.exact_identity.identical,
                "paths": [m.comparison.artifact_a.path, m.comparison.artifact_b.path],
            })),
        }))
        .expect("json"),
    )
    .expect("write corpus summary");

    let evaluation = EvaluationSummary {
        schema_version: "layertrace.similarity.evaluation.v1".to_string(),
        threshold,
        fixture_count: manifest.len(),
        fixture_categories: categories,
        pair_count: pairs.len(),
        positive_cases,
        positive_true,
        false_positive_cases: false_positive_count,
        false_negative_cases,
        negative_cases,
        true_negative_cases,
        component_targeted_cases,
        component_targeted_true,
        rejection_checks: rejections.len(),
        rejection_checks_passed: rejection_passed,
        fingerprint_ok_checks,
        by_format,
        notes: vec![
            "Synthetic fixtures only; no real malware, family labels or attribution claims.".to_string(),
            format!("Working high-similarity threshold for this synthetic evaluation is {:.2}.", threshold),
            "Scores are weighted feature agreement, not probabilities and not malware family matches.".to_string(),
            "The shallow-overlap probe shares section/import tokens and import-table content chunks; its low content and metadata disagreement keep overall below the threshold and the explanation lists the differences.".to_string(),
            "Similar-imports is intentionally a component-targeted mixed case: imports match while sections/content differ, so it is scored separately rather than forced into a binary label.".to_string(),
        ],
    };
    fs::write(
        results_dir.join("evaluation-summary.json"),
        serde_json::to_string_pretty(&evaluation).expect("evaluation json"),
    )
    .expect("write evaluation");

    println!(
        "generated {} fixtures, {} pair results, {} rejection checks; corpus entries={} matches={} skipped={}",
        manifest.len(),
        summaries.len(),
        rejections.len(),
        corpus.entries.len(),
        corpus.matches.len(),
        corpus.skipped_count
    );
}
