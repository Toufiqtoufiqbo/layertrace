mod support;

use layertrace_similarity::synthetic::{elf_baseline, macho_baseline, pe_baseline};
use layertrace_similarity::{
    COMPONENT_NAMES, COMPONENT_WEIGHTS_MICROS, ComparisonStatus, FINGERPRINT_VERSION, Fingerprint,
    SIMILARITY_ALGORITHM_VERSION, SimilarityError, SimilarityLimits, compare_fingerprints,
    fingerprint_bytes, validate_comparison, validate_fingerprint,
};
use support::*;

fn named_component<'a>(
    comparison: &'a layertrace_similarity::PairwiseComparison,
    name: &str,
) -> &'a layertrace_similarity::ComponentScore {
    comparison
        .components
        .iter()
        .find(|component| component.name == name)
        .expect("component present")
}

fn assert_valid_comparison(comparison: &layertrace_similarity::PairwiseComparison) {
    validate_comparison(comparison).expect("comparison validates");
    assert_eq!(comparison.algorithm_version, SIMILARITY_ALGORITHM_VERSION);
    assert_eq!(comparison.fingerprint_version, FINGERPRINT_VERSION);
    assert_eq!(comparison.components.len(), COMPONENT_NAMES.len());
    for (component, name) in comparison.components.iter().zip(COMPONENT_NAMES) {
        assert_eq!(component.name, name);
        if let Some(score) = component.score {
            assert!(
                (0.0..=1.0).contains(&score),
                "component score {score} out of range"
            );
        }
    }
    if let Some(score) = comparison.overall_score {
        assert!((0.0..=1.0).contains(&score), "overall score out of range");
    }
    assert!(comparison.shared_features.len() <= limits().max_explanation_features);
    assert!(comparison.different_features.len() <= limits().max_explanation_features);
    assert!(comparison.raw_field_differences.len() <= limits().max_explanation_features);
}

#[test]
fn synthetic_baselines_parse_and_fingerprint() {
    let limits = limits();

    let pe = fp(&pe_baseline(1), "baseline-pe", &limits);
    validate_fingerprint(&pe).expect("PE fingerprint validates");
    assert_eq!(pe.parser.format, "PE");
    assert_eq!(pe.normalized.metadata.architecture, "x86-64");
    assert_eq!(pe.normalized.metadata.bits, 64);
    assert_eq!(pe.normalized.metadata.endianness, "little");
    assert!(pe.raw.file_metadata.pe_timestamp.is_some());
    assert!(pe.raw.file_metadata.entry_point.is_some());
    assert_eq!(
        pe.normalized.metadata.entry_point_section.as_deref(),
        Some(".text")
    );
    assert!(pe.raw.sections.len() >= 5);
    assert_eq!(pe.raw.import_libraries.len(), 2);
    assert_eq!(pe.raw.imported_functions.len(), 4);
    assert!(
        pe.raw
            .import_libraries
            .iter()
            .any(|name| name == "KERNEL32.dll")
    );
    assert!(
        pe.raw
            .imported_functions
            .iter()
            .any(|name| name.contains("CreateFileA"))
    );
    assert_eq!(pe.raw.exports.len(), 2);
    assert!(!pe.normalized.content_chunks.is_empty());
    assert!(pe.normalized.content_bytes_sampled > 0);
    assert!(pe.parser.diagnostic_codes.is_empty());

    let elf = fp(&elf_baseline(2), "baseline-elf", &limits);
    validate_fingerprint(&elf).expect("ELF fingerprint validates");
    assert_eq!(elf.parser.format, "ELF");
    assert_eq!(elf.normalized.metadata.architecture, "x86-64");
    assert_eq!(elf.normalized.metadata.bits, 64);
    assert!(
        elf.normalized
            .sections
            .iter()
            .any(|section| section.name == ".text")
    );
    assert!(
        elf.normalized
            .sections
            .iter()
            .any(|section| section.name == ".data")
    );
    assert!(!elf.normalized.content_chunks.is_empty());

    let macho = fp(&macho_baseline(3), "baseline-macho", &limits);
    validate_fingerprint(&macho).expect("Mach-O fingerprint validates");
    assert_eq!(macho.parser.format, "MACH_O");
    assert_eq!(macho.normalized.metadata.architecture, "x86-64");
    assert_eq!(macho.normalized.metadata.bits, 64);
    assert_eq!(macho.normalized.metadata.endianness, "little");
    assert!(
        macho
            .normalized
            .sections
            .iter()
            .any(|section| section.name == "__text")
    );
    assert!(
        macho
            .normalized
            .import_libraries
            .iter()
            .any(|library| library == "libsystem.b.dylib")
    );
    assert!(
        macho
            .parser
            .notes
            .iter()
            .any(|note| note == "mach_o_exports_not_parsed")
    );
    assert!(!macho.normalized.content_chunks.is_empty());

    let pe32 = fp(&tiny_valid_pe(), "tiny-pe32plus", &limits);
    assert_eq!(pe32.normalized.metadata.bits, 64);
}

#[test]
fn exact_identity_is_separate_from_structural_similarity() {
    let limits = limits();
    let (left_bytes, right_bytes) = identical_pair();
    let left = fp(&left_bytes, "left.bin", &limits);
    let right = fp(&right_bytes, "right.bin", &limits);
    let identical = compare_fingerprints(&left, &right, &limits);
    assert_valid_comparison(&identical);
    assert!(identical.exact_identity.identical);
    assert_eq!(identical.status, ComparisonStatus::IdenticalBytes);
    assert_eq!(identical.overall_score, Some(1.0));
    assert!(identical.raw_field_differences.is_empty());
    assert_eq!(identical.artifact_a.sha256, left.exact_identity.sha256);
    assert!(identical.summary.contains("exact byte identity confirmed"));
}

#[test]
fn metadata_only_changes_are_explained_and_structural_tokens_match() {
    let limits = limits();
    let (left_bytes, right_bytes) = metadata_only_pe();
    let left = fp(&left_bytes, "meta-a.bin", &limits);
    let right = fp(&right_bytes, "meta-b.bin", &limits);
    assert_ne!(left.exact_identity.sha256, right.exact_identity.sha256);
    assert!(!(left.raw_fingerprint_sha256 == right.raw_fingerprint_sha256));
    assert_eq!(
        left.normalized_fingerprint_sha256,
        right.normalized_fingerprint_sha256
    );
    assert_eq!(left.raw.file_metadata.pe_timestamp, Some(0x6500_0000));
    assert_eq!(right.raw.file_metadata.pe_timestamp, Some(0x6600_0001));
    assert_ne!(
        left.raw.file_metadata.image_base,
        right.raw.file_metadata.image_base
    );
    let rules: Vec<&str> = left
        .normalizations
        .iter()
        .map(|record| record.field.as_str())
        .collect();
    assert!(rules.contains(&"raw.file_metadata.pe_timestamp"));
    assert!(rules.contains(&"raw.sections[].virtual_address"));
    assert!(rules.contains(&"raw.relocation_sensitive bytes"));

    let comparison = compare_fingerprints(&left, &right, &limits);
    assert_valid_comparison(&comparison);
    assert!(!comparison.exact_identity.identical);
    assert_eq!(comparison.status, ComparisonStatus::StructurallyCompared);
    assert_eq!(comparison.overall_score, Some(1.0));
    for component in &comparison.components {
        assert_eq!(component.score, Some(1.0), "{}", component.name);
        assert!(component.available);
    }
    assert!(
        comparison
            .raw_field_differences
            .iter()
            .any(|field| field == "raw.file_metadata.pe_timestamp")
    );
    assert!(
        comparison
            .raw_field_differences
            .iter()
            .any(|field| field == "raw.file_metadata.image_base")
    );
    assert!(!comparison.summary.contains("exact byte identity confirmed"));
    assert!(comparison.summary.contains("exact identity: false"));
    assert!(comparison.summary.contains("raw field difference"));

    // The complete bytes differ, so different SHA-256 still reaches high
    // structural similarity; exact identity is never confused with it.
    assert_ne!(left.exact_identity.sha256, right.exact_identity.sha256);
}

#[test]
fn similar_sections_reordered_sections_and_imports_are_explainable() {
    let limits = limits();

    let (left, right) = similar_sections_pe();
    let comparison = compare(&left, &right, &limits);
    assert_valid_comparison(&comparison);
    assert!(!comparison.exact_identity.identical);
    let overall = comparison.overall_score.expect("comparable");
    assert!(overall > 0.8, "overall {overall}");
    assert!(overall < 1.0, "content patches should lower similarity");
    let content = named_component(&comparison, "content");
    let content_score = content.score.expect("content available");
    assert!(
        content_score > 0.4 && content_score < 1.0,
        "content {content_score}"
    );
    assert_eq!(named_component(&comparison, "sections").score, Some(1.0));
    assert!(
        comparison
            .different_features
            .iter()
            .any(|feature| feature.starts_with("content:chunk:"))
    );

    let (left, right) = reordered_sections_pe();
    let comparison = compare(&left, &right, &limits);
    assert_valid_comparison(&comparison);
    assert!(!comparison.exact_identity.identical);
    let overall = comparison.overall_score.expect("comparable");
    assert!(overall > 0.8, "reordered overall {overall}");
    assert!(overall < 1.0);
    let sections = named_component(&comparison, "sections");
    let sections_score = sections.score.expect("sections available");
    assert!(
        sections_score < 1.0 && sections_score > 0.6,
        "sections {sections_score}"
    );
    assert!(
        comparison
            .different_features
            .iter()
            .any(|feature| feature.starts_with("sections:order="))
    );
    assert!(
        comparison
            .raw_field_differences
            .iter()
            .any(|field| field.starts_with("raw.sections["))
    );

    let (left, right) = similar_imports_pe();
    let comparison = compare(&left, &right, &limits);
    assert_valid_comparison(&comparison);
    assert!(!comparison.exact_identity.identical);
    let imports = named_component(&comparison, "imports_exports");
    let imports_score = imports.score.expect("imports_exports available");
    assert!(
        (0.5..1.0).contains(&imports_score),
        "imports {imports_score}"
    );
    assert!(
        comparison
            .different_features
            .iter()
            .any(|feature| feature.starts_with("imports_exports:exp:"))
    );
    assert!(
        comparison
            .shared_features
            .iter()
            .any(|feature| feature == "imports_exports:lib:kernel32.dll")
    );
    assert!(
        comparison
            .shared_features
            .iter()
            .any(|feature| feature.contains("api:kernel32.dll!createfilea"))
    );
    let overall = comparison.overall_score.expect("comparable");
    assert!(overall > 0.15 && overall < 0.95, "overall {overall}");
    let content = named_component(&comparison, "content");
    assert!(content.score.expect("content available") < 0.2);
}

#[test]
fn unrelated_same_format_binaries_stay_low() {
    let limits = limits();
    let (left, right) = unrelated_pe();
    let comparison = compare(&left, &right, &limits);
    assert_valid_comparison(&comparison);
    assert!(!comparison.exact_identity.identical);
    let overall = comparison.overall_score.expect("comparable");
    assert!(overall < 0.35, "unrelated overall {overall}");
    let imports = named_component(&comparison, "imports_exports");
    assert_eq!(imports.score, Some(0.0));
    assert!(imports.different_count > 0);
    let content = named_component(&comparison, "content");
    assert!(content.score.expect("content available") < 0.2);
}

#[test]
fn cross_format_pairs_are_explicitly_not_comparable() {
    let limits = limits();
    for (label, (left_bytes, right_bytes)) in [("pe-elf", pe_vs_elf()), ("pe-macho", pe_vs_macho())]
    {
        let left = fp(&left_bytes, "left.bin", &limits);
        let right = fp(&right_bytes, "right.bin", &limits);
        let comparison = compare_fingerprints(&left, &right, &limits);
        assert_valid_comparison(&comparison);
        assert_eq!(
            comparison.status,
            ComparisonStatus::FormatMismatch,
            "{label}"
        );
        assert!(!comparison.comparable, "{label}");
        assert!(!comparison.exact_identity.identical, "{label}");
        assert_eq!(comparison.overall_score, None, "{label}");
        assert!(comparison.shared_features.is_empty(), "{label}");
        assert!(comparison.different_features.is_empty(), "{label}");
        assert!(comparison.unavailable_features.len() == 1, "{label}");
        for component in &comparison.components {
            assert!(!component.available);
            assert_eq!(component.score, None);
            assert_eq!(component.effective_weight, 0.0);
            assert!(component.unavailable_reason.is_some());
        }
        assert!(
            comparison.summary.contains("format mismatch"),
            "{}",
            comparison.summary
        );
        // Swapping argument order keeps status/id/components symmetric.
        let swapped = compare_fingerprints(&right, &left, &limits);
        assert_eq!(comparison.comparison_id, swapped.comparison_id, "{label}");
        assert_eq!(comparison.components, swapped.components, "{label}");
        assert_eq!(comparison.summary, swapped.summary, "{label}");
    }
}

#[test]
fn tiny_empty_and_random_inputs_are_handled_controlled() {
    let limits = limits();

    // Small valid executable is fingerprinted normally.
    let tiny_pe = tiny_valid_pe();
    assert!(tiny_pe.len() < 1024);
    let tiny_fp = fp(&tiny_pe, "tiny.exe", &limits);
    assert_eq!(tiny_fp.parser.format, "PE");
    assert_eq!(tiny_fp.normalized.metadata.bits, 64);
    validate_fingerprint(&tiny_fp).expect("tiny PE validates");

    // Tiny non-executable or unknown inputs are rejected with a stable code.
    for bytes in [
        Vec::new(),
        vec![0u8],
        b"MZ".to_vec(),
        random_tiny(),
        random_bytes(),
    ] {
        let error = fingerprint_bytes(&bytes, "unsupported.bin", &limits)
            .expect_err("unsupported bytes must be rejected");
        assert!(
            matches!(error, SimilarityError::UnsupportedFormat { .. }),
            "unexpected error {error:?}"
        );
        assert_eq!(error.code(), "UNSUPPORTED_FORMAT");
    }

    // Tiny valid ELF/Mach-O with only an empty section still parse.
    let empty_elf = fp(&tiny_elf_with_empty_section(), "tiny.elf", &limits);
    assert_eq!(empty_elf.parser.format, "ELF");
    assert!(
        empty_elf
            .normalized
            .sections
            .iter()
            .any(|section| section.name == ".empty")
    );
    let empty_macho = fp(&macho_with_empty_section(), "tiny.macho", &limits);
    assert_eq!(empty_macho.parser.format, "MACH_O");
    assert!(empty_macho.normalized.content_chunks.is_empty());
}

#[test]
fn corrupt_executables_are_rejected_without_panics() {
    let limits = limits();
    for (label, bytes, format) in [
        ("truncated-pe", corrupt_pe_truncated(), "PE"),
        ("bad-optional-magic", corrupt_pe_bad_optional_magic(), "PE"),
        ("truncated-elf", corrupt_elf_truncated(), "ELF"),
        ("truncated-macho", corrupt_macho_truncated(), "MACH_O"),
    ] {
        let error = fingerprint_bytes(&bytes, "corrupt.bin", &limits)
            .expect_err("corrupt executable must be rejected");
        match &error {
            SimilarityError::MalformedBinary {
                format: found_format,
                details,
                path,
            } => {
                assert_eq!(found_format, format, "{label}");
                assert_eq!(path, "corrupt.bin");
                assert!(!details.is_empty());
            }
            other => panic!("{label}: unexpected error {other:?}"),
        }
        assert_eq!(error.code(), "MALFORMED_BINARY", "{label}");
    }
}

#[test]
fn invalid_import_directory_and_empty_sections_are_bounded() {
    let limits = limits();

    let invalid = fp(
        &pe_with_invalid_import_directory(),
        "invalid-imports.exe",
        &limits,
    );
    validate_fingerprint(&invalid).expect("fingerprint still valid");
    assert!(
        invalid
            .parser
            .diagnostic_codes
            .iter()
            .any(|code| code == "PE_IMPORT_UNMAPPED")
    );
    assert!(invalid.raw.import_libraries.is_empty());
    assert!(invalid.raw.imported_functions.is_empty());
    assert_eq!(invalid.raw.exports.len(), 2);
    assert!(!invalid.normalized.content_chunks.is_empty());

    let empty_a = fp(&empty_section_pe(1), "empty-a.exe", &limits);
    let empty_b = fp(&empty_section_pe(2), "empty-b.exe", &limits);
    assert!(empty_a.normalized.content_chunks.is_empty());
    let comparison = compare_fingerprints(&empty_a, &empty_b, &limits);
    assert_valid_comparison(&comparison);
    assert!(!comparison.exact_identity.identical);
    let content = named_component(&comparison, "content");
    assert!(!content.available);
    assert_eq!(content.score, None);
    assert!(
        content
            .unavailable_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("content chunks"))
    );
    assert!(
        comparison
            .unavailable_features
            .iter()
            .any(|feature| feature.starts_with("content:"))
    );
    assert!(comparison.overall_score.is_some());

    let zero_a = fp(&zero_section_pe(1), "zero-a.exe", &limits);
    let zero_b = fp(&zero_section_pe(2), "zero-b.exe", &limits);
    assert!(zero_a.raw.sections.is_empty());
    assert!(
        zero_a
            .parser
            .diagnostic_codes
            .iter()
            .any(|code| code == "PE_NO_SECTIONS")
    );
    let zero_comparison = compare_fingerprints(&zero_a, &zero_b, &limits);
    assert_valid_comparison(&zero_comparison);
    assert!(!zero_comparison.exact_identity.identical);
    assert_eq!(zero_comparison.overall_score, Some(1.0));
    assert!(!named_component(&zero_comparison, "content").available);
}

#[test]
fn unusual_sizes_and_content_bounds_are_enforced() {
    let limits = limits();
    let large = unusual_size_pe();
    let default_fp = fp(&large, "large.exe", &limits);
    validate_fingerprint(&default_fp).expect("large fingerprint validates");
    assert!(large.len() > 300_000);
    assert!(default_fp.normalized.content_bytes_sampled > 200_000);
    assert!(!default_fp.normalized.content_truncated);

    let small = SimilarityLimits {
        max_content_bytes_per_file: 4096,
        max_content_chunks: 8,
        ..Default::default()
    };
    let bounded = fp(&large, "large.exe", &small);
    assert_eq!(bounded.normalized.content_bytes_sampled, 4096);
    assert!(bounded.normalized.content_chunks.len() <= 8);
    assert!(bounded.normalized.content_truncated);
    assert!(
        bounded.normalized.content_chunks_total >= bounded.normalized.content_chunks.len() as u64
    );

    let tiny_chunks = SimilarityLimits {
        max_content_chunks: 1,
        ..Default::default()
    };
    let one = fp(&pe_baseline(1), "pe.exe", &tiny_chunks);
    assert_eq!(one.normalized.content_chunks.len(), 1);
    assert!(one.normalized.content_truncated);
}

#[test]
fn fingerprint_roundtrip_and_tamper_detection() {
    let limits = limits();
    let original = fp(&pe_baseline(1), "roundtrip.exe", &limits);
    let json = serde_json::to_string(&original).expect("serialize fingerprint");
    let parsed: Fingerprint = serde_json::from_str(&json).expect("deserialize fingerprint");
    assert_eq!(original, parsed);
    validate_fingerprint(&parsed).expect("roundtripped fingerprint validates");

    let mut tampered_normalized = parsed.clone();
    tampered_normalized
        .normalized
        .content_chunks
        .push("0".repeat(32));
    let error = validate_fingerprint(&tampered_normalized).expect_err("tamper detected");
    assert!(matches!(error, SimilarityError::InvalidResult(_)));

    let mut tampered_raw = parsed.clone();
    tampered_raw.raw.file_metadata.pe_timestamp = Some(123);
    let error = validate_fingerprint(&tampered_raw).expect_err("raw tamper detected");
    assert!(matches!(error, SimilarityError::InvalidResult(_)));

    let mut tampered_digest = parsed.clone();
    tampered_digest.exact_identity.sha256 = "not-a-digest".to_string();
    assert!(validate_fingerprint(&tampered_digest).is_err());
}

#[test]
fn determinism_symmetry_weights_and_bounds_hold_for_matrix_pairs() {
    let limits = limits();
    assert_eq!(
        COMPONENT_WEIGHTS_MICROS.iter().map(|(_, w)| w).sum::<u32>(),
        1_000_000
    );
    let pairs = vec![
        identical_pair(),
        metadata_only_pe(),
        similar_sections_pe(),
        reordered_sections_pe(),
        similar_imports_pe(),
        unrelated_pe(),
        pe_vs_elf(),
        pe_vs_macho(),
    ];
    for (index, (left_bytes, right_bytes)) in pairs.into_iter().enumerate() {
        let left = fp(&left_bytes, "left.bin", &limits);
        let right = fp(&right_bytes, "right.bin", &limits);
        let first = compare_fingerprints(&left, &right, &limits);
        let second = compare_fingerprints(&left, &right, &limits);
        assert_eq!(first, second, "pair {index} not deterministic");
        assert_valid_comparison(&first);

        let swapped = compare_fingerprints(&right, &left, &limits);
        assert_eq!(first.status, swapped.status);
        assert_eq!(first.comparable, swapped.comparable);
        assert_eq!(first.overall_score, swapped.overall_score);
        assert_eq!(first.components, swapped.components);
        assert_eq!(first.shared_features, swapped.shared_features);
        assert_eq!(first.different_features, swapped.different_features);
        assert_eq!(first.unavailable_features, swapped.unavailable_features);
        assert_eq!(first.raw_field_differences, swapped.raw_field_differences);
        assert_eq!(first.comparison_id, swapped.comparison_id);
        assert_eq!(
            first.exact_identity.identical,
            swapped.exact_identity.identical
        );
        assert_eq!(first.summary, swapped.summary);
        assert_eq!(first.artifact_a.sha256, swapped.artifact_b.sha256);
        assert_eq!(first.artifact_b.sha256, swapped.artifact_a.sha256);

        if first.comparable {
            let available_weight: f64 = first
                .components
                .iter()
                .filter(|component| component.available)
                .map(|component| component.effective_weight)
                .sum();
            assert!(
                (available_weight - 1.0).abs() < 0.00001,
                "pair {index} effective weights sum {available_weight}"
            );
            let expected: f64 = first
                .components
                .iter()
                .filter(|component| component.available)
                .map(|component| component.weight * component.score.unwrap_or(0.0))
                .sum();
            let total_available_weight: f64 = first
                .components
                .iter()
                .filter(|component| component.available)
                .map(|component| component.weight)
                .sum();
            let expected =
                ((expected / total_available_weight) * 1_000_000.0).round() / 1_000_000.0;
            let actual = first.overall_score.expect("comparable has score");
            assert!((expected - actual).abs() < 0.00001, "pair {index}");
        }
    }
}

#[test]
fn false_positive_probes_expose_shallow_overlap() {
    let limits = limits();
    // Same section names, permissions, order and same imports, but different
    // architecture/bitness and completely different section bytes. This is a
    // classic shallow-overlap probe: explanation must expose content 0.0 and
    // metadata differences instead of returning a misleading 1.0 score.
    let left_spec = layertrace_similarity::synthetic::SyntheticPeSpec::baseline(21);
    let mut right_spec = left_spec.clone();
    right_spec.is_64 = false;
    right_spec.machine = 0x014C;
    right_spec.image_base = Some(0x0040_0000);
    for (index, section) in right_spec.sections.iter_mut().enumerate() {
        section.data = layertrace_similarity::synthetic::pseudo_random_bytes(
            900 + index as u64,
            section.data.len(),
        );
    }
    let left_bytes = layertrace_similarity::synthetic::build_pe(&left_spec);
    let right_bytes = layertrace_similarity::synthetic::build_pe(&right_spec);
    let comparison = compare(&left_bytes, &right_bytes, &limits);
    assert_valid_comparison(&comparison);
    assert!(!comparison.exact_identity.identical);
    let overall = comparison.overall_score.expect("comparable");
    assert!(overall < 0.95, "shallow overlap overstates: {overall}");
    let content = named_component(&comparison, "content");
    assert!(
        content.score.expect("content available") < 0.2,
        "different random content should barely match: {content:?} overall={:?}",
        comparison.overall_score
    );
    assert!(content.shared_count <= 2);
    assert!(content.different_count >= 4);
    let metadata = named_component(&comparison, "metadata");
    assert!(metadata.score.expect("metadata") < 1.0);
    assert!(
        comparison
            .different_features
            .iter()
            .any(|feature| feature.starts_with("metadata:bits=")
                || feature.starts_with("metadata:machine="))
    );
    assert!(
        comparison
            .different_features
            .iter()
            .any(|feature| feature.starts_with("content:chunk:"))
    );
    assert!(
        comparison
            .shared_features
            .iter()
            .any(|feature| feature.contains("lib:kernel32.dll"))
    );
    assert!(comparison.summary.contains("structural similarity"));
    assert!(!comparison.summary.contains("proof"));
}

#[test]
fn limit_args_reject_file_above_max_file_size() {
    let limits = limits();
    let bytes = pe_baseline(1);
    let small = SimilarityLimits {
        max_file_size: 64,
        ..Default::default()
    };
    let error = fingerprint_bytes(&bytes, "too-large.exe", &small)
        .expect_err("file over max_file_size must be rejected");
    assert!(matches!(error, SimilarityError::InputTooLarge { .. }));
    assert_eq!(error.code(), "INPUT_TOO_LARGE");
    let _ = limits;
}
