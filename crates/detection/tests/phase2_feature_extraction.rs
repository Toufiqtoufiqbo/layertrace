//! Phase 2 — deterministic feature extraction + activation tests.
//!
//! These tests exercise `extract_feature_context` against the frozen
//! `V040_FEATURE_CONTRACT.csv` availability semantics and verify the five
//! approved MVP rules evaluate correctly over extracted features. The five
//! rules are activated in a *test-only* custom registry; the official registry
//! (`RuleRegistry::approved`) remains pending/zero-active and is never mutated.
//!
//! No malware/safe verdict is produced; findings are structural/security
//! observations only.

use layertrace_binary_analysis::{
    BinaryAnalysis, BinaryFormat, ElfInfo, MachOInfo, PeInfo, SectionInfo,
};
use layertrace_core::Diagnostic;
use layertrace_detection::{
    DetectionFinding, DetectionLimits, EvaluationOutcome, FeatureCatalog, FeatureContext,
    FindingStatus, NeverDeadline, RuleId, RuleRegistry, RuleSpec, RuleStatus, approved_rule_specs,
    evaluate, extract_feature_context,
};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

// The five official rule IDs are reserved and cannot be used in a custom
// registry (`OfficialRuleIdReserved`); activating them requires the gated
// `rule.rs` change. These activation tests therefore verify the
// extraction -> evaluation pipeline with MIRROR rules that carry identical
// conditions/features/categories/severity but test-only IDs. The official rules
// themselves stay pending/zero-active in `RuleRegistry::approved` throughout.
const MIRROR_R1: &str = "LT-INTEGRITY-9001";
const MIRROR_R2: &str = "LT-INTEGRITY-9002";
const MIRROR_R3: &str = "LT-STRUCT-9001";
const MIRROR_R4: &str = "LT-STRUCT-9002";
const MIRROR_R5: &str = "LT-STRUCT-9003";
const MIRROR_IDS: [&str; 5] = [MIRROR_R1, MIRROR_R2, MIRROR_R3, MIRROR_R4, MIRROR_R5];

#[allow(clippy::too_many_arguments)]
fn section(
    name: &str,
    virtual_address: u64,
    virtual_size: u64,
    file_offset: u64,
    file_size: u64,
    readable: bool,
    writable: bool,
    executable: bool,
) -> SectionInfo {
    SectionInfo {
        name: name.to_string(),
        virtual_address,
        virtual_size,
        file_offset,
        file_size,
        entropy: 0.0,
        executable,
        writable,
        readable,
    }
}

fn diag(code: &str) -> Diagnostic {
    Diagnostic::warning(
        code.to_string(),
        format!("synthetic test diagnostic {code}"),
    )
}

fn pe_info(
    entry_point_rva: u32,
    section_alignment: u32,
    file_alignment: u32,
    number_of_sections: u16,
) -> PeInfo {
    PeInfo {
        machine: 0x014C,
        machine_name: "x86".to_string(),
        is_64_bit: false,
        timestamp: 0,
        characteristics: 0,
        characteristic_flags: Vec::new(),
        subsystem: 3,
        subsystem_name: "Windows console".to_string(),
        dll_characteristics: 0,
        entry_point_rva,
        image_base: 0x0040_0000,
        size_of_image: 0x2000,
        size_of_headers: 0x200,
        section_alignment,
        file_alignment,
        number_of_sections,
        number_of_rva_and_sizes: 16,
        data_directories: Vec::new(),
        overlay_size: 0,
        is_dll: false,
        export_module: None,
    }
}

fn elf_info(section_header_count: u16) -> ElfInfo {
    ElfInfo {
        class: "ELF64".to_string(),
        endianness: "little".to_string(),
        os_abi: "System V".to_string(),
        e_type: 2,
        type_name: "EXEC".to_string(),
        machine: 0x003E,
        machine_name: "x86-64".to_string(),
        entry_point: 0x1000,
        program_header_count: 0,
        section_header_count,
        interpreter: None,
        needed_libraries: Vec::new(),
        soname: None,
        runpath: None,
    }
}

fn macho_info(number_of_commands: u32, fat_slices: usize, encrypted: bool) -> MachOInfo {
    MachOInfo {
        is_64_bit: true,
        endianness: "little".to_string(),
        cpu_type: 0x0100_0007,
        cpu_name: "x86_64".to_string(),
        file_type: 2,
        file_type_name: "EXECUTE".to_string(),
        number_of_commands,
        flags: 0,
        fat_architectures: (0..fat_slices)
            .map(|i| layertrace_binary_analysis::FatArch {
                cpu_type: 0x0100_0007,
                cpu_name: "x86_64".to_string(),
                offset: u64::from(i as u32) * 0x1000,
                size: 0x1000,
            })
            .collect(),
        dylibs: Vec::new(),
        install_name: None,
        entry_point: Some(0x1000),
        encrypted,
    }
}

fn pe_analysis(
    entry_point_rva: u32,
    section_alignment: u32,
    file_alignment: u32,
    sections: Vec<SectionInfo>,
    diagnostics: Vec<Diagnostic>,
) -> BinaryAnalysis {
    let mut analysis = BinaryAnalysis::new(SHA.to_string());
    analysis.format = BinaryFormat::Pe;
    analysis.pe = Some(pe_info(
        entry_point_rva,
        section_alignment,
        file_alignment,
        u16::try_from(sections.len()).unwrap_or(0),
    ));
    analysis.sections = sections;
    analysis.diagnostics = diagnostics;
    analysis
}

fn elf_analysis(
    section_header_count: u16,
    sections: Vec<SectionInfo>,
    diagnostics: Vec<Diagnostic>,
) -> BinaryAnalysis {
    let mut analysis = BinaryAnalysis::new(SHA.to_string());
    analysis.format = BinaryFormat::Elf;
    analysis.elf = Some(elf_info(section_header_count));
    analysis.sections = sections;
    analysis.diagnostics = diagnostics;
    analysis
}

fn macho_analysis(number_of_commands: u32, fat_slices: usize, encrypted: bool) -> BinaryAnalysis {
    let mut analysis = BinaryAnalysis::new(SHA.to_string());
    analysis.format = BinaryFormat::MachO;
    analysis.macho = Some(macho_info(number_of_commands, fat_slices, encrypted));
    analysis
}

fn extract(analysis: &BinaryAnalysis) -> FeatureContext {
    extract_feature_context(analysis).expect("extraction succeeds")
}

fn observation<'a>(
    context: &'a FeatureContext,
    key: &str,
) -> &'a layertrace_detection::FeatureObservation {
    context.get(key).expect("observation present")
}

fn is_present(context: &FeatureContext, key: &str, expected: &layertrace_detection::FeatureValue) {
    let obs = observation(context, key);
    assert_eq!(
        obs.availability(),
        &layertrace_detection::FeatureAvailability::Present(expected.clone()),
        "{key} availability"
    );
}

fn is_unknown(
    context: &FeatureContext,
    key: &str,
    reason: layertrace_detection::AvailabilityReason,
) {
    let obs = observation(context, key);
    assert_eq!(
        obs.availability(),
        &layertrace_detection::FeatureAvailability::Unknown(reason),
        "{key} availability"
    );
}

/// Test-only registry with mirror copies of the five approved rules activated
/// under test-only IDs. The official registry is never mutated.
fn active_rule_registry(limits: &DetectionLimits) -> RuleRegistry {
    let rules: Vec<RuleSpec> = approved_rule_specs()
        .into_iter()
        .zip(MIRROR_IDS)
        .map(|(rule, mirror_id)| {
            RuleSpec::new(
                RuleId::new(mirror_id),
                rule.rule_version(),
                rule.name(),
                rule.description(),
                rule.category(),
                rule.supported_formats().to_vec(),
                rule.required_features().to_vec(),
                rule.condition().clone(),
                rule.severity(),
                rule.finding_class(),
                RuleStatus::Active,
                rule.provenance().clone(),
                rule.compatibility().clone(),
            )
        })
        .collect();
    RuleRegistry::custom(rules, &FeatureCatalog::mvp(), limits).expect("valid mirror test registry")
}

fn finding<'a>(outcome: &'a EvaluationOutcome, rule_id: &str) -> &'a DetectionFinding {
    outcome
        .findings()
        .iter()
        .find(|f| f.rule_id().as_str() == rule_id)
        .unwrap_or_else(|| {
            let available: Vec<&str> = outcome
                .findings()
                .iter()
                .map(|f| f.rule_id().as_str())
                .collect();
            panic!(
                "finding for {rule_id} not found; status={} available={available:?}",
                outcome.status().as_str()
            )
        })
}

// ---------------------------------------------------------------------------
// artifact.format
// ---------------------------------------------------------------------------

#[test]
fn artifact_format_present_for_each_supported_format() {
    let pe = extract(&pe_analysis(0x1000, 0x1000, 0x200, vec![], vec![]));
    is_present(
        &pe,
        "artifact.format",
        &layertrace_detection::FeatureValue::Enum("PE".to_string()),
    );

    let elf = extract(&elf_analysis(3, vec![], vec![]));
    is_present(
        &elf,
        "artifact.format",
        &layertrace_detection::FeatureValue::Enum("ELF".to_string()),
    );

    let macho = extract(&macho_analysis(10, 0, false));
    is_present(
        &macho,
        "artifact.format",
        &layertrace_detection::FeatureValue::Enum("MACH_O".to_string()),
    );

    let mut none = BinaryAnalysis::new(SHA.to_string());
    none.format = BinaryFormat::None;
    let ctx = extract(&none);
    is_unknown(
        &ctx,
        "artifact.format",
        layertrace_detection::AvailabilityReason::UnsupportedFormat,
    );
}

// ---------------------------------------------------------------------------
// Rule 1: binary.parser_diagnostic_codes
// ---------------------------------------------------------------------------

#[test]
fn rule1_parser_diagnostic_codes_present_and_unknown() {
    // PE with an out-of-bounds section diagnostic: codes observed.
    let pe = pe_analysis(
        0x1000,
        0x1000,
        0x200,
        vec![section(
            ".text", 0x1000, 0x400, 0x200, 0x400, true, false, true,
        )],
        vec![diag("PE_SECTION_OUT_OF_BOUNDS")],
    );
    let ctx = extract(&pe);
    let codes = observation(&ctx, "binary.parser_diagnostic_codes");
    assert!(matches!(
        codes.availability(),
        layertrace_detection::FeatureAvailability::Present(_)
    ));

    // PE recognized but header parse failed (pe == None): UNKNOWN(HeaderUnparsed).
    let mut broken = BinaryAnalysis::new(SHA.to_string());
    broken.format = BinaryFormat::Pe;
    broken.pe = None;
    let ctx = extract(&broken);
    is_unknown(
        &ctx,
        "binary.parser_diagnostic_codes",
        layertrace_detection::AvailabilityReason::HeaderUnparsed,
    );
}

#[test]
fn rule1_matches_only_on_observed_oob_diagnostic() {
    let limits = DetectionLimits::provisional_default();
    let registry = active_rule_registry(&limits);

    // Positive: PE with PE_SECTION_OUT_OF_BOUNDS -> MATCH.
    let pe_oob = pe_analysis(
        0x1000,
        0x1000,
        0x200,
        vec![section(
            ".text", 0x1000, 0x400, 0x200, 0x400, true, false, true,
        )],
        vec![diag("PE_SECTION_OUT_OF_BOUNDS")],
    );
    let outcome = evaluate(&registry, &extract(&pe_oob), &limits, &mut NeverDeadline);
    assert_eq!(finding(&outcome, MIRROR_R1).status(), FindingStatus::Match);

    // Negative: PE parsed, no OOB diagnostic -> NO_MATCH (not observed).
    let pe_clean = pe_analysis(
        0x1000,
        0x1000,
        0x200,
        vec![section(
            ".text", 0x1000, 0x400, 0x200, 0x400, true, false, true,
        )],
        vec![],
    );
    let outcome = evaluate(&registry, &extract(&pe_clean), &limits, &mut NeverDeadline);
    assert_eq!(
        finding(&outcome, MIRROR_R1).status(),
        FindingStatus::NoMatch
    );

    // Unsupported format: ELF artifact -> Rule1 still applies (PE/ELF), but a
    // Mach-O artifact is NOT_APPLICABLE for Rule1.
    let macho = macho_analysis(10, 0, false);
    let outcome = evaluate(&registry, &extract(&macho), &limits, &mut NeverDeadline);
    assert_eq!(
        finding(&outcome, MIRROR_R1).status(),
        FindingStatus::NotApplicable
    );
}

// ---------------------------------------------------------------------------
// Rule 2: pe.alignment_relation_inconsistent
// ---------------------------------------------------------------------------

#[test]
fn rule2_alignment_relation_truth_table() {
    // file > section -> inconsistent (true)
    let ctx = extract(&pe_analysis(0x1000, 0x1000, 0x2000, vec![], vec![]));
    is_present(
        &ctx,
        "pe.alignment_relation_inconsistent",
        &layertrace_detection::FeatureValue::Bool(true),
    );

    // section < 0x1000 and file != section -> inconsistent (true)
    let ctx = extract(&pe_analysis(0x1000, 0x200, 0x1000, vec![], vec![]));
    is_present(
        &ctx,
        "pe.alignment_relation_inconsistent",
        &layertrace_detection::FeatureValue::Bool(true),
    );

    // equal small alignment (0x200/0x200) -> consistent (false)
    let ctx = extract(&pe_analysis(0x1000, 0x200, 0x200, vec![], vec![]));
    is_present(
        &ctx,
        "pe.alignment_relation_inconsistent",
        &layertrace_detection::FeatureValue::Bool(false),
    );

    // section >= 0x1000 and file <= section -> consistent (false)
    let ctx = extract(&pe_analysis(0x1000, 0x1000, 0x1000, vec![], vec![]));
    is_present(
        &ctx,
        "pe.alignment_relation_inconsistent",
        &layertrace_detection::FeatureValue::Bool(false),
    );

    // zero alignment -> UNKNOWN(SilentPartialCap), never true
    let ctx = extract(&pe_analysis(0x1000, 0, 0x200, vec![], vec![]));
    is_unknown(
        &ctx,
        "pe.alignment_relation_inconsistent",
        layertrace_detection::AvailabilityReason::SilentPartialCap,
    );
    is_unknown(
        &ctx,
        "pe.section_alignment",
        layertrace_detection::AvailabilityReason::SilentPartialCap,
    );
}

#[test]
fn rule2_match_and_indeterminate() {
    let limits = DetectionLimits::provisional_default();
    let registry = active_rule_registry(&limits);

    // MATCH: PE with file > section.
    let pe = pe_analysis(0x1000, 0x1000, 0x2000, vec![], vec![]);
    let outcome = evaluate(&registry, &extract(&pe), &limits, &mut NeverDeadline);
    assert_eq!(finding(&outcome, MIRROR_R2).status(), FindingStatus::Match);

    // INDETERMINATE: zero alignment -> feature UNKNOWN.
    let pe_zero = pe_analysis(0x1000, 0, 0x200, vec![], vec![]);
    let outcome = evaluate(&registry, &extract(&pe_zero), &limits, &mut NeverDeadline);
    assert_eq!(
        finding(&outcome, MIRROR_R2).status(),
        FindingStatus::Indeterminate
    );

    // NOT_APPLICABLE: ELF artifact.
    let elf = elf_analysis(3, vec![], vec![]);
    let outcome = evaluate(&registry, &extract(&elf), &limits, &mut NeverDeadline);
    assert_eq!(
        finding(&outcome, MIRROR_R2).status(),
        FindingStatus::NotApplicable
    );
}

// ---------------------------------------------------------------------------
// Rule 3: pe.entry_point_in_parsed_sections
// ---------------------------------------------------------------------------

#[test]
fn rule3_entry_point_status_enum() {
    let text = section(".text", 0x1000, 0x400, 0x200, 0x400, true, false, true);

    // OUTSIDE: entry 0x9000 beyond the single section span [0x1000,0x1400).
    let ctx = extract(&pe_analysis(
        0x9000,
        0x1000,
        0x200,
        vec![text.clone()],
        vec![],
    ));
    is_present(
        &ctx,
        "pe.entry_point_in_parsed_sections",
        &layertrace_detection::FeatureValue::Enum("OUTSIDE".to_string()),
    );

    // INSIDE: entry 0x1200 within span.
    let ctx = extract(&pe_analysis(
        0x1200,
        0x1000,
        0x200,
        vec![text.clone()],
        vec![],
    ));
    is_present(
        &ctx,
        "pe.entry_point_in_parsed_sections",
        &layertrace_detection::FeatureValue::Enum("INSIDE".to_string()),
    );

    // NO_ENTRY_POINT: entry 0.
    let ctx = extract(&pe_analysis(0, 0x1000, 0x200, vec![text.clone()], vec![]));
    is_present(
        &ctx,
        "pe.entry_point_in_parsed_sections",
        &layertrace_detection::FeatureValue::Enum("NO_ENTRY_POINT".to_string()),
    );

    // UNKNOWN: incomplete sections (parsed != declared).
    let mut incomplete = pe_analysis(0x9000, 0x1000, 0x200, vec![text.clone()], vec![]);
    incomplete.pe.as_mut().unwrap().number_of_sections = 2; // declared 2, parsed 1
    let ctx = extract(&incomplete);
    is_unknown(
        &ctx,
        "pe.entry_point_in_parsed_sections",
        layertrace_detection::AvailabilityReason::ParserTruncated,
    );
}

#[test]
fn rule3_match_on_outside_with_complete_sections() {
    let limits = DetectionLimits::provisional_default();
    let registry = active_rule_registry(&limits);
    let text = section(".text", 0x1000, 0x400, 0x200, 0x400, true, false, true);

    // MATCH: entry outside fully parsed sections.
    let pe = pe_analysis(0x9000, 0x1000, 0x200, vec![text.clone()], vec![]);
    let outcome = evaluate(&registry, &extract(&pe), &limits, &mut NeverDeadline);
    assert_eq!(finding(&outcome, MIRROR_R3).status(), FindingStatus::Match);

    // NO_MATCH: entry inside.
    let pe = pe_analysis(0x1200, 0x1000, 0x200, vec![text], vec![]);
    let outcome = evaluate(&registry, &extract(&pe), &limits, &mut NeverDeadline);
    assert_eq!(
        finding(&outcome, MIRROR_R3).status(),
        FindingStatus::NoMatch
    );
}

// ---------------------------------------------------------------------------
// Rule 4: binary.sections.rwx_descriptors
// ---------------------------------------------------------------------------

#[test]
fn rule4_rwx_descriptors_complete_and_unknown() {
    let rwx = section(".rwx", 0x1000, 0x400, 0x200, 0x400, true, true, true);
    let text = section(".text", 0x2000, 0x400, 0x600, 0x400, true, false, true);

    // Complete sections with one RWX -> PRESENT(set with 1 descriptor).
    let ctx = extract(&pe_analysis(
        0x1000,
        0x1000,
        0x200,
        vec![text.clone(), rwx.clone()],
        vec![],
    ));
    let obs = observation(&ctx, "binary.sections.rwx_descriptors");
    if let layertrace_detection::FeatureAvailability::Present(
        layertrace_detection::FeatureValue::StringSet(set),
    ) = obs.availability()
    {
        assert_eq!(set.len(), 1, "exactly one RWX descriptor");
        assert!(set.iter().next().unwrap().starts_with(".rwx"));
    } else {
        panic!("expected PRESENT StringSet");
    }

    // Complete sections, no RWX -> PRESENT(empty set).
    let ctx = extract(&pe_analysis(0x1000, 0x1000, 0x200, vec![text], vec![]));
    let obs = observation(&ctx, "binary.sections.rwx_descriptors");
    assert!(matches!(
        obs.availability(),
        layertrace_detection::FeatureAvailability::Present(
            layertrace_detection::FeatureValue::StringSet(s)
        ) if s.is_empty()
    ));

    // Incomplete sections -> UNKNOWN.
    let mut incomplete = pe_analysis(0x1000, 0x1000, 0x200, vec![rwx], vec![]);
    incomplete.pe.as_mut().unwrap().number_of_sections = 2;
    let ctx = extract(&incomplete);
    is_unknown(
        &ctx,
        "binary.sections.rwx_descriptors",
        layertrace_detection::AvailabilityReason::ParserTruncated,
    );
}

#[test]
fn rule4_match_on_rwx_and_elf() {
    let limits = DetectionLimits::provisional_default();
    let registry = active_rule_registry(&limits);
    let rwx = section(".rwx", 0x1000, 0x400, 0x200, 0x400, true, true, true);

    // PE MATCH.
    let pe = pe_analysis(0x1000, 0x1000, 0x200, vec![rwx.clone()], vec![]);
    let outcome = evaluate(&registry, &extract(&pe), &limits, &mut NeverDeadline);
    assert_eq!(finding(&outcome, MIRROR_R4).status(), FindingStatus::Match);

    // ELF MATCH (section_header_count 2 -> 1 parsed non-null section).
    let elf = elf_analysis(2, vec![rwx], vec![]);
    let outcome = evaluate(&registry, &extract(&elf), &limits, &mut NeverDeadline);
    assert_eq!(finding(&outcome, MIRROR_R4).status(), FindingStatus::Match);

    // Mach-O NOT_APPLICABLE for Rule4.
    let macho = macho_analysis(10, 0, false);
    let outcome = evaluate(&registry, &extract(&macho), &limits, &mut NeverDeadline);
    assert_eq!(
        finding(&outcome, MIRROR_R4).status(),
        FindingStatus::NotApplicable
    );
}

// ---------------------------------------------------------------------------
// Rule 5: macho.encrypted
// ---------------------------------------------------------------------------

#[test]
fn rule5_macho_encrypted_truth_table() {
    // encrypted true -> PRESENT(true)
    let ctx = extract(&macho_analysis(10, 0, true));
    is_present(
        &ctx,
        "macho.encrypted",
        &layertrace_detection::FeatureValue::Bool(true),
    );

    // encrypted false + complete load commands + thin -> PRESENT(false)
    let ctx = extract(&macho_analysis(10, 0, false));
    is_present(
        &ctx,
        "macho.encrypted",
        &layertrace_detection::FeatureValue::Bool(false),
    );

    // encrypted false + incomplete load commands -> UNKNOWN(ParserTruncated)
    let mut incomplete = macho_analysis(10, 0, false);
    incomplete.diagnostics = vec![diag("MACHO_TRUNCATED")];
    let ctx = extract(&incomplete);
    is_unknown(
        &ctx,
        "macho.encrypted",
        layertrace_detection::AvailabilityReason::ParserTruncated,
    );

    // encrypted false + multi-slice fat -> UNKNOWN(SilentPartialCap)
    let ctx = extract(&macho_analysis(10, 2, false));
    is_unknown(
        &ctx,
        "macho.encrypted",
        layertrace_detection::AvailabilityReason::SilentPartialCap,
    );
}

#[test]
fn rule5_match_on_encrypted_macho() {
    let limits = DetectionLimits::provisional_default();
    let registry = active_rule_registry(&limits);

    // MATCH: encrypted Mach-O.
    let macho = macho_analysis(10, 0, true);
    let outcome = evaluate(&registry, &extract(&macho), &limits, &mut NeverDeadline);
    assert_eq!(finding(&outcome, MIRROR_R5).status(), FindingStatus::Match);

    // NO_MATCH: complete thin Mach-O without encryption.
    let macho = macho_analysis(10, 0, false);
    let outcome = evaluate(&registry, &extract(&macho), &limits, &mut NeverDeadline);
    assert_eq!(
        finding(&outcome, MIRROR_R5).status(),
        FindingStatus::NoMatch
    );

    // NOT_APPLICABLE: PE artifact.
    let pe = pe_analysis(0x1000, 0x1000, 0x200, vec![], vec![]);
    let outcome = evaluate(&registry, &extract(&pe), &limits, &mut NeverDeadline);
    assert_eq!(
        finding(&outcome, MIRROR_R5).status(),
        FindingStatus::NotApplicable
    );
}

// ---------------------------------------------------------------------------
// Determinism + official registry invariant
// ---------------------------------------------------------------------------

#[test]
fn extraction_is_deterministic_and_official_registry_unchanged() {
    let pe = pe_analysis(
        0x1000,
        0x1000,
        0x200,
        vec![section(
            ".text", 0x1000, 0x400, 0x200, 0x400, true, false, true,
        )],
        vec![],
    );
    let first = extract(&pe);
    let second = extract(&pe);
    assert_eq!(first, second, "extraction is deterministic");

    // The official registry remains pending/zero-active despite the test-only
    // activated registry used above.
    let limits = DetectionLimits::provisional_default();
    let official = RuleRegistry::approved(&limits).expect("approved registry");
    assert_eq!(official.active_rule_count(), 0);
    assert_eq!(official.len(), 5);
    let outcome = evaluate(&official, &extract(&pe), &limits, &mut NeverDeadline);
    assert_eq!(outcome.status().as_str(), "FAILED");
    assert_eq!(outcome.not_evaluated().len(), 5);
}

// ---------------------------------------------------------------------------
// End-to-end: real parser output through analyze()
// ---------------------------------------------------------------------------

#[test]
fn end_to_end_minimal_pe_extracts_and_evaluates() {
    let bytes = minimal_pe();
    let sha = layertrace_core::sha256_hex(&bytes);
    let limits = layertrace_core::AnalysisLimits::default();
    let analysis = layertrace_binary_analysis::analyze(&bytes, &sha, &limits);
    assert_eq!(analysis.format, BinaryFormat::Pe);

    let context = extract(&analysis);
    // artifact.format is PE and the minimal PE has consistent alignment.
    is_present(
        &context,
        "artifact.format",
        &layertrace_detection::FeatureValue::Enum("PE".to_string()),
    );
    // minimal_pe uses section_alignment 0x1000 / file_alignment 0x200 ->
    // section >= 0x1000 and file <= section -> consistent (false).
    is_present(
        &context,
        "pe.alignment_relation_inconsistent",
        &layertrace_detection::FeatureValue::Bool(false),
    );

    let det_limits = DetectionLimits::provisional_default();
    let registry = active_rule_registry(&det_limits);
    let outcome = evaluate(&registry, &context, &det_limits, &mut NeverDeadline);
    assert_eq!(
        finding(&outcome, MIRROR_R2).status(),
        FindingStatus::NoMatch
    );
}

/// Minimal but structurally valid PE32 image with one section (mirrors the
/// binary-analysis parser test fixture).
fn minimal_pe() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x600];
    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes());
    bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    bytes[0x88..0x8C].copy_from_slice(&0x5F00_0000u32.to_le_bytes());
    bytes[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes());
    bytes[0x96..0x98].copy_from_slice(&0x0102u16.to_le_bytes());
    let optional = 0x98;
    bytes[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
    bytes[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[optional + 28..optional + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes());
    bytes[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes());
    bytes[optional + 92..optional + 96].copy_from_slice(&16u32.to_le_bytes());
    let section = optional + 0xE0;
    bytes[section..section + 5].copy_from_slice(b".text");
    bytes[section + 8..section + 12].copy_from_slice(&0x400u32.to_le_bytes());
    bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[section + 16..section + 20].copy_from_slice(&0x400u32.to_le_bytes());
    bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    for (index, byte) in bytes[0x200..0x600].iter_mut().enumerate() {
        *byte = index as u8;
    }
    bytes
}
