//! Phase 2 — deterministic feature extraction from an existing
//! [`BinaryAnalysis`] into a bounded [`FeatureContext`], following the frozen
//! `V040_FEATURE_CONTRACT.csv`.
//!
//! This module is the bridge between the static parsers in
//! `layertrace-binary-analysis` and the detection evaluator. It never invents
//! parser capabilities, never turns an `UNKNOWN` into a definite `FALSE`, and
//! never emits a malware/safe verdict; it only records observable feature
//! values with conservative availability and provenance.
//!
//! # Availability-reason mapping
//!
//! The frozen feature contract names feature-specific reasons (for example
//! `PE_ALIGNMENT_ZERO_OR_DEFAULT`, `SECTION_DATA_INCOMPLETE`,
//! `MACHO_FAT_SLICE_SCOPE`). The detection crate exposes a closed nine-reason
//! [`AvailabilityReason`] enum, so extraction maps each contract reason onto
//! the closest conservative closed-enum reason:
//!
//! | Contract reason | Closed-enum reason |
//! |---|---|
//! | `FORMAT_HEADER_UNPARSED` / `MACHO_BAD_MAGIC` | `HeaderUnparsed` |
//! | `PARSER_LIMIT_REACHED` / `MACHO_LOAD_COMMAND_LIMIT` | `ParserLimitReached` |
//! | `PARSER_TRUNCATED` / `SECTION_DATA_INCOMPLETE` / `MACHO_LOAD_COMMANDS_INCOMPLETE` / `MACHO_BAD_LOAD_COMMAND` | `ParserTruncated` |
//! | `PE_ALIGNMENT_ZERO_OR_DEFAULT` / `MACHO_FAT_SLICE_SCOPE` | `SilentPartialCap` |
//! | non-applicable artifact format | `UnsupportedFormat` |
//!
//! Every mapping is conservative: it only ever produces `UNKNOWN`, never a
//! definite value, so missing/incomplete parser data can never be mistaken for
//! evidence of an in-bounds or consistent structure.
//!
//! # Scope
//!
//! Only features applicable to the artifact's format are inserted. Rules are
//! gated on `artifact.format` by the evaluator, so out-of-scope features are
//! never queried; omitting them is safe and keeps the context bounded. The
//! five approved MVP rules remain non-active in the official registry — this
//! module supplies extracted features, it does not activate any rule.

use std::collections::BTreeSet;

use layertrace_binary_analysis::{BinaryAnalysis, BinaryFormat};

use crate::error::DetectionError;
use crate::feature::{
    AvailabilityReason, FeatureAvailability, FeatureContext, FeatureKey, FeatureObservation,
    FeatureProvenance, FeatureSourceLayer, FeatureValue, MVP_SOURCE_COMPONENT,
    ObservationCompleteness, ObservationKind, ParserProvenanceStatus,
};
use crate::DETECTION_FEATURE_MODEL_VERSION;

/// Tool version recorded in feature provenance (the analysis toolchain).
const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// PE declared-section cap enforced by the parser (`PE_SECTION_LIMIT`).
const PE_MAX_SECTIONS: u32 = 256;
/// ELF section-header cap enforced by the parser (`ELF_SECTION_LIMIT`).
const ELF_MAX_SECTIONS: u32 = 256;
/// Mach-O load-command cap enforced by the parser (`MACHO_LOAD_COMMAND_LIMIT`).
const MACHO_MAX_LOAD_COMMANDS: u32 = 512;
/// PE specification page size (0x1000); a constant, not a statistical
/// threshold, used only by the alignment-relationship derivation.
const PE_PAGE_SIZE: u32 = 0x1000;

/// Extract the frozen MVP feature set from a completed [`BinaryAnalysis`].
///
/// Returns a bounded [`FeatureContext`] keyed by the artifact SHA-256. Only
/// features applicable to `analysis.format` are inserted; the evaluator gates
/// rules on `artifact.format`, so out-of-scope features are never queried.
///
/// # Errors
///
/// Propagates [`DetectionError`] if the artifact SHA-256 is invalid or an
/// observation would exceed the bounded context/payload limits. Extraction
/// itself never panics on malformed parser output.
pub fn extract_feature_context(
    analysis: &BinaryAnalysis,
) -> Result<FeatureContext, DetectionError> {
    let mut context = FeatureContext::new(analysis.artifact_sha256.as_str())?;
    match analysis.format {
        BinaryFormat::Pe => extract_pe(&mut context, analysis)?,
        BinaryFormat::Elf => extract_elf(&mut context, analysis)?,
        BinaryFormat::MachO => extract_macho(&mut context, analysis)?,
        BinaryFormat::None => {
            // Unrecognized/non-binary artifact: only the format identity is
            // recorded, as UNKNOWN. Rules are NOT_APPLICABLE by format scope.
            put(
                &mut context,
                "artifact.format",
                FeatureAvailability::Unknown(AvailabilityReason::UnsupportedFormat),
                None,
            )?;
            put(
                &mut context,
                "artifact.sha256",
                FeatureAvailability::Present(FeatureValue::String(
                    analysis.artifact_sha256.clone(),
                )),
                None,
            )?;
        }
    }
    Ok(context)
}

fn parser_name(format: BinaryFormat) -> Option<&'static str> {
    match format {
        BinaryFormat::Pe => Some("pe"),
        BinaryFormat::Elf => Some("elf"),
        BinaryFormat::MachO => Some("macho"),
        BinaryFormat::None => None,
    }
}

fn format_label(format: BinaryFormat) -> &'static str {
    match format {
        BinaryFormat::Pe => "PE",
        BinaryFormat::Elf => "ELF",
        BinaryFormat::MachO => "MACH_O",
        BinaryFormat::None => "NONE",
    }
}

fn provenance(
    analysis: &BinaryAnalysis,
    kind: ObservationKind,
    transformation: Option<&str>,
) -> Result<FeatureProvenance, DetectionError> {
    FeatureProvenance::new(
        analysis.artifact_sha256.as_str(),
        MVP_SOURCE_COMPONENT,
        Some(analysis.format),
        parser_name(analysis.format).map(str::to_string),
        TOOL_VERSION,
        ParserProvenanceStatus::NotIndependentlyVersioned,
        DETECTION_FEATURE_MODEL_VERSION,
        FeatureSourceLayer::RootBinaryAnalysis,
        kind,
        transformation.map(|value| value.to_string()),
        true,
    )
}

fn put(
    context: &mut FeatureContext,
    key: &str,
    availability: FeatureAvailability,
    provenance: Option<FeatureProvenance>,
) -> Result<(), DetectionError> {
    context.insert_observation(FeatureObservation::new(
        FeatureKey::new(key),
        availability,
        ObservationCompleteness::Complete,
        provenance,
    ))
}

fn present(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    key: &str,
    value: FeatureValue,
    kind: ObservationKind,
    transformation: Option<&str>,
) -> Result<(), DetectionError> {
    let provenance = provenance(analysis, kind, transformation)?;
    put(
        context,
        key,
        FeatureAvailability::Present(value),
        Some(provenance),
    )
}

fn unknown(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    key: &str,
    reason: AvailabilityReason,
    kind: ObservationKind,
    transformation: Option<&str>,
) -> Result<(), DetectionError> {
    let provenance = provenance(analysis, kind, transformation)?;
    put(
        context,
        key,
        FeatureAvailability::Unknown(reason),
        Some(provenance),
    )
}

fn diagnostic_codes(analysis: &BinaryAnalysis) -> BTreeSet<String> {
    analysis
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect()
}

fn has_code(analysis: &BinaryAnalysis, code: &str) -> bool {
    analysis.diagnostics.iter().any(|d| d.code == code)
}

// ---------------------------------------------------------------------------
// PE
// ---------------------------------------------------------------------------

fn extract_pe(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
) -> Result<(), DetectionError> {
    // artifact.format + artifact.sha256
    present(
        context,
        analysis,
        "artifact.format",
        FeatureValue::Enum(format_label(BinaryFormat::Pe).to_string()),
        ObservationKind::Parsed,
        None,
    )?;
    present(
        context,
        analysis,
        "artifact.sha256",
        FeatureValue::String(analysis.artifact_sha256.clone()),
        ObservationKind::Parsed,
        None,
    )?;

    // binary.parser_diagnostic_codes
    extract_diagnostic_codes(context, analysis, analysis.pe.is_some())?;

    // PE source-only alignment fields + derived relationship.
    let pe = analysis.pe.as_ref();
    let section_alignment = pe.map(|pe| pe.section_alignment);
    let file_alignment = pe.map(|pe| pe.file_alignment);
    extract_alignment(context, analysis, section_alignment, file_alignment)?;
    extract_alignment_relation(context, analysis, section_alignment, file_alignment)?;

    // PE entry-point RVA + derived in-section status.
    let entry_point_rva = pe.map(|pe| pe.entry_point_rva);
    extract_entry_point_rva(context, analysis, entry_point_rva)?;
    let sections_complete = pe_sections_completeness(analysis);
    extract_pe_sections_complete(context, analysis, sections_complete)?;
    extract_entry_point_status(
        context,
        analysis,
        entry_point_rva,
        sections_complete,
    )?;

    // PE/ELF section completeness + RWX descriptors.
    extract_binary_sections_complete(context, analysis, sections_complete)?;
    extract_rwx_descriptors(context, analysis, sections_complete)?;
    Ok(())
}

fn extract_alignment(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    section_alignment: Option<u32>,
    file_alignment: Option<u32>,
) -> Result<(), DetectionError> {
    match section_alignment {
        None => {
            unknown(
                context,
                analysis,
                "pe.section_alignment",
                AvailabilityReason::HeaderUnparsed,
                ObservationKind::Parsed,
                None,
            )?;
        }
        Some(0) => {
            // Parser uses unwrap_or(0) with no presence bit: a zero alignment
            // is a silent default, never evidence of inconsistency.
            unknown(
                context,
                analysis,
                "pe.section_alignment",
                AvailabilityReason::SilentPartialCap,
                ObservationKind::Parsed,
                None,
            )?;
        }
        Some(value) => {
            present(
                context,
                analysis,
                "pe.section_alignment",
                FeatureValue::UInt(u64::from(value)),
                ObservationKind::Parsed,
                None,
            )?;
        }
    }
    match file_alignment {
        None => {
            unknown(
                context,
                analysis,
                "pe.file_alignment",
                AvailabilityReason::HeaderUnparsed,
                ObservationKind::Parsed,
                None,
            )?;
        }
        Some(0) => {
            unknown(
                context,
                analysis,
                "pe.file_alignment",
                AvailabilityReason::SilentPartialCap,
                ObservationKind::Parsed,
                None,
            )?;
        }
        Some(value) => {
            present(
                context,
                analysis,
                "pe.file_alignment",
                FeatureValue::UInt(u64::from(value)),
                ObservationKind::Parsed,
                None,
            )?;
        }
    }
    Ok(())
}

fn extract_alignment_relation(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    section_alignment: Option<u32>,
    file_alignment: Option<u32>,
) -> Result<(), DetectionError> {
    let inconsistent = match (section_alignment, file_alignment) {
        (Some(section), Some(file)) if section != 0 && file != 0 => {
            Some(file > section || (section < PE_PAGE_SIZE && file != section))
        }
        _ => None,
    };
    match inconsistent {
        None => {
            let reason = if section_alignment.is_none() || file_alignment.is_none() {
                AvailabilityReason::HeaderUnparsed
            } else {
                AvailabilityReason::SilentPartialCap
            };
            unknown(
                context,
                analysis,
                "pe.alignment_relation_inconsistent",
                reason,
                ObservationKind::Derived,
                Some("pe_alignment_relation_v1"),
            )
        }
        Some(value) => present(
            context,
            analysis,
            "pe.alignment_relation_inconsistent",
            FeatureValue::Bool(value),
            ObservationKind::Derived,
            Some("pe_alignment_relation_v1"),
        ),
    }
}

fn extract_entry_point_rva(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    entry_point_rva: Option<u32>,
) -> Result<(), DetectionError> {
    let unavailable = entry_point_rva.is_none()
        || has_code(analysis, "PE_TRUNCATED")
        || has_code(analysis, "PE_BAD_OPTIONAL_HEADER");
    match entry_point_rva {
        Some(_) if !unavailable => present(
            context,
            analysis,
            "pe.entry_point_rva",
            FeatureValue::UInt(u64::from(entry_point_rva.expect("checked"))),
            ObservationKind::Parsed,
            None,
        ),
        Some(_) => {
            let reason = if has_code(analysis, "PE_TRUNCATED") {
                AvailabilityReason::ParserTruncated
            } else {
                AvailabilityReason::HeaderUnparsed
            };
            unknown(
                context,
                analysis,
                "pe.entry_point_rva",
                reason,
                ObservationKind::Parsed,
                None,
            )
        }
        None => unknown(
            context,
            analysis,
            "pe.entry_point_rva",
            AvailabilityReason::HeaderUnparsed,
            ObservationKind::Parsed,
            None,
        ),
    }
}

fn extract_pe_sections_complete(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    completeness: Option<AvailabilityReason>,
) -> Result<(), DetectionError> {
    // BoolProof feature: never PRESENT(false); either proven complete or UNKNOWN.
    match completeness {
        None => present(
            context,
            analysis,
            "pe.sections.parsed_complete",
            FeatureValue::Bool(true),
            ObservationKind::Derived,
            Some("pe_section_completeness_v1"),
        ),
        Some(reason) => unknown(
            context,
            analysis,
            "pe.sections.parsed_complete",
            reason,
            ObservationKind::Derived,
            Some("pe_section_completeness_v1"),
        ),
    }
}

fn extract_entry_point_status(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    entry_point_rva: Option<u32>,
    sections_complete: Option<AvailabilityReason>,
) -> Result<(), DetectionError> {
    let rva_unavailable = entry_point_rva.is_none()
        || has_code(analysis, "PE_TRUNCATED")
        || has_code(analysis, "PE_BAD_OPTIONAL_HEADER");
    let status = match (entry_point_rva, sections_complete) {
        (Some(rva), None) if !rva_unavailable => {
            if rva == 0 {
                Some("NO_ENTRY_POINT")
            } else if entry_point_in_sections(analysis, rva) {
                Some("INSIDE")
            } else {
                Some("OUTSIDE")
            }
        }
        _ => None,
    };
    match status {
        Some(label) => present(
            context,
            analysis,
            "pe.entry_point_in_parsed_sections",
            FeatureValue::Enum(label.to_string()),
            ObservationKind::Derived,
            Some("pe_entry_point_section_status_v1"),
        ),
        None => {
            let reason = if entry_point_rva.is_none() || rva_unavailable {
                if has_code(analysis, "PE_TRUNCATED") {
                    AvailabilityReason::ParserTruncated
                } else {
                    AvailabilityReason::HeaderUnparsed
                }
            } else {
                sections_complete.expect("incomplete sections carry a reason")
            };
            unknown(
                context,
                analysis,
                "pe.entry_point_in_parsed_sections",
                reason,
                ObservationKind::Derived,
                Some("pe_entry_point_section_status_v1"),
            )
        }
    }
}

fn entry_point_in_sections(analysis: &BinaryAnalysis, entry_rva: u32) -> bool {
    let entry = u64::from(entry_rva);
    analysis.sections.iter().any(|section| {
        let start = section.virtual_address;
        let span = section.virtual_size.max(section.file_size);
        entry >= start && entry < start.saturating_add(span)
    })
}

// ---------------------------------------------------------------------------
// ELF
// ---------------------------------------------------------------------------

fn extract_elf(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
) -> Result<(), DetectionError> {
    present(
        context,
        analysis,
        "artifact.format",
        FeatureValue::Enum(format_label(BinaryFormat::Elf).to_string()),
        ObservationKind::Parsed,
        None,
    )?;
    present(
        context,
        analysis,
        "artifact.sha256",
        FeatureValue::String(analysis.artifact_sha256.clone()),
        ObservationKind::Parsed,
        None,
    )?;
    extract_diagnostic_codes(context, analysis, analysis.elf.is_some())?;
    let completeness = elf_sections_completeness(analysis);
    extract_binary_sections_complete(context, analysis, completeness)?;
    extract_rwx_descriptors(context, analysis, completeness)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Mach-O
// ---------------------------------------------------------------------------

fn extract_macho(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
) -> Result<(), DetectionError> {
    present(
        context,
        analysis,
        "artifact.format",
        FeatureValue::Enum(format_label(BinaryFormat::MachO).to_string()),
        ObservationKind::Parsed,
        None,
    )?;
    present(
        context,
        analysis,
        "artifact.sha256",
        FeatureValue::String(analysis.artifact_sha256.clone()),
        ObservationKind::Parsed,
        None,
    )?;
    let load_complete = macho_load_commands_complete(analysis);
    extract_macho_load_commands_complete(context, analysis, load_complete)?;
    extract_macho_encrypted(context, analysis, load_complete)?;
    Ok(())
}

fn extract_macho_load_commands_complete(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    completeness: Option<AvailabilityReason>,
) -> Result<(), DetectionError> {
    match completeness {
        None => present(
            context,
            analysis,
            "macho.load_commands_complete",
            FeatureValue::Bool(true),
            ObservationKind::Derived,
            Some("macho_load_command_completeness_v1"),
        ),
        Some(reason) => unknown(
            context,
            analysis,
            "macho.load_commands_complete",
            reason,
            ObservationKind::Derived,
            Some("macho_load_command_completeness_v1"),
        ),
    }
}

fn extract_macho_encrypted(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    load_complete: Option<AvailabilityReason>,
) -> Result<(), DetectionError> {
    let Some(macho) = analysis.macho.as_ref() else {
        return unknown(
            context,
            analysis,
            "macho.encrypted",
            AvailabilityReason::HeaderUnparsed,
            ObservationKind::Derived,
            Some("macho_encryption_flag_v1"),
        );
    };
    // A positive cryptid observation is confirmed even if a later command scan
    // was truncated; only a negative observation requires a complete scan.
    let value = if macho.encrypted {
        Some(true)
    } else if load_complete.is_some() {
        // Incomplete scan: cannot confirm absence.
        None
    } else if macho.fat_architectures.len() > 1 {
        // Only the first fat slice is analyzed; absence is not global proof.
        None
    } else {
        Some(false)
    };
    match value {
        Some(encrypted) => present(
            context,
            analysis,
            "macho.encrypted",
            FeatureValue::Bool(encrypted),
            ObservationKind::Derived,
            Some("macho_encryption_flag_v1"),
        ),
        None => {
            let reason = if load_complete.is_some() {
                AvailabilityReason::ParserTruncated
            } else {
                AvailabilityReason::SilentPartialCap
            };
            unknown(
                context,
                analysis,
                "macho.encrypted",
                reason,
                ObservationKind::Derived,
                Some("macho_encryption_flag_v1"),
            )
        }
    }
}

// ---------------------------------------------------------------------------
// Shared PE/ELF features
// ---------------------------------------------------------------------------

fn extract_diagnostic_codes(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    header_parsed: bool,
) -> Result<(), DetectionError> {
    if !header_parsed {
        return unknown(
            context,
            analysis,
            "binary.parser_diagnostic_codes",
            AvailabilityReason::HeaderUnparsed,
            ObservationKind::Parsed,
            None,
        );
    }
    let codes = diagnostic_codes(analysis);
    present(
        context,
        analysis,
        "binary.parser_diagnostic_codes",
        FeatureValue::StringSet(codes),
        ObservationKind::Parsed,
        None,
    )
}

fn extract_binary_sections_complete(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    completeness: Option<AvailabilityReason>,
) -> Result<(), DetectionError> {
    match completeness {
        None => present(
            context,
            analysis,
            "binary.sections.parse_complete",
            FeatureValue::Bool(true),
            ObservationKind::Derived,
            Some("binary_section_completeness_v1"),
        ),
        Some(reason) => unknown(
            context,
            analysis,
            "binary.sections.parse_complete",
            reason,
            ObservationKind::Derived,
            Some("binary_section_completeness_v1"),
        ),
    }
}

fn extract_rwx_descriptors(
    context: &mut FeatureContext,
    analysis: &BinaryAnalysis,
    completeness: Option<AvailabilityReason>,
) -> Result<(), DetectionError> {
    match completeness {
        None => {
            let descriptors = rwx_descriptors(analysis);
            present(
                context,
                analysis,
                "binary.sections.rwx_descriptors",
                FeatureValue::StringSet(descriptors),
                ObservationKind::Derived,
                Some("section_rwx_descriptors_v1"),
            )
        }
        Some(reason) => unknown(
            context,
            analysis,
            "binary.sections.rwx_descriptors",
            reason,
            ObservationKind::Derived,
            Some("section_rwx_descriptors_v1"),
        ),
    }
}

fn rwx_descriptors(analysis: &BinaryAnalysis) -> BTreeSet<String> {
    analysis
        .sections
        .iter()
        .filter(|section| section.writable && section.executable)
        .map(|section| {
            format!(
                "{}|off={}|fsz={}|va={}|vsz={}|rwx={}{}{}",
                section.name,
                section.file_offset,
                section.file_size,
                section.virtual_address,
                section.virtual_size,
                if section.readable { '1' } else { '0' },
                if section.writable { '1' } else { '0' },
                if section.executable { '1' } else { '0' },
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Completeness proofs
// ---------------------------------------------------------------------------

/// Returns `None` when sections are proven completely parsed, otherwise the
/// conservative [`AvailabilityReason`] explaining why completeness is unknown.
fn pe_sections_completeness(analysis: &BinaryAnalysis) -> Option<AvailabilityReason> {
    let Some(pe) = analysis.pe.as_ref() else {
        return Some(AvailabilityReason::HeaderUnparsed);
    };
    let declared = u32::from(pe.number_of_sections);
    if has_code(analysis, "PE_SECTION_LIMIT") || declared > PE_MAX_SECTIONS {
        return Some(AvailabilityReason::ParserLimitReached);
    }
    if has_code(analysis, "PE_TRUNCATED") {
        return Some(AvailabilityReason::ParserTruncated);
    }
    if declared == 0 || has_code(analysis, "PE_NO_SECTIONS") {
        // SECTION_DATA_INCOMPLETE: no declared sections to parse.
        return Some(AvailabilityReason::ParserTruncated);
    }
    if u32::try_from(analysis.sections.len()).ok() != Some(declared) {
        // SECTION_DATA_INCOMPLETE: parsed count differs from declared count.
        return Some(AvailabilityReason::ParserTruncated);
    }
    None
}

fn elf_sections_completeness(analysis: &BinaryAnalysis) -> Option<AvailabilityReason> {
    let Some(elf) = analysis.elf.as_ref() else {
        return Some(AvailabilityReason::HeaderUnparsed);
    };
    let header_count = u32::from(elf.section_header_count);
    if has_code(analysis, "ELF_SECTION_LIMIT") || header_count > ELF_MAX_SECTIONS {
        return Some(AvailabilityReason::ParserLimitReached);
    }
    if has_code(analysis, "ELF_TRUNCATED") {
        return Some(AvailabilityReason::ParserTruncated);
    }
    if header_count <= 1 {
        // SECTION_DATA_INCOMPLETE: no non-null sections (section 0 is null).
        return Some(AvailabilityReason::ParserTruncated);
    }
    // The parser excludes null section 0, so parsed count == header_count - 1.
    if u32::try_from(analysis.sections.len()).ok() != Some(header_count - 1)
        || analysis.sections.is_empty()
    {
        return Some(AvailabilityReason::ParserTruncated);
    }
    None
}

fn macho_load_commands_complete(analysis: &BinaryAnalysis) -> Option<AvailabilityReason> {
    let Some(macho) = analysis.macho.as_ref() else {
        return Some(AvailabilityReason::HeaderUnparsed);
    };
    if has_code(analysis, "MACHO_BAD_MAGIC") {
        return Some(AvailabilityReason::HeaderUnparsed);
    }
    if macho.number_of_commands > MACHO_MAX_LOAD_COMMANDS
        || has_code(analysis, "MACHO_LOAD_COMMAND_LIMIT")
    {
        return Some(AvailabilityReason::ParserLimitReached);
    }
    if has_code(analysis, "MACHO_TRUNCATED")
        || has_code(analysis, "MACHO_BAD_LOAD_COMMAND")
        || has_code(analysis, "MACHO_FAT_SLICE_UNKNOWN")
        || has_code(analysis, "MACHO_FAT_SLICE_OUT_OF_BOUNDS")
    {
        return Some(AvailabilityReason::ParserTruncated);
    }
    None
}