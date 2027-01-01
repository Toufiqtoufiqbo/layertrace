//! Structural fingerprinting built on the existing bounded binary parsers.
//!
//! Exact byte identity (SHA-256 + size) is kept strictly separate from the
//! structural fingerprint. Every structural fingerprint keeps both raw and
//! normalized forms and the deterministic digest of each form.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use layertrace_binary_analysis::{BinaryAnalysis, BinaryFormat, analyze};
use layertrace_core::{AnalysisLimits, sha256_hex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::SimilarityError;
use crate::limits::SimilarityLimits;
use crate::normalize::{
    bit_length_bucket, bound_string, domain_digest, entropy_band, entropy_scaled,
    normalization_records, normalize_library, normalize_name, normalized_digest,
    permission_triplet, relative_fraction_bucket, virtual_to_raw_relation,
};

pub const FINGERPRINT_SCHEMA_VERSION: &str = "layertrace.similarity.fingerprint.v1";
/// Current structural fingerprint semantics (V0.3.2). Version v2 means:
/// all valid declared section bytes are streamed into CDC up to the explicit
/// content byte budget, and the retained chunk hash set is deterministically
/// bounded; explicit coverage metadata accompanies every fingerprint.
pub const FINGERPRINT_VERSION: &str = "layertrace.fingerprint.v2";
/// Legacy fingerprint version kept readable and verifiable (V0.3.0/V0.3.1).
pub const LEGACY_FINGERPRINT_VERSION: &str = "layertrace.fingerprint.v1";
/// Accepted fingerprint versions for parsing, validation and comparison.
pub const SUPPORTED_FINGERPRINT_VERSIONS: [&str; 2] =
    [LEGACY_FINGERPRINT_VERSION, FINGERPRINT_VERSION];
pub const CONTENT_COVERAGE_MODEL_VERSION: &str = "layertrace.content-coverage.v2";
pub const CONTENT_SAMPLING_POLICY: &str = "streaming_gear_cdc_bottom_k_sha256_128.v2";
pub const MAX_UNEXAMINED_RANGES_RETAINED: usize = 16;

const CDC_MIN_CHUNK: usize = 256;
const CDC_MAX_CHUNK: usize = 2048;
const CDC_MASK: u64 = 0x3FF;
const CONTENT_STREAM_BLOCK_BYTES: usize = 64 * 1024;

/// Whether a fingerprint version is accepted by this engine.
pub fn is_supported_fingerprint_version(version: &str) -> bool {
    SUPPORTED_FINGERPRINT_VERSIONS.contains(&version)
}

/// One half-open byte range `[file_offset, file_offset + length)` that was not
/// examined for content because a content byte budget was exhausted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRange {
    pub file_offset: u64,
    pub length: u64,
}

/// Explicit content coverage disclosure stored with every V0.3.2 fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentCoverage {
    pub model_version: String,
    /// Scope name; currently always declared valid section file ranges.
    pub scope: String,
    /// `FULL`, `SAMPLED`, `PARTIAL` or `NONE`.
    pub status: String,
    pub bytes_available: u64,
    pub bytes_examined: u64,
    pub bytes_unexamined: u64,
    /// `bytes_examined / bytes_available` in millionths (0 when unavailable).
    pub byte_coverage_micros: u32,
    pub chunk_occurrences_total: u64,
    pub chunk_hashes_retained: usize,
    /// `FULL`, `BOTTOM_K_SAMPLED` or `NONE` (retention of examined chunks).
    pub chunk_retention_status: String,
    pub chunk_sampling_policy: String,
    /// Bounded sample of unexamined byte ranges (up to 16).
    pub unexamined_ranges: Vec<ByteRange>,
    pub unexamined_ranges_count: usize,
    pub unexamined_ranges_truncated: bool,
    /// Deterministic digest over the sorted per-section digests of every
    /// examined byte run. This lets a comparison detect a byte difference even
    /// when a sampled chunk-hash set happens to be identical.
    pub examined_sections_sha256: String,
}

impl ContentCoverage {
    /// Whether every valid section byte was examined (chunks may still be sampled).
    pub fn bytes_complete(&self) -> bool {
        self.bytes_examined == self.bytes_available
    }

    /// Whether byte coverage and retained chunk coverage are both complete.
    pub fn fully_examined(&self) -> bool {
        self.status == "FULL"
    }
}

const fn make_gear() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut index = 0usize;
    while index < 256 {
        let mut z = (index as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        table[index] = z;
        index += 1;
    }
    table
}

static GEAR: [u64; 256] = make_gear();

/// Exact byte-identity fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactIdentity {
    pub sha256: String,
    pub size_bytes: u64,
}

/// Parser outcome summary (codes only, never raw diagnostic messages).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParserStatus {
    pub format: String,
    pub status: String,
    pub diagnostics_count: usize,
    pub diagnostic_codes: Vec<String>,
    pub notes: Vec<String>,
    pub imports_truncated: bool,
}

/// Raw metadata as observed by the parser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawFileMetadata {
    pub format: String,
    pub architecture: String,
    pub machine_type: u64,
    pub endianness: String,
    pub bits: u8,
    pub entry_point: Option<u64>,
    pub entry_point_kind: String,
    pub file_size: u64,
    pub image_base: Option<u64>,
    pub pe_timestamp: Option<u32>,
    pub section_alignment: Option<u32>,
    pub file_alignment: Option<u32>,
    pub overlay_size: Option<u64>,
    pub section_count: usize,
}

/// One raw section description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawSection {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    /// Entropy scaled by 10,000 (exact integer).
    pub entropy_scaled: u32,
    pub executable: bool,
    pub writable: bool,
    pub readable: bool,
}

/// One raw export entry (addresses and ordinals kept only in raw form).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawExport {
    pub name: String,
    pub ordinal: u32,
    pub address: u64,
}

/// Raw structural fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawFingerprint {
    pub file_metadata: RawFileMetadata,
    pub sections: Vec<RawSection>,
    pub import_libraries: Vec<String>,
    /// `library!function` entries in parser order (bounded).
    pub imported_functions: Vec<String>,
    pub exports: Vec<RawExport>,
    pub content_chunks: Vec<String>,
    pub content_bytes_sampled: u64,
    pub content_chunks_total: u64,
    pub content_truncated: bool,
    /// Present for V0.3.2 fingerprints (v2); absent on legacy v1 documents so
    /// their stored digests remain verifiable unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_coverage: Option<ContentCoverage>,
}

/// Normalized metadata tokens (no timestamps or absolute addresses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedMetadata {
    pub format: String,
    pub architecture: String,
    pub machine_type: u64,
    pub endianness: String,
    pub bits: u8,
    pub entry_point_present: bool,
    pub entry_point_section: Option<String>,
    pub size_bucket: u32,
    pub section_count_bucket: u32,
    pub section_alignment: Option<u32>,
    pub file_alignment: Option<u32>,
}

/// One normalized section descriptor.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct NormalizedSection {
    pub name: String,
    pub permissions: String,
    pub size_bucket: u32,
    pub relative_size_bucket: u32,
    pub virtual_to_raw: String,
    pub entropy_band: u32,
}

/// Normalized structural fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedFingerprint {
    pub metadata: NormalizedMetadata,
    pub section_order: Vec<String>,
    pub sections: Vec<NormalizedSection>,
    pub import_libraries: Vec<String>,
    pub imported_functions: Vec<String>,
    pub exports: Vec<String>,
    pub content_chunks: Vec<String>,
    pub content_bytes_sampled: u64,
    pub content_chunks_total: u64,
    pub content_truncated: bool,
    /// Present for V0.3.2 fingerprints (v2); absent on legacy v1 documents so
    /// their stored digests remain verifiable unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_coverage: Option<ContentCoverage>,
}

/// One documented normalization action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizationRecord {
    pub field: String,
    pub action: String,
    pub reason: String,
}

/// Input label descriptor (path is a label, not part of either hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FingerprintInput {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Complete fingerprint document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub schema_version: String,
    pub fingerprint_version: String,
    pub input: FingerprintInput,
    pub exact_identity: ExactIdentity,
    pub parser: ParserStatus,
    pub raw: RawFingerprint,
    pub normalized: NormalizedFingerprint,
    pub normalizations: Vec<NormalizationRecord>,
    pub raw_fingerprint_sha256: String,
    pub normalized_fingerprint_sha256: String,
}

impl Fingerprint {
    /// The supported format label (`PE`, `ELF`, `MACH_O`).
    pub fn format(&self) -> &str {
        &self.parser.format
    }

    /// Whether parser notes mark any feature as unavailable/partial.
    pub fn feature_notes(&self) -> &[String] {
        &self.parser.notes
    }
}

/// Read at most `limit` bytes from a regular file without trusting metadata
/// alone: the reader is capped with `take(limit + 1)`.
pub fn read_bounded_bytes(path: &Path, limit: u64) -> Result<Vec<u8>, SimilarityError> {
    let display = path.display().to_string();
    let metadata = std::fs::metadata(path).map_err(|source| SimilarityError::Io {
        path: display.clone(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(SimilarityError::UnsupportedFormat {
            path: display,
            reason: "not a regular file".to_string(),
        });
    }
    if metadata.len() > limit {
        return Err(SimilarityError::InputTooLarge {
            path: display,
            size: metadata.len(),
            limit,
        });
    }
    let file = File::open(path).map_err(|source| SimilarityError::Io {
        path: display.clone(),
        source,
    })?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| SimilarityError::Io {
            path: display.clone(),
            source,
        })?;
    if bytes.len() as u64 > limit {
        return Err(SimilarityError::InputTooLarge {
            path: display,
            size: bytes.len() as u64,
            limit,
        });
    }
    Ok(bytes)
}

/// Fingerprint one file on disk under sanitized limits.
pub fn fingerprint_file(
    path: &Path,
    limits: &SimilarityLimits,
) -> Result<Fingerprint, SimilarityError> {
    let limits = limits.clone().sanitized();
    let metadata = std::fs::metadata(path).map_err(|source| SimilarityError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(SimilarityError::UnsupportedFormat {
            path: path.display().to_string(),
            reason: "not a regular file".to_string(),
        });
    }
    if metadata.len() > limits.max_file_size {
        return Err(SimilarityError::InputTooLarge {
            path: path.display().to_string(),
            size: metadata.len(),
            limit: limits.max_file_size,
        });
    }
    let bytes = read_bounded_bytes(path, limits.max_file_size)?;
    let label = path.display().to_string();
    fingerprint_bytes(&bytes, &label, &limits)
}

/// Fingerprint in-memory bytes. The path/label is recorded as a label only.
pub fn fingerprint_bytes(
    bytes: &[u8],
    label: &str,
    limits: &SimilarityLimits,
) -> Result<Fingerprint, SimilarityError> {
    let limits = limits.clone().sanitized();
    let display = label.to_string();
    if bytes.len() as u64 > limits.max_file_size {
        return Err(SimilarityError::InputTooLarge {
            path: display,
            size: bytes.len() as u64,
            limit: limits.max_file_size,
        });
    }

    let sha256 = sha256_hex(bytes);
    let mut analysis_limits = AnalysisLimits::default().sanitized();
    // Strings are not used by the similarity engine; keep extraction minimal.
    analysis_limits.max_strings_per_artifact = 1;
    analysis_limits.max_string_length = 16;
    let analysis = analyze(bytes, &sha256, &analysis_limits);
    let fingerprint = build_fingerprint(bytes, label, &sha256, &analysis, &limits)?;
    Ok(fingerprint)
}

fn format_label(format: BinaryFormat) -> Option<&'static str> {
    match format {
        BinaryFormat::Pe => Some("PE"),
        BinaryFormat::Elf => Some("ELF"),
        BinaryFormat::MachO => Some("MACH_O"),
        BinaryFormat::None => None,
    }
}

fn diagnostic_codes(analysis: &BinaryAnalysis) -> Vec<String> {
    let mut codes: Vec<String> = analysis
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect();
    codes.sort();
    codes.dedup();
    if codes.len() > 16 {
        codes.truncate(16);
    }
    codes
}

fn build_fingerprint(
    bytes: &[u8],
    label: &str,
    sha256: &str,
    analysis: &BinaryAnalysis,
    limits: &SimilarityLimits,
) -> Result<Fingerprint, SimilarityError> {
    let format =
        format_label(analysis.format).ok_or_else(|| SimilarityError::UnsupportedFormat {
            path: label.to_string(),
            reason: "no PE/ELF/Mach-O header recognized".to_string(),
        })?;

    let codes = diagnostic_codes(analysis);
    let malformed = |details: String| SimilarityError::MalformedBinary {
        path: label.to_string(),
        format: format.to_string(),
        details,
    };
    let details = || {
        if codes.is_empty() {
            "required header fields could not be parsed".to_string()
        } else {
            format!("parser diagnostics: {}", codes.join(", "))
        }
    };

    let mut notes: BTreeSet<String> = BTreeSet::new();
    let mut imports_truncated = false;

    let (
        architecture,
        machine_type,
        endianness,
        bits,
        entry_point,
        entry_kind,
        image_base,
        pe_timestamp,
        section_alignment,
        file_alignment,
        overlay_size,
    ) = match analysis.format {
        BinaryFormat::Pe => {
            let pe = analysis.pe.as_ref().ok_or_else(|| malformed(details()))?;
            (
                pe.machine_name.clone(),
                pe.machine as u64,
                "little".to_string(),
                if pe.is_64_bit { 64 } else { 32 },
                Some(pe.entry_point_rva as u64),
                "pe_rva",
                Some(pe.image_base),
                Some(pe.timestamp),
                Some(pe.section_alignment),
                Some(pe.file_alignment),
                Some(pe.overlay_size),
            )
        }
        BinaryFormat::Elf => {
            let elf = analysis.elf.as_ref().ok_or_else(|| malformed(details()))?;
            let required = if elf.class.contains("64") { 64 } else { 52 };
            if bytes.len() < required {
                return Err(malformed(format!(
                    "truncated ELF header: {} bytes, at least {} required",
                    bytes.len(),
                    required
                )));
            }
            let bits = if elf.class.contains("64") { 64 } else { 32 };
            (
                elf.machine_name.clone(),
                elf.machine as u64,
                elf.endianness.clone(),
                bits,
                Some(elf.entry_point),
                "elf_virtual_address",
                None,
                None,
                None,
                None,
                None,
            )
        }
        BinaryFormat::MachO => {
            let macho = analysis
                .macho
                .as_ref()
                .ok_or_else(|| malformed(details()))?;
            (
                macho.cpu_name.clone(),
                macho.cpu_type as u64,
                macho.endianness.clone(),
                if macho.is_64_bit { 64 } else { 32 },
                macho.entry_point,
                "macho_entryoff",
                None,
                None,
                None,
                None,
                None,
            )
        }
        BinaryFormat::None => {
            return Err(malformed(details()));
        }
    };

    let max_string = limits.max_string_bytes;

    // ------------------------------------------------------------- sections
    let mut raw_sections: Vec<RawSection> = Vec::new();
    let mut normalized_sections: Vec<NormalizedSection> = Vec::new();
    let mut section_order: Vec<String> = Vec::new();
    let mut strings_bounded = false;

    for section in analysis.sections.iter().take(limits.max_sections) {
        let (name, truncated) = bound_string(&section.name, max_string);
        strings_bounded |= truncated;
        let raw_name = name.clone();
        raw_sections.push(RawSection {
            name: raw_name,
            virtual_address: section.virtual_address,
            virtual_size: section.virtual_size,
            file_offset: section.file_offset,
            file_size: section.file_size,
            entropy_scaled: entropy_scaled(section.entropy),
            executable: section.executable,
            writable: section.writable,
            readable: section.readable,
        });
        let normalized_name = normalize_name(&section.name, max_string);
        let permissions =
            permission_triplet(section.readable, section.writable, section.executable);
        let relative = relative_fraction_bucket(section.file_size, bytes.len() as u64);
        let v2r = virtual_to_raw_relation(section.virtual_size, section.file_size);
        section_order.push(normalized_name.clone());
        normalized_sections.push(NormalizedSection {
            name: normalized_name,
            permissions,
            size_bucket: bit_length_bucket(section.file_size),
            relative_size_bucket: relative,
            virtual_to_raw: v2r.to_string(),
            entropy_band: entropy_band(section.entropy),
        });
    }
    if analysis.sections.len() > limits.max_sections {
        notes.insert("sections_truncated".to_string());
    }
    normalized_sections.sort();

    // --------------------------------------------------- imports / exports
    let mut raw_import_libraries: Vec<String> = Vec::new();
    let mut raw_imported_functions: Vec<String> = Vec::new();
    let mut normalized_libraries: BTreeSet<String> = BTreeSet::new();
    let mut normalized_functions: BTreeSet<String> = BTreeSet::new();
    let mut symbol_budget = limits.max_symbols;

    let mut library_inputs: Vec<(String, Vec<String>, bool)> = analysis
        .imports
        .iter()
        .map(|import| {
            (
                import.library.clone(),
                import.functions.clone(),
                import.truncated,
            )
        })
        .collect();
    if let Some(macho) = &analysis.macho {
        for dylib in &macho.dylibs {
            library_inputs.push((dylib.clone(), Vec::new(), false));
        }
        notes.insert("mach_o_import_functions_not_parsed".to_string());
        notes.insert("mach_o_exports_not_parsed".to_string());
    }

    for (library, functions, truncated) in &library_inputs {
        imports_truncated |= *truncated;
        if *truncated {
            notes.insert("imports_truncated".to_string());
        }
        if symbol_budget == 0 {
            notes.insert("symbols_truncated".to_string());
            continue;
        }
        symbol_budget = symbol_budget.saturating_sub(1);
        let (raw_lib, truncated_lib) = bound_string(library, max_string);
        strings_bounded |= truncated_lib;
        raw_import_libraries.push(raw_lib.clone());
        normalized_libraries.insert(normalize_library(library, max_string));
        let normalized_lib = normalize_library(library, max_string);
        for function in functions {
            if symbol_budget == 0 {
                notes.insert("symbols_truncated".to_string());
                break;
            }
            symbol_budget = symbol_budget.saturating_sub(1);
            let (raw_function, truncated_function) = bound_string(function, max_string);
            strings_bounded |= truncated_function;
            raw_imported_functions.push(format!("{raw_lib}!{raw_function}"));
            let normalized_function = normalize_name(function, max_string);
            if normalized_lib.starts_with('(') {
                normalized_functions.insert(normalized_function);
            } else {
                normalized_functions.insert(format!("{normalized_lib}!{normalized_function}"));
            }
        }
    }

    let mut raw_exports: Vec<RawExport> = Vec::new();
    let mut normalized_exports: BTreeSet<String> = BTreeSet::new();
    for export in &analysis.exports {
        if symbol_budget == 0 {
            notes.insert("symbols_truncated".to_string());
            break;
        }
        symbol_budget = symbol_budget.saturating_sub(1);
        let (raw_name, truncated_name) = bound_string(&export.name, max_string);
        strings_bounded |= truncated_name;
        raw_exports.push(RawExport {
            name: raw_name,
            ordinal: export.ordinal,
            address: export.address,
        });
        normalized_exports.insert(normalize_name(&export.name, max_string));
    }
    if strings_bounded {
        notes.insert("strings_bounded".to_string());
    }

    // ------------------------------------------------------- content chunks
    let content = extract_content_chunks(bytes, analysis, limits);

    // ------------------------------------------------------ entry section
    let entry_present = match analysis.format {
        BinaryFormat::Pe => entry_point.is_some_and(|value| value != 0),
        BinaryFormat::Elf => entry_point.is_some_and(|value| value != 0),
        BinaryFormat::MachO => entry_point.is_some_and(|value| value != 0),
        BinaryFormat::None => false,
    };
    let entry_point_section = if entry_present {
        entry_point.and_then(|value| entry_section_name(bytes, analysis, value, max_string))
    } else {
        None
    };

    let normalized = NormalizedFingerprint {
        metadata: NormalizedMetadata {
            format: format.to_string(),
            architecture: architecture.clone(),
            machine_type,
            endianness: endianness.clone(),
            bits,
            entry_point_present: entry_present,
            entry_point_section,
            size_bucket: bit_length_bucket(bytes.len() as u64),
            section_count_bucket: bit_length_bucket(analysis.sections.len() as u64),
            section_alignment,
            file_alignment,
        },
        section_order,
        sections: normalized_sections,
        import_libraries: normalized_libraries.into_iter().collect(),
        imported_functions: normalized_functions.into_iter().collect(),
        exports: normalized_exports.into_iter().collect(),
        content_chunks: content.chunks.clone(),
        content_bytes_sampled: content.coverage.bytes_examined,
        content_chunks_total: content.coverage.chunk_occurrences_total,
        content_truncated: content.truncated,
        content_coverage: Some(content.coverage.clone()),
    };

    let raw = RawFingerprint {
        file_metadata: RawFileMetadata {
            format: format.to_string(),
            architecture,
            machine_type,
            endianness,
            bits,
            entry_point,
            entry_point_kind: entry_kind.to_string(),
            file_size: bytes.len() as u64,
            image_base,
            pe_timestamp,
            section_alignment,
            file_alignment,
            overlay_size,
            section_count: analysis.sections.len(),
        },
        sections: raw_sections,
        import_libraries: raw_import_libraries,
        imported_functions: raw_imported_functions,
        exports: raw_exports,
        content_chunks: content.chunks.clone(),
        content_bytes_sampled: content.coverage.bytes_examined,
        content_chunks_total: content.coverage.chunk_occurrences_total,
        content_truncated: content.truncated,
        content_coverage: Some(content.coverage),
    };

    let raw_fingerprint_sha256 = domain_digest(
        "layertrace.similarity.fingerprint.raw.v1",
        &serde_json::to_vec(&raw).map_err(SimilarityError::Json)?,
    );
    let normalized_fingerprint_sha256 = normalized_digest(&normalized)?;

    let label_budget = max_string.saturating_mul(4).clamp(256, 2048);
    let (bounded_label, _) = bound_string(label, label_budget);

    Ok(Fingerprint {
        schema_version: FINGERPRINT_SCHEMA_VERSION.to_string(),
        fingerprint_version: FINGERPRINT_VERSION.to_string(),
        input: FingerprintInput {
            path: bounded_label,
            sha256: sha256.to_string(),
            size_bytes: bytes.len() as u64,
        },
        exact_identity: ExactIdentity {
            sha256: sha256.to_string(),
            size_bytes: bytes.len() as u64,
        },
        parser: ParserStatus {
            format: format.to_string(),
            status: "parsed".to_string(),
            diagnostics_count: analysis.diagnostics.len(),
            diagnostic_codes: codes,
            notes: notes.into_iter().collect(),
            imports_truncated,
        },
        raw,
        normalized,
        normalizations: normalization_records(),
        raw_fingerprint_sha256,
        normalized_fingerprint_sha256,
    })
}

fn entry_section_name(
    _bytes: &[u8],
    analysis: &BinaryAnalysis,
    entry: u64,
    max_string: usize,
) -> Option<String> {
    let contains = |section: &layertrace_binary_analysis::SectionInfo| -> bool {
        match analysis.format {
            BinaryFormat::Pe | BinaryFormat::Elf => {
                let span = section.virtual_size.max(section.file_size);
                let end = section.virtual_address.saturating_add(span);
                entry >= section.virtual_address && entry < end
            }
            BinaryFormat::MachO => {
                let end = section.file_offset.saturating_add(section.file_size);
                entry >= section.file_offset && entry < end
            }
            BinaryFormat::None => false,
        }
    };
    analysis
        .sections
        .iter()
        .find(|section| contains(section))
        .map(|section| normalize_name(&section.name, max_string))
}

struct ContentChunks {
    chunks: Vec<String>,
    truncated: bool,
    coverage: ContentCoverage,
}

struct BottomKChunkStream {
    max_chunks: usize,
    hashes: BTreeSet<String>,
    occurrences: u64,
    discarded_any: bool,
    current: Vec<u8>,
    gear: u64,
}

impl BottomKChunkStream {
    fn new(max_chunks: usize) -> Self {
        Self {
            max_chunks: max_chunks.max(1),
            hashes: BTreeSet::new(),
            occurrences: 0,
            discarded_any: false,
            current: Vec::with_capacity(CDC_MAX_CHUNK),
            gear: 0,
        }
    }

    fn feed_block(&mut self, block: &[u8]) {
        for &byte in block {
            self.current.push(byte);
            self.gear = (self.gear << 1).wrapping_add(GEAR[byte as usize]);
            let length = self.current.len();
            let boundary =
                (length >= CDC_MIN_CHUNK && (self.gear & CDC_MASK) == 0) || length >= CDC_MAX_CHUNK;
            if boundary {
                self.flush_chunk();
            }
        }
    }

    fn flush_chunk(&mut self) {
        if self.current.is_empty() {
            return;
        }
        let digest = sha256_hex(&self.current);
        let hash = digest[..32].to_string();
        self.occurrences = self.occurrences.saturating_add(1);
        if !self.hashes.contains(&hash) {
            if self.hashes.len() < self.max_chunks {
                self.hashes.insert(hash);
            } else if let Some(max_hash) = self.hashes.iter().next_back() {
                if hash.as_str() < max_hash.as_str() {
                    let max_hash = max_hash.clone();
                    self.hashes.remove(&max_hash);
                    self.hashes.insert(hash);
                } else {
                    self.discarded_any = true;
                }
            }
        }
        self.current.clear();
        self.gear = 0;
    }

    fn finish_section(&mut self) {
        if !self.current.is_empty() {
            self.flush_chunk();
        }
        self.gear = 0;
    }
}

fn extract_content_chunks(
    bytes: &[u8],
    analysis: &BinaryAnalysis,
    limits: &SimilarityLimits,
) -> ContentChunks {
    // Deterministic order independent of parser array order: by file offset,
    // then name.
    let mut sections: Vec<&layertrace_binary_analysis::SectionInfo> =
        analysis.sections.iter().collect();
    sections.sort_by(|left, right| {
        (left.file_offset, left.name.as_str(), left.file_size).cmp(&(
            right.file_offset,
            right.name.as_str(),
            right.file_size,
        ))
    });

    let mut total_valid: u64 = 0;
    for section in &sections {
        if section.file_size == 0 {
            continue;
        }
        if section
            .file_offset
            .checked_add(section.file_size)
            .is_some_and(|end| end <= bytes.len() as u64)
        {
            total_valid = total_valid.saturating_add(section.file_size);
        }
    }

    let mut budget = limits.max_content_bytes_per_file;
    let mut bytes_examined: u64 = 0;
    let mut stream = BottomKChunkStream::new(limits.max_content_chunks);
    let mut section_digests: Vec<String> = Vec::new();
    let mut unexamined_ranges: Vec<ByteRange> = Vec::new();
    let mut unexamined_ranges_count: usize = 0;

    for section in sections {
        if section.file_size == 0 {
            continue;
        }
        let Some(end) = section
            .file_offset
            .checked_add(section.file_size)
            .filter(|end| *end <= bytes.len() as u64)
        else {
            continue;
        };
        let start = section.file_offset as usize;
        let end = end as usize;
        let available = (end - start) as u64;
        let take = available.min(budget) as usize;
        if take > 0 {
            budget -= take as u64;
            bytes_examined = bytes_examined.saturating_add(take as u64);
            let slice = &bytes[start..start + take];
            let mut section_hasher = Sha256::new();
            for block in slice.chunks(CONTENT_STREAM_BLOCK_BYTES) {
                section_hasher.update(block);
                stream.feed_block(block);
            }
            stream.finish_section();
            let digest = section_hasher.finalize();
            section_digests.push(
                digest
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>(),
            );
        }
        if take < available as usize {
            unexamined_ranges_count = unexamined_ranges_count.saturating_add(1);
            if unexamined_ranges.len() < MAX_UNEXAMINED_RANGES_RETAINED {
                unexamined_ranges.push(ByteRange {
                    file_offset: section.file_offset.saturating_add(take as u64),
                    length: available - take as u64,
                });
            }
        }
    }

    let chunks: Vec<String> = stream.hashes.iter().cloned().collect();
    let bytes_unexamined = total_valid.saturating_sub(bytes_examined);
    let chunk_retention_status = if stream.discarded_any {
        "BOTTOM_K_SAMPLED"
    } else if chunks.is_empty() {
        "NONE"
    } else {
        "FULL"
    };
    let status = if total_valid == 0 {
        "NONE"
    } else if bytes_examined < total_valid {
        "PARTIAL"
    } else if stream.discarded_any {
        "SAMPLED"
    } else if chunks.is_empty() {
        "NONE"
    } else {
        "FULL"
    };
    let truncated = status == "PARTIAL" || status == "SAMPLED";
    let byte_coverage_micros = if total_valid == 0 {
        0
    } else {
        (((bytes_examined as u128) * 1_000_000u128) / (total_valid as u128)).min(1_000_000) as u32
    };
    section_digests.sort();
    let examined_sections_sha256 = domain_digest(
        "layertrace.similarity.content.examined_sections.v2",
        section_digests.join("\n").as_bytes(),
    );
    let coverage = ContentCoverage {
        model_version: CONTENT_COVERAGE_MODEL_VERSION.to_string(),
        scope: "valid_declared_section_ranges".to_string(),
        status: status.to_string(),
        bytes_available: total_valid,
        bytes_examined,
        bytes_unexamined,
        byte_coverage_micros,
        chunk_occurrences_total: stream.occurrences,
        chunk_hashes_retained: chunks.len(),
        chunk_retention_status: chunk_retention_status.to_string(),
        chunk_sampling_policy: if chunks.is_empty() {
            "none".to_string()
        } else {
            CONTENT_SAMPLING_POLICY.to_string()
        },
        unexamined_ranges_count,
        unexamined_ranges_truncated: unexamined_ranges_count > unexamined_ranges.len(),
        unexamined_ranges,
        examined_sections_sha256,
    };

    ContentChunks {
        chunks,
        truncated,
        coverage,
    }
}

/// Parse and validate a serialized fingerprint document.
pub fn validate_fingerprint(fingerprint: &Fingerprint) -> Result<(), SimilarityError> {
    if fingerprint.schema_version != FINGERPRINT_SCHEMA_VERSION {
        return Err(SimilarityError::InvalidResult(format!(
            "unsupported fingerprint schema '{}'",
            fingerprint.schema_version
        )));
    }
    if !is_supported_fingerprint_version(&fingerprint.fingerprint_version) {
        return Err(SimilarityError::InvalidResult(format!(
            "unsupported fingerprint version '{}'",
            fingerprint.fingerprint_version
        )));
    }
    if !layertrace_core::is_sha256_hex(&fingerprint.exact_identity.sha256)
        || !layertrace_core::is_sha256_hex(&fingerprint.raw_fingerprint_sha256)
        || !layertrace_core::is_sha256_hex(&fingerprint.normalized_fingerprint_sha256)
    {
        return Err(SimilarityError::InvalidResult(
            "fingerprint contains a non-canonical SHA-256 digest".to_string(),
        ));
    }
    // Coverage metadata is part of v2 semantics. Legacy v1 documents must not
    // carry it (otherwise their stored legacy digests would silently describe a
    // different document shape), and v2 documents must carry identical raw and
    // normalized coverage records.
    match (
        &fingerprint.raw.content_coverage,
        &fingerprint.normalized.content_coverage,
    ) {
        (None, None) => {
            if fingerprint.fingerprint_version != LEGACY_FINGERPRINT_VERSION {
                return Err(SimilarityError::InvalidResult(
                    "v2 fingerprint is missing content_coverage metadata".to_string(),
                ));
            }
        }
        (Some(raw_cov), Some(normalized_cov)) => {
            if fingerprint.fingerprint_version != FINGERPRINT_VERSION {
                return Err(SimilarityError::InvalidResult(
                    "legacy v1 fingerprint must not carry v2 content_coverage metadata".to_string(),
                ));
            }
            if raw_cov != normalized_cov {
                return Err(SimilarityError::InvalidResult(
                    "raw and normalized content_coverage disagree".to_string(),
                ));
            }
            let cov = normalized_cov;
            if cov.model_version != CONTENT_COVERAGE_MODEL_VERSION
                || cov.scope != "valid_declared_section_ranges"
            {
                return Err(SimilarityError::InvalidResult(
                    "content_coverage model/scope is not supported".to_string(),
                ));
            }
            if !matches!(cov.status.as_str(), "FULL" | "SAMPLED" | "PARTIAL" | "NONE") {
                return Err(SimilarityError::InvalidResult(
                    "content_coverage status is invalid".to_string(),
                ));
            }
            if !matches!(
                cov.chunk_retention_status.as_str(),
                "FULL" | "BOTTOM_K_SAMPLED" | "NONE"
            ) {
                return Err(SimilarityError::InvalidResult(
                    "content_coverage chunk_retention_status is invalid".to_string(),
                ));
            }
            if cov.bytes_examined > cov.bytes_available
                || cov.bytes_unexamined != cov.bytes_available - cov.bytes_examined
                || cov.bytes_examined != fingerprint.normalized.content_bytes_sampled
                || cov.bytes_examined != fingerprint.raw.content_bytes_sampled
                || cov.chunk_occurrences_total != fingerprint.normalized.content_chunks_total
                || cov.chunk_occurrences_total != fingerprint.raw.content_chunks_total
                || cov.chunk_hashes_retained != fingerprint.normalized.content_chunks.len()
                || cov.chunk_hashes_retained != fingerprint.raw.content_chunks.len()
            {
                return Err(SimilarityError::InvalidResult(
                    "content_coverage counters disagree with fingerprint content fields"
                        .to_string(),
                ));
            }
            let expected_micros = if cov.bytes_available == 0 {
                0
            } else {
                (((cov.bytes_examined as u128) * 1_000_000u128) / (cov.bytes_available as u128))
                    .min(1_000_000) as u32
            };
            if cov.byte_coverage_micros != expected_micros {
                return Err(SimilarityError::InvalidResult(
                    "content_coverage byte fraction is inconsistent".to_string(),
                ));
            }
            if cov.unexamined_ranges.len() > MAX_UNEXAMINED_RANGES_RETAINED
                || cov.unexamined_ranges_count < cov.unexamined_ranges.len()
                || cov.unexamined_ranges_truncated
                    != (cov.unexamined_ranges_count > cov.unexamined_ranges.len())
                || cov.unexamined_ranges.iter().any(|range| range.length == 0)
            {
                return Err(SimilarityError::InvalidResult(
                    "content_coverage unexamined range accounting is inconsistent".to_string(),
                ));
            }
            let expected_truncated = cov.status == "PARTIAL" || cov.status == "SAMPLED";
            if fingerprint.normalized.content_truncated != expected_truncated
                || fingerprint.raw.content_truncated != expected_truncated
            {
                return Err(SimilarityError::InvalidResult(
                    "content_truncated disagrees with content_coverage status".to_string(),
                ));
            }
            match cov.status.as_str() {
                "FULL" => {
                    if cov.bytes_examined != cov.bytes_available
                        || cov.chunk_retention_status != "FULL"
                        || cov.chunk_hashes_retained == 0
                        || cov.unexamined_ranges_count != 0
                    {
                        return Err(SimilarityError::InvalidResult(
                            "FULL content coverage has inconsistent fields".to_string(),
                        ));
                    }
                }
                "SAMPLED" => {
                    if cov.bytes_examined != cov.bytes_available
                        || cov.chunk_retention_status != "BOTTOM_K_SAMPLED"
                        || cov.chunk_hashes_retained == 0
                        || cov.unexamined_ranges_count != 0
                    {
                        return Err(SimilarityError::InvalidResult(
                            "SAMPLED content coverage has inconsistent fields".to_string(),
                        ));
                    }
                }
                "PARTIAL" => {
                    if cov.bytes_examined >= cov.bytes_available
                        || cov.unexamined_ranges_count == 0
                        || cov.chunk_retention_status == "NONE"
                    {
                        return Err(SimilarityError::InvalidResult(
                            "PARTIAL content coverage has inconsistent fields".to_string(),
                        ));
                    }
                }
                "NONE" => {
                    if cov.bytes_available != 0
                        || cov.bytes_examined != 0
                        || cov.chunk_hashes_retained != 0
                        || cov.chunk_retention_status != "NONE"
                    {
                        return Err(SimilarityError::InvalidResult(
                            "NONE content coverage has inconsistent fields".to_string(),
                        ));
                    }
                }
                _ => {}
            }
            if !layertrace_core::is_sha256_hex(&cov.examined_sections_sha256) {
                return Err(SimilarityError::InvalidResult(
                    "content_coverage examined_sections_sha256 is not canonical SHA-256"
                        .to_string(),
                ));
            }
        }
        _ => {
            return Err(SimilarityError::InvalidResult(
                "raw and normalized content_coverage must both be present or both absent"
                    .to_string(),
            ));
        }
    }
    let recomputed_normalized = normalized_digest(&fingerprint.normalized)?;
    if recomputed_normalized != fingerprint.normalized_fingerprint_sha256 {
        return Err(SimilarityError::InvalidResult(
            "normalized fingerprint digest does not match its content".to_string(),
        ));
    }
    let recomputed_raw = domain_digest(
        "layertrace.similarity.fingerprint.raw.v1",
        &serde_json::to_vec(&fingerprint.raw).map_err(SimilarityError::Json)?,
    );
    if recomputed_raw != fingerprint.raw_fingerprint_sha256 {
        return Err(SimilarityError::InvalidResult(
            "raw fingerprint digest does not match its content".to_string(),
        ));
    }
    Ok(())
}
