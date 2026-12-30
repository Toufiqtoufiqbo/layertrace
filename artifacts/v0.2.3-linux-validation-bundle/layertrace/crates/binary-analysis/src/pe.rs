//! PE (Portable Executable) static parser.
//!
//! Parses the DOS/PE headers, COFF header, optional header, data directories,
//! section table, import descriptors and export directory. Every offset is
//! bounds-checked; malformed structures produce diagnostics, never panics.

use layertrace_core::Confidence;

use crate::bytes::Bytes;
use crate::entropy::{round_entropy, shannon_entropy};
use crate::model::{
    BinaryAnalysis, DataDirectory, ExportSymbol, ImportLibrary, Indicator, PeInfo, SectionInfo,
};

const MAX_SECTIONS: usize = 256;
const MAX_IMPORT_LIBRARIES: usize = 128;
const MAX_IMPORT_FUNCTIONS_PER_LIBRARY: usize = 256;
const MAX_EXPORTS: usize = 1024;
const MAX_DESCRIPTORS: usize = 64;
const MAX_CSTR: usize = 512;
const MAX_THUNK_ENTRIES: usize = 65_536;

#[derive(Debug, Clone, Copy)]
struct SectionMeta {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

pub(crate) fn parse(data: &[u8], analysis: &mut BinaryAnalysis) {
    let reader = Bytes::new(data);
    let file_len = data.len() as u64;

    let Some(e_lfanew) = reader.u32_le(0x3C).map(|value| value as usize) else {
        warn(
            analysis,
            "PE_TRUNCATED",
            "file is too small to contain a complete DOS header",
        );
        return;
    };
    if reader.slice(e_lfanew, 4) != Some(b"PE\0\0") {
        warn(
            analysis,
            "PE_BAD_SIGNATURE",
            format!("no PE signature at e_lfanew 0x{e_lfanew:x}"),
        );
        return;
    }

    let coff = e_lfanew.saturating_add(4);
    let Some(machine) = reader.u16_le(coff) else {
        warn(analysis, "PE_TRUNCATED", "COFF header is truncated");
        return;
    };
    let number_of_sections = reader.u16_le(coff + 2).unwrap_or(0);
    let timestamp = reader.u32_le(coff + 4).unwrap_or(0);
    let size_of_optional_header = reader.u16_le(coff + 16).unwrap_or(0) as usize;
    let characteristics = reader.u16_le(coff + 18).unwrap_or(0);
    let optional = coff.saturating_add(20);

    let optional_magic = reader.u16_le(optional).unwrap_or(0);
    let is_64_bit = match optional_magic {
        0x20B => true,
        0x10B => false,
        other => {
            warn(
                analysis,
                "PE_BAD_OPTIONAL_HEADER",
                format!("unsupported optional header magic 0x{other:04x}"),
            );
            return;
        }
    };

    let entry_point_rva = reader.u32_le(optional + 16).unwrap_or(0);
    let image_base = if is_64_bit {
        reader.u64_le(optional + 24).unwrap_or(0)
    } else {
        reader.u32_le(optional + 28).unwrap_or(0) as u64
    };
    let section_alignment = reader.u32_le(optional + 32).unwrap_or(0);
    let file_alignment = reader.u32_le(optional + 36).unwrap_or(0);
    let size_of_image = reader.u32_le(optional + 56).unwrap_or(0);
    let size_of_headers = reader.u32_le(optional + 60).unwrap_or(0);
    let subsystem = reader.u16_le(optional + 68).unwrap_or(0);
    let dll_characteristics = reader.u16_le(optional + 70).unwrap_or(0);
    let number_of_rva_and_sizes = if is_64_bit {
        reader.u32_le(optional + 108).unwrap_or(0)
    } else {
        reader.u32_le(optional + 92).unwrap_or(0)
    };
    let data_directory_offset = if is_64_bit {
        optional + 112
    } else {
        optional + 96
    };

    let directory_count = number_of_rva_and_sizes.min(16);
    let mut directories: Vec<DataDirectory> = Vec::new();
    for index in 0..directory_count {
        let base = data_directory_offset + index as usize * 8;
        let virtual_address = reader.u32_le(base).unwrap_or(0);
        let size = reader.u32_le(base + 4).unwrap_or(0);
        if virtual_address != 0 || size != 0 {
            directories.push(DataDirectory {
                index,
                name: directory_name(index).to_string(),
                virtual_address,
                size,
            });
        }
    }

    if number_of_sections as usize > MAX_SECTIONS {
        warn(
            analysis,
            "PE_SECTION_LIMIT",
            format!(
                "header declares {number_of_sections} sections; only {MAX_SECTIONS} are parsed"
            ),
        );
    }
    let parsed_sections = (number_of_sections as usize).min(MAX_SECTIONS);
    let section_table = optional.saturating_add(size_of_optional_header);
    let mut section_meta: Vec<SectionMeta> = Vec::new();
    for index in 0..parsed_sections {
        let base = section_table + index * 40;
        let Some(raw_name) = reader.slice(base, 8) else {
            warn(
                analysis,
                "PE_TRUNCATED",
                format!("section header #{index} is beyond the end of the file"),
            );
            break;
        };
        let name =
            String::from_utf8_lossy(raw_name.split(|byte| *byte == 0).next().unwrap_or_default())
                .into_owned();
        let virtual_size = reader.u32_le(base + 8).unwrap_or(0);
        let virtual_address = reader.u32_le(base + 12).unwrap_or(0);
        let raw_size = reader.u32_le(base + 16).unwrap_or(0);
        let raw_offset = reader.u32_le(base + 20).unwrap_or(0);
        let section_characteristics = reader.u32_le(base + 36).unwrap_or(0);

        let entropy = match file_range(raw_offset as u64, raw_size as u64, file_len) {
            Some((start, end)) => shannon_entropy(&data[start..end]),
            None => {
                if raw_size > 0 {
                    warn(
                        analysis,
                        "PE_SECTION_OUT_OF_BOUNDS",
                        format!(
                            "section '{name}' raw range 0x{raw_offset:x}+{raw_size} is outside the file ({} bytes)",
                            data.len()
                        ),
                    );
                }
                0.0
            }
        };

        analysis.sections.push(SectionInfo {
            name: name.clone(),
            virtual_address: virtual_address as u64,
            virtual_size: virtual_size as u64,
            file_offset: raw_offset as u64,
            file_size: raw_size as u64,
            entropy: round_entropy(entropy),
            executable: section_characteristics & 0x2000_0000 != 0,
            writable: section_characteristics & 0x8000_0000 != 0,
            readable: section_characteristics & 0x4000_0000 != 0,
        });
        section_meta.push(SectionMeta {
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
        });
    }

    if analysis.sections.is_empty() {
        warn(
            analysis,
            "PE_NO_SECTIONS",
            "no section headers could be parsed",
        );
    }

    let last_section_end = section_meta
        .iter()
        .map(|section| section.raw_offset as u64 + section.raw_size as u64)
        .max()
        .unwrap_or(0);
    let overlay_size = file_len.saturating_sub(last_section_end.max(size_of_headers as u64));

    parse_imports(
        &reader,
        analysis,
        &directories,
        &section_meta,
        size_of_headers,
        is_64_bit,
    );
    let export_module = parse_exports(
        &reader,
        analysis,
        &directories,
        &section_meta,
        size_of_headers,
    );

    let entry_inside_section = section_meta.iter().any(|section| {
        entry_point_rva >= section.virtual_address
            && (entry_point_rva as u64)
                < section.virtual_address as u64 + section.virtual_size.max(section.raw_size) as u64
    });

    analysis.pe = Some(PeInfo {
        machine,
        machine_name: machine_name(machine).to_string(),
        is_64_bit,
        timestamp,
        characteristics,
        characteristic_flags: characteristic_flags(characteristics),
        subsystem,
        subsystem_name: subsystem_name(subsystem).to_string(),
        dll_characteristics,
        entry_point_rva,
        image_base,
        size_of_image,
        size_of_headers,
        section_alignment,
        file_alignment,
        number_of_sections,
        number_of_rva_and_sizes,
        data_directories: directories,
        overlay_size,
        is_dll: characteristics & 0x2000 != 0,
        export_module,
    });

    // ------------------------------------------------------------ indicators
    for section in &analysis.sections {
        if section.file_size >= 1024 && section.entropy >= 7.2 {
            analysis.indicators.push(Indicator {
                code: "high_entropy_section".into(),
                description: format!(
                    "section '{}' has entropy {:.4} over {} bytes, which suggests packing or encryption",
                    section.name, section.entropy, section.file_size
                ),
                confidence: Confidence::Probable,
            });
        }
        if is_packer_section_name(&section.name) {
            analysis.indicators.push(Indicator {
                code: "packer_section_name".into(),
                description: format!(
                    "section name '{}' is associated with a packer or protector",
                    section.name
                ),
                confidence: Confidence::Probable,
            });
        }
    }

    if entry_point_rva != 0 && !entry_inside_section && !section_meta.is_empty() {
        analysis.indicators.push(Indicator {
            code: "entry_point_outside_sections".into(),
            description: format!(
                "entry point RVA 0x{entry_point_rva:x} does not fall inside any declared section"
            ),
            confidence: Confidence::Probable,
        });
    }

    if analysis
        .sections
        .iter()
        .any(|section| section.executable && section.writable)
    {
        analysis.indicators.push(Indicator {
            code: "writable_executable_section".into(),
            description: "at least one section is both writable and executable".into(),
            confidence: Confidence::Probable,
        });
    }

    let imported_functions: usize = analysis
        .imports
        .iter()
        .map(|library| library.functions.len())
        .sum();
    if imported_functions < 5 && data.len() > 64 * 1024 {
        analysis.indicators.push(Indicator {
            code: "sparse_imports".into(),
            description: format!(
                "only {imported_functions} imported functions in a {} byte executable",
                data.len()
            ),
            confidence: Confidence::Probable,
        });
    }

    if overlay_size > 1024 {
        analysis.indicators.push(Indicator {
            code: "appended_overlay".into(),
            description: format!(
                "{overlay_size} bytes follow the last section (overlay, installer data or certificate)"
            ),
            confidence: Confidence::Probable,
        });
    }

    let whole_entropy = shannon_entropy(data);
    if whole_entropy >= 7.5 {
        analysis.indicators.push(Indicator {
            code: "high_entropy_file".into(),
            description: format!(
                "whole-file entropy is {:.4}, which is typical of packed or encrypted data",
                round_entropy(whole_entropy)
            ),
            confidence: Confidence::Probable,
        });
    }
}

fn parse_imports(
    reader: &Bytes,
    analysis: &mut BinaryAnalysis,
    directories: &[DataDirectory],
    sections: &[SectionMeta],
    headers_size: u32,
    is_64_bit: bool,
) {
    let Some(directory) = directories.iter().find(|dir| dir.index == 1) else {
        return;
    };
    let Some(start) = rva_to_offset(sections, headers_size, directory.virtual_address) else {
        warn(
            analysis,
            "PE_IMPORT_UNMAPPED",
            format!(
                "import directory RVA 0x{:x} is not mapped by any section",
                directory.virtual_address
            ),
        );
        return;
    };

    let mut descriptor = start;
    for _ in 0..MAX_DESCRIPTORS {
        let Some(name_rva) = reader.u32_le(descriptor + 12) else {
            break;
        };
        let first_thunk = reader.u32_le(descriptor + 16).unwrap_or(0);
        let original_thunk = reader.u32_le(descriptor).unwrap_or(0);
        if name_rva == 0 {
            break;
        }
        let library = rva_to_offset(sections, headers_size, name_rva)
            .and_then(|offset| reader.c_str(offset, MAX_CSTR))
            .unwrap_or_else(|| format!("<unreadable-dll-{name_rva:08x}>"));

        let thunk_rva = if original_thunk != 0 {
            original_thunk
        } else {
            first_thunk
        };
        let mut functions = Vec::new();
        let mut truncated = false;
        if let Some(thunk_start) = rva_to_offset(sections, headers_size, thunk_rva) {
            let step = if is_64_bit { 8 } else { 4 };
            let ordinal_flag = if is_64_bit { 1u64 << 63 } else { 1u64 << 31 };
            let mut thunk_offset = thunk_start;
            for _ in 0..MAX_THUNK_ENTRIES {
                let value = if is_64_bit {
                    reader.u64_le(thunk_offset)
                } else {
                    reader.u32_le(thunk_offset).map(u64::from)
                };
                let Some(value) = value else {
                    break;
                };
                if value == 0 {
                    break;
                }
                if value & ordinal_flag != 0 {
                    functions.push(format!("#{}", value & 0xFFFF));
                } else {
                    let hint_rva = (value & 0x7FFF_FFFF) as u32;
                    match rva_to_offset(sections, headers_size, hint_rva)
                        .and_then(|offset| reader.c_str(offset + 2, MAX_CSTR))
                    {
                        Some(name) => functions.push(name),
                        None => functions.push(format!("<unmapped-{hint_rva:08x}>")),
                    }
                }
                if functions.len() >= MAX_IMPORT_FUNCTIONS_PER_LIBRARY {
                    truncated = true;
                    break;
                }
                thunk_offset = thunk_offset.saturating_add(step);
            }
        }

        analysis.imports.push(ImportLibrary {
            library,
            functions,
            truncated,
        });
        descriptor = descriptor.saturating_add(20);
        if analysis.imports.len() >= MAX_IMPORT_LIBRARIES {
            warn(
                analysis,
                "PE_IMPORT_LIMIT",
                format!("import table truncated at {MAX_IMPORT_LIBRARIES} libraries"),
            );
            break;
        }
    }
}

fn parse_exports(
    reader: &Bytes,
    analysis: &mut BinaryAnalysis,
    directories: &[DataDirectory],
    sections: &[SectionMeta],
    headers_size: u32,
) -> Option<String> {
    let directory = directories.iter().find(|dir| dir.index == 0)?;
    let start = rva_to_offset(sections, headers_size, directory.virtual_address)?;
    let export_module = reader
        .u32_le(start + 12)
        .and_then(|rva| rva_to_offset(sections, headers_size, rva))
        .and_then(|offset| reader.c_str(offset, MAX_CSTR));

    let base = reader.u32_le(start + 16).unwrap_or(0);
    let number_of_functions = reader.u32_le(start + 20).unwrap_or(0);
    let number_of_names = reader.u32_le(start + 24).unwrap_or(0);
    let functions_rva = reader.u32_le(start + 28).unwrap_or(0);
    let names_rva = reader.u32_le(start + 32).unwrap_or(0);
    let ordinals_rva = reader.u32_le(start + 36).unwrap_or(0);

    if number_of_names as usize > MAX_EXPORTS {
        warn(
            analysis,
            "PE_EXPORT_LIMIT",
            format!("{number_of_names} exported names; only the first {MAX_EXPORTS} are parsed"),
        );
    }
    let count = number_of_names.min(MAX_EXPORTS as u32);

    let names_offset = rva_to_offset(sections, headers_size, names_rva);
    let ordinals_offset = rva_to_offset(sections, headers_size, ordinals_rva);
    let functions_offset = rva_to_offset(sections, headers_size, functions_rva);

    if let (Some(names_offset), Some(ordinals_offset), Some(functions_offset)) =
        (names_offset, ordinals_offset, functions_offset)
    {
        for index in 0..count as usize {
            let Some(name_rva) = reader.u32_le(names_offset + index * 4) else {
                break;
            };
            let Some(ordinal_index) = reader.u16_le(ordinals_offset + index * 2) else {
                break;
            };
            let ordinal_index = ordinal_index as u32;
            if ordinal_index >= number_of_functions {
                continue;
            }
            let address = reader
                .u32_le(functions_offset + ordinal_index as usize * 4)
                .unwrap_or(0) as u64;
            let ordinal = base.saturating_add(ordinal_index);
            let name = rva_to_offset(sections, headers_size, name_rva)
                .and_then(|offset| reader.c_str(offset, MAX_CSTR))
                .unwrap_or_else(|| format!("#{ordinal}"));
            analysis.exports.push(ExportSymbol {
                name,
                ordinal,
                address,
            });
        }
    }
    export_module
}

fn rva_to_offset(sections: &[SectionMeta], headers_size: u32, rva: u32) -> Option<usize> {
    for section in sections {
        let span = section.virtual_size.max(section.raw_size);
        if rva >= section.virtual_address
            && (rva as u64) < section.virtual_address as u64 + span as u64
        {
            let delta = rva - section.virtual_address;
            if delta < section.raw_size {
                return Some(section.raw_offset.saturating_add(delta) as usize);
            }
        }
    }
    if rva < headers_size {
        Some(rva as usize)
    } else {
        None
    }
}

fn file_range(offset: u64, size: u64, file_len: u64) -> Option<(usize, usize)> {
    let end = offset.checked_add(size)?;
    if size == 0 || end > file_len {
        return None;
    }
    Some((offset as usize, end as usize))
}

fn warn(analysis: &mut BinaryAnalysis, code: &str, message: impl Into<String>) {
    let artifact = analysis.artifact_sha256.clone();
    analysis
        .diagnostics
        .push(layertrace_core::Diagnostic::warning(code, message).with_artifact(artifact));
}

fn directory_name(index: u32) -> &'static str {
    match index {
        0 => "EXPORT",
        1 => "IMPORT",
        2 => "RESOURCE",
        3 => "EXCEPTION",
        4 => "SECURITY",
        5 => "BASE_RELOCATION",
        6 => "DEBUG",
        7 => "ARCHITECTURE",
        8 => "GLOBAL_POINTER",
        9 => "TLS",
        10 => "LOAD_CONFIG",
        11 => "BOUND_IMPORT",
        12 => "IAT",
        13 => "DELAY_IMPORT",
        14 => "CLR_RUNTIME",
        _ => "RESERVED",
    }
}

fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x014C => "x86",
        0x8664 => "x86-64",
        0x01C0 => "ARM",
        0x01C4 => "ARM Thumb-2",
        0xAA64 => "ARM64",
        0x0200 => "Itanium",
        0x0166 => "MIPS",
        0x5032 => "RISC-V 32",
        0x5064 => "RISC-V 64",
        0x6264 => "LoongArch 64",
        _ => "unknown machine",
    }
}

fn subsystem_name(subsystem: u16) -> &'static str {
    match subsystem {
        1 => "native",
        2 => "Windows GUI",
        3 => "Windows console",
        5 => "OS/2 console",
        7 => "POSIX console",
        9 => "Windows CE GUI",
        10 => "EFI application",
        11 => "EFI boot service driver",
        12 => "EFI runtime driver",
        13 => "EFI ROM",
        14 => "Xbox",
        16 => "Windows boot application",
        _ => "unknown subsystem",
    }
}

fn characteristic_flags(characteristics: u16) -> Vec<String> {
    let mut flags = Vec::new();
    for (bit, name) in [
        (0x0001u16, "RELOCS_STRIPPED"),
        (0x0002, "EXECUTABLE_IMAGE"),
        (0x0004, "LINE_NUMS_STRIPPED"),
        (0x0008, "LOCAL_SYMS_STRIPPED"),
        (0x0020, "LARGE_ADDRESS_AWARE"),
        (0x0100, "32BIT_MACHINE"),
        (0x0200, "DEBUG_STRIPPED"),
        (0x0400, "REMOVABLE_RUN_FROM_SWAP"),
        (0x0800, "NET_RUN_FROM_SWAP"),
        (0x1000, "SYSTEM"),
        (0x2000, "DLL"),
    ] {
        if characteristics & bit != 0 {
            flags.push(name.to_string());
        }
    }
    flags
}

fn is_packer_section_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "upx0"
            | "upx1"
            | "upx2"
            | ".upx"
            | ".aspack"
            | ".adata"
            | "mpress1"
            | "mpress2"
            | ".packed"
            | ".petite"
            | ".themida"
            | ".vmp0"
            | ".vmp1"
            | "pec2"
            | "pec2to"
            | ".enigma1"
            | ".enigma2"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal but structurally valid PE32 image with one section.
    fn minimal_pe() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x600];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        // COFF header at 0x84
        bytes[0x84..0x86].copy_from_slice(&0x014Cu16.to_le_bytes()); // x86
        bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // one section
        bytes[0x88..0x8C].copy_from_slice(&0x5F00_0000u32.to_le_bytes()); // timestamp
        bytes[0x94..0x96].copy_from_slice(&0xE0u16.to_le_bytes()); // optional header size
        bytes[0x96..0x98].copy_from_slice(&0x0102u16.to_le_bytes()); // executable + 32-bit
        // Optional header at 0x98
        let optional = 0x98;
        bytes[optional..optional + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
        bytes[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry point
        bytes[optional + 28..optional + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes()); // image base
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // section align
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file align
        bytes[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // size of image
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes()); // headers
        bytes[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes()); // console
        bytes[optional + 92..optional + 96].copy_from_slice(&16u32.to_le_bytes()); // directories
        // Section header at optional + 0xE0
        let section = optional + 0xE0;
        bytes[section..section + 5].copy_from_slice(b".text");
        bytes[section + 8..section + 12].copy_from_slice(&0x400u32.to_le_bytes()); // virtual size
        bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // RVA
        bytes[section + 16..section + 20].copy_from_slice(&0x400u32.to_le_bytes()); // raw size
        bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw offset
        bytes[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // code|exec|read
        // Section payload
        for (index, byte) in bytes[0x200..0x600].iter_mut().enumerate() {
            *byte = index as u8;
        }
        bytes
    }

    #[test]
    fn parses_minimal_pe() {
        let data = minimal_pe();
        let mut analysis = BinaryAnalysis::new(layertrace_core::sha256_hex(&data));
        parse(&data, &mut analysis);
        let pe = analysis.pe.as_ref().expect("PE info");
        assert_eq!(pe.machine_name, "x86");
        assert!(!pe.is_64_bit);
        assert_eq!(pe.subsystem_name, "Windows console");
        assert_eq!(pe.entry_point_rva, 0x1000);
        assert_eq!(pe.image_base, 0x0040_0000);
        assert_eq!(analysis.sections.len(), 1);
        assert_eq!(analysis.sections[0].name, ".text");
        assert!(analysis.sections[0].executable);
        assert!(!analysis.sections[0].writable);
        assert!(
            analysis.diagnostics.is_empty(),
            "{:?}",
            analysis.diagnostics
        );
    }

    #[test]
    fn truncated_pe_does_not_panic() {
        let data = minimal_pe();
        for len in 0..data.len() {
            let mut analysis = BinaryAnalysis::new("00".repeat(32));
            parse(&data[..len], &mut analysis);
        }
    }

    #[test]
    fn absurd_offsets_do_not_panic() {
        let mut data = minimal_pe();
        data[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut analysis = BinaryAnalysis::new("00".repeat(32));
        parse(&data, &mut analysis);
        assert!(analysis.pe.is_none());

        let mut data = minimal_pe();
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x94..0x96].copy_from_slice(&u16::MAX.to_le_bytes());
        let mut analysis = BinaryAnalysis::new("00".repeat(32));
        parse(&data, &mut analysis);
    }

    #[test]
    fn high_entropy_section_is_flagged_as_probable() {
        let mut data = minimal_pe();
        // Fill the section with pseudo-random, high-entropy data.
        let mut state = 0x1234_5678u32;
        for byte in &mut data[0x200..0x600] {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        let mut analysis = BinaryAnalysis::new(layertrace_core::sha256_hex(&data));
        parse(&data, &mut analysis);
        assert!(analysis.pe.is_some());
        assert!(
            analysis
                .indicators
                .iter()
                .any(|indicator| indicator.code == "high_entropy_section")
        );
        assert!(
            analysis
                .indicators
                .iter()
                .all(|indicator| indicator.confidence != Confidence::Confirmed)
        );
    }

    #[test]
    fn section_count_is_capped() {
        let mut data = minimal_pe();
        let huge_count = 300u16;
        data.resize(0x178 + huge_count as usize * 40 + 0x200, 0);
        data[0x86..0x88].copy_from_slice(&huge_count.to_le_bytes());
        let mut analysis = BinaryAnalysis::new("00".repeat(32));
        parse(&data, &mut analysis);
        assert_eq!(analysis.sections.len(), MAX_SECTIONS);
        assert!(
            analysis
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "PE_SECTION_LIMIT")
        );
    }

    #[test]
    fn all_ones_input_is_rejected_without_panicking() {
        let mut analysis = BinaryAnalysis::new("00".repeat(32));
        parse(&[0xFFu8; 512], &mut analysis);
        assert!(analysis.pe.is_none());
    }

    #[test]
    fn rva_mapping_prefers_sections_then_headers() {
        let sections = [SectionMeta {
            virtual_address: 0x1000,
            virtual_size: 0x300,
            raw_offset: 0x400,
            raw_size: 0x200,
        }];
        assert_eq!(rva_to_offset(&sections, 0x200, 0x1000), Some(0x400));
        assert_eq!(rva_to_offset(&sections, 0x200, 0x1100), Some(0x500));
        assert_eq!(rva_to_offset(&sections, 0x200, 0x100), Some(0x100));
        assert_eq!(rva_to_offset(&sections, 0x200, 0x5000), None);
        // Inside the virtual span but past raw data: not mapped.
        assert_eq!(rva_to_offset(&sections, 0x200, 0x1250), None);
    }
}
