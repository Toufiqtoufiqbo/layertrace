//! ELF (Executable and Linkable Format) static parser.
//!
//! Parses the identification and header, program headers (interpreter,
//! dynamic section, GNU_STACK), section headers with names, dynamic libraries
//! and dynamic symbols. All offsets are bounds-checked.

use layertrace_core::Confidence;

use crate::bytes::Bytes;
use crate::entropy::{round_entropy, shannon_entropy};
use crate::model::{BinaryAnalysis, ElfInfo, ExportSymbol, ImportLibrary, Indicator, SectionInfo};

const MAX_PROGRAM_HEADERS: usize = 64;
const MAX_SECTIONS: usize = 256;
const MAX_DYNAMIC_ENTRIES: usize = 1024;
const MAX_SYMBOLS: usize = 2048;
const MAX_CSTR: usize = 512;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_GNU_STACK: u32 = 0x6474_E551;

const SHT_NOBITS: u32 = 8;
const SHT_DYNSYM: u32 = 11;

#[derive(Debug, Clone)]
struct SectionMeta {
    name_index: u32,
    section_type: u32,
    flags: u64,
    address: u64,
    offset: u64,
    size: u64,
    link: u32,
    name: String,
}

pub(crate) fn parse(data: &[u8], analysis: &mut BinaryAnalysis) {
    let reader = Bytes::new(data);
    let Some(class) = reader.u8(4) else {
        warn(
            analysis,
            "ELF_TRUNCATED",
            "file is too small for an ELF header",
        );
        return;
    };
    let is_64 = match class {
        1 => false,
        2 => true,
        other => {
            warn(
                analysis,
                "ELF_BAD_CLASS",
                format!("unknown ELF class {other}"),
            );
            return;
        }
    };
    let little = match reader.u8(5) {
        Some(1) => true,
        Some(2) => false,
        _ => {
            warn(
                analysis,
                "ELF_BAD_DATA_ENCODING",
                "unknown ELF data encoding",
            );
            return;
        }
    };

    let os_abi = reader.u8(7).unwrap_or(0);
    let e_type = read_u16(&reader, little, 16).unwrap_or(0);
    let machine = read_u16(&reader, little, 18).unwrap_or(0);
    let entry_point = if is_64 {
        read_u64(&reader, little, 24).unwrap_or(0)
    } else {
        read_u32(&reader, little, 24).map(u64::from).unwrap_or(0)
    };

    let (
        program_offset,
        section_offset,
        program_entry_size,
        program_count,
        section_entry_size,
        section_count,
        shstrndx,
    ) = if is_64 {
        (
            read_u64(&reader, little, 32).unwrap_or(0) as usize,
            read_u64(&reader, little, 40).unwrap_or(0) as usize,
            read_u16(&reader, little, 54).unwrap_or(0) as usize,
            read_u16(&reader, little, 56).unwrap_or(0),
            read_u16(&reader, little, 58).unwrap_or(0) as usize,
            read_u16(&reader, little, 60).unwrap_or(0),
            read_u16(&reader, little, 62).unwrap_or(0),
        )
    } else {
        (
            read_u32(&reader, little, 28).unwrap_or(0) as usize,
            read_u32(&reader, little, 32).unwrap_or(0) as usize,
            read_u16(&reader, little, 42).unwrap_or(0) as usize,
            read_u16(&reader, little, 44).unwrap_or(0),
            read_u16(&reader, little, 46).unwrap_or(0) as usize,
            read_u16(&reader, little, 48).unwrap_or(0),
            read_u16(&reader, little, 50).unwrap_or(0),
        )
    };

    // ------------------------------------------------------ program headers
    let mut load_segments: Vec<(u64, u64, u64)> = Vec::new(); // (vaddr, offset, filesz)
    let mut interpreter: Option<String> = None;
    let mut dynamic_entries: Vec<(i64, u64)> = Vec::new();
    let mut executable_stack = false;

    let program_total = program_count as usize;
    if program_total > MAX_PROGRAM_HEADERS {
        warn(
            analysis,
            "ELF_PROGRAM_HEADER_LIMIT",
            format!("{program_total} program headers; only {MAX_PROGRAM_HEADERS} are parsed"),
        );
    }
    for index in 0..program_total.min(MAX_PROGRAM_HEADERS) {
        if program_entry_size == 0 {
            break;
        }
        let base = program_offset.saturating_add(index.saturating_mul(program_entry_size));
        let Some(p_type) = read_u32(&reader, little, base) else {
            break;
        };
        let (offset, vaddr, file_size, flags) = if is_64 {
            (
                read_u64(&reader, little, base + 8),
                read_u64(&reader, little, base + 16),
                read_u64(&reader, little, base + 32),
                read_u32(&reader, little, base + 4),
            )
        } else {
            (
                read_u32(&reader, little, base + 4).map(u64::from),
                read_u32(&reader, little, base + 8).map(u64::from),
                read_u32(&reader, little, base + 16).map(u64::from),
                read_u32(&reader, little, base + 24),
            )
        };
        match p_type {
            PT_LOAD => {
                if let (Some(offset), Some(vaddr), Some(file_size)) = (offset, vaddr, file_size) {
                    load_segments.push((vaddr, offset, file_size));
                }
            }
            PT_DYNAMIC => {
                if let (Some(offset), Some(file_size)) = (offset, file_size) {
                    let entry_size = if is_64 { 16usize } else { 8usize };
                    let count = ((file_size as usize) / entry_size).min(MAX_DYNAMIC_ENTRIES);
                    for entry_index in 0..count {
                        let Some(entry_base) =
                            (offset as usize).checked_add(entry_index * entry_size)
                        else {
                            break;
                        };
                        let (tag, value) = if is_64 {
                            let Some(value_offset) = entry_base.checked_add(8) else {
                                break;
                            };
                            (
                                read_u64(&reader, little, entry_base).map(|value| value as i64),
                                read_u64(&reader, little, value_offset),
                            )
                        } else {
                            let Some(value_offset) = entry_base.checked_add(4) else {
                                break;
                            };
                            (
                                read_u32(&reader, little, entry_base)
                                    .map(|value| value as i32 as i64),
                                read_u32(&reader, little, value_offset).map(u64::from),
                            )
                        };
                        if let (Some(tag), Some(value)) = (tag, value) {
                            if tag == 0 {
                                break;
                            }
                            dynamic_entries.push((tag, value));
                        }
                    }
                }
            }
            PT_INTERP => {
                if let (Some(offset), Some(file_size)) = (offset, file_size) {
                    interpreter = reader.c_str(offset as usize, (file_size as usize).min(MAX_CSTR));
                }
            }
            PT_GNU_STACK => {
                executable_stack = flags.unwrap_or(0) & 0x1 != 0;
            }
            _ => {}
        }
    }

    // Dynamic string table (resolved through PT_LOAD mappings).
    let string_table_offset = dynamic_entries
        .iter()
        .find(|(tag, _)| *tag == 5)
        .and_then(|(_, address)| vaddr_to_offset(&load_segments, *address));
    let mut needed_libraries = Vec::new();
    let mut soname = None;
    let mut runpath = None;
    if let Some(string_table) = string_table_offset {
        for (tag, value) in &dynamic_entries {
            let string_offset = string_table.saturating_add(*value as usize);
            match tag {
                1 => {
                    if let Some(name) = reader.c_str(string_offset, MAX_CSTR) {
                        needed_libraries.push(name);
                    }
                }
                14 => soname = reader.c_str(string_offset, MAX_CSTR),
                15 | 29 => runpath = reader.c_str(string_offset, MAX_CSTR),
                _ => {}
            }
        }
    }

    // ------------------------------------------------------ section headers
    let section_total = section_count as usize;
    if section_total > MAX_SECTIONS {
        warn(
            analysis,
            "ELF_SECTION_LIMIT",
            format!("{section_total} section headers; only {MAX_SECTIONS} are parsed"),
        );
    }
    let mut sections_meta: Vec<SectionMeta> = Vec::new();
    for index in 0..section_total.min(MAX_SECTIONS) {
        if section_entry_size == 0 {
            break;
        }
        let base = section_offset.saturating_add(index.saturating_mul(section_entry_size));
        let header_size = if is_64 { 64 } else { 40 };
        if reader.slice(base, header_size).is_none() {
            warn(
                analysis,
                "ELF_TRUNCATED",
                format!("section header #{index} is beyond the end of the file"),
            );
            break;
        }
        let (name_index, section_type, flags, address, offset, size, link) = if is_64 {
            (
                read_u32(&reader, little, base).unwrap_or(0),
                read_u32(&reader, little, base + 4).unwrap_or(0),
                read_u64(&reader, little, base + 8).unwrap_or(0),
                read_u64(&reader, little, base + 16).unwrap_or(0),
                read_u64(&reader, little, base + 24).unwrap_or(0),
                read_u64(&reader, little, base + 32).unwrap_or(0),
                read_u32(&reader, little, base + 40).unwrap_or(0),
            )
        } else {
            (
                read_u32(&reader, little, base).unwrap_or(0),
                read_u32(&reader, little, base + 4).unwrap_or(0),
                read_u32(&reader, little, base + 8)
                    .map(u64::from)
                    .unwrap_or(0),
                read_u32(&reader, little, base + 12)
                    .map(u64::from)
                    .unwrap_or(0),
                read_u32(&reader, little, base + 16)
                    .map(u64::from)
                    .unwrap_or(0),
                read_u32(&reader, little, base + 20)
                    .map(u64::from)
                    .unwrap_or(0),
                read_u32(&reader, little, base + 24).unwrap_or(0),
            )
        };
        sections_meta.push(SectionMeta {
            name_index,
            section_type,
            flags,
            address,
            offset,
            size,
            link,
            name: String::new(),
        });
    }

    // Resolve section names from the section-header string table.
    if let Some(string_section) = sections_meta.get(shstrndx as usize) {
        let string_offset = string_section.offset as usize;
        for section in &mut sections_meta {
            section.name = reader
                .c_str(
                    string_offset.saturating_add(section.name_index as usize),
                    MAX_CSTR,
                )
                .unwrap_or_default();
        }
    }

    let file_len = data.len() as u64;
    for (index, section) in sections_meta.iter().enumerate() {
        if index == 0 {
            // Section 0 is the reserved null entry.
            continue;
        }
        let (file_size, entropy) = if section.section_type == SHT_NOBITS {
            (0, 0.0)
        } else {
            match file_range(section.offset, section.size, file_len) {
                Some((start, end)) => (section.size, shannon_entropy(&data[start..end])),
                None => {
                    if section.size > 0 {
                        warn(
                            analysis,
                            "ELF_SECTION_OUT_OF_BOUNDS",
                            format!(
                                "section '{}' range 0x{:x}+{} is outside the file",
                                section.name, section.offset, section.size
                            ),
                        );
                    }
                    (0, 0.0)
                }
            }
        };
        analysis.sections.push(SectionInfo {
            name: section.name.clone(),
            virtual_address: section.address,
            virtual_size: section.size,
            file_offset: section.offset,
            file_size,
            entropy: round_entropy(entropy),
            executable: section.flags & 0x4 != 0,
            writable: section.flags & 0x1 != 0,
            readable: section.flags & 0x2 != 0,
        });
    }

    // ------------------------------------------------------ dynamic symbols
    let mut undefined_symbols: Vec<String> = Vec::new();
    let mut symbols_truncated = false;
    for section in &sections_meta {
        if section.section_type != SHT_DYNSYM {
            continue;
        }
        let Some(string_section) = sections_meta.get(section.link as usize) else {
            continue;
        };
        let entry_size = if is_64 { 24usize } else { 16usize };
        let total = (section.size as usize) / entry_size;
        if total > MAX_SYMBOLS {
            symbols_truncated = true;
        }
        for index in 0..total.min(MAX_SYMBOLS) {
            let base = (section.offset as usize).saturating_add(index * entry_size);
            let name_index = read_u32(&reader, little, base).unwrap_or(0);
            if name_index == 0 {
                continue;
            }
            let Some(name) = reader.c_str(
                (string_section.offset as usize).saturating_add(name_index as usize),
                MAX_CSTR,
            ) else {
                continue;
            };
            let (info, section_index, value) = if is_64 {
                (
                    reader.u8(base + 4).unwrap_or(0),
                    read_u16(&reader, little, base + 6).unwrap_or(0),
                    read_u64(&reader, little, base + 8).unwrap_or(0),
                )
            } else {
                (
                    reader.u8(base + 12).unwrap_or(0),
                    read_u16(&reader, little, base + 14).unwrap_or(0),
                    read_u32(&reader, little, base + 4)
                        .map(u64::from)
                        .unwrap_or(0),
                )
            };
            if section_index == 0 {
                undefined_symbols.push(name);
            } else {
                let binding = info >> 4;
                if binding == 1 || binding == 2 {
                    analysis.exports.push(ExportSymbol {
                        name,
                        ordinal: index as u32,
                        address: value,
                    });
                }
            }
        }
    }

    for library in &needed_libraries {
        analysis.imports.push(ImportLibrary {
            library: library.clone(),
            functions: Vec::new(),
            truncated: false,
        });
    }
    if !undefined_symbols.is_empty() {
        analysis.imports.push(ImportLibrary {
            library: "(dynamic undefined symbols)".into(),
            functions: undefined_symbols,
            truncated: symbols_truncated,
        });
    }

    analysis.elf = Some(ElfInfo {
        class: if is_64 { "ELF64" } else { "ELF32" }.into(),
        endianness: if little { "little" } else { "big" }.into(),
        os_abi: os_abi_name(os_abi).into(),
        e_type,
        type_name: type_name(e_type).into(),
        machine,
        machine_name: machine_name(machine).into(),
        entry_point,
        program_header_count: program_count,
        section_header_count: section_count,
        interpreter,
        needed_libraries,
        soname,
        runpath,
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
    if section_total == 0 {
        analysis.indicators.push(Indicator {
            code: "section_headers_stripped".into(),
            description: "ELF has no section headers (stripped or packed)".into(),
            confidence: Confidence::Probable,
        });
    }
    if executable_stack {
        analysis.indicators.push(Indicator {
            code: "executable_stack".into(),
            description: "PT_GNU_STACK requests an executable stack".into(),
            confidence: Confidence::Confirmed,
        });
    }
}

fn vaddr_to_offset(segments: &[(u64, u64, u64)], address: u64) -> Option<usize> {
    for (vaddr, offset, file_size) in segments {
        if address >= *vaddr && address < vaddr.saturating_add(*file_size) {
            return Some(offset.saturating_add(address - vaddr) as usize);
        }
    }
    None
}

fn file_range(offset: u64, size: u64, file_len: u64) -> Option<(usize, usize)> {
    let end = offset.checked_add(size)?;
    if size == 0 || end > file_len {
        return None;
    }
    Some((offset as usize, end as usize))
}

fn read_u16(reader: &Bytes, little: bool, offset: usize) -> Option<u16> {
    if little {
        reader.u16_le(offset)
    } else {
        reader.u16_be(offset)
    }
}

fn read_u32(reader: &Bytes, little: bool, offset: usize) -> Option<u32> {
    if little {
        reader.u32_le(offset)
    } else {
        reader.u32_be(offset)
    }
}

fn read_u64(reader: &Bytes, little: bool, offset: usize) -> Option<u64> {
    if little {
        reader.u64_le(offset)
    } else {
        reader.u64_be(offset)
    }
}

fn warn(analysis: &mut BinaryAnalysis, code: &str, message: impl Into<String>) {
    let artifact = analysis.artifact_sha256.clone();
    analysis
        .diagnostics
        .push(layertrace_core::Diagnostic::warning(code, message).with_artifact(artifact));
}

fn type_name(e_type: u16) -> &'static str {
    match e_type {
        0 => "NONE",
        1 => "REL (relocatable)",
        2 => "EXEC (executable)",
        3 => "DYN (shared object or PIE)",
        4 => "CORE (core dump)",
        _ => "unknown",
    }
}

fn machine_name(machine: u16) -> &'static str {
    match machine {
        0 => "no machine",
        2 => "SPARC",
        3 => "x86",
        8 => "MIPS",
        20 => "PowerPC",
        21 => "PowerPC64",
        22 => "IBM S/390",
        40 => "ARM",
        62 => "x86-64",
        183 => "AArch64",
        243 => "RISC-V",
        258 => "LoongArch",
        _ => "unknown machine",
    }
}

fn os_abi_name(os_abi: u8) -> &'static str {
    match os_abi {
        0 => "System V",
        1 => "HP-UX",
        2 => "NetBSD",
        3 => "Linux",
        6 => "Solaris",
        7 => "AIX",
        8 => "IRIX",
        9 => "FreeBSD",
        10 => "Tru64",
        12 => "OpenBSD",
        13 => "OpenVMS",
        17 => "CloudABI",
        97 => "ARM EABI",
        255 => "Standalone",
        _ => "unknown ABI",
    }
}

fn is_packer_section_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        ".upx0" | ".upx1" | ".upx2" | "upx!" | ".packed" | ".aspack" | ".adata"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal ELF64 with a .shstrtab and an executable .text section.
    fn minimal_elf64() -> Vec<u8> {
        let shstrtab: &[u8] = b"\0.shstrtab\0.text\0";
        let shstrtab_offset = 64 + 3 * 64; // after ehdr and three section headers
        let text_offset = shstrtab_offset + shstrtab.len();
        let mut bytes = vec![0u8; text_offset + 16];

        // Identification
        bytes[0..4].copy_from_slice(b"\x7FELF");
        bytes[4] = 2; // 64-bit
        bytes[5] = 1; // little endian
        bytes[6] = 1; // version
        // Header
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        bytes[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86-64
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // entry
        bytes[40..48].copy_from_slice(&64u64.to_le_bytes()); // e_shoff
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        bytes[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
        bytes[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx

        // Section 1: .shstrtab
        let sh1 = 64 + 64;
        bytes[sh1..sh1 + 4].copy_from_slice(&1u32.to_le_bytes()); // name index
        bytes[sh1 + 4..sh1 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        bytes[sh1 + 24..sh1 + 32].copy_from_slice(&(shstrtab_offset as u64).to_le_bytes());
        bytes[sh1 + 32..sh1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

        // Section 2: .text
        let sh2 = 64 + 128;
        bytes[sh2..sh2 + 4].copy_from_slice(&11u32.to_le_bytes()); // name index
        bytes[sh2 + 4..sh2 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        bytes[sh2 + 8..sh2 + 16].copy_from_slice(&0x6u64.to_le_bytes()); // ALLOC | EXEC
        bytes[sh2 + 16..sh2 + 24].copy_from_slice(&0x401000u64.to_le_bytes());
        bytes[sh2 + 24..sh2 + 32].copy_from_slice(&(text_offset as u64).to_le_bytes());
        bytes[sh2 + 32..sh2 + 40].copy_from_slice(&16u64.to_le_bytes());

        bytes[shstrtab_offset..shstrtab_offset + shstrtab.len()].copy_from_slice(shstrtab);
        for (index, byte) in bytes[text_offset..].iter_mut().enumerate() {
            *byte = index as u8;
        }
        bytes
    }

    #[test]
    fn parses_minimal_elf64() {
        let data = minimal_elf64();
        let mut analysis = BinaryAnalysis::new(layertrace_core::sha256_hex(&data));
        parse(&data, &mut analysis);
        let elf = analysis.elf.as_ref().expect("ELF info");
        assert_eq!(elf.class, "ELF64");
        assert_eq!(elf.endianness, "little");
        assert_eq!(elf.machine_name, "x86-64");
        assert_eq!(elf.type_name, "EXEC (executable)");
        assert_eq!(elf.entry_point, 0x401000);
        assert_eq!(elf.section_header_count, 3);
        assert!(
            analysis.diagnostics.is_empty(),
            "{:?}",
            analysis.diagnostics
        );
        let text = analysis
            .sections
            .iter()
            .find(|section| section.name == ".text")
            .expect(".text section");
        assert!(text.executable);
        assert!(text.readable);
        assert!(!text.writable);
        assert_eq!(text.file_size, 16);
    }

    #[test]
    fn truncated_elf_does_not_panic() {
        let data = minimal_elf64();
        for len in 0..data.len().min(300) {
            let mut analysis = BinaryAnalysis::new("00".repeat(32));
            parse(&data[..len], &mut analysis);
        }
    }

    #[test]
    fn absurd_offsets_do_not_panic() {
        let mut data = minimal_elf64();
        data[32..40].copy_from_slice(&u64::MAX.to_le_bytes()); // e_phoff
        data[40..48].copy_from_slice(&u64::MAX.to_le_bytes()); // e_shoff
        data[56..58].copy_from_slice(&u16::MAX.to_le_bytes()); // e_phnum
        data[60..62].copy_from_slice(&u16::MAX.to_le_bytes()); // e_shnum
        let mut analysis = BinaryAnalysis::new("00".repeat(32));
        parse(&data, &mut analysis);
        assert!(analysis.elf.is_some());
    }

    #[test]
    fn big_endian_header_is_parsed() {
        let mut data = minimal_elf64();
        data[5] = 2; // big endian: flip all multibyte header fields we care about
        data[16..18].copy_from_slice(&2u16.to_be_bytes());
        data[18..20].copy_from_slice(&62u16.to_be_bytes());
        data[62..64].copy_from_slice(&0u16.to_be_bytes());
        data[60..62].copy_from_slice(&0u16.to_be_bytes());
        data[40..48].copy_from_slice(&0u64.to_be_bytes());
        let mut analysis = BinaryAnalysis::new("00".repeat(32));
        parse(&data, &mut analysis);
        let elf = analysis.elf.as_ref().unwrap();
        assert_eq!(elf.endianness, "big");
        assert_eq!(elf.machine_name, "x86-64");
    }
}
