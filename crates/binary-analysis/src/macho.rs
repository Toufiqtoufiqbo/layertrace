//! Mach-O static parser (thin and universal binaries).
//!
//! Parses the header, load commands, segments and sections, linked dynamic
//! libraries, install name, entry point and encryption flag. Symbol tables are
//! out of scope for V0.1 and documented as such.

use layertrace_core::Confidence;

use crate::bytes::Bytes;
use crate::entropy::{round_entropy, shannon_entropy};
use crate::model::{BinaryAnalysis, FatArch, Indicator, MachOInfo, SectionInfo};

const LC_SEGMENT: u32 = 0x1;
const LC_SYMTAB: u32 = 0x2;
const LC_LOAD_DYLIB: u32 = 0xC;
const LC_ID_DYLIB: u32 = 0xD;
const LC_SEGMENT_64: u32 = 0x19;
const LC_ENCRYPTION_INFO: u32 = 0x21;
const LC_ENCRYPTION_INFO_64: u32 = 0x2C;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001F;
const LC_MAIN: u32 = 0x8000_0028;

const MAX_LOAD_COMMANDS: usize = 512;
const MAX_SECTIONS: usize = 512;
const MAX_DYLIB_COMMANDS: usize = 64;

pub(crate) fn parse(data: &[u8], analysis: &mut BinaryAnalysis) {
    let reader = Bytes::new(data);
    let Some(raw_magic) = reader.u32_be(0) else {
        warn(
            analysis,
            "MACHO_TRUNCATED",
            "file is too small for a Mach-O header",
        );
        return;
    };
    match raw_magic {
        0xCAFE_BABE => parse_fat(data, analysis, false),
        0xCAFE_BABF => parse_fat(data, analysis, true),
        0xFEED_FACE => parse_thin(data, analysis, false, false),
        0xCEFA_EDFE => parse_thin(data, analysis, false, true),
        0xFEED_FACF => parse_thin(data, analysis, true, false),
        0xCFFA_EDFE => parse_thin(data, analysis, true, true),
        other => warn(
            analysis,
            "MACHO_BAD_MAGIC",
            format!("unrecognized Mach-O magic 0x{other:08x}"),
        ),
    }
}

fn parse_fat(data: &[u8], analysis: &mut BinaryAnalysis, is_64: bool) {
    let reader = Bytes::new(data);
    let Some(count) = reader.u32_be(4) else {
        warn(analysis, "MACHO_TRUNCATED", "fat header is truncated");
        return;
    };
    if count == 0 || count > 32 {
        warn(
            analysis,
            "MACHO_BAD_FAT_HEADER",
            format!("implausible fat architecture count {count}"),
        );
        return;
    }
    let entry_size = if is_64 { 32usize } else { 20usize };
    let mut architectures = Vec::new();
    for index in 0..count as usize {
        let base = 8 + index * entry_size;
        let Some(cpu_type) = reader.u32_be(base) else {
            warn(
                analysis,
                "MACHO_TRUNCATED",
                "fat architecture table is truncated",
            );
            break;
        };
        let (offset, size) = if is_64 {
            (
                reader.u64_be(base + 8).unwrap_or(0),
                reader.u64_be(base + 16).unwrap_or(0),
            )
        } else {
            (
                reader.u32_be(base + 8).map(u64::from).unwrap_or(0),
                reader.u32_be(base + 12).map(u64::from).unwrap_or(0),
            )
        };
        architectures.push(FatArch {
            cpu_type,
            cpu_name: cpu_name(cpu_type).to_string(),
            offset,
            size,
        });
    }

    if let Some(first) = architectures.first() {
        let start = first.offset as usize;
        let end = start.saturating_add(first.size as usize);
        if let Some(slice) = data.get(start..end) {
            let (thin_is_64, thin_little) = match slice.get(0..4) {
                Some([0xCF, 0xFA, 0xED, 0xFE]) => (true, true),
                Some([0xFE, 0xED, 0xFA, 0xCF]) => (true, false),
                Some([0xCE, 0xFA, 0xED, 0xFE]) => (false, true),
                Some([0xFE, 0xED, 0xFA, 0xCE]) => (false, false),
                _ => {
                    warn(
                        analysis,
                        "MACHO_FAT_SLICE_UNKNOWN",
                        "fat architecture slice is not a recognized Mach-O image",
                    );
                    return;
                }
            };
            parse_thin(slice, analysis, thin_is_64, thin_little);
            if let Some(info) = analysis.macho.as_mut() {
                info.fat_architectures = architectures;
            }
        } else {
            warn(
                analysis,
                "MACHO_FAT_SLICE_OUT_OF_BOUNDS",
                "fat architecture slice points outside the file",
            );
        }
    }
}

fn parse_thin(data: &[u8], analysis: &mut BinaryAnalysis, is_64: bool, little: bool) {
    let reader = Bytes::new(data);
    let header_size = if is_64 { 32usize } else { 28usize };
    if data.len() < header_size {
        warn(analysis, "MACHO_TRUNCATED", "Mach-O header is truncated");
        return;
    }
    let read_u32 = |offset: usize| {
        if little {
            reader.u32_le(offset)
        } else {
            reader.u32_be(offset)
        }
    };
    let read_u64 = |offset: usize| {
        if little {
            reader.u64_le(offset)
        } else {
            reader.u64_be(offset)
        }
    };

    let cpu_type = read_u32(4).unwrap_or(0);
    let file_type = read_u32(12).unwrap_or(0);
    let number_of_commands = read_u32(16).unwrap_or(0);
    let flags = read_u32(24).unwrap_or(0);

    let mut info = MachOInfo {
        is_64_bit: is_64,
        endianness: if little { "little" } else { "big" }.into(),
        cpu_type,
        cpu_name: cpu_name(cpu_type).to_string(),
        file_type,
        file_type_name: file_type_name(file_type).to_string(),
        number_of_commands,
        flags,
        fat_architectures: Vec::new(),
        dylibs: Vec::new(),
        install_name: None,
        entry_point: None,
        encrypted: false,
    };

    let mut command_offset = header_size;
    let total_commands = (number_of_commands as usize).min(MAX_LOAD_COMMANDS);
    if number_of_commands as usize > MAX_LOAD_COMMANDS {
        warn(
            analysis,
            "MACHO_LOAD_COMMAND_LIMIT",
            format!("{number_of_commands} load commands; only {MAX_LOAD_COMMANDS} are parsed"),
        );
    }

    for _ in 0..total_commands {
        let Some(command) = read_u32(command_offset) else {
            warn(analysis, "MACHO_TRUNCATED", "load command is truncated");
            break;
        };
        let Some(command_size) = read_u32(command_offset + 4).map(|size| size as usize) else {
            break;
        };
        if command_size < 8 || reader.slice(command_offset, command_size).is_none() {
            warn(
                analysis,
                "MACHO_BAD_LOAD_COMMAND",
                format!(
                    "load command 0x{command:08x} at 0x{command_offset:x} has invalid size {command_size}"
                ),
            );
            break;
        }
        match command {
            LC_SEGMENT => parse_segment_32(
                &reader,
                data,
                analysis,
                command_offset,
                command_size,
                little,
            ),
            LC_SEGMENT_64 => parse_segment_64(
                &reader,
                data,
                analysis,
                command_offset,
                command_size,
                little,
            ),
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB => {
                let name_offset = read_u32(command_offset + 8).unwrap_or(0) as usize;
                if info.dylibs.len() < MAX_DYLIB_COMMANDS {
                    if let Some(name) = reader.c_str(command_offset + name_offset, 512) {
                        info.dylibs.push(name);
                    }
                }
            }
            LC_ID_DYLIB => {
                let name_offset = read_u32(command_offset + 8).unwrap_or(0) as usize;
                info.install_name = reader.c_str(command_offset + name_offset, 512);
            }
            LC_MAIN => {
                info.entry_point = read_u64(command_offset + 8);
            }
            LC_ENCRYPTION_INFO | LC_ENCRYPTION_INFO_64 => {
                let crypt_id = read_u32(command_offset + 16).unwrap_or(0);
                if crypt_id != 0 {
                    info.encrypted = true;
                }
            }
            LC_SYMTAB => {
                // Symbol-table parsing is deferred to a later version.
            }
            _ => {}
        }
        command_offset = command_offset.saturating_add(command_size);
    }

    if info.encrypted {
        analysis.indicators.push(Indicator {
            code: "encrypted_binary".into(),
            description: "Mach-O encryption info declares encrypted contents (cryptid != 0)".into(),
            confidence: Confidence::Confirmed,
        });
    }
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
    }

    analysis.macho = Some(info);
}

fn parse_segment_32(
    reader: &Bytes,
    data: &[u8],
    analysis: &mut BinaryAnalysis,
    base: usize,
    size: usize,
    little: bool,
) {
    let read_u32 = |offset: usize| {
        if little {
            reader.u32_le(offset)
        } else {
            reader.u32_be(offset)
        }
    };
    let init_protection = read_u32(base + 44).unwrap_or(0);
    let number_of_sections = read_u32(base + 48).unwrap_or(0) as usize;
    let section_base = base + 56;
    for index in 0..number_of_sections.min(MAX_SECTIONS) {
        let offset = section_base + index * 68;
        if offset + 68 > base + size {
            break;
        }
        let Some(raw_name) = reader.slice(offset, 16) else {
            break;
        };
        let name = trim_name(raw_name);
        let address = read_u32(offset + 32).unwrap_or(0) as u64;
        let section_size = read_u32(offset + 36).unwrap_or(0) as u64;
        let file_offset = read_u32(offset + 40).unwrap_or(0) as u64;
        let flags = read_u32(offset + 56).unwrap_or(0);
        push_section(
            analysis,
            data,
            name,
            address,
            section_size,
            file_offset,
            section_size,
            flags,
            init_protection,
        );
    }
}

fn parse_segment_64(
    reader: &Bytes,
    data: &[u8],
    analysis: &mut BinaryAnalysis,
    base: usize,
    size: usize,
    little: bool,
) {
    let read_u32 = |offset: usize| {
        if little {
            reader.u32_le(offset)
        } else {
            reader.u32_be(offset)
        }
    };
    let read_u64 = |offset: usize| {
        if little {
            reader.u64_le(offset)
        } else {
            reader.u64_be(offset)
        }
    };
    let init_protection = read_u32(base + 60).unwrap_or(0);
    let number_of_sections = read_u32(base + 64).unwrap_or(0) as usize;
    let section_base = base + 72;
    for index in 0..number_of_sections.min(MAX_SECTIONS) {
        let offset = section_base + index * 80;
        if offset + 80 > base + size {
            break;
        }
        let Some(raw_name) = reader.slice(offset, 16) else {
            break;
        };
        let name = trim_name(raw_name);
        let address = read_u64(offset + 32).unwrap_or(0);
        let section_size = read_u64(offset + 40).unwrap_or(0);
        let file_offset = read_u32(offset + 48).unwrap_or(0) as u64;
        let flags = read_u32(offset + 64).unwrap_or(0);
        push_section(
            analysis,
            data,
            name,
            address,
            section_size,
            file_offset,
            section_size,
            flags,
            init_protection,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn push_section(
    analysis: &mut BinaryAnalysis,
    data: &[u8],
    name: String,
    virtual_address: u64,
    virtual_size: u64,
    file_offset: u64,
    file_size: u64,
    flags: u32,
    init_protection: u32,
) {
    let start = file_offset as usize;
    let end = start.saturating_add(file_size as usize).min(data.len());
    let entropy = if start < end {
        shannon_entropy(&data[start..end])
    } else {
        0.0
    };
    analysis.sections.push(SectionInfo {
        name,
        virtual_address,
        virtual_size,
        file_offset,
        file_size,
        entropy: round_entropy(entropy),
        executable: flags & 0x8000_0000 != 0 || init_protection & 0x4 != 0,
        writable: init_protection & 0x2 != 0,
        readable: init_protection & 0x1 != 0,
    });
}

fn trim_name(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw.split(|byte| *byte == 0).next().unwrap_or_default()).into_owned()
}

fn warn(analysis: &mut BinaryAnalysis, code: &str, message: impl Into<String>) {
    let artifact = analysis.artifact_sha256.clone();
    analysis
        .diagnostics
        .push(layertrace_core::Diagnostic::warning(code, message).with_artifact(artifact));
}

fn cpu_name(cpu_type: u32) -> &'static str {
    match cpu_type {
        7 => "x86",
        0x0100_0007 => "x86-64",
        12 => "ARM",
        0x0100_000C => "ARM64",
        18 => "PowerPC",
        0x0100_0012 => "PowerPC64",
        0x0200_000C => "ARM64_32",
        _ => "unknown CPU",
    }
}

fn file_type_name(file_type: u32) -> &'static str {
    match file_type {
        1 => "object",
        2 => "executable",
        3 => "fixed VM library",
        4 => "core",
        5 => "preloaded executable",
        6 => "dynamic library",
        7 => "dynamic linker",
        8 => "bundle",
        9 => "dynamic library stub",
        10 => "debug symbols",
        11 => "kext bundle",
        _ => "unknown file type",
    }
}

// Keep the Mach-O parser's helpers together.

#[cfg(test)]
mod tests {
    use super::*;

    fn thin_macho64() -> Vec<u8> {
        let mut bytes = vec![0u8; 32 + 72 + 80];
        bytes[0..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]); // 64-bit little endian
        bytes[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes()); // x86-64
        bytes[12..16].copy_from_slice(&2u32.to_le_bytes()); // executable
        bytes[16..20].copy_from_slice(&1u32.to_le_bytes()); // one load command
        bytes[20..24].copy_from_slice(&(72u32 + 80).to_le_bytes()); // sizeofcmds
        bytes[24..28].copy_from_slice(&0u32.to_le_bytes()); // flags

        // LC_SEGMENT_64
        let cmd = 32;
        bytes[cmd..cmd + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bytes[cmd + 4..cmd + 8].copy_from_slice(&(72u32 + 80).to_le_bytes());
        bytes[cmd + 8..cmd + 14].copy_from_slice(b"__TEXT");
        bytes[cmd + 60..cmd + 64].copy_from_slice(&5u32.to_le_bytes()); // rx
        bytes[cmd + 64..cmd + 68].copy_from_slice(&1u32.to_le_bytes()); // nsects

        // section_64 at cmd + 72
        let section = cmd + 72;
        bytes[section..section + 6].copy_from_slice(b"__text");
        bytes[section + 32..section + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        bytes[section + 40..section + 48].copy_from_slice(&16u64.to_le_bytes());
        bytes[section + 48..section + 52].copy_from_slice(&0x100u32.to_le_bytes());
        bytes[section + 64..section + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
        bytes
    }

    #[test]
    fn parses_thin_macho64() {
        let data = thin_macho64();
        let mut analysis = BinaryAnalysis::new(layertrace_core::sha256_hex(&data));
        parse(&data, &mut analysis);
        let info = analysis.macho.as_ref().expect("Mach-O info");
        assert!(info.is_64_bit);
        assert_eq!(info.cpu_name, "x86-64");
        assert_eq!(info.file_type_name, "executable");
        assert_eq!(analysis.sections.len(), 1);
        assert_eq!(analysis.sections[0].name, "__text");
        assert!(analysis.sections[0].executable);
        assert!(!analysis.sections[0].writable);
        assert!(
            analysis.diagnostics.is_empty(),
            "{:?}",
            analysis.diagnostics
        );
    }

    #[test]
    fn truncated_macho_does_not_panic() {
        let data = thin_macho64();
        for len in 0..data.len() {
            let mut analysis = BinaryAnalysis::new("00".repeat(32));
            parse(&data[..len], &mut analysis);
        }
    }

    #[test]
    fn absurd_load_command_sizes_do_not_panic() {
        let mut data = thin_macho64();
        data[36..40].copy_from_slice(&u32::MAX.to_le_bytes()); // cmdsize
        let mut analysis = BinaryAnalysis::new("00".repeat(32));
        parse(&data, &mut analysis);
    }

    fn fat_macho() -> Vec<u8> {
        let thin = thin_macho64();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE]);
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
        bytes.extend_from_slice(&3u32.to_be_bytes()); // cpusubtype
        bytes.extend_from_slice(&(8u32 + 20).to_be_bytes()); // offset
        bytes.extend_from_slice(&(thin.len() as u32).to_be_bytes()); // size
        bytes.extend_from_slice(&2u32.to_be_bytes()); // align
        bytes.extend_from_slice(&thin);
        bytes
    }

    #[test]
    fn parses_fat_macho() {
        let data = fat_macho();
        let mut analysis = BinaryAnalysis::new(layertrace_core::sha256_hex(&data));
        parse(&data, &mut analysis);
        let info = analysis.macho.as_ref().expect("Mach-O info");
        assert_eq!(info.fat_architectures.len(), 1);
        assert_eq!(info.fat_architectures[0].cpu_name, "x86-64");
        assert!(!analysis.sections.is_empty());
    }
}
