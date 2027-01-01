//! Deterministic synthetic generators for V0.3.3 load/congestion/filter
//! evaluation. All output is clearly synthetic structural test data built with
//! the existing in-crate `synthetic` builders; it is never a real-world dataset.

use layertrace_similarity::synthetic::{
    SyntheticElfSection, SyntheticMachOSection, SyntheticPeSection, SyntheticPeSpec, build_elf64,
    build_macho64, build_pe, patterned_bytes, pseudo_random_bytes,
};

pub const FORMATS: [&str; 3] = ["PE", "ELF", "MACH_O"];

/// Four same-origin variants per group (`index / 4`), with group-specific
/// structural profiles and rare evidence so candidate-filter metrics are
/// meaningful across synthetic groups.
pub fn balanced_bytes(format: &str, index: usize) -> Vec<u8> {
    let group = index / 4;
    let variant = index % 4;
    let seed = 1_000 + group as u64 * 37 + variant as u64 * 3;
    match format {
        "PE" => {
            let mut spec = SyntheticPeSpec::baseline(seed);
            spec.timestamp = 0x6600_0000u32.wrapping_add((group as u32) * 97 + variant as u32);
            spec.sections = vec![
                SyntheticPeSection::code(
                    ".text",
                    patterned_bytes(seed, 1024 + (group as usize % 3) * 128),
                ),
                SyntheticPeSection::data(".rdata", patterned_bytes(seed ^ 0x55, 640), false),
                SyntheticPeSection::data(
                    &format!(".grp{}", group % 11),
                    patterned_bytes(seed ^ 0xAA, 384 + (group as usize % 2) * 64),
                    true,
                ),
            ];
            if group % 2 == 0 {
                spec.sections.push(SyntheticPeSection::data(
                    ".rsrc",
                    patterned_bytes(seed ^ 0x33, 128),
                    false,
                ));
            }
            spec.imports = vec![
                (
                    "KERNEL32.dll".to_string(),
                    vec![
                        "CreateFileA".to_string(),
                        "ReadFile".to_string(),
                        "CloseHandle".to_string(),
                    ],
                ),
                (
                    format!("PROJ{group}.dll"),
                    vec![format!("Group{group}Entry"), format!("Variant{variant}")],
                ),
            ];
            spec.exports = vec![format!("group{group}_export"), format!("variant{variant}")];
            spec.export_module = Some(format!("proj{group}.dll"));
            if variant == 2 {
                spec.sections[2].data = patterned_bytes(seed ^ 0x22, 384);
            }
            if variant == 3 {
                spec.overlay = patterned_bytes(seed ^ 0x77, 48);
            }
            build_pe(&spec)
        }
        "ELF" => {
            let mut sections = vec![
                SyntheticElfSection {
                    name: ".text".to_string(),
                    data: patterned_bytes(seed, 1024 + (group as usize % 3) * 128),
                    executable: true,
                    writable: false,
                    readable: true,
                    address: Some(0x401000),
                },
                SyntheticElfSection {
                    name: format!(".grp{}", group % 11),
                    data: patterned_bytes(seed ^ 0x55, 640 + (group as usize % 2) * 64),
                    executable: false,
                    writable: false,
                    readable: true,
                    address: Some(0x402000),
                },
                SyntheticElfSection {
                    name: ".data".to_string(),
                    data: patterned_bytes(seed ^ 0xAA, 384),
                    executable: false,
                    writable: true,
                    readable: true,
                    address: Some(0x403000),
                },
            ];
            if group % 2 == 0 {
                sections.push(SyntheticElfSection {
                    name: ".rodata".to_string(),
                    data: patterned_bytes(seed ^ 0x33, 128),
                    executable: false,
                    writable: false,
                    readable: true,
                    address: Some(0x404000),
                });
            }
            if variant == 2 {
                sections[2].data = patterned_bytes(seed ^ 0x22, 384);
            }
            if variant == 3 {
                sections[0].data = pseudorandom_variant(seed, 1024);
            }
            let entry = 0x401000u64 + if variant == 1 { 0x10 } else { 0 };
            build_elf64(&sections, entry, 62)
        }
        _ => {
            let mut sections = vec![
                SyntheticMachOSection {
                    name: "__text".to_string(),
                    data: patterned_bytes(seed, 1024 + (group as usize % 3) * 128),
                    executable: true,
                    writable: false,
                    readable: true,
                },
                SyntheticMachOSection {
                    name: format!("__grp{}", group % 11),
                    data: patterned_bytes(seed ^ 0x55, 640 + (group as usize % 2) * 64),
                    executable: false,
                    writable: false,
                    readable: true,
                },
                SyntheticMachOSection {
                    name: "__data".to_string(),
                    data: patterned_bytes(seed ^ 0xAA, 384),
                    executable: false,
                    writable: true,
                    readable: true,
                },
            ];
            if group % 2 == 0 {
                sections.push(SyntheticMachOSection {
                    name: "__const".to_string(),
                    data: patterned_bytes(seed ^ 0x33, 128),
                    executable: false,
                    writable: false,
                    readable: true,
                });
            }
            if variant == 2 {
                sections[2].data = patterned_bytes(seed ^ 0x22, 384);
            }
            let dylibs = vec![
                "/usr/lib/libSystem.B.dylib".to_string(),
                format!("/usr/lib/libproj{group}.dylib"),
            ];
            let entry = 0x400u64 + if variant == 1 { 0x10 } else { 0 };
            build_macho64(&sections, &dylibs, Some(entry))
        }
    }
}

fn pseudorandom_variant(seed: u64, len: usize) -> Vec<u8> {
    pseudo_random_bytes(seed, len)
}
