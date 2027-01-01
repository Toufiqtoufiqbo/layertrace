//! Deterministic synthetic PE/ELF/Mach-O builders for tests, fixtures, fuzz
//! seeds and benchmarks.
//!
//! These builders emit small, self-contained, non-executable-on-their-own
//! header/data images. They are never used to parse untrusted input and the
//! engine never executes files.

use crate::normalize::permission_triplet;

fn align_up(value: usize, alignment: usize) -> usize {
    if alignment <= 1 {
        return value;
    }
    value.div_ceil(alignment).saturating_mul(alignment)
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    if let Some(slot) = bytes.get_mut(offset..offset.saturating_add(2)) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    if let Some(slot) = bytes.get_mut(offset..offset.saturating_add(4)) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    if let Some(slot) = bytes.get_mut(offset..offset.saturating_add(8)) {
        slot.copy_from_slice(&value.to_le_bytes());
    }
}

fn put_name(bytes: &mut [u8], offset: usize, width: usize, name: &str) {
    if let Some(slot) = bytes.get_mut(offset..offset.saturating_add(width)) {
        let raw = name.as_bytes();
        let len = raw.len().min(width);
        slot[..len].copy_from_slice(&raw[..len]);
    }
}

/// Deterministic pseudo-random bytes (splitmix64 stream).
pub fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.push((z & 0xFF) as u8);
    }
    out
}

/// Low-entropy deterministic bytes for content fixtures.
pub fn patterned_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for index in 0..len {
        let mixed = (index as u64)
            .wrapping_mul(31)
            .wrapping_add(seed.wrapping_mul(131))
            % 23;
        out.push(b'a' + mixed as u8);
    }
    out
}

// --------------------------------------------------------------------- PE

/// One PE section in a synthetic specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticPeSection {
    pub name: String,
    pub data: Vec<u8>,
    pub characteristics: u32,
    pub virtual_size: Option<u32>,
}

impl SyntheticPeSection {
    pub fn code(name: &str, data: Vec<u8>) -> Self {
        Self {
            name: name.to_string(),
            data,
            characteristics: 0x6000_0020,
            virtual_size: None,
        }
    }

    pub fn data(name: &str, data: Vec<u8>, writable: bool) -> Self {
        Self {
            name: name.to_string(),
            data,
            characteristics: if writable { 0xC000_0040 } else { 0x4000_0040 },
            virtual_size: None,
        }
    }
}

/// Synthetic PE specification. Defaults build a valid PE32+ x86-64 image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticPeSpec {
    pub is_64: bool,
    pub machine: u16,
    pub timestamp: u32,
    pub entry_point_rva: Option<u32>,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub image_base: Option<u64>,
    pub sections: Vec<SyntheticPeSection>,
    /// `(library, functions)` import descriptors.
    pub imports: Vec<(String, Vec<String>)>,
    pub exports: Vec<String>,
    pub export_module: Option<String>,
    pub overlay: Vec<u8>,
}

impl SyntheticPeSpec {
    pub fn baseline(seed: u64) -> Self {
        Self {
            is_64: true,
            machine: 0x8664,
            timestamp: 0x6500_0000,
            entry_point_rva: None,
            section_alignment: 0x1000,
            file_alignment: 0x200,
            image_base: Some(0x1_4000_0000),
            sections: vec![
                SyntheticPeSection::code(".text", patterned_bytes(seed, 1536)),
                SyntheticPeSection::data(".rdata", patterned_bytes(seed ^ 0x55, 768), false),
                SyntheticPeSection::data(".data", patterned_bytes(seed ^ 0xAA, 512), true),
            ],
            imports: vec![
                (
                    "KERNEL32.dll".to_string(),
                    vec![
                        "CreateFileA".to_string(),
                        "ReadFile".to_string(),
                        "CloseHandle".to_string(),
                    ],
                ),
                ("USER32.dll".to_string(), vec!["MessageBoxA".to_string()]),
            ],
            exports: vec!["entry".to_string(), "helper".to_string()],
            export_module: Some("fixture.dll".to_string()),
            overlay: Vec::new(),
        }
    }

    pub fn minimal(is_64: bool) -> Self {
        Self {
            is_64,
            machine: if is_64 { 0x8664 } else { 0x014C },
            timestamp: 0x6500_0000,
            entry_point_rva: None,
            section_alignment: 0x1000,
            file_alignment: 0x200,
            image_base: Some(if is_64 { 0x1_4000_0000 } else { 0x0040_0000 }),
            sections: vec![SyntheticPeSection::code(".text", vec![0x90; 16])],
            imports: Vec::new(),
            exports: Vec::new(),
            export_module: None,
            overlay: Vec::new(),
        }
    }
}

fn build_pe_import_section(
    imports: &[(String, Vec<String>)],
    is_64: bool,
    base_rva: u32,
) -> Vec<u8> {
    if imports.is_empty() {
        return Vec::new();
    }
    let step = if is_64 { 8usize } else { 4usize };
    let descriptor_count = imports.len() + 1;
    let mut cursor = descriptor_count * 20;
    let mut thunk_offsets = Vec::with_capacity(imports.len());
    for (_, functions) in imports {
        cursor = align_up(cursor, step);
        thunk_offsets.push(cursor);
        cursor += (functions.len() + 1) * step;
    }
    cursor = align_up(cursor, 2);
    let mut hint_name_offsets: Vec<Vec<usize>> = Vec::with_capacity(imports.len());
    for (_, functions) in imports {
        let mut offsets = Vec::with_capacity(functions.len());
        for function in functions {
            cursor = align_up(cursor, 2);
            offsets.push(cursor);
            cursor += 2 + function.len() + 1;
        }
        hint_name_offsets.push(offsets);
    }
    let mut dll_name_offsets = Vec::with_capacity(imports.len());
    for (library, _) in imports {
        cursor = align_up(cursor, 2);
        dll_name_offsets.push(cursor);
        cursor += library.len() + 1;
    }
    let mut bytes = vec![0u8; cursor];
    let rva = |offset: usize| base_rva.saturating_add(offset as u32);

    for (index, (_, functions)) in imports.iter().enumerate() {
        let descriptor = index * 20;
        let thunk_rva = rva(thunk_offsets[index]);
        put_u32(&mut bytes, descriptor, thunk_rva);
        put_u32(&mut bytes, descriptor + 12, rva(dll_name_offsets[index]));
        put_u32(&mut bytes, descriptor + 16, thunk_rva);
        let mut thunk_cursor = thunk_offsets[index];
        for (func_index, _) in functions.iter().enumerate() {
            let value = rva(hint_name_offsets[index][func_index]) as u64;
            if is_64 {
                put_u64(&mut bytes, thunk_cursor, value);
            } else {
                put_u32(&mut bytes, thunk_cursor, value as u32);
            }
            thunk_cursor += step;
        }
        // Null terminator entry is already zero.
        for (func_index, function) in functions.iter().enumerate() {
            let offset = hint_name_offsets[index][func_index];
            if let Some(slot) = bytes.get_mut(offset..offset + 2 + function.len() + 1) {
                slot[0] = 0;
                slot[1] = 0;
                slot[2..2 + function.len()].copy_from_slice(function.as_bytes());
                slot[2 + function.len()] = 0;
            }
        }
        let name_offset = dll_name_offsets[index];
        if let Some(slot) = bytes.get_mut(name_offset..name_offset + imports[index].0.len() + 1) {
            slot[..imports[index].0.len()].copy_from_slice(imports[index].0.as_bytes());
            slot[imports[index].0.len()] = 0;
        }
    }
    bytes
}

fn build_pe_export_section(exports: &[String], module: &str, base_rva: u32) -> Vec<u8> {
    if exports.is_empty() {
        return Vec::new();
    }
    let count = exports.len();
    let mut cursor = 40usize;
    let functions_offset = cursor;
    cursor += count * 4;
    let names_offset = cursor;
    cursor += count * 4;
    cursor = align_up(cursor, 2);
    let ordinals_offset = cursor;
    cursor += count * 2;
    let mut name_offsets = Vec::with_capacity(count);
    for name in exports {
        cursor = align_up(cursor, 2);
        name_offsets.push(cursor);
        cursor += name.len() + 1;
    }
    cursor = align_up(cursor, 2);
    let module_offset = cursor;
    cursor += module.len() + 1;

    let mut bytes = vec![0u8; cursor];
    let rva = |offset: usize| base_rva.saturating_add(offset as u32);
    put_u32(&mut bytes, 12, rva(module_offset));
    put_u32(&mut bytes, 16, 1);
    put_u32(&mut bytes, 20, count as u32);
    put_u32(&mut bytes, 24, count as u32);
    put_u32(&mut bytes, 28, rva(functions_offset));
    put_u32(&mut bytes, 32, rva(names_offset));
    put_u32(&mut bytes, 36, rva(ordinals_offset));
    for (index, name) in exports.iter().enumerate() {
        put_u32(
            &mut bytes,
            functions_offset + index * 4,
            0x1000u32.saturating_add((index as u32) * 16),
        );
        put_u32(
            &mut bytes,
            names_offset + index * 4,
            rva(name_offsets[index]),
        );
        put_u16(&mut bytes, ordinals_offset + index * 2, index as u16);
        let offset = name_offsets[index];
        if let Some(slot) = bytes.get_mut(offset..offset + name.len() + 1) {
            slot[..name.len()].copy_from_slice(name.as_bytes());
            slot[name.len()] = 0;
        }
    }
    if let Some(slot) = bytes.get_mut(module_offset..module_offset + module.len() + 1) {
        slot[..module.len()].copy_from_slice(module.as_bytes());
        slot[module.len()] = 0;
    }
    bytes
}

/// Build one synthetic PE image from a specification.
pub fn build_pe(spec: &SyntheticPeSpec) -> Vec<u8> {
    let section_alignment_u32 = spec.section_alignment.max(1);
    let file_alignment_u32 = spec.file_alignment.max(1);
    let section_alignment = section_alignment_u32 as usize;
    let file_alignment = file_alignment_u32 as usize;

    struct WorkSection {
        name: String,
        data: Vec<u8>,
        characteristics: u32,
        virtual_size: Option<u32>,
        auto_kind: u8, // 0 user, 1 idata, 2 edata
    }
    let mut work: Vec<WorkSection> = spec
        .sections
        .iter()
        .map(|section| WorkSection {
            name: section.name.clone(),
            data: section.data.clone(),
            characteristics: section.characteristics,
            virtual_size: section.virtual_size,
            auto_kind: 0,
        })
        .collect();
    if !spec.imports.is_empty() {
        let placeholder = build_pe_import_section(&spec.imports, spec.is_64, 0);
        work.push(WorkSection {
            name: ".idata".to_string(),
            data: placeholder,
            characteristics: 0xC000_0040,
            virtual_size: None,
            auto_kind: 1,
        });
    }
    if !spec.exports.is_empty() {
        let placeholder = build_pe_export_section(
            &spec.exports,
            spec.export_module.as_deref().unwrap_or("fixture.dll"),
            0,
        );
        work.push(WorkSection {
            name: ".edata".to_string(),
            data: placeholder,
            characteristics: 0x4000_0040,
            virtual_size: None,
            auto_kind: 2,
        });
    }

    // First pass: assign RVAs.
    let mut running_rva: u32 = 0x1000;
    let mut section_vas: Vec<u32> = Vec::with_capacity(work.len());
    for section in &work {
        let raw_len = section.data.len().min(u32::MAX as usize) as u32;
        let vsize = section.virtual_size.unwrap_or(raw_len);
        section_vas.push(running_rva);
        let span = vsize.max(raw_len).max(1) as usize;
        running_rva = running_rva.saturating_add(align_up(span, section_alignment) as u32);
    }
    // Second pass: build auto sections with real RVAs.
    for (index, section) in work.iter_mut().enumerate() {
        match section.auto_kind {
            1 => {
                section.data =
                    build_pe_import_section(&spec.imports, spec.is_64, section_vas[index]);
            }
            2 => {
                section.data = build_pe_export_section(
                    &spec.exports,
                    spec.export_module.as_deref().unwrap_or("fixture.dll"),
                    section_vas[index],
                );
            }
            _ => {}
        }
    }

    let optional_size: usize = if spec.is_64 { 0xF0 } else { 0xE0 };
    let pe_offset = 0x80usize;
    let coff_offset = pe_offset + 4;
    let optional_offset = coff_offset + 20;
    let section_table_offset = optional_offset + optional_size;
    let header_len = section_table_offset + work.len() * 40;
    let size_of_headers = align_up(header_len, file_alignment);

    let mut raw_offsets = Vec::with_capacity(work.len());
    let mut cursor = size_of_headers;
    for section in &work {
        raw_offsets.push(cursor);
        let raw_len = section.data.len();
        cursor = cursor.saturating_add(align_up(raw_len, file_alignment));
    }
    let sections_end = cursor;
    let total_len = sections_end.saturating_add(spec.overlay.len());
    let mut bytes = vec![0u8; total_len];

    bytes[0..2].copy_from_slice(b"MZ");
    put_u32(&mut bytes, 0x3C, pe_offset as u32);
    bytes[pe_offset..pe_offset + 4].copy_from_slice(b"PE\0\0");
    put_u16(&mut bytes, coff_offset, spec.machine);
    put_u16(&mut bytes, coff_offset + 2, work.len() as u16);
    put_u32(&mut bytes, coff_offset + 4, spec.timestamp);
    put_u16(&mut bytes, coff_offset + 16, optional_size as u16);
    let mut characteristics: u16 = 0x0002;
    characteristics |= if spec.is_64 { 0x0020 } else { 0x0100 };
    put_u16(&mut bytes, coff_offset + 18, characteristics);

    put_u16(
        &mut bytes,
        optional_offset,
        if spec.is_64 { 0x20B } else { 0x10B },
    );
    let first_section_va = section_vas.first().copied().unwrap_or(0);
    let entry_rva = spec.entry_point_rva.unwrap_or(first_section_va);
    put_u32(&mut bytes, optional_offset + 16, entry_rva);
    let image_base = spec.image_base.unwrap_or(if spec.is_64 {
        0x1_4000_0000
    } else {
        0x0040_0000
    });
    if spec.is_64 {
        put_u64(&mut bytes, optional_offset + 24, image_base);
    } else {
        put_u32(&mut bytes, optional_offset + 28, image_base as u32);
    }
    put_u32(&mut bytes, optional_offset + 32, section_alignment_u32);
    put_u32(&mut bytes, optional_offset + 36, file_alignment_u32);
    let size_of_image = align_up(
        running_rva.saturating_sub(0x1000) as usize,
        section_alignment,
    );
    // size_of_image includes the starting RVA 0x1000.
    let size_of_image = align_up(0x1000usize.saturating_add(size_of_image), section_alignment);
    put_u32(&mut bytes, optional_offset + 56, size_of_image as u32);
    put_u32(&mut bytes, optional_offset + 60, size_of_headers as u32);
    put_u16(&mut bytes, optional_offset + 68, 3);
    put_u16(&mut bytes, optional_offset + 70, 0);
    let number_of_rva_and_sizes_offset = if spec.is_64 {
        optional_offset + 108
    } else {
        optional_offset + 92
    };
    put_u32(&mut bytes, number_of_rva_and_sizes_offset, 16);
    let directories_offset = if spec.is_64 {
        optional_offset + 112
    } else {
        optional_offset + 96
    };

    let mut import_dir = (0u32, 0u32);
    let mut export_dir = (0u32, 0u32);
    for (index, section) in work.iter().enumerate() {
        match section.auto_kind {
            1 => import_dir = (section_vas[index], (spec.imports.len() + 1) as u32 * 20),
            2 => export_dir = (section_vas[index], 40),
            _ => {}
        }
    }
    if export_dir.0 != 0 {
        put_u32(&mut bytes, directories_offset, export_dir.0);
        put_u32(&mut bytes, directories_offset + 4, export_dir.1);
    }
    if import_dir.0 != 0 {
        put_u32(&mut bytes, directories_offset + 8, import_dir.0);
        put_u32(&mut bytes, directories_offset + 12, import_dir.1);
    }

    for (index, section) in work.iter().enumerate() {
        let base = section_table_offset + index * 40;
        put_name(&mut bytes, base, 8, &section.name);
        let raw_len = section.data.len().min(u32::MAX as usize) as u32;
        let vsize = section.virtual_size.unwrap_or(raw_len);
        put_u32(&mut bytes, base + 8, vsize);
        put_u32(&mut bytes, base + 12, section_vas[index]);
        put_u32(&mut bytes, base + 16, raw_len);
        put_u32(&mut bytes, base + 20, raw_offsets[index] as u32);
        put_u32(&mut bytes, base + 36, section.characteristics);
        let start = raw_offsets[index];
        if !section.data.is_empty() {
            bytes[start..start + section.data.len()].copy_from_slice(&section.data);
        }
    }
    if !spec.overlay.is_empty() {
        bytes[sections_end..sections_end + spec.overlay.len()].copy_from_slice(&spec.overlay);
    }
    bytes
}

/// Baseline PE fixture (PE32+ x86-64, three sections, imports, exports).
pub fn pe_baseline(seed: u64) -> Vec<u8> {
    build_pe(&SyntheticPeSpec::baseline(seed))
}

// -------------------------------------------------------------------- ELF

/// One synthetic ELF section specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticElfSection {
    pub name: String,
    pub data: Vec<u8>,
    pub executable: bool,
    pub writable: bool,
    pub readable: bool,
    pub address: Option<u64>,
}

/// Build a synthetic ELF64 little-endian executable with the given sections.
pub fn build_elf64(sections: &[SyntheticElfSection], entry: u64, machine: u16) -> Vec<u8> {
    let mut names = vec![String::from(".shstrtab")];
    for section in sections {
        names.push(section.name.clone());
    }
    let mut shstrtab: Vec<u8> = vec![0];
    let mut name_offsets: Vec<u32> = Vec::with_capacity(names.len());
    for name in &names {
        name_offsets.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(name.as_bytes());
        shstrtab.push(0);
    }

    let mut data_offsets: Vec<Option<usize>> = Vec::with_capacity(sections.len());
    let mut cursor = 0x100usize;
    let mut section_addresses: Vec<u64> = Vec::with_capacity(sections.len());
    for (index, section) in sections.iter().enumerate() {
        cursor = align_up(cursor, 16);
        data_offsets.push(Some(cursor));
        cursor = cursor.saturating_add(section.data.len());
        section_addresses.push(
            section
                .address
                .unwrap_or(0x401000u64.saturating_add((index as u64) * 0x1000)),
        );
    }
    cursor = align_up(cursor, 16);
    let shstrtab_offset = cursor;
    cursor = cursor.saturating_add(shstrtab.len());
    let shoff = align_up(cursor, 8);
    let section_header_count = sections.len() + 2; // null + sections + shstrtab
    let total = shoff + section_header_count * 64;
    let mut bytes = vec![0u8; total];

    // ELF header.
    bytes[0..4].copy_from_slice(b"\x7FELF");
    bytes[4] = 2; // ELFCLASS64
    bytes[5] = 1; // little endian
    bytes[6] = 1; // version
    bytes[7] = 0; // SYSV
    put_u16(&mut bytes, 16, 2); // ET_EXEC
    put_u16(&mut bytes, 18, machine);
    put_u32(&mut bytes, 20, 1);
    put_u64(&mut bytes, 24, entry);
    put_u64(&mut bytes, 40, shoff as u64);
    put_u16(&mut bytes, 52, 64);
    put_u16(&mut bytes, 58, 64);
    put_u16(&mut bytes, 60, section_header_count as u16);
    put_u16(&mut bytes, 62, (section_header_count - 1) as u16);

    for (index, section) in sections.iter().enumerate() {
        let start = data_offsets[index].unwrap_or(0);
        if !section.data.is_empty() {
            bytes[start..start + section.data.len()].copy_from_slice(&section.data);
        }
        let header = shoff + (index + 1) * 64;
        put_u32(&mut bytes, header, name_offsets[index + 1]);
        put_u32(&mut bytes, header + 4, 1); // SHT_PROGBITS
        let mut flags: u64 = 0x2; // SHF_ALLOC
        if section.writable {
            flags |= 0x1;
        }
        if section.executable {
            flags |= 0x4;
        }
        put_u64(&mut bytes, header + 8, flags);
        put_u64(&mut bytes, header + 16, section_addresses[index]);
        put_u64(&mut bytes, header + 24, start as u64);
        put_u64(&mut bytes, header + 32, section.data.len() as u64);
        put_u64(&mut bytes, header + 40, 0);
        put_u64(&mut bytes, header + 48, 16);
        put_u64(&mut bytes, header + 56, 0);
    }

    bytes[shstrtab_offset..shstrtab_offset + shstrtab.len()].copy_from_slice(&shstrtab);
    let shstr_header = shoff + (section_header_count - 1) * 64;
    put_u32(&mut bytes, shstr_header, name_offsets[0]);
    put_u32(&mut bytes, shstr_header + 4, 3); // SHT_STRTAB
    put_u64(&mut bytes, shstr_header + 24, shstrtab_offset as u64);
    put_u64(&mut bytes, shstr_header + 32, shstrtab.len() as u64);
    put_u64(&mut bytes, shstr_header + 48, 1);
    bytes
}

/// Baseline ELF64 fixture.
pub fn elf_baseline(seed: u64) -> Vec<u8> {
    let sections = vec![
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
    build_elf64(&sections, 0x401000, 62)
}

// ------------------------------------------------------------------ Mach-O

/// One synthetic Mach-O section specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticMachOSection {
    pub name: String,
    pub data: Vec<u8>,
    pub executable: bool,
    pub writable: bool,
    pub readable: bool,
}

/// Build a thin 64-bit little-endian Mach-O executable.
pub fn build_macho64(
    sections: &[SyntheticMachOSection],
    dylibs: &[String],
    entry_off: Option<u64>,
) -> Vec<u8> {
    let segment_cmd_size = 72 + 80;
    let mut commands_size = sections.len() * segment_cmd_size;
    for dylib in dylibs {
        commands_size += align_up(24 + dylib.len() + 1, 8);
    }
    if entry_off.is_some() {
        commands_size += 24;
    }
    let header_size = 32usize;
    let data_start = align_up(header_size + commands_size, 8);
    let mut section_offsets = Vec::with_capacity(sections.len());
    let mut section_addresses = Vec::with_capacity(sections.len());
    let mut cursor = data_start;
    for (index, section) in sections.iter().enumerate() {
        cursor = align_up(cursor, 8);
        section_offsets.push(cursor);
        section_addresses.push(0x1_0000_0000u64 + (index as u64) * 0x1000);
        cursor = cursor.saturating_add(section.data.len());
    }
    let total = cursor;
    let mut bytes = vec![0u8; total];

    bytes[0..4].copy_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
    put_u32(&mut bytes, 4, 0x0100_0007); // x86-64
    put_u32(&mut bytes, 8, 3);
    put_u32(&mut bytes, 12, 2); // MH_EXECUTE
    let command_count = sections.len() + dylibs.len() + usize::from(entry_off.is_some());
    put_u32(&mut bytes, 16, command_count as u32);
    put_u32(&mut bytes, 20, commands_size as u32);
    put_u32(&mut bytes, 24, 0);

    let mut command_offset = header_size;
    for (index, section) in sections.iter().enumerate() {
        let command = command_offset;
        put_u32(&mut bytes, command, 0x19); // LC_SEGMENT_64
        put_u32(&mut bytes, command + 4, segment_cmd_size as u32);
        let segname = if section.executable {
            "__TEXT"
        } else {
            "__DATA"
        };
        put_name(&mut bytes, command + 8, 16, segname);
        put_u64(&mut bytes, command + 24, section_addresses[index]);
        let span = align_up(section.data.len().max(1), 0x1000) as u64;
        put_u64(&mut bytes, command + 32, span);
        put_u64(&mut bytes, command + 40, section_offsets[index] as u64);
        put_u64(&mut bytes, command + 48, section.data.len() as u64);
        let prot = (u32::from(section.readable))
            | (u32::from(section.writable) << 1)
            | (u32::from(section.executable) << 2);
        put_u32(&mut bytes, command + 56, prot);
        put_u32(&mut bytes, command + 60, prot);
        put_u32(&mut bytes, command + 64, 1);
        put_u32(&mut bytes, command + 68, 0);
        let section_cmd = command + 72;
        put_name(&mut bytes, section_cmd, 16, &section.name);
        put_name(&mut bytes, section_cmd + 16, 16, segname);
        put_u64(&mut bytes, section_cmd + 32, section_addresses[index]);
        put_u64(&mut bytes, section_cmd + 40, section.data.len() as u64);
        put_u32(&mut bytes, section_cmd + 48, section_offsets[index] as u32);
        put_u32(&mut bytes, section_cmd + 52, 3);
        put_u32(
            &mut bytes,
            section_cmd + 64,
            if section.executable { 0x8000_0400 } else { 0 },
        );
        command_offset += segment_cmd_size;
        let start = section_offsets[index];
        if !section.data.is_empty() {
            bytes[start..start + section.data.len()].copy_from_slice(&section.data);
        }
    }
    for dylib in dylibs {
        let command_size = align_up(24 + dylib.len() + 1, 8);
        let command = command_offset;
        put_u32(&mut bytes, command, 0xC); // LC_LOAD_DYLIB
        put_u32(&mut bytes, command + 4, command_size as u32);
        put_u32(&mut bytes, command + 8, 24);
        put_u32(&mut bytes, command + 12, 0);
        put_u32(&mut bytes, command + 16, 0x0001_0000);
        put_u32(&mut bytes, command + 20, 0x0001_0000);
        let slot = &mut bytes[command + 24..command + 24 + dylib.len() + 1];
        slot[..dylib.len()].copy_from_slice(dylib.as_bytes());
        slot[dylib.len()] = 0;
        command_offset += command_size;
    }
    if let Some(entry) = entry_off {
        let command = command_offset;
        put_u32(&mut bytes, command, 0x8000_0028); // LC_MAIN
        put_u32(&mut bytes, command + 4, 24);
        put_u64(&mut bytes, command + 8, entry);
        put_u64(&mut bytes, command + 16, 0);
    }
    bytes
}

/// Baseline Mach-O fixture.
pub fn macho_baseline(seed: u64) -> Vec<u8> {
    let sections = vec![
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
    build_macho64(
        &sections,
        &["/usr/lib/libSystem.B.dylib".to_string()],
        Some(0x400),
    )
}

/// Unused helper retained for tests that enumerate permission labels.
pub fn section_permission_label(readable: bool, writable: bool, executable: bool) -> String {
    permission_triplet(readable, writable, executable)
}
