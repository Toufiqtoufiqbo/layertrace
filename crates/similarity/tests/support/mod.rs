#![allow(dead_code)]

use layertrace_similarity::synthetic::{
    SyntheticElfSection, SyntheticMachOSection, SyntheticPeSection, SyntheticPeSpec, build_elf64,
    build_macho64, build_pe, elf_baseline, macho_baseline, patterned_bytes, pe_baseline,
    pseudo_random_bytes,
};
use layertrace_similarity::{
    Fingerprint, PairwiseComparison, SimilarityLimits, compare_fingerprints, fingerprint_bytes,
};

pub fn limits() -> SimilarityLimits {
    SimilarityLimits::default()
}

pub fn fp(bytes: &[u8], label: &str, limits: &SimilarityLimits) -> Fingerprint {
    fingerprint_bytes(bytes, label, limits).expect("fixture should fingerprint")
}

pub fn compare(a: &[u8], b: &[u8], limits: &SimilarityLimits) -> PairwiseComparison {
    let left = fp(a, "a.bin", limits);
    let right = fp(b, "b.bin", limits);
    compare_fingerprints(&left, &right, limits)
}

pub fn identical_pair() -> (Vec<u8>, Vec<u8>) {
    let bytes = pe_baseline(1);
    (bytes.clone(), bytes)
}

pub fn metadata_only_pe() -> (Vec<u8>, Vec<u8>) {
    let left_spec = SyntheticPeSpec::baseline(1);
    let mut right_spec = left_spec.clone();
    right_spec.timestamp = 0x6600_0001;
    right_spec.image_base = Some(0x1_8000_0000);
    (build_pe(&left_spec), build_pe(&right_spec))
}

pub fn similar_sections_pe() -> (Vec<u8>, Vec<u8>) {
    let left_spec = SyntheticPeSpec::baseline(1);
    let mut right_spec = left_spec.clone();
    // Small patches inside existing sections: structure stays identical while
    // the complete bytes (and some content chunks) change.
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

pub fn reordered_sections_pe() -> (Vec<u8>, Vec<u8>) {
    let left_spec = SyntheticPeSpec::baseline(1);
    let mut right_spec = left_spec.clone();
    right_spec.sections.reverse();
    (build_pe(&left_spec), build_pe(&right_spec))
}

pub fn similar_imports_pe() -> (Vec<u8>, Vec<u8>) {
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

pub fn unrelated_pe() -> (Vec<u8>, Vec<u8>) {
    let other = build_pe(&SyntheticPeSpec::minimal(false));
    (pe_baseline(1), other)
}

pub fn pe_vs_elf() -> (Vec<u8>, Vec<u8>) {
    (pe_baseline(1), elf_baseline(2))
}

pub fn pe_vs_macho() -> (Vec<u8>, Vec<u8>) {
    (pe_baseline(1), macho_baseline(3))
}

pub fn tiny_valid_pe() -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.section_alignment = 1;
    spec.file_alignment = 1;
    build_pe(&spec)
}

pub fn corrupt_pe_truncated() -> Vec<u8> {
    let bytes = pe_baseline(1);
    bytes[..0x90].to_vec()
}

pub fn corrupt_pe_bad_optional_magic() -> Vec<u8> {
    let mut bytes = pe_baseline(1);
    bytes[0x98] = 0;
    bytes[0x99] = 0;
    bytes
}

pub fn corrupt_elf_truncated() -> Vec<u8> {
    let bytes = elf_baseline(2);
    bytes[..20].to_vec()
}

pub fn corrupt_macho_truncated() -> Vec<u8> {
    let bytes = macho_baseline(3);
    bytes[..8].to_vec()
}

pub fn pe_with_invalid_import_directory() -> Vec<u8> {
    let mut bytes = pe_baseline(1);
    // PE32+ optional header starts at 0x98; data directories at +112; the
    // import directory is index 1 (offset +8).
    let import_directory = 0x98 + 112 + 8;
    bytes[import_directory..import_directory + 4].copy_from_slice(&0x7FFF_0000u32.to_le_bytes());
    bytes
}

pub fn unusual_size_pe() -> Vec<u8> {
    let mut spec = SyntheticPeSpec::baseline(9);
    spec.sections = vec![
        SyntheticPeSection::code(".text", patterned_bytes(9, 300_000)),
        SyntheticPeSection::data(".data", patterned_bytes(10, 4096), true),
    ];
    spec.overlay = pseudo_random_bytes(11, 4096);
    build_pe(&spec)
}

pub fn empty_section_pe(timestamp: u32) -> Vec<u8> {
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

pub fn zero_section_pe(timestamp: u32) -> Vec<u8> {
    let mut spec = SyntheticPeSpec::minimal(true);
    spec.timestamp = timestamp;
    spec.sections = Vec::new();
    spec.imports = Vec::new();
    spec.exports = Vec::new();
    build_pe(&spec)
}

pub fn tiny_elf_with_empty_section() -> Vec<u8> {
    let sections = vec![SyntheticElfSection {
        name: ".empty".to_string(),
        data: Vec::new(),
        executable: false,
        writable: false,
        readable: true,
        address: Some(0),
    }];
    build_elf64(&sections, 0, 62)
}

pub fn macho_with_empty_section() -> Vec<u8> {
    let sections = vec![SyntheticMachOSection {
        name: "__empty".to_string(),
        data: Vec::new(),
        executable: false,
        writable: false,
        readable: true,
    }];
    build_macho64(&sections, &[], None)
}

pub fn random_bytes() -> Vec<u8> {
    pseudo_random_bytes(42, 4096)
}

pub fn random_tiny() -> Vec<u8> {
    vec![0x13, 0x37, 0x00, 0xFF, 0x7F]
}
