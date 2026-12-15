//! Static binary analysis: executable headers, sections, imports/exports,
//! strings and packing indicators. Parsers never panic on malformed input:
//! every read is bounds-checked and failures become diagnostics.

pub mod bytes;
pub mod elf;
pub mod entropy;
pub mod macho;
pub mod model;
pub mod pe;
pub mod strings;

pub use entropy::{round_entropy, shannon_entropy};
pub use model::{
    BinaryAnalysis, BinaryFormat, DataDirectory, ElfInfo, ExportSymbol, FatArch, ImportLibrary,
    Indicator, MachOInfo, PeInfo, SectionInfo,
};
pub use strings::{ExtractedString, StringEncoding, StringsReport, extract_strings};

use layertrace_core::AnalysisLimits;

/// Analyze an artifact's bytes. Strings are always extracted; executable
/// structures are parsed when the corresponding magic is present.
pub fn analyze(bytes: &[u8], artifact_sha256: &str, limits: &AnalysisLimits) -> BinaryAnalysis {
    let mut analysis = BinaryAnalysis::new(artifact_sha256.to_string());
    analysis.strings = strings::extract_strings(bytes, limits);

    if is_pe(bytes) {
        analysis.format = BinaryFormat::Pe;
        pe::parse(bytes, &mut analysis);
    } else if bytes.starts_with(b"\x7FELF") {
        analysis.format = BinaryFormat::Elf;
        elf::parse(bytes, &mut analysis);
    } else if is_macho(bytes) {
        analysis.format = BinaryFormat::MachO;
        macho::parse(bytes, &mut analysis);
    } else {
        analysis.format = BinaryFormat::None;
        analysis.summary = "no executable format recognized".into();
    }

    analysis.finish_summary();
    analysis
}

fn is_pe(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"MZ") {
        return false;
    }
    let Some(raw) = bytes.get(0x3C..0x40) else {
        return false;
    };
    let offset = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    bytes
        .get(offset..offset.saturating_add(4))
        .is_some_and(|signature| signature == b"PE\0\0")
}

fn is_macho(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(0..4),
        Some([0xFE, 0xED, 0xFA, 0xCE])
            | Some([0xCE, 0xFA, 0xED, 0xFE])
            | Some([0xFE, 0xED, 0xFA, 0xCF])
            | Some([0xCF, 0xFA, 0xED, 0xFE])
            | Some([0xCA, 0xFE, 0xBA, 0xBE])
    )
}
