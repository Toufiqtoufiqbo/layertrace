//! Deterministic regression tests for crash artifacts found by the hosted
//! coverage-guided fuzz targets.
//!
//! The fuzz targets prepend a fixed wrapper to their fuzzer input. The
//! fixtures below preserve the raw fuzzer payloads; each test reconstructs the
//! same wrapper as the corresponding target in `fuzz/fuzz_targets/` and checks
//! that parsing stays bounded, deterministic and panic-free.

use layertrace_binary_analysis::{BinaryAnalysis, BinaryFormat, analyze};
use layertrace_core::{AnalysisLimits, sha256_hex};

const PE_PAYLOAD: &[u8] = include_bytes!("fixtures/pe-export-ordinal-overflow.bin");
const ELF_PAYLOAD: &[u8] = include_bytes!("fixtures/elf-dynamic-entry-overflow.bin");

fn fuzz_limits() -> AnalysisLimits {
    AnalysisLimits {
        max_strings_per_artifact: 64,
        max_string_length: 64,
        ..AnalysisLimits::default()
    }
}

/// Match `fuzz/fuzz_targets/pe.rs`: 0x44-byte MZ/PE stub, then the payload.
fn wrap_pe(payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(0x44 + payload.len());
    bytes.resize(0x44, 0);
    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    bytes[0x40..0x44].copy_from_slice(b"PE\0\0");
    bytes.extend_from_slice(payload);
    bytes
}

/// Match `fuzz/fuzz_targets/elf.rs`: 16-byte ELF64 LE identification, then the
/// payload.
fn wrap_elf(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(payload);
    bytes
}

fn analyze_twice(data: &[u8]) -> BinaryAnalysis {
    let sha = "0".repeat(64);
    let limits = fuzz_limits();
    let first = analyze(data, &sha, &limits);
    let second = analyze(data, &sha, &limits);
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap(),
        "analysis must be deterministic"
    );
    first
}

#[test]
fn pe_export_ordinal_overflow_crash_is_contained() {
    assert_eq!(PE_PAYLOAD.len(), 352);
    assert_eq!(
        sha256_hex(PE_PAYLOAD),
        "4b5c82f9fb6e21260632af91f393e039ab1d953d4ed3f45ec5c4d98e870ca709"
    );

    let wrapped = wrap_pe(PE_PAYLOAD);
    assert_eq!(wrapped.len(), 0x44 + 352);
    let analysis = analyze_twice(&wrapped);

    assert_eq!(analysis.format, BinaryFormat::Pe);
    assert!(analysis.pe.is_some());
    assert!(analysis.exports.len() <= 1024);
    let first = analysis
        .exports
        .first()
        .expect("at least one parsed export");
    assert_eq!(first.ordinal, u32::MAX);
    assert_eq!(first.address, 0);
    assert!(
        analysis
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "PE_EXPORT_LIMIT")
    );
}

#[test]
fn elf_dynamic_entry_offset_overflow_crash_is_contained() {
    assert_eq!(ELF_PAYLOAD.len(), 359);
    assert_eq!(
        sha256_hex(ELF_PAYLOAD),
        "c654b965a9dc33be27646c58a6e8bd563c187050583b7d283ab6a662569f746a"
    );

    let wrapped = wrap_elf(ELF_PAYLOAD);
    assert_eq!(wrapped.len(), 16 + 359);
    let analysis = analyze_twice(&wrapped);

    assert_eq!(analysis.format, BinaryFormat::Elf);
    let elf = analysis.elf.as_ref().expect("ELF header parsed");
    assert_eq!(elf.class, "ELF64");
    assert_eq!(elf.program_header_count, u16::MAX);
    assert!(elf.interpreter.is_none());
    assert!(elf.needed_libraries.is_empty());
    assert!(elf.soname.is_none());
    assert!(elf.runpath.is_none());
    assert!(
        analysis
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "ELF_PROGRAM_HEADER_LIMIT")
    );
}
