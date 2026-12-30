#![no_main]
//! Force PE parsing: a valid DOS/PE stub followed by arbitrary bytes, so the
//! fuzzer mutates the COFF/optional header and the section table.

use layertrace_binary_analysis::analyze;
use layertrace_core::AnalysisLimits;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut bytes = Vec::with_capacity(0x44 + data.len());
    bytes.resize(0x44, 0);
    bytes[0..2].copy_from_slice(b"MZ");
    bytes[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    bytes[0x40..0x44].copy_from_slice(b"PE\0\0");
    bytes.extend_from_slice(data);
    let limits = AnalysisLimits {
        max_strings_per_artifact: 64,
        max_string_length: 64,
        ..AnalysisLimits::default()
    };
    let _ = analyze(&bytes, &"0".repeat(64), &limits);
});
