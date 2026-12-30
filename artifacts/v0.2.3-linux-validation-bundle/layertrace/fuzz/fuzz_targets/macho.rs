#![no_main]
//! Force Mach-O parsing: a 64-bit little-endian magic followed by arbitrary
//! bytes, so the fuzzer mutates the header and load commands.

use layertrace_binary_analysis::analyze;
use layertrace_core::AnalysisLimits;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut bytes = vec![0xCF, 0xFA, 0xED, 0xFE];
    bytes.extend_from_slice(data);
    let limits = AnalysisLimits {
        max_strings_per_artifact: 64,
        max_string_length: 64,
        ..AnalysisLimits::default()
    };
    let _ = analyze(&bytes, &"0".repeat(64), &limits);
});
