#![no_main]
//! Force ELF parsing: a 16-byte ELF64 identification followed by arbitrary
//! bytes, so the fuzzer mutates header fields, program headers and sections.

use layertrace_binary_analysis::analyze;
use layertrace_core::AnalysisLimits;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut bytes = vec![0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(data);
    let limits = AnalysisLimits {
        max_strings_per_artifact: 64,
        max_string_length: 64,
        ..AnalysisLimits::default()
    };
    let _ = analyze(&bytes, &"0".repeat(64), &limits);
});
