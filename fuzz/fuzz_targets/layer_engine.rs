#![no_main]
//! Fuzz the layer engine end to end: detection, archives, Base64/hex decoding,
//! embedded-signature scanning and all recursion limits.

use layertrace_core::AnalysisLimits;
use layertrace_file_intelligence::detect;
use layertrace_layer_engine::{ArtifactSink, LayerAnalyzer, MemoryArtifactSink};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = AnalysisLimits {
        max_depth: 4,
        max_total_extracted: 1 << 20,
        max_single_artifact: 1 << 18,
        max_archive_entries: 64,
        max_embedded_candidates: 8,
        max_strings_per_artifact: 32,
        max_string_length: 64,
        max_layers_total: 256,
        ..AnalysisLimits::default()
    };
    let mut sink = MemoryArtifactSink::new(limits.max_total_extracted, limits.max_input_file_size);
    let Ok(stored) = sink.store(data) else {
        return;
    };
    let kind = detect(data).kind;
    let mut engine = LayerAnalyzer::new(&mut sink, limits);
    engine.add_root(stored, data, "fuzz", kind);
    let _ = engine.finish();
});
