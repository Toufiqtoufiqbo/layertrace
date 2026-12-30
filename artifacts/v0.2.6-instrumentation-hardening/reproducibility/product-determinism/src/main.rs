use std::env;
use std::fs;
use std::process;

use layertrace_core::AnalysisLimits;
use layertrace_file_intelligence::detect;
use layertrace_investigation_graph::{GraphExport, GraphLimits, InvestigationGraph};
use layertrace_layer_engine::{ArtifactSink, LayerAnalyzer, MemoryArtifactSink};

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn layer_engine_hash(data: &[u8]) -> String {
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
    let stored = match sink.store(data) { Ok(s) => s, Err(_) => return "store_error".to_string() };
    let kind = detect(data).kind;
    let mut engine = LayerAnalyzer::new(&mut sink, limits);
    engine.add_root(stored, data, "det", kind);
    let graph = engine.finish();
    let json = serde_json::to_string(&graph).unwrap_or_else(|_| "serialize_error".to_string());
    format!("layers={} embedded={} diag={} bytes={} hash={:016x}",
        graph.layers.len(), graph.embedded_signatures.len(), graph.diagnostics.len(), json.len(), fnv1a(json.as_bytes()))
}

fn graph_hash(data: &[u8]) -> String {
    let graph: InvestigationGraph = match serde_json::from_slice(data) {
        Ok(g) => g,
        Err(e) => return format!("parse_error={}", e),
    };
    let limits = GraphLimits::default();
    let valid = graph.validate(&limits);
    let id = graph.compute_id().unwrap_or_default();
    let pretty = layertrace_investigation_graph::to_json_pretty(&graph).unwrap_or_default();
    format!("valid={} errors={} id_hash={:016x} json_len={} json_hash={:016x}",
        valid.valid, valid.errors.len(), fnv1a(id.as_bytes()), pretty.len(), fnv1a(pretty.as_bytes()))
}

fn graph_export_hash(data: &[u8]) -> String {
    let text = match std::str::from_utf8(data) { Ok(t) => t, Err(e) => return format!("utf8_error={}", e) };
    let export = match GraphExport::from_json(text) { Ok(e) => e, Err(e) => return format!("parse_error={}", e) };
    let limits = GraphLimits::default();
    let report = export.revalidate(&limits);
    let pretty = export.to_json_pretty().unwrap_or_default();
    format!("valid={} errors={} json_len={} json_hash={:016x}", report.valid, report.errors.len(), pretty.len(), fnv1a(pretty.as_bytes()))
}
fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: v26-product-determinism <layer_input> <graph_json> <graph_export_json>");
        process::exit(2);
    }
    let layer_data = fs::read(&args[1]).unwrap_or_else(|_| Vec::new());
    let graph_data = fs::read(&args[2]).unwrap_or_else(|_| Vec::new());
    let export_data = fs::read(&args[3]).unwrap_or_else(|_| Vec::new());
    println!("layer_input_len={} {}", layer_data.len(), layer_engine_hash(&layer_data));
    println!("graph_build {}", graph_hash(&graph_data));
    println!("graph_export {}", graph_export_hash(&export_data));
}


