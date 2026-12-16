//! Dependency-free benchmarks for the investigation graph.
//!
//! Run with `cargo bench -p layertrace-investigation-graph`. The harness uses
//! only `std::time::Instant` so the crate needs no additional benchmark
//! dependency. Every fixture is synthetic and deterministic.
//!
//! Measured workloads per size (small / medium / large):
//! - construction from an `InvestigationSource`
//! - construction of a duplicated source (fact and edge deduplication)
//! - edge-heavy construction (edge insertion throughput)
//! - provenance + structural validation
//! - bounded ancestor / descendant traversal
//! - JSON serialization (pretty and compact) and parsing

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use layertrace_core::{Confidence, ToolInfo};
use layertrace_investigation_graph::{
    BinaryFact, EvidenceFact, ExportFact, FileFact, GraphBuilder, GraphLimits, ImportFact,
    IndicatorFact, InvestigationGraph, InvestigationSource, LayerFact, NodePayload, OperationFact,
    RootArtifactFact, SectionFact, StringCategoryFact, StringsFact, from_json, to_json_pretty,
    validate_graph,
};

#[derive(Clone, Copy)]
struct Size {
    name: &'static str,
    depth: usize,
    evidence_per_layer: usize,
    binary_every: usize,
    sections: usize,
    imports: usize,
    exports: usize,
    indicators: usize,
    categories: usize,
}

const SMALL: Size = Size {
    name: "small",
    depth: 8,
    evidence_per_layer: 2,
    binary_every: 4,
    sections: 4,
    imports: 2,
    exports: 2,
    indicators: 1,
    categories: 2,
};

const MEDIUM: Size = Size {
    name: "medium",
    depth: 32,
    evidence_per_layer: 4,
    binary_every: 2,
    sections: 6,
    imports: 3,
    exports: 3,
    indicators: 2,
    categories: 3,
};

const LARGE: Size = Size {
    name: "large",
    depth: 128,
    evidence_per_layer: 8,
    binary_every: 2,
    sections: 8,
    imports: 4,
    exports: 4,
    indicators: 3,
    categories: 4,
};

fn digest(index: u64) -> String {
    format!("{index:064x}")
}

fn tool() -> ToolInfo {
    ToolInfo {
        name: "LayerTrace".to_string(),
        version: "0.2.0".to_string(),
    }
}

fn evidence(
    id: &str,
    artifact: &str,
    evidence_type: &str,
    confidence: Confidence,
    parent: Option<&str>,
    offset: Option<u64>,
) -> EvidenceFact {
    EvidenceFact {
        evidence_id: id.to_string(),
        artifact_sha256: artifact.to_string(),
        evidence_type: evidence_type.to_string(),
        source_offset: offset,
        description: format!("synthetic {evidence_type} evidence for {id}"),
        detection_method: "synthetic-benchmark".to_string(),
        confidence,
        parent_evidence_id: parent.map(str::to_string),
    }
}

fn binary_facts(
    size: Size,
    layer_index: usize,
    artifact: &str,
    base_evidence: &str,
    evidence_out: &mut Vec<EvidenceFact>,
) -> BinaryFact {
    let mut categories = BTreeMap::new();
    for category in 0..size.categories {
        let category_evidence = format!("ev-{layer_index:04}-cat-{category:02}");
        evidence_out.push(evidence(
            &category_evidence,
            artifact,
            "STRING_INDICATOR",
            Confidence::Unverified,
            Some(base_evidence),
            None,
        ));
        categories.insert(
            format!("category-{category:02}"),
            StringCategoryFact {
                count: (category as u64) + 1,
                evidence_id: Some(category_evidence),
            },
        );
    }

    let strings_evidence = format!("ev-{layer_index:04}-strings");
    evidence_out.push(evidence(
        &strings_evidence,
        artifact,
        "STRINGS_EXTRACTED",
        Confidence::Confirmed,
        Some(base_evidence),
        None,
    ));

    let format_evidence = format!("ev-{layer_index:04}-format");
    evidence_out.push(evidence(
        &format_evidence,
        artifact,
        "BINARY_FORMAT",
        Confidence::Confirmed,
        Some(base_evidence),
        None,
    ));

    let mut sections = Vec::new();
    for section in 0..size.sections {
        let section_evidence = format!("ev-{layer_index:04}-sec-{section:02}");
        evidence_out.push(evidence(
            &section_evidence,
            artifact,
            "BINARY_SECTION",
            Confidence::Confirmed,
            Some(&format_evidence),
            None,
        ));
        sections.push(SectionFact {
            name: format!(".section{section:02}"),
            virtual_address: 0x1000 + section as u64 * 0x1000,
            virtual_size: 0x800,
            file_offset: 0x200 + section as u64 * 0x800,
            file_size: 0x800,
            entropy_scaled: 40_000 + section as u64 * 5_000,
            executable: section % 2 == 0,
            writable: section == 0,
            readable: true,
            evidence_id: Some(section_evidence),
        });
    }

    let mut imports = Vec::new();
    for import in 0..size.imports {
        let import_evidence = format!("ev-{layer_index:04}-imp-{import:02}");
        evidence_out.push(evidence(
            &import_evidence,
            artifact,
            "IMPORT_TABLE",
            Confidence::Confirmed,
            Some(&format_evidence),
            None,
        ));
        imports.push(ImportFact {
            library: format!("library{import:02}.dll"),
            function_count: 8 + import as u64,
            truncated: false,
            evidence_id: Some(import_evidence),
        });
    }

    let mut exports = Vec::new();
    for export in 0..size.exports {
        let export_evidence = format!("ev-{layer_index:04}-exp-{export:02}");
        evidence_out.push(evidence(
            &export_evidence,
            artifact,
            "EXPORT_TABLE",
            Confidence::Confirmed,
            Some(&format_evidence),
            None,
        ));
        exports.push(ExportFact {
            name: format!("export_{export:02}"),
            ordinal: export as u32 + 1,
            address: 0x1000 + export as u64 * 0x10,
            evidence_id: Some(export_evidence),
        });
    }

    let mut indicators = Vec::new();
    for indicator in 0..size.indicators {
        let indicator_evidence = format!("ev-{layer_index:04}-ind-{indicator:02}");
        evidence_out.push(evidence(
            &indicator_evidence,
            artifact,
            "PACKING_INDICATOR",
            Confidence::Probable,
            Some(&format_evidence),
            None,
        ));
        indicators.push(IndicatorFact {
            code: format!("SYNTHETIC_INDICATOR_{indicator:02}"),
            description: format!("synthetic benchmark indicator {indicator}"),
            confidence: Confidence::Probable,
            evidence_id: Some(indicator_evidence),
        });
    }

    BinaryFact {
        artifact_sha256: artifact.to_string(),
        format: "PE".to_string(),
        summary: format!("synthetic PE benchmark binary for layer {layer_index}"),
        format_evidence_id: Some(format_evidence),
        sections,
        imports,
        exports,
        indicators,
        strings: Some(StringsFact {
            ascii_count: 128,
            utf16le_count: 16,
            stored: 144,
            truncated: false,
            evidence_id: Some(strings_evidence),
            categories,
        }),
    }
}

/// One chained, multi-layer investigation with evidence and binary analyses.
fn fixture(size: Size, binary_every: usize) -> InvestigationSource {
    let mut source = InvestigationSource {
        case_id: format!("bench-{}", size.name),
        report_schema_version: "layertrace.report.v1".to_string(),
        tool: tool(),
        ..Default::default()
    };

    for layer_index in 0..size.depth {
        let artifact = digest(layer_index as u64);
        let layer_id = format!("layer-{layer_index:04}");
        let parent_layer_id = (layer_index > 0).then(|| format!("layer-{:04}", layer_index - 1));
        let base_evidence = format!("ev-{layer_index:04}-base");
        let parent_evidence = (layer_index > 0).then(|| format!("ev-{:04}-base", layer_index - 1));
        let source_offset = (layer_index as u64) * 64;

        source.evidence.push(evidence(
            &base_evidence,
            &artifact,
            "LAYER_OBSERVED",
            Confidence::Confirmed,
            parent_evidence.as_deref(),
            Some(source_offset),
        ));

        let operation = (layer_index > 0).then(|| OperationFact {
            transform: if layer_index % 5 == 0 {
                "base64-decode".to_string()
            } else {
                "zip-entry".to_string()
            },
            input_sha256: digest(layer_index as u64 - 1),
            output_sha256: artifact.clone(),
            input_size: 2048,
            output_size: 2048,
            confidence: Confidence::Confirmed,
            parent_layer_id: parent_layer_id.clone().unwrap_or_default(),
            layer_id: layer_id.clone(),
            source_offset: Some(source_offset),
            entry_name: Some(format!("entry-{layer_index:04}.bin")),
        });

        if layer_index == 0 {
            source.roots.push(RootArtifactFact {
                ordinal: 1,
                layer_id: layer_id.clone(),
                artifact_sha256: artifact.clone(),
                size: 2048,
                file_kind: "ZIP".to_string(),
                evidence_id: base_evidence.clone(),
            });
        }
        source.files.push(FileFact {
            artifact_sha256: artifact.clone(),
            layer_id: layer_id.clone(),
            size: 2048,
            file_kind: "ZIP".to_string(),
            detection_confidence: Confidence::Confirmed,
        });

        for extra in 0..size.evidence_per_layer {
            let evidence_id = format!("ev-{layer_index:04}-obs-{extra:02}");
            source.evidence.push(evidence(
                &evidence_id,
                &artifact,
                "OBSERVATION",
                [
                    Confidence::Confirmed,
                    Confidence::Probable,
                    Confidence::Unverified,
                ][extra % 3],
                Some(&base_evidence),
                (extra % 2 == 1).then_some(source_offset + extra as u64 * 8),
            ));
        }

        source.layers.push(LayerFact {
            layer_id: layer_id.clone(),
            parent_layer_id,
            depth: layer_index as u32,
            artifact_sha256: artifact.clone(),
            size: 2048,
            file_kind: "ZIP".to_string(),
            operation,
            detection_confidence: Some(Confidence::Confirmed),
            supporting_evidence_ids: Vec::new(),
        });

        if layer_index % binary_every == 0 {
            let binary = binary_facts(
                size,
                layer_index,
                &artifact,
                &base_evidence,
                &mut source.evidence,
            );
            source.binaries.push(binary);
        }
    }

    source
}

fn duplicated(source: &InvestigationSource) -> InvestigationSource {
    let mut copy = source.clone();
    copy.roots.extend(source.roots.iter().cloned());
    copy.files.extend(source.files.iter().cloned());
    copy.layers.extend(source.layers.iter().cloned());
    copy.evidence.extend(source.evidence.iter().cloned());
    copy.binaries.extend(source.binaries.iter().cloned());
    copy
}

fn limits_for(size: Size) -> GraphLimits {
    GraphLimits {
        max_traversal_depth: (size.depth as u32 + 8).max(64),
        max_provenance_chain: (size.depth + 16).max(64),
        ..GraphLimits::default()
    }
    .sanitized()
}

struct Timing {
    iters: u64,
    median_ns: f64,
}

impl Timing {
    fn ns(&self) -> f64 {
        self.median_ns
    }

    fn ms(&self) -> f64 {
        self.median_ns / 1_000_000.0
    }
}

fn bench<F, T>(mut f: F) -> Timing
where
    F: FnMut() -> T,
{
    // Warm up and estimate the per-iteration cost.
    let start = Instant::now();
    black_box(f());
    let warm_ns = (start.elapsed().as_nanos() as u64).max(1);
    let target_ns = 150_000_000u64;
    let iters = (target_ns / warm_ns).clamp(1, 20_000);
    let mut samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let start = Instant::now();
        for _ in 0..iters {
            black_box(f());
        }
        samples.push(start.elapsed().as_nanos() as f64 / iters as f64);
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    Timing {
        iters,
        median_ns: samples[samples.len() / 2],
    }
}

fn layer_node_id(graph: &InvestigationGraph, layer_id: &str) -> String {
    graph
        .nodes
        .iter()
        .find_map(|node| match &node.payload {
            NodePayload::Layer(layer) if layer.layer_id == layer_id => Some(node.node_id.clone()),
            _ => None,
        })
        .expect("layer node exists")
}

fn counts(graph: &InvestigationGraph) -> (usize, usize, usize, usize) {
    let mut counts = [0usize; 4];
    for node in &graph.nodes {
        match node.payload {
            NodePayload::Artifact(_) => counts[0] += 1,
            NodePayload::Layer(_) => counts[1] += 1,
            NodePayload::Operation(_) => counts[2] += 1,
            _ => counts[3] += 1,
        }
    }
    (counts[0], counts[1], counts[2], counts[3])
}

fn source_facts(source: &InvestigationSource) -> usize {
    source.roots.len()
        + source.files.len()
        + source.layers.len()
        + source.evidence.len()
        + source.binaries.len()
}

fn json_bytes(source: &InvestigationSource) -> usize {
    serde_json::to_vec(source).expect("source serializes").len()
}

#[cfg(target_os = "linux")]
fn peak_memory_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kib * 1024);
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn peak_memory_bytes() -> Option<u64> {
    None
}

fn run_size(size: Size) {
    let limits = limits_for(size);
    let builder = GraphBuilder::new(limits.clone());
    let source = fixture(size, size.binary_every);
    let raw_source_bytes = json_bytes(&source);
    let graph = builder.build(&source).expect("primary fixture builds");
    let (artifacts, layers, operations, other) = counts(&graph);
    let validation = validate_graph(&graph, &limits);
    assert!(
        validation.valid,
        "primary fixture must validate: {:?}",
        validation.errors
    );
    let pretty = to_json_pretty(&graph).expect("primary fixture serializes");
    let compact = serde_json::to_string(&graph).expect("compact serialization");
    let parsed = from_json(&pretty).expect("primary fixture parses");
    assert_eq!(parsed, graph);

    println!();
    println!("### fixture: {}", size.name);
    println!(
        "input: depth={} facts={} source_json_bytes={} nodes={} edges={} \
         (artifact={} layer={} operation={} evidence+finding={})",
        size.depth,
        source_facts(&source),
        raw_source_bytes,
        graph.nodes.len(),
        graph.edges.len(),
        artifacts,
        layers,
        operations,
        other
    );
    println!(
        "graph_json: pretty_bytes={} compact_bytes={} graph_id={}",
        pretty.len(),
        compact.len(),
        graph.graph_id
    );
    println!(
        "validation: valid={} errors={} warnings={} nodes_checked={} edges_checked={}",
        validation.valid,
        validation.errors.len(),
        validation.warnings.len(),
        validation.nodes_checked,
        validation.edges_checked
    );

    // 1. Construction.
    let build = bench(|| builder.build(&source).expect("fixture builds"));
    println!(
        "construction: {:.3} ms/op ({:.0} ns/op, {} iters, {:.0} nodes/s, {:.0} edges/s)",
        build.ms(),
        build.ns(),
        build.iters,
        graph.nodes.len() as f64 / (build.ns() / 1e9),
        graph.edges.len() as f64 / (build.ns() / 1e9)
    );

    // 2. Dedupe: doubled facts must produce the same graph.
    let doubled = duplicated(&source);
    let double_source_bytes = json_bytes(&doubled);
    let duplicated_graph = builder.build(&doubled).expect("duplicated fixture builds");
    assert_eq!(duplicated_graph.graph_id, graph.graph_id);
    assert_eq!(duplicated_graph.nodes.len(), graph.nodes.len());
    assert_eq!(duplicated_graph.edges.len(), graph.edges.len());
    let dedupe = bench(|| builder.build(&doubled).expect("duplicated fixture builds"));
    println!(
        "dedupe: {:.3} ms/op ({:.0} ns/op, facts={} source_json_bytes={}, identical_graph=true)",
        dedupe.ms(),
        dedupe.ns(),
        source_facts(&doubled),
        double_source_bytes
    );

    // 3. Edge insertion: edge-dense fixture (binary analysis on every layer).
    let dense_source = fixture(size, 1);
    let dense_graph = builder
        .build(&dense_source)
        .expect("edge-dense fixture builds");
    let dense_validation = validate_graph(&dense_graph, &limits);
    assert!(
        dense_validation.valid,
        "edge-dense fixture must validate: {:?}",
        dense_validation.errors
    );
    let dense = bench(|| {
        builder
            .build(&dense_source)
            .expect("edge-dense fixture builds")
    });
    let ns_per_edge = dense.ns() / dense_graph.edges.len() as f64;
    println!(
        "edge-insertion: {:.3} ms/op ({:.0} ns/stored-edge, edges={} nodes={} valid=true)",
        dense.ms(),
        ns_per_edge,
        dense_graph.edges.len(),
        dense_graph.nodes.len()
    );

    // 4. Provenance + structural validation.
    let validate = bench(|| validate_graph(&graph, &limits));
    println!(
        "validation: {:.3} ms/op ({:.0} ns/op)",
        validate.ms(),
        validate.ns()
    );

    // 5. Ancestor / descendant traversal on the chain.
    let query = graph.query(&limits);
    let first_layer = layer_node_id(&graph, "layer-0000");
    let last_layer = layer_node_id(&graph, &format!("layer-{:04}", size.depth - 1));
    let max_depth = limits.max_traversal_depth;
    let ancestors = query.ancestors(&first_layer, max_depth);
    let descendants = query.descendants(&last_layer, max_depth);
    assert!(ancestors.items.len() <= limits.max_query_results);
    assert!(descendants.items.len() <= limits.max_query_results);
    let ancestor_bench = bench(|| query.ancestors(&first_layer, max_depth));
    let descendant_bench = bench(|| query.descendants(&last_layer, max_depth));
    println!(
        "ancestors: {:.3} ms/op ({:.0} ns/op, items={} visited={} truncated={})",
        ancestor_bench.ms(),
        ancestor_bench.ns(),
        ancestors.items.len(),
        ancestors.visited,
        ancestors.truncated
    );
    println!(
        "descendants: {:.3} ms/op ({:.0} ns/op, items={} visited={} truncated={})",
        descendant_bench.ms(),
        descendant_bench.ns(),
        descendants.items.len(),
        descendants.visited,
        descendants.truncated
    );

    // 6. JSON serialization and parsing.
    let pretty_bench = bench(|| to_json_pretty(&graph).expect("pretty serialization"));
    let compact_bench = bench(|| serde_json::to_string(&graph).expect("compact serialization"));
    let parse_bench = bench(|| from_json(&pretty).expect("graph parses"));
    println!(
        "serialize-pretty: {:.3} ms/op ({:.0} ns/op, bytes={})",
        pretty_bench.ms(),
        pretty_bench.ns(),
        pretty.len()
    );
    println!(
        "serialize-compact: {:.3} ms/op ({:.0} ns/op, bytes={})",
        compact_bench.ms(),
        compact_bench.ns(),
        compact.len()
    );
    println!(
        "parse-pretty: {:.3} ms/op ({:.0} ns/op)",
        parse_bench.ms(),
        parse_bench.ns()
    );

    let peak = peak_memory_bytes();
    println!(
        "peak_memory: {}",
        peak.map_or_else(|| "n/a".to_string(), |bytes| format!("{bytes} bytes"))
    );
}

fn main() {
    let requested: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| matches!(arg.as_str(), "small" | "medium" | "large"))
        .collect();
    println!("layertrace-investigation-graph benchmarks");
    println!("timing: 5 samples of adaptive iterations (150 ms target), median shown");
    for size in [SMALL, MEDIUM, LARGE] {
        if requested.is_empty() || requested.iter().any(|name| name == size.name) {
            run_size(size);
        }
    }
    println!();
}
